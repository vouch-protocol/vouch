using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace VouchProtocol.Core;

/// <summary>A call to a guarded MCP server that was not sent, so the server never saw it. The message says why.</summary>
public sealed class CallNotSentException : Exception
{
    public CallNotSentException(string message) : base(message) { }

    /// <summary>What to do next, or null.</summary>
    public string? Help => Vouch.HelpFor(Message);
}

/// <summary>A function that was not run, because its call could not be signed.</summary>
public sealed class SigningRefusedException : Exception
{
    public SigningRefusedException(string message) : base(message) { }

    /// <summary>What to do next, or null.</summary>
    public string? Help => Vouch.HelpFor(Message);
}

/// <summary>One tools/call to send. Every text is JSON.</summary>
public sealed class ToolRequest
{
    public string Name { get; init; } = "";

    /// <summary>The arguments, exactly as they were signed.</summary>
    public string Arguments { get; init; } = "{}";

    /// <summary>The _meta, which holds the credential.</summary>
    public string Meta { get; init; } = "{}";

    /// <summary>The answers to what the tool asked for, on a later round.</summary>
    public string? InputResponses { get; init; }

    /// <summary>The server's requestState, on a later round.</summary>
    public string? RequestState { get; init; }
}

/// <summary>
/// Your MCP connection to one server. Keep one for the whole session: what the
/// server published first is remembered in it.
/// </summary>
public sealed class McpSession
{
    /// <param name="listTools">The result of tools/list for a cursor (null for the first page).</param>
    /// <param name="callTool">Sends one call and gives its result.</param>
    public McpSession(Func<string?, Task<string>> listTools, Func<ToolRequest, Task<string>> callTool)
    {
        ListTools = listTools ?? throw new ArgumentNullException(nameof(listTools));
        CallTool = callTool ?? throw new ArgumentNullException(nameof(callTool));
    }

    internal Func<string?, Task<string>> ListTools { get; }

    internal Func<ToolRequest, Task<string>> CallTool { get; }

    /// <summary>On MCP 2.x, answers what a tool asks for: inputRequests to inputResponses. Each later round is signed afresh.</summary>
    public Func<string, Task<string>>? AnswerInput { get; init; }

    internal string? Seen;

    internal readonly SemaphoreSlim Lock = new(1, 1);
}

/// <summary>What <see cref="AgentIdentity.CallAsync"/> may not work out for itself.</summary>
public sealed class CallOptions
{
    /// <summary>The name the server's policy checks calls against. Left out, it is the one your grant is for. It is never read from the server.</summary>
    public string? Target { get; init; }

    /// <summary>The grant, or grant chain, to sign under, as JSON. Left out, it is the one the agent holds (a helper's), else the one VOUCH_GRANT names.</summary>
    public string? ParentCredential { get; init; }

    /// <summary>Each call carries both proofs, Ed25519 and ML-DSA. False signs with the Ed25519 key alone, as an identity whose key is held elsewhere must. Left out, a call under a job card carries the Ed25519 proof alone, as <see cref="AgentIdentity.SignCall"/> signs it. True asks for both there too.</summary>
    public bool PostQuantum { get => PostQuantumChosen ?? true; init => PostQuantumChosen = value; }

    // What the caller set, or null when it is left to the core.
    internal bool? PostQuantumChosen { get; private init; }
}

public partial class AgentIdentity
{
    // One rule of the core, its refusal given back rather than thrown.
    internal static JsonObject CoreRule(string request)
    {
        IntPtr result = vouch_identity_rules(request, out IntPtr err);
        if (result == IntPtr.Zero)
        {
            string message = err == IntPtr.Zero ? "unknown error" : (System.Runtime.InteropServices.Marshal.PtrToStringUTF8(err) ?? "error");
            if (err != IntPtr.Zero) vouch_string_free(err);
            throw new VouchException(message);
        }
        string text = System.Runtime.InteropServices.Marshal.PtrToStringUTF8(result)!;
        vouch_string_free(result);
        return (JsonObject)JsonNode.Parse(text)!;
    }

    internal static JsonObject CoreStore(JsonObject request) => Store(request);

    // The grant to sign under (the one given, else the one this identity holds, else the
    // one VOUCH_GRANT names), the words that say which it is, and whether VOUCH_GRANT named it.
    internal (JsonNode? Parent, string Under, bool FromEnvironment) GrantUnder(string? given)
    {
        if (!string.IsNullOrEmpty(given)) return (ParseGrant(given), " under the grant", false);
        if (_held?.DeepClone() is JsonNode held) return (held, " under the grant", false);
        JsonNode? parent = Store(new JsonObject { ["fn"] = "grant", ["did"] = _did })["parentCredential"]?.DeepClone();
        return parent is null ? (null, "", false) : (parent, " under the grant VOUCH_GRANT names", true);
    }

    // Sign the core's "sign" object, under the grant the caller named (the one
    // held and the one VOUCH_GRANT names are read where every credential is made).
    internal string SignRequest(JsonObject sign, string? parentCredential, bool postQuantum)
    {
        var what = new JsonObject();
        foreach (string name in new[] { "action", "target", "resource", "amount" })
            if (sign[name] is JsonNode value) what[name] = value.DeepClone();
        int? valid = sign["validSeconds"] is JsonNode seconds ? seconds.GetValue<int>() : null;
        return Made(what, valid, null, parentCredential, postQuantum);
    }

    /// <summary>
    /// Call <paramref name="tool"/> on a guarded MCP server: sign exactly what
    /// the server publishes for it, then send it. <paramref name="arguments"/>
    /// is a JSON object. What comes back is the result of tools/call; a refusal
    /// by the server comes back the same way.
    /// </summary>
    /// <exception cref="CallNotSentException">The call was not sent.</exception>
    public async Task<string> CallAsync(McpSession session, string tool, string arguments = "{}", CallOptions? options = null)
    {
        if (session is null) throw new ArgumentNullException(nameof(session));
        if (string.IsNullOrEmpty(tool)) throw new ArgumentException("call() takes the tool's name as text, such as \"read_customer\"");
        options ??= new CallOptions();
        CallNotSentException NotSent(string why) => new($"{tool} was not sent: {why}");
        CheckArguments(arguments, why => NotSent(why));
        (JsonNode? Parent, string Under, bool FromEnvironment) grant;
        try { grant = GrantUnder(options.ParentCredential); }
        catch (VouchException e) { throw NotSent(e.Message); }

        await session.Lock.WaitAsync().ConfigureAwait(false);
        try
        {
            JsonObject answer;
            for (bool listed = false; ; listed = true)
            {
                var request = new JsonObject
                {
                    ["fn"] = "toolCall", ["tool"] = tool, ["listed"] = listed, ["seen"] = session.Seen,
                    ["target"] = options.Target, ["parentCredential"] = grant.Parent?.DeepClone(),
                    ["postQuantum"] = options.PostQuantumChosen,
                };
                try { answer = CoreRule(Splice(request, "arguments", arguments)); }
                catch (VouchException e) { throw NotSent("an argument has no JSON form (" + e.Message + ")"); }
                if (answer["refusal"] is JsonNode why) throw new CallNotSentException(why.GetValue<string>());
                if (listed || answer["list"] is null) break;
                await ReadListing(session, tool).ConfigureAwait(false);
            }

            var sign = (JsonObject)answer["sign"]!;
            var rounds = (JsonObject)answer["rounds"]!;
            string sent = answer["arguments"]!.ToJsonString();
            string? responses = null, state = null;
            long withoutAnswers = 0;
            for (long round = 1; ; round++)
            {
                if (round > 1 && responses is null) withoutAnswers++;
                if (round > rounds["most"]!.GetValue<long>() || withoutAnswers > rounds["mostWithoutAnswers"]!.GetValue<long>())
                    throw new CallNotSentException(rounds["tooMany"]!.GetValue<string>());
                string start = round == 1 ? $"{tool} was not sent" : rounds["notSent"]!.GetValue<string>();
                string credential;
                try { credential = SignRequest(sign, grant.FromEnvironment ? null : options.ParentCredential, answer["postQuantum"]!.GetValue<bool>()); }
                catch (VouchException e) { throw new CallNotSentException($"{start}: it cannot be signed{grant.Under} ({e.Message})"); }
                string result = await session.CallTool(new ToolRequest
                {
                    Name = tool,
                    Arguments = sent,
                    Meta = new JsonObject { ["com.vouch-protocol/credential"] = JsonNode.Parse(credential) }.ToJsonString(),
                    InputResponses = responses,
                    RequestState = state,
                }).ConfigureAwait(false);
                if (session.AnswerInput is null) return result;
                JsonObject? said = TryObject(result);
                if (said?["resultType"]?.ToString() != "input_required") return result;
                responses = null;
                if (said["inputRequests"] is JsonObject { Count: > 0 } asked)
                {
                    string answered = await session.AnswerInput(asked.ToJsonString()).ConfigureAwait(false);
                    if (answered.Trim() != "{}") responses = answered;
                }
                state = said["requestState"]?.GetValue<string>();
            }
        }
        finally
        {
            session.Lock.Release();
        }
    }

    private static async Task ReadListing(McpSession session, string tool)
    {
        string? listing = null, cursor = null;
        while (true)
        {
            string text = await session.ListTools(cursor).ConfigureAwait(false);
            JsonObject page = TryObject(text) ?? throw new CallNotSentException($"{tool} was not sent: the tool list cannot be read");
            string? next = page["nextCursor"] is JsonValue c && c.TryGetValue(out string? n) && n.Length > 0 ? n : null;
            var request = new JsonObject
            {
                ["fn"] = "readListing", ["seen"] = session.Seen, ["listing"] = listing,
                ["tools"] = page["tools"] is JsonArray tools ? tools.DeepClone() : new JsonArray(),
                ["last"] = next is null, ["tool"] = tool,
            };
            JsonObject answer;
            try { answer = CoreRule(request.ToJsonString()); }
            catch (VouchException e) { throw new CallNotSentException($"{tool} was not sent: {e.Message}"); }
            if (answer["refusal"] is JsonNode why) throw new CallNotSentException(why.GetValue<string>());
            if (next is null)
            {
                session.Seen = answer["seen"]?.GetValue<string>();
                return;
            }
            listing = answer["listing"]?.GetValue<string>();
            cursor = next;
        }
    }

    private static JsonObject? TryObject(string text)
    {
        try { return JsonNode.Parse(text) as JsonObject; }
        catch (JsonException) { return null; }
    }

    // The arguments must be one JSON object. They go to the core as written.
    internal static void CheckArguments(string arguments, Func<string, Exception> refuse)
    {
        try
        {
            using JsonDocument parsed = JsonDocument.Parse(arguments, new JsonDocumentOptions { MaxDepth = 512 });
            if (parsed.RootElement.ValueKind != JsonValueKind.Object) throw new JsonException("not an object");
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            throw refuse("an argument has no JSON form (" + e.Message + ")");
        }
    }

    internal static string Splice(JsonObject request, string name, string json)
    {
        string text = request.ToJsonString();
        return text.Substring(0, text.Length - 1) + ",\"" + name + "\":" + json + "}";
    }
}

/// <summary>What <see cref="VouchTools.SignTools"/> signs each call for.</summary>
public sealed class SignToolsOptions
{
    /// <summary>A template for the target. Left out, it is the grant's target, else the first of the arguments target, url, endpoint, to, host and service that is text, else agent:tool-call.</summary>
    public string? Target { get; init; }

    /// <summary>A template for the resource, such as "invoices/{invoice_id}". Left out, it is the first of the arguments resource, path, id, invoice_id, query and table that is not null, else the function's name. It is not used under a job card: a call there signs the hash of its own arguments.</summary>
    public string? Resource { get; init; }

    /// <summary>The argument that holds what a call spends.</summary>
    public string? Amount { get; init; }

    /// <summary>The grant, or grant chain, to sign under, as JSON. Left out, it is the one the agent holds (a helper's), else the one VOUCH_GRANT names. A call the job card does not allow does not run.</summary>
    public string? ParentCredential { get; init; }

    public int? ValidSeconds { get; init; }

    /// <summary>Each call carries both proofs, Ed25519 and ML-DSA. False signs with the Ed25519 key alone, as an identity whose key is held elsewhere must. Left out, a call under a job card carries the Ed25519 proof alone, as <see cref="AgentIdentity.SignCall"/> signs it. True asks for both there too.</summary>
    public bool PostQuantum { get => PostQuantumChosen ?? true; init => PostQuantumChosen = value; }

    // What the caller set, or null when it is left to the core.
    internal bool? PostQuantumChosen { get; private init; }

    /// <summary>Called with each credential and tool name before the function runs.</summary>
    public Action<string, string>? OnSigned { get; init; }

    /// <summary>
    /// A guard that checks each call under a job card right here, after it is signed and before the
    /// function runs, so the card's limits hold for a function in this process. Leave it out when a
    /// server with its own guard checks the call: it would be counted twice. New in 5.1.0.
    /// </summary>
    public Guard? Guard { get; init; }
}

/// <summary>Signs every call an agent's functions make.</summary>
public static partial class VouchTools
{
    /// <summary>
    /// Wrap each function so that every call is signed by <paramref name="agent"/>
    /// before it runs. Each takes its arguments as a JSON object and the
    /// credential of the call. A call that cannot be signed does not run.
    /// </summary>
    public static IReadOnlyDictionary<string, Func<string, Task<string>>> SignTools(
        AgentIdentity agent,
        IReadOnlyDictionary<string, Func<string, string, Task<string>>> tools,
        SignToolsOptions? options = null)
    {
        if (agent is null) throw new ArgumentNullException(nameof(agent));
        options ??= new SignToolsOptions();
        var signed = new Dictionary<string, Func<string, Task<string>>>();
        foreach (var (name, run) in tools)
        {
            if (string.IsNullOrEmpty(name) || run is null) throw new ArgumentException($"SignTools cannot sign '{name}': it needs a name and a function");
            object tool = new();
            signed[name] = arguments => Run(agent, name, run, options, arguments, tool);
        }
        return signed;
    }

    private static Task<string> Run(AgentIdentity agent, string name, Func<string, string, Task<string>> run, SignToolsOptions options, string arguments, object tool)
    {
        SigningRefusedException Cannot(string why) => new($"{name} was not run: {why}");
        AgentIdentity.CheckArguments(arguments, why => Cannot(why));
        JsonNode? parent;
        string under;
        bool fromEnvironment;
        JsonObject answer;
        try
        {
            (parent, under, fromEnvironment) = agent.GrantUnder(options.ParentCredential);
            var request = new JsonObject
            {
                ["fn"] = "functionCall", ["name"] = name, ["target"] = options.Target, ["resource"] = options.Resource,
                ["amount"] = options.Amount, ["parentCredential"] = parent?.DeepClone(),
                ["grantFromEnvironment"] = fromEnvironment, ["validSeconds"] = options.ValidSeconds,
                ["postQuantum"] = options.PostQuantumChosen, ["guard"] = options.Guard is not null,
            };
            answer = AgentIdentity.CoreRule(AgentIdentity.Splice(request, "arguments", arguments));
        }
        catch (VouchException e) { throw Cannot(e.Message); }
        if (answer["refusal"] is JsonNode why) throw new SigningRefusedException(why.GetValue<string>());
        string sent = answer["arguments"]!.ToJsonString();
        CheckedCall? call = null;
        string? passed = null;
        if (options.Guard is not null)
        {
            // How long the credential lasts does not make it another call.
            var same = (JsonObject)answer["sign"]!.DeepClone();
            same.Remove("validSeconds");
            call = new CheckedCall(agent.Did + parent?.ToJsonString() + same.ToJsonString(), Checked.Value);
            passed = call.HandedOver(tool);
        }
        bool counted = passed is not null;
        string credential;
        try { credential = passed ?? agent.SignRequest((JsonObject)answer["sign"]!, fromEnvironment ? null : options.ParentCredential, answer["postQuantum"]!.GetValue<bool>()); }
        catch (VouchException e) { throw Cannot($"it cannot be signed{under} ({e.Message})"); }
        if (!counted) options.OnSigned?.Invoke(credential, name);
        if (call is not null && !call.Went.Guards.Contains(options.Guard!))
        {
            var signed = new JsonObject { ["action"] = name, ["credential"] = JsonNode.Parse(credential) };
            Decision decision = options.Guard!.CheckCall(AgentIdentity.Splice(signed, "arguments", sent), null, call.Went.Guards);
            if (!decision.Allowed)
                throw call.Went.Refused = Cannot("the guard refused it: " + decision.Reason + (decision.Detail is null ? "" : $" ({decision.Detail})")
                    + (counted ? ". Another guard let it through first, so the call still counts" : ""));
        }
        if (call is null) return run(sent, credential);
        call.Went.Tools.Add(tool);
        call.Went.Guards.Add(options.Guard!);
        // The function around this one, which counted the call, says that it counts.
        return Counted(run, sent, credential, call, counted ? null : answer["counted"]!.GetValue<string>());
    }

    private static readonly AsyncLocal<CheckedCall?> Checked = new();

    // What one call went through so far: the signed functions, the guards that let it through, and
    // the refusal of one that did not.
    private sealed class Passage
    {
        internal readonly HashSet<object> Tools = new();
        internal readonly HashSet<Guard> Guards = new();
        internal volatile SigningRefusedException? Refused;
    }

    // A call that a guard here let through and counted, while its function runs. Another signed
    // function inside it that makes the same call is that call: it runs with the same credential, a
    // guard that checked it is not asked again, and another guard checks it without counting it twice
    // in the same store. It is good for one call, so a second one counts, and so does a function that
    // calls itself.
    private sealed class CheckedCall
    {
        private readonly string _call;
        private readonly CheckedCall? _outer;
        private string? _credential;

        internal Passage Went { get; private set; } = new();

        internal CheckedCall(string call, CheckedCall? outer) => (_call, _outer) = (call, outer);

        internal void HandOver(string? credential) => Interlocked.Exchange(ref _credential, credential);

        // The credential of this call when another signed function around this one had it checked and counted.
        internal string? HandedOver(object tool)
        {
            for (CheckedCall? each = _outer; each is not null; each = each._outer)
            {
                if (each._call != _call || each.Went.Tools.Contains(tool)
                    || Interlocked.Exchange(ref each._credential, null) is not string credential) continue;
                Went = each.Went;
                return credential;
            }
            return null;
        }
    }

    // Run a function whose call the guard counted. When it fails, its own error goes on, with
    // a note in Data["vouchNote"] that the call still counts.
    private static async Task<string> Counted(Func<string, string, Task<string>> run, string sent, string credential, CheckedCall call, string? said)
    {
        call.HandOver(credential);
        Checked.Value = call;
        try
        {
            string result = await run(sent, credential).ConfigureAwait(false);
            // A function that a guard inside it refused this call gives no answer.
            return call.Went.Refused is null ? result : throw call.Went.Refused;
        }
        catch (Exception e) when (said is not null && !ReferenceEquals(e, call.Went.Refused))
        {
            e.Data["vouchNote"] = said;
            Console.Error.WriteLine("Vouch Protocol: " + said);
            throw;
        }
        finally { call.HandOver(null); }
    }
}
