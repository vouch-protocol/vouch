using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>
/// Job cards: one owner-signed grant for a whole job.
/// </summary>
/// <remarks>
/// You give your agent one prompt. A job card says what the agent, and every
/// helper it makes, is free to do, may do only so many times, and must ask you
/// about first. You sign it once, with <see cref="AgentIdentity.JobCard"/>. Each
/// tool sits behind a guard (<see cref="GuardOptions.JobStore"/>), which checks
/// each call against the card and counts it in one place (<see cref="IJobStore"/>),
/// so the whole family shares one set of limits. A tool called as a plain
/// function, with no guard, is not checked: put a guard in front of it. Every rule is the core's, so .NET
/// decides exactly as Python, TypeScript and the other SDKs do. This class only
/// hands JSON text to the core.
/// </remarks>
/// <example>
/// <code>
/// var store = new MemoryJobStore();
/// string card = owner.JobCard("Look up 20 customers", new JobCardOptions
/// {
///     To = agent.AgentLine(), Tools = """[{"name":"crm_lookup","arguments":["customer_id"]}]""",
///     Target = "acme-dev", Store = store, Approve = (screen, body) => ShowAndAsk(screen),
/// });
/// string resource = Job.CallResource(cardId, """{"customer_id":"C1"}""");
/// </code>
/// </example>
public static class Job
{
    /// <summary>What every job resource starts with.</summary>
    internal const string ResourcePrefix = "job:";

    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern IntPtr vouch_job_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);

    private static readonly JsonDocumentOptions Deep = new() { MaxDepth = 256 };

    /// <summary>Run the core's job rule <paramref name="fn"/> (such as <c>job.check</c>) on a request.</summary>
    /// <param name="fn">The rule's name, such as <c>job.suggest</c> or <c>job.takeStep</c>.</param>
    /// <param name="requestJson">The rule's members, as the text of a JSON object, or null for none.</param>
    /// <returns>The core's answer, as JSON text.</returns>
    /// <exception cref="VouchException">The core refused the request. The message says why.</exception>
    /// <exception cref="ArgumentException">The request is not a JSON object, or it names fn itself.</exception>
    public static string Rule(string fn, string? requestJson = null)
    {
        if (string.IsNullOrEmpty(fn)) throw new ArgumentException("fn must name a job rule, such as job.check");
        string members = requestJson is null ? "{}" : requestJson.Trim();
        if (TrustNative.Read(members) is not JsonObject read) throw new ArgumentException("the request is not a JSON object");
        if (read.ContainsKey("fn")) throw new ArgumentException("the request names fn already: give the rule as fn alone");
        // The members go to the core as they were written, so no number changes on the way.
        string rest = members[1..].Trim();
        string request = "{\"fn\":" + JsonValue.Create(fn)!.ToJsonString() + (rest == "}" ? "}" : "," + rest);
        return Call(request);
    }

    /// <summary>
    /// The resource a call under a card signs: <c>job:&lt;card id&gt;/sha256:&lt;hex&gt;</c>,
    /// the hex being SHA-256 of the JCS of the call's arguments.
    /// </summary>
    /// <param name="cardId">The card's id: the text after <c>job:</c> in the card's resource.</param>
    /// <param name="argumentsJson">The call's arguments, as the text of a JSON object.</param>
    /// <exception cref="VouchException">The arguments hold the reserved name <c>credential</c>, or a number JSON cannot carry exactly.</exception>
    /// <exception cref="ArgumentException">The arguments are not a JSON object.</exception>
    public static string CallResource(string cardId, string argumentsJson)
    {
        ArgumentNullException.ThrowIfNull(cardId);
        JsonObject arguments = LimitRules.Object(argumentsJson ?? "{}", "arguments");
        return LimitRules.Text(Ask("job.callResource", ("cardId", cardId), ("arguments", arguments))["resource"]);
    }

    // -- job passes and session proofs -------------------------------------------

    // A call under a card counted at a vitals service must come with a job pass
    // (a LivePass from that service, naming the agent's session key and the card)
    // and a session proof by that key over the signed call. Give both to the guard
    // as Call.LivePass and Call.SessionProof.

    /// <summary>Where the session proof travels in an MCP tool call's <c>_meta</c>.</summary>
    public const string SessionProofMetaKey = "com.vouch-protocol/session-proof";

    /// <summary>
    /// What the guard's session step needs of a call under a card counted at a
    /// vitals service, as JSON: <c>{"vitals", "cardDigest", "cardUntil"}</c>.
    /// Null for any other call.
    /// </summary>
    /// <param name="credentialJson">The signed call credential.</param>
    /// <example>
    /// <code>
    /// string? context = Job.PassContext(signedCall); // null: no job pass is needed
    /// </code>
    /// </example>
    public static string? PassContext(string credentialJson)
        => Ask("job.passContext", ("credential", LimitRules.Object(credentialJson, "credential")))["job"]?.ToJsonString(TrustNative.Writing);

    /// <summary>
    /// The post-quantum keys of the vitals service that a job card is counted at, as JSON:
    /// <c>{"vitals", "keys", "namedBy"}</c>, or <c>{"problem": "job_vitals_key_mismatch"}</c> when
    /// the card names another key than the one you gave. Then refuse the call.
    /// </summary>
    /// <remarks>
    /// Give it a card that you have verified. A key you give stands first. A key the card names
    /// counts only when its owner signed the card with an ML-DSA key you already had. Take no key
    /// for the service from anywhere else: not from a pass, not from its own answers.
    /// </remarks>
    /// <param name="cardJson">The verified job card.</param>
    /// <param name="ownerMldsaPublicKey">The ML-DSA key you have for the card's owner, as a Multikey, or null.</param>
    /// <param name="givenJson">The keys you have for the service itself, as JSON
    /// (<c>{"mldsa", "slhdsa128"}</c>, one or both), or null.</param>
    /// <example>
    /// <code>
    /// string keys = Job.VitalsKeys(card, ownerKey);
    /// </code>
    /// </example>
    public static string VitalsKeys(string cardJson, string? ownerMldsaPublicKey = null, string? givenJson = null)
        => Ask("job.vitalsKeys",
            ("card", LimitRules.Object(cardJson, "card")),
            ("ownerMldsaPublicKey", ownerMldsaPublicKey),
            ("given", givenJson is null ? null : LimitRules.Object(givenJson, "given"))).ToJsonString(TrustNative.Writing);

    /// <summary>
    /// The session proof of the signed call credential, by the session key with
    /// this 32-byte Ed25519 seed. It travels beside the call, in MCP as
    /// <c>_meta</c> under <see cref="SessionProofMetaKey"/>.
    /// </summary>
    /// <param name="callJson">The signed call credential.</param>
    /// <param name="seed">The session key's 32-byte seed.</param>
    /// <param name="created">A protocol time (<c>YYYY-MM-DDTHH:MM:SSZ</c>), or null for now.</param>
    /// <returns>The proof, as JSON.</returns>
    /// <exception cref="ArgumentException">The seed is not 32 bytes.</exception>
    /// <example>
    /// <code>
    /// byte[] seed = RandomNumberGenerator.GetBytes(32);
    /// var session = JsonNode.Parse(Vouch.GenerateMldsa())!; // fresh for each session
    /// string proof = Job.SessionProof(signedCall, seed, null, (string)session["secret_b64"]!, (string)session["public_b64"]!);
    /// </code>
    /// </example>
    public static string SessionProof(string callJson, byte[] seed, string? created = null,
        string? mldsaSecretB64 = null, string? mldsaPublicB64 = null, bool postQuantum = true)
    {
        if (postQuantum && (mldsaSecretB64 is null || mldsaPublicB64 is null))
            throw new VouchException("a session proof has two signatures: give the session's ML-DSA key pair (Vouch.GenerateMldsa()), "
                + "or set postQuantum: false to sign with the Ed25519 key alone");
        return BuildSessionProof(LimitRules.Object(callJson, "call"), seed, Time(created),
                postQuantum ? mldsaSecretB64 : null, postQuantum ? mldsaPublicB64 : null)["sessionProof"]?.ToJsonString(TrustNative.Writing)
            ?? throw LimitRules.NoStep();
    }

    /// <summary>
    /// The session key (an Ed25519 Multikey) of a 32-byte session seed. The vitals
    /// service names it in each job pass it signs for the agent.
    /// </summary>
    /// <param name="seed">The session key's 32-byte seed.</param>
    /// <exception cref="ArgumentException">The seed is not 32 bytes.</exception>
    /// <example>
    /// <code>
    /// string sessionKey = Job.SessionKeyOf(seed); // "z6Mk..."
    /// </code>
    /// </example>
    public static string SessionKeyOf(byte[] seed)
        => LimitRules.Text(BuildSessionProof(new JsonObject(), seed, "1970-01-01T00:00:00Z", null, null)["sessionKey"]);

    /// <summary>Why the proof is not the session key's proof of the call, or null when it holds.</summary>
    /// <param name="sessionProofJson">The session proof.</param>
    /// <param name="callJson">The signed call credential.</param>
    /// <param name="sessionKey">The session key the job pass names.</param>
    /// <param name="now">A protocol time, or null for now.</param>
    /// <example>
    /// <code>
    /// string? problem = Job.SessionProofProblem(proof, signedCall, Job.SessionKeyOf(seed), null, sessionMldsaKey); // null
    /// </code>
    /// </example>
    public static string? SessionProofProblem(string sessionProofJson, string callJson, string sessionKey, string? now = null,
        string? sessionMldsaKey = null, bool requirePostQuantum = true)
    {
        ArgumentNullException.ThrowIfNull(sessionKey);
        return LimitRules.MaybeText(Ask("job.sessionProofVerify",
            ("sessionProof", SessionProofNode(sessionProofJson)),
            ("call", LimitRules.Object(callJson, "call")),
            ("sessionKey", sessionKey),
            ("sessionMldsaKey", sessionMldsaKey),
            ("requirePostQuantum", requirePostQuantum),
            ("now", Time(now)))["problem"]);
    }

    /// <summary><c>{sessionProof, sessionKey}</c> for a call by the session key with this seed.</summary>
    private static JsonObject BuildSessionProof(JsonObject call, byte[] seed, string created, string? mldsaSecretB64, string? mldsaPublicB64)
    {
        ArgumentNullException.ThrowIfNull(seed);
        if (seed.Length != 32) throw new ArgumentException("the session seed must be 32 bytes", nameof(seed));
        var request = new JsonObject
        {
            ["fn"] = "job.sessionProofBuild",
            ["call"] = call,
            ["sessionSeed"] = Convert.ToHexString(seed).ToLowerInvariant(),
            ["created"] = created,
        };
        if (mldsaSecretB64 is null)
        {
            request["postQuantum"] = false;
        }
        else
        {
            request["mldsaSecretKey"] = mldsaSecretB64;
            request["mldsaPublicKey"] = mldsaPublicB64;
        }
        return Ask(request);
    }

    // A session proof: one proof, or the list of two.
    private static JsonNode SessionProofNode(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        try
        {
            if (JsonNode.Parse(json) is JsonNode read && read is JsonObject or JsonArray) return read;
        }
        catch (JsonException)
        {
        }
        throw new ArgumentException("session proof is not a JSON object or list");
    }

    // -- for this package --------------------------------------------------------

    /// <summary>One rule, with its members. A member that is null is sent as null.</summary>
    internal static JsonObject Ask(string fn, params (string Name, JsonNode? Value)[] members)
    {
        var request = new JsonObject { ["fn"] = fn };
        foreach ((string name, JsonNode? value) in members) request[name] = value;
        return Ask(request);
    }

    /// <summary>One rule, its name in "fn".</summary>
    internal static JsonObject Ask(JsonObject request)
    {
        LimitRules.Check(request);
        string answer = Call(request.ToJsonString(TrustNative.Writing));
        return JsonNode.Parse(answer, documentOptions: Deep) as JsonObject ?? throw LimitRules.NoStep();
    }

    /// <summary>A protocol time (<c>YYYY-MM-DDTHH:MM:SSZ</c>) for a moment.</summary>
    internal static string Time(DateTimeOffset moment) => AgentIdentity.Iso(moment);

    /// <summary>A protocol time, the clock's when none is given.</summary>
    internal static string Time(string? now) => now ?? Time(DateTimeOffset.UtcNow);

    /// <summary>A fresh <c>cardId</c> and <c>storeId</c>, 16 random bytes each.</summary>
    internal static JsonObject NewIds() => Ask(new JsonObject { ["fn"] = "job.newIds" });

    /// <summary><paramref name="claimed"/> when it is a job call resource for exactly these arguments, else null.</summary>
    internal static string? ResourceOf(string? claimed, JsonObject? arguments)
    {
        if (claimed is null || arguments is null || !claimed.StartsWith(ResourcePrefix, StringComparison.Ordinal)) return null;
        string rest = claimed[ResourcePrefix.Length..];
        int slash = rest.IndexOf('/');
        string cardId = slash < 0 ? rest : rest[..slash];
        try
        {
            JsonObject answer = Ask("job.callResource", ("cardId", cardId), ("arguments", arguments.DeepClone()));
            return LimitRules.MaybeText(answer["resource"]) == claimed ? claimed : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>The resource a credential's intent claims, when it is a job resource, else null.</summary>
    internal static string? ClaimedResource(string? credential)
    {
        if (credential is null || !credential.Contains("\"" + ResourcePrefix, StringComparison.Ordinal)) return null;
        try
        {
            using JsonDocument read = JsonDocument.Parse(credential, Deep);
            if (read.RootElement.ValueKind == JsonValueKind.Object
                && read.RootElement.TryGetProperty("credentialSubject", out JsonElement subject) && subject.ValueKind == JsonValueKind.Object
                && subject.TryGetProperty("intent", out JsonElement intent) && intent.ValueKind == JsonValueKind.Object
                && intent.TryGetProperty("resource", out JsonElement resource) && resource.ValueKind == JsonValueKind.String)
            {
                string? text = resource.GetString();
                return text is not null && text.StartsWith(ResourcePrefix, StringComparison.Ordinal) ? text : null;
            }
        }
        catch (Exception)
        {
            // Not a credential: no job resource.
        }
        return null;
    }

    private static string Call(string request)
    {
        IntPtr result, err;
        try
        {
            result = vouch_job_rules(request, out err);
        }
        catch (EntryPointNotFoundException)
        {
            throw new VouchException("the native library is older than this package and has no job cards: use the one that comes with the package");
        }
        if (result == IntPtr.Zero)
        {
            string message = err == IntPtr.Zero ? "unknown error" : (Marshal.PtrToStringUTF8(err) ?? "error");
            if (err != IntPtr.Zero) vouch_string_free(err);
            throw new VouchException(message);
        }
        string text = Marshal.PtrToStringUTF8(result) ?? "";
        vouch_string_free(result);
        return text;
    }
}

/// <summary>
/// What a guard needs from a job counter: <see cref="MemoryJobStore"/> for one
/// process, <see cref="FileJobStore"/> for every guard on this computer.
/// Everything goes in and out as JSON text.
/// </summary>
public interface IJobStore
{
    /// <summary>The id a card's <c>countedAt.store</c> names.</summary>
    string StoreId { get; }

    /// <summary>
    /// Take what one limited or ask-first call needs, in one step. An owner's
    /// approval counts only when it checks out at <paramref name="now"/>.
    /// </summary>
    /// <param name="checkJson">The core's job step for the call (<c>job.check</c>).</param>
    /// <param name="argumentsJson">The call's arguments, a JSON object, or null for none.</param>
    /// <param name="now">A protocol time (<c>YYYY-MM-DDTHH:MM:SSZ</c>), or null for the clock.</param>
    /// <returns>The answer, <c>{"answer", "full"?, "request"?, "usedApproval"?}</c>.</returns>
    string Take(string checkJson, string? argumentsJson, string? now = null);

    /// <summary>For a free call: allowed, or stopped.</summary>
    /// <param name="checkJson">The core's job step for the call.</param>
    string Free(string checkJson);

    /// <summary>
    /// Stop every card counted here, free lines too. With <paramref name="stopJson"/>, the
    /// owner's signed stop file, the store stops only when it checks out against
    /// <paramref name="cardJson"/> at <paramref name="now"/> and the card is counted here:
    /// how a stop reaches a device that counts on its own.
    /// </summary>
    /// <exception cref="VouchException">The stop does not check out. Nothing is stopped then.</exception>
    void Stop(string? stopJson = null, string? cardJson = null, string? now = null);

    /// <summary>The counts, the requests and the family: <c>{"storeId", "stopped", "lines", "requests", "members"}</c>.</summary>
    string Read();

    /// <summary>Keep the owner's approval of request <paramref name="n"/>, once the core has checked it.</summary>
    /// <param name="n">The request's number, from 1.</param>
    /// <param name="approvalJson">The owner's signed yes.</param>
    /// <param name="cardJson">The card the request is under.</param>
    /// <param name="now">A protocol time, or null for the clock.</param>
    /// <exception cref="VouchException">The yes does not check out, or the request is used or approved already.</exception>
    void Approve(long n, string approvalJson, string cardJson, string? now = null);
}

/// <summary>
/// The job counter in this process. Each call is one locked step around the
/// core's <c>job.takeStep</c>, which makes every decision (the counts, which
/// request a call waits on, and whether an owner's approval still checks out),
/// so it decides exactly as every other language's counter does. This class only
/// keeps what the core says to keep. One store can be used from every thread.
/// </summary>
/// <example>
/// <code>
/// var store = new MemoryJobStore();
/// var guard = new Guard(policy, new GuardOptions { JobStore = store });
/// </code>
/// </example>
public sealed class MemoryJobStore : IJobStore
{
    private sealed class Line
    {
        internal JsonNode N = 0;
        internal JsonNode Total = 0;
        internal readonly HashSet<string> Values = new(StringComparer.Ordinal);
    }

    private readonly object _lock = new();
    private readonly Dictionary<string, Line> _lines = new(StringComparer.Ordinal);
    private readonly HashSet<string> _creds = new(StringComparer.Ordinal);
    private readonly List<JsonObject> _requests = new();
    private readonly Dictionary<string, int> _calls = new(StringComparer.Ordinal);
    private readonly Dictionary<string, JsonObject> _approvals = new(StringComparer.Ordinal);
    private readonly HashSet<string> _used = new(StringComparer.Ordinal);
    private readonly Dictionary<string, JsonObject> _members = new(StringComparer.Ordinal);
    private bool _stopped;
    // The cards a signed stop ended here, by card digest.
    private readonly SortedSet<string> _stoppedCards = new(StringComparer.Ordinal);
    private readonly string _boot;

    /// <summary>A store with this id, or with a new one.</summary>
    /// <remarks>
    /// A store in memory forgets everything when the process ends (its counts, its stops
    /// and the yeses it used), so each start gets its own boot text, and it goes into the
    /// id of every request filed at a device on its own: a yes signed before a restart
    /// names an id that no longer exists, and is no yes. Apply the owner's stop files again
    /// when the process starts.
    /// </remarks>
    /// <param name="storeId">The id a card's <c>countedAt.store</c> names, or null for a new one.</param>
    /// <param name="boot">This start's own text, or null for a new random one. Give "" only when what the store holds is kept across restarts some other way.</param>
    public MemoryJobStore(string? storeId = null, string? boot = null)
    {
        StoreId = storeId ?? LimitRules.Text(Job.NewIds()["storeId"]);
        _boot = boot ?? LimitRules.Text(Job.NewIds()["cardId"]);
    }

    /// <summary>Whether calls under the card of this check (or request) may not run here.</summary>
    private bool StoppedFor(JsonObject check)
        => _stopped || (LimitRules.TextIfAny(check["cardDigest"]) is string digest && _stoppedCards.Contains(digest));

    /// <inheritdoc/>
    public string StoreId { get; }

    /// <summary>The store a check is counted at: a device's own store, else the card's hub.</summary>
    private bool CountedHere(JsonObject check)
        => LimitRules.TextIfAny(check["countStore"] ?? check["cardStore"]) == StoreId;

    private static string Answer(string answer) => new JsonObject { ["answer"] = answer }.ToJsonString();

    /// <summary>A member as the text it is, or as its JSON when it is something else.</summary>
    private static string Key(JsonNode? node)
        => node is JsonValue v && v.TryGetValue(out string? text) ? text : node?.ToJsonString() ?? "null";

    /// <summary>The open request kept under a request key, and its approval.</summary>
    private (JsonObject? Request, JsonObject? Approval) Open(string key)
    {
        if (!_calls.TryGetValue(key, out int n)) return (null, null);
        JsonObject request = _requests[n - 1];
        string id = Key(request["requestId"]);
        if (_used.Contains(id)) return (null, null);
        return (request, _approvals.TryGetValue(id, out JsonObject? approval) ? approval : null);
    }

    private void RecordMembers(JsonObject check)
    {
        if (check["family"] is not JsonArray family) return;
        foreach (JsonNode? one in family)
            if (one is JsonObject member && member["did"] is JsonValue did && did.TryGetValue(out string? name) && !_members.ContainsKey(name))
                _members[name] = (JsonObject)member.DeepClone();
    }

    /// <inheritdoc/>
    public string Take(string checkJson, string? argumentsJson, string? now = null)
    {
        JsonObject check = LimitRules.Object(checkJson, "check");
        JsonObject arguments = LimitRules.Object(argumentsJson ?? "{}", "arguments");
        lock (_lock)
        {
            if (!CountedHere(check)) return Answer("wrong_store");
            string key = Key(check["requestKey"]);
            var stored = new JsonObject();
            if (check["takes"] is JsonArray takes)
            {
                foreach (JsonNode? one in takes)
                {
                    JsonObject t = LimitRules.Obj(one);
                    string keyHex = LimitRules.Text(t["keyHex"]);
                    Line line = _lines.TryGetValue(keyHex, out Line? had) ? had : new Line();
                    var entry = new JsonObject { ["n"] = line.N.DeepClone(), ["total"] = line.Total.DeepClone() };
                    if (LimitRules.TextIfAny(t["valueDigest"]) is string digest) entry["valueSeen"] = line.Values.Contains(digest);
                    stored[keyHex] = entry;
                }
            }
            (JsonObject? open, JsonObject? approval) = Open(key);
            JsonObject step = Job.Ask("job.takeStep",
                ("check", check),
                ("arguments", arguments),
                ("stored", stored),
                ("credentialSeen", _creds.Contains(Key(check["credentialKey"]))),
                ("request", open?.DeepClone()),
                ("approval", approval?.DeepClone()),
                ("stopped", StoppedFor(check)),
                ("now", Job.Time(now)));
            string said = LimitRules.Text(step["answer"]);
            var answer = new JsonObject { ["answer"] = said };
            if (step.ContainsKey("full")) answer["full"] = step["full"]?.DeepClone();
            if (said == "allowed")
            {
                if (LimitRules.TextIfAny(step["useApproval"]) is string use)
                {
                    _used.Add(use);
                    _calls.Remove(key);
                    answer["usedApproval"] = use;
                }
                if (step["writes"] is JsonArray writes)
                {
                    foreach (JsonNode? one in writes)
                    {
                        JsonObject write = LimitRules.Obj(one);
                        string keyHex = LimitRules.Text(write["keyHex"]);
                        if (!_lines.TryGetValue(keyHex, out Line? line)) _lines[keyHex] = line = new Line();
                        line.N = write["n"]?.DeepClone() ?? throw LimitRules.NoStep();
                        line.Total = write["total"]?.DeepClone() ?? throw LimitRules.NoStep();
                        if (LimitRules.TextIfAny(write["value"]) is string value) line.Values.Add(value);
                    }
                }
                _creds.Add(Key(check["credentialKey"]));
            }
            else if (step["newRequest"] is JsonObject newRequest)
            {
                int n = _requests.Count + 1;
                var made = (JsonObject)newRequest.DeepClone();
                // At a device on its own the id comes from the request itself.
                string requestId = made["store"] is JsonValue store && store.TryGetValue(out string? _)
                    ? LimitRules.Text(Job.Ask("job.requestId", ("cardDigest", made["cardDigest"]?.DeepClone()),
                        ("store", store.DeepClone()), ("requestKey", key), ("n", (long)n), ("boot", _boot))["requestId"])
                    : LimitRules.Text(Job.NewIds()["cardId"]);
                made["n"] = (long)n;
                made["requestId"] = requestId;
                _requests.Add(made);
                _calls[key] = n;
                answer["request"] = (long)n;
            }
            else if (step["request"] is JsonNode request)
            {
                answer["request"] = request.DeepClone();
            }
            RecordMembers(check);
            return answer.ToJsonString(TrustNative.Writing);
        }
    }

    /// <inheritdoc/>
    public string Free(string checkJson)
    {
        JsonObject check = LimitRules.Object(checkJson, "check");
        lock (_lock)
        {
            if (!CountedHere(check)) return Answer("wrong_store");
            if (StoppedFor(check)) return Answer("stopped");
            RecordMembers(check);
            return Answer("allowed");
        }
    }

    /// <inheritdoc/>
    public void Stop(string? stopJson = null, string? cardJson = null, string? now = null)
    {
        lock (_lock)
        {
            if (stopJson is not null)
            {
                // A signed stop ends the card it was signed for, and no other.
                JsonObject checkedOut = Job.Ask("job.stopVerify",
                    ("stop", LimitRules.Object(stopJson, "stop")),
                    ("card", LimitRules.Object(cardJson ?? "{}", "card")),
                    ("storeId", StoreId),
                    ("now", Job.Time(now)));
                _stoppedCards.Add(LimitRules.TextIfAny(checkedOut["cardDigest"])
                    ?? throw new VouchException("the core named no card for this stop"));
                return;
            }
            _stopped = true;
        }
    }

    /// <inheritdoc/>
    public string Read()
    {
        lock (_lock)
        {
            var lines = new JsonArray();
            foreach (KeyValuePair<string, Line> one in _lines.OrderBy(l => l.Key, StringComparer.Ordinal))
            {
                lines.Add(new JsonObject
                {
                    ["keyHex"] = one.Key,
                    ["n"] = one.Value.N.DeepClone(),
                    ["total"] = one.Value.Total.DeepClone(),
                    ["values"] = (long)one.Value.Values.Count,
                });
            }
            var requests = new JsonArray();
            foreach (JsonObject request in _requests)
            {
                var shown = (JsonObject)request.DeepClone();
                string id = Key(request["requestId"]);
                shown["approved"] = _approvals.ContainsKey(id);
                shown["used"] = _used.Contains(id);
                requests.Add(shown);
            }
            var members = new JsonArray();
            foreach (KeyValuePair<string, JsonObject> one in _members.OrderBy(m => m.Key, StringComparer.Ordinal)) members.Add(one.Value.DeepClone());
            var held = new JsonObject
            {
                ["storeId"] = StoreId,
                ["stopped"] = _stopped,
                ["lines"] = lines,
                ["requests"] = requests,
                ["members"] = members,
            };
            if (_stoppedCards.Count > 0) held["stoppedCards"] = new JsonArray(_stoppedCards.Select(d => (JsonNode?)d).ToArray());
            return held.ToJsonString(TrustNative.Writing);
        }
    }

    /// <inheritdoc/>
    public void Approve(long n, string approvalJson, string cardJson, string? now = null)
    {
        JsonObject approval = LimitRules.Object(approvalJson, "approval");
        JsonObject card = LimitRules.Object(cardJson, "card");
        lock (_lock)
        {
            if (n < 1 || n > _requests.Count) throw new VouchException($"there is no request {n}");
            JsonObject request = _requests[(int)n - 1];
            if (StoppedFor(request)) throw new VouchException("this job was stopped, so nothing can be approved");
            string when = Job.Time(now);
            Job.Ask("approval.verify", ("approval", approval.DeepClone()), ("card", card.DeepClone()), ("request", request.DeepClone()), ("now", when));
            string id = Key(request["requestId"]);
            if (_used.Contains(id)) throw new VouchException($"request {n} was approved and used already");
            if (_approvals.TryGetValue(id, out JsonObject? kept))
            {
                bool stillGood = true;
                try
                {
                    Job.Ask("approval.verify", ("approval", kept.DeepClone()), ("card", card.DeepClone()), ("request", request.DeepClone()), ("now", when));
                }
                catch (VouchException)
                {
                    stillGood = false; // it ran out: the new yes takes its place
                }
                if (stillGood) throw new VouchException($"request {n} is approved already");
            }
            _approvals[id] = approval;
        }
    }
}

/// <summary>
/// The job counter in one folder on this computer, shared by every guard on it
/// (Linux, macOS and Windows). The core does each take in one locked step on the
/// folder, so two guards never count the same slot twice.
/// </summary>
/// <example>
/// <code>
/// var store = new FileJobStore(storeId, "/srv/jobs/" + storeId, create: true);
/// </code>
/// </example>
public sealed class FileJobStore : IJobStore
{
    /// <summary>The file the signed card is kept in, beside its counts.</summary>
    internal const string CardFile = "card.json";

    /// <summary>
    /// The store in a folder: <paramref name="folder"/>, or by default
    /// <c>$VOUCH_DIR/jobs/&lt;storeId&gt;</c> (<c>~/.vouch/jobs/&lt;storeId&gt;</c>).
    /// It is made only when <paramref name="create"/> is true: a store that is not
    /// there refuses every job call.
    /// </summary>
    /// <param name="storeId">The store's id (<c>st_...</c>), as the card's <c>countedAt.store</c>.</param>
    /// <param name="folder">The store's folder, or null for the default one.</param>
    /// <param name="create">Make the store, and its parent folder too, readable by you alone.</param>
    /// <exception cref="VouchException">The store cannot be made.</exception>
    public FileJobStore(string storeId, string? folder = null, bool create = false)
    {
        if (string.IsNullOrEmpty(storeId)) throw new ArgumentException("a job store needs its id, as the card's countedAt.store names it");
        StoreId = storeId;
        Folder = Path.GetFullPath(folder ?? Path.Combine(JobsFolder(), storeId));
        if (create)
        {
            MakeParent(Path.GetDirectoryName(Folder));
            Job.Ask("job.storeOpen", ("folder", Folder), ("storeId", storeId), ("create", true));
        }
    }

    /// <inheritdoc/>
    public string StoreId { get; }

    /// <summary>The store's folder, its whole path.</summary>
    public string Folder { get; }

    /// <inheritdoc/>
    public string Take(string checkJson, string? argumentsJson, string? now = null)
    {
        try
        {
            return Job.Ask("job.storeTake",
                ("folder", Folder),
                ("check", LimitRules.Object(checkJson, "check")),
                ("arguments", LimitRules.Object(argumentsJson ?? "{}", "arguments")),
                ("now", Job.Time(now))).ToJsonString(TrustNative.Writing);
        }
        catch (Exception e)
        {
            return Unavailable(e);
        }
    }

    /// <inheritdoc/>
    public string Free(string checkJson)
    {
        try
        {
            return Job.Ask("job.storeFree", ("folder", Folder), ("check", LimitRules.Object(checkJson, "check"))).ToJsonString(TrustNative.Writing);
        }
        catch (Exception e)
        {
            return Unavailable(e);
        }
    }

    /// <inheritdoc/>
    public void Stop(string? stopJson = null, string? cardJson = null, string? now = null)
    {
        var request = new JsonObject { ["fn"] = "job.storeStop", ["folder"] = Folder, ["storeId"] = StoreId };
        if (stopJson is not null)
        {
            request["stop"] = LimitRules.Object(stopJson, "stop");
            request["card"] = LimitRules.Object(cardJson ?? "{}", "card");
            request["now"] = Job.Time(now);
        }
        Job.Ask(request);
    }

    /// <inheritdoc/>
    public string Read() => Job.Ask("job.storeRead", ("folder", Folder), ("storeId", StoreId)).ToJsonString(TrustNative.Writing);

    /// <inheritdoc/>
    public void Approve(long n, string approvalJson, string cardJson, string? now = null)
        => Job.Ask("job.storeApprove",
            ("folder", Folder),
            ("storeId", StoreId),
            ("n", n),
            ("approval", LimitRules.Object(approvalJson, "approval")),
            ("card", LimitRules.Object(cardJson, "card")),
            ("now", Job.Time(now)));

    /// <summary>Keep the signed card beside its counts, for <c>vouch job</c> to show.</summary>
    internal void KeepCard(string cardJson)
    {
        try
        {
            File.WriteAllText(Path.Combine(Folder, CardFile), cardJson, GuardNative.Utf8);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new VouchException("the card could not be kept beside its counts: " + e.Message);
        }
    }

    private static string Unavailable(Exception e)
    {
        string why = e is VouchException or ArgumentException ? e.Message : e.GetType().Name;
        return new JsonObject { ["answer"] = "unavailable", ["why"] = why }.ToJsonString(TrustNative.Writing);
    }

    /// <summary>Where job counters live: <c>$VOUCH_DIR/jobs</c>, else <c>~/.vouch/jobs</c>, read each time.</summary>
    internal static string JobsFolder()
    {
        string root = (Environment.GetEnvironmentVariable("VOUCH_DIR") ?? "").Trim();
        if (root.Length == 0) root = "~/.vouch";
        if (root == "~" || root.StartsWith("~/", StringComparison.Ordinal) || root.StartsWith("~\\", StringComparison.Ordinal))
        {
            string? home = Environment.GetEnvironmentVariable("HOME");
            if (string.IsNullOrEmpty(home)) home = Environment.GetEnvironmentVariable("USERPROFILE");
            if (string.IsNullOrEmpty(home)) home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            root = home + root[1..];
        }
        return Path.GetFullPath(Path.Combine(root, "jobs"));
    }

    private static void MakeParent(string? parent)
    {
        if (parent is null || Directory.Exists(parent)) return;
        try
        {
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(parent);
            else Directory.CreateDirectory(parent, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new VouchException("the folder for job counters could not be made: " + e.Message);
        }
    }
}

/// <summary>
/// What <see cref="AgentIdentity.JobCard"/> needs: who the card is for, the agent's
/// tools, the guard's target, and who says yes. The rest can be left out.
/// </summary>
public sealed class JobCardOptions
{
    /// <summary>
    /// The line of the agent the card is for (<see cref="AgentIdentity.AgentLine"/>). The card then
    /// names its ML-DSA key, so no guard has to pin it. A DID alone works too: a guard must then
    /// have that key.
    /// </summary>
    public string? To { get; init; }

    /// <summary>
    /// The agent's tools, as a JSON list such as
    /// <c>[{"name": "crm_lookup", "label": "Look up a customer", "arguments": ["customer_id"]}]</c>.
    /// </summary>
    public string? Tools { get; init; }

    /// <summary>The name the guard's policy checks calls against.</summary>
    public string? Target { get; init; }

    /// <summary>
    /// Where the calls are counted. Give the guard the same store. Left out, the
    /// counts go in a new <see cref="FileJobStore"/> under <c>$VOUCH_DIR/jobs</c>
    /// (<c>~/.vouch/jobs</c>), with the signed card kept beside them.
    /// </summary>
    public IJobStore? Store { get; init; }

    /// <summary>
    /// Who says yes: it gets the card's screen (plain text) and its body (JSON text),
    /// shows them, and returns true on yes. Without it nothing is signed.
    /// </summary>
    public Func<string, string, bool>? Approve { get; init; }

    /// <summary>
    /// Your own model, to propose the card's body: it gets the request (JSON text:
    /// prompt, tools, contacts) and returns a body <c>{"title", "endsIn", "lines"}</c>
    /// as JSON text. The core then puts back anything it loosens.
    /// </summary>
    public Func<string, string>? Suggest { get; init; }

    /// <summary>Your contacts, as a JSON list of <c>{"name", "values"}</c>, whose values a card may pin.</summary>
    public string? Contacts { get; init; }

    /// <summary>Seconds the card lasts (60 to 86400), in place of what the prompt says.</summary>
    public int? EndsIn { get; init; }

    /// <summary>The folder file tools stay inside.</summary>
    public string? Workspace { get; init; }

    /// <summary>
    /// Your guard's policy, as JSON text. A draft never goes past it: a tool it does not
    /// allow is left off, a critical tier asks first, and a sensitive tier is at most limited.
    /// </summary>
    public string? Policy { get; init; }

    /// <summary>True only when the owner's key is locked with a passphrase. Otherwise the screen says it is not.</summary>
    public bool KeyLocked { get; init; }
}

public partial class AgentIdentity
{
    /// <summary>
    /// Sign a job card for the agent <see cref="JobCardOptions.To"/>, with this identity
    /// as the owner: one grant for a whole job, which the agent and every helper it
    /// makes work under, with one set of limits counted at the store. For owners who
    /// run a service; from a terminal, <c>vouch job</c> does this.
    /// </summary>
    /// <remarks>
    /// The prompt and the tools become the card with no model (the core's suggester).
    /// With <see cref="JobCardOptions.Suggest"/>, your own model proposes the body
    /// instead, and the core puts it through the same floor. The card's screen goes to
    /// <see cref="JobCardOptions.Approve"/>, and only true signs. Without it nothing is
    /// signed: a library never waits for someone to type. The card is a root grant,
    /// never signed under a grant this identity holds. An identity that keeps an
    /// ML-DSA key names it in the card and signs with both proofs.
    /// </remarks>
    /// <example>
    /// <code>
    /// var store = new MemoryJobStore();
    /// string card = owner.JobCard("Look up 20 customers", new JobCardOptions
    /// {
    ///     To = agent.AgentLine(), Tools = """[{"name":"crm_lookup","arguments":["customer_id"]}]""",
    ///     Target = "acme-dev", Store = store,
    ///     Approve = (screen, body) => { Console.WriteLine(screen); return true; },
    /// });
    /// </code>
    /// </example>
    /// <param name="prompt">The job, in the owner's words.</param>
    /// <param name="options">Who the card is for, the tools, the target and who says yes.</param>
    /// <returns>The signed card, as JSON text.</returns>
    /// <exception cref="VouchException">There is no Approve, the owner said no, or the card is not one the core takes.</exception>
    public string JobCard(string prompt, JobCardOptions options)
    {
        if (options?.Approve is not { } approve)
            throw new VouchException("nobody can say yes to this job card here. Pass approve (a function that shows the card and returns true on yes), or run: vouch job");
        if (options.To is null || options.Target is null)
            throw new VouchException("a job card needs To (the agent's DID) and Target (the guard's target)");
        JsonArray tools = JobList(options.Tools ?? "[]", "tools");
        var request = new JsonObject { ["prompt"] = prompt, ["tools"] = tools };
        if (options.Contacts is not null) request["contacts"] = JobList(options.Contacts, "contacts");
        if (options.Workspace is not null) request["workspace"] = options.Workspace;
        if (options.Policy is not null)
        {
            request["policy"] = options.Policy;
            request["agentDid"] = options.To;
            request["target"] = options.Target;
        }
        JsonObject body;
        if (options.Suggest is null)
        {
            var asked = (JsonObject)request.DeepClone();
            asked["fn"] = "job.suggest";
            body = LimitRules.Obj(Job.Ask(asked)["body"]?.DeepClone());
        }
        else
        {
            JsonObject proposal = LimitRules.Object(options.Suggest(request.ToJsonString(TrustNative.Writing)), "the proposed body");
            var review = new JsonObject { ["fn"] = "job.review", ["proposal"] = proposal };
            foreach (KeyValuePair<string, JsonNode?> member in request) review[member.Key] = member.Value?.DeepClone();
            body = LimitRules.Obj(Job.Ask(review)["body"]?.DeepClone());
        }
        if (options.EndsIn is int endsIn) body["endsIn"] = endsIn;
        var labels = new JsonObject();
        foreach (JsonNode? tool in tools)
        {
            if (tool is JsonObject one && LimitRules.TextIfAny(one["label"]) is { Length: > 0 } label
                && LimitRules.TextIfAny(one["name"]) is string name)
                labels[name] = label;
        }
        string screen = LimitRules.Text(Job.Ask("job.show", ("body", body.DeepClone()), ("agentDid", options.To), ("labels", labels),
            ("fence", "off"), ("keyLocked", options.KeyLocked))["text"]);
        if (!approve(screen, body.ToJsonString(TrustNative.Writing)))
            throw new VouchException("the owner said no, so no job card was signed");
        IJobStore counter = options.Store ?? new FileJobStore(LimitRules.Text(Job.NewIds()["storeId"]), null, create: true);
        string now = Iso(DateTimeOffset.UtcNow);
        var members = new List<(string Name, JsonNode? Value)>
        {
            ("body", body),
            ("cardId", Job.NewIds()["cardId"]?.DeepClone()),
            ("storeId", counter.StoreId),
            ("nowIso", now),
            ("ownerDid", _did),
            ("agentDid", options.To),
            ("target", options.Target),
        };
        // The card names the owner's ML-DSA key, so its yeses and stops need both proofs.
        if (OwnMldsa() is { } own)
            members.Add(("mldsaPublicKey", Multikey.EncodeMldsaPublic(Convert.FromBase64String(own.Public))));
        JsonObject issued = Job.Ask("job.issue", members.ToArray());
        string card = SignCard(issued, now);
        // A folder store keeps its card beside its counts, for vouch job.
        if (counter is FileJobStore folder) folder.KeepCard(card);
        return card;
    }

    /// <summary>
    /// The owner's yes to one request a job counter filed (one of <c>Read()</c>'s
    /// "requests", as JSON), signed by this identity, the card's owner: a VouchApproval
    /// for that one call, for the agent that asked. Hand it to the counter's
    /// <c>Approve</c>. A yes to a request a device filed on its own lasts until the card
    /// ends; any other lasts <paramref name="seconds"/> (null: 300, at most 900).
    /// </summary>
    /// <exception cref="VouchException">This identity is not the card's owner, or its key is held elsewhere.</exception>
    public string SignJobApproval(string cardJson, string requestJson, int? seconds = null)
    {
        var members = new List<(string Name, JsonNode? Value)>
        {
            ("card", LimitRules.Object(cardJson, "card")),
            ("request", LimitRules.Object(requestJson, "request")),
            ("now", Iso(DateTimeOffset.UtcNow)),
            ("seed", OwnerSeedHex()),
        };
        if (seconds is int given) members.Add(("seconds", given));
        if (OwnMldsa() is { } own) members.Add(("mldsaSecretKey", own.Secret));
        return LimitRules.Obj(Job.Ask("approval.build", members.ToArray())["approval"]).ToJsonString(TrustNative.Writing);
    }

    /// <summary>
    /// The owner's signed stop of a card, as this identity: a file every device that
    /// counts the card on its own honours (a counter's <c>Stop</c> with it and the card),
    /// for the card's whole window. It stops that one card.
    /// </summary>
    /// <exception cref="VouchException">This identity is not the card's owner, or its key is held elsewhere.</exception>
    public string SignJobStop(string cardJson)
    {
        var members = new List<(string Name, JsonNode? Value)>
        {
            ("card", LimitRules.Object(cardJson, "card")),
            ("seed", OwnerSeedHex()),
        };
        if (OwnMldsa() is { } own) members.Add(("mldsaSecretKey", own.Secret));
        return LimitRules.Obj(Job.Ask("job.stopBuild", members.ToArray())["stop"]).ToJsonString(TrustNative.Writing);
    }

    // The ML-DSA key pair this identity keeps (base64), or null. With one, the
    // card, the yes and the stop carry two proofs; the core decides by the card.
    private (string Secret, string Public)? OwnMldsa()
        => _backend is null && _extra["mldsaSecretKey"] is JsonNode secret && _extra["mldsaPublicKey"] is JsonNode shown
            ? (secret.GetValue<string>(), shown.GetValue<string>())
            : null;

    /// <summary>True when this identity holds its own Ed25519 key here, so the core can sign with it.</summary>
    internal bool HoldsKey => _backend is null;

    // This identity's Ed25519 seed as hex, for the core to sign the owner's yes or stop, or a guard's report.
    internal string OwnerSeedHex()
    {
        if (_backend is not null)
            throw new VouchException($"the key of {_did} is held elsewhere, so this identity cannot sign the owner's yes or stop here");
        return Convert.ToHexString(Convert.FromBase64String(_seedB64)).ToLowerInvariant();
    }

    // The card, signed as a root grant with this identity's key or the function that holds it.
    private string SignCard(JsonObject issued, string now)
    {
        var request = new JsonObject
        {
            ["issuer"] = _did,
            ["intent"] = issued["intent"]?.DeepClone(),
            ["now"] = now,
            ["validFrom"] = issued["validFrom"]?.DeepClone(),
            ["validSeconds"] = issued["validSeconds"]?.DeepClone(),
        };
        if (_backend is null)
        {
            request["ed25519Seed"] = _seedB64;
            // Only the ML-DSA key is given, so the proofs are Ed25519 then ML-DSA-44.
            if (OwnMldsa() is { } own)
            {
                request["postQuantum"] = true;
                request["mldsaSecretKey"] = own.Secret;
                request["mldsaPublicKey"] = own.Public;
            }
            return Vouch.IssueCredential(request.ToJsonString(TrustNative.Writing));
        }
        request["prepare"] = true;
        JsonObject prepared = LimitRules.Obj(JsonNode.Parse(Vouch.IssueCredential(request.ToJsonString(TrustNative.Writing)),
            documentOptions: new JsonDocumentOptions { MaxDepth = 256 }));
        byte[] signature = SignBytes(Convert.FromBase64String(LimitRules.Text(prepared["signingInput"])));
        JsonObject answer = Rules(new JsonObject
        {
            ["fn"] = "attach",
            ["prepared"] = new JsonObject { ["credential"] = prepared["credential"]?.DeepClone(), ["proof"] = prepared["proof"]?.DeepClone() },
            ["publicKey"] = _publicB64,
            ["signature"] = Convert.ToBase64String(signature),
        });
        return LimitRules.Obj(answer["credential"]).ToJsonString(TrustNative.Writing);
    }

    private static JsonArray JobList(string text, string name)
        => TrustNative.Read(text) switch
        {
            JsonArray list => list,
            null => throw new VouchException(name + " is not valid JSON"),
            _ => throw new VouchException(name + " must be a JSON list"),
        };
}
