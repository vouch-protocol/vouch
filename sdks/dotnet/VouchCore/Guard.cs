using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace VouchProtocol.Core;

/// <summary>
/// One call, as the guard sees it. Fill it in from the request itself, never from
/// the credential.
/// </summary>
/// <param name="Action">The tool or action the credential must name.</param>
/// <param name="Resource">What the call acts on. The credential must name exactly this.</param>
public sealed record Call(string Action, string Resource)
{
    /// <summary>The target the credential must name. Leave it out for the policy's own.</summary>
    public string? Target { get; init; }

    /// <summary>"routine", "sensitive" or "critical". Leave it out for what the rule or the policy says.</summary>
    public string? Tier { get; init; }

    /// <summary>What this call really spends, read from its own arguments. The credential must then state the same amount.</summary>
    public double? Amount { get; init; }

    /// <summary>Whether a yes uses the credential up. False only for a document that is shown many times, such as an agent card.</summary>
    public bool Consume { get; init; } = true;

    /// <summary>The session voucher that came with the call, as JSON.</summary>
    public string? SessionVoucher { get; init; }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("call");
        writer.WriteText("action", Action);
        writer.WriteText("resource", Resource);
        if (Target is not null) writer.WriteText("target", Target);
        if (Tier is not null) writer.WriteText("tier", Tier);
        if (Amount is double amount)
        {
            // JSON has no word for NaN or infinity. Text in this place makes the core refuse the call.
            if (double.IsFinite(amount)) writer.WriteNumber("amount", amount);
            else writer.WriteString("amount", "not a number");
        }
        writer.WriteBoolean("consume", Consume);
        if (SessionVoucher is not null) writer.WriteJson("sessionVoucher", SessionVoucher);
        writer.WriteEndObject();
    }
}

/// <summary>
/// The guard's answer. The call may run only when <see cref="Allowed"/> is true. A
/// refusal says why in fixed words, and <see cref="Help"/> says what to do next.
/// </summary>
public sealed class Decision
{
    private Decision(bool allowed, string? reason)
    {
        Allowed = allowed;
        Reason = reason;
    }

    /// <summary>True when the call may run.</summary>
    public bool Allowed { get; }

    /// <summary>Why the call was refused, in fixed words (see <see cref="GuardReason"/>). Null when it is allowed.</summary>
    public string? Reason { get; }

    /// <summary>More about the reason. It can hold a short part of what the caller sent.</summary>
    public string? Detail { get; private init; }

    /// <summary>What to do next, in one or two plain sentences. Fixed text that never repeats what the caller sent.</summary>
    public string? Help { get; private init; }

    /// <summary>A fixed code for the refusal, for programs.</summary>
    public string? Code { get; private init; }

    /// <summary>More for your own log. Never send it to the caller.</summary>
    public string? Note { get; private init; }

    /// <summary>The DID the credential says it is from. It is proven only when the call is allowed.</summary>
    public string? Issuer { get; private init; }

    /// <summary>The id of the rule that allowed the call.</summary>
    public string? RuleId { get; private init; }

    /// <summary>The consequence tier the call was held to.</summary>
    public string? Tier { get; private init; }

    /// <summary>What the credential says, once it has verified. Its kind is Undefined when there is none.</summary>
    public JsonElement Passport { get; private init; }

    /// <summary>
    /// The arguments that were checked, for a call <see cref="Guard.CheckToolCall"/> allowed.
    /// Run the tool with these. Reading them after a refusal throws.
    /// </summary>
    public JsonElement Arguments { get; private init; }

    /// <summary>One line that is safe in a log.</summary>
    internal string? LogLine { get; private init; }

    /// <summary>Read a decision of the core. This is the only place a yes comes from: the core's own "allowed": true.</summary>
    internal static Decision Read(JsonElement answer, JsonElement arguments = default)
    {
        bool allowed = answer.GetProperty("allowed").GetBoolean();
        string? reason = answer.Text("reason");
        if (!allowed && reason is null) throw new JsonException("a refusal without a reason");
        return new Decision(allowed, reason)
        {
            Detail = answer.Text("detail"),
            Help = answer.Text("help"),
            Code = answer.Text("code"),
            Note = answer.Text("note"),
            Issuer = answer.Text("issuer"),
            RuleId = answer.Text("ruleId"),
            Tier = answer.Text("tier"),
            Passport = answer.TryGetProperty("passport", out JsonElement passport) && passport.ValueKind == JsonValueKind.Object ? passport : default,
            Arguments = allowed ? arguments : default,
            LogLine = answer.Text("log"),
        };
    }

    /// <summary>The refusal for a check that could not be finished.</summary>
    internal static Decision NotFinished(string? action, Exception why)
    {
        const string detail = "signature, issuer binding, or validity window failed";
        string note = GuardNative.OneLine(why is VouchException ? why.Message : why.GetType().Name);
        string? help = null;
        try
        {
            help = Vouch.HelpFor(GuardReason.DidNotVerify, detail);
        }
        catch (Exception)
        {
            // Without the native library there is no help, and still a refusal.
        }
        return new Decision(false, GuardReason.DidNotVerify)
        {
            Detail = detail,
            Help = help,
            Note = note,
            LogLine = $"DENY   -  {GuardNative.OneLine(action)}  -  {GuardReason.DidNotVerify} ({detail}) [{note}]",
        };
    }

    /// <summary>The refusal when the policy requires an entry in the audit trail and it could not be written.</summary>
    internal static Decision AuditNotWritten(Decision was)
    {
        string? help = null;
        try
        {
            help = Vouch.HelpFor(GuardReason.AuditNotWritten, null);
        }
        catch (Exception)
        {
            // Without help it is still a refusal.
        }
        return new Decision(false, GuardReason.AuditNotWritten)
        {
            Help = help,
            Note = "the audit trail could not be written",
            Issuer = was.Issuer,
            Tier = was.Tier,
            LogLine = $"DENY   -  -  -  {GuardReason.AuditNotWritten}",
        };
    }
}

/// <summary>A guarded function did not run, because its call was refused. The message is the reason.</summary>
public sealed class RefusedException : Exception
{
    internal RefusedException(Decision decision) : base(decision.Reason)
    {
        Reason = decision.Reason ?? GuardReason.DidNotVerify;
        Help = decision.Help;
        Code = decision.Code;
    }

    /// <summary>Why the call was refused, in fixed words (see <see cref="GuardReason"/>).</summary>
    public string Reason { get; }

    /// <summary>What to do next, in one or two plain sentences.</summary>
    public string? Help { get; }

    /// <summary>A fixed code for the refusal, for programs.</summary>
    public string? Code { get; }
}

/// <summary>
/// What a <see cref="Guard"/> can be given. Every part is optional. The functions are
/// called from many threads at once. One that throws, or gives null, has no
/// answer, and a call that needs the answer is refused.
/// </summary>
public sealed class GuardOptions
{
    /// <summary>Remembers used credentials. Leave it out for <see cref="MemoryReplayStore.Shared"/>. Several servers need one store that they share.</summary>
    public IReplayStore? ReplayStore { get; init; }

    /// <summary>Gives the DID document of a DID, as JSON text. Use https only, follow no redirect, and limit the time and the size.</summary>
    public Func<string, string?>? FetchDocument { get; init; }

    /// <summary>Gives the log (did.jsonl) of a did:webvh DID, as text, with the same care as <see cref="FetchDocument"/>.</summary>
    public Func<string, string?>? FetchDidLog { get; init; }

    /// <summary>Gives the status list at a web address, as JSON text, with the same care as <see cref="FetchDocument"/>.</summary>
    public Func<string, string?>? FetchStatusList { get; init; }

    /// <summary>
    /// Gives what you know about the authority of a DID, as a JSON object, for a tier
    /// that checks it. It is handed the DID, and the session voucher that came with
    /// the call as JSON, or null when none came. Say who said an epoch:
    /// <c>{"lastSeenEpoch":{"by":{"did:web:authority.example":3}}}</c>. What an
    /// authority on this server's own revoked list said does not count.
    /// </summary>
    public Func<string, string?, string?>? AuthoritySource { get; init; }

    /// <summary>Gives the time of the last heartbeat of a DID, or null when there was none.</summary>
    public Func<string, DateTimeOffset?>? LastPulse { get; init; }

    /// <summary>
    /// Gives the authority epoch of a DID: the DID of each authority, and the highest
    /// epoch it said. An empty answer or null means that nobody said one. A grant
    /// from another epoch is refused.
    /// </summary>
    public Func<string, IReadOnlyDictionary<string, long>?>? Epochs { get; init; }

    /// <summary>The Ed25519 public key (Multikey text) of the escrow that seals intents, for a tier that sets intentSealMaxAge.</summary>
    public string? EscrowKey { get; init; }

    /// <summary>The time now. Leave it out for the computer's clock.</summary>
    public Func<DateTimeOffset>? Clock { get; init; }

    /// <summary>Takes one line for each decision. Leave it out to write them to standard error.</summary>
    public Action<string>? Log { get; init; }

    /// <summary>
    /// Where the guard records each decision (new in 4.5.0): <see cref="Core.Audit.Off"/>,
    /// <see cref="Core.Audit.File"/> or <see cref="Core.Audit.Required"/>. Leave it out for the
    /// policy's <c>"audit"</c>, and without that for <c>vouch-audit.jsonl</c> next to the policy file.
    /// </summary>
    public Audit? Audit { get; init; }

    /// <summary>Takes what the guard says about its audit trail: the level ("info" or "warning") and the text. Leave it out for standard error.</summary>
    internal Action<string, string>? Say { get; init; }
}

/// <summary>
/// Decides whether a call may run: the credential must verify, be from someone the
/// policy trusts, name exactly this call, be allowed by the rules, and not have
/// been used before. Anything that goes wrong is a no. Safe to use from many
/// threads at once.
/// </summary>
/// <example>
/// <code>
/// var gate = new Guard(Policy.Load());   // vouch-policy.json
/// Decision d = gate.Check(credential, new Call("read_customer", "customers/7"));
/// if (!d.Allowed) return d.Help;
/// </code>
/// </example>
public sealed class Guard
{
    /// <summary>The most questions to the core one call may take. The core needs one for each key in a chain of grants.</summary>
    private const int MaxRounds = 64;

    private const string OldLog = "a newer version of a DID log was read meanwhile";
    private const string Ended = "the credential ended while it was checked";

    private readonly CoreRules _core;
    private readonly JsonEncodedText _policy;
    private readonly TimeSpan _fetchBudget;
    private readonly RevokedList? _revoked;
    private readonly IReplayStore _store;
    private readonly string? _escrowKey;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Action<string> _log;
    private readonly SeenVersions _seen;
    private readonly CoreRules? _audit;
    private readonly Recording? _recording;
    private readonly Action<string, string> _say;
    // What this guard can be asked for, by the name the core uses. Each is handed the name of what is asked, and the call's session voucher.
    private readonly Dictionary<string, Func<string, string?, JsonNode?>> _fetch = new(StringComparer.Ordinal);

    /// <summary>A guard for rules written in code.</summary>
    /// <exception cref="PolicyException">These rules cannot protect anything as they are, such as when they trust nobody.</exception>
    public Guard(Rules rules, GuardOptions? options = null)
        : this((rules ?? throw new ArgumentNullException(nameof(rules))).ToPolicy(), options)
    {
    }

    /// <summary>A guard for a policy.</summary>
    /// <exception cref="PolicyException">The policy cannot protect anything as it is, such as when it trusts nobody or has no rules.</exception>
    public Guard(Policy policy, GuardOptions? options = null) : this(policy, options, GuardNative.GuardRules, audit: GuardNative.GuardAudit)
    {
    }

    /// <summary>A guard over these core rules. With no <paramref name="audit"/> it records nothing, as for a core written for a test.</summary>
    internal Guard(Policy policy, GuardOptions? options, CoreRules core, SeenVersions? seen = null, CoreRules? audit = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        options ??= new GuardOptions();
        if (options.ReplayStore is null && policy.SharesReplayStore)
            throw new PolicyException("network.replayStore names a store that servers share, and this package has none built in: "
                + "give the guard yours, new GuardOptions { ReplayStore = ... }");
        _core = core;
        _policy = JsonEncodedText.Encode(policy.Text);
        _fetchBudget = policy.FetchBudget;
        _store = options.ReplayStore ?? MemoryReplayStore.Shared;
        _escrowKey = options.EscrowKey;
        _clock = options.Clock ?? (() => DateTimeOffset.UtcNow);
        _log = options.Log ?? (line => Console.Error.WriteLine(line));
        _seen = seen ?? SeenVersions.Shared;
        foreach (string root in policy.Roots) _seen.KeepRoot(root);
        if (options.FetchDocument is { } document) _fetch["documents"] = (did, _) => Text(document(did));
        if (options.FetchDidLog is { } didLog)
            _fetch["logs"] = (did, _) => Text(didLog(did)) is JsonNode text ? new JsonObject { ["text"] = text, ["seen"] = _seen.Get(did) } : null;
        if (options.FetchStatusList is { } statusList) _fetch["statusLists"] = (url, _) => Text(statusList(url));
        if (options.AuthoritySource is { } authority)
            _fetch["authority"] = (did, voucher) => authority(did, voucher) is string facts ? JsonNode.Parse(facts) : null;
        if (options.LastPulse is { } pulse)
            _fetch["lastPulse"] = (did, _) => new JsonObject { ["at"] = pulse(did) is DateTimeOffset at ? Time(at) : null };
        if (options.Epochs is { } epochs)
            _fetch["epochs"] = (did, _) =>
            {
                var by = new JsonObject();
                foreach ((string who, long epoch) in epochs(did) ?? new Dictionary<string, long>()) by[who] = epoch;
                return new JsonObject { ["by"] = by };
            };

        _revoked = RevokedList.Of(policy, _log);
        string? listed = _revoked?.AtStart();
        List<string> errors = GuardNative.Parse(_core(GuardNative.Request("start", w =>
        {
            w.WriteString("policy", _policy);
            w.WriteText("revokedList", listed);
            w.WriteTexts("can", _fetch.Keys);
        }))).Errors();
        if (errors.Count > 0) throw new PolicyException(errors);
        _say = options.Say ?? ((_, text) => Console.Error.WriteLine(text));
        _audit = audit;
        _recording = audit is null ? null : StartRecording(audit, policy, options.Audit, _say);
    }

    /// <summary>The file this guard records each decision in (new in 4.5.0). Null when recording is off.</summary>
    public string? AuditPath => _recording?.Path;

    /// <summary>
    /// Stop an agent, or one grant, at this server, from its next call on (new in 4.5.0).
    /// The change goes to this server's revoked list, with the same locks as "vouch revoke".
    /// Every guard reads the list again for each call, so it counts in every process.
    /// </summary>
    /// <param name="what">The agent's DID (it stops the agent and everything under it), or a grant's JSON text (it stops that grant and every grant made from it). Text is never a file's name: give a grant's file as a <see cref="System.IO.FileInfo"/>.</param>
    /// <exception cref="PolicyException">The policy was given in code and names no list, what names no agent or grant, or the list cannot be changed. The list is then as it was.</exception>
    public RevokeResult Revoke(string what) => RevokedListCall("revoke", Revoking.WhatText(what));

    /// <summary>Stop one grant, given as its file, from its next call on: <c>guard.Revoke(new FileInfo("grant.json"))</c>.</summary>
    /// <param name="grantFile">The grant's file.</param>
    /// <exception cref="PolicyException">The policy was given in code and names no list, the file holds no grant, or the list cannot be changed.</exception>
    public RevokeResult Revoke(System.IO.FileInfo grantFile) => RevokedListCall("revoke", Revoking.GrantFile(grantFile));

    /// <summary>
    /// Let an agent or a grant in again, from its next call on. Something that is not on
    /// the list is no error: <see cref="RevokeResult.Changed"/> is false.
    /// </summary>
    /// <param name="what">What <see cref="Revoke"/> was given, or the grant's digest that <see cref="Revoked"/> shows.</param>
    /// <exception cref="PolicyException">The policy was given in code and names no list, or the list cannot be changed.</exception>
    public RevokeResult Unrevoke(string what) => RevokedListCall("unrevoke", Revoking.WhatText(what));

    /// <summary>Let a grant in again, given as its file.</summary>
    /// <param name="grantFile">The grant's file.</param>
    /// <exception cref="PolicyException">The policy was given in code and names no list, the file holds no grant, or the list cannot be changed.</exception>
    public RevokeResult Unrevoke(System.IO.FileInfo grantFile) => RevokedListCall("unrevoke", Revoking.GrantFile(grantFile));

    /// <summary>What this server has revoked: one entry for each agent ("did") or grant ("grant"), as "vouch revoke" lists it.</summary>
    /// <exception cref="PolicyException">The policy was given in code and names no list, or the list cannot be read.</exception>
    public IReadOnlyList<IReadOnlyDictionary<string, string>> Revoked()
    {
        (string? policy, string? list) = _revoked?.Place ?? (null, null);
        return Revoking.List(policy, list);
    }

    private RevokeResult RevokedListCall(string fn, Action<Utf8JsonWriter> what)
    {
        (string? policy, string? list) = _revoked?.Place ?? (null, null);
        return Revoking.Change(fn, policy, list, what, "guard.Unrevoke({})", "guard.Revoke({})");
    }

    /// <summary>
    /// Decide one call. It never throws: what goes wrong is a refusal. A yes uses the
    /// credential up, so check a call once, right before it runs.
    /// </summary>
    /// <param name="credential">The credential exactly as it was received, or null when none came.</param>
    /// <param name="call">What is about to run.</param>
    public Decision Check(string? credential, Call call)
        => Answer(call?.Action, () =>
        {
            ArgumentNullException.ThrowIfNull(call);
            return Decide(credential, call.Write, call.SessionVoucher, call.Consume, default);
        }, new JsonObject { ["action"] = call?.Action, ["resource"] = call?.Resource });

    /// <summary>
    /// Decide one MCP <c>tools/call</c>. The credential is read from the call itself.
    /// Run the tool with <see cref="Decision.Arguments"/>, which is what was checked.
    /// </summary>
    /// <param name="paramsJson">The <c>params</c> of the request, as JSON text.</param>
    /// <param name="resource">What the call acts on, as a template over its arguments, such as "customers/{id}". Leave it out and a credential is for exactly these arguments.</param>
    /// <param name="amount">The argument that holds what the call spends, such as "cost".</param>
    /// <param name="inputSchema">The tool's input schema, as JSON text. Its defaults are filled in for arguments the caller left out, and <paramref name="resource"/> and <paramref name="amount"/> can then name only arguments the tool has.</param>
    public Decision CheckToolCall(string paramsJson, string? resource = null, string? amount = null, string? inputSchema = null)
    {
        // The call as the trail shows it: never its arguments.
        var seen = new JsonObject { ["action"] = null, ["logResource"] = null };
        return Answer("tools/call", () =>
        {
            JsonElement read = GuardNative.Parse(_core(GuardNative.Request("toolCall", w =>
            {
                w.WriteJson("params", paramsJson);
                w.WriteText("resource", resource);
                w.WriteText("amount", amount);
                if (inputSchema is not null) w.WriteJson("inputSchema", inputSchema);
            })));
            string? credential = read.GetProperty("credential").GetString();
            JsonElement arguments = read.GetProperty("arguments");
            if (arguments.ValueKind != JsonValueKind.Object) throw new JsonException("the answer has no arguments");
            JsonElement call = read.GetProperty("call");
            seen["action"] = call.Text("action");
            seen["logResource"] = call.Text("logResource");
            return DecideRaw(credential, call.GetRawText(), arguments);
        }, seen);
    }

    /// <summary>Check a call, and run <paramref name="body"/> only on a yes.</summary>
    /// <exception cref="RefusedException">The call was refused, and nothing ran.</exception>
    public T Run<T>(string? credential, Call call, Func<T> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        Demand(Check(credential, call));
        return body();
    }

    /// <summary>Check a call, and run <paramref name="body"/> only on a yes.</summary>
    /// <exception cref="RefusedException">The call was refused, and nothing ran.</exception>
    public void Run(string? credential, Call call, Action body)
    {
        ArgumentNullException.ThrowIfNull(body);
        Demand(Check(credential, call));
        body();
    }

    /// <summary>Check a call on another thread, and run <paramref name="body"/> only on a yes.</summary>
    /// <exception cref="RefusedException">The call was refused, and nothing ran.</exception>
    public async Task<T> RunAsync<T>(string? credential, Call call, Func<Task<T>> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        Demand(await Task.Run(() => Check(credential, call)));
        return await body();
    }

    /// <summary>Check a call on another thread, and run <paramref name="body"/> only on a yes.</summary>
    /// <exception cref="RefusedException">The call was refused, and nothing ran.</exception>
    public async Task RunAsync(string? credential, Call call, Func<Task> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        Demand(await Task.Run(() => Check(credential, call)));
        await body();
    }

    private static void Demand(Decision decision)
    {
        if (!decision.Allowed) throw new RefusedException(decision);
    }

    /// <summary>
    /// Run one check, log it and record it. Whatever fails on the way, the log included, is a refusal.
    /// <paramref name="call"/> is the call as the audit trail shows it, read once the check is done.
    /// </summary>
    internal Decision Answer(string? action, Func<Decision> decide, JsonObject? call = null)
        => Recorded(call ?? new JsonObject { ["action"] = action, ["resource"] = null }, Logged(action, decide));

    private Decision Logged(string? action, Func<Decision> decide)
    {
        Decision decision;
        try
        {
            decision = decide();
        }
        catch (Exception e)
        {
            decision = Decision.NotFinished(action, e);
        }
        try
        {
            _log(decision.LogLine ?? throw new JsonException("a decision without its log line"));
            return decision;
        }
        catch (Exception e)
        {
            return decision.Allowed ? Decision.NotFinished(action, e) : decision;
        }
    }

    /// <summary>
    /// Write the decision to the audit trail, before it goes back. When the policy requires an
    /// entry and it could not be written, the answer is a no. A clock or a writer that fails is
    /// an entry not written.
    /// </summary>
    private Decision Recorded(JsonObject call, Decision decision)
    {
        if (_recording is not { } recording || _audit is null || !(recording.On || recording.Required)) return decision;
        bool written = false;
        try
        {
            JsonElement answer = GuardNative.Parse(_audit(GuardNative.Request("record", w =>
            {
                w.WriteText("path", recording.Path);
                w.WriteString("now", Time(_clock()));
                w.WriteText("policyId", recording.PolicyId);
                w.WritePropertyName("call");
                call.WriteTo(w);
                w.WriteStartObject("decision");
                w.WriteBoolean("allowed", decision.Allowed);
                w.WriteText("reason", decision.Reason);
                w.WriteText("code", decision.Code);
                w.WriteText("issuer", decision.Issuer);
                w.WriteText("ruleId", decision.RuleId);
                w.WritePropertyName("passport");
                if (decision.Passport.ValueKind == JsonValueKind.Object) decision.Passport.WriteTo(w);
                else w.WriteNullValue();
                w.WriteEndObject();
            })));
            written = answer.TryGetProperty("written", out JsonElement done) && done.ValueKind == JsonValueKind.True;
            Say(answer);
        }
        catch (Exception)
        {
            // Not written.
        }
        if (written || !recording.Required) return decision;
        Decision refused = Decision.AuditNotWritten(decision);
        try
        {
            _log(refused.LogLine!);
        }
        catch (Exception)
        {
            // It is a refusal either way.
        }
        return refused;
    }

    /// <summary>Say what the core's answer says about the audit trail, if anything. Saying it never fails a call.</summary>
    private void Say(JsonElement answer)
    {
        if (!answer.TryGetProperty("say", out JsonElement say) || say.ValueKind != JsonValueKind.Object || say.Text("text") is not string text) return;
        try
        {
            _say(say.Text("level") ?? "info", text);
        }
        catch (Exception)
        {
            // A note that cannot be said is no reason to refuse.
        }
    }

    /// <summary>Where this guard records, from the setting in code or the policy. A file named on purpose that cannot be written stops the start.</summary>
    private static Recording? StartRecording(CoreRules core, Policy policy, Audit? audit, Action<string, string> say)
    {
        JsonElement answer;
        try
        {
            answer = GuardNative.Parse(core(GuardNative.Request("start", w =>
            {
                w.WriteText("policy", policy.Text);
                w.WriteText("policyFile", policy.File);
                w.WriteText("folder", System.IO.Directory.GetCurrentDirectory());
                if (audit is null) w.WriteNull("given");
                else audit.Write(w);
            })));
        }
        catch (Exception e) when (e is VouchException or JsonException)
        {
            throw new PolicyException(e.Message);
        }
        if (answer.Text("error") is string error) throw new PolicyException(error);
        if (answer.TryGetProperty("say", out JsonElement said) && said.ValueKind == JsonValueKind.Object && said.Text("text") is string text)
            say(said.Text("level") ?? "info", text);
        if (answer.Text("path") is not string path) return null;
        return new Recording(
            path,
            answer.TryGetProperty("required", out JsonElement required) && required.ValueKind == JsonValueKind.True,
            answer.Text("policyId") ?? "",
            answer.TryGetProperty("ok", out JsonElement ok) && ok.ValueKind == JsonValueKind.True);
    }

    /// <summary>Where a guard records: the file, whether an entry is required, the policy's id, and whether the file could be written at the start.</summary>
    private sealed record Recording(string Path, bool Required, string PolicyId, bool On);

    /// <summary>Decide a call the core has written, handed back to it exactly as it came. Its credential is good for one call.</summary>
    internal Decision DecideRaw(string? credential, string callJson, JsonElement arguments)
    {
        string? voucher = GuardNative.Parse(callJson).TryGetProperty("sessionVoucher", out JsonElement sent) ? sent.GetRawText() : null;
        return Decide(credential, w => w.WriteJson("call", callJson), voucher, true, arguments);
    }

    /// <summary>
    /// Ask the core until it is done. The core keeps the order of the checks. This
    /// only fetches what it asks for, and marks the credential used when it says so.
    /// </summary>
    private Decision Decide(string? credential, Action<Utf8JsonWriter> call, string? voucher, bool consume, JsonElement arguments)
    {
        // Read once, so that the whole call is decided on one reading of it.
        string? listed = _revoked?.ForCall();
        var answers = new JsonObject();
        var spent = Stopwatch.StartNew();
        DateTimeOffset now = DateTimeOffset.MinValue;
        for (int round = 0; round < MaxRounds; round++)
        {
            now = Later(now);
            JsonElement answer = GuardNative.Parse(_core(GuardNative.Request("step", w =>
            {
                w.WriteString("policy", _policy);
                w.WriteText("credential", credential);
                call(w);
                w.WriteString("now", Time(now));
                w.WriteText("revokedList", listed);
                w.WriteTexts("can", _fetch.Keys);
                w.WritePropertyName("answers");
                answers.WriteTo(w);
                if (_escrowKey is not null) w.WriteText("escrowKey", _escrowKey);
            })));
            switch (answer.Text("next"))
            {
                case "fetch":
                    Fetch(answer.GetProperty("fetch"), voucher, answers, spent);
                    break;
                case "mark":
                    if (!KeepSeen(answer)) throw new InvalidOperationException(OldLog);
                    return Mark(answer, now, arguments);
                case "done":
                    bool newest = KeepSeen(answer);
                    Decision decision = Decision.Read(answer.GetProperty("decision"), arguments);
                    if (decision.Allowed && consume) throw new JsonException("a yes that did not go through the replay store");
                    if (decision.Allowed && !newest) throw new InvalidOperationException(OldLog);
                    return decision;
                default:
                    throw new JsonException("an answer this version does not know");
            }
        }
        throw new InvalidOperationException("too many rounds");
    }

    /// <summary>Get what the core asks for. What cannot be had is null, never left out, and the core refuses a call that needs it.</summary>
    private void Fetch(JsonElement wanted, string? voucher, JsonObject answers, Stopwatch spent)
    {
        bool anything = false;
        foreach (JsonProperty kind in wanted.EnumerateObject())
        {
            if (answers[kind.Name] is not JsonObject found) answers[kind.Name] = found = new JsonObject();
            foreach (JsonElement item in kind.Value.EnumerateArray())
            {
                string? name = item.GetString();
                if (name is null || found.ContainsKey(name)) throw new JsonException("a fetch that names nothing new");
                found[name] = null;
                anything = true;
                if (spent.Elapsed > _fetchBudget || !_fetch.TryGetValue(kind.Name, out Func<string, string?, JsonNode?>? fetch)) continue;
                try
                {
                    found[name] = fetch(name, voucher);
                }
                catch (Exception)
                {
                    // No answer: it stays null.
                }
            }
        }
        if (!anything) throw new JsonException("a fetch of nothing");
    }

    /// <summary>
    /// Keep the versions the core read in the DID logs, whatever it decided about the
    /// call. False when another call read a newer version of one of them meanwhile.
    /// </summary>
    private bool KeepSeen(JsonElement answer)
    {
        bool newest = true;
        foreach (JsonProperty did in answer.GetProperty("seen").EnumerateObject()) newest &= _seen.Keep(did.Name, did.Value.GetString()!);
        return newest;
    }

    /// <summary>The time now, or the one read before when the clock went back. So an old time never counts, however long a check takes.</summary>
    private DateTimeOffset Later(DateTimeOffset before)
    {
        DateTimeOffset now = _clock();
        return now > before ? now : before;
    }

    /// <summary>The last step: mark the credential used, and take the decision the core has ready for what the store says.</summary>
    private Decision Mark(JsonElement answer, DateTimeOffset now, JsonElement arguments)
    {
        JsonElement replay = answer.GetProperty("replay");
        string? key = replay.GetProperty("key").GetString();
        // Rounded up, so that the store never forgets too early.
        double ticks = Math.Ceiling(replay.GetProperty("expiresAt").GetDouble() * TimeSpan.TicksPerSecond);
        DateTimeOffset expiresAt = DateTimeOffset.UnixEpoch.AddTicks(checked((long)ticks));
        // All three are read before the store is asked, so an answer that cannot be used uses nothing up.
        Decision first = Decision.Read(answer.GetProperty("ifFirst"), arguments);
        Decision used = Decision.Read(answer.GetProperty("ifUsed"));
        Decision failed = Decision.Read(answer.GetProperty("ifFailed"));
        if (string.IsNullOrEmpty(key) || used.Allowed || failed.Allowed) throw new JsonException("an answer that cannot be used");
        // A store forgets a credential that has ended, so its "first use" counts only
        // while the credential is good: right before it is asked, and when it has answered.
        now = Later(now);
        if (now > expiresAt) throw new InvalidOperationException(Ended);
        bool firstUse;
        try
        {
            firstUse = _store.CheckAndMark(key, expiresAt, now);
        }
        catch (Exception)
        {
            return failed;
        }
        if (!firstUse) return used;
        if (Later(now) > expiresAt) throw new InvalidOperationException(Ended);
        return first;
    }

    private static JsonNode? Text(string? text)
    {
        if (text is null) return null;
        GuardNative.Utf8.GetByteCount(text); // throws for half a character
        return JsonValue.Create(text);
    }

    /// <summary>A time as the protocol writes it, whatever the language of this computer.</summary>
    private static string Time(DateTimeOffset time)
        => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture);
}
