using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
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

    /// <summary>The live pass that came with the call, as JSON.</summary>
    public string? LivePass { get; init; }

    /// <summary>
    /// The session proof that came with a call under a job card counted at a vitals
    /// service, as JSON. It is made by the session key the job pass names.
    /// </summary>
    public string? SessionProof { get; init; }

    /// <summary>The caller's workload, as your server read it from its mTLS certificate. A guard that cannot check it refuses the call.</summary>
    public string? PeerSpiffeId { get; init; }

    /// <summary>A <c>VouchSpiffeBinding</c> that came with the call, as JSON.</summary>
    public string? SpiffeBinding { get; init; }

    /// <summary>Your server looked which workload calls, whatever it found.</summary>
    public bool PeerRead { get; init; }

    /// <summary>
    /// The client certificate the caller's TLS connection showed, in DER, leaf first. When it is set, or the guard
    /// reads certificates (<see cref="GuardOptions.PeerCertificate"/>), the workload comes from it alone and
    /// <see cref="PeerSpiffeId"/> is ignored.
    /// </summary>
    public IReadOnlyList<byte[]>? PeerCertificate { get; init; }

    /// <summary>
    /// The DIDs your own code gives something to, outside the policy (a role for one DID, say).
    /// The guard checks a call by one of them as it does one by a DID its policy names.
    /// </summary>
    public IReadOnlyCollection<string>? CallersByName { get; init; }

    /// <summary>
    /// The call's arguments, as the text of a JSON object, for a call under a job card:
    /// the card's lines read them, and the counter counts them. Such a call signs
    /// <see cref="Job.CallResource"/> of these arguments, so give that as <see cref="Resource"/>.
    /// </summary>
    public string? Arguments { get; init; }

    /// <summary>The arguments as the job step reads them, or null when none were given.</summary>
    internal JsonObject? JobArguments() => Arguments is null ? null : LimitRules.Object(Arguments, "arguments");

    internal void Write(Utf8JsonWriter writer, string? peer, bool withAmount = true)
    {
        writer.WriteStartObject("call");
        writer.WriteText("action", Action);
        writer.WriteText("resource", Resource);
        if (Target is not null) writer.WriteText("target", Target);
        if (Tier is not null) writer.WriteText("tier", Tier);
        if (withAmount && Amount is double amount)
        {
            // JSON has no word for NaN or infinity. Text in this place makes the core refuse the call.
            if (double.IsFinite(amount)) writer.WriteNumber("amount", amount);
            else writer.WriteString("amount", "not a number");
        }
        writer.WriteBoolean("consume", Consume);
        if (LivePass is not null) writer.WriteJson("livePass", LivePass);
        if (SessionProof is not null) writer.WriteJson("sessionProof", SessionProof);
        if (peer is not null) writer.WriteText("peerSpiffeId", peer);
        if (SpiffeBinding is not null) writer.WriteJson("spiffeBinding", SpiffeBinding);
        if (PeerRead) writer.WriteBoolean("peerRead", true);
        if (CallersByName is { Count: > 0 })
        {
            writer.WriteStartArray("callersByName");
            foreach (string did in CallersByName) writer.WriteStringValue(did);
            writer.WriteEndArray();
        }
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

    /// <summary>
    /// The yes a call under a job card would get, for a rule beside the guard to judge
    /// before the call is marked: who the core knows the caller to be, from one of its refusals.
    /// </summary>
    internal static Decision WouldBeYes(Decision known, JsonElement arguments)
        => new(true, null)
        {
            Issuer = known.Issuer,
            Tier = known.Tier,
            Passport = known.Passport,
            Arguments = arguments,
            LogLine = known.LogLine,
        };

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

    /// <summary>A refusal that a rule beside the guard's worded, with the issuer and passport the guard verified.</summary>
    internal static Decision Refused(string reason, string? detail, string? note, string? action, Decision? verified)
    {
        string? shown = note is null ? null : GuardNative.OneLine(note);
        return new Decision(false, reason)
        {
            Detail = detail,
            Help = Vouch.HelpFor(reason, detail),
            Code = Vouch.CodeFor(reason, detail),
            Note = shown,
            Issuer = verified?.Issuer,
            Passport = verified?.Passport ?? default,
            LogLine = $"DENY   {GuardNative.OneLine(verified?.Issuer)}  {GuardNative.OneLine(action)}  -  {reason}"
                + (detail is null ? "" : $" ({detail})") + (shown is null ? "" : $" [{shown}]"),
        };
    }

    /// <summary>The refusal when the policy requires an entry in the audit trail and it could not be written.</summary>
    internal static Decision AuditNotWritten(Decision? was)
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
            Note = "audit_not_written",
            Issuer = was?.Issuer,
            Tier = was?.Tier,
            LogLine = $"DENY   -  -  -  {GuardReason.AuditNotWritten} [audit_not_written]",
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
    /// that checks it. It is handed the DID, and the live pass that came with
    /// the call as JSON, or null when none came. Say who said an epoch:
    /// <c>{"lastSeenEpoch":{"by":{"did:web:authority.example":3}}}</c>. What an
    /// authority on this server's own revoked list said does not count. A state given
    /// here carries two signatures: name each trusted authority with both keys, or set
    /// <c>requirePostQuantum</c> to false for states made with 5.0.0 or older.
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

    /// <summary>
    /// Whether a DID is on a revocation registry. The guard asks about the signer, and about who gave
    /// and who got each grant. Throwing says that nobody knows, and the call is refused. See
    /// <see cref="Core.RevocationRegistry"/>.
    /// </summary>
    public Func<string, bool>? RevocationRegistry { get; init; }

    /// <summary>Check each grant of a chain against these authority epochs. It takes the place of <see cref="Epochs"/>.</summary>
    public AuthorityEpochs? AuthorityEpochs { get; init; }

    /// <summary>Check which workload calls, against these bindings.</summary>
    public SpiffeBindings? Spiffe { get; init; }

    /// <summary>
    /// Read each caller's workload from its client certificate (<see cref="Call.PeerCertificate"/>).
    /// Then an ID your code passes in never counts. It needs <see cref="Spiffe"/>.
    /// </summary>
    public PeerCertificate? PeerCertificate { get; init; }

    /// <summary>Takes one span for each decision, as JSON <c>{"name", "attributes", "events"}</c>, to put on your tracer. A span never changes a decision.</summary>
    public Action<string>? OnSpan { get; init; }

    /// <summary>The refused issuers a span may name.</summary>
    public IReadOnlyList<string>? SpanPartners { get; init; }

    /// <summary>The time now. Leave it out for the computer's clock.</summary>
    public Func<DateTimeOffset>? Clock { get; init; }

    /// <summary>
    /// Where calls under a job card are counted, such as a <see cref="MemoryJobStore"/>:
    /// give it the same store the card was signed for. Left out, a call under a card
    /// is counted in the <see cref="FileJobStore"/> the card names, in its default
    /// folder, and is refused when that folder is not there.
    /// </summary>
    public IJobStore? JobStore { get; init; }

    /// <summary>
    /// The guard's own key (a did:key it holds), so it can report tries to the vitals service of a job card that
    /// names it in <c>watchedBy</c>. Each call it refuses as outside such a card goes there in the background, never
    /// holding up the answer. Needs a <see cref="VitalsJobStore"/> as <see cref="JobStore"/>.
    /// </summary>
    public AgentIdentity? Identity { get; init; }

    /// <summary>
    /// Takes one line for each decision, every line. Leave it out to write them to standard error, where the
    /// same refusal again (the same caller, action, resource and words) prints in full five times and is then counted:
    /// one line says how many, 10 seconds later and when the program ends.
    /// </summary>
    public Action<string>? Log { get; init; }

    /// <summary>
    /// Where the guard records each decision (new in 5.0.0): <see cref="Core.Audit.Off"/>,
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
public sealed partial class Guard : IDisposable
{
    /// <summary>The most questions to the core one call may take. The core needs one for each key in a chain of grants, and three for a call under a job card.</summary>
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
    /// <summary>Refused lines for the default log, said once each, then counted; null with a Log of your own.</summary>
    internal readonly RepeatedLines? DenyLines;
    private readonly SeenVersions _seen;
    private readonly CoreRules? _audit;
    private readonly Recording? _recording;
    private readonly Action<string, string> _say;
    private readonly SpiffeBindings? _spiffe;
    private readonly PeerCertificate? _peer;
    private readonly Action<string>? _onSpan;
    private readonly string[] _partners;
    private readonly IJobStore? _jobStore;
    private readonly JsonObject _pins;
    // Sends this guard's reports of tries, when it has an identity.
    private readonly TryReporter? _reporter;
    // What this guard can be asked for, by the name the core uses. Each is handed the name of what is asked, and the call's live pass.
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
        // What is read would be of no use, and a call would run whatever workspace it came from.
        if (options.PeerCertificate is not null && options.Spiffe is null)
            throw new PolicyException("PeerCertificate says which workspace a call comes from, and the guard does not check it. "
                + "Say which workspace each agent may call from: "
                + "new GuardOptions { Spiffe = SpiffeBindings.FromFile(\"bindings.json\") }");
        _core = core;
        _policy = JsonEncodedText.Encode(policy.Text);
        _fetchBudget = policy.FetchBudget;
        ClockSkew = policy.ClockSkew;
        _store = options.ReplayStore ?? MemoryReplayStore.Shared;
        _escrowKey = options.EscrowKey;
        _clock = options.Clock ?? (() => DateTimeOffset.UtcNow);
        _log = options.Log ?? (line => Console.Error.WriteLine(line));
        if (options.Log is null) DenyLines = new RepeatedLines(_log);
        _seen = seen ?? SeenVersions.Shared;
        _spiffe = options.Spiffe;
        _peer = options.PeerCertificate;
        _onSpan = options.OnSpan;
        _partners = options.SpanPartners?.ToArray() ?? Array.Empty<string>();
        _jobStore = options.JobStore;
        _pins = (JsonObject)policy.TrustKeys.DeepClone();
        if (options.Identity is { } identity) _reporter = new TryReporter(identity, _jobStore, _log, _clock, policy.SignsBoth, _pins);
        Target = policy.Target;
        foreach (string root in policy.Roots) _seen.KeepRoot(root);
        if (options.FetchDocument is { } document) _fetch["documents"] = (did, _) => Text(document(did));
        if (options.FetchDidLog is { } didLog)
            _fetch["logs"] = (did, _) => Text(didLog(did)) is JsonNode text ? new JsonObject { ["text"] = text, ["seen"] = _seen.Get(did) } : null;
        if (options.FetchStatusList is { } statusList) _fetch["statusLists"] = (url, _) => Text(statusList(url));
        if (options.AuthoritySource is { } authority)
            _fetch["authority"] = (did, livePass) => authority(did, livePass) is string facts ? JsonNode.Parse(facts) : null;
        if (options.LastPulse is { } pulse)
            _fetch["lastPulse"] = (did, _) => new JsonObject { ["at"] = pulse(did) is DateTimeOffset at ? Time(at) : null };
        if (options.RevocationRegistry is { } registry) _fetch["registry"] = (did, _) => JsonValue.Create(registry(did));
        Func<string, IReadOnlyDictionary<string, long>?>? said = options.AuthorityEpochs is { } kept ? kept.Said : options.Epochs;
        if (said is { } epochs)
            _fetch["epochs"] = (did, _) =>
            {
                var by = new JsonObject();
                foreach ((string who, long epoch) in epochs(did) ?? new Dictionary<string, long>()) by[who] = epoch;
                return new JsonObject { ["by"] = by };
            };

        _revoked = RevokedList.Of(policy, _log);
        string? listed = _revoked?.AtStart();
        JsonElement started = GuardNative.Parse(_core(GuardNative.Request("start", w =>
        {
            w.WriteString("policy", _policy);
            w.WriteText("revokedList", listed);
            w.WriteTexts("can", _fetch.Keys);
            if (_spiffe is not null) w.WriteJson("workspace", _spiffe.ToJson());
        })));
        List<string> errors = started.Errors();
        if (errors.Count > 0) throw new PolicyException(errors);
        _say = options.Say ?? ((_, text) => Console.Error.WriteLine(text));
        if (started.TryGetProperty("say", out JsonElement note) && note.ValueKind == JsonValueKind.Object && note.Text("text") is string warning)
            _say("warning", warning);
        _audit = audit;
        _recording = audit is null ? null : StartRecording(audit, policy, options.Audit, _say);
    }

    /// <summary>The file this guard records each decision in (new in 5.0.0). Null when recording is off.</summary>
    public string? AuditPath => _recording?.Path;

    /// <summary>
    /// Stop an agent, or one grant, at this server, from its next call on (new in 5.0.0).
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
    /// Say the counts of refusals not said yet on the default log, now. A guard you drop
    /// without this says them when the program ends.
    /// </summary>
    public void Dispose() => DenyLines?.Dispose();

    /// <summary>
    /// Decide one call. It never throws: what goes wrong is a refusal. A yes uses the
    /// credential up, so check a call once, right before it runs.
    /// </summary>
    /// <param name="credential">The credential exactly as it was received, or null when none came.</param>
    /// <param name="call">What is about to run.</param>
    public Decision Check(string? credential, Call call)
        => Answer("function", call?.Action, call?.Tier, () =>
        {
            ArgumentNullException.ThrowIfNull(call);
            // The certificate is read once, so every round decides on the same workload.
            string? peer = PeerOf(call);
            return Decide(Input(credential, w => call.Write(w, peer)), call.LivePass, call.Consume, default, job: call.JobArguments(),
                signed: new(credential, call.LivePass, call.SessionProof));
        }, Plain(call));

    /// <summary>
    /// Decide one call signed with <see cref="AgentIdentity.SignCall"/>: <c>{"action", "arguments",
    /// "credential"}</c> as JSON text. The same decision as <see cref="Check"/>. Run the tool with
    /// exactly the request's <c>arguments</c>: they are the ones the credential signed (their hash
    /// is its resource), and the guard checks them against the job card. Never throws.
    /// </summary>
    /// <param name="request">The signed call, exactly as it was received.</param>
    /// <param name="options">What else came with the call, such as the live pass. The action, resource and arguments come only from the request.</param>
    public Decision CheckCall(string? request, CheckCallOptions? options = null) => CheckCall(request, options, null);

    /// <summary><paramref name="after"/>: the other guards of the same tool that let this very credential through a moment ago.</summary>
    internal Decision CheckCall(string? request, CheckCallOptions? options, IReadOnlyCollection<Guard>? after)
    {
        JsonObject read;
        string? action = null;
        try
        {
            JsonNode? signed = TrustNative.Read(request);
            if (signed is JsonObject asked && asked["action"] is JsonValue named && named.TryGetValue(out string? name)) action = name;
            read = Job.Ask("job.readCall", ("request", signed as JsonObject));
        }
        catch (Exception)
        {
            read = new JsonObject { ["refusal"] = new JsonObject { ["reason"] = GuardReason.NotReadable } };
        }
        if (read["refusal"] is JsonObject refusal)
        {
            string reason = LimitRules.TextIfAny(refusal["reason"]) ?? GuardReason.NotReadable;
            string? detail = LimitRules.TextIfAny(refusal["detail"]);
            return Answer("function", action, options?.Tier, () => Decision.Refused(reason, detail, null, action, null),
                new JsonObject { ["action"] = action, ["resource"] = null });
        }
        Call checkedCall;
        string credential;
        JsonObject jobArguments;
        JsonElement arguments;
        try
        {
            JsonObject call = LimitRules.Obj(read["call"]);
            checkedCall = new Call(LimitRules.Text(call["action"]), LimitRules.Text(call["resource"]))
            {
                Target = options?.Target,
                Tier = options?.Tier,
                Amount = options?.Amount,
                LivePass = options?.LivePass,
                SessionProof = options?.SessionProof,
                PeerSpiffeId = options?.PeerSpiffeId,
                SpiffeBinding = options?.SpiffeBinding,
                PeerRead = options?.PeerRead ?? false,
                PeerCertificate = options?.PeerCertificate,
                CallersByName = options?.CallersByName,
            };
            credential = LimitRules.Obj(read["credential"]).ToJsonString(TrustNative.Writing);
            jobArguments = LimitRules.Obj(call["arguments"]);
            using JsonDocument parsed = JsonDocument.Parse(jobArguments.ToJsonString(TrustNative.Writing), new JsonDocumentOptions { MaxDepth = 256 });
            arguments = parsed.RootElement.Clone();
        }
        catch (Exception e)
        {
            return Answer("function", action, null, () => Decision.NotFinished(action, e),
                new JsonObject { ["action"] = action, ["resource"] = null });
        }
        // As Check, with the arguments the tool runs with on a yes (Decision.Arguments).
        return Answer("function", checkedCall.Action, checkedCall.Tier, () =>
        {
            // The certificate is read once, so every round decides on the same workload.
            string? peer = PeerOf(checkedCall);
            return Decide(Input(credential, w => checkedCall.Write(w, peer)), checkedCall.LivePass, true, arguments, job: jobArguments,
                signed: new(credential, checkedCall.LivePass, checkedCall.SessionProof, after));
        }, Plain(checkedCall));
    }

    /// <summary>
    /// <see cref="Check"/> for a call whose amount only your tool can say. <paramref name="amount"/> is
    /// asked once every other check passed, so a refused call asks for nothing. Null, or a throw,
    /// refuses the call. <see cref="Call.Amount"/> is not used.
    /// </summary>
    public Decision CheckWithAmount(string? credential, Call call, Func<double?> amount)
        => Answer("function", call?.Action, call?.Tier, () =>
        {
            ArgumentNullException.ThrowIfNull(call);
            ArgumentNullException.ThrowIfNull(amount);
            string? peer = PeerOf(call);
            return Decide(Input(credential, w => call.Write(w, peer, withAmount: false)), call.LivePass, call.Consume, default, amount,
                job: call.JobArguments(), signed: new(credential, call.LivePass, call.SessionProof));
        }, Plain(call));

    /// <summary>
    /// The A2A extension of Vouch Protocol. An agent card that declares it holds its credential in the
    /// <c>params</c> of that declaration, and a signed call goes in the <c>metadata</c> of an A2A message
    /// under it.
    /// </summary>
    public const string A2AExtensionUri =
        "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md";

    /// <summary>
    /// Whether the credential of an A2A agent card is good for the card. A card is shown to many, so its
    /// credential is not used up, unless <paramref name="singleUse"/> is true.
    /// </summary>
    /// <param name="card">The card, as the text you received.</param>
    /// <param name="singleUse">The credential counts once, and is held to the shorter lifetime.</param>
    public Decision CheckAgentCard(string card, bool singleUse = false)
        => Answer("a2a", "operate", null, () => Decide(w =>
        {
            w.WriteText("card", card ?? throw new ArgumentNullException(nameof(card)));
            w.WriteBoolean("singleUse", singleUse);
        }, null, singleUse, default), new JsonObject { ["action"] = "operate", ["resource"] = null });

    /// <summary>
    /// Whether a tool call an OpenAI model asked for may run. Run the function with
    /// <see cref="Decision.Arguments"/>, which is what was checked.
    /// </summary>
    /// <param name="toolCall">The tool call, as JSON text.</param>
    /// <param name="credential">The credential that came beside it.</param>
    /// <param name="resource">As in <see cref="CheckToolCall"/>.</param>
    /// <param name="amount">As in <see cref="CheckToolCall"/>.</param>
    public Decision CheckOpenAIToolCall(string toolCall, string? credential, string? resource = null, string? amount = null)
    {
        // The call as the trail shows it: never its arguments.
        JsonObject seen = ToolSeen(default);
        return Answer("openai", null, null, () =>
        {
            JsonElement read = GuardNative.Parse(_core(GuardNative.Request("openaiCall", w =>
            {
                w.WriteText("toolCall", toolCall);
                w.WriteText("resource", resource);
                w.WriteText("amount", amount);
            })));
            JsonElement call = read.GetProperty("call");
            if (call.ValueKind != JsonValueKind.Object) throw new JsonException("the tool call cannot be read");
            Shown(seen, ToolSeen(call));
            JsonElement arguments = read.GetProperty("arguments");
            (string asked, JsonObject? job) = JobCall(credential, call, Arguments(arguments));
            return DecideRaw(credential, asked, arguments, job);
        }, seen);
    }

    /// <summary>The call a Hasura request stands for, decided, recorded, logged and on a span.</summary>
    internal Decision DecideHasura(string? credential, JsonElement call)
    {
        string? action = call.Text("action");
        return Answer("hasura", action, call.Text("tier"), () => DecideRaw(credential, call.GetRawText(), default), Shown(call));
    }

    internal CoreRules Core => _core;

    internal TimeSpan ClockSkew { get; }

    internal DateTimeOffset Now() => _clock();

    internal IReplayStore Store => _store;

    /// <summary>
    /// <see cref="Check"/> with one more rule of this SDK's own, asked when the guard would allow and
    /// before the credential is marked used. It gives the refusal, or null to go on.
    /// <paramref name="take"/>, when given, runs after that: see <see cref="TakeLast"/>.
    /// </summary>
    internal Decision CheckHooked(string? credential, Call call, JsonElement arguments, Func<Decision, Decision?> last,
        Func<Decision, Decision?>? take = null)
        => Answer("function", call.Action, call.Tier, () =>
        {
            // A call under a job card signs the hash of its arguments, under the card's resource.
            JsonObject? job = Arguments(arguments);
            if (job is not null && Job.ResourceOf(Job.ClaimedResource(credential), job) is string resource) call = call with { Resource = resource };
            // The certificate is read once, so every round decides on the same workload.
            string? peer = PeerOf(call);
            return TakeLast(Decide(Input(credential, w => call.Write(w, peer)), call.LivePass, call.Consume, arguments, last: last, job: job,
                signed: new(credential, call.LivePass, call.SessionProof)), take);
        }, Plain(call));

    /// <summary>
    /// What a call uses up, such as one of a task grant's calls, is taken as the very last step of
    /// a call every other check let through: after the mark and every late check. A call refused
    /// earlier takes nothing. <paramref name="take"/> is handed the yes and gives the refusal, or
    /// null to go on. A trail that cannot take the entry refuses first, so it takes nothing.
    /// </summary>
    private Decision TakeLast(Decision decision, Func<Decision, Decision?>? take)
    {
        if (take is null || !decision.Allowed) return decision;
        if (!AuditReady()) return Decision.AuditNotWritten(null);
        if (take(decision) is not { } refusal) return decision;
        return refusal.Allowed ? throw new JsonException("a refusal that allows") : refusal;
    }

    /// <summary>Record and log a refusal made before the guard was asked.</summary>
    internal Decision RefuseCall(Call call, Decision refusal)
        => Answer("function", call.Action, call.Tier, () => refusal, Plain(call));

    /// <summary>The policy's target.</summary>
    internal string? Target { get; }

    private static Action<Utf8JsonWriter> Input(string? credential, Action<Utf8JsonWriter> call) => w =>
    {
        w.WriteText("credential", credential);
        call(w);
    };

    /// <summary>Put the decision on a span, and give it back unchanged.</summary>
    private Decision Spanned(string transport, string? action, string? tier, Decision d)
    {
        if (_onSpan is null) return d;
        try
        {
            _onSpan(_core(GuardNative.Request("span", w =>
            {
                w.WriteString("kind", "guard");
                w.WriteString("transport", transport);
                w.WriteTexts("recordRefusedIssuers", _partners);
                w.WriteStartObject("call");
                w.WriteText("action", action);
                w.WriteText("tier", tier);
                w.WriteEndObject();
                w.WriteStartObject("decision");
                w.WriteBoolean("allowed", d.Allowed);
                w.WriteText("reason", d.Reason);
                w.WriteText("detail", d.Detail);
                w.WriteText("issuer", d.Issuer);
                w.WriteText("ruleId", d.RuleId);
                w.WriteText("tier", d.Tier);
                w.WritePropertyName("passport");
                if (d.Passport.ValueKind == JsonValueKind.Undefined) w.WriteNullValue();
                else d.Passport.WriteTo(w);
                w.WriteEndObject();
            })));
        }
        catch (Exception)
        {
            // A span never changes a decision.
        }
        return d;
    }

    /// <summary>
    /// Decide one MCP <c>tools/call</c>. The credential is read from the call itself.
    /// Run the tool with <see cref="Decision.Arguments"/>, which is what was checked.
    /// </summary>
    /// <param name="paramsJson">The <c>params</c> of the request, as JSON text.</param>
    /// <param name="resource">What the call acts on, as a template over its arguments, such as "customers/{id}". Leave it out and a credential is for exactly these arguments.</param>
    /// <param name="amount">The argument that holds what the call spends, such as "cost".</param>
    /// <param name="inputSchema">The tool's input schema, as JSON text. Its defaults are filled in for arguments the caller left out, and <paramref name="resource"/> and <paramref name="amount"/> can then name only arguments the tool has.</param>
    public Decision CheckToolCall(string paramsJson, string? resource = null, string? amount = null, string? inputSchema = null,
        IReadOnlyList<byte[]>? peerCertificate = null)
    {
        // The call as the trail shows it: never its arguments.
        JsonObject seen = ToolSeen(default);
        return Answer("mcp", null, null, () =>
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
            Shown(seen, ToolSeen(call));
            (string asked, JsonObject? job) = JobCall(credential, call, Arguments(arguments), AsSent(paramsJson));
            return DecideRaw(credential, WithPeer(asked, peerCertificate), arguments, job);
        }, seen, failedAs: "tools/call");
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

    // Whether the workload comes from a certificate, so an ID your code passed in never counts.
    private string? PeerOf(Call call) => _peer is null && call.PeerCertificate is null
        ? call.PeerSpiffeId
        : ReadPeer(call.PeerCertificate);

    private string? ReadPeer(IReadOnlyList<byte[]>? chain) => _peer is not null && chain is not null ? _peer.ReadOrNull(chain, _clock()) : null;

    private string WithPeer(string callJson, IReadOnlyList<byte[]>? chain)
    {
        if (ReadPeer(chain) is not string id) return callJson;
        JsonObject with = JsonNode.Parse(callJson, documentOptions: DeepRead)!.AsObject();
        with["peerSpiffeId"] = id;
        return with.ToJsonString(TrustNative.Writing);
    }

    /// <summary>
    /// What a call with these arguments must name as its resource, so the sending side signs the same text a guard
    /// checks. <paramref name="argumentsJson"/> is the call's arguments as a JSON object; an argument named
    /// "credential" is left out. Without <paramref name="template"/> it is the canonical text of all of them; with
    /// one, such as "reports/{path}", the template filled from them.
    /// </summary>
    /// <exception cref="VouchException">The arguments cannot make a resource.</exception>
    public static string CallResource(string argumentsJson, string? template = null)
    {
        ArgumentNullException.ThrowIfNull(argumentsJson);
        JsonElement answer = GuardNative.Parse(GuardNative.GuardRules(GuardNative.Request("callResource", w =>
        {
            w.WriteText("arguments", argumentsJson);
            w.WriteText("resource", template);
        })));
        return answer.Text("resource") ?? throw new VouchException(answer.Text("problem") ?? "the arguments cannot make a resource");
    }

    private static void Demand(Decision decision)
    {
        if (!decision.Allowed) throw new RefusedException(decision);
    }

    /// <summary>
    /// Every check goes through here: run it, record it in the audit trail, log it as one line and
    /// put it on a span, before the answer goes back. Whatever fails on the way, the log included,
    /// is a refusal. <paramref name="seen"/> is the call as the audit trail shows it, read once the
    /// check is done (never a tool call's arguments). <paramref name="action"/> and
    /// <paramref name="tier"/> are what the span shows, and the action is what the log shows for a
    /// check that could not be finished, unless <paramref name="failedAs"/> says another.
    /// </summary>
    private Decision Answer(string? transport, string? action, string? tier, Func<Decision> decide, JsonObject seen, string? failedAs = null)
    {
        failedAs ??= action;
        Decision decision;
        try
        {
            decision = decide();
        }
        catch (Exception e)
        {
            decision = Decision.NotFinished(failedAs, e);
        }
        // Record first, then log once: a refusal for an entry not written brings its own line, in place of the decision's.
        decision = Recorded(seen, decision);
        try
        {
            string line = decision.LogLine ?? throw new JsonException("a decision without its log line");
            if (DenyLines is not null && !decision.Allowed) DenyLines.Say(line);
            else _log(line);
        }
        catch (Exception e)
        {
            if (decision.Allowed) decision = Decision.NotFinished(failedAs, e);
        }
        return transport is null ? decision : Spanned(transport, action, tier, decision);
    }

    /// <summary>A check of a call the core wrote, recorded and logged with no span, for the shared vectors.</summary>
    internal Decision Answer(string? action, Func<Decision> decide)
        => Answer(null, action, null, decide, new JsonObject { ["action"] = action, ["resource"] = null });

    /// <summary>A plain call as the audit trail shows it: its action and resource.</summary>
    private static JsonObject Plain(Call? call) => new() { ["action"] = call?.Action, ["resource"] = call?.Resource };

    /// <summary>
    /// What the audit trail shows of a call the core read: its action, and the resource a tool call's
    /// template made (logResource, never its arguments) or else the resource.
    /// </summary>
    private static JsonObject Shown(JsonElement call)
    {
        if (call.ValueKind != JsonValueKind.Object) return ToolSeen(default);
        if (call.TryGetProperty("logResource", out _)) return ToolSeen(call);
        return new JsonObject { ["action"] = call.Text("action"), ["resource"] = call.Text("resource") };
    }

    /// <summary>A tool call as the audit trail shows it: its action and logResource only, which is null when no template made the resource. Never its arguments.</summary>
    private static JsonObject ToolSeen(JsonElement call)
    {
        bool read = call.ValueKind == JsonValueKind.Object;
        return new JsonObject { ["action"] = read ? call.Text("action") : null, ["logResource"] = read ? call.Text("logResource") : null };
    }

    /// <summary>Put what was read in the place of what the trail shows.</summary>
    private static void Shown(JsonObject seen, JsonObject read)
    {
        seen["action"] = read["action"]?.DeepClone();
        seen["logResource"] = read["logResource"]?.DeepClone();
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
        return written || !recording.Required ? decision : Decision.AuditNotWritten(decision);
    }

    /// <summary>
    /// Whether the entry the policy requires could be written to the trail now (the core's
    /// "ready"). A trail that is off or not required is ready.
    /// </summary>
    private bool AuditReady()
    {
        if (_recording is not { } recording || !recording.Required) return true;
        if (_audit is null) return false;
        try
        {
            JsonElement answer = GuardNative.Parse(_audit(GuardNative.Request("ready", w => w.WriteText("path", recording.Path))));
            return answer.TryGetProperty("ready", out JsonElement ready) && ready.ValueKind == JsonValueKind.True;
        }
        catch (Exception)
        {
            return false;
        }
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
                // The current folder counts only with no policy file. It is unknown when it was
                // removed, and the core then refuses only where it is needed.
                w.WriteText("folder", CurrentFolder());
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

    /// <summary>The current folder, or null when it cannot be read, such as when it was removed.</summary>
    private static string? CurrentFolder()
    {
        try
        {
            return System.IO.Directory.GetCurrentDirectory();
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Where a guard records: the file, whether an entry is required, the policy's id, and whether the file could be written at the start.</summary>
    private sealed record Recording(string Path, bool Required, string PolicyId, bool On);

    /// <summary>Decide a call the core has written, handed back to it exactly as it came. Its credential is good for one call.</summary>
    internal Decision DecideRaw(string? credential, string callJson, JsonElement arguments, JsonObject? job = null)
    {
        JsonElement call = GuardNative.Parse(callJson);
        string? livePass = call.TryGetProperty("livePass", out JsonElement sent) ? sent.GetRawText() : null;
        bool consume = !call.TryGetProperty("consume", out JsonElement said) || said.ValueKind != JsonValueKind.False;
        string? sessionProof = call.TryGetProperty("sessionProof", out JsonElement proof) ? proof.GetRawText() : null;
        return Decide(Input(credential, w => w.WriteJson("call", callJson)), livePass, consume, arguments, job: job,
            signed: new(credential, livePass, sessionProof));
    }

    /// <summary>Arguments the core read, as an object the job step can be given, or null when they are none.</summary>
    private static JsonObject? Arguments(JsonElement arguments)
        => arguments.ValueKind == JsonValueKind.Object ? JsonNode.Parse(arguments.GetRawText(), documentOptions: DeepRead) as JsonObject : null;

    /// <summary>A tool call's arguments as they were sent, without the credential, or null when they cannot be read.</summary>
    private static JsonObject? AsSent(string paramsJson)
    {
        try
        {
            if (JsonNode.Parse(paramsJson, documentOptions: DeepRead) is JsonObject read && read["arguments"] is JsonObject given)
            {
                var sent = (JsonObject)given.DeepClone();
                sent.Remove("credential");
                return sent;
            }
        }
        catch (JsonException)
        {
            // Not read: there are no arguments as sent.
        }
        return null;
    }

    /// <summary>
    /// The call with a job card's resource, when its credential signed one for exactly
    /// these arguments (as checked, or as sent), and the arguments the job step reads.
    /// Taken only when the hash is of these very arguments; the job step checks the card
    /// id against the card.
    /// </summary>
    private static (string Call, JsonObject? Arguments) JobCall(string? credential, JsonElement call, params JsonObject?[] candidates)
    {
        JsonObject? first = candidates.FirstOrDefault(c => c is not null);
        string callJson = call.GetRawText();
        if (Job.ClaimedResource(credential) is not string claimed || call.ValueKind != JsonValueKind.Object) return (callJson, first);
        foreach (JsonObject? arguments in candidates)
        {
            if (arguments is null || Job.ResourceOf(claimed, arguments) is null) continue;
            var asked = (JsonObject)JsonNode.Parse(callJson, documentOptions: DeepRead)!;
            asked["resource"] = claimed;
            return (asked.ToJsonString(TrustNative.Writing), arguments);
        }
        return (callJson, first);
    }

    private static readonly JsonDocumentOptions DeepRead = new() { MaxDepth = 256 };

    /// <summary>
    /// Ask the core until it is done. The core keeps the order of the checks. This
    /// only fetches what it asks for, and marks the credential used when it says so.
    /// </summary>
    /// <param name="input">Says which call: "credential" and "call", or "card" and "singleUse".</param>
    /// <param name="job">The call's arguments as the job step reads them. Left out, the arguments the core read, or none.</param>
    /// <param name="signed">The signed call as it came, for a job store that counts it elsewhere (<see cref="ISignedCallCounter"/>).</param>
    private Decision Decide(Action<Utf8JsonWriter> input, string? livePass, bool consume, JsonElement arguments, Func<double?>? amount = null,
        Func<Decision, Decision?>? last = null, JsonObject? job = null, SignedCall? signed = null)
    {
        Decision decision = Rounds(input, livePass, consume, arguments, amount, last, job, signed);
        if (decision.Allowed) return decision;
        decision = StoppedInstead(decision, signed);
        if (_reporter is not null && signed?.Credential is string credential)
            _reporter.Note(credential, job ?? Arguments(arguments) ?? new JsonObject(), signed.LivePass, signed.SessionProof, decision.Code);
        return decision;
    }

    /// <summary>How many reports of tries this guard has sent and the vitals service signed that it read. Zero without an identity.</summary>
    public int ReportsSent() => _reporter?.Sent ?? 0;

    /// <summary>
    /// A call refused for a job pass that is gone, or out of date, when the job was stopped or the caller
    /// paused: that is the reason, so the guard says so, the same way every time. The vitals counter's signed
    /// look decides; nothing is counted, and any other answer keeps the refusal as it was.
    /// </summary>
    private Decision StoppedInstead(Decision decision, SignedCall? signed)
    {
        if (decision.Code is not ("job_pass_missing" or "job_pass_stale" or "job_session_proof_missing")) return decision;
        if (signed?.Credential is not string credential || StoreFor(credential) is not ISignedCallCounter counter) return decision;
        try
        {
            string said = counter.LastLook(credential, Job.Time(_clock()));
            if (said is not ("stopped" or "paused")) return decision;
            string asked = new JsonObject { ["check"] = new JsonObject(), ["taken"] = new JsonObject { ["answer"] = said } }.ToJsonString();
            if (JsonNode.Parse(Job.Rule("job.answer", asked)) is not JsonObject answer) return decision;
            string reason = answer["reason"]?.GetValue<string>() ?? decision.Reason ?? "";
            return Decision.Refused(reason, answer["detail"]?.GetValue<string>(), "job pass gone after " + said, null, decision);
        }
        catch (Exception)
        {
            return decision;
        }
    }

    private Decision Rounds(Action<Utf8JsonWriter> input, string? livePass, bool consume, JsonElement arguments, Func<double?>? amount,
        Func<Decision, Decision?>? last, JsonObject? job, SignedCall? signed)
    {
        // What this guard did so far for a call under a job card. The core says each step: mark, take, done.
        JsonObject jobArguments = job ?? Arguments(arguments) ?? new JsonObject();
        string? jobStore = _jobStore?.StoreId;
        bool marked = false;
        JsonObject? taken = null;
        // Whether the last look at a counter elsewhere was taken.
        bool looked = false;
        // Whether the rule beside the guard has run, at a job's mark.
        bool hooked = false;
        // Read once, so that the whole call is decided on one reading of it.
        string? listed = _revoked?.ForCall();
        string? bound = _spiffe?.ToJson();
        string[] can = amount is null ? _fetch.Keys.ToArray() : _fetch.Keys.Append("amount").ToArray();
        var answers = new JsonObject();
        var spent = Stopwatch.StartNew();
        DateTimeOffset now = DateTimeOffset.MinValue;
        for (int round = 0; round < MaxRounds; round++)
        {
            // After the take the answer is given on the take's moment: a credential that ends in
            // between has its slot taken already, so it is not refused for that.
            if (taken is null) now = Later(now);
            JsonElement answer = GuardNative.Parse(_core(GuardNative.Request("step", w =>
            {
                w.WriteString("policy", _policy);
                input(w);
                w.WriteString("now", Time(now));
                w.WriteText("revokedList", listed);
                w.WriteTexts("can", can);
                if (bound is not null) w.WriteJson("workspace", bound);
                w.WritePropertyName("answers");
                answers.WriteTo(w);
                if (_escrowKey is not null) w.WriteText("escrowKey", _escrowKey);
                w.WriteStartObject("job");
                w.WriteText("storeId", jobStore);
                w.WritePropertyName("arguments");
                jobArguments.WriteTo(w);
                if (marked) w.WriteBoolean("marked", true);
                if (taken is not null)
                {
                    w.WritePropertyName("taken");
                    taken.WriteTo(w);
                }
                w.WriteEndObject();
            })));
            switch (answer.Text("next"))
            {
                case "take":
                    if (taken is not null) throw new JsonException("the core asked the job store twice");
                    // The entry the policy requires must be writable before a slot or a yes is taken.
                    if (!AuditReady()) return Decision.AuditNotWritten(null);
                    now = Later(now);
                    taken = TakeJob(answer.GetProperty("take"), jobArguments, now, signed);
                    // Counted a moment ago by another guard of the same tool, in this very store. Without a store
                    // of their own, two guards count in the same folder store.
                    if (LimitRules.TextIfAny(taken["answer"]) == "already_used"
                        && signed?.After?.Any(g => ReferenceEquals(g._jobStore, _jobStore)) == true)
                        taken = new JsonObject { ["answer"] = "allowed" };
                    break;
                case "fetch":
                    Fetch(answer.GetProperty("fetch"), livePass, answers, spent, amount);
                    break;
                case "mark":
                    if (!KeepSeen(answer)) throw new InvalidOperationException(OldLog);
                    // A job's mark: mark, then step again for the count.
                    bool jobMark = answer.Text("then") == "step";
                    if (jobMark != (answer.GetProperty("ifFirst").ValueKind == JsonValueKind.Null) || (jobMark && (marked || taken is not null)))
                        throw new JsonException("a mark this guard does not know");
                    if (!jobMark) return Mark(answer, now, arguments, last);
                    // A rule beside the guard judges the call before it is marked, so a call it refuses
                    // uses no credential, no slot and no yes. The core names the caller in each refusal.
                    if (last is not null)
                    {
                        hooked = true;
                        if (last(Decision.WouldBeYes(Decision.Read(answer.GetProperty("ifUsed")), arguments)) is { } refused)
                            return refused.Allowed ? throw new JsonException("a refusal that allows") : refused;
                    }
                    // A call the trail cannot record is refused before its credential is used up, so it
                    // can be sent again.
                    if (!AuditReady()) return Decision.AuditNotWritten(Decision.Read(answer.GetProperty("ifUsed"), arguments));
                    if (MarkUsed(answer, now, signed?.After?.Any(g => ReferenceEquals(g._store, _store)) == true) is { } notFirst) return notFirst;
                    marked = true;
                    break;
                case "done":
                    if (taken is not null && !looked && StoreFor(signed?.Credential) is ISignedCallCounter counter
                        && answer.GetProperty("decision").GetProperty("allowed").ValueKind == JsonValueKind.True)
                    {
                        // A call counted elsewhere gets a last look there, as the guard's last step. A stop since
                        // the count, or no answer, is given to the core as what the store said, and the core
                        // refuses the call; the slot stays used.
                        looked = true;
                        if (LastLook(counter, signed, now) is JsonObject said)
                        {
                            taken = said;
                            break;
                        }
                    }
                    bool newest = KeepSeen(answer);
                    Decision decision = Decision.Read(answer.GetProperty("decision"), arguments);
                    // A call under a job card went through the replay store before it was counted.
                    if (decision.Allowed && consume && !marked) throw new JsonException("a yes that did not go through the replay store");
                    if (decision.Allowed && !newest) throw new InvalidOperationException(OldLog);
                    // A call that was not marked (one that is not used up) has no mark to judge it at,
                    // so its rule beside the guard runs here, as before.
                    return decision.Allowed && !hooked && last?.Invoke(decision) is { } refusal ? refusal : decision;
                default:
                    throw new JsonException("an answer this version does not know");
            }
        }
        throw new InvalidOperationException("too many rounds");
    }

    // The job store for this call: with the vitals service's ML-DSA key from the
    // policy or from the call's card, when the store was given none.
    private IJobStore? StoreFor(string? credential)
    {
        if (_jobStore is not IVitalsKeyed store || credential is null) return _jobStore;
        try
        {
            return JsonNode.Parse(credential) is JsonObject read
                ? KeyedStore.For(store, _pins, KeyedStore.FirstGrant(read), checkedCard: true)
                : store;
        }
        catch (JsonException)
        {
            return store;
        }
    }

    /// <summary>
    /// Ask the job store what the core said to ask: this guard's store, else the folder
    /// store the card names in the default folder. A store that cannot answer is
    /// unavailable, and the core refuses the call.
    /// </summary>
    private JsonObject TakeJob(JsonElement take, JsonObject arguments, DateTimeOffset now, SignedCall? signed)
    {
        try
        {
            if (StoreFor(signed?.Credential) is ISignedCallCounter counter)
            {
                // A store on another server is handed the signed call, which it checks again before it counts.
                if (signed?.Credential is not string credential) return new JsonObject { ["answer"] = "unavailable" };
                return LimitRules.Object(counter.Count(credential, arguments.ToJsonString(TrustNative.Writing), signed.LivePass,
                    signed.SessionProof, Job.Time(now)), "the store's answer");
            }
            IJobStore store = _jobStore ?? new FileJobStore(take.GetProperty("storeId").GetString()!);
            JsonElement check = take.GetProperty("check");
            if (check.ValueKind != JsonValueKind.Object) throw new JsonException("a take without its check");
            string said = take.Text("store") == "free"
                ? store.Free(check.GetRawText())
                : store.Take(check.GetRawText(), arguments.ToJsonString(TrustNative.Writing), Job.Time(now));
            return LimitRules.Object(said, "the store's answer");
        }
        catch (Exception)
        {
            return new JsonObject { ["answer"] = "unavailable" };
        }
    }

    /// <summary>
    /// What a counter elsewhere says right before the guard allows a call it counted: null when the call
    /// may run, else the store's answer the core refuses it for.
    /// </summary>
    private static JsonObject? LastLook(ISignedCallCounter counter, SignedCall? signed, DateTimeOffset now)
    {
        string said;
        try
        {
            said = signed?.Credential is string credential ? counter.LastLook(credential, Job.Time(now)) : "unavailable";
        }
        catch (Exception)
        {
            said = "unavailable";
        }
        if (said == "allowed") return null;
        if (said is "stopped" or "paused") return new JsonObject { ["answer"] = said };
        return new JsonObject
        {
            ["answer"] = "unavailable",
            ["why"] = "the job counter could not be reached right before the tool was to run, and the call was counted already",
        };
    }

    /// <summary>
    /// A signed call as it came: its credential, live pass and session proof, each as JSON or null, and the other
    /// guards of the same tool that let this very credential through a moment ago.
    /// </summary>
    private sealed record SignedCall(string? Credential, string? LivePass, string? SessionProof, IReadOnlyCollection<Guard>? After = null);

    /// <summary>Get what the core asks for. What cannot be had is null, never left out, and the core refuses a call that needs it.</summary>
    private void Fetch(JsonElement wanted, string? livePass, JsonObject answers, Stopwatch spent, Func<double?>? amount)
    {
        bool anything = false;
        foreach (JsonProperty kind in wanted.EnumerateObject())
        {
            if (amount is not null && kind.Name == "amount")
            {
                if (answers.ContainsKey(kind.Name)) throw new JsonException("a fetch that names nothing new");
                JsonNode? spends = null;
                try
                {
                    if (amount() is double value && double.IsFinite(value)) spends = JsonValue.Create(value);
                }
                catch (Exception)
                {
                    // No answer: it stays null.
                }
                answers[kind.Name] = new JsonObject { ["call"] = spends };
                anything = true;
                continue;
            }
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
                    found[name] = fetch(name, livePass);
                }
                catch (Exception e) when (e.GetBaseException() is SafeFetchException { Unusable: true } && (kind.Name is "documents" or "logs"))
                {
                    // The server answered with no document or log: the core refuses an empty one.
                    found[name] = kind.Name == "logs" ? new JsonObject { ["text"] = "", ["seen"] = _seen.Get(name) } : "";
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
    private Decision Mark(JsonElement answer, DateTimeOffset now, JsonElement arguments, Func<Decision, Decision?>? last)
    {
        // Read before the store is asked, so an answer that cannot be used uses nothing up.
        Decision first = Decision.Read(answer.GetProperty("ifFirst"), arguments);
        if (Decision.Read(answer.GetProperty("ifUsed")).Allowed || Decision.Read(answer.GetProperty("ifFailed")).Allowed)
            throw new JsonException("an answer that cannot be used");
        // A rule of this SDK's own may still refuse, before anything is used up.
        if (first.Allowed && last?.Invoke(first) is { } refusal)
            return refusal.Allowed ? throw new JsonException("a refusal that allows") : refusal;
        return MarkUsed(answer, now) ?? first;
    }

    /// <summary>
    /// Mark the credential used. Null on its first use, else the core's answer for what
    /// the store said. A job's mark has no decision for a first use: the core is asked again.
    /// <paramref name="before"/>: another guard of the same tool marked it in this very store a
    /// moment ago, which is no second use.
    /// </summary>
    private Decision? MarkUsed(JsonElement answer, DateTimeOffset now, bool before = false)
    {
        JsonElement replay = answer.GetProperty("replay");
        string? key = replay.GetProperty("key").GetString();
        // Rounded up, so that the store never forgets too early.
        double ticks = Math.Ceiling(replay.GetProperty("expiresAt").GetDouble() * TimeSpan.TicksPerSecond);
        DateTimeOffset expiresAt = DateTimeOffset.UnixEpoch.AddTicks(checked((long)ticks));
        // Both are read before the store is asked, so an answer that cannot be used uses nothing up.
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
        if (!firstUse && !before) return used;
        if (Later(now) > expiresAt) throw new InvalidOperationException(Ended);
        // A binding may end while the store is asked.
        if (answer.TryGetProperty("bindingUntil", out JsonElement until) && (Later(now) - DateTimeOffset.UnixEpoch).TotalSeconds > until.GetDouble())
        {
            Decision ended = Decision.Read(answer.GetProperty("ifBindingEnded"));
            if (ended.Allowed) throw new JsonException("an answer that cannot be used");
            return ended;
        }
        return null;
    }

    private static JsonNode? Text(string? text)
    {
        if (text is null) return null;
        GuardNative.Utf8.GetByteCount(text); // throws for half a character
        return JsonValue.Create(text);
    }

    /// <summary>A time as the protocol writes it, whatever the language of this computer.</summary>
    internal static string Time(DateTimeOffset time)
        => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture);
}
