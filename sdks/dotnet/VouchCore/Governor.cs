using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;

namespace VouchProtocol.Core;

/// <summary>What <see cref="Governor.CompileTask"/> is given (new in 5.0.0).</summary>
public sealed class TaskRequest
{
    /// <param name="tools">What your policy compiler returned, a JSON object.</param>
    /// <param name="assignment">What <see cref="InputLevels.Assign"/> said.</param>
    /// <param name="standing">The grant, or grant chain, that the governor holds.</param>
    /// <param name="workerDid">The worker.</param>
    /// <param name="target">The tool server's name.</param>
    public TaskRequest(string tools, string assignment, string standing, string workerDid, string target)
    {
        Tools = tools;
        Assignment = assignment;
        Standing = standing;
        WorkerDid = workerDid;
        Target = target;
    }

    public string Tools { get; }

    public string Assignment { get; }

    public string Standing { get; }

    public string WorkerDid { get; }

    public string Target { get; }

    /// <summary>How long the grants last. Left out: two minutes.</summary>
    public long? ValidSeconds { get; init; }

    /// <summary>The worker's epoch from <see cref="IssuingEpochs"/>.</summary>
    public long? WorkerEpoch { get; init; }

    /// <summary>When. Left out: now.</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>
    /// Sign with both keys, Ed25519 and ML-DSA (true by default, new in 5.1.0). A signer with
    /// no ML-DSA key is refused: <c>vouch init --add-post-quantum-key</c> adds one. False signs
    /// with the Ed25519 key alone.
    /// </summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>A compiled task: the signed grant chain for each tool, where each argument came from, and the hash of the policy.</summary>
public sealed class TaskPlan
{
    internal TaskPlan(IReadOnlyDictionary<string, string> grants, string sources, string policyHash, long validSeconds)
    {
        Grants = grants;
        Sources = sources;
        PolicyHash = policyHash;
        ValidSeconds = validSeconds;
    }

    /// <summary>For each tool, the grant chain to give the worker, as JSON text.</summary>
    public IReadOnlyDictionary<string, string> Grants { get; }

    /// <summary>Where each argument came from, as JSON text.</summary>
    public string Sources { get; }

    public string PolicyHash { get; }

    public long ValidSeconds { get; }
}

/// <summary>What <see cref="Governor.SignGovernedCall"/> can also say.</summary>
public sealed class GovernedCallOptions
{
    /// <summary>
    /// Seals the reason before the call is signed, as a critical tool needs. It is given the agent's DID
    /// and the digest of the reason, and gives back the escrow's receipt as JSON text.
    /// </summary>
    public Func<string, string, string?>? Escrow { get; init; }

    /// <summary>How long the call lasts. Left out: 60 seconds.</summary>
    public long? ValidSeconds { get; init; }

    /// <summary>When. Left out: now.</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>
    /// Sign with both keys, Ed25519 and ML-DSA (true by default, new in 5.1.0). A signer with
    /// no ML-DSA key is refused: <c>vouch init --add-post-quantum-key</c> adds one. False signs
    /// with the Ed25519 key alone.
    /// </summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>A signed call and its Reasoned Action Proof.</summary>
/// <param name="Credential">The credential to send with the call.</param>
/// <param name="ReasonedAction">The signed reason.</param>
public sealed record GovernedCall(string Credential, string ReasonedAction);

/// <summary>The members of one decision record.</summary>
public sealed class NewDecisionRecord
{
    /// <param name="assignment">What <see cref="InputLevels.Assign"/> said.</param>
    /// <param name="requestId">The request.</param>
    /// <param name="governorDid">Who decided.</param>
    /// <param name="verdict"><c>allow</c> or <c>deny</c>.</param>
    public NewDecisionRecord(string assignment, string requestId, string governorDid, string verdict)
    {
        Assignment = assignment;
        RequestId = requestId;
        GovernorDid = governorDid;
        Verdict = verdict;
    }

    public string Assignment { get; }

    public string RequestId { get; }

    public string GovernorDid { get; }

    public string Verdict { get; }

    public IReadOnlyList<string>? Reasons { get; init; }

    /// <summary>The compiled task policy, a JSON object.</summary>
    public string? Tools { get; init; }

    /// <summary><see cref="TaskPlan.Sources"/>.</summary>
    public string? ArgumentSources { get; init; }

    /// <summary><see cref="TaskPlan.Grants"/>. An <c>allow</c> needs them.</summary>
    public IReadOnlyDictionary<string, string>? Grants { get; init; }

    /// <summary>The digest of the governor's model weights.</summary>
    public string? WeightsDigest { get; init; }

    /// <summary>The hash of the governor's configuration.</summary>
    public string? ConfigHash { get; init; }

    /// <summary>The governor's own results, names to numbers.</summary>
    public IReadOnlyDictionary<string, double>? Checks { get; init; }

    /// <summary>When. Left out: now.</summary>
    public DateTimeOffset? Timestamp { get; init; }
}

/// <summary>Whether a signed decision record holds, and if not, why.</summary>
public sealed record DecisionCheck(bool Ok, string? Reason);

/// <summary>
/// The governor of one task (new in 5.0.0). A governor decides what a
/// worker agent may do for one request, and hands it grants that hold only that:
/// these tools, these arguments, this many calls. The pieces, in order:
/// <see cref="InputLevels"/> says which parts of a request may be acted on,
/// <see cref="CompileTask"/> turns the task policy into signed grants, the worker
/// signs each call with <see cref="SignGovernedCall"/>, the tool checks it with
/// <see cref="TaskGrantGuard.Check"/>, and the governor records what it decided
/// with <see cref="BuildDecisionRecord"/>. <see cref="IssuingEpochs"/> ends a
/// worker's tasks at once. Records and credentials are JSON text. Anything that
/// cannot be decided is thrown, which means refuse.
/// </summary>
public static class Governor
{
    private static Policy PolicyFrom(JsonObject request)
        => Policy.FromJson(LimitRules.Json(LimitRules.Ask(request)["policy"]) ?? throw LimitRules.NoStep());

    /// <summary>The policy of the governor's guard for <see cref="InputLevels"/>: the owner is the root, and others speak only under the owner's grant. A credential needs both proofs, Ed25519 and ML-DSA.</summary>
    /// <param name="maxLifetime">Such as <c>"1h"</c>.</param>
    /// <param name="keysJson">Keys pinned by DID, as <c>trust.keys</c>: <c>{did: {"ed25519": ..., "mldsa": ...}}</c>, each a Multikey. A did:key names only its Ed25519 key, so the guard finds a did:key's ML-DSA key here.</param>
    public static Policy InputPolicy(string ownerDid, string governorDid, string? maxLifetime = null, string? keysJson = null)
        => PolicyFrom(LimitRules.Request(("fn", "governor.request"), ("kind", "inputPolicy"), ("owner", ownerDid),
            ("governor", governorDid), ("maxLifetime", maxLifetime), ("keys", Pins(keysJson))));

    /// <summary>The policy of a tool's guard. A credential needs both proofs, Ed25519 and ML-DSA.</summary>
    /// <param name="ownerDid">The owner.</param>
    /// <param name="target">The tool server's name.</param>
    /// <param name="tools">Each tool's tier: <c>routine</c>, <c>sensitive</c> or <c>critical</c>.</param>
    /// <param name="keysJson">Keys pinned by DID, as in <see cref="InputPolicy"/>.</param>
    public static Policy ToolPolicy(string ownerDid, string target, IReadOnlyDictionary<string, string> tools,
        string? keysJson = null)
        => PolicyFrom(LimitRules.Request(("fn", "governor.request"), ("kind", "toolPolicy"), ("owner", ownerDid),
            ("target", target), ("tools", LimitRules.Map(tools)), ("keys", Pins(keysJson))));

    private static JsonObject? Pins(string? keysJson) => LimitRules.MaybeObject(keysJson, "keysJson");

    // A request's content: text, or a JSON object or list.
    private static string Hashed(JsonNode content, string member)
        => LimitRules.Text(LimitRules.Ask(new JsonObject
        {
            ["fn"] = "governor.request",
            ["kind"] = "hash",
            ["content"] = content.DeepClone(),
        })[member]);

    /// <summary>The SHA-256, in hex, of a request's content: text, a JSON object or a JSON list.</summary>
    public static string ContentHash(JsonNode content) => Hashed(content, "sha256");

    /// <summary>The resource that a credential for this content names.</summary>
    public static string InputResource(JsonNode content) => Hashed(content, "resource");

    private static string SignedRequest(string kind, AgentIdentity signer, DateTimeOffset? now, bool postQuantum,
        params (string Name, JsonNode? Value)[] members)
    {
        JsonObject request = LimitRules.Request(members);
        request["fn"] = "governor.request";
        request["kind"] = kind;
        request["did"] = signer.Did;
        request["now"] = LimitRules.Now(now);
        return LimitRules.Json(LimitRules.Attach(signer, LimitRules.Ask(request), postQuantum))!;
    }

    /// <summary>The owner's credential for a request.</summary>
    public static string SignOwnerRequest(AgentIdentity owner, JsonNode content, string governorDid, long validSeconds,
        DateTimeOffset? now = null, bool postQuantum = true)
        => SignedRequest("ownerRequest", owner, now, postQuantum, ("content", content.DeepClone()), ("governor", governorDid),
            ("validSeconds", validSeconds));

    /// <summary>The owner's grant that lets a peer speak to the governor in these scopes.</summary>
    public static string PeerGrant(AgentIdentity owner, string peerDid, IReadOnlyList<string> scopes, string governorDid,
        long validSeconds, DateTimeOffset? now = null, bool postQuantum = true)
        => SignedRequest("peerGrant", owner, now, postQuantum, ("peer", peerDid), ("scopes", LimitRules.Texts(scopes)),
            ("governor", governorDid), ("validSeconds", validSeconds));

    /// <summary>A peer's credential for one message, under its grant, saying what it read.</summary>
    /// <param name="anchors">A JSON array of what the message rests on.</param>
    /// <param name="grant">The grant from <see cref="PeerGrant"/>.</param>
    public static string SignPeerMessage(AgentIdentity peer, JsonNode content, string scope, string governorDid,
        string anchors, string? grant, long validSeconds, DateTimeOffset? now = null, bool postQuantum = true)
        => SignedRequest("peerMessage", peer, now, postQuantum, ("content", content.DeepClone()), ("scope", scope),
            ("governor", governorDid), ("validSeconds", validSeconds), ("grant", grant),
            ("anchors", LimitRules.Array(anchors, "anchors")));

    /// <summary>Check a task policy against the levels of its request, and sign a grant for each tool.</summary>
    public static TaskPlan CompileTask(AgentIdentity governor, TaskRequest task)
    {
        JsonNode standing = LimitRules.Value(task.Standing, "standing");
        JsonObject answer = LimitRules.Ask(LimitRules.Request(
            ("fn", "governor.compile"), ("standing", task.Standing), ("governor", governor.Did), ("worker", task.WorkerDid),
            ("target", task.Target), ("now", LimitRules.Now(task.Now)),
            ("validSeconds", task.ValidSeconds is long valid ? JsonValue.Create(valid) : null),
            ("workerEpoch", task.WorkerEpoch is long epoch ? JsonValue.Create(epoch) : null),
            ("tools", LimitRules.Object(task.Tools, "tools")),
            ("assignment", LimitRules.Object(task.Assignment, "assignment"))));
        var grants = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var grant in LimitRules.Obj(answer["grants"]))
        {
            // The chain the worker signs under: the standing chain, then this grant.
            var chain = new JsonArray();
            foreach (JsonNode? link in standing is JsonArray links ? links.ToArray() : new[] { standing })
                chain.Add(link?.DeepClone());
            chain.Add(LimitRules.Attach(governor, LimitRules.Obj(grant.Value), task.PostQuantum));
            grants[grant.Key] = LimitRules.Json(chain)!;
        }
        return new TaskPlan(grants, LimitRules.Json(answer["sources"])!, LimitRules.Text(answer["policyHash"]),
            LimitRules.Whole(answer["validSeconds"]));
    }

    /// <summary>The worker signs one call under the grant chain issued for the tool.</summary>
    /// <param name="arguments">The JSON text of the tool's arguments.</param>
    /// <param name="anchors">A JSON array of why.</param>
    public static GovernedCall SignGovernedCall(AgentIdentity worker, string grant, string tool, string arguments,
        string target, string anchors, GovernedCallOptions? options = null)
    {
        options ??= new GovernedCallOptions();
        // Refused before anything is sealed with the escrow.
        if (options.PostQuantum) LimitRules.SecondKey(worker);
        JsonObject request = LimitRules.Request(
            ("fn", "governor.prepareCall"), ("grant", grant), ("tool", tool), ("arguments", arguments),
            ("target", target), ("did", worker.Did), ("now", LimitRules.Now(options.Now)),
            ("validSeconds", options.ValidSeconds is long valid ? JsonValue.Create(valid) : null),
            ("sealed", options.Escrow is null ? null : JsonValue.Create(true)),
            ("anchors", LimitRules.Array(anchors, "anchors")));
        JsonObject step = LimitRules.Ask(request);
        if (LimitRules.MaybeText(step["next"]) == "seal")
        {
            if (options.Escrow is null) throw LimitRules.NoStep();
            request["escrowReceipt"] = options.Escrow(LimitRules.Text(step["agentDid"]), LimitRules.Text(step["committedDigest"]))
                ?? throw new VouchException("the escrow did not seal the reason");
            request["signNow"] = LimitRules.Now(options.Now);
            step = LimitRules.Ask(request);
        }
        return new GovernedCall(LimitRules.Json(LimitRules.Attach(worker, step, options.PostQuantum))!,
            LimitRules.Json(LimitRules.Attach(worker, LimitRules.Obj(step["reasonedAction"]), options.PostQuantum))!);
    }

    /// <summary>A publish function for tools this program can call: every tool gets the state, and the answer is the epoch each one holds.</summary>
    public static Func<string, IReadOnlyList<long>> PublishTo(params AuthorityEpochs[] tools)
    {
        if (tools.Length == 0) throw new ArgumentException("PublishTo needs at least one tool");
        AuthorityEpochs[] all = (AuthorityEpochs[])tools.Clone();
        return state =>
        {
            var held = new List<long>();
            Exception? failed = null;
            // Every tool gets it, even when an earlier one did not take it.
            foreach (AuthorityEpochs tool in all)
            {
                try
                {
                    held.Add(tool.Publish(state));
                }
                catch (Exception e)
                {
                    failed = e;
                }
            }
            if (failed is not null) throw new VouchException("a tool did not take the state");
            return held;
        };
    }

    /// <summary>The unsigned record of one decision.</summary>
    public static string BuildDecisionRecord(NewDecisionRecord r)
    {
        JsonObject? grants = null;
        if (r.Grants is not null)
        {
            grants = new JsonObject();
            foreach (var one in r.Grants) grants[one.Key] = LimitRules.Array(one.Value, "grant");
        }
        return LimitRules.Json(LimitRules.Ask(LimitRules.Request(
            ("fn", "governor.record"), ("requestId", r.RequestId), ("governor", r.GovernorDid), ("verdict", r.Verdict),
            ("reasons", r.Reasons is null ? null : LimitRules.Texts(r.Reasons)), ("weightsDigest", r.WeightsDigest),
            ("configHash", r.ConfigHash), ("checks", r.Checks is null ? null : LimitRules.Numbers(r.Checks)),
            ("now", LimitRules.Now(r.Timestamp)), ("assignment", LimitRules.Object(r.Assignment, "assignment")),
            ("tools", LimitRules.MaybeObject(r.Tools, "tools")),
            ("argumentSources", LimitRules.MaybeObject(r.ArgumentSources, "argumentSources")),
            ("grants", grants)))["record"])!;
    }

    /// <summary>The record signed by the governor, with both its keys unless <paramref name="postQuantum"/> is false.</summary>
    /// <exception cref="VouchException">The governor cannot make both signatures.</exception>
    public static string SignDecisionRecord(string record, AgentIdentity governor, bool postQuantum = true)
    {
        JsonObject read = LimitRules.Object(record, "record");
        if (read.ContainsKey("proof")) throw new ArgumentException("the record is signed already");
        if (LimitRules.MaybeText(read["governor"]) != governor.Did)
            throw new ArgumentException("the signer is not the record's governor");
        return LimitRules.Json(LimitRules.SignRecord(governor, read, DateTimeOffset.UtcNow, postQuantum))!;
    }

    /// <summary>Check a signed record.</summary>
    /// <param name="publicKey">The governor's Ed25519 key. Left out: the one a did:key names.</param>
    /// <param name="mldsaPublicKey">The governor's ML-DSA key, a "u" Multikey, from a place you trust (new in 5.1.0).</param>
    /// <param name="requirePostQuantum">False reads a record with one signature, made with 5.0.0 or older (new in 5.1.0).</param>
    public static DecisionCheck VerifyDecisionRecord(string record, string governorDid, string? publicKey = null,
        string? mldsaPublicKey = null, bool requirePostQuantum = true)
    {
        JsonObject answer = LimitRules.Ask(LimitRules.Request(
            ("fn", "governor.verifyRecord"), ("record", record), ("governor", governorDid), ("publicKey", publicKey),
            ("mldsaPublicKey", mldsaPublicKey), ("requirePostQuantum", JsonValue.Create(requirePostQuantum))));
        return new DecisionCheck(LimitRules.Bool(answer["ok"]), LimitRules.MaybeText(answer["reason"]));
    }
}

/// <summary>
/// Says the level of every part of a request (new in 5.0.0): the
/// owner's word, vouched data, or anything else. The guard is built from
/// <see cref="Governor.InputPolicy"/>.
/// </summary>
public sealed class InputLevels
{
    // Each round judges one more part, so this is far past any request.
    private const int MaxRounds = 100_000;

    private const string NotTrusted = "not a trusted input";

    private readonly Guard _guard;
    private readonly string _ownerDid;

    /// <param name="guard">The governor's guard.</param>
    /// <param name="ownerDid">The owner.</param>
    public InputLevels(Guard guard, string ownerDid)
    {
        _guard = guard;
        _ownerDid = ownerDid;
    }

    /// <summary>The governed agent: whatever it signs is level 0.</summary>
    public string? WorkerDid { get; init; }

    /// <summary><c>strict</c> (the default) refuses an unsigned owner request; <c>compatible</c> accepts it and records that it was unsigned.</summary>
    public string? OwnerMode { get; init; }

    /// <summary>The most bytes of vouched data one request may carry.</summary>
    public long? Level1BudgetBytes { get; init; }

    /// <summary>
    /// The assignment of a request, <c>{"spans", "denied", ...}</c>, as JSON text. The request is
    /// <c>{"owner_policy", "owner_signature"?, "peer_inputs"?, "untrusted_inputs"?, "worker_outputs"?}</c>.
    /// </summary>
    public string Assign(string request)
    {
        JsonObject asked = LimitRules.Object(request, "request");
        var results = new JsonArray();
        for (int round = 0; round < MaxRounds; round++)
        {
            JsonObject step = Ask(asked, results, null);
            string? next = LimitRules.MaybeText(step["next"]);
            if (next == "done") return LimitRules.Json(step["assignment"])!;
            if (next != "check") break;
            results.Add(Checked(asked, results, step));
        }
        throw LimitRules.NoStep();
    }

    private JsonObject Ask(JsonObject request, JsonArray results, JsonObject? judge)
        => LimitRules.Ask(LimitRules.Request(
            ("fn", "governor.levels"), ("owner", _ownerDid), ("worker", WorkerDid), ("ownerMode", OwnerMode),
            ("level1BudgetBytes", Level1BudgetBytes is long bytes ? JsonValue.Create(bytes) : null),
            ("results", results.DeepClone()), ("judge", judge), ("request", request.DeepClone())));

    private static JsonNode? Passport(Decision decision)
        => decision.Passport.ValueKind == JsonValueKind.Object ? JsonNode.Parse(decision.Passport.GetRawText()) : null;

    // One envelope, through the guard. The level is judged after every guard
    // check and before the credential is marked used.
    private JsonObject Checked(JsonObject request, JsonArray results, JsonObject step)
    {
        var call = new Call(LimitRules.Text(step["action"]), LimitRules.Text(step["resource"]));
        string? credential = step["credential"] is JsonValue value && value.TryGetValue(out string? text)
            ? text : LimitRules.Json(step["credential"]);
        Decision decision = _guard.CheckHooked(credential, call, default, first =>
        {
            JsonObject judged = Ask(request, results, new JsonObject { ["passport"] = Passport(first) });
            return LimitRules.Allowed(judged) ? null
                : Decision.Refused(NotTrusted, LimitRules.MaybeText(judged["reason"]), null, call.Action, first);
        });
        return new JsonObject
        {
            ["allowed"] = decision.Allowed,
            ["reason"] = decision.Reason,
            ["detail"] = decision.Detail,
            ["issuer"] = decision.Issuer,
            ["passport"] = Passport(decision),
        };
    }
}

/// <summary>
/// The check at the tool, for calls made under task grants (new in
/// 5.0.0). A call refused here uses none of the grant's calls, and one
/// refused before the guard marks its credential used can be sent again.
/// </summary>
public sealed class TaskGrantGuard
{
    private const string NoAnswer = "the core gave no answer";

    private readonly Guard _guard;
    private readonly string _governorDid;
    private readonly Dictionary<string, string> _amounts = new(StringComparer.Ordinal);

    /// <param name="guard">The tool's guard, usually built from <see cref="Governor.ToolPolicy"/>.</param>
    /// <param name="governorDid">The governor whose grants count.</param>
    public TaskGrantGuard(Guard guard, string governorDid)
    {
        _guard = guard;
        _governorDid = governorDid;
    }

    /// <summary>The longest task grant accepted. Left out: one hour.</summary>
    public long? MaxTaskSeconds { get; init; }

    /// <summary>For a tool, the argument that says what it spends, whatever the task grant says.</summary>
    public IReadOnlyDictionary<string, string> Amounts
    {
        init
        {
            foreach (var one in value) _amounts[one.Key] = one.Value;
        }
    }

    /// <summary>
    /// Where to ask for a worker's epoch, such as <c>did => authorityEpochs.Epoch(did)</c>: the epoch,
    /// or null when this tool does not know the worker. It throws when it cannot answer. A call is then
    /// refused unless its grant holds exactly that epoch.
    /// </summary>
    public Func<string, long?>? Epochs { get; init; }

    /// <summary>Decide one call. Run the tool with the arguments of the decision.</summary>
    /// <param name="credential">The worker's credential, as JSON text.</param>
    /// <param name="tool">The tool.</param>
    /// <param name="arguments">The JSON text of the tool's arguments alone.</param>
    /// <param name="livePass">A live pass, as <see cref="Call.LivePass"/> takes it.</param>
    public Decision Check(string? credential, string tool, string arguments, string? livePass = null)
    {
        JsonObject? first = null;
        string? resource = null;
        JsonElement checkedArguments = default;
        try
        {
            first = LimitRules.Ask(new JsonObject { ["fn"] = "governor.task", ["tool"] = tool, ["arguments"] = arguments });
            if (LimitRules.MaybeText(first["next"]) == "call")
            {
                checkedArguments = LimitRules.Element(LimitRules.Object(arguments, "arguments"))!.Value;
                resource = LimitRules.Text(first["resource"]);
            }
        }
        catch (Exception)
        {
            resource = null;
        }
        if (resource is null)
        {
            Decision refusal = first?["answer"] is JsonObject said
                ? Answered(said, tool, null)
                : Decision.Refused(GuardReason.DidNotVerify, null, null, tool, null);
            return _guard.RefuseCall(new Call(tool, ""), refusal);
        }
        // A task grant counts for who signed it, so the guard checks the governor with a key
        // it knows, wherever in the chain it stands.
        var call = new Call(tool, resource) { LivePass = livePass, CallersByName = new[] { _governorDid } };
        // The grant's rule is asked in the guard's last check, and one of its
        // calls is taken in the guard's take, after the credential is marked
        // used and checked again: a call refused at any step takes no call.
        JsonObject? counting = null;
        bool taken = false;
        Decision decision = _guard.CheckHooked(credential, call, checkedArguments,
            verified => Refusal(credential, tool, arguments, verified, out counting),
            verified =>
            {
                if (counting is null) return Unavailable(tool, verified);
                Decision? refusal = Count(counting, tool, verified);
                taken = refusal is null;
                return refusal;
            });
        // Never a yes that did not take one of the grant's calls.
        return decision.Allowed && !taken ? Unavailable(tool, decision) : decision;
    }

    private static Decision Unavailable(string tool, Decision verified)
        => Decision.Refused(GuardReason.DidNotVerify, "a required store is unavailable", NoAnswer, tool, verified);

    // A refusal as the core words it.
    private static Decision Answered(JsonNode? answer, string tool, Decision? verified)
    {
        var a = answer as JsonObject;
        return Decision.Refused(LimitRules.MaybeText(a?["reason"]) ?? GuardReason.DidNotVerify,
            LimitRules.MaybeText(a?["detail"]), LimitRules.MaybeText(a?["note"]), tool, verified);
    }

    // What the task grant says of a call the guard would allow: a refusal, or
    // null and the core's counting step when it may run. The step is counted
    // later, in the guard's take.
    private Decision? Refusal(string? credential, string tool, string arguments, Decision verified, out JsonObject? counting)
    {
        counting = null;
        JsonObject request = LimitRules.Request(
            ("fn", "governor.task"), ("tool", tool), ("arguments", arguments), ("credential", credential),
            ("governor", _governorDid), ("clockSkewSeconds", (long)_guard.ClockSkew.TotalSeconds),
            ("amounts", LimitRules.Map(_amounts)), ("now", LimitRules.Time(_guard.Now())),
            ("maxTaskSeconds", MaxTaskSeconds is long max ? JsonValue.Create(max) : null));
        if (Epochs is not null) request["epochs"] = new JsonObject();
        JsonObject step = LimitRules.Ask(request);
        if (LimitRules.MaybeText(step["next"]) == "epochs" && Epochs is not null)
        {
            var known = (JsonObject)request["epochs"]!;
            foreach (string did in LimitRules.Strings(step["dids"])) known[did] = EpochOf(did);
            step = LimitRules.Ask(request);
        }
        switch (LimitRules.MaybeText(step["next"]))
        {
            case "done":
                return Answered(step["answer"], tool, verified);
            case "mark":
                counting = step;
                return null;
            default:
                return Unavailable(tool, verified);
        }
    }

    // Null: the source does not know the worker. False: the source failed.
    private JsonNode? EpochOf(string did)
    {
        try
        {
            return Epochs!(did) is long epoch ? JsonValue.Create(epoch) : null;
        }
        catch (Exception)
        {
            return JsonValue.Create(false);
        }
    }

    private enum Marked { First, Used, Ended, Failed }

    private Marked Mark(JsonNode? slot)
    {
        try
        {
            JsonObject one = LimitRules.Obj(slot);
            string key = LimitRules.Text(one["key"]);
            DateTimeOffset until = DateTimeOffset.UnixEpoch.AddTicks(
                checked((long)Math.Ceiling(LimitRules.Number(one["expiresAt"]) * TimeSpan.TicksPerSecond)));
            DateTimeOffset now = _guard.Now();
            if (key.Length == 0) return Marked.Failed;
            if (now > until) return Marked.Ended;
            if (!_guard.Store.CheckAndMark(key, until, now)) return Marked.Used;
            return _guard.Now() > until ? Marked.Ended : Marked.First;
        }
        catch (Exception)
        {
            return Marked.Failed;
        }
    }

    // Note the credential, then use one of the grant's calls.
    private Decision? Count(JsonObject step, string tool, Decision verified)
    {
        Decision Said(string name) => Answered(step[name], tool, verified);
        DateTimeOffset ends;
        try
        {
            ends = DateTimeOffset.Parse(LimitRules.Text(step["endsAt"]), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal);
        }
        catch (Exception)
        {
            return Said("ifFailed");
        }
        if (_guard.Now() > ends) return Said("ifEnded");
        switch (Mark(step["counted"]))
        {
            case Marked.Used: return Said("ifReplayed");
            case Marked.Ended: return Said("ifEnded");
            case Marked.Failed: return Said("ifFailed");
        }
        if (step["slots"] is not JsonArray slots) return Said("ifFailed");
        foreach (JsonNode? slot in slots)
        {
            switch (Mark(slot))
            {
                case Marked.First: return _guard.Now() > ends ? Said("ifEnded") : null;
                case Marked.Ended: return Said("ifEnded");
                case Marked.Failed: return Said("ifFailed");
            }
        }
        return Said("ifUsedUp");
    }
}

/// <summary>A worker has no epoch to issue under.</summary>
public sealed class EpochNotConfirmedException : Exception
{
    internal EpochNotConfirmedException(IReadOnlyList<string> reasons) : base(string.Join(", ", reasons)) => Reasons = reasons;

    public IReadOnlyList<string> Reasons { get; }
}

/// <summary>
/// The governor's side of each worker's epoch (new in 5.0.0): stored,
/// published to every tool, and only then used. A cancel succeeds only when the
/// tools confirm the new epoch. Give it a store that outlives the program, so a
/// restart carries on.
/// </summary>
public sealed class IssuingEpochs
{
    // Cancels that could not be stored, for every object in this program: by
    // governor and worker, the number of the latest one.
    private static readonly ConcurrentDictionary<(string, string), long> Unstored = new();
    private static long _cancels;

    // The rule bounds its own rounds; this is far past them.
    private const int MaxRounds = 200;

    private readonly object _lock = new();
    private readonly AgentIdentity _governor;
    private readonly Func<string, IReadOnlyList<long>?> _publish;
    private readonly ILimitStore _store;
    private readonly long? _validSeconds;
    private readonly bool _postQuantum;
    private readonly HashSet<string> _started = new(StringComparer.Ordinal);
    // For each worker, the highest epoch the tools answered this object.
    private readonly Dictionary<string, long> _seen = new(StringComparer.Ordinal);

    /// <param name="governor">The governor, who signs.</param>
    /// <param name="publish">Delivers a signed state (JSON text) to every tool and answers with the epoch each one holds, see <see cref="Governor.PublishTo"/>.</param>
    /// <param name="store">Where the epochs are kept. Left out: the process's memory store.</param>
    /// <param name="validSeconds">How long each published state lasts. Left out: 300 seconds.</param>
    /// <param name="postQuantum">Sign each state with both keys (true by default, new in 5.1.0). A governor with no ML-DSA key is then refused.</param>
    public IssuingEpochs(AgentIdentity governor, Func<string, IReadOnlyList<long>?> publish, ILimitStore? store = null,
        long? validSeconds = null, bool postQuantum = true)
    {
        _governor = governor ?? throw new ArgumentNullException(nameof(governor));
        _publish = publish ?? throw new ArgumentNullException(nameof(publish));
        _store = LimitRules.StoreOrShared(store);
        _validSeconds = validSeconds;
        _postQuantum = postQuantum;
    }

    private bool Unsure(string worker) => Unstored.ContainsKey((_governor.Did, worker));

    // Take away the mark of a cancel that failed before this number was taken.
    private void Through(string worker, long number)
    {
        if (Unstored.TryGetValue((_governor.Did, worker), out long mark) && mark < number)
            Unstored.TryRemove(KeyValuePair.Create((_governor.Did, worker), mark));
    }

    /// <summary>Publish the worker's epoch and give the one to issue under. A second start of one worker is refused: raise its epoch with <see cref="Cancel"/>.</summary>
    /// <exception cref="EpochNotConfirmedException">There is no epoch to issue under.</exception>
    public long Start(string workerDid)
    {
        lock (_lock)
        {
            if (_started.Contains(workerDid))
                throw new InvalidOperationException("this worker was already started; raise its epoch with Cancel");
            bool unsure = Unsure(workerDid);
            if (unsure)
            {
                // Finish the cancel that was not stored, so the epoch it was meant
                // to end is never published as open again.
                try
                {
                    long cancelled = Cancel(workerDid);
                    _started.Add(workerDid);
                    return cancelled;
                }
                catch (EpochNotConfirmedException e) when (e.Reasons.Contains("worker_unknown"))
                {
                    // Nothing to finish.
                }
            }
            long number = Interlocked.Increment(ref _cancels);
            long epoch = EpochOf(Drive("start", workerDid, unsure));
            if (unsure) Through(workerDid, number);
            _started.Add(workerDid);
            return epoch;
        }
    }

    /// <summary>End the worker's tasks, and give its new epoch once every tool has it.</summary>
    /// <exception cref="EpochNotConfirmedException">The tools did not confirm it.</exception>
    public long Cancel(string workerDid)
    {
        lock (_lock)
        {
            long number = Interlocked.Increment(ref _cancels);
            JsonObject? answer = null;
            try
            {
                answer = Drive("cancel", workerDid, Unsure(workerDid));
            }
            finally
            {
                if (answer is null || LimitRules.Yes(answer["unstored"]))
                    Unstored.AddOrUpdate((_governor.Did, workerDid), number, (_, before) => Math.Max(before, number));
            }
            long epoch = EpochOf(answer);
            Through(workerDid, number);
            return epoch;
        }
    }

    /// <summary>The epoch to issue this worker's grants under.</summary>
    /// <exception cref="EpochNotConfirmedException">It has none: never started, or its newest state is not yet everywhere.</exception>
    public long Read(string workerDid)
    {
        lock (_lock) return EpochOf(Drive("read", workerDid, Unsure(workerDid)));
    }

    private static long EpochOf(JsonObject answer)
    {
        JsonNode? epoch = (answer["numbers"] as JsonObject)?["epoch"];
        if (!LimitRules.Allowed(answer) || epoch is null) throw new EpochNotConfirmedException(LimitRules.Reasons(answer));
        return LimitRules.Whole(epoch);
    }

    // The loop of governor.epoch.
    private JsonObject Drive(string op, string worker, bool cancelUnsure)
    {
        JsonNode? state = null;
        JsonNode? published = null;
        JsonObject? stored = null;
        int swaps = 0;
        for (int round = 0; round < MaxRounds; round++)
        {
            JsonObject step = LimitRules.Ask(LimitRules.Request(
                ("fn", "governor.epoch"), ("op", op), ("governor", _governor.Did), ("worker", worker),
                ("cancelUnsure", cancelUnsure),
                ("validSeconds", _validSeconds is long valid ? JsonValue.Create(valid) : null),
                ("now", LimitRules.Now(null)),
                ("seen", _seen.TryGetValue(worker, out long seen) ? JsonValue.Create(seen) : null),
                ("state", state?.DeepClone()), ("published", published?.DeepClone()), ("stored", stored?.DeepClone())));
            if (step["heard"] is JsonNode heard)
            {
                // The rule took the tools' answer: remember the highest epoch.
                long high = LimitRules.Whole(heard);
                _seen[worker] = _seen.TryGetValue(worker, out long before) ? Math.Max(before, high) : high;
            }
            string? next = LimitRules.MaybeText(step["next"]);
            if (next == "done") return LimitRules.Obj(step["answer"]);
            if (next == "read" && stored is null)
            {
                stored = LimitRules.ReadStored(_store, LimitRules.Text(step["key"]));
                if (stored is null) return LimitRules.Obj(step["ifFailed"]);
            }
            else if (next == "publish")
            {
                published = Told(LimitRules.Json(LimitRules.Attach(_governor, step, _postQuantum))!);
                state = step["state"];
                stored = null;
            }
            else if (next == "swap")
            {
                stored = null;
                bool? wrote = LimitRules.Swap(_store, step);
                if (wrote is null) return LimitRules.Obj(step["ifFailed"]);
                if (wrote == false)
                {
                    if (++swaps >= LimitRules.MaxSwaps) return LimitRules.Obj(step["ifBusy"]);
                    LimitRules.StepAside(swaps);
                }
                else if (step["then"] is JsonNode then)
                {
                    state = then;
                    published = null;
                }
                else
                {
                    return LimitRules.Obj(step["ifSwapped"]);
                }
            }
            else
            {
                break;
            }
        }
        throw LimitRules.NoStep();
    }

    // Publish a state. The rule checks what the tools answered and says which
    // epoch to remember (heard).
    private JsonObject Told(string state)
    {
        try
        {
            IReadOnlyList<long>? told = _publish(state);
            if (told is null || told.Count == 0) return new JsonObject { ["told"] = null };
            return new JsonObject { ["told"] = new JsonArray(told.Select(t => (JsonNode?)JsonValue.Create(t)).ToArray()) };
        }
        catch (Exception)
        {
            return new JsonObject { ["failed"] = true };
        }
    }
}
