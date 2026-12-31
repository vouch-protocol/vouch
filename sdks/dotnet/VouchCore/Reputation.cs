using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>What checking a signed reputation record found (new in 5.0.0).</summary>
public sealed class RecordCheck
{
    internal RecordCheck(JsonObject answer)
    {
        Allowed = LimitRules.Allowed(answer);
        Reasons = LimitRules.Reasons(answer);
        Subject = Allowed ? LimitRules.Json(answer["subject"]) : null;
        Assertions = Allowed ? LimitRules.Json(answer["assertions"]) : null;
    }

    public bool Allowed { get; }

    /// <summary>Why not, as codes; empty when it holds.</summary>
    public IReadOnlyList<string> Reasons { get; }

    /// <summary>The record's credentialSubject as JSON text, or null when it does not hold.</summary>
    public string? Subject { get; }

    /// <summary>What a proof asserts, as JSON text, or null.</summary>
    public string? Assertions { get; }
}

/// <summary>How good a score must be (new in 5.0.0).</summary>
public sealed class ReputationPolicy
{
    private readonly string? _stakes;

    private ReputationPolicy(string stakes) => _stakes = stakes;

    /// <summary>Your own thresholds.</summary>
    /// <param name="minComposite">The lowest overall score.</param>
    /// <param name="minDimensions">The lowest score of each named dimension.</param>
    /// <param name="maxAgeSeconds">How old a signed score may be.</param>
    public ReputationPolicy(double minComposite, IReadOnlyDictionary<string, double>? minDimensions = null, long? maxAgeSeconds = null)
    {
        MinComposite = minComposite;
        MinDimensions = minDimensions is null ? null : new Dictionary<string, double>(minDimensions, StringComparer.Ordinal);
        MaxAgeSeconds = maxAgeSeconds;
        // A number that JSON cannot hold must not read as no threshold.
        Thresholds();
    }

    public double? MinComposite { get; }

    public IReadOnlyDictionary<string, double>? MinDimensions { get; }

    public long? MaxAgeSeconds { get; }

    /// <summary>The usual policy for <c>high</c>, <c>medium</c> or <c>low</c> stakes. Another word is refused when it is used.</summary>
    public static ReputationPolicy ForStakes(string level) => new(level);

    private JsonObject Thresholds() => LimitRules.Request(
        ("minComposite", LimitRules.Finite(MinComposite, "minComposite")),
        ("minDimensions", MinDimensions is null ? null : LimitRules.Numbers(MinDimensions)),
        ("maxAgeSeconds", MaxAgeSeconds is long age ? JsonValue.Create(age) : null));

    internal void AddTo(JsonObject request)
    {
        if (_stakes is null) request["policy"] = Thresholds();
        else request["stakes"] = _stakes;
    }
}

/// <summary>Whether a score is good enough (new in 5.0.0).</summary>
public sealed class ReputationDecision
{
    internal ReputationDecision(JsonObject answer)
    {
        Allowed = LimitRules.Allowed(answer);
        Reasons = LimitRules.Reasons(answer);
        var numbers = answer["numbers"] as JsonObject;
        Composite = numbers?["composite"] is JsonNode composite ? LimitRules.Number(composite) : null;
        Below = LimitRules.Element(numbers?["below"]);
    }

    public bool Allowed { get; }

    public IReadOnlyList<string> Reasons { get; }

    /// <summary>The overall score that was judged, or null.</summary>
    public double? Composite { get; }

    /// <summary>The dimensions that fell short, each <c>{dimension, got, required}</c>.</summary>
    public JsonElement? Below { get; }
}

/// <summary>
/// Signed reputation records (new in 5.0.0): receipts, disputes,
/// signed scores and proofs of a score, and the decision whether a score is good
/// enough. Records are JSON text.
/// <para>
/// A record carries two signatures, Ed25519 and ML-DSA, and a check asks for both
/// (new in 5.1.0). Give a check the signer's ML-DSA key as <c>mldsaPublicKey</c>, a
/// "u" Multikey, from a place you trust. A builder's <c>postQuantum: false</c> signs
/// with the Ed25519 key alone, and a check's <c>requirePostQuantum: false</c> reads
/// records made with 5.0.0 or older.
/// </para>
/// </summary>
public static class Reputation
{
    // The record a rule makes, signed by the issuer.
    private static string Signed(string fn, AgentIdentity issuer, bool postQuantum, params (string Name, JsonNode? Value)[] members)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        JsonObject request = LimitRules.Request(members);
        request["fn"] = fn;
        request["issuer"] = issuer.Did;
        request["now"] = LimitRules.Time(now);
        return LimitRules.Json(LimitRules.SignRecord(issuer, LimitRules.Obj(LimitRules.Ask(request)["credential"]), now, postQuantum))!;
    }

    private static JsonNode? Whole(long? number) => number is long n ? JsonValue.Create(n) : null;

    /// <summary>A receipt for one interaction.</summary>
    /// <param name="result"><c>success</c> or <c>failure</c>.</param>
    public static string BuildStateReceipt(AgentIdentity issuer, string agent, string interactionId, string action,
        string result, bool? slaMet = null, bool postQuantum = true)
        => Signed("reputation.receipt", issuer, postQuantum, ("kind", "state"), ("agent", agent), ("interactionId", interactionId),
            ("action", action), ("result", result), ("slaMet", slaMet is bool met ? JsonValue.Create(met) : null));

    /// <summary>A receipt for a penalty.</summary>
    public static string BuildPenaltyReceipt(AgentIdentity issuer, string agent, string interactionId, string penaltyKind,
        double? severity = null, string? dimension = null, bool postQuantum = true)
        => Signed("reputation.receipt", issuer, postQuantum, ("kind", "penalty"), ("agent", agent), ("interactionId", interactionId),
            ("penaltyKind", penaltyKind), ("severity", LimitRules.Finite(severity, "severity")), ("dimension", dimension));

    public static RecordCheck VerifyStateReceipt(string receipt, string publicKey, string? mldsaPublicKey = null,
        bool requirePostQuantum = true)
        => Verify("state", receipt, publicKey, mldsaPublicKey, requirePostQuantum);

    public static RecordCheck VerifyPenaltyReceipt(string receipt, string publicKey, string? mldsaPublicKey = null,
        bool requirePostQuantum = true)
        => Verify("penalty", receipt, publicKey, mldsaPublicKey, requirePostQuantum);

    /// <summary>The content digest of a receipt: its canonical form without the proof.</summary>
    public static string ReceiptDigest(string receipt)
    {
        JsonObject answer = LimitRules.Proof(new JsonObject
        {
            ["op"] = "contentDigest",
            ["document"] = LimitRules.Object(receipt, "receipt"),
        });
        return "u" + Convert.ToBase64String(Convert.FromBase64String(LimitRules.Text(answer["digest"])))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>A signed dispute of a receipt.</summary>
    public static string BuildDispute(AgentIdentity challenger, string receipt, string reason, bool postQuantum = true)
        => Signed("reputation.dispute", challenger, postQuantum, ("receipt", receipt), ("reason", reason));

    /// <summary>An arbiter's signed answer to a dispute.</summary>
    public static string BuildDisputeResolution(AgentIdentity arbiter, string dispute, bool upheld, string? rationale = null,
        bool postQuantum = true)
        => Signed("reputation.resolution", arbiter, postQuantum, ("dispute", dispute), ("upheld", upheld), ("rationale", rationale));

    public static RecordCheck VerifyDispute(string dispute, string publicKey, string? mldsaPublicKey = null,
        bool requirePostQuantum = true)
        => Verify("dispute", dispute, publicKey, mldsaPublicKey, requirePostQuantum);

    public static RecordCheck VerifyDisputeResolution(string resolution, string publicKey, string? mldsaPublicKey = null,
        bool requirePostQuantum = true)
        => Verify("resolution", resolution, publicKey, mldsaPublicKey, requirePostQuantum);

    /// <summary>A signed score at one moment.</summary>
    /// <param name="score"><c>{"version", "composite", "dimensions"}</c> as JSON text.</param>
    public static string BuildReputationCredential(AgentIdentity issuer, string agent, string score, string? evidenceRoot = null,
        long? receiptCount = null, long? validSeconds = null, bool postQuantum = true)
        => Signed("reputation.snapshot", issuer, postQuantum, ("agent", agent), ("evidenceRoot", evidenceRoot),
            ("receiptCount", Whole(receiptCount)), ("validSeconds", Whole(validSeconds)),
            ("score", LimitRules.Object(score, "score")));

    public static RecordCheck VerifyReputationCredential(string credential, string publicKey, string? subject = null,
        DateTimeOffset? at = null, string? mldsaPublicKey = null, bool requirePostQuantum = true)
        => Verify("snapshot", credential, publicKey, mldsaPublicKey, requirePostQuantum, ("subject", subject), ("at", LimitRules.Now(at)));

    /// <summary>A proof of a score that says whether each predicate holds, and never the score.</summary>
    /// <param name="score"><c>{"composite", "dimensions"}</c> as JSON text.</param>
    /// <param name="predicates">A JSON array of <c>{"path", "op", "value"}</c>.</param>
    public static string BuildReputationProof(AgentIdentity issuer, string agent, string score, string predicates,
        string? audience = null, string? evidenceRoot = null, long? validSeconds = null, bool postQuantum = true)
        => Signed("reputation.proof", issuer, postQuantum, ("agent", agent), ("audience", audience), ("evidenceRoot", evidenceRoot),
            ("validSeconds", Whole(validSeconds)), ("score", LimitRules.Object(score, "score")),
            ("predicates", LimitRules.Array(predicates, "predicates")));

    /// <param name="require">A JSON array of predicates it must show.</param>
    public static RecordCheck VerifyReputationProof(string proof, string publicKey, string? subject = null,
        string? require = null, string? audience = null, DateTimeOffset? at = null, string? mldsaPublicKey = null,
        bool requirePostQuantum = true)
        => Verify("proof", proof, publicKey, mldsaPublicKey, requirePostQuantum, ("subject", subject), ("audience", audience), ("at", LimitRules.Now(at)),
            ("require", require is null ? null : LimitRules.Array(require, "require")));

    private static RecordCheck Verify(string type, string record, string publicKey, string? mldsaPublicKey,
        bool requirePostQuantum, params (string Name, JsonNode? Value)[] members)
    {
        JsonObject request = LimitRules.Request(members);
        if (mldsaPublicKey is not null) request["mldsaPublicKey"] = mldsaPublicKey;
        request["requirePostQuantum"] = requirePostQuantum;
        request["fn"] = "reputation.verify";
        request["type"] = type;
        request["record"] = record;
        request["publicKey"] = publicKey;
        return new RecordCheck(LimitRules.Ask(request));
    }

    /// <summary>The usual policy for <c>high</c>, <c>medium</c> or <c>low</c> stakes.</summary>
    public static ReputationPolicy PolicyForStakes(string level) => ReputationPolicy.ForStakes(level);

    /// <summary>Judge a signed score.</summary>
    public static ReputationDecision EvaluateReputation(string snapshot, string publicKey, ReputationPolicy policy,
        string subject, DateTimeOffset? at = null, string? mldsaPublicKey = null, bool requirePostQuantum = true)
    {
        JsonObject request = Evaluation(policy, subject, at);
        request["snapshot"] = snapshot;
        request["publicKey"] = publicKey;
        if (mldsaPublicKey is not null) request["mldsaPublicKey"] = mldsaPublicKey;
        request["requirePostQuantum"] = requirePostQuantum;
        return new ReputationDecision(LimitRules.Ask(request));
    }

    /// <summary>Judge a score you worked out yourself. Nothing signs it, so never fill it from what someone else sent.</summary>
    /// <param name="computedScore"><c>{"composite", "dimensions"}</c> as JSON text.</param>
    public static ReputationDecision EvaluateComputedScore(string computedScore, ReputationPolicy policy, string subject,
        DateTimeOffset? at = null)
    {
        JsonObject request = Evaluation(policy, subject, at);
        request["computedScore"] = LimitRules.Object(computedScore, "computedScore");
        return new ReputationDecision(LimitRules.Ask(request));
    }

    private static JsonObject Evaluation(ReputationPolicy policy, string subject, DateTimeOffset? at)
    {
        JsonObject request = LimitRules.Request(("fn", "reputation.evaluate"), ("subject", subject), ("at", LimitRules.Now(at)));
        policy.AddTo(request);
        return request;
    }

    /// <summary>The score that a set of receipts gives: <c>{"score", "receiptCount", "evidenceRoot", "leftOut"}</c> as JSON text.</summary>
    public static string AggregateReceipts(string agent, IEnumerable<string> receipts,
        IReadOnlyDictionary<string, string> publicKeys, DateTimeOffset? at = null,
        IReadOnlyDictionary<string, string>? mldsaPublicKeys = null, bool requirePostQuantum = true)
        => LimitRules.Json(Score(agent, receipts, publicKeys, mldsaPublicKeys, requirePostQuantum, at, null, null, null))!;

    internal static JsonObject Score(string agent, IEnumerable<string> receipts, IReadOnlyDictionary<string, string> publicKeys,
        IReadOnlyDictionary<string, string>? mldsaPublicKeys, bool requirePostQuantum, DateTimeOffset? at, IEnumerable<string>? excludedIds, IEnumerable<string>? excludedDigests,
        IEnumerable<string>? excludedClaims)
        => LimitRules.Ask(LimitRules.Request(
            ("fn", "reputation.score"), ("agent", agent), ("receipts", LimitRules.Texts(receipts)),
            ("publicKeys", LimitRules.Map(publicKeys)), ("at", LimitRules.Now(at)),
            ("mldsaPublicKeys", mldsaPublicKeys is null ? null : LimitRules.Map(mldsaPublicKeys)),
            ("requirePostQuantum", JsonValue.Create(requirePostQuantum)),
            ("excludedIds", excludedIds is null ? null : LimitRules.Texts(excludedIds)),
            ("excludedDigests", excludedDigests is null ? null : LimitRules.Texts(excludedDigests)),
            ("excludedClaims", excludedClaims is null ? null : LimitRules.Texts(excludedClaims))));

    /// <summary>Where an agent publishes its receipts, to put in a token before signing.</summary>
    public static string ReputationPointer(string registry, string? record = null, string? subject = null, string? evidenceRoot = null)
        => LimitRules.Json(LimitRules.Ask(LimitRules.Request(
            ("fn", "reputation.pointer"), ("registry", registry), ("record", record), ("subject", subject),
            ("evidenceRoot", evidenceRoot)))["pointer"])!;
}

/// <summary>An agent's kept score (new in 5.0.0).</summary>
public sealed class ReputationScore
{
    internal ReputationScore(string did, JsonObject answer)
    {
        JsonObject numbers = LimitRules.Obj(answer["numbers"]);
        Did = did;
        Score = LimitRules.Number(numbers["score"]);
        TotalActions = LimitRules.Whole(numbers["totalActions"]);
        SuccessRate = LimitRules.Number(numbers["successRate"]);
        LastActionAt = numbers["lastActionAt"] is JsonNode last ? LimitRules.Number(last) : null;
        DecayApplied = LimitRules.Bool(numbers["decayApplied"]);
        Tier = LimitRules.Text(answer["tier"]);
    }

    public string Did { get; }

    public double Score { get; }

    public long TotalActions { get; }

    public double SuccessRate { get; }

    /// <summary>When the last action was, in seconds since 1970, or null.</summary>
    public double? LastActionAt { get; }

    public bool DecayApplied { get; }

    /// <summary><c>exceptional</c>, <c>trusted</c>, <c>neutral</c>, <c>cautionary</c> or <c>untrusted</c>.</summary>
    public string Tier { get; }
}

/// <summary>
/// Keeps one score for each agent in an <see cref="ILimitStore"/> (new in
/// 5.0.0). Every method throws <see cref="LimitRefusedException"/> when the
/// store cannot answer: there is then no score.
/// </summary>
public sealed class ReputationEngine
{
    private readonly ILimitStore _store;
    private readonly IReadOnlyDictionary<string, double>? _config;
    private readonly Func<DateTimeOffset> _clock;

    /// <param name="store">Where the scores are kept. Left out: the process's memory store.</param>
    /// <param name="config">Settings: baseScore, maxScore, minScore, successReward, failurePenalty, decayRate, decayThresholdDays, defaultScore.</param>
    /// <param name="clock">The time now. Left out: the computer's clock.</param>
    public ReputationEngine(ILimitStore? store = null, IReadOnlyDictionary<string, double>? config = null,
        Func<DateTimeOffset>? clock = null)
    {
        _store = LimitRules.StoreOrShared(store);
        _config = config is null ? null : new Dictionary<string, double>(config, StringComparer.Ordinal);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public ReputationScore RecordSuccess(string did) => Change("success", did, null);

    public ReputationScore RecordFailure(string did) => Change("failure", did, null);

    public ReputationScore Slash(string did, double amount) => Change("slash", did, amount);

    public ReputationScore Boost(string did, double amount) => Change("boost", did, amount);

    public ReputationScore GetScore(string did) => Change("read", did, null);

    /// <summary>Put the score back to the base score.</summary>
    public ReputationScore Reset(string did) => Change("reset", did, null);

    private ReputationScore Change(string op, string did, double? amount)
    {
        JsonObject request = LimitRules.Request(
            ("fn", "reputation.standing"), ("op", op), ("did", did), ("now", LimitRules.Time(_clock())),
            ("amount", LimitRules.Finite(amount, "amount")),
            ("config", _config is null ? null : LimitRules.Numbers(_config)));
        return new ReputationScore(did, LimitRules.MustAllow(LimitRules.Run(_store, request)));
    }
}

/// <summary>Verified receipts in memory, each counted once (new in 5.0.0).</summary>
public sealed class ReputationLedger
{
    private sealed record Held(string Text, string Issuer, string Digest, string WholeDigest);

    private readonly object _lock = new();
    private readonly Func<string, string?> _keyOf;
    private readonly Func<string, string?>? _mldsaKeyOf;
    private readonly bool _requirePostQuantum;
    private readonly Dictionary<string, List<Held>> _receipts = new(StringComparer.Ordinal);
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private readonly HashSet<string> _excludedIds = new(StringComparer.Ordinal);
    private readonly HashSet<string> _excludedDigests = new(StringComparer.Ordinal);
    private readonly HashSet<string> _excludedClaims = new(StringComparer.Ordinal);

    /// <param name="keyOf">Gives an issuer's Ed25519 key, or null when you do not know it.</param>
    /// <param name="mldsaKeyOf">Gives an issuer's ML-DSA key, a "u" Multikey, or null when you do not know it (new in 5.1.0).</param>
    /// <param name="requirePostQuantum">Ask for both signatures (true by default). False reads receipts with one signature, made with 5.0.0 or older (new in 5.1.0).</param>
    public ReputationLedger(Func<string, string?> keyOf, Func<string, string?>? mldsaKeyOf = null, bool requirePostQuantum = true)
    {
        _keyOf = keyOf;
        _mldsaKeyOf = mldsaKeyOf;
        _requirePostQuantum = requirePostQuantum;
    }

    private string? Key(string issuer) => Ask(_keyOf, issuer);

    private string? MldsaKey(string issuer) => _mldsaKeyOf is null ? null : Ask(_mldsaKeyOf, issuer);

    private static string? Ask(Func<string, string?> keyOf, string issuer)
    {
        try
        {
            return keyOf(issuer);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Verify and admit a receipt. False when the ledger already holds it.</summary>
    /// <exception cref="LimitRefusedException">It cannot be admitted.</exception>
    public bool Append(string receipt)
    {
        var read = TrustNative.Read(receipt) as JsonObject;
        JsonNode? said = read?["issuer"] is JsonObject named ? named["id"] : read?["issuer"];
        string? issuer = said is JsonValue value && value.TryGetValue(out string? text) ? text : null;
        lock (_lock)
        {
            JsonObject request = new()
            {
                ["fn"] = "reputation.admit",
                ["receipt"] = receipt,
                ["publicKey"] = issuer is null ? null : Key(issuer),
                ["requirePostQuantum"] = _requirePostQuantum,
            };
            if (issuer is not null && MldsaKey(issuer) is string second) request["mldsaPublicKey"] = second;
            JsonObject admitted = LimitRules.MustAllow(LimitRules.Ask(request));
            string agent = LimitRules.Text(admitted["agent"]);
            var held = new Held(receipt, LimitRules.Text(admitted["issuer"]), LimitRules.Text(admitted["digest"]),
                LimitRules.Text(admitted["wholeDigest"]));
            // A digest and an issuer's id never look alike: one is a list.
            string? byId = admitted["idKey"] is JsonNode idKey ? "[" + LimitRules.Json(idKey) + "]" : null;
            if (_seen.Contains(held.Digest) || (byId is not null && _seen.Contains(byId))) return false;
            _seen.Add(held.Digest);
            if (byId is not null) _seen.Add(byId);
            if (!_receipts.TryGetValue(agent, out List<Held>? list)) _receipts[agent] = list = new();
            list.Add(held);
            return true;
        }
    }

    private IReadOnlyList<Held> Of(string agent)
        => _receipts.TryGetValue(agent, out List<Held>? list) ? list : System.Array.Empty<Held>();

    private JsonObject Scored(string agent, DateTimeOffset? at)
    {
        var keys = new Dictionary<string, string>(StringComparer.Ordinal);
        var mldsaKeys = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Held held in Of(agent))
        {
            if (Key(held.Issuer) is string key) keys[held.Issuer] = key;
            if (MldsaKey(held.Issuer) is string second) mldsaKeys[held.Issuer] = second;
        }
        return Reputation.Score(agent, Of(agent).Select(h => h.Text), keys, mldsaKeys, _requirePostQuantum, at, _excludedIds, _excludedDigests, _excludedClaims);
    }

    private int Counted(string agent, JsonObject score)
        => Math.Max(0, Of(agent).Count - (score["leftOut"] as JsonArray ?? throw LimitRules.NoStep()).Count);

    /// <summary>The score from the receipts that count: <c>{"score", "receiptCount", "evidenceRoot", "leftOut"}</c> as JSON text.</summary>
    public string Score(string agent, DateTimeOffset? at = null)
    {
        lock (_lock) return LimitRules.Json(Scored(agent, at))!;
    }

    /// <summary>How many receipts count for the agent.</summary>
    public int Count(string agent)
    {
        lock (_lock) return Counted(agent, Scored(agent, null));
    }

    /// <summary>The Merkle root over the receipts that count, or null when there are none.</summary>
    public string? Root(string agent)
    {
        lock (_lock) return LimitRules.MaybeText(Scored(agent, null)["evidenceRoot"]);
    }

    /// <summary>Leave out the receipt with this id.</summary>
    public void Exclude(string receiptId)
    {
        lock (_lock) _excludedIds.Add(receiptId);
    }

    /// <summary>Leave out the receipt with this content digest, see <see cref="Reputation.ReceiptDigest"/>.</summary>
    public void ExcludeDigest(string digest)
    {
        lock (_lock) _excludedDigests.Add(digest);
    }

    /// <summary>
    /// Check an arbiter's resolution and, when it upholds the dispute, leave the
    /// receipt out. True when a receipt was left out.
    /// </summary>
    /// <exception cref="LimitRefusedException">The resolution does not hold.</exception>
    /// <param name="resolution">The signed resolution, as JSON text.</param>
    /// <param name="arbiterPublicKey">The arbiter's Ed25519 key.</param>
    /// <param name="mldsaPublicKey">The arbiter's ML-DSA key, a "u" Multikey (new in 5.1.0).</param>
    /// <param name="requirePostQuantum">False reads a resolution with one signature, made with 5.0.0 or older (new in 5.1.0).</param>
    public bool ApplyResolution(string resolution, string arbiterPublicKey, string? mldsaPublicKey = null,
        bool requirePostQuantum = true)
    {
        RecordCheck check = Reputation.VerifyDisputeResolution(resolution, arbiterPublicKey, mldsaPublicKey, requirePostQuantum);
        if (!check.Allowed || check.Subject is null) throw new LimitRefusedException(check.Reasons);
        JsonObject subject = LimitRules.Object(check.Subject, "subject");
        if (!LimitRules.Yes(subject["upheld"])) return false;
        var receipt = subject["receipt"] as JsonObject;
        string? id = LimitRules.MaybeText(receipt?["id"]);
        if (string.IsNullOrEmpty(id)) throw new LimitRefusedException(new[] { "the resolution names no receipt" });
        string? digest = LimitRules.MaybeText(receipt?["digest"]);
        string? claim = receipt?["claim"] is JsonValue c && c.TryGetValue(out string? text) ? text : null;
        lock (_lock)
        {
            // What the receipt says: a copy signed again is left out too, also
            // when this ledger never held the disputed receipt.
            if (!string.IsNullOrEmpty(claim)) _excludedClaims.Add(claim);
            if (string.IsNullOrEmpty(digest))
            {
                _excludedIds.Add(id);
                return true;
            }
            _excludedDigests.Add(digest);
            return _receipts.Values.SelectMany(l => l).Any(r => r.Digest == digest || r.WholeDigest == digest);
        }
    }

    /// <summary>A signed score of the agent as the ledger has it now.</summary>
    public string Snapshot(AgentIdentity issuer, string agent, long? validSeconds = null, bool postQuantum = true)
    {
        lock (_lock)
        {
            JsonObject score = Scored(agent, null);
            return Reputation.BuildReputationCredential(issuer, agent, LimitRules.Json(score["score"])!,
                LimitRules.MaybeText(score["evidenceRoot"]), Counted(agent, score), validSeconds, postQuantum);
        }
    }
}
