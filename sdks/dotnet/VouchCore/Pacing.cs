using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>The members of a new pace epoch (new in 5.0.0).</summary>
public sealed class NewPaceEpoch
{
    /// <param name="epoch">Its number, which only goes up.</param>
    /// <param name="paceLambda">How fast standing fades, per second.</param>
    public NewPaceEpoch(long epoch, double paceLambda)
    {
        Epoch = epoch;
        PaceLambda = paceLambda;
    }

    public long Epoch { get; }

    public double PaceLambda { get; }

    /// <summary>When it takes effect. Left out: now.</summary>
    public DateTimeOffset? EffectiveFrom { get; init; }

    /// <summary>The activity classes it governs. Left out: all activity.</summary>
    public IReadOnlyList<string>? Scope { get; init; }

    /// <summary>Rates for single classes.</summary>
    public IReadOnlyDictionary<string, double>? ClassOverrides { get; init; }

    /// <summary>A short note for people.</summary>
    public string? Statement { get; init; }
}

/// <summary>What else <see cref="Pacing.EffectiveLambda"/> looks at. Everything is optional.</summary>
public sealed class LambdaOptions
{
    /// <summary>Which class is asked about. Left out: routine.</summary>
    public string? ConsequenceClass { get; init; }

    /// <summary>The rate to use with no record.</summary>
    public double? DefaultLambda { get; init; }

    /// <summary>When an epoch was last seen.</summary>
    public DateTimeOffset? LastObserved { get; init; }

    /// <summary>How old that may be before the stale rate applies.</summary>
    public long? MaxAgeSeconds { get; init; }

    /// <summary>The rate when the last epoch is too old.</summary>
    public double? StaleLambda { get; init; }

    /// <summary>The time asked about. Left out: now.</summary>
    public DateTimeOffset? At { get; init; }
}

/// <summary>The holders whose endorsements count, and how many are needed (new in 5.0.0).</summary>
public sealed class QuorumPolicy
{
    /// <exception cref="ArgumentException">The holders are not distinct, or the minimum cannot be met.</exception>
    public QuorumPolicy(IEnumerable<string> holders, int minimum)
    {
        Holders = holders.ToList().AsReadOnly();
        Minimum = minimum;
        JsonObject request = ToJson();
        request["fn"] = "pacing.pace.quorumPolicy";
        LimitRules.Ask(request);
    }

    public IReadOnlyList<string> Holders { get; }

    public int Minimum { get; }

    internal JsonObject ToJson() => new() { ["holders"] = LimitRules.Texts(Holders), ["minimum"] = Minimum };
}

/// <summary>
/// Pace epochs (new in 5.0.0). A pace epoch says how fast permission
/// fades. A quorum of holders signs it and every verifier applies it. Records and
/// credentials are JSON text. Anything that cannot be decided is thrown, which
/// means refuse. <see cref="PaceKeeper"/> keeps the pace in force in an
/// <see cref="ILimitStore"/>.
/// <para>New in 5.1.0: a pacing record can carry two proofs, Ed25519 and ML-DSA. To sign with
/// both, say <c>postQuantum: true</c>. A check takes <c>postQuantumJson</c>:
/// <c>{"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}</c>. A record from a DID
/// in <c>mldsaKeys</c> needs both proofs, and <c>"requirePostQuantum": true</c> needs both of
/// every record. With neither, a record with one proof is taken, and standard error says so.</para>
/// </summary>
public static partial class Pacing
{
    public const string ClassRoutine = "routine";
    public const string ClassElevated = "elevated";
    public const string ClassConsequential = "consequential";
    public const string ClassIrreversible = "irreversible";

    internal static JsonNode? Answer(JsonObject request, string member)
    {
        JsonObject answer = LimitRules.Ask(request);
        return answer.ContainsKey(member) ? answer[member] : throw LimitRules.NoStep();
    }

    internal static string Signed(AgentIdentity signer, JsonNode? credential, DateTimeOffset now, bool postQuantum)
        => LimitRules.Json(LimitRules.WithProofs(signer, LimitRules.Obj(credential), now, postQuantum))!;

    /// <summary>An unsigned pace epoch record.</summary>
    public static string PaceEpoch(NewPaceEpoch epoch)
        => LimitRules.Json(Answer(LimitRules.Request(
            ("fn", "pacing.pace.paceEpoch"), ("epoch", epoch.Epoch), ("paceLambda", LimitRules.Finite(epoch.PaceLambda, "paceLambda")),
            ("effectiveFrom", LimitRules.Now(epoch.EffectiveFrom)),
            ("scope", epoch.Scope is null ? null : LimitRules.Texts(epoch.Scope)),
            ("classOverrides", epoch.ClassOverrides is null ? null : LimitRules.Numbers(epoch.ClassOverrides)),
            ("statement", epoch.Statement)), "record"))!;

    /// <summary>What endorsements of a record bind to.</summary>
    public static string EpochDigest(string record)
        => LimitRules.Text(Answer(new JsonObject
        {
            ["fn"] = "pacing.pace.epochDigest",
            ["record"] = LimitRules.Object(record, "record"),
        }, "digest"));

    /// <summary>One holder's signed endorsement of a pace epoch.</summary>
    public static string EndorseEpoch(AgentIdentity holder, string record, DateTimeOffset? validFrom = null,
        bool postQuantum = false)
    {
        DateTimeOffset now = validFrom ?? DateTimeOffset.UtcNow;
        return Signed(holder, Answer(new JsonObject
        {
            ["fn"] = "pacing.pace.endorseEpoch",
            ["holder"] = holder.Did,
            ["validFrom"] = LimitRules.Time(now),
            ["record"] = LimitRules.Object(record, "record"),
        }, "credential"), now, postQuantum);
    }

    /// <summary>Why a record is not in force. Empty when a quorum of distinct holders signed this exact record.</summary>
    public static IReadOnlyList<string> VerifyEpoch(string record, IEnumerable<string> endorsements, QuorumPolicy policy,
        IReadOnlyDictionary<string, string> holderPublicKeys, string? postQuantumJson = null)
        => LimitRules.Strings(Answer(WithProofs(new JsonObject
        {
            ["fn"] = "pacing.pace.verifyEpoch",
            ["policy"] = policy.ToJson(),
            ["holderPublicKeys"] = LimitRules.Map(holderPublicKeys),
            ["record"] = LimitRules.Object(record, "record"),
            ["endorsements"] = LimitRules.Objects(endorsements, "endorsement"),
        }, postQuantumJson), "reasons"));

    /// <summary>The epoch in force among records you already verified, or null when none is.</summary>
    /// <param name="records">The records.</param>
    /// <param name="at">The time. Left out: now.</param>
    /// <param name="floorEpoch">No lower epoch is taken.</param>
    /// <param name="lastAccepted">The record this gave last.</param>
    public static string? SelectEpoch(IEnumerable<string> records, DateTimeOffset? at = null, long? floorEpoch = null,
        string? lastAccepted = null)
        => LimitRules.Json(Answer(LimitRules.Request(
            ("fn", "pacing.pace.selectEpoch"), ("at", LimitRules.Now(at)),
            ("floorEpoch", floorEpoch is long floor ? JsonValue.Create(floor) : null),
            ("records", LimitRules.Objects(records, "record")),
            ("lastAccepted", LimitRules.MaybeObject(lastAccepted, "lastAccepted"))), "record"));

    /// <summary>The fading rate to apply now, per second. Silence makes it faster, never slower.</summary>
    public static double EffectiveLambda(string? record = null, LambdaOptions? options = null)
    {
        LambdaOptions o = options ?? new LambdaOptions();
        return LimitRules.Number(Answer(LimitRules.Request(
            ("fn", "pacing.pace.effectiveLambda"), ("consequenceClass", o.ConsequenceClass),
            ("defaultLambda", LimitRules.Finite(o.DefaultLambda, "defaultLambda")),
            ("lastObserved", o.LastObserved is DateTimeOffset seen ? LimitRules.Time(seen) : null),
            ("maxAgeSeconds", o.MaxAgeSeconds is long age ? JsonValue.Create(age) : null),
            ("staleLambda", LimitRules.Finite(o.StaleLambda, "staleLambda")),
            ("at", LimitRules.Now(o.At)), ("record", LimitRules.MaybeObject(record, "record"))), "lambda"));
    }

    /// <summary>What is left of a standing under a rate.</summary>
    public static double EffectiveStanding(DateTimeOffset anchoredAt, double initialStanding, double paceLambda,
        DateTimeOffset? at = null)
        => LimitRules.Number(Answer(new JsonObject
        {
            ["fn"] = "pacing.pace.effectiveStanding",
            ["anchoredAt"] = LimitRules.Time(anchoredAt),
            ["initialStanding"] = LimitRules.Finite(initialStanding, "initialStanding"),
            ["paceLambda"] = LimitRules.Finite(paceLambda, "paceLambda"),
            ["at"] = LimitRules.Now(at),
        }, "standing"));

    /// <summary>The classes of action a standing still permits.</summary>
    public static IReadOnlyList<string> PermittedClasses(double standing, IReadOnlyDictionary<string, double>? thresholds = null)
        => LimitRules.Strings(Answer(LimitRules.Request(
            ("fn", "pacing.pace.permittedClasses"), ("standing", LimitRules.Finite(standing, "standing")),
            ("thresholds", thresholds is null ? null : LimitRules.Numbers(thresholds))), "classes"));

    /// <summary>True only when an action of this class may proceed at this standing.</summary>
    public static bool Permits(string consequenceClass, double standing, IReadOnlyDictionary<string, double>? thresholds = null)
        => LimitRules.Bool(Answer(LimitRules.Request(
            ("fn", "pacing.pace.permits"), ("consequenceClass", consequenceClass),
            ("standing", LimitRules.Finite(standing, "standing")),
            ("thresholds", thresholds is null ? null : LimitRules.Numbers(thresholds))), "permits"));

    /// <summary>How long standing takes to halve, in seconds. Infinite when it never does.</summary>
    public static double HalfLifeSeconds(double paceLambda)
    {
        JsonNode? seconds = Answer(new JsonObject
        {
            ["fn"] = "pacing.pace.halfLifeSeconds",
            ["paceLambda"] = LimitRules.Finite(paceLambda, "paceLambda"),
        }, "seconds");
        return seconds is null ? double.PositiveInfinity : LimitRules.Number(seconds);
    }
}

/// <summary>
/// What <see cref="PaceKeeper.Accept"/> found (new in 5.0.0). A refusal
/// never means "use your default rate": keep the last pace you had, or the
/// stricter of that and your rate for a stale pace.
/// </summary>
public sealed class PaceAnswer
{
    internal PaceAnswer(JsonObject answer)
    {
        Allowed = LimitRules.Allowed(answer);
        Reasons = LimitRules.Reasons(answer);
        Pace = LimitRules.Json(answer["pace"]);
        StoredPace = LimitRules.Json(answer["storedPace"]);
        Changed = LimitRules.Yes(answer["changed"]);
        Candidates = answer["candidates"] is JsonArray each
            ? each.Select(LimitRules.Strings).ToList().AsReadOnly()
            : Array.Empty<IReadOnlyList<string>>();
    }

    /// <summary>True only when a pace is in force and safely kept.</summary>
    public bool Allowed { get; }

    public IReadOnlyList<string> Reasons { get; }

    /// <summary>The pace in force, as JSON text, or null.</summary>
    public string? Pace { get; }

    /// <summary>The pace the store holds, as far as this answer knows.</summary>
    public string? StoredPace { get; }

    public bool Changed { get; }

    /// <summary>The reasons of each candidate, in the order they were given.</summary>
    public IReadOnlyList<IReadOnlyList<string>> Candidates { get; }
}

/// <summary>
/// Keeps the pace in force, so it survives restarts and never goes back (new in
/// 5.0.0). On first use a keeper says where it starts: with the epoch
/// an earlier keeper last accepted, or as a keeper that never had a pace.
/// </summary>
public sealed class PaceKeeper
{
    private readonly QuorumPolicy _policy;
    private readonly Dictionary<string, string> _keys;
    private readonly ILimitStore _store;
    private readonly long? _floorEpoch;
    private readonly bool _newKeeper;
    private readonly string? _postQuantumJson;

    /// <param name="policy">The quorum.</param>
    /// <param name="holderPublicKeys">Each holder's DID and key, as a Multikey or a JWK.</param>
    /// <param name="store">Where the pace is kept. Left out: the process's memory store.</param>
    /// <param name="floorEpoch">The epoch your earlier keeper last accepted, 1 or more.</param>
    /// <param name="newKeeper">True for a keeper that never had a pace.</param>
    /// <param name="postQuantumJson">How the holders' proofs are read: <c>{"mldsaKeys", "requirePostQuantum"}</c>.
    /// New in 5.1.0.</param>
    public PaceKeeper(QuorumPolicy policy, IReadOnlyDictionary<string, string> holderPublicKeys, ILimitStore? store = null,
        long? floorEpoch = null, bool newKeeper = false, string? postQuantumJson = null)
    {
        _policy = policy;
        _keys = new Dictionary<string, string>(holderPublicKeys, StringComparer.Ordinal);
        _store = LimitRules.StoreOrShared(store);
        _floorEpoch = floorEpoch;
        _newKeeper = newKeeper;
        _postQuantumJson = postQuantumJson;
    }

    /// <summary>A keeper, with the parameters this had in 5.0.0.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public PaceKeeper(QuorumPolicy policy, IReadOnlyDictionary<string, string> holderPublicKeys, ILimitStore? store,
        long? floorEpoch, bool newKeeper)
        : this(policy, holderPublicKeys, store, floorEpoch, newKeeper, postQuantumJson: null)
    {
    }

    /// <summary>One candidate for <see cref="Accept"/>: the text <c>{"record", "endorsements"}</c>.</summary>
    public static string Candidate(string record, IEnumerable<string> endorsements)
        => LimitRules.Json(new JsonObject
        {
            ["record"] = LimitRules.Object(record, "record"),
            ["endorsements"] = LimitRules.Objects(endorsements, "endorsement"),
        })!;

    /// <summary>Check each candidate, choose the pace in force, and keep it.</summary>
    /// <param name="candidates">Each the JSON text of <c>{"record", "endorsements"}</c>, as you received it.</param>
    /// <param name="at">The time. Left out: now.</param>
    /// <param name="scope">The activity classes this keeper is for. Left out: all.</param>
    public PaceAnswer Accept(IEnumerable<string> candidates, DateTimeOffset? at = null, IReadOnlyList<string>? scope = null)
    {
        JsonObject request = LimitRules.Request(
            ("fn", "pacing.pace.accept"), ("policy", _policy.ToJson()), ("holderPublicKeys", LimitRules.Map(_keys)),
            ("candidates", LimitRules.Texts(candidates)), ("at", LimitRules.Now(at)),
            ("scope", scope is null ? null : LimitRules.Texts(scope)),
            ("floorEpoch", _floorEpoch is long floor ? JsonValue.Create(floor) : null),
            ("newKeeper", _newKeeper ? JsonValue.Create(true) : null));
        return new PaceAnswer(LimitRules.Run(_store, Pacing.WithProofs(request, _postQuantumJson)));
    }
}

/// <summary>The members of a new load authorization (new in 5.0.0).</summary>
public sealed class NewLoadAuthorization
{
    /// <param name="weightIdentifier">The identifier of the weights.</param>
    /// <param name="envelope">Where they may run, a JSON object.</param>
    /// <param name="decayLambda">How fast it fades, per second.</param>
    public NewLoadAuthorization(string weightIdentifier, string envelope, double decayLambda)
    {
        WeightIdentifier = weightIdentifier;
        Envelope = envelope;
        DecayLambda = decayLambda;
    }

    public string WeightIdentifier { get; }

    public string Envelope { get; }

    public double DecayLambda { get; }

    /// <summary>When standing is measured from. Left out: now.</summary>
    public DateTimeOffset? AnchoredAt { get; init; }

    /// <summary>The standing at that time. Left out: 1.</summary>
    public double? InitialStanding { get; init; }

    /// <summary>Conditions named by digest.</summary>
    public IReadOnlyDictionary<string, string>? Conditions { get; init; }

    /// <summary>The weights these were made from.</summary>
    public string? ParentIdentifier { get; init; }

    /// <summary>The kinds of runtime that may load them.</summary>
    public IReadOnlyList<string>? RuntimeClasses { get; init; }
}

/// <summary>One question for <see cref="LoadAuth.CheckLoad"/>: may these exact weights be loaded?</summary>
public sealed class LoadRequest
{
    public LoadRequest(string record, IReadOnlyList<string> endorsements, QuorumPolicy policy,
        IReadOnlyDictionary<string, string> holderPublicKeys, IReadOnlyDictionary<string, byte[]> tensors, string deploymentClass)
    {
        Record = record;
        Endorsements = endorsements;
        Policy = policy;
        HolderPublicKeys = holderPublicKeys;
        Tensors = tensors;
        DeploymentClass = deploymentClass;
    }

    public string Record { get; }

    public IReadOnlyList<string> Endorsements { get; }

    public QuorumPolicy Policy { get; }

    public IReadOnlyDictionary<string, string> HolderPublicKeys { get; }

    public IReadOnlyDictionary<string, byte[]> Tensors { get; }

    /// <summary>The class of what they will do.</summary>
    public string DeploymentClass { get; }

    /// <summary>The time asked about. Left out: now.</summary>
    public DateTimeOffset? At { get; init; }

    /// <summary>The rate of the pace in force; it can only speed fading up.</summary>
    public double? PaceLambda { get; init; }

    /// <summary>The standing each class needs.</summary>
    public IReadOnlyDictionary<string, double>? Thresholds { get; init; }

    /// <summary>The kind of runtime that loads.</summary>
    public string? RuntimeClass { get; init; }

    /// <summary>How the holders' proofs are read: <c>{"mldsaKeys", "requirePostQuantum"}</c>.
    /// New in 5.1.0.</summary>
    public string? PostQuantumJson { get; init; }
}

/// <summary>The answer of <see cref="LoadAuth.CheckLoad"/>.</summary>
public sealed class LoadDecision
{
    internal LoadDecision(JsonObject answer)
    {
        Admitted = LimitRules.Yes(answer["admitted"]);
        Standing = LimitRules.Number(answer["standing"]);
        Envelope = LimitRules.Json(answer["envelope"]);
        Reasons = LimitRules.Reasons(answer);
    }

    public bool Admitted { get; }

    /// <summary>The standing left.</summary>
    public double Standing { get; }

    /// <summary>Where they may run now, a JSON object.</summary>
    public string? Envelope { get; }

    /// <summary>Why not, empty when admitted.</summary>
    public IReadOnlyList<string> Reasons { get; }
}

/// <summary>
/// Permission to load a model (new in 5.0.0). The same fading that
/// <see cref="Pacing"/> applies decides whether a set of model weights may be
/// loaded, and how far. Records, envelopes and credentials are JSON text.
/// Tensors are names and bytes.
/// </summary>
public static class LoadAuth
{
    private static JsonArray TensorList(IReadOnlyDictionary<string, byte[]> tensors)
        => new(tensors.Select(t => (JsonNode?)new JsonObject { ["name"] = t.Key, ["bytes"] = Convert.ToBase64String(t.Value) }).ToArray());

    /// <summary>The digest of a set of named tensors.</summary>
    public static string CanonicalTensorDigest(IReadOnlyDictionary<string, byte[]> tensors)
        => LimitRules.Text(Pacing.Answer(new JsonObject
        {
            ["fn"] = "pacing.loadAuth.canonicalTensorDigest",
            ["tensors"] = TensorList(tensors),
        }, "digest"));

    /// <summary>The identifier of the weights with this tensor digest.</summary>
    public static string DeriveWeightIdentifier(string tensorDigest)
        => LimitRules.Text(Pacing.Answer(new JsonObject
        {
            ["fn"] = "pacing.loadAuth.deriveWeightIdentifier",
            ["tensorDigest"] = tensorDigest,
        }, "identifier"));

    /// <summary>The identifier these tensors name themselves by.</summary>
    public static string IdentifierFor(IReadOnlyDictionary<string, byte[]> tensors)
        => LimitRules.Text(Pacing.Answer(new JsonObject
        {
            ["fn"] = "pacing.loadAuth.identifierFor",
            ["tensors"] = TensorList(tensors),
        }, "identifier"));

    /// <summary>An unsigned load authorization record.</summary>
    public static string LoadAuthorization(NewLoadAuthorization a)
        => LimitRules.Json(Pacing.Answer(LimitRules.Request(
            ("fn", "pacing.loadAuth.loadAuthorization"), ("weightIdentifier", a.WeightIdentifier),
            ("decayLambda", LimitRules.Finite(a.DecayLambda, "decayLambda")), ("anchoredAt", LimitRules.Now(a.AnchoredAt)),
            ("initialStanding", LimitRules.Finite(a.InitialStanding, "initialStanding")),
            ("conditions", a.Conditions is null ? null : LimitRules.Map(a.Conditions)),
            ("parentIdentifier", a.ParentIdentifier),
            ("runtimeClasses", a.RuntimeClasses is null ? null : LimitRules.Texts(a.RuntimeClasses)),
            ("envelope", LimitRules.Object(a.Envelope, "envelope"))), "record"))!;

    /// <summary>What endorsements of a record bind to.</summary>
    public static string AuthorizationDigest(string record)
        => LimitRules.Text(Pacing.Answer(new JsonObject
        {
            ["fn"] = "pacing.loadAuth.authorizationDigest",
            ["record"] = LimitRules.Object(record, "record"),
        }, "digest"));

    /// <summary>One holder's signed endorsement of a load authorization.</summary>
    public static string EndorseAuthorization(AgentIdentity holder, string record, bool postQuantum = false)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return Pacing.Signed(holder, Pacing.Answer(new JsonObject
        {
            ["fn"] = "pacing.loadAuth.endorseAuthorization",
            ["holder"] = holder.Did,
            ["validFrom"] = LimitRules.Time(now),
            ["record"] = LimitRules.Object(record, "record"),
        }, "credential"), now, postQuantum);
    }

    /// <summary>One holder's signed endorsement, with the parameters this had in 5.0.0.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string EndorseAuthorization(AgentIdentity holder, string record)
        => EndorseAuthorization(holder, record, postQuantum: false);

    /// <summary>A runtime's signed word, with the parameters this had in 5.0.0.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string RuntimeAttestation(AgentIdentity runtime, string runtimeClass, string configuration)
        => RuntimeAttestation(runtime, runtimeClass, configuration, postQuantum: false);

    /// <summary>A runtime's signed word on its own class and configuration (a JSON object).</summary>
    public static string RuntimeAttestation(AgentIdentity runtime, string runtimeClass, string configuration,
        bool postQuantum = false)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return Pacing.Signed(runtime, Pacing.Answer(new JsonObject
        {
            ["fn"] = "pacing.loadAuth.runtimeAttestation",
            ["runtime"] = runtime.Did,
            ["runtimeClass"] = runtimeClass,
            ["validFrom"] = LimitRules.Time(now),
            ["configuration"] = LimitRules.Object(configuration, "configuration"),
        }, "credential"), now, postQuantum);
    }

    /// <summary>The envelope that a standing still allows.</summary>
    public static string AttenuateEnvelope(string envelope, double standing, IReadOnlyDictionary<string, double>? thresholds = null)
        => LimitRules.Json(Pacing.Answer(LimitRules.Request(
            ("fn", "pacing.loadAuth.attenuateEnvelope"), ("standing", LimitRules.Finite(standing, "standing")),
            ("thresholds", thresholds is null ? null : LimitRules.Numbers(thresholds)),
            ("envelope", LimitRules.Object(envelope, "envelope"))), "envelope"))!;

    /// <summary>Whether <paramref name="derived"/> allows nothing that <paramref name="authorized"/> does not.</summary>
    public static bool IsAttenuation(string derived, string authorized)
        => LimitRules.Bool(Pacing.Answer(new JsonObject
        {
            ["fn"] = "pacing.loadAuth.isAttenuation",
            ["derived"] = LimitRules.Object(derived, "derived"),
            ["authorized"] = LimitRules.Object(authorized, "authorized"),
        }, "attenuation"));

    /// <summary>Decide whether these exact weights may be loaded now, and under what envelope.</summary>
    public static LoadDecision CheckLoad(LoadRequest load)
        => new(LimitRules.Ask(Pacing.WithProofs(LimitRules.Request(
            ("fn", "pacing.loadAuth.checkLoad"), ("policy", load.Policy.ToJson()),
            ("holderPublicKeys", LimitRules.Map(load.HolderPublicKeys)), ("tensors", TensorList(load.Tensors)),
            ("deploymentClass", load.DeploymentClass), ("at", LimitRules.Now(load.At)),
            ("paceLambda", LimitRules.Finite(load.PaceLambda, "paceLambda")),
            ("thresholds", load.Thresholds is null ? null : LimitRules.Numbers(load.Thresholds)),
            ("runtimeClass", load.RuntimeClass), ("record", LimitRules.Object(load.Record, "record")),
            ("endorsements", LimitRules.Objects(load.Endorsements, "endorsement"))), load.PostQuantumJson)));
}

/// <summary>An operator's enrolled devices for one period (new in 5.0.0).</summary>
public sealed class Census
{
    internal Census(JsonObject census)
    {
        Operator = LimitRules.Text(census["operator"]);
        Root = LimitRules.Text(census["root"]);
        Cardinality = LimitRules.Whole(census["cardinality"]);
        DeviceDids = LimitRules.Strings(census["deviceDids"]);
        CommitmentDigest = LimitRules.Text(census["commitmentDigest"]);
    }

    public string Operator { get; }

    public string Root { get; }

    public long Cardinality { get; }

    public IReadOnlyList<string> DeviceDids { get; }

    /// <summary>The digest of the commitment, which records name a census by.</summary>
    public string CommitmentDigest { get; }

    /// <summary>What is published, as JSON: the operator, the root and the number of devices.</summary>
    public string CommitmentJson
        => LimitRules.Json(new JsonObject { ["operator"] = Operator, ["root"] = Root, ["cardinality"] = Cardinality })!;

    /// <summary>Whether the device is in this census.</summary>
    public bool Contains(string deviceDid) => DeviceDids.Contains(deviceDid);

    internal JsonObject ToJson() => new()
    {
        ["operator"] = Operator,
        ["root"] = Root,
        ["cardinality"] = Cardinality,
        ["deviceDids"] = LimitRules.Texts(DeviceDids),
        ["commitmentDigest"] = CommitmentDigest,
    };
}

/// <summary>A census, or why there is none. With any reason there is no census.</summary>
public sealed class CensusAnswer
{
    internal CensusAnswer(JsonObject answer)
    {
        Reasons = LimitRules.Reasons(answer);
        Census = answer["census"] is null ? null : new Census(LimitRules.Obj(answer["census"]));
        if ((Census is null) == (Reasons.Count == 0)) throw LimitRules.NoStep();
    }

    public Census? Census { get; }

    public IReadOnlyList<string> Reasons { get; }
}

public static partial class Pacing
{
    /// <summary>The operator's signed record that a device joins its census.
    /// The hardware attestation (a JSON object) is carried as given. The device class is "accelerator" when left out.</summary>
    public static string EnrollCensusDevice(AgentIdentity operatorIdentity, string deviceDid, string deviceId,
        string hardwareAttestation, string? deviceClass = null, DateTimeOffset? validFrom = null,
        bool postQuantum = false)
        => CensusRecord(operatorIdentity, validFrom, postQuantum, LimitRules.Request(
            ("fn", "pacing.census.enrollDevice"), ("deviceDid", deviceDid), ("deviceId", deviceId),
            ("deviceClass", deviceClass),
            ("hardwareAttestation", LimitRules.Object(hardwareAttestation, "hardwareAttestation"))));

    /// <summary>The operator's signed record of why a device does no work in a period.
    /// A census commitment digest ties it to that census.</summary>
    public static string DecommissionCensusDevice(AgentIdentity operatorIdentity, string deviceDid, string period,
        string reason, string? censusCommitment = null, DateTimeOffset? validFrom = null, bool postQuantum = false)
        => CensusRecord(operatorIdentity, validFrom, postQuantum, LimitRules.Request(
            ("fn", "pacing.census.decommissionDevice"), ("deviceDid", deviceDid), ("period", period),
            ("reason", reason), ("censusCommitment", censusCommitment)));

    private static string CensusRecord(AgentIdentity operatorIdentity, DateTimeOffset? validFrom, bool postQuantum,
        JsonObject request)
    {
        DateTimeOffset now = validFrom ?? DateTimeOffset.UtcNow;
        request["operator"] = operatorIdentity.Did;
        request["validFrom"] = LimitRules.Time(now);
        return Signed(operatorIdentity, Answer(request, "credential"), now, postQuantum);
    }

    /// <summary>The census over enrollments the operator signed. <paramref name="publicKeys"/> maps the
    /// operator's DID to its key.</summary>
    public static CensusAnswer BuildCensus(string operatorDid, IEnumerable<string> enrollments,
        IReadOnlyDictionary<string, string> publicKeys, string? postQuantumJson = null)
        => new(LimitRules.Ask(WithProofs(new JsonObject
        {
            ["fn"] = "pacing.census.buildCensus",
            ["operator"] = operatorDid,
            ["enrollments"] = LimitRules.Objects(enrollments, "enrollment"),
            ["publicKeys"] = LimitRules.Map(publicKeys),
        }, postQuantumJson)));

    /// <summary>The next period's census, from the last one and the signed changes.
    /// <paramref name="priorEnrollments"/> are the records behind <paramref name="prior"/>.</summary>
    public static CensusAnswer ChainCensus(Census prior, string period, IEnumerable<string> enrollments,
        IEnumerable<string> decommissions, IEnumerable<string> priorEnrollments,
        IReadOnlyDictionary<string, string> publicKeys, string? postQuantumJson = null)
        => new(LimitRules.Ask(WithProofs(new JsonObject
        {
            ["fn"] = "pacing.census.chainCensus",
            ["prior"] = prior.ToJson(),
            ["period"] = period,
            ["enrollments"] = LimitRules.Objects(enrollments, "enrollment"),
            ["decommissions"] = LimitRules.Objects(decommissions, "decommission"),
            ["priorEnrollments"] = LimitRules.Objects(priorEnrollments, "enrollment"),
            ["publicKeys"] = LimitRules.Map(publicKeys),
        }, postQuantumJson)));

    /// <summary>The devices a set of enrollments names, in order.</summary>
    public static IReadOnlyList<string> CensusDeviceDids(IEnumerable<string> enrollments)
        => LimitRules.Strings(Answer(new JsonObject
        {
            ["fn"] = "pacing.census.censusDeviceDids",
            ["enrollments"] = LimitRules.Objects(enrollments, "enrollment"),
        }, "deviceDids"));
}
