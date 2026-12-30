// The guard for a robot's tools (Gemini Robotics-ER 2 function calls).
//
// Gemini Robotics-ER 2 plans a task and asks for robot tools with function
// calls. RobotTools sits between that call and the hardware. It checks each
// call in the Vouch Protocol core (no emergency stop, a fresh heartbeat, a
// grant that covers the tool and still holds, the point inside the signed
// work area, force and speed inside the signed limits, the call rate, a
// person's signed approval when the tool needs one) and runs the tool only
// when every check passes. A refused call never reaches the hardware: the
// model gets the refusal in plain words, so it can plan another step. Every
// decision goes into a hash-chained audit trail.
//
// Vouch Protocol is the permission and record layer. It is not collision
// avoidance and not a safety-rated controller: keep the robot's own
// emergency stop, limits and safety controller in place.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace VouchProtocol.Core;

/// <summary>
/// What a tool function gets: the arguments it runs with (read and checked,
/// defaults filled in), the function call id and, for a hand-off tool, the
/// signed order to hand the robot's own controller with the instruction (see
/// <see cref="RobotTools.CheckMotorCommand"/>).
/// </summary>
public sealed class RobotCall
{
    /// <summary>The arguments, read and checked, with defaults filled in.</summary>
    public JsonObject Arguments { get; init; } = new();

    /// <summary>The function call id.</summary>
    public string CallId { get; init; } = "";

    /// <summary>For a hand-off tool, the signed order for the robot's controller. Otherwise null.</summary>
    public JsonObject? Order { get; init; }
}

/// <summary>
/// One robot tool: how its arguments map to the physical checks, and the
/// function that drives the hardware.
/// </summary>
/// <remarks>
/// The spec is {"name", "parameters": {name: "number" | "integer" | "boolean" |
/// "string" | anything else for plain JSON}, "defaults"?: {name: value},
/// "robotTool"?: {"position"?: [x, y, z names], "force"?, "speed"?, "zone"?,
/// "needsApproval"?, "imagePoints"?, "instruction"?}}. A force or speed is an
/// argument name, a fixed number, or a list of argument names whose vector
/// size is checked. Left out, x, y, z, force_n, speed_mps and zone are read by
/// name.
/// </remarks>
public sealed class RobotTool
{
    /// <summary>A tool with its spec and the function that drives the hardware.</summary>
    public RobotTool(JsonObject spec, Func<RobotCall, object?> run)
    {
        Spec = spec ?? throw new ArgumentNullException(nameof(spec));
        Run = run ?? throw new ArgumentException("each tool needs a Run function", nameof(run));
    }

    /// <summary>The tool's spec (see the remarks of this class).</summary>
    public JsonObject Spec { get; }

    /// <summary>The function that drives the hardware. Its answer goes back to the model as the output.</summary>
    public Func<RobotCall, object?> Run { get; }
}

/// <summary>
/// One call waiting for a person's approval. The person signs a
/// physical-action approval for <see cref="ActionId"/> and
/// <see cref="RobotDid"/> (<see cref="VouchRobotics.BuildActionApproval"/>), and
/// the Approve function returns it.
/// </summary>
public sealed class RobotApprovalRequest
{
    /// <summary>The tool's name.</summary>
    public string Tool { get; init; } = "";

    /// <summary>The arguments the tool would run with.</summary>
    public JsonObject Arguments { get; init; } = new();

    /// <summary>The action id the approval must name.</summary>
    public string ActionId { get; init; } = "";

    /// <summary>The robot the approval must name.</summary>
    public string RobotDid { get; init; } = "";

    /// <summary>The function call id.</summary>
    public string CallId { get; init; } = "";

    /// <summary>When the request ends, as a protocol time.</summary>
    public string Expires { get; init; } = "";

    /// <summary>The place in meters the image points were turned into, or null.</summary>
    public JsonObject? World { get; init; }
}

/// <summary>
/// What a <see cref="RobotTools"/> guard can also be given. Every function the
/// guard calls may fail: a failure counts against the call.
/// </summary>
public sealed class RobotToolsOptions
{
    /// <summary>The robot's position [x, y, z] in meters, for a tool with no point.</summary>
    public Func<double[]?>? Where { get; init; }

    /// <summary>Whether a person is near. Null counts as near.</summary>
    public Func<bool?>? NearHumans { get; init; }

    /// <summary>The zone the robot is in.</summary>
    public Func<string?>? Zone { get; init; }

    /// <summary>Turns a tool's image points into meters: {"point": [x, y, z], "forceN"?, "speedMps"?}.</summary>
    public Func<string, JsonObject, JsonObject?>? Resolve { get; init; }

    /// <summary>Asks a person and returns the signed approvals (one, or a JSON list), or null.</summary>
    public Func<RobotApprovalRequest, JsonNode?>? Approve { get; init; }

    /// <summary>
    /// The DIDs of the people who may approve, each with its pin:
    /// {"ed25519": key, "mldsa": Multikey}, as a policy's trust.keys has it.
    /// </summary>
    public JsonObject? Approvers { get; init; }

    /// <summary>How many of them must approve (0 means 1).</summary>
    public int Threshold { get; init; }

    /// <summary>How long to wait for a person (zero means 60 seconds; at most 300 seconds, how long the robot's signed call holds).</summary>
    public TimeSpan ApprovalTimeout { get; init; }

    /// <summary>The emergency stops seen so far (a JSON list).</summary>
    public Func<JsonNode?>? Stops { get; init; }

    /// <summary>
    /// The DIDs that may stop this robot, each with its pin. A stop counts
    /// with its Ed25519 proof alone.
    /// </summary>
    public JsonObject? StopAuthorities { get; init; }

    /// <summary>The fleets this robot answers to.</summary>
    public IReadOnlyList<string>? Fleet { get; init; }

    /// <summary>Fetches a signed status list by its URL.</summary>
    public Func<string, JsonObject?>? StatusLists { get; init; }

    /// <summary>The robot's latest signed heartbeat.</summary>
    public Func<JsonObject?>? Heartbeat { get; init; }

    /// <summary>The DIDs of the robots that may message this one, each with its pin.</summary>
    public JsonObject? Peers { get; init; }

    /// <summary>Keeps the messages already read (in memory when left out).</summary>
    public IReplayStore? PeerReplayStore { get; init; }

    /// <summary>How long the same call, sent again, is not run again (zero: it runs again).</summary>
    public TimeSpan RepeatWindow { get; init; }

    /// <summary>The time now, with the local offset from UTC (default: the computer's clock).</summary>
    public Func<DateTimeOffset>? Clock { get; init; }

    /// <summary>
    /// Gets each line of the audit trail (without its newline) as it is
    /// written, before the tool runs, to keep the trail in a file or send it
    /// away. When it throws, the line is not kept: the call is refused and the
    /// robot does not move, and a peer message is refused. It must finish its
    /// write before it returns (not an async lambda).
    /// </summary>
    public Action<string>? OnRecord { get; init; }

    /// <summary>
    /// The robot's ML-DSA-44 secret key, beside its Ed25519 seed. The guard
    /// takes its own copy and clears it on Dispose; yours is yours to clear.
    /// </summary>
    public byte[]? MldsaSecretKey { get; init; }

    /// <summary>The robot's ML-DSA-44 public key.</summary>
    public byte[]? MldsaPublicKey { get; init; }

    /// <summary>
    /// Both proofs, Ed25519 and ML-DSA (true by default): the robot signs with
    /// its ML-DSA key too, and every signer needs its ML-DSA proof. False is
    /// the opt-out, and it is logged: the robot signs with its Ed25519 key
    /// alone, and a signer pinned by its Ed25519 key alone is accepted. A
    /// pinned ML-DSA key still needs its proof.
    /// </summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>What <see cref="RobotTools.IssueRobotGrant"/> is given beside the operator.</summary>
public sealed class RobotGrantOptions
{
    /// <summary>The robot's DID (any DID, did:web included).</summary>
    public string Robot { get; init; } = "";

    /// <summary>The tools the robot may call.</summary>
    public IReadOnlyList<string> Tools { get; init; } = Array.Empty<string>();

    /// <summary>The work area: a box, sphere or altitude band in meters, for example {"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}.</summary>
    public JsonObject? Area { get; init; }

    /// <summary>How long both grants hold (whole seconds).</summary>
    public TimeSpan Valid { get; init; }

    /// <summary>The physical limits (maxForceN, maxSpeedMps, maxSpeedNearHumansMps, allowedZones, shiftWindows), or null.</summary>
    public JsonObject? Limits { get; init; }

    /// <summary>The call rate, for example {"limit": 30, "window": "PT1M"}, or null.</summary>
    public JsonObject? Rate { get; init; }

    /// <summary>
    /// The tools that need a person's approval, for example ["grip"]. Every
    /// guard under the grant asks a person before they run, and a step handed
    /// to the robot's controller may then do only what the other tools may do.
    /// </summary>
    public IReadOnlyList<string> NeedsApproval { get; init; } = Array.Empty<string>();

    /// <summary>The resource (null: robot/&lt;robot DID&gt;).</summary>
    public string? Resource { get; init; }

    /// <summary>The work area's grant id (null: a fresh urn:uuid).</summary>
    public string? GrantId { get; init; }

    /// <summary>The operator's ML-DSA-44 secret key, beside its Ed25519 seed.</summary>
    public byte[]? MldsaSecretKey { get; init; }

    /// <summary>The operator's ML-DSA-44 public key.</summary>
    public byte[]? MldsaPublicKey { get; init; }

    /// <summary>
    /// Both proofs, Ed25519 and ML-DSA (true by default). False signs both
    /// grants with the Ed25519 key alone, which a robot accepts only when its
    /// guard runs with PostQuantum false too.
    /// </summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>What <see cref="RobotTools.CheckMotorCommand"/> is given beside the order.</summary>
public sealed class MotorCommand
{
    /// <summary>Where the command moves to, [x, y, z] in meters.</summary>
    public double[] Point { get; init; } = Array.Empty<double>();

    /// <summary>The force in newtons, or null.</summary>
    public double? ForceN { get; init; }

    /// <summary>The speed in meters a second, or null.</summary>
    public double? SpeedMps { get; init; }

    /// <summary>Whether a person is near. Null counts as a person near.</summary>
    public bool? NearHumans { get; init; }

    /// <summary>The zone the robot is in, or null.</summary>
    public string? Zone { get; init; }

    /// <summary>The emergency stops seen so far, checked with <see cref="StopAuthorities"/> and <see cref="Fleet"/>. Null checks none.</summary>
    public JsonNode? Stops { get; init; }

    /// <summary>
    /// The DIDs that may stop the robot, each with its pin. A stop counts with
    /// its Ed25519 proof alone.
    /// </summary>
    public JsonObject? StopAuthorities { get; init; }

    /// <summary>The fleets the robot answers to.</summary>
    public IReadOnlyList<string>? Fleet { get; init; }

    /// <summary>
    /// The robot's pin, {"ed25519": key, "mldsa": Multikey}: the order carries
    /// two proofs, and the pin's ML-DSA key checks the second. A did:key robot
    /// carries its Ed25519 key in its DID, and its pin still names its ML-DSA
    /// key. Any other robot (did:web, for example) is refused with
    /// <c>robot_key_needed</c> without it. Take it from the controller's own
    /// configuration, never from the order or a message: it is what ties the
    /// order to the robot. It only checks the robot's own signature: it never
    /// lets the robot start a grant.
    /// </summary>
    public JsonObject? RobotKey { get; init; }

    /// <summary>
    /// Both proofs (true by default). False is the opt-out, for a robot whose
    /// guard runs with it, and it is logged: an order or grant signed with the
    /// Ed25519 key alone is accepted when its signer's pin names no ML-DSA key.
    /// </summary>
    public bool PostQuantum { get; init; } = true;

    /// <summary>The time to check at (null: now).</summary>
    public DateTimeOffset? Now { get; init; }
}

/// <summary>What <see cref="RobotTools.CheckMotorCommand"/> found: send the command only when <see cref="Ok"/>.</summary>
public sealed class MotorCheck
{
    /// <summary>True when the command may go to the motors.</summary>
    public bool Ok { get; init; }

    /// <summary>Why it may not, as short codes such as "outside_area".</summary>
    public IReadOnlyList<string> Reasons { get; init; } = Array.Empty<string>();

    /// <summary>The instruction the signed order carries.</summary>
    public string Instruction { get; init; } = "";
}

/// <summary>
/// The guarded tools of one robot. Each call is checked in the Vouch Protocol
/// core before the tool runs, and a refused call never reaches the hardware.
/// Dispose it to clear the robot's seed and ML-DSA secret key from memory.
/// </summary>
public sealed class RobotTools : IDisposable
{
    private sealed class LastRun
    {
        public string Key = "";
        public string CallId = "";
        public bool Done;
        public bool Ok;
        public JsonNode? Result;
        public long FinishedMs;

        internal JsonObject Json() => new()
        {
            ["key"] = Key, ["callId"] = CallId, ["done"] = Done, ["ok"] = Ok, ["finishedMs"] = FinishedMs,
        };
    }

    private readonly string _robotDid;
    private readonly byte[] _seed;
    // The robot's ML-DSA key pair, null with the opt-out.
    private readonly byte[]? _mldsaSecret;
    private readonly byte[]? _mldsaPublic;
    private readonly JsonObject _grant;
    private readonly JsonObject _trust;
    private readonly Dictionary<string, RobotTool> _tools = new(StringComparer.Ordinal);
    private readonly Dictionary<string, JsonObject> _specs = new(StringComparer.Ordinal);
    private readonly JsonNode? _resource;
    private readonly JsonArray _declarations;
    private readonly List<string> _statusUrls = new();
    private readonly RobotToolsOptions _opts;
    private readonly IReplayStore _peerStore;

    private readonly object _mu = new();
    private ulong _generation;
    private readonly List<string> _cancelled = new();
    private readonly HashSet<string> _usedActions = new(StringComparer.Ordinal);
    private JsonNode? _usedMs = new JsonArray();
    private LastRun? _last;
    private JsonNode? _trailState;
    private readonly StringBuilder _trailText = new();
    private readonly List<JsonObject> _entries = new();
    private bool _disposed;

    /// <summary>
    /// Guard <paramref name="tools"/> for the robot whose DID is
    /// <paramref name="robotDid"/> and whose 32-byte Ed25519 seed is
    /// <paramref name="robotSeed"/> (it signs each call under the grant, with
    /// this seed and the ML-DSA key pair in <paramref name="options"/>), with
    /// the robot's <paramref name="grant"/> (a RobotToolGrant) and
    /// <paramref name="trust"/>, the DIDs and pins of the operators whose
    /// grants the robot accepts. A pin names both keys,
    /// {"ed25519": key, "mldsa": Multikey}, as a policy's trust.keys has it.
    /// A <see cref="VouchException"/> says what to fix.
    /// </summary>
    public RobotTools(IReadOnlyList<RobotTool> tools, string robotDid, byte[] robotSeed, JsonObject grant, JsonObject trust, RobotToolsOptions? options = null)
    {
        if (tools is null) throw new ArgumentNullException(nameof(tools));
        if (robotSeed is null || robotSeed.Length != 32)
            throw new ArgumentException("robotSeed must be the robot's 32-byte Ed25519 seed", nameof(robotSeed));
        var opts = options ?? new RobotToolsOptions();
        if ((opts.MldsaSecretKey is null) != (opts.MldsaPublicKey is null))
            throw new ArgumentException("give MldsaSecretKey and MldsaPublicKey together", nameof(options));
        var specs = new JsonArray();
        foreach (var t in tools)
        {
            if (t is null) throw new ArgumentException("each tool needs a Run function", nameof(tools));
            specs.Add(Plain(t.Spec));
        }
        var robot = new JsonObject { ["did"] = robotDid };
        if (opts.PostQuantum && opts.MldsaPublicKey != null) robot["mldsaPublicKey"] = Convert.ToBase64String(opts.MldsaPublicKey);
        var req = new JsonObject
        {
            ["fn"] = "start",
            ["robot"] = robot,
            ["postQuantum"] = opts.PostQuantum,
            ["grant"] = Plain(grant),
            ["trust"] = Plain(trust),
            ["tools"] = specs,
            ["where"] = opts.Where != null,
            ["approve"] = opts.Approve != null,
            ["stops"] = opts.Stops != null,
        };
        if (opts.Approvers != null) req["approvers"] = Plain(opts.Approvers);
        if (opts.Threshold != 0) req["threshold"] = opts.Threshold;
        if (opts.ApprovalTimeout != TimeSpan.Zero) req["approvalTimeoutSeconds"] = opts.ApprovalTimeout.TotalSeconds;
        if (opts.StopAuthorities != null) req["stopAuthorities"] = Plain(opts.StopAuthorities);
        if (opts.Fleet != null) req["fleet"] = Texts(opts.Fleet);
        if (opts.RepeatWindow != TimeSpan.Zero) req["repeatWindowSeconds"] = opts.RepeatWindow.TotalSeconds;
        JsonObject started = Rules(req);
        LogWarning(started);

        _robotDid = robotDid;
        // Pinned, so the garbage collector never moves it and leaves a copy behind.
        _seed = GC.AllocateUninitializedArray<byte>(robotSeed.Length, pinned: true);
        robotSeed.CopyTo(_seed, 0);
        if (opts.PostQuantum && opts.MldsaSecretKey != null)
        {
            _mldsaSecret = GC.AllocateUninitializedArray<byte>(opts.MldsaSecretKey.Length, pinned: true);
            opts.MldsaSecretKey.CopyTo(_mldsaSecret, 0);
            _mldsaPublic = (byte[])opts.MldsaPublicKey!.Clone();
        }
        _grant = (JsonObject)Plain(grant)!;
        _trust = (JsonObject)Plain(trust)!;
        _resource = Plain(started["resource"]);
        _declarations = Plain(started["declarations"]) as JsonArray ?? new JsonArray();
        _opts = opts;
        _peerStore = opts.PeerReplayStore ?? new MemoryReplayStore();
        if (started["tools"] is JsonArray normalized)
        {
            for (int i = 0; i < normalized.Count && i < tools.Count; i++)
            {
                if (normalized[i] is not JsonObject spec) continue;
                string name = Str(spec["name"]);
                _specs[name] = (JsonObject)spec.DeepClone();
                _tools[name] = tools[i];
            }
        }
        if (started["statusUrls"] is JsonArray urls)
        {
            foreach (var u in urls)
            {
                if (u is JsonValue v && v.TryGetValue(out string? s)) _statusUrls.Add(s);
            }
        }
    }

    /// <summary>The robot's DID.</summary>
    public string RobotDid => _robotDid;

    /// <summary>
    /// The Gemini function declarations for the tools, to give the model
    /// ({"functionDeclarations": ...} in a tool): the same JSON the Python and
    /// TypeScript guards give. A tool's spec may carry a "description".
    /// </summary>
    public JsonArray Declarations() => (JsonArray)_declarations.DeepClone();

    /// <summary>
    /// Clears the robot's seed and ML-DSA secret key. After it, <see cref="Call"/>,
    /// <see cref="Respond"/>, <see cref="ReadPeerMessage"/> and
    /// <see cref="SignedRecord"/> throw <see cref="ObjectDisposedException"/>,
    /// and a call still waiting is refused. The trail stays readable.
    /// </summary>
    public void Dispose()
    {
        lock (_mu)
        {
            if (_disposed) return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_seed);
            CryptographicOperations.ZeroMemory(_mldsaSecret);
            Monitor.PulseAll(_mu);
        }
    }

    private void ThrowIfDisposed()
    {
        lock (_mu)
        {
            if (_disposed) throw new ObjectDisposedException(nameof(RobotTools));
        }
    }

    // ---- JSON helpers -------------------------------------------------------

    // One robot-tools rule of the core.
    private static JsonObject Rules(JsonObject request) => VouchRules.RobotToolRules(request);

    // Log the opt-out sentence the core gives, when it gives one.
    private static void LogWarning(JsonObject answer)
    {
        string words = Str(answer["warning"]);
        if (words.Length > 0) Console.Error.WriteLine(words);
    }

    private static string Str(JsonNode? n) => n is JsonValue v && v.TryGetValue(out string? s) ? s : "";

    private static bool IsTrue(JsonNode? n) => n is JsonValue v && v.TryGetValue(out bool b) && b;

    private static JsonArray Texts(IEnumerable<string> list)
    {
        var a = new JsonArray();
        foreach (var s in list) a.Add(s);
        return a;
    }

    // A position as JSON: a number that is not finite is null.
    private static JsonArray FiniteList(double[]? p)
    {
        var a = new JsonArray();
        if (p is null) return a;
        foreach (var x in p) a.Add(double.IsFinite(x) ? JsonValue.Create(x) : null);
        return a;
    }

    /// <summary>
    /// <paramref name="v"/> as JSON can carry it, as a new tree: a number that is
    /// not finite is null, and a whole number past 64 bits is read as a float
    /// (the core takes no whole number it cannot hold exactly).
    /// </summary>
    internal static JsonNode? Plain(object? v)
    {
        switch (v)
        {
            case null:
                return null;
            case JsonElement e:
                return PlainElement(e);
            case JsonObject o:
            {
                var r = new JsonObject();
                foreach (var kv in o) r[kv.Key] = Plain(kv.Value);
                return r;
            }
            case JsonArray a:
            {
                var r = new JsonArray();
                foreach (var x in a) r.Add(Plain(x));
                return r;
            }
            case JsonValue jv:
                if (jv.TryGetValue(out JsonElement el)) return PlainElement(el);
                object inner = jv.GetValue<object>();
                if (inner is JsonValue) throw new VouchException("a value JSON cannot hold");
                return Plain(inner);
            case string s:
                return JsonValue.Create(s);
            case bool b:
                return JsonValue.Create(b);
            case double d:
                return double.IsFinite(d) ? JsonValue.Create(d) : null;
            case float f:
                return float.IsFinite(f) ? JsonValue.Create((double)f) : null;
            case decimal m:
                return JsonValue.Create(m);
            case long or int or short or sbyte or byte or ushort or uint:
                return JsonValue.Create(Convert.ToInt64(v, CultureInfo.InvariantCulture));
            case ulong u:
                return JsonValue.Create(u);
            case BigInteger bi:
                if (bi >= long.MinValue && bi <= long.MaxValue) return JsonValue.Create((long)bi);
                if (bi > long.MaxValue && bi <= ulong.MaxValue) return JsonValue.Create((ulong)bi);
                return Plain((double)bi);
            case IDictionary<string, object?> map:
            {
                var r = new JsonObject();
                foreach (var kv in map) r[kv.Key] = Plain(kv.Value);
                return r;
            }
            case IDictionary dict:
            {
                var r = new JsonObject();
                foreach (DictionaryEntry kv in dict)
                {
                    if (kv.Key is not string key) throw new VouchException("a key is not text");
                    r[key] = Plain(kv.Value);
                }
                return r;
            }
            case IEnumerable list:
            {
                var r = new JsonArray();
                foreach (var x in list) r.Add(Plain(x));
                return r;
            }
            default:
                return PlainElement(JsonDocument.Parse(JsonSerializer.Serialize(v)).RootElement.Clone());
        }
    }

    private static JsonNode? PlainElement(JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
            {
                var r = new JsonObject();
                foreach (var p in e.EnumerateObject()) r[p.Name] = PlainElement(p.Value);
                return r;
            }
            case JsonValueKind.Array:
            {
                var r = new JsonArray();
                foreach (var x in e.EnumerateArray()) r.Add(PlainElement(x));
                return r;
            }
            case JsonValueKind.String:
                return JsonValue.Create(e.GetString());
            case JsonValueKind.Number:
                if (e.TryGetInt64(out long l)) return JsonValue.Create(l);
                if (e.TryGetUInt64(out ulong u)) return JsonValue.Create(u);
                if (double.TryParse(e.GetRawText(), NumberStyles.Float, CultureInfo.InvariantCulture, out double d) && double.IsFinite(d))
                    return JsonValue.Create(d);
                return null;
            case JsonValueKind.True:
                return JsonValue.Create(true);
            case JsonValueKind.False:
                return JsonValue.Create(false);
            default:
                return null;
        }
    }

    // Runs a function of the developer's: false when it threw.
    private static bool Try<T>(Func<T> f, out T value)
    {
        try
        {
            value = f();
            return true;
        }
        catch (Exception)
        {
            value = default!;
            return false;
        }
    }

    private static JsonObject Error(JsonNode? words) => new() { ["error"] = Plain(words) };

    // ---- clock --------------------------------------------------------------

    private DateTimeOffset Now() => _opts.Clock != null ? _opts.Clock() : DateTimeOffset.Now;

    private long NowMs() => Now().ToUnixTimeMilliseconds();

    // A request for a rule that needs no seed.
    private JsonObject Base(string fn)
    {
        var now = Now();
        return new JsonObject
        {
            ["fn"] = fn,
            ["robot"] = new JsonObject { ["did"] = _robotDid },
            ["grant"] = Plain(_grant),
            ["trust"] = Plain(_trust),
            ["postQuantum"] = _opts.PostQuantum,
            ["nowMs"] = now.ToUnixTimeMilliseconds(),
            ["utcOffsetMinutes"] = (long)now.Offset.TotalMinutes,
        };
    }

    // Run a rule that signs (check, readPeer and signedRecord) on req, a
    // request from Base. The robot's seed and, with withMldsa, its ML-DSA key
    // pair go into the request's bytes only for the call
    // (VouchRules.RobotToolRulesSigned), so req never holds them, and the
    // copies taken here are wiped after the call. The lock keeps Dispose from
    // clearing a key while it is copied.
    private JsonObject SignedRules(JsonObject req, bool withMldsa = true)
    {
        byte[] seed;
        byte[]? secret = null;
        lock (_mu)
        {
            ThrowIfDisposed();
            seed = GC.AllocateUninitializedArray<byte>(_seed.Length, pinned: true);
            _seed.CopyTo(seed, 0);
            if (withMldsa && _mldsaSecret != null)
            {
                secret = GC.AllocateUninitializedArray<byte>(_mldsaSecret.Length, pinned: true);
                _mldsaSecret.CopyTo(secret, 0);
            }
        }
        try
        {
            req.Remove("robot");
            return VouchRules.RobotToolRulesSigned(req, "robot", _robotDid, seed, secret, secret != null ? _mldsaPublic : null);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    // ---- public calls -------------------------------------------------------

    /// <summary>
    /// Marks calls that have not reached the robot yet as replaced. Call it
    /// whenever the app sends new text or speech to a Live session, and after
    /// a reconnect: a call still waiting (for a person, for example) is then
    /// refused, and an approval that comes later does not move the robot. With
    /// call ids, only those calls are replaced.
    /// </summary>
    public void Supersede(params string[] callIds)
    {
        lock (_mu)
        {
            if (callIds is null || callIds.Length == 0)
            {
                _generation++;
            }
            else
            {
                _cancelled.AddRange(callIds);
                int over = _cancelled.Count - 1024;
                if (over > 0) _cancelled.RemoveRange(0, over);
            }
            Monitor.PulseAll(_mu);
        }
    }

    private bool ReplacedLocked(ulong generation, string cid) => _disposed || _generation != generation || _cancelled.Contains(cid);

    /// <summary>
    /// Checks one function call and runs it when it is allowed. The answer is
    /// the function response: {"output": result} when the tool ran (or had
    /// already run), {"error": words} when it was refused or failed.
    /// <paramref name="arguments"/> is the call's arguments (a JSON object, a
    /// dictionary, or anything else, which is refused). <paramref name="callId"/>
    /// may be null or empty (the guard makes one).
    /// </summary>
    public JsonObject Call(string name, object? arguments, string? callId = null)
    {
        ThrowIfDisposed();
        ulong generation;
        lock (_mu) generation = _generation;
        return CallAt(name ?? "", arguments, callId ?? "", generation);
    }

    /// <summary>
    /// Answers one Live API tool call message: {"functionCalls": [{"id",
    /// "name", "args"}]} gives one {"id", "name", "response"} for each call, in
    /// order. A cancellation ({"ids": [...]}) replaces those calls and gives none.
    /// </summary>
    public IReadOnlyList<JsonObject> Respond(JsonObject toolCall)
    {
        if (toolCall["ids"] is JsonArray ids)
        {
            var names = new List<string>();
            foreach (var id in ids)
            {
                if (id is JsonValue v && v.TryGetValue(out string? s)) names.Add(s);
            }
            if (names.Count > 0) Supersede(names.ToArray());
            return Array.Empty<JsonObject>();
        }
        ThrowIfDisposed();
        var calls = toolCall["functionCalls"] as JsonArray ?? new JsonArray(toolCall.DeepClone());
        ulong generation;
        lock (_mu) generation = _generation;
        var output = new List<JsonObject>(calls.Count);
        foreach (var c in calls)
        {
            var fc = c as JsonObject;
            string name = Str(fc?["name"]);
            string id = Str(fc?["id"]);
            JsonObject response = CallAt(name, fc?["args"], id, generation);
            output.Add(new JsonObject
            {
                ["id"] = Plain(fc?["id"]),
                ["name"] = Plain(fc?["name"]),
                ["response"] = response,
            });
        }
        return output;
    }

    /// <summary>
    /// The text of a signed message from another robot, or null. It is
    /// accepted only from a robot in Peers, addressed to this robot, signed in
    /// the last two minutes, not seen before and its text unchanged. Every
    /// message, accepted or not, goes into the audit trail.
    /// </summary>
    public string? ReadPeerMessage(JsonObject message)
    {
        var req = Base("readPeer");
        req["peers"] = Plain(_opts.Peers);
        req["message"] = Plain(message);
        JsonObject answer = SignedRules(req);
        bool accepted = IsTrue(answer["ok"]);
        if (accepted)
        {
            string key = Str(answer["replayKey"]);
            try
            {
                double seconds = answer["until"]!.GetValue<double>();
                accepted = _peerStore.CheckAndMark(key, DateTimeOffset.FromUnixTimeMilliseconds((long)(seconds * 1000)), Now());
            }
            catch (Exception)
            {
                accepted = false;
            }
        }
        lock (_mu)
        {
            try
            {
                RecordLocked(null, null, new JsonObject
                {
                    ["sender"] = Plain(answer["sender"]),
                    ["decision"] = accepted ? "accepted" : "refused",
                    ["textSha256"] = Plain(answer["textSha256"]),
                });
            }
            catch (Exception)
            {
                // A message whose record is not taken is refused.
                accepted = false;
            }
        }
        return accepted ? Str(answer["text"]) : null;
    }

    /// <summary>Every entry of the audit trail so far.</summary>
    public IReadOnlyList<JsonObject> Entries()
    {
        lock (_mu)
        {
            var list = new List<JsonObject>(_entries.Count);
            foreach (var e in _entries) list.Add((JsonObject)e.DeepClone());
            return list;
        }
    }

    /// <summary>The audit trail's text, one JSON line for each entry.</summary>
    public string TrailText()
    {
        lock (_mu) return _trailText.ToString();
    }

    /// <summary>The whole audit trail, signed by the robot (a VouchAuditTrailExport).</summary>
    public JsonObject? SignedRecord()
    {
        var req = Base("signedRecord");
        req["text"] = TrailText();
        // The export is signed with the Ed25519 key alone.
        JsonObject answer = SignedRules(req, withMldsa: false);
        return answer["export"] is JsonObject export ? (JsonObject)export.DeepClone() : null;
    }

    // ---- the flow of one call ----------------------------------------------

    // The standing checks on a call (again, after a wait, with what the first
    // check found).
    private JsonObject Check(string name, JsonNode? args, string cid, JsonObject? earlier)
    {
        var req = Base("check");
        req["name"] = name;
        req["tool"] = _specs.TryGetValue(name, out var spec) ? Plain(spec) : null;
        req["arguments"] = Plain(args);
        if (cid.Length > 0) req["callId"] = cid;
        var o = _opts;
        if (o.Stops != null)
        {
            if (!Try(() => Plain(o.Stops()), out JsonNode? got)) got = JsonValue.Create(false);
            req["stops"] = got;
            req["stopAuthorities"] = Plain(o.StopAuthorities);
            req["fleet"] = o.Fleet != null ? Texts(o.Fleet) : null;
        }
        if (o.Heartbeat != null)
        {
            req["heartbeat"] = Try(() => Plain(o.Heartbeat()), out JsonNode? beat) ? beat : null;
        }
        if (o.StatusLists != null)
        {
            var lists = new JsonObject();
            foreach (var url in _statusUrls)
            {
                lists[url] = Try(() => Plain(o.StatusLists(url)), out JsonNode? got) ? got : null;
            }
            req["statusLists"] = lists;
        }
        if (o.Where != null)
        {
            req["where"] = Try(() => FiniteList(o.Where()), out JsonArray? p) ? p : null;
        }
        if (o.NearHumans != null)
        {
            req["nearHumans"] = Try(() => o.NearHumans(), out bool? near) && near.HasValue ? JsonValue.Create(near.Value) : null;
        }
        if (o.Zone != null)
        {
            req["zone"] = Try(() => o.Zone(), out string? zone) && zone != null ? JsonValue.Create(zone) : null;
        }
        req["resolver"] = o.Resolve != null;
        if (earlier != null)
        {
            req["signed"] = Plain(earlier["signed"]);
            if (earlier["world"] != null) req["world"] = Plain(earlier["world"]);
        }
        JsonObject answer = SignedRules(req);
        if (Str(answer["next"]) == "resolve")
        {
            var resolve = o.Resolve;
            var given = answer["arguments"] as JsonObject ?? new JsonObject();
            JsonNode? world = null;
            if (resolve != null && Try(() => Plain(resolve(name, (JsonObject)Plain(given)!)), out JsonNode? w)) world = w;
            req["world"] = world;
            req["signed"] = Plain(answer["signed"]);
            req["callId"] = Plain(answer["callId"]);
            return SignedRules(req);
        }
        return answer;
    }

    private void RecordLocked(JsonNode? decision, JsonObject? checkedCall, JsonObject? peer)
    {
        var req = new JsonObject
        {
            ["fn"] = "record",
            ["robot"] = new JsonObject { ["did"] = _robotDid },
            ["nowMs"] = NowMs(),
            ["state"] = Plain(_trailState),
        };
        if (peer != null)
        {
            req["peer"] = peer;
        }
        else
        {
            req["resource"] = Plain(_resource);
            req["decision"] = Plain(decision);
        }
        if (checkedCall != null)
        {
            if (checkedCall["world"] != null) req["world"] = Plain(checkedCall["world"]);
            if (checkedCall["order"] is JsonObject order && order["id"] != null) req["orderId"] = Plain(order["id"]);
        }
        JsonObject answer = Rules(req);
        string line = Str(answer["line"]);
        // When OnRecord throws, the line is not kept.
        _opts.OnRecord?.Invoke(line);
        _trailText.Append(line).Append('\n');
        _trailState = Plain(answer["state"]);
        if (answer["entry"] is JsonObject entry) _entries.Add((JsonObject)entry.DeepClone());
    }

    private void Record(JsonNode? decision, JsonObject? checkedCall)
    {
        lock (_mu) RecordLocked(decision, checkedCall, null);
    }

    private void TryRecordLocked(JsonNode? decision)
    {
        try
        {
            RecordLocked(decision, null, null);
        }
        catch (Exception)
        {
            // The refusal stands even when it is not written.
        }
    }

    // Records a refusal (it stands even when it is not written) and gives the
    // model its words.
    private JsonObject Refuse(JsonNode? decision)
    {
        lock (_mu) TryRecordLocked(decision);
        return Error((decision as JsonObject)?["words"]);
    }

    private static JsonObject Refusal(string tool, string code, string cid, JsonNode? args)
    {
        try
        {
            JsonObject answer = Rules(new JsonObject
            {
                ["fn"] = "refusal", ["tool"] = tool, ["code"] = code, ["callId"] = cid, ["arguments"] = Plain(args),
            });
            if (answer["decision"] is JsonObject d) return (JsonObject)d.DeepClone();
        }
        catch (Exception)
        {
            // The plain refusal below.
        }
        return new JsonObject
        {
            ["tool"] = tool, ["decision"] = "refused", ["reasons"] = new JsonArray(code), ["words"] = "", ["callId"] = cid,
        };
    }

    private bool SameAsLastLocked(string key)
    {
        var req = Base("sameAsLast");
        req["key"] = key;
        req["lastRun"] = _last?.Json();
        req["repeatWindowSeconds"] = _opts.RepeatWindow.TotalSeconds;
        try
        {
            return IsTrue(Rules(req)["same"]);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void WaitDoneLocked()
    {
        while (_last != null && !_last.Done) Monitor.Wait(_mu);
    }

    private JsonObject CallAt(string name, object? arguments, string callId, ulong generation)
    {
        JsonNode? raw;
        JsonObject checkedCall;
        try
        {
            raw = Plain(arguments);
        }
        catch (Exception)
        {
            return Refuse(Refusal(name.Length > 0 ? name : "a tool", "grant_not_verified", callId, null));
        }
        try
        {
            checkedCall = Check(name, raw, callId, null);
        }
        catch (Exception)
        {
            return Refuse(Refusal(name.Length > 0 ? name : "a tool", "grant_not_verified", callId, raw));
        }
        if (!IsTrue(checkedCall["ok"])) return Refuse(checkedCall["decision"]);
        if (!_tools.TryGetValue(name, out var tool)) return new JsonObject { ["error"] = "unknown tool" };
        var spec = _specs[name];
        string cid = Str(checkedCall["callId"]);
        JsonNode? args = checkedCall["arguments"];
        string key = Str(checkedCall["repeatKey"]);

        // The same call, still running or done a moment ago?
        bool waited = false;
        lock (_mu)
        {
            if (SameAsLastLocked(key))
            {
                waited = _last != null && !_last.Done;
                WaitDoneLocked();
                if (_last != null && _last.Ok && _last.Key == key) return RepeatLocked(name, cid, args, _last);
            }
        }

        JsonArray? approvers = null;
        if (spec["robotTool"] is JsonObject robotTool && IsTrue(robotTool["needsApproval"]))
        {
            var (who, refused) = AskApproval(name, checkedCall, cid, generation);
            if (refused != null) return Refuse(refused);
            approvers = who;
        }
        if (waited || (spec["robotTool"] is JsonObject needs && IsTrue(needs["needsApproval"])))
        {
            // Time passed: check again, at this moment, before the robot
            // moves, on the arguments the first check read.
            JsonObject again;
            try
            {
                again = Check(name, args, cid, checkedCall);
            }
            catch (Exception)
            {
                return Refuse(Refusal(name, "grant_not_verified", cid, args));
            }
            if (!IsTrue(again["ok"])) return Refuse(again["decision"]);
        }

        // The last check, made at once with marking the call as running.
        lock (_mu)
        {
            var req = Base("gate");
            req["tool"] = name;
            req["callId"] = cid;
            req["arguments"] = Plain(args);
            req["replaced"] = ReplacedLocked(generation, cid);
            req["key"] = key;
            req["lastRun"] = _last?.Json();
            req["repeatWindowSeconds"] = _opts.RepeatWindow.TotalSeconds;
            req["usedMs"] = Plain(_usedMs);
            JsonObject gate;
            try
            {
                gate = Rules(req);
            }
            catch (Exception)
            {
                var d = Refusal(name, "rate_limited", cid, args);
                TryRecordLocked(d);
                return Error(d["words"]);
            }
            switch (Str(gate["next"]))
            {
                case "run":
                    _usedMs = Plain(gate["usedMs"]);
                    _last = new LastRun { Key = key, CallId = cid };
                    break;
                case "repeat":
                    WaitDoneLocked();
                    return RepeatLocked(name, cid, args, _last);
                default:
                {
                    var d = gate["decision"] as JsonObject ?? Refusal(name, "rate_limited", cid, args);
                    TryRecordLocked(d);
                    return Error(d["words"]);
                }
            }
        }

        try
        {
            JsonObject allowed = Rules(new JsonObject
            {
                ["fn"] = "allowed", ["tool"] = name, ["callId"] = cid, ["arguments"] = Plain(args), ["approvers"] = Plain(approvers),
            });
            Record(allowed["decision"], checkedCall);
        }
        catch (Exception)
        {
            // A decision that is not recorded does not run.
            Finish(key, false, null);
            return Error(Refusal(name, "not_recorded", cid, args)["words"]);
        }
        var call = new RobotCall
        {
            CallId = cid,
            Arguments = args is JsonObject a ? (JsonObject)a.DeepClone() : new JsonObject(),
            Order = checkedCall["order"] is JsonObject order ? (JsonObject)order.DeepClone() : null,
        };
        object? result;
        try
        {
            result = tool.Run(call);
        }
        catch (Exception e)
        {
            string words = $"{name} failed: {e.Message}";
            lock (_mu)
            {
                TryRecordLocked(new JsonObject { ["tool"] = name, ["decision"] = "failed", ["callId"] = cid, ["words"] = words });
            }
            Finish(key, false, null);
            return Error(words);
        }
        JsonNode? output;
        try
        {
            output = Plain(result);
        }
        catch (Exception)
        {
            output = JsonValue.Create(Convert.ToString(result, CultureInfo.InvariantCulture));
        }
        Finish(key, true, output);
        return new JsonObject { ["output"] = Plain(output) };
    }

    private void Finish(string key, bool ok, JsonNode? result)
    {
        long now = NowMs();
        lock (_mu)
        {
            if (_last != null && _last.Key == key && !_last.Done)
            {
                _last.Done = true;
                _last.Ok = ok;
                _last.Result = result;
                _last.FinishedMs = now;
            }
            Monitor.PulseAll(_mu);
        }
    }

    private JsonObject RepeatLocked(string name, string cid, JsonNode? args, LastRun? last)
    {
        if (last is null) return new JsonObject { ["error"] = "no earlier run" };
        JsonObject answer;
        try
        {
            answer = Rules(new JsonObject
            {
                ["fn"] = "repeat", ["tool"] = name, ["callId"] = cid, ["arguments"] = Plain(args),
                ["lastRun"] = new JsonObject { ["callId"] = last.CallId, ["ok"] = last.Ok, ["finishedMs"] = last.FinishedMs },
            });
        }
        catch (Exception)
        {
            return new JsonObject { ["error"] = "the repeat could not be answered" };
        }
        var d = answer["decision"] as JsonObject;
        TryRecordLocked(d);
        if (Str(d?["decision"]) != "already_done") return Error(d?["words"]);
        return new JsonObject
        {
            ["output"] = new JsonObject { ["repeat"] = Plain(answer["note"]), ["firstResult"] = Plain(last.Result) },
        };
    }

    private (JsonArray? Who, JsonObject? Refused) AskApproval(string name, JsonObject checkedCall, string cid, ulong generation)
    {
        JsonNode? args = checkedCall["arguments"];
        TimeSpan timeout = _opts.ApprovalTimeout != TimeSpan.Zero ? _opts.ApprovalTimeout : TimeSpan.FromSeconds(60);
        var req = Base("approvalRequest");
        req["tool"] = name;
        req["arguments"] = Plain(args);
        req["world"] = Plain(checkedCall["world"]);
        req["callId"] = cid;
        req["timeoutSeconds"] = timeout.TotalSeconds;
        JsonObject made;
        try
        {
            made = Rules(req);
        }
        catch (Exception)
        {
            return (null, Refusal(name, "no_approval", cid, args));
        }
        var approve = _opts.Approve;
        if (approve == null) return (null, Refusal(name, "no_approval", cid, args));
        var request = new RobotApprovalRequest
        {
            Tool = name,
            RobotDid = _robotDid,
            CallId = cid,
            ActionId = Str(made["actionId"]),
            Expires = Str(made["expires"]),
            Arguments = made["arguments"] is JsonObject ma ? (JsonObject)ma.DeepClone() : new JsonObject(),
            World = made["world"] is JsonObject mw ? (JsonObject)mw.DeepClone() : null,
        };
        Task<JsonNode?> got = Task.Factory.StartNew(
            () => Try(() => Plain(approve(request)), out JsonNode? a) ? a : null,
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);
        var clock = Stopwatch.StartNew();
        JsonNode? answer = null;
        bool answered = false;
        while (!answered)
        {
            bool replaced;
            lock (_mu) replaced = ReplacedLocked(generation, cid);
            TimeSpan left = timeout - clock.Elapsed;
            if (replaced || left <= TimeSpan.Zero) break;
            TimeSpan step = TimeSpan.FromMilliseconds(20);
            if (left < step) step = left;
            if (got.Wait(step))
            {
                answer = got.Result;
                answered = true;
            }
        }
        lock (_mu)
        {
            if (ReplacedLocked(generation, cid)) return (null, Refusal(name, "superseded", cid, args));
            if (!answered || clock.Elapsed > timeout) answer = null;
            var check = Base("approval");
            check["actionId"] = request.ActionId;
            check["tool"] = name;
            check["callId"] = cid;
            check["arguments"] = Plain(args);
            check["answer"] = answer;
            check["used"] = _usedActions.Contains(request.ActionId);
            check["approvers"] = Plain(_opts.Approvers);
            check["threshold"] = _opts.Threshold != 0 ? _opts.Threshold : 1;
            check["expires"] = request.Expires;
            JsonObject verdict;
            try
            {
                verdict = Rules(check);
            }
            catch (Exception)
            {
                return (null, Refusal(name, "approval_not_valid", cid, args));
            }
            if (!IsTrue(verdict["ok"]))
            {
                return (null, verdict["decision"] is JsonObject d ? (JsonObject)d.DeepClone() : Refusal(name, "approval_not_valid", cid, args));
            }
            _usedActions.Add(request.ActionId);
            return (verdict["approvers"] is JsonArray who ? (JsonArray)who.DeepClone() : new JsonArray(), null);
        }
    }

    // ---- functions beside the guard ------------------------------------------

    private static byte[] RequireSeed(byte[] seed, string what)
    {
        if (seed is null || seed.Length != 32) throw new ArgumentException(what + " must be a 32-byte Ed25519 seed");
        return seed;
    }

    /// <summary>
    /// A signed message from the robot <paramref name="senderDid"/> (its
    /// 32-byte Ed25519 seed <paramref name="senderSeed"/> and its ML-DSA-44 key
    /// pair) to the robot whose DID is <paramref name="to"/>, read with
    /// <see cref="ReadPeerMessage"/>.
    /// </summary>
    public static JsonObject RobotPeerMessage(string senderDid, byte[] senderSeed, byte[] mldsaSecretKey, byte[] mldsaPublicKey, string to, string text)
    {
        return VouchRules.RobotToolRulesSigned(new JsonObject
        {
            ["fn"] = "peerMessage",
            ["to"] = to,
            ["text"] = text,
            ["nowMs"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        }, "sender", senderDid, RequireSeed(senderSeed, "senderSeed"), mldsaSecretKey, mldsaPublicKey);
    }

    /// <summary>
    /// A robot's grant for its tools (a RobotToolGrant), signed by the operator
    /// whose DID is <paramref name="operatorDid"/> and whose 32-byte Ed25519
    /// seed is <paramref name="operatorSeed"/>: a tool grant naming the tools
    /// the robot may call and a work area grant with its area and physical
    /// limits. Give it to <see cref="RobotTools"/>; the robot trusts the
    /// operator's pin. Both grants carry an Ed25519 proof and an ML-DSA proof,
    /// so the options name the operator's ML-DSA key pair, unless
    /// <see cref="RobotGrantOptions.PostQuantum"/> is false.
    /// </summary>
    public static JsonObject IssueRobotGrant(string operatorDid, byte[] operatorSeed, RobotGrantOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        var req = new JsonObject
        {
            ["fn"] = "issueGrant",
            ["robot"] = options.Robot,
            ["tools"] = Texts(options.Tools ?? Array.Empty<string>()),
            ["area"] = Plain(options.Area),
            ["validSeconds"] = (long)options.Valid.TotalSeconds,
            ["postQuantum"] = options.PostQuantum,
            ["nowMs"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        };
        if (options.Limits != null) req["limits"] = Plain(options.Limits);
        if (options.Rate != null) req["rate"] = Plain(options.Rate);
        if (options.NeedsApproval is { Count: > 0 }) req["needsApproval"] = Texts(options.NeedsApproval);
        if (!string.IsNullOrEmpty(options.Resource)) req["resource"] = options.Resource;
        if (!string.IsNullOrEmpty(options.GrantId)) req["grantId"] = options.GrantId;
        return VouchRules.RobotToolRulesSigned(req, "operator", operatorDid, RequireSeed(operatorSeed, "operatorSeed"),
            options.PostQuantum ? options.MldsaSecretKey : null, options.PostQuantum ? options.MldsaPublicKey : null);
    }

    /// <summary>
    /// Checks one motor command on the robot's side against a signed order
    /// from a hand-off tool (<see cref="RobotCall.Order"/>): no trusted stop,
    /// the order signed by <paramref name="robotDid"/> under a grant from
    /// someone in <paramref name="trust"/> (DIDs and pins) and holding now,
    /// both proofs checked, no revocation
    /// (<paramref name="statusLists"/> fetches a list by URL; null fetches
    /// none), the point inside the signed work area and the force, speed,
    /// people-near flag and zone inside the signed limits. When the order
    /// carries handOffLimits (another tool needs a person's approval), the
    /// command must fit them too, and those reasons start with
    /// "hand_off_limits: ". A hand-off order with no such limits, under a grant
    /// that names tools needing approval, is refused as order_not_verified,
    /// unless its own tool is on that list.
    /// </summary>
    public static MotorCheck CheckMotorCommand(JsonObject order, string robotDid, JsonObject trust, MotorCommand command, Func<string, JsonObject?>? statusLists = null)
    {
        if (command is null) throw new ArgumentNullException(nameof(command));
        DateTimeOffset at = command.Now ?? DateTimeOffset.Now;
        var req = new JsonObject
        {
            ["fn"] = "motorCheck",
            ["order"] = Plain(order),
            ["robot"] = robotDid,
            ["trust"] = Plain(trust),
            ["point"] = FiniteList(command.Point),
            ["nowMs"] = at.ToUnixTimeMilliseconds(),
            ["utcOffsetMinutes"] = (long)at.Offset.TotalMinutes,
            ["statusFetch"] = statusLists != null,
            ["postQuantum"] = command.PostQuantum,
        };
        if (command.RobotKey != null) req["robotKey"] = Plain(command.RobotKey);
        if (command.ForceN.HasValue) req["forceN"] = Plain(command.ForceN.Value);
        if (command.SpeedMps.HasValue) req["speedMps"] = Plain(command.SpeedMps.Value);
        if (command.NearHumans.HasValue) req["nearHumans"] = command.NearHumans.Value;
        if (command.Zone != null) req["zone"] = command.Zone;
        if (command.Stops != null)
        {
            req["stops"] = Plain(command.Stops);
            req["stopAuthorities"] = Plain(command.StopAuthorities);
            req["fleet"] = command.Fleet != null ? Texts(command.Fleet) : null;
        }
        var lists = new JsonObject();
        for (int round = 0; round < 8; round++)
        {
            req["statusLists"] = Plain(lists);
            JsonObject answer = Rules(req);
            if (Str(answer["next"]) == "fetch")
            {
                if (answer["urls"] is JsonArray urls)
                {
                    foreach (var u in urls)
                    {
                        string url = Str(u);
                        lists[url] = statusLists != null && Try(() => Plain(statusLists(url)), out JsonNode? got) ? got : null;
                    }
                }
                continue;
            }
            var reasons = new List<string>();
            if (answer["reasons"] is JsonArray rs)
            {
                foreach (var r in rs)
                {
                    if (r is JsonValue v && v.TryGetValue(out string? s)) reasons.Add(s);
                }
            }
            LogWarning(answer);
            return new MotorCheck { Ok = IsTrue(answer["ok"]), Reasons = reasons, Instruction = Str(answer["instruction"]) };
        }
        return new MotorCheck { Reasons = new[] { "status_unknown" } };
    }
}
