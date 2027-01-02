// Heartbeats (Specification §11): an agent proves every interval that it is
// still running and still itself, and a vitals service answers with a
// short-lived live pass the agent sends with each call.
//
//   - The agent: agent.Heartbeat(to) makes one signed heartbeat;
//     agent.StartHeartbeats(vitals, every) sends one every interval and keeps
//     agent.LivePass fresh; agent.StopHeartbeats() ends it.
//   - The vitals service: new Vitals(identity), then vitals.Check(heartbeat)
//     gives the signed live pass, or throws HeartbeatRefused saying why.
//   - CanaryChain: the chain of secrets that links one heartbeat to the next.
//
// Every rule runs in the Rust core, the same code as the Python reference and
// every other Vouch Protocol SDK. This file keeps the host's jobs: the clock,
// randomness, signing with the agent's keys, and the timer.
//
// New in 5.1.0: a heartbeat and a live pass each carry two signatures, Ed25519
// and ML-DSA. The vitals service checks the second one with the agent's ML-DSA
// key, which you give it beforehand (agentKeys or TrustAgent). postQuantum:
// false signs with the Ed25519 key alone.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;

namespace VouchProtocol.Core;

/// <summary>The core's heartbeat entry points, and what the host does around them.</summary>
internal static class HeartbeatCore
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern IntPtr vouch_heartbeat_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_canary_secret(out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_canary_commitment([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string secret, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_ed25519_sign([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string messageB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_grant_chain_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);

    /// <summary>The DID and, when it names one, the ML-DSA key of an agent's line.</summary>
    internal static (string Did, string? Mldsa) ReadAgentLine(string line)
    {
        var request = new JsonObject { ["fn"] = "readAgentLine", ["text"] = line };
        var answer = (JsonObject)JsonNode.Parse(Take(vouch_grant_chain_rules(Write(request), out IntPtr err), err))!;
        if (answer["error"] is JsonNode why) throw new VouchException(why.GetValue<string>());
        JsonNode read = answer["ok"]!;
        return (Text(read["did"]), read["delegateeKeys"]?["mldsa"]?.GetValue<string>());
    }

    /// <summary>The agent's ML-DSA key as a Multikey. Throws, saying what to do, when it holds none here.</summary>
    internal static string MldsaMultikey(AgentIdentity identity)
    {
        if (identity.HeldElsewhere || identity.MldsaPublicKeyB64 is not string key || identity.MldsaSecretKeyB64 is null)
            throw new VouchException(identity.Did
                + (identity.HeldElsewhere ? " has its key held elsewhere" : " holds no ML-DSA key")
                + ", so it cannot sign with both signatures. Add one: vouch init --add-post-quantum-key, "
                + "and load that identity, or set postQuantum: false to sign with the Ed25519 key alone");
        return Core.Multikey.EncodeMldsaPublic(Convert.FromBase64String(key));
    }

    /// <summary>Give a "signed" event the ML-DSA key pair: the core makes the second signature with it.</summary>
    internal static void AddMldsaKeys(AgentIdentity identity, JsonObject signed)
    {
        MldsaMultikey(identity); // says what is missing
        signed["mldsaSecretKey"] = identity.MldsaSecretKeyB64!;
        signed["mldsaPublicKey"] = identity.MldsaPublicKeyB64!;
    }

    private static readonly JsonDocumentOptions Reading = new() { MaxDepth = 256 };

    private static string Take(IntPtr result, IntPtr err)
    {
        if (result == IntPtr.Zero)
        {
            string message = err == IntPtr.Zero ? "unknown error" : (Marshal.PtrToStringUTF8(err) ?? "error");
            if (err != IntPtr.Zero) vouch_string_free(err);
            if (message.StartsWith("json error: ", StringComparison.Ordinal)) message = message.Substring("json error: ".Length);
            throw new VouchException(message);
        }
        string text = Marshal.PtrToStringUTF8(result) ?? string.Empty;
        vouch_string_free(result);
        return text;
    }

    /// <summary>
    /// One heartbeat rule of the core. The session and service state stay JSON
    /// text ("asText"), so no number in them is written back another way.
    /// </summary>
    internal static JsonObject Rules(JsonObject request)
    {
        string answer = Take(vouch_heartbeat_rules(Write(request), out IntPtr err), err);
        return (JsonObject)JsonNode.Parse(answer, documentOptions: Reading)!;
    }

    internal static string Write(JsonNode value) => value.ToJsonString(TrustNative.Writing);

    internal static string CanarySecret() => Take(vouch_canary_secret(out IntPtr err), err);

    internal static string CanaryCommitment(string secret) => Take(vouch_canary_commitment(secret, out IntPtr err), err);

    internal static string Ed25519Sign(string seedB64, byte[] message)
        => Take(vouch_ed25519_sign(seedB64, Convert.ToBase64String(message), out IntPtr err), err);

    internal static string Now()
        => DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    internal static string NewSessionId() => "urn:uuid:" + Guid.NewGuid().ToString("D");

    internal static string Multikey(AgentIdentity identity)
    {
        string key = identity.PublicKeyB64.Replace('-', '+').Replace('_', '/').TrimEnd('=');
        key = key.PadRight((key.Length + 3) / 4 * 4, '=');
        return Core.Multikey.EncodeEd25519Public(Convert.FromBase64String(key));
    }

    internal static JsonNode Addressed(IReadOnlyList<string> to)
    {
        if (to.Count == 1) return JsonValue.Create(to[0])!;
        var list = new JsonArray();
        foreach (string did in to) list.Add(JsonValue.Create(did));
        return list;
    }

    internal static string Text(JsonNode? value) => value!.GetValue<string>();

    internal static bool IsTrue(JsonNode? value) => value?.GetValueKind() == JsonValueKind.True;
}

/// <summary>
/// A vitals service refused a heartbeat. The message says why in plain words;
/// <see cref="Reasons"/> holds the codes, <see cref="Answer"/> the service's
/// whole answer.
/// </summary>
public sealed class HeartbeatRefused : Exception
{
    internal HeartbeatRefused(JsonObject answer)
        : base(answer["words"] is JsonValue words && words.TryGetValue(out string? said)
            ? said
            : "The vitals service refused this heartbeat.")
    {
        Answer = answer;
        Reasons = answer["reasons"] is JsonArray list
            ? list.OfType<JsonValue>()
                .Select(reason => reason.TryGetValue(out string? code) ? code : null)
                .OfType<string>().ToArray()
            : Array.Empty<string>();
    }

    public IReadOnlyList<string> Reasons { get; }

    public JsonObject Answer { get; }
}

/// <summary>
/// The agent's side of the canary chain: each heartbeat promises a fresh
/// secret (its commitment) and shows the secret promised the heartbeat before.
/// A vitals service checks each shown secret against the last promise, so a
/// second copy of the agent's key breaks the chain at once.
/// </summary>
public sealed class CanaryChain
{
    private string? _pending;

    /// <summary>The next step, without moving the chain. <see cref="Keep"/> the fresh secret once it was sent.</summary>
    public (string Commitment, string? Reveal, string Fresh) Peek()
    {
        string fresh = HeartbeatCore.CanarySecret();
        return (HeartbeatCore.CanaryCommitment(fresh), _pending, fresh);
    }

    /// <summary>Keep <paramref name="fresh"/> as the secret the next heartbeat shows.</summary>
    public void Keep(string fresh) => _pending = fresh;

    /// <summary>Move the chain one heartbeat on.</summary>
    public (string Commitment, string? Reveal) Next()
    {
        var (commitment, reveal, fresh) = Peek();
        Keep(fresh);
        return (commitment, reveal);
    }

    /// <summary>True when the next heartbeat shows a secret.</summary>
    public bool HasPendingReveal => _pending is not null;
}

/// <summary>
/// One agent's heartbeat session: it makes each heartbeat, signs it with the
/// agent's keys and keeps the canary chain going. A signer that fails moves
/// nothing: the next build makes the same heartbeat.
/// </summary>
public sealed class HeartbeatSession
{
    private readonly object _lock = new();
    private readonly AgentIdentity _identity;
    private string _state;
    private CanaryChain _chain = new();

    /// <summary>A session for one vitals service.</summary>
    public HeartbeatSession(AgentIdentity identity, string to, string? follow = null, bool postQuantum = true)
        : this(identity, new[] { to }, follow, postQuantum)
    {
    }

    /// <summary>
    /// A session for the vitals services <paramref name="to"/> (several make a
    /// quorum). <paramref name="follow"/> is the session this one follows, when
    /// it is known. <paramref name="postQuantum"/> (new in 5.1.0) false signs
    /// with the Ed25519 key alone, for a vitals service on an older version.
    /// Throws when <paramref name="to"/> names the agent itself, or no vitals
    /// service, or the agent holds no ML-DSA key and postQuantum is true.
    /// </summary>
    public HeartbeatSession(AgentIdentity identity, IReadOnlyList<string> to, string? follow = null, bool postQuantum = true)
    {
        _identity = identity;
        PostQuantum = postQuantum;
        var start = new JsonObject
        {
            ["fn"] = "agentStart",
            ["did"] = identity.Did,
            ["publicKey"] = HeartbeatCore.Multikey(identity),
            ["sessionId"] = HeartbeatCore.NewSessionId(),
            ["to"] = HeartbeatCore.Addressed(to),
            ["asText"] = true,
        };
        if (postQuantum) start["mldsaPublicKey"] = HeartbeatCore.MldsaMultikey(identity);
        else start["postQuantum"] = false;
        if (follow is not null) start["predecessor"] = new JsonObject { ["session"] = follow };
        _state = HeartbeatCore.Text(HeartbeatCore.Rules(start)["agent"]);
    }

    /// <summary>Whether this session signs with both keys (new in 5.1.0).</summary>
    public bool PostQuantum { get; }

    private JsonObject Step(JsonObject request)
        => HeartbeatCore.Rules(new JsonObject { ["fn"] = "agentStep", ["agent"] = _state, ["event"] = request });

    private JsonObject KeepStep(JsonObject request)
    {
        JsonObject result = Step(request);
        _state = HeartbeatCore.Text(result["agent"]);
        return result;
    }

    private JsonElement View(string name)
    {
        lock (_lock)
        {
            using JsonDocument state = JsonDocument.Parse(_state, new JsonDocumentOptions { MaxDepth = 256 });
            return state.RootElement.GetProperty(name).Clone();
        }
    }

    /// <summary>This session's id.</summary>
    public string SessionId => View("sessionId").GetString()!;

    /// <summary>The number of the next heartbeat in this session, from 0.</summary>
    public int IntervalIndex => View("intervalIndex").GetInt32();

    /// <summary>Record one action the agent took. The next heartbeat reports it.</summary>
    public void RecordAction(string action)
    {
        lock (_lock) KeepStep(new JsonObject { ["type"] = "record", ["actions"] = new JsonArray(JsonValue.Create(action)) });
    }

    /// <summary>Record one call the agent made, for the activity summary. The next heartbeat's lastCallAt is now.</summary>
    public void RecordApiCall(string endpoint, long tokens = 0, string? resource = null)
    {
        var call = new JsonObject { ["endpoint"] = endpoint, ["tokens"] = tokens, ["resource"] = resource };
        lock (_lock) KeepStep(new JsonObject { ["type"] = "record", ["calls"] = new JsonArray(call), ["now"] = HeartbeatCore.Now() });
    }

    private JsonObject Finish(JsonObject built)
    {
        if (built["sign"] is not JsonObject sign) throw new VouchException("no heartbeat waits for a signature");
        byte[] signature = _identity.SignBytes(Convert.FromBase64String(HeartbeatCore.Text(sign["signingInput"])));
        var signed = new JsonObject { ["type"] = "signed", ["signature"] = Convert.ToBase64String(signature) };
        if (sign["mldsaSigningInput"] is not null) HeartbeatCore.AddMldsaKeys(_identity, signed);
        JsonObject done = HeartbeatCore.Rules(new JsonObject
        {
            ["fn"] = "agentStep",
            ["agent"] = HeartbeatCore.Text(built["agent"]),
            ["event"] = signed,
        });
        _state = HeartbeatCore.Text(done["agent"]);
        return (JsonObject)done["request"]!.DeepClone();
    }

    /// <summary>The next heartbeat, signed. Send it to the vitals service.</summary>
    public JsonObject Build() => Build(end: false);

    // With end, the session's last heartbeat.
    internal JsonObject Build(bool end)
    {
        lock (_lock)
        {
            var (commitment, reveal, fresh) = _chain.Peek();
            var request = new JsonObject
            {
                ["type"] = "build",
                ["now"] = HeartbeatCore.Now(),
                ["commitment"] = commitment,
                ["reveal"] = reveal,
            };
            if (end) request["end"] = true;
            JsonObject heartbeat = Finish(Step(request));
            _chain.Keep(fresh);
            return heartbeat;
        }
    }

    // Give a session that opens under a job card its key, before its first
    // heartbeat is built. last is the last key; gives back the session's.
    internal JsonNode? KeyFor(JsonObject card, JsonNode? last)
    {
        lock (_lock)
        {
            JsonObject made = Job.Ask("job.sessionKeyFor", ("agent", _state), ("card", card.DeepClone()), ("last", last?.DeepClone()));
            if (made["event"] is not JsonObject step) return last;
            KeepStep((JsonObject)step.DeepClone());
            return made["key"]?.DeepClone();
        }
    }

    /// <summary>The last heartbeat again, dated at least a second later.</summary>
    public JsonObject Retry()
    {
        lock (_lock) return Finish(Step(new JsonObject { ["type"] = "resend", ["now"] = HeartbeatCore.Now() }));
    }

    // What the heartbeat timer does about the service's answer to the heartbeat
    // sent last, decided by the core: confirm it, start a new session, or
    // report a problem and send the same heartbeat again.
    internal (string Outcome, bool Resend, string? Problem) ReadAnswer(JsonObject answer)
    {
        lock (_lock)
        {
            JsonObject result = KeepStep(new JsonObject
            {
                ["type"] = "answer",
                ["answer"] = answer.DeepClone(),
                ["newSessionId"] = HeartbeatCore.NewSessionId(),
            });
            string outcome = HeartbeatCore.Text(result["outcome"]);
            if (outcome == "newSession") _chain = new CanaryChain();
            return (outcome, HeartbeatCore.IsTrue(result["resend"]), result["problem"]?.GetValue<string>());
        }
    }

    /// <summary>Start a new session that follows this one (or <paramref name="follow"/>). Returns its id.</summary>
    public string StartNewSession(string? follow = null)
    {
        var request = new JsonObject { ["type"] = "newSession", ["sessionId"] = HeartbeatCore.NewSessionId() };
        if (follow is not null) request["follow"] = follow;
        lock (_lock)
        {
            KeepStep(request);
            _chain = new CanaryChain();
            return SessionId;
        }
    }

    /// <summary>A vitals service accepted a heartbeat of <paramref name="sessionId"/>.</summary>
    public void Confirm(string sessionId)
    {
        lock (_lock) KeepStep(new JsonObject { ["type"] = "confirm", ["sessionId"] = sessionId });
    }

    /// <summary>Refuse another vitals service than this session's.</summary>
    public void CheckTo(string to) => CheckTo(new[] { to });

    /// <summary>Refuse other vitals services than this session's.</summary>
    public void CheckTo(IReadOnlyList<string> to)
    {
        lock (_lock) Step(new JsonObject { ["type"] = "to", ["to"] = HeartbeatCore.Addressed(to) });
    }
}

/// <summary>
/// A vitals service: it checks heartbeats and signs live passes with its own
/// identity. It never gives a live pass to a heartbeat from its own DID or its
/// own key, so an agent cannot vouch for itself.
/// </summary>
public sealed class Vitals
{
    private readonly object _lock = new();
    private readonly AgentIdentity _identity;
    private string _state;

    /// <summary>
    /// <paramref name="every"/> is the heartbeat interval in seconds (60 by
    /// default). <paramref name="settings"/> holds other settings by their JSON
    /// names: maxMissed, livePassValidity, sessionLineage, agents and the rest.
    /// Throws when a setting cannot be used.
    /// <para>
    /// New in 5.1.0: live passes carry both signatures, and a heartbeat needs
    /// both. <paramref name="agentKeys"/> are the lines of the agents whose
    /// heartbeats the service takes (<c>agent.AgentLine()</c>, what
    /// <c>vouch whoami --keys</c> prints); <see cref="TrustAgent(string)"/> adds
    /// one later. <paramref name="postQuantum"/> false signs live passes with
    /// the Ed25519 key alone, for guards on an older version.
    /// <paramref name="requirePostQuantum"/> false takes heartbeats with one
    /// signature, from agents on an older version. Throws when the identity
    /// holds no ML-DSA key and postQuantum is not false.
    /// </para>
    /// </summary>
    public Vitals(AgentIdentity identity, double? every = null, JsonObject? settings = null,
        bool? postQuantum = null, bool? requirePostQuantum = null, IReadOnlyList<string>? agentKeys = null)
    {
        JsonObject all = settings is null ? new JsonObject() : (JsonObject)settings.DeepClone();
        foreach (string own in new[] { "did", "ownKey", "ownMldsaKey", "refuseOwn", "verificationMethod" })
            if (all.ContainsKey(own))
                throw new VouchException($"a vitals service takes {own} from its identity: leave it out");
        if (every is double seconds)
        {
            if (!(double.IsFinite(seconds) && seconds > 0))
                throw new VouchException("every must be a number of seconds above 0");
            all["interval"] = seconds;
        }
        if (!all.ContainsKey("requireAudience")) all["requireAudience"] = true;
        bool Chosen(string name, bool? option)
        {
            if (option is bool value) all[name] = value;
            if (!all.ContainsKey(name)) all[name] = true;
            return all[name]?.GetValueKind() != JsonValueKind.False;
        }
        Chosen("requirePostQuantum", requirePostQuantum);
        if (Chosen("postQuantum", postQuantum)) all["ownMldsaKey"] = HeartbeatCore.MldsaMultikey(identity);
        all["did"] = identity.Did;
        all["ownKey"] = HeartbeatCore.Multikey(identity);
        all["refuseOwn"] = true;
        _identity = identity;
        _state = HeartbeatCore.Text(HeartbeatCore.Rules(new JsonObject
        {
            ["fn"] = "vitalsStart",
            ["settings"] = all,
            ["now"] = HeartbeatCore.Now(),
            ["asText"] = true,
        })["vitals"]);
        if (agentKeys is not null)
            foreach (string line in agentKeys) TrustAgent(line);
    }

    /// <summary>
    /// Know one more agent (new in 5.1.0): its line (<c>agent.AgentLine()</c>,
    /// what <c>vouch whoami --keys</c> prints). Take it from the agent's owner,
    /// never from a heartbeat.
    /// </summary>
    public void TrustAgent(string agentLine)
    {
        var (did, mldsa) = HeartbeatCore.ReadAgentLine(agentLine);
        if (mldsa is null)
            throw new VouchException(did + " names no ML-DSA key: give the agent's line (vouch whoami --keys), or its keys");
        TrustAgent(did, mldsa);
    }

    /// <summary>The same for an agent's identity in this program.</summary>
    public void TrustAgent(AgentIdentity agent)
        => TrustAgent(agent.Did, agent.MldsaPublicKeyB64 is null ? null : HeartbeatCore.MldsaMultikey(agent),
            HeartbeatCore.Multikey(agent));

    /// <summary>
    /// The same from the keys themselves, as Multikeys: the ML-DSA key
    /// ("u...", what <c>vouch whoami --mldsa-key</c> prints), and the Ed25519
    /// key too for a DID that is not a did:key.
    /// </summary>
    public void TrustAgent(string did, string? mldsa, string? ed25519 = null)
    {
        var keys = new JsonObject();
        if (mldsa is not null) keys["mldsa"] = mldsa;
        if (ed25519 is not null) keys["ed25519"] = ed25519;
        Step(new JsonObject { ["type"] = "trustAgent", ["did"] = did, ["keys"] = keys });
    }

    /// <summary>The service's DID: what agents name in <c>agent.Heartbeat(to)</c>.</summary>
    public string Did => _identity.Did;

    private JsonObject Step(JsonObject request)
    {
        lock (_lock)
        {
            JsonObject result = HeartbeatCore.Rules(new JsonObject
            {
                ["fn"] = "vitalsStep",
                ["vitals"] = _state,
                ["now"] = HeartbeatCore.Now(),
                ["event"] = request,
            });
            _state = HeartbeatCore.Text(result["vitals"]);
            return (JsonObject)result["answer"]!.DeepClone();
        }
    }

    /// <summary>
    /// The service's answer to one heartbeat: <c>{"ok": true, "livePass"}</c>
    /// with the signed live pass, or <c>{"ok": false, "reasons", "words"}</c>.
    /// </summary>
    public JsonObject Answer(JsonObject heartbeat) => Answer(HeartbeatCore.Write(heartbeat));

    /// <summary>The same, for a heartbeat as JSON text.</summary>
    public JsonObject Answer(string heartbeat)
    {
        JsonObject answer = Step(new JsonObject { ["type"] = "heartbeat", ["request"] = heartbeat });
        JsonNode? sign = answer["sign"];
        answer.Remove("sign");
        if (!HeartbeatCore.IsTrue(answer["ok"]) || sign is null) return answer;
        byte[] signature = _identity.SignBytes(Convert.FromBase64String(HeartbeatCore.Text(sign["signingInput"])));
        var finished = new JsonObject
        {
            ["type"] = "signed",
            ["livePass"] = answer["livePass"]!.DeepClone(),
            ["proof"] = sign["proof"]!.DeepClone(),
            ["signature"] = Convert.ToBase64String(signature),
        };
        if (sign["mldsaSigningInput"] is not null) HeartbeatCore.AddMldsaKeys(_identity, finished);
        JsonObject signed = Step(finished);
        answer["livePass"] = signed["livePass"]!.DeepClone();
        return answer;
    }

    /// <summary>
    /// Check one heartbeat and give back the signed live pass. Throws
    /// <see cref="HeartbeatRefused"/> when the service refuses it.
    /// </summary>
    public JsonObject Check(JsonObject heartbeat) => Check(HeartbeatCore.Write(heartbeat));

    /// <summary>The same, for a heartbeat as JSON text.</summary>
    public JsonObject Check(string heartbeat)
    {
        JsonObject answer = Answer(heartbeat);
        if (HeartbeatCore.IsTrue(answer["ok"]) && answer["livePass"] is JsonObject pass)
            return (JsonObject)pass.DeepClone();
        throw new HeartbeatRefused(answer);
    }

    /// <summary>Take a newer authority state about an agent. Says whether it was kept, and why.</summary>
    public (bool Kept, string Reason) PushAuthorityState(JsonObject state)
    {
        JsonObject answer = Step(new JsonObject { ["type"] = "authorityState", ["state"] = state.DeepClone() });
        return (HeartbeatCore.IsTrue(answer["kept"]), answer["reason"]?.GetValue<string>() ?? "");
    }

    /// <summary>The operator's reset of one session. True when it was latched.</summary>
    public bool ResetSession(string agentDid, string sessionId)
        => HeartbeatCore.IsTrue(Step(new JsonObject { ["type"] = "reset", ["did"] = agentDid, ["sessionId"] = sessionId })["wasLatched"]);

    /// <summary>The operator's reset after an agent rotated its key. True when it was frozen.</summary>
    public bool RotateAgentKey(string agentDid, string newKey)
    {
        JsonObject answer = Step(new JsonObject { ["type"] = "reset", ["did"] = agentDid, ["newKey"] = newKey });
        if (answer["error"] is JsonValue error) throw new VouchException(error.GetValue<string>());
        return HeartbeatCore.IsTrue(answer["wasFrozen"]);
    }

    /// <summary>The operator's reset of the authority records kept for an agent. Returns how many went.</summary>
    public int ResetAuthority(string agentDid, string? issuer = null)
        => Step(new JsonObject { ["type"] = "reset", ["did"] = agentDid, ["authorityIssuer"] = issuer ?? "*" })["dropped"]!.GetValue<int>();

    /// <summary>What the service keeps of one session, or null.</summary>
    public JsonObject? SessionState(string agentDid, string sessionId)
        => Step(new JsonObject { ["type"] = "session", ["did"] = agentDid, ["sessionId"] = sessionId })["session"]?.DeepClone() as JsonObject;

    /// <summary>The sessions the service keeps.</summary>
    public IReadOnlyList<string> KnownSessions()
        => ((JsonArray)Step(new JsonObject { ["type"] = "sessions" })["sessions"]!).Select(HeartbeatCore.Text).ToArray();

    /// <summary>An agent's lineage records: its chain head, frozen keys and proofs.</summary>
    public JsonObject Lineage(string agentDid) => Step(new JsonObject { ["type"] = "lineage", ["did"] = agentDid });
}

public partial class AgentIdentity
{
    // One agent's heartbeats, by DID.
    private sealed class Beats
    {
        public required HeartbeatSession Session { get; init; }
        public JsonObject? LivePass;
        public Thread? Timer;
        public ManualResetEventSlim? Stop;
        public bool Resend;
        public readonly object JobLock = new();  // taken before the session's own lock
        public JobBeats? Job;
    }

    private static readonly object BeatsLock = new();
    private static readonly Dictionary<string, Beats> BeatsByDid = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, string> EndedSessions = new(StringComparer.Ordinal);
    // The key of each of those that had one.
    private static readonly Dictionary<string, JsonNode> EndedKeys = new(StringComparer.Ordinal);

    // The raw signature of the bytes a heartbeat rule hands back to sign.
    internal byte[] SignBytes(byte[] input)
    {
        if (_backend is null) return Convert.FromBase64String(HeartbeatCore.Ed25519Sign(_seedB64, input));
        try
        {
            return _backend(input) ?? Array.Empty<byte>();
        }
        catch (Exception e) when (e is not VouchException)
        {
            throw new VouchException("the signing backend did not sign");
        }
    }

    // Called with BeatsLock held.
    private Beats BeatsFor(IReadOnlyList<string> to, bool? postQuantum)
    {
        if (BeatsByDid.TryGetValue(_did, out Beats? beats))
        {
            bool opened = beats.Session.PostQuantum;
            if (postQuantum is bool asked && asked != opened)
                throw new VouchException("This agent's heartbeat session was opened with postQuantum: "
                    + (opened ? "true" : "false") + ". Call agent.StopHeartbeats() first.");
            beats.Session.CheckTo(to);
            return beats;
        }
        var session = new HeartbeatSession(this, to, EndedSessions.GetValueOrDefault(_did), postQuantum ?? true);
        return BeatsByDid[_did] = new Beats { Session = session };
    }

    /// <summary>
    /// One signed heartbeat for the vitals service <paramref name="to"/> (its
    /// DID). Send it to the service: <c>vitals.Check(heartbeat)</c> gives the
    /// live pass. With <paramref name="retry"/>, the last heartbeat again with
    /// a fresh time (after a failed send or a lost answer). Throws when
    /// <paramref name="to"/> names this agent, or another vitals service than
    /// the first call named (call <see cref="StopHeartbeats"/> first to move).
    /// It has both signatures. <paramref name="postQuantum"/> (new in 5.1.0)
    /// false signs with the Ed25519 key alone, for a service on an older
    /// version.
    /// </summary>
    public JsonObject Heartbeat(string to, bool retry = false, bool? postQuantum = null) => Heartbeat(new[] { to }, retry, postQuantum);

    /// <summary>The same, for several vitals services (a quorum).</summary>
    public JsonObject Heartbeat(IReadOnlyList<string> to, bool retry = false, bool? postQuantum = null)
    {
        Beats beats;
        lock (BeatsLock)
        {
            beats = BeatsFor(to, postQuantum);
            if (beats.Timer is not null)
                throw new VouchException("This agent's heartbeats run on a timer. Read agent.LivePass, or call agent.StopHeartbeats() first.");
        }
        return retry ? beats.Session.Retry() : beats.Session.Build();
    }

    /// <summary>
    /// Send a heartbeat to <paramref name="vitals"/> now and then every
    /// <paramref name="every"/> seconds, until <see cref="StopHeartbeats"/>.
    /// <see cref="LivePass"/> is the latest live pass.
    /// <paramref name="onProblem"/> hears each refusal or failed send in plain
    /// words. The first heartbeat has been answered when this returns.
    /// </summary>
    public void StartHeartbeats(Vitals vitals, double every = 60, Action<string>? onProblem = null, bool? postQuantum = null)
        => StartHeartbeats(vitals.Did, vitals.Answer, every, onProblem, postQuantum);

    /// <summary>
    /// The same, for a vitals service elsewhere: <paramref name="did"/> is its
    /// DID, and <paramref name="send"/> delivers a heartbeat and gives back the
    /// service's answer.
    /// </summary>
    public void StartHeartbeats(string did, Func<JsonObject, JsonObject> send, double every = 60, Action<string>? onProblem = null,
        bool? postQuantum = null)
        => StartBeats(did, send, every, onProblem, null, postQuantum);

    private void StartBeats(string did, Func<JsonObject, JsonObject> send, double every, Action<string>? onProblem, JobBeats? job,
        bool? postQuantum = null)
    {
        if (!(double.IsFinite(every) && every > 0))
            throw new VouchException("every must be a number of seconds above 0");
        TimeSpan wait = TimeSpan.FromMilliseconds(Math.Clamp(every * 1000, 1, TimeSpan.MaxValue.TotalMilliseconds / 2));
        var stop = new ManualResetEventSlim();
        var first = new ManualResetEventSlim();
        lock (BeatsLock)
        {
            Beats beats = BeatsFor(new[] { did }, postQuantum);
            if (beats.Timer is not null) throw new VouchException("This agent's heartbeats already run on a timer");
            beats.Stop = stop;
            if (job is not null)
            {
                job.Key = EndedKeys.GetValueOrDefault(_did);
                beats.Job = job;
            }
            beats.Timer = new Thread(() =>
            {
                try
                {
                    Tell(onProblem, Beat(beats, send));
                }
                finally
                {
                    first.Set();
                }
                while (!Waited(stop, wait)) Tell(onProblem, Beat(beats, send));
            })
            { IsBackground = true, Name = "vouch-heartbeats" };
            beats.Timer.Start();
        }
        first.Wait();
    }

    // Wait the whole interval, or until stopped (then true). One wait takes at
    // most about 24 days, so a longer interval waits in parts.
    private static bool Waited(ManualResetEventSlim stop, TimeSpan wait)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        for (TimeSpan left = wait; left > TimeSpan.Zero; left = wait - clock.Elapsed)
        {
            if (stop.Wait(left.TotalMilliseconds >= int.MaxValue ? TimeSpan.FromMilliseconds(int.MaxValue - 1) : left)) return true;
        }
        return false;
    }

    private static void Tell(Action<string>? onProblem, string? problem)
    {
        if (problem is null) return;
        try
        {
            onProblem?.Invoke(problem);
        }
        catch (Exception)
        {
            // A failing handler must not stop the heartbeats.
        }
    }

    // One turn of the timer: the problem in plain words, or null. Nothing is
    // thrown, since an error on the timer's thread would end the program.
    private static string? Beat(Beats beats, Func<JsonObject, JsonObject> send)
    {
        try
        {
            if (!beats.Resend)
            {
                lock (beats.JobLock)
                {
                    if (beats.Job is JobBeats job) job.Key = beats.Session.KeyFor(job.Card, job.Key);
                }
            }
            JsonObject heartbeat = beats.Resend ? beats.Session.Retry() : beats.Session.Build();
            JsonObject answer;
            try
            {
                answer = send(heartbeat);
            }
            catch (Exception e)
            {
                beats.Resend = true;
                return "the heartbeat was not delivered: " + e.Message;
            }
            // Until the answer is read as accepted, the next beat sends this one again.
            beats.Resend = true;
            var (outcome, resend, problem) = beats.Session.ReadAnswer(answer);
            beats.Resend = resend;
            if (outcome != "pass") return problem;
            if (answer["livePass"] is JsonObject pass)
            {
                var kept = (JsonObject)pass.DeepClone();
                lock (BeatsLock) beats.LivePass = kept;
                return null;
            }
            return "the answer carries no live pass";
        }
        catch (Exception e)
        {
            return e.Message;
        }
    }

    /// <summary>Stop the heartbeats. The next session follows the one that ended.</summary>
    public void StopHeartbeats()
    {
        Beats? beats;
        lock (BeatsLock)
        {
            if (!BeatsByDid.Remove(_did, out beats)) return;
        }
        beats.Stop?.Set();
        // A handler on the timer's own thread may stop it: that thread ends by itself.
        if (beats.Timer is not null && beats.Timer != Thread.CurrentThread) beats.Timer.Join();
        string ended = beats.Session.SessionId;
        JsonNode? key = LastJobBeat(beats, ended);
        lock (BeatsLock)
        {
            EndedSessions[_did] = ended;
            if (key is not null) EndedKeys[_did] = key;
        }
    }

    /// <summary>The latest live pass the heartbeat timer got, while it is valid, or null.</summary>
    public JsonObject? LivePass
    {
        get
        {
            lock (BeatsLock)
            {
                if (!BeatsByDid.TryGetValue(_did, out Beats? beats) || beats.LivePass is null) return null;
                return DateTimeOffset.TryParse(beats.LivePass["validUntil"]?.ToString(), CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal, out DateTimeOffset until) && until > DateTimeOffset.UtcNow
                    ? (JsonObject)beats.LivePass.DeepClone()
                    : null;
            }
        }
    }
}
