using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>What <see cref="AgentIdentity.Sign(string, string, string, SignOptions)"/> can also say.</summary>
public sealed class SignOptions
{
    /// <summary>What the action spends. Needed under a grant that caps spending.</summary>
    public double? Amount { get; init; }

    /// <summary>How long the credential lasts, in place of the identity's own default.</summary>
    public int? ValidSeconds { get; init; }

    /// <summary>This agent's own score, from 0 to 100.</summary>
    public int? ReputationScore { get; init; }

    /// <summary>The grant, or the grant chain, you sign under, as JSON. Left out, it is the one VOUCH_GRANT names, if any.</summary>
    public string? ParentCredential { get; init; }

    /// <summary>A proof for each post-quantum key the identity holds, next to the Ed25519 proof. Default: true. False signs with the Ed25519 key alone. It never makes a key up.</summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>What <see cref="AgentIdentity.Delegate"/> can also say.</summary>
public sealed class DelegateOptions
{
    /// <summary>The most one action under the grant may spend.</summary>
    public double? MaxSpend { get; init; }

    public int? ValidSeconds { get; init; }

    public int? ReputationScore { get; init; }

    /// <summary>The grant you hold, to pass on part of it.</summary>
    public string? ParentCredential { get; init; }

    /// <summary>Sign the grant with the post-quantum keys too. Default: true. False signs with the Ed25519 key alone.</summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>What <see cref="AgentIdentity.SignAgentCard"/> can also say.</summary>
public sealed class AgentCardOptions
{
    /// <summary>The grant, or the grant chain, to sign under, as JSON. Left out, the card is signed under none: the one VOUCH_GRANT names is for calls.</summary>
    public string? ParentCredential { get; init; }

    /// <summary>How long the credential lasts. Left out, 30 days for a card that lists the extension (the most a guard takes by default), and the identity's own default for any other card.</summary>
    public int? ValidSeconds { get; init; }

    /// <summary>Sign the card with the post-quantum keys too. Default: true. False signs with the Ed25519 key alone.</summary>
    public bool PostQuantum { get; init; } = true;
}

/// <summary>How <see cref="AgentIdentity.VerifyWithOptions"/> judges a credential.</summary>
public sealed class AgentVerifyOptions
{
    /// <summary>The DIDs that may start a chain of grants. Left out, they are this identity and the issuers it trusts.</summary>
    public IReadOnlyList<string>? TrustedRoot { get; init; }

    /// <summary>Refuse a credential with no post-quantum proof. Default: true. False accepts the Ed25519 proof alone while no ML-DSA key is known for the issuer; a known key always needs its proof.</summary>
    public bool RequirePostQuantum { get; init; } = true;

    public IReadOnlyList<string>? RequireSuites { get; init; }

    public string? ExpectedResource { get; init; }

    /// <summary>DID documents you fetched: DID to document, as JSON text. Nothing is fetched for you.</summary>
    public IReadOnlyDictionary<string, string>? Documents { get; init; }

    /// <summary>Status lists you fetched: URL to list, as JSON text. A list not given counts as a failed fetch.</summary>
    public IReadOnlyDictionary<string, string>? StatusLists { get; init; }
}

/// <summary>
/// Ergonomic developer-experience layer over <see cref="Vouch"/>.
///
/// Mirrors the Agent helper in the Python and TypeScript SDKs: one object that
/// holds an identity and signs and verifies, so callers do not build credential
/// JSON or pass seeds and public keys around by hand. The credential body is
/// built in-language, the same way the Python, TypeScript, and Go SDKs build it,
/// and the crypto goes through the core. The wire format is unchanged.
/// </summary>
public sealed partial class AgentIdentity
{
    private const int DefaultExpirySeconds = 300;

    private readonly string _did;
    private readonly string _seedB64;
    private readonly string _publicB64;
    private readonly int _defaultExpiry;
    // Issuers this agent trusts (DID to base64 Ed25519 key), and the
    // short-lived credentials it has accepted (replay key to keep-until).
    // Shared by everything that verifies through this agent.
    private readonly Dictionary<string, string> _trusted = new(StringComparer.Ordinal);
    // The ML-DSA keys pinned with Trust: DID to the key in base64, and as a Multikey.
    private readonly Dictionary<string, (string B64, string Multikey)> _trustedMldsa = new(StringComparer.Ordinal);
    private readonly ReplayMemory _seen = new();
    private readonly object _lock = new();
    // The clock the replay mark reads, in seconds since the epoch, with the
    // part of a second. Tests set another one.
    private Func<double> _markClock = () => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;

    // Keys from
    // outside are checked here, so no way of loading them can skip it.
    private AgentIdentity(string did, string seedB64, string publicB64, int defaultExpiry, bool freshKeys = false)
    {
        _did = did;
        _seedB64 = seedB64;
        _publicB64 = publicB64;
        _defaultExpiry = defaultExpiry;
        if (!freshKeys && !ChecksWhatItSigns())
            throw new VouchException("the DID, the seed and the public key do not belong together");
    }

    // An identity can check what it signs. The core refuses a did:key that is
    // another key's, and a public key that is not the seed's. Some DIDs the core
    // does not take as a trusted name (a did:web on an IP address, say): for
    // those the one-key check shows the public key is the seed's.
    // The one-key check: the Ed25519 proof under this public key, with no
    // post-quantum proof asked for (this check signs with Ed25519 alone).
    private static bool SignedBy(string credentialJson, string publicB64)
    {
        using JsonDocument doc = JsonDocument.Parse(Vouch.VerifyWithKeys(credentialJson,
            new VerifyOptions { PublicKeyB64 = publicB64, RequirePostQuantum = false }));
        return doc.RootElement.TryGetProperty("valid", out JsonElement valid) && valid.ValueKind == JsonValueKind.True;
    }

    private bool ChecksWhatItSigns()
    {
        if (_did is null || _seedB64 is null || !IsKeyText(_publicB64)) return false;
        try
        {
            string signed = SignPlain("check", "self", "self", DefaultExpirySeconds);
            return Verify(signed, StatusCheck.ByCaller, requirePostQuantum: false).Valid
                || (!_did.StartsWith("did:key:", StringComparison.Ordinal) && SignedBy(signed, _publicB64));
        }
        catch (VouchException)
        {
            return false;
        }
    }

    /// <summary>
    /// Mint a fresh identity: an Ed25519 key, and an ML-DSA key for post-quantum
    /// signing. With a domain it is did:web, without one did:key.
    /// <paramref name="postQuantumSuite"/> picks the ML-DSA level:
    /// "mldsa44-jcs-2024" (ML-DSA-44, the default) or "mldsa65-jcs-2024"
    /// (ML-DSA-65). An empty one makes an identity with the Ed25519 key alone.
    /// Its DID holds only the Ed25519 key, so a verifier pins the ML-DSA key
    /// with <see cref="Trust"/>.
    /// </summary>
    public static AgentIdentity Create(string? domain = null, int defaultExpirySeconds = DefaultExpirySeconds,
        string postQuantumSuite = "mldsa44-jcs-2024")
    {
        var suites = new JsonArray();
        if (!string.IsNullOrEmpty(postQuantumSuite)) suites.Add(JsonValue.Create(postQuantumSuite));
        var keys = (JsonObject)Rules(new JsonObject
        {
            ["fn"] = "create",
            ["postQuantumSuites"] = suites,
        })["keys"]!;
        string did = !string.IsNullOrEmpty(domain) ? $"did:web:{domain}" : Text(keys, "did");
        var agent = new AgentIdentity(did, Text(keys, "ed25519Seed"), Text(keys, "ed25519PublicKey"),
            defaultExpirySeconds, freshKeys: true);
        agent._extra = PostQuantumKeys(keys);
        return agent;
    }

    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern IntPtr vouch_identity_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_identity_store([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_grant_chain_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_check_structure_only([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);

    // One call of the core. An answer that is a refusal is thrown.
    private static JsonObject Call(Func<string, (IntPtr, IntPtr)> run, JsonObject request)
        => Call(run, JsonText: request.ToJsonString());

    private static JsonObject Call(Func<string, (IntPtr, IntPtr)> run, string JsonText)
    {
        (IntPtr result, IntPtr err) = run(JsonText);
        if (result == IntPtr.Zero)
        {
            string message = err == IntPtr.Zero ? "unknown error" : (Marshal.PtrToStringUTF8(err) ?? "error");
            if (err != IntPtr.Zero) vouch_string_free(err);
            throw new VouchException(message);
        }
        string text = Marshal.PtrToStringUTF8(result)!;
        vouch_string_free(result);
        var answer = (JsonObject)JsonNode.Parse(text)!;
        if (answer["refusal"] is JsonValue said) throw new VouchException(said.GetValue<string>());
        return answer;
    }

    private static JsonObject Rules(JsonObject request)
        => Call(text => { IntPtr r = vouch_identity_rules(text, out IntPtr e); return (r, e); }, request);

    // The keystore, VOUCH_KEY and VOUCH_GRANT. The environment is handed over,
    // as a change made in .NET does not reach the native library. PATH and the
    // session bus let the core find the OS vault on Linux (secret-tool,
    // systemd-creds).
    private static JsonObject Store(JsonObject request)
    {
        var env = new JsonObject();
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            string name = (string)entry.Key;
            if (name.StartsWith("VOUCH_", StringComparison.Ordinal)
                || name is "HOME" or "USERPROFILE" or "PATH" or "XDG_RUNTIME_DIR" or "DBUS_SESSION_BUS_ADDRESS")
                env[name] = (string?)entry.Value;
        }
        request["env"] = env;
        return Call(text => { IntPtr r = vouch_identity_store(text, out IntPtr e); return (r, e); }, request);
    }

    // The post-quantum keys of a saved identity, and the function that signs
    // for a key held elsewhere.
    private JsonObject _extra = new();
    private Func<byte[], byte[]>? _backend;

    // The grant chain this identity works under (root first), when it was made
    // by Helper or as a replica, or was given its job card once: what it signs under when no
    // parent credential is given.
    private JsonArray? _held;

    /// <summary>
    /// The identity this computer saved, the one <c>vouch init</c> made: the key
    /// VOUCH_KEY names, else the identity <paramref name="did"/> (or VOUCH_DID)
    /// names in the keystore, else the only one saved there. A locked identity
    /// opens with VOUCH_KEY_PASSPHRASE. Several saved and none chosen throws.
    /// </summary>
    public static AgentIdentity Load(string? did = null)
    {
        JsonObject keys = SavedKeys(did);
        var agent = new AgentIdentity(Text(keys, "did"), Text(keys, "ed25519Seed"), Text(keys, "ed25519PublicKey"),
            DefaultExpirySeconds, freshKeys: true);
        agent._extra = PostQuantumKeys(keys);
        return agent;
    }

    private static JsonObject SavedKeys(string? did)
        => (JsonObject)Store(new JsonObject { ["fn"] = "load", ["did"] = did })["keys"]!;

    private static string Text(JsonObject value, string name) => value[name]!.GetValue<string>();

    private static JsonObject PostQuantumKeys(JsonObject keys)
    {
        var extra = new JsonObject();
        foreach (string name in new[] { "mldsaSecretKey", "mldsaPublicKey", "slhdsa128SecretKey", "slhdsa128PublicKey", "other" })
            if (keys[name] is JsonNode value) extra[name] = value.DeepClone();
        return extra;
    }


    private void Adopt(JsonObject extra, Func<byte[], byte[]>? backend)
    {
        _extra = extra;
        _backend = backend;
    }

    // The public key of an identity whose key is held elsewhere, checked.
    private static string PublicKeyOfBackend(string did, string publicKey, Func<byte[], byte[]> sign)
    {
        if (sign is null) throw new VouchException("FromBackend needs a function that signs");
        return Text(Rules(new JsonObject { ["fn"] = "publicKey", ["text"] = publicKey }), "publicKey");
    }

    // The core judges the DID and the key as it will when it signs.
    private void CheckBackend() => Prepare(Intent("check", "self", "self"));

    /// <summary>
    /// An identity whose Ed25519 key is held elsewhere (a cloud key service, a
    /// hardware key) and never comes here. <paramref name="publicKey"/> is a
    /// Multikey, a JWK or PEM text. <paramref name="sign"/> gets the 64 bytes to
    /// sign and gives back the 64-byte signature, which is checked before the
    /// credential is handed out. It signs, delegates and verifies; it cannot
    /// sign post-quantum or be saved.
    /// </summary>
    public static AgentIdentity FromBackend(string did, string publicKey, Func<byte[], byte[]> sign)
    {
        var agent = new AgentIdentity(did, "", PublicKeyOfBackend(did, publicKey, sign), DefaultExpirySeconds, freshKeys: true);
        agent._backend = sign;
        agent.CheckBackend();
        return agent;
    }

    /// <summary>
    /// Save this identity in the keystore (~/.vouch/keys) or in <paramref name="keyDir"/>,
    /// locked with <paramref name="passphrase"/>. With none a random lock is made
    /// and kept in the OS vault (macOS Keychain, Windows DPAPI, systemd-creds or
    /// the Secret Service on Linux), else VOUCH_KEY_PASSPHRASE locks it; with
    /// neither, nothing is saved and the error says what to do. Returns where.
    /// </summary>
    public string Save(string? passphrase = null, string? keyDir = null)
    {
        if (_backend is not null)
            throw new VouchException($"the key of {_did} is held elsewhere, so there is nothing here to save");
        return Text(Store(new JsonObject { ["fn"] = "save", ["keys"] = Keys(), ["passphrase"] = passphrase, ["keyDir"] = keyDir }), "location");
    }

    // Sign a credential the core built (a trust credential, a fleet grant)
    // with this identity's keys: both proofs, or the Ed25519 one alone with
    // postQuantum false. optOut says how to opt out where the caller is.
    internal string SignBuilt(JsonNode credential, string created, bool postQuantum, string optOut)
    {
        if (_backend is not null)
        {
            throw new VouchException(postQuantum
                ? $"the key of {_did} is held elsewhere, so this identity signs with the Ed25519 key alone: {optOut}, and sign it where the key is"
                : $"the key of {_did} is held elsewhere: sign this credential where the key is");
        }
        var request = new JsonObject
        {
            ["op"] = "sign",
            ["credential"] = credential.DeepClone(),
            ["keys"] = Keys(),
            ["created"] = created,
            ["postQuantum"] = postQuantum,
        };
        try
        {
            return TrustNative.Ask(TrustNative.Root, request, m => new VouchException(m))["credential"]!.ToJsonString(TrustNative.Writing);
        }
        catch (VouchException e) when (e.Message.Contains("holds no post-quantum key", StringComparison.Ordinal))
        {
            throw new VouchException(e.Message + ": " + optOut + " to sign with the Ed25519 key alone");
        }
    }

    private JsonObject Keys()
    {
        var keys = (JsonObject)_extra.DeepClone();
        keys["did"] = _did;
        keys["ed25519Seed"] = _seedB64;
        keys["ed25519PublicKey"] = StandardPublicB64();
        return keys;
    }

    // The keys without their secrets, as the core takes them.
    private JsonObject PublicKeys()
    {
        var keys = new JsonObject { ["did"] = _did, ["ed25519PublicKey"] = StandardPublicB64() };
        foreach (string name in new[] { "mldsaPublicKey", "slhdsa128PublicKey" })
            if (_extra[name] is JsonNode value) keys[name] = value.DeepClone();
        return keys;
    }

    // The core takes the key in standard base64, whatever form it was given in.
    private string StandardPublicB64()
    {
        string standard = _publicB64.Replace('-', '+').Replace('_', '/');
        return standard.PadRight(standard.Length + (4 - standard.Length % 4) % 4, '=');
    }

    private static JsonObject Intent(string action, string target, string resource)
        => new() { ["action"] = action, ["target"] = target, ["resource"] = resource };

    /// <summary>Sign with an amount, under a grant, or with post-quantum proofs.</summary>
    public string Sign(string action, string target, string resource, SignOptions options)
    {
        JsonObject what = Intent(action, target, resource);
        if (options.Amount is double amount) what["amount"] = Number(amount);
        return Made(what, options.ValidSeconds, options.ReputationScore, options.ParentCredential, options.PostQuantum);
    }

    /// <summary>
    /// Give another agent a permission: this action, at this service, on this
    /// and what is under it. Returns the grant, or under VOUCH_GRANT or the
    /// chain this identity holds (<see cref="Helper"/>) the whole chain, ready to hand on.
    /// </summary>
    /// <param name="to">The agent's line (<see cref="AgentLine"/>). The grant then names its post-quantum key, and a server that trusts you takes the agent's calls with nothing more to set up. A DID alone works too: a server must then have the agent's ML-DSA key in its policy.</param>
    /// <param name="action">What the agent may do.</param>
    /// <param name="target">At which service.</param>
    /// <param name="resource">On what, and what is under it.</param>
    /// <param name="options">A spending cap, a lifetime, or the grant to pass on part of.</param>
    public string Delegate(string to, string action, string target, string resource, DelegateOptions? options = null)
    {
        options ??= new DelegateOptions();
        JsonObject what = Intent(action, target, resource);
        what["delegatee"] = to;
        if (options.MaxSpend is double most) what["maxSpend"] = Number(most);
        return Made(what, options.ValidSeconds, options.ReputationScore, options.ParentCredential, options.PostQuantum);
    }

    /// <summary>
    /// Sign an A2A Agent Card. <paramref name="card"/> is the card as JSON
    /// text, as it will be served. What comes back is the card with this
    /// identity's credential on it: in the extension
    /// <see cref="Guard.A2AExtensionUri"/> when the card declares it, else as
    /// its <c>vouchCredential</c>. Whoever receives it checks it with
    /// <c>Guard.CheckAgentCard</c>.
    /// </summary>
    /// <exception cref="VouchException">An address in the card is not a plain https address, or does not belong to this identity. The message says which one, and what to do.</exception>
    public string SignAgentCard(string card, AgentCardOptions? options = null)
    {
        options ??= new AgentCardOptions();
        var request = new JsonObject { ["fn"] = "signCard", ["card"] = card, ["issuer"] = _did };
        if (!string.IsNullOrEmpty(options.ParentCredential)) request["parentCredential"] = ParseGrant(options.ParentCredential!);
        JsonNode asked;
        try
        {
            asked = CardRule(request);
        }
        catch (VouchException e) when (e.Message.StartsWith("json error: ", StringComparison.Ordinal))
        {
            throw new VouchException(e.Message.Substring("json error: ".Length));
        }
        string credential = Made((JsonObject)asked["intent"]!.DeepClone(), options.ValidSeconds ?? asked["validSeconds"]?.GetValue<int>(), null, options.ParentCredential, options.PostQuantum, useHeld: false);
        return CardRule(new JsonObject { ["fn"] = "signedCard", ["card"] = card, ["credential"] = ParseGrant(credential) })["card"]!.ToJsonString();
    }

    private static JsonNode CardRule(JsonObject request)
        => JsonNode.Parse(GuardNative.GuardRules(System.Text.Encoding.UTF8.GetBytes(request.ToJsonString() + "\0")))!;

    // A whole number as a whole number, so the credential reads the same in every language.
    private static JsonNode Number(double value)
    {
        if (!double.IsFinite(value)) throw new VouchException("an amount must be a finite number");
        return value == Math.Floor(value) && Math.Abs(value) <= 9007199254740991.0
            ? JsonValue.Create((long)value)!
            : JsonValue.Create(value)!;
    }

    private JsonObject Prepare(JsonObject sign)
    {
        sign["defaultValidSeconds"] ??= _defaultExpiry;
        return Rules(new JsonObject
        {
            ["fn"] = "prepare",
            ["did"] = _did,
            ["publicKey"] = _publicB64,
            ["now"] = Iso(DateTimeOffset.UtcNow),
            ["sign"] = sign.DeepClone(),
        });
    }

    private static JsonNode ParseGrant(string text)
    {
        try
        {
            return JsonNode.Parse(text) ?? throw new JsonException();
        }
        catch (JsonException)
        {
            throw new VouchException("parent_credential is not valid JSON");
        }
    }

    // Sign `sign` (the core's S): under the grant given, else the chain this
    // identity holds, else the one VOUCH_GRANT names, with this identity's key
    // or with the function that holds it. useHeld false: under the grant given
    // or none, never one it holds or the one VOUCH_GRANT names.
    private string Made(JsonObject sign, int? validSeconds, int? reputationScore, string? parentCredential, bool postQuantum, bool useHeld = true)
    {
        string? signed = null;
        try
        {
            return signed = Signing(sign, validSeconds, reputationScore, parentCredential, postQuantum, useHeld);
        }
        finally
        {
            if (Telemetry.Enabled) Telemetry.Signed(_did, Said(sign, "action"), Said(sign, "delegatee"), signed);
        }
    }

    private static string? Said(JsonObject sign, string name)
        => sign[name] is JsonValue value && value.TryGetValue(out string? text) ? text : null;

    private string Signing(JsonObject sign, int? validSeconds, int? reputationScore, string? parentCredential, bool postQuantum, bool useHeld)
    {
        sign["defaultValidSeconds"] = _defaultExpiry;
        if (validSeconds is int valid) sign["validSeconds"] = valid;
        if (reputationScore is int score) sign["reputationScore"] = score;
        bool grant = sign["delegatee"] is not null;
        bool given = !string.IsNullOrEmpty(parentCredential);
        JsonNode? parent = given
            ? ParseGrant(parentCredential!)
            : !useHeld ? null
            : _held?.DeepClone() ?? Store(new JsonObject { ["fn"] = "grant", ["did"] = _did })["parentCredential"]?.DeepClone();
        if (parent is not null) sign["parentCredential"] = parent.DeepClone();
        JsonNode credential;
        if (_backend is not null)
        {
            if (postQuantum)
                throw new VouchException($"the key of {_did} is held elsewhere, so this identity signs with the Ed25519 key alone: a post-quantum proof set needs every key in this process. Set PostQuantum = false in the options");
            JsonObject prepared = Prepare(sign);
            byte[] signature;
            try
            {
                signature = _backend(Convert.FromBase64String(Text(prepared, "signingInput")));
            }
            catch (Exception e) when (e is not VouchException)
            {
                throw new VouchException("the signing backend did not sign");
            }
            credential = Rules(new JsonObject
            {
                ["fn"] = "attach",
                ["prepared"] = prepared["prepared"]!.DeepClone(),
                ["publicKey"] = _publicB64,
                ["signature"] = Convert.ToBase64String(signature ?? Array.Empty<byte>()),
            })["credential"]!;
            // prepare gives the grant alone; a grant under VOUCH_GRANT or the chain this identity holds goes on as the chain.
            if (grant && parent is not null && !given)
            {
                JsonObject chain = Call(text => { IntPtr r = vouch_grant_chain_rules(text, out IntPtr e); return (r, e); },
                    new JsonObject { ["fn"] = "grantChain", ["parent"] = parent.DeepClone(), ["grant"] = credential.DeepClone() });
                if (chain["error"] is JsonValue error) throw new VouchException(error.GetValue<string>());
                return chain["ok"]!.ToJsonString();
            }
        }
        else
        {
            credential = SignedByCore(new JsonObject
            {
                ["fn"] = "sign",
                ["keys"] = Keys(),
                ["now"] = Iso(DateTimeOffset.UtcNow),
                ["sign"] = sign.DeepClone(),
                ["postQuantum"] = postQuantum,
            });
            // With the grant you named, the grant itself comes back, not the chain.
            if (grant && given && credential is JsonArray links && links.Count > 0)
                return links[links.Count - 1]!.ToJsonString();
        }
        return credential.ToJsonString();
    }

    // The core signs with this identity's keys. An identity with no ML-DSA key
    // is told how to sign with the Ed25519 key alone, or how to add one.
    private JsonNode SignedByCore(JsonObject request)
    {
        try
        {
            return Rules(request)["credential"]!;
        }
        catch (VouchException e) when (e.Message.Contains("holds no post-quantum key", StringComparison.Ordinal))
        {
            throw new VouchException(e.Message + ". To sign with the Ed25519 key alone, set PostQuantum = false in the options. "
                + $"To add an ML-DSA key to a saved identity, run `vouch init --did {_did} --add-post-quantum-key`, then open it again with AgentIdentity.Load. "
                + "A new identity made with AgentIdentity.Create() holds one from the start.");
        }
    }

    /// <summary>
    /// Verify with whom you trust named: a chain of grants must start at
    /// <see cref="AgentVerifyOptions.TrustedRoot"/>. One use, as
    /// <see cref="Verify(string, StatusCheck, bool)"/> is.
    /// </summary>
    public VerifyOutcome VerifyWithOptions(string credentialJson, AgentVerifyOptions options)
    {
        try
        {
            var trusted = new JsonObject();
            var own = PublicKeys();
            lock (_lock)
            {
                // The core takes this identity's own DID in "own" only, so an
                // ML-DSA key pinned for it goes there, when it holds none of its own.
                if (own["mldsaPublicKey"] is null && _trustedMldsa.TryGetValue(_did, out var pinned))
                    own["mldsaPublicKey"] = pinned.B64;
                foreach (var entry in _trusted)
                {
                    if (entry.Key == _did) continue;
                    var key = new JsonObject { ["ed25519"] = entry.Value };
                    if (_trustedMldsa.TryGetValue(entry.Key, out var ml)) key["mldsa"] = ml.B64;
                    trusted[entry.Key] = key;
                }
            }
            var request = new JsonObject
            {
                ["fn"] = "verifyStep",
                ["credential"] = credentialJson,
                ["now"] = Iso(DateTimeOffset.UtcNow),
                ["own"] = own,
                ["trusted"] = trusted,
                ["checkStatus"] = true,
                ["requirePostQuantum"] = options.RequirePostQuantum,
                ["can"] = new JsonArray("documents", "statusLists"),
            };
            if (options.TrustedRoot is { Count: > 0 } roots) request["trustedRoot"] = Strings(roots);
            if (options.RequireSuites is { Count: > 0 } suites) request["requireSuites"] = Strings(suites);
            if (options.ExpectedResource is not null) request["expectedResource"] = options.ExpectedResource;
            var answers = new JsonObject { ["documents"] = new JsonObject(), ["statusLists"] = new JsonObject() };
            for (int round = 0; round < 32; round++)
            {
                request["answers"] = answers.DeepClone();
                JsonObject reply = Rules((JsonObject)request.DeepClone());
                string next = Text(reply, "next");
                if (next == "done") return Outcome(reply["outcome"]);
                if (next == "mark")
                {
                    string key = reply["replay"]!["key"]!.GetValue<string>();
                    double until = reply["replay"]!["expiresAt"]!.GetValue<double>();
                    double now = _markClock();
                    if (until < now) break;
                    return Outcome(reply[_seen.Remember(key, until, now) ? "ifFirst" : "ifUsed"]);
                }
                if (next != "fetch") break;
                foreach (var wanted in (JsonObject)reply["fetch"]!)
                {
                    var given = wanted.Key == "documents" ? options.Documents
                        : wanted.Key == "statusLists" ? options.StatusLists : null;
                    if (answers[wanted.Key] is not JsonObject found) answers[wanted.Key] = found = new JsonObject();
                    foreach (JsonNode? name in (JsonArray)wanted.Value!)
                    {
                        string url = name!.GetValue<string>();
                        found[url] = given is not null && given.TryGetValue(url, out string? text) ? text : null;
                    }
                }
            }
            return VerifyOutcome.Refused(null);
        }
        catch (VouchException e)
        {
            return VerifyOutcome.Refused(e.Message);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException or ArgumentException)
        {
            return VerifyOutcome.Refused(null);
        }
    }

    /// <summary>
    /// Check a credential's shape and dates WITHOUT checking any signature. It
    /// never says who made the credential: anyone can write one that passes. Use
    /// it to reject junk early, never to trust one.
    /// </summary>
    public static VerifyOutcome CheckStructureOnly(string credentialJson, string? expectedResource = null, int clockSkewSeconds = 30)
    {
        if (!IsOneJsonObject(credentialJson)) return VerifyOutcome.Refused("the credential is not a JSON object");
        var rest = new JsonObject { ["now"] = Iso(DateTimeOffset.UtcNow), ["clockSkewSeconds"] = clockSkewSeconds };
        if (expectedResource is not null) rest["expectedResource"] = expectedResource;
        // The credential goes in as the text the caller gave.
        string request = rest.ToJsonString();
        request = request.Substring(0, request.Length - 1) + ",\"credential\":" + credentialJson + "}";
        try
        {
            JsonObject answer = Call(text => { IntPtr r = vouch_check_structure_only(text, out IntPtr e); return (r, e); },
                JsonText: request);
            return answer["problem"] is JsonValue problem
                ? VerifyOutcome.Refused(problem.GetValue<string>())
                : VerifyOutcome.Good;
        }
        catch (VouchException)
        {
            return VerifyOutcome.Refused("the credential is malformed");
        }
    }

    private static JsonArray Strings(IReadOnlyList<string> items)
    {
        var list = new JsonArray();
        foreach (string item in items) list.Add(JsonValue.Create(item));
        return list;
    }

    private static VerifyOutcome Outcome(JsonNode? outcome)
        => outcome?["valid"]?.GetValueKind() == JsonValueKind.True
            ? VerifyOutcome.Good
            : VerifyOutcome.Refused(outcome?["reason"]?.GetValue<string>() ?? "the credential did not verify");

    /// <summary>
    /// Rehydrate an agent from stored key material (no new identity is minted).
    /// The public key must be the seed's, and a did:key must be that key's own, or
    /// this throws a <see cref="VouchException"/>. Any other DID is not compared
    /// with the key.
    /// </summary>
    public static AgentIdentity Load(string did, string seedB64, string publicB64)
        => new(did, seedB64, publicB64, DefaultExpirySeconds);

    public string Did => _did;

    public string PublicKeyB64 => _publicB64;

    /// <summary>This identity's ML-DSA public key, base64, for a verifier to pin with <see cref="Trust"/>. Null when it holds none.</summary>
    public string? MldsaPublicKeyB64 => _extra["mldsaPublicKey"] is JsonValue value ? value.GetValue<string>() : null;

    /// <summary>
    /// The line this agent hands to whoever gives it permission: its DID and, for a did:key, every
    /// post-quantum key it signs with, as public text (<c>did:key:z6Mk...=uZg...</c>).
    /// <c>vouch whoami --keys</c> prints the same line. Give it to <see cref="Delegate"/>, and a
    /// server that trusts the owner needs to be told nothing about this agent.
    /// </summary>
    public string AgentLine() => Text(Rules(new JsonObject { ["fn"] = "agentLine", ["keys"] = PublicKeys() }), "line");

    /// <summary>The raw seed, for same-assembly ergonomic layers (e.g. VouchFleet).</summary>
    internal string SeedB64 => _seedB64;

    // For same-assembly layers that sign with this identity (media identity).
    internal bool HeldElsewhere => _backend is not null;
    internal string? MldsaSecretKeyB64 => _extra["mldsaSecretKey"] is JsonValue value ? value.GetValue<string>() : null;

    // This identity with an ML-DSA key pair (standard base64) the caller holds, for tests
    // that load a fixed person of a shared vector.
    internal AgentIdentity WithMldsaKeys(string secretB64, string publicB64)
    {
        _extra["mldsaSecretKey"] = secretB64;
        _extra["mldsaPublicKey"] = publicB64;
        return this;
    }
    internal string StandardPublicKeyB64 => Keys()["ed25519PublicKey"]!.GetValue<string>();
    internal string SignElsewhere(string inputB64) => Convert.ToBase64String(_backend!(Convert.FromBase64String(inputB64)));

    /// <summary>Sign an intent as a Vouch Protocol credential, returning the signed credential JSON. It carries an Ed25519 proof and a post-quantum proof.</summary>
    public string Sign(string action, string target, string resource, int? validSeconds = null)
        => Sign(action, target, resource, new SignOptions { ValidSeconds = validSeconds });

    // Signs with the Ed25519 key alone and no grant: how Load checks that the
    // keys belong together.
    private string SignPlain(string action, string target, string resource, int? validSeconds)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string validFrom = Iso(now);
        string validUntil = Iso(now.AddSeconds(validSeconds ?? _defaultExpiry));
        string credentialId = "urn:uuid:" + Guid.NewGuid();
        string? signed = null;
        try
        {
            string unsigned = VouchCredentials.Build(
                _did, action, target, resource, validFrom, validUntil, credentialId);
            return signed = Vouch.AttachProof(unsigned, _seedB64, SignerMethod(_did), validFrom);
        }
        finally
        {
            Telemetry.Signed(_did, action, null, signed);
        }
    }

    /// <summary>
    /// Trust another issuer: its DID, its Ed25519 public key (base64) and, when
    /// it signs post-quantum, its ML-DSA public key (base64, from
    /// <see cref="MldsaPublicKeyB64"/>). Only this agent's own DID and the
    /// issuers named here are accepted; a did:key is accepted only once it is
    /// named here with its key. A DID holds only the Ed25519 key, so a
    /// post-quantum proof is checked only with the ML-DSA key given here. Throws
    /// ArgumentException when the DID is empty, the Ed25519 key is not a 32-byte
    /// key in base64, or the ML-DSA key is not an ML-DSA public key in base64.
    /// </summary>
    public void Trust(string did, string publicB64, string? mldsaPublicB64 = null)
    {
        if (string.IsNullOrEmpty(did) || !IsKeyText(publicB64))
            throw new ArgumentException("Trust needs a DID and its Ed25519 public key in base64");
        string? multikey = string.IsNullOrEmpty(mldsaPublicB64) ? null : MldsaMultikey(mldsaPublicB64!);
        lock (_lock)
        {
            _trusted[did] = publicB64;
            if (multikey is null) _trustedMldsa.Remove(did);
            else _trustedMldsa[did] = (mldsaPublicB64!, multikey);
        }
    }

    // An ML-DSA public key (base64) as a Multikey; its length says its level.
    private static string MldsaMultikey(string publicB64)
    {
        try
        {
            return Multikey.EncodeMldsaPublic(Convert.FromBase64String(publicB64));
        }
        catch (Exception e) when (e is FormatException or VouchException)
        {
            throw new ArgumentException("the ML-DSA key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key in base64");
        }
    }

    /// <summary>
    /// Verify a credential with the core's decision, the same rules as every other
    /// SDK. True only when all of this holds: the issuer is this agent or one it
    /// trusts (<see cref="Trust"/>), under the pinned key; the proof, the issuer
    /// binding, the validity window and any delegation chain hold; a short-lived
    /// credential is shown for the first time; and the credential names no status
    /// list. For one that does, pass a <see cref="StatusCheck"/>. It does not
    /// compare the credential with the call you are about to run: read its action,
    /// target and resource for that.
    /// </summary>
    public bool Verify(string credentialJson) => Verify(credentialJson, StatusCheck.NoLists).Valid;

    /// <summary>
    /// The same, with the status lists you fetched (<see cref="StatusCheck.Lists"/>)
    /// or with the status left to your own code (<see cref="StatusCheck.ByCaller"/>),
    /// and with the reason of a refusal. <paramref name="requirePostQuantum"/>
    /// false accepts a credential with the Ed25519 proof alone while no ML-DSA
    /// key is known for its issuer. A known ML-DSA key (this identity's own, or
    /// one pinned with <see cref="Trust"/>) always requires its proof.
    /// </summary>
    public VerifyOutcome Verify(string credentialJson, StatusCheck status, bool requirePostQuantum = true)
    {
        var keys = new JsonObject();
        var mldsaKeys = new JsonObject();
        lock (_lock)
        {
            keys[_did] = JwkText(_publicB64);
            foreach (var entry in _trusted)
                if (entry.Key != _did) keys[entry.Key] = JwkText(entry.Value);
            // A key pinned for this identity's own DID counts too: its own key,
            // when it holds one, comes first.
            foreach (var entry in _trustedMldsa) mldsaKeys[entry.Key] = entry.Value.Multikey;
            if (MldsaPublicKeyB64 is string own) mldsaKeys[_did] = MldsaMultikey(own);
        }
        // No StatusCheck at all is the same as one with no lists.
        status ??= StatusCheck.NoLists;
        var request = new JsonObject
        {
            ["credential"] = credentialJson,
            ["now"] = Iso(DateTimeOffset.UtcNow),
            ["clockSkewSeconds"] = 30,
            ["trustedKeys"] = keys,
            ["mldsaKeys"] = mldsaKeys,
            ["requirePostQuantum"] = requirePostQuantum,
            ["requireTrustedIssuer"] = true,
            // No policy names anybody beside the trusted keys above.
            ["callersByName"] = new JsonArray(),
            ["checkStatus"] = status.StatusLists is not null,
        };
        // The lists go in as the text the caller gave, the same way as in the
        // other SDKs.
        string text = request.ToJsonString();
        text = text.Substring(0, text.Length - 1) + ",\"statusLists\":" + ReadableLists(status) + "}";
        string answer;
        try
        {
            answer = Vouch.VerifyDecision(text);
        }
        catch (VouchException e)
        {
            Telemetry.Verified(null, e.Message, credentialJson);
            return VerifyOutcome.Refused(e.Message);
        }
        VerifyOutcome outcome = Accept(answer);
        Telemetry.Verified(outcome.Valid ? answer : null, outcome.Reason, credentialJson);
        return outcome;
    }

    // The statusLists object of a request, as JSON text. A list that cannot be
    // read is left out, and for it the core says status_unavailable.
    private static string ReadableLists(StatusCheck status)
    {
        var lists = new List<string>();
        foreach (var entry in status.StatusLists ?? StatusCheck.NoLists.StatusLists!)
        {
            if (entry.Key is null || !IsReadableList(entry.Value)) continue;
            lists.Add(JsonValue.Create(entry.Key)!.ToJsonString() + ":" + entry.Value);
        }
        return "{" + string.Join(",", lists) + "}";
    }

    // True when the core reads the text as one JSON object with no key named
    // twice. The grant digest is the core's strictest reader, and only that read
    // is wanted here, so the digest itself is dropped.
    private static bool IsOneJsonObject(string? text)
    {
        if (text is null || text.Contains('\0')) return false;
        try
        {
            Vouch.GrantDigest(text);
            return true;
        }
        catch (Exception e) when (e is VouchException or ArgumentException)
        {
            return false;
        }
    }

    // True when a status list can go into a verify request: it is one JSON object
    // (IsOneJsonObject), and it still reads where it will sit in the request, two
    // levels down, so a page too deep for the request is left out.
    private static bool IsReadableList(string? text)
        => IsOneJsonObject(text) && IsOneJsonObject("{\"a\":{\"b\":" + text + "}}");

    /// <summary>
    /// Read the core's answer to a verify request, and mark a credential for one
    /// use as used. Only a whole answer is a yes: a part that is missing, or is
    /// not what the core sends, is a refusal.
    /// </summary>
    internal VerifyOutcome Accept(string answer)
    {
        string? key;
        double keepUntil;
        bool singleUse;
        if (!IsOneJsonObject(answer)) return VerifyOutcome.Refused(null);
        try
        {
            using JsonDocument document = JsonDocument.Parse(answer);
            JsonElement root = document.RootElement;
            if (Member(root, "valid").ValueKind != JsonValueKind.True)
            {
                JsonElement reason = Member(root, "reason");
                return VerifyOutcome.Refused(reason.ValueKind == JsonValueKind.String ? reason.GetString() : null);
            }
            JsonElement replay = Member(root, "replay");
            JsonElement single = Member(replay, "singleUse");
            JsonElement until = Member(replay, "expiresAt");
            key = Member(replay, "key") is { ValueKind: JsonValueKind.String } text ? text.GetString() : null;
            if (string.IsNullOrEmpty(key)
                || single.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || until.ValueKind != JsonValueKind.Number || !until.TryGetDouble(out keepUntil)
                || !double.IsFinite(keepUntil))
                return VerifyOutcome.Refused(null);
            singleUse = single.GetBoolean();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or VouchException)
        {
            return VerifyOutcome.Refused(null);
        }
        // Read once more here: a credential that ended while it was being
        // checked is refused.
        double now = _markClock();
        if (keepUntil < now) return VerifyOutcome.Refused(null);
        if (!singleUse) return VerifyOutcome.Good;
        // The core keeps a key until validUntil plus the largest skew any
        // verifier may allow (120 s); this agent allows 30 s.
        const double largestSkew = 120, skew = 30;
        if (keepUntil - largestSkew + skew < now) return VerifyOutcome.Refused(null);
        if (!_seen.Remember(key!, keepUntil, now))
            return VerifyOutcome.Refused("this credential was already used");
        return VerifyOutcome.Good;
    }

    // A member of a JSON object, or an element of kind Undefined when there is none.
    private static JsonElement Member(JsonElement value, string name)
        => value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out JsonElement member) ? member : default;

    /// <summary>
    /// Check a credential's signature and validity window under the issuer's
    /// keys (base64), with no issuer check, no replay memory and no look at a
    /// status list. A credential with a post-quantum proof needs
    /// <paramref name="mldsaPublicB64"/>; with it, that proof is required.
    /// A post-quantum proof is required, so a credential signed with Ed25519
    /// alone is not valid here: check one with <see cref="Vouch.VerifyWithKeys(string, VerifyOptions)"/>
    /// and <c>RequirePostQuantum = false</c>.
    /// Prefer <see cref="Verify(string)"/>, which pins the issuer.
    /// </summary>
    public static bool VerifyWith(string credentialJson, string publicB64, string? mldsaPublicB64 = null)
    {
        string result = string.IsNullOrEmpty(mldsaPublicB64)
            ? Vouch.Verify(credentialJson, publicB64, Iso(DateTimeOffset.UtcNow), 30)
            : Vouch.VerifyWithKeys(credentialJson, new VerifyOptions { PublicKeyB64 = publicB64, MldsaPublicKeyB64 = mldsaPublicB64 });
        using JsonDocument doc = JsonDocument.Parse(result);
        return doc.RootElement.TryGetProperty("valid", out JsonElement valid) && valid.ValueKind == JsonValueKind.True;
    }

    // True when the text is a 32-byte key in base64 or base64url: 43 letters of
    // those alphabets, and at most one "=" after them. The last letter holds only
    // the key's last 4 bits, so it is one of the 16 letters whose 2 low bits are
    // zero. Each key then has one text, as the Python reference reads it.
    internal static bool IsKeyText(string? b64)
    {
        if (b64 is null) return false;
        string x = b64.EndsWith('=') ? b64.Substring(0, b64.Length - 1) : b64;
        if (x.Length != 43) return false;
        foreach (char ch in x)
        {
            bool letter = ch is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9');
            if (!letter && ch is not ('+' or '/' or '-' or '_')) return false;
        }
        return "AEIMQUYcgkosw048".IndexOf(x[42]) >= 0;
    }

    // An Ed25519 key (base64) as JWK text, the form trustedKeys takes.
    private static string JwkText(string publicB64)
    {
        if (!IsKeyText(publicB64)) throw new VouchException("the public key is not a 32-byte key in base64");
        string x = publicB64.Replace('+', '-').Replace('/', '_').TrimEnd('=');
        return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + x + "\"}";
    }

    /// <summary>
    /// Resolve the Ed25519 public key (base64) for a did:key issuer. Returns null
    /// for non-did:key issuers, which need an explicit key or a DID-document lookup.
    /// </summary>
    public static string? PublicKeyForIssuer(string? issuer)
    {
        if (issuer is null || !issuer.StartsWith("did:key:", StringComparison.Ordinal))
        {
            return null;
        }
        try
        {
            return Convert.ToBase64String(Multibase.DecodeEd25519DidKey(issuer));
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// The verificationMethod an Ed25519 proof by <paramref name="did"/> names: a
    /// did:key names its key the way the did:key method does, with the key value
    /// as the fragment; any other DID names its #key-1.
    /// </summary>
    public static string SignerMethod(string did)
    {
        const string prefix = "did:key:";
        if (did.StartsWith(prefix, StringComparison.Ordinal))
        {
            string mb = did.Substring(prefix.Length);
            if (mb.Length > 0 && mb.IndexOf('#') < 0) return did + "#" + mb;
        }
        return did + "#key-1";
    }

    // Always the same digits and separators, whatever the computer's culture.
    internal static string Iso(DateTimeOffset t)
        => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);

    private static string? IssuerOf(string credentialJson)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(credentialJson);
            if (doc.RootElement.TryGetProperty("issuer", out JsonElement issuer))
            {
                return issuer.ValueKind == JsonValueKind.Array
                    ? issuer[0].GetString()
                    : issuer.GetString();
            }
        }
        catch (JsonException)
        {
            // fall through
        }
        return null;
    }
}

/// <summary>
/// Builds the unsigned Vouch Protocol credential body in-language and reads it back. The
/// shape matches the Rust core and the Python/TypeScript/Go SDKs; only the crypto
/// goes through the core, so credentials verify identically across SDKs.
/// </summary>
public static class VouchCredentials
{
    public const string VcContextV2 = "https://www.w3.org/ns/credentials/v2";
    public const string VouchContextV1 = "https://vouch-protocol.com/contexts/v1";
    public const string ProtocolVersion = "1.0";

    /// <summary>Construct the unsigned credential JSON. Intent fields are required.</summary>
    public static string Build(
        string issuerDid,
        string action,
        string target,
        string resource,
        string validFrom,
        string validUntil,
        string credentialId)
        => Build(issuerDid, action, target, resource, null, validFrom, validUntil, credentialId);

    /// <summary>
    /// Construct the unsigned credential JSON with an added intent.delegatee
    /// field, used to grant another DID scoped authority (cross-device
    /// delegation; see <see cref="VouchFleet"/>). Pass null to omit it.
    /// </summary>
    public static string Build(
        string issuerDid,
        string action,
        string target,
        string resource,
        string? delegatee,
        string validFrom,
        string validUntil,
        string credentialId)
    {
        RequireNonEmpty(nameof(action), action);
        RequireNonEmpty(nameof(target), target);
        RequireNonEmpty(nameof(resource), resource);

        var intent = new JsonObject
        {
            ["action"] = action,
            ["target"] = target,
            ["resource"] = resource,
        };
        if (!string.IsNullOrEmpty(delegatee))
        {
            intent["delegatee"] = delegatee;
        }
        var subject = new JsonObject
        {
            ["id"] = issuerDid,
            ["vouchVersion"] = ProtocolVersion,
            ["intent"] = intent,
        };
        var vc = new JsonObject
        {
            ["@context"] = new JsonArray(VcContextV2, VouchContextV1),
            ["id"] = credentialId,
            ["type"] = new JsonArray("VerifiableCredential", "VouchCredential"),
            ["issuer"] = issuerDid,
            ["validFrom"] = validFrom,
            ["validUntil"] = validUntil,
            ["credentialSubject"] = subject,
        };
        return vc.ToJsonString();
    }

    private static void RequireNonEmpty(string name, string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new VouchException($"intent.{name} is required and must be a non-empty string");
        }
    }

    /// <summary>A read-friendly view over a credential JSON.</summary>
    public sealed class Credential
    {
        private readonly JsonElement _root;

        public Credential(string credentialJson)
        {
            if (string.IsNullOrEmpty(credentialJson))
            {
                throw new VouchException("credential JSON is empty");
            }
            _root = JsonDocument.Parse(credentialJson).RootElement.Clone();
        }

        public string? Action => IntentField("action");

        public string? Target => IntentField("target");

        public string? Resource => IntentField("resource");

        /// <summary>The delegatee DID, if this credential is a delegation grant, else null.</summary>
        public string? Delegatee => IntentField("delegatee");

        public string? Issuer
        {
            get
            {
                if (!_root.TryGetProperty("issuer", out JsonElement issuer))
                {
                    return null;
                }
                return issuer.ValueKind == JsonValueKind.Array ? issuer[0].GetString() : issuer.GetString();
            }
        }

        public string? Id =>
            _root.TryGetProperty("id", out JsonElement id) ? id.GetString() : null;

        public string? ValidFrom =>
            _root.TryGetProperty("validFrom", out JsonElement v) ? v.GetString() : null;

        public string? ValidUntil =>
            _root.TryGetProperty("validUntil", out JsonElement v) ? v.GetString() : null;

        private string? IntentField(string key)
        {
            if (_root.TryGetProperty("credentialSubject", out JsonElement subject)
                && subject.TryGetProperty("intent", out JsonElement intent)
                && intent.TryGetProperty(key, out JsonElement value))
            {
                return value.GetString();
            }
            return null;
        }
    }
}

/// <summary>
/// Minimal base58btc / Multikey decoding for did:key issuers. A did:key encodes
/// the public key in the identifier: did:key:z(base58btc(0xed 0x01 || key)).
/// Encoding stays in the Rust core; this is only the read path needed to resolve
/// a did:key offline.
/// </summary>
internal static class Multibase
{
    private const string Alphabet =
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    private const int Ed25519PublicKeyLen = 32;

    internal static byte[] DecodeEd25519DidKey(string didKey)
    {
        if (didKey is null || !didKey.StartsWith("did:key:", StringComparison.Ordinal))
        {
            throw new VouchException("not a did:key");
        }
        string multikey = didKey["did:key:".Length..];
        if (multikey.Length == 0 || multikey[0] != 'z')
        {
            throw new VouchException("did:key must use base58btc (z) multibase");
        }
        byte[] decoded = Base58Decode(multikey[1..]);
        if (decoded.Length != 2 + Ed25519PublicKeyLen
            || decoded[0] != 0xed || decoded[1] != 0x01)
        {
            throw new VouchException("did:key is not an Ed25519 key");
        }
        var pub = new byte[Ed25519PublicKeyLen];
        Array.Copy(decoded, 2, pub, 0, Ed25519PublicKeyLen);
        return pub;
    }

    private static byte[] Base58Decode(string s)
    {
        BigInteger num = BigInteger.Zero;
        foreach (char c in s)
        {
            int digit = Alphabet.IndexOf(c);
            if (digit < 0)
            {
                throw new VouchException($"invalid base58 character: {c}");
            }
            num = num * 58 + digit;
        }

        // BigInteger -> big-endian bytes, dropping any sign byte.
        byte[] be = num.ToByteArray(isUnsigned: true, isBigEndian: true);

        int leadingZeros = 0;
        while (leadingZeros < s.Length && s[leadingZeros] == '1')
        {
            leadingZeros++;
        }

        var outBytes = new byte[leadingZeros + be.Length];
        Array.Copy(be, 0, outBytes, leadingZeros, be.Length);
        return outBytes;
    }
}
