// Trust data: lists of cancelled credentials, narrowing checks, session
// live passes, the root of trust, did:key, multikey and protocol times. Every rule
// runs in the Rust core, so the answers are the ones every other SDK gives.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

internal static class TrustNative
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);
    [DllImport(Lib)] private static extern IntPtr vouch_status_list_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_time_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_proof_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_root_of_trust_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_validate_delegation_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_live_pass([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_evaluate_trust([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_check_json_no_duplicates([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string text, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_decision([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string request, out IntPtr err);

    internal static readonly JsonSerializerOptions Writing = new() { MaxDepth = 256 };

    private static string Take(IntPtr result, IntPtr err)
    {
        if (result == IntPtr.Zero)
        {
            string message = err == IntPtr.Zero ? "unknown error" : (Marshal.PtrToStringUTF8(err) ?? "error");
            if (err != IntPtr.Zero) vouch_string_free(err);
            throw new VouchException(message);
        }
        string text = Marshal.PtrToStringUTF8(result) ?? string.Empty;
        vouch_string_free(result);
        return text;
    }

    internal static string StatusList(string r) => Take(vouch_status_list_rules(r, out IntPtr e), e);
    internal static string Time(string r) => Take(vouch_time_rules(r, out IntPtr e), e);
    internal static string Proof(string r) => Take(vouch_proof_rules(r, out IntPtr e), e);
    internal static string Root(string r) => Take(vouch_root_of_trust_rules(r, out IntPtr e), e);
    internal static string Delegation(string r) => Take(vouch_validate_delegation_chain(r, out IntPtr e), e);
    internal static string LivePass(string r) => Take(vouch_verify_live_pass(r, out IntPtr e), e);
    internal static string Trust(string r) => Take(vouch_evaluate_trust(r, out IntPtr e), e);
    internal static string Decision(string r) => Take(vouch_verify_decision(r, out IntPtr e), e);

    // Ask one rule of the core. A refusal throws what `refused` makes of its words.
    internal static JsonObject Ask(Func<string, string> rule, JsonObject request, Func<string, Exception> refused)
    {
        try
        {
            return JsonNode.Parse(rule(request.ToJsonString(Writing)), null, new JsonDocumentOptions { MaxDepth = 256 })!.AsObject();
        }
        catch (VouchException e)
        {
            throw refused(e.Message);
        }
    }

    // One JSON value, read strictly (no name twice), or null when it is not.
    internal static JsonNode? Read(string? text)
    {
        if (text is null) return null;
        try
        {
            Take(vouch_check_json_no_duplicates(text, out IntPtr err), err);
            return JsonNode.Parse(text, null, new JsonDocumentOptions { MaxDepth = 128 });
        }
        catch (Exception e) when (e is VouchException or JsonException or ArgumentException)
        {
            return null;
        }
    }

    // Caller text that goes into a request as one member: exactly one JSON
    // object, read strictly (no name twice, nothing after it), or a
    // VouchException naming the member.
    internal static JsonObject ObjectPart(string? text, string name)
    {
        if (text is null || text.IndexOf('\0') >= 0) throw new VouchException(name + " must be a JSON object");
        try
        {
            Take(vouch_check_json_no_duplicates(text, out IntPtr err), err);
            if (JsonNode.Parse(text, null, new JsonDocumentOptions { MaxDepth = 256 }) is JsonObject read) return read;
        }
        catch (Exception e) when (e is VouchException or JsonException or ArgumentException)
        {
        }
        throw new VouchException(name + " must be a JSON object");
    }

    internal static JsonArray TextList(IEnumerable<string> values)
        => new(values.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray());

    internal static string Now() => ProtocolTime.FormatProtocolTime(DateTimeOffset.UtcNow);
}

/// <summary>A protocol time, a clock or a clock skew is not acceptable.</summary>
public sealed class ProtocolTimeException : Exception
{
    public ProtocolTimeException(string message) : base(message) { }
}

/// <summary>An instant: whole seconds since 1970 (rounded down) and the nanoseconds past that second.</summary>
public readonly record struct ProtocolInstant(long EpochSeconds, int Nanos);

/// <summary>Read and write times the one way every language does.</summary>
public static class ProtocolTime
{
    private static JsonObject Ask(JsonObject request)
        => TrustNative.Ask(TrustNative.Time, request, m => new ProtocolTimeException(m));

    /// <summary>Read "YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)" at full precision.</summary>
    public static ProtocolInstant ParseProtocolTimeNs(string value)
    {
        if (value is null) throw new ProtocolTimeException("a protocol time is a string, not null");
        JsonObject answer = Ask(new JsonObject { ["op"] = "parse", ["value"] = value });
        return new ProtocolInstant(answer["epochSeconds"]!.GetValue<long>(), answer["nanos"]!.GetValue<int>());
    }

    /// <summary>The same as a UTC time. A <see cref="DateTimeOffset"/> holds 100 ns steps.</summary>
    public static DateTimeOffset ParseProtocolTime(string value)
    {
        ProtocolInstant at = ParseProtocolTimeNs(value);
        return DateTimeOffset.FromUnixTimeSeconds(at.EpochSeconds).AddTicks(at.Nanos / 100);
    }

    public static bool IsProtocolTime(string value)
    {
        try
        {
            ParseProtocolTimeNs(value);
            return true;
        }
        catch (Exception e) when (e is ProtocolTimeException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>The clock skew when it is allowed: 0 to 120 whole seconds.</summary>
    public static long CheckClockSkew(long seconds)
    {
        if (seconds < 0 || seconds > 120)
            throw new ProtocolTimeException("clock skew must be between 0 and 120 seconds");
        return seconds;
    }

    /// <summary>"ok", "not_yet_valid", "expired" or "inverted". A null bound is open.</summary>
    public static string WindowState(string now, string? validFrom, string? validUntil, long clockSkewSeconds = 0)
    {
        var request = new JsonObject
        {
            ["op"] = "window",
            ["clockSkewSeconds"] = CheckClockSkew(clockSkewSeconds),
            ["now"] = now,
        };
        if (validFrom is not null) request["validFrom"] = validFrom;
        if (validUntil is not null) request["validUntil"] = validUntil;
        return Ask(request)["state"]!.GetValue<string>();
    }

    /// <summary>"YYYY-MM-DDTHH:MM:SSZ", whole seconds, UTC.</summary>
    public static string FormatProtocolTime(DateTimeOffset time)
        => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}

/// <summary>A public key as one short text.</summary>
public static class Multikey
{
    /// <summary>A decoded public key: "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" or "SLH-DSA-SHA2-128s", and its bytes.</summary>
    public sealed record Decoded(string Algorithm, byte[] PublicKey);

    private static string Encode(string algorithm, byte[] key)
        => TrustNative.Ask(
            TrustNative.Proof,
            new JsonObject { ["op"] = "multikeyEncode", ["algorithm"] = algorithm, ["publicKey"] = Convert.ToBase64String(key) },
            m => new VouchException(m))["multikey"]!.GetValue<string>();

    public static string EncodeEd25519Public(byte[] publicKey) => Encode("Ed25519", publicKey);

    /// <summary>An ML-DSA public key as a Multikey. The key's length says its level: 1312 bytes is ML-DSA-44, 1952 ML-DSA-65, 2592 ML-DSA-87.</summary>
    public static string EncodeMldsaPublic(byte[] publicKey)
        => Encode(publicKey?.Length switch { 1952 => "ML-DSA-65", 2592 => "ML-DSA-87", _ => "ML-DSA-44" }, publicKey!);

    public static string EncodeSlhdsa128Public(byte[] publicKey) => Encode("SLH-DSA-SHA2-128s", publicKey);

    /// <summary>Read a public key. A private key, a wrong length or a weak Ed25519 key throws.</summary>
    public static Decoded Decode(string multikey)
    {
        JsonObject answer = TrustNative.Ask(
            TrustNative.Proof,
            new JsonObject { ["op"] = "multikeyDecode", ["multikey"] = multikey },
            m => new VouchException(m));
        return new Decoded(
            answer["algorithm"]!.GetValue<string>(),
            Convert.FromBase64String(answer["publicKey"]!.GetValue<string>()));
    }

    public static string AlgorithmOf(string multikey) => Decode(multikey).Algorithm;
}

/// <summary>A did:key is the public key itself, so it needs no registry and no network.</summary>
public static class DidKey
{
    public static bool IsDidKey(string? did) => did is not null && did.StartsWith("did:key:", StringComparison.Ordinal);

    /// <summary>The did:key of a 32-byte Ed25519 public key.</summary>
    public static string DidKeyFromEd25519Public(byte[] publicKey)
    {
        if (publicKey is null || publicKey.Length != 32) throw new VouchException("Ed25519 public key must be 32 bytes");
        JsonObject answer = TrustNative.Ask(
            TrustNative.Proof,
            new JsonObject { ["op"] = "ed25519KeyProblem", ["publicKey"] = Convert.ToBase64String(publicKey) },
            m => new VouchException(m));
        if (answer["problem"] is JsonNode problem) throw new VouchException(problem.GetValue<string>());
        return "did:key:" + Multikey.EncodeEd25519Public(publicKey);
    }

    /// <summary>The Ed25519 public key a did:key carries.</summary>
    public static byte[] Ed25519PublicFromDidKey(string did)
    {
        if (!IsDidKey(did)) throw new VouchException("not a did:key identifier");
        Multikey.Decoded decoded = Multikey.Decode(did["did:key:".Length..]);
        if (decoded.Algorithm != "Ed25519")
            throw new VouchException("unsupported did:key algorithm: " + decoded.Algorithm);
        return decoded.PublicKey;
    }
}

/// <summary>A status list operation was refused.</summary>
public sealed class StatusListException : Exception
{
    public StatusListException(string message) : base(message) { }
}

/// <summary>
/// A list of bits, one per credential. A set bit means revoked, suspended or
/// message-bit-on. Bit i is the most significant bit first in byte i / 8.
/// </summary>
public sealed class StatusList
{
    public const int DefaultLength = 131072;

    private byte[] _bits;
    private long _next;

    public StatusList(string statusListId, string statusPurpose = "revocation", int length = DefaultLength)
    {
        CheckPurpose(statusPurpose);
        if (length < DefaultLength)
            throw new StatusListException($"bitstring length must be at least 131072 per BitstringStatusList §4.2, got {length}");
        if (length % 8 != 0) throw new StatusListException($"bitstring length must be a multiple of 8, got {length}");
        if (string.IsNullOrEmpty(statusListId)) throw new StatusListException("status_list_id is required");
        StatusListId = statusListId;
        StatusPurpose = statusPurpose;
        _bits = new byte[length / 8];
    }

    public string StatusListId { get; }

    public string StatusPurpose { get; }

    public long Length => _bits.LongLength * 8;

    internal static void CheckPurpose(string purpose)
    {
        if (purpose is not ("revocation" or "suspension" or "message"))
            throw new StatusListException(
                $"status_purpose must be one of ('revocation', 'suspension', 'message'), got '{purpose}'");
    }

    private static JsonObject Ask(JsonObject request)
        => TrustNative.Ask(TrustNative.StatusList, request, m => new StatusListException(m));

    /// <summary>Read a list from its encodedList. Verify the list credential's proof first.</summary>
    public static StatusList Decode(string encoded, string statusListId, string statusPurpose = "revocation")
    {
        var list = new StatusList(statusListId, statusPurpose);
        if (string.IsNullOrEmpty(encoded)) throw new StatusListException("encodedList must be a non-empty string");
        list._bits = Convert.FromBase64String(
            Ask(new JsonObject { ["op"] = "decode", ["encodedList"] = encoded })["bits"]!.GetValue<string>());
        return list;
    }

    public long AllocateIndex()
    {
        if (_next >= Length) throw new StatusListException($"status list exhausted: all {Length} indices allocated");
        return _next++;
    }

    private void CheckIndex(long index)
    {
        if (index < 0 || index >= Length) throw new StatusListException($"index {index} out of range [0, {Length})");
    }

    public void SetStatus(long index, bool value = true)
    {
        CheckIndex(index);
        byte bit = (byte)(1 << (int)(7 - index % 8));
        if (value) _bits[index / 8] |= bit;
        else _bits[index / 8] &= (byte)~bit;
    }

    public bool GetStatus(long index)
    {
        CheckIndex(index);
        return (_bits[index / 8] & (1 << (int)(7 - index % 8))) != 0;
    }

    public void Revoke(long index) => SetStatus(index, true);

    public void Reinstate(long index) => SetStatus(index, false);

    public bool IsSet(long index) => GetStatus(index);

    /// <summary>The encodedList text, the same in every language.</summary>
    public string Encode()
        => Ask(new JsonObject { ["op"] = "encode", ["bits"] = Convert.ToBase64String(_bits) })["encodedList"]!.GetValue<string>();

    /// <summary>Everything needed to build this list again (JSON), the next index included.</summary>
    public string ToStateDict() => new JsonObject
    {
        ["version"] = 1,
        ["status_list_id"] = StatusListId,
        ["status_purpose"] = StatusPurpose,
        ["length"] = Length,
        ["next_index"] = _next,
        ["encoded_list"] = Encode(),
    }.ToJsonString(TrustNative.Writing);

    /// <summary>A list from <see cref="ToStateDict"/>.</summary>
    public static StatusList FromStateDict(string stateJson)
    {
        JsonNode? node = TrustNative.Read(stateJson);
        if (node is not JsonObject state) throw new StatusListException("state must be a dict");
        string[] missing = new[] { "status_list_id", "status_purpose", "length", "next_index", "encoded_list" }
            .Where(k => !state.ContainsKey(k)).Select(k => $"'{k}'").ToArray();
        if (missing.Length > 0)
            throw new StatusListException($"state dict missing required keys: [{string.Join(", ", missing)}]");
        static string Text(JsonNode? v) => v is JsonValue j && j.TryGetValue(out string? s) ? s! : "";
        StatusList list = Decode(Text(state["encoded_list"]), Text(state["status_list_id"]), Text(state["status_purpose"]));
        string declared = state["length"]?.ToJsonString() ?? "None";
        if (declared != list.Length.ToString(CultureInfo.InvariantCulture))
            throw new StatusListException($"length mismatch: state declares {declared}, decoded bitstring has {list.Length}");
        string next = state["next_index"]?.ToJsonString() ?? "null";
        if (next.Length == 0 || next.Any(c => c != '-' && !char.IsAsciiDigit(c)))
            throw new StatusListException("next_index must be an integer");
        if (!long.TryParse(next, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long n) || n < 0 || n > list.Length)
            throw new StatusListException($"next_index {next} out of range [0, {list.Length}]");
        list._next = n;
        return list;
    }

    /// <summary>The unsigned BitstringStatusListCredential (JSON) for <paramref name="list"/>, to be signed with a Data Integrity proof.</summary>
    public static string BuildStatusListCredential(
        string issuerDid, StatusList list, long validSeconds = 30 * 24 * 60 * 60,
        DateTimeOffset? validFrom = null, string? credentialId = null)
    {
        if (validSeconds <= 0)
            throw new StatusListException("valid_seconds must be a whole number of seconds greater than zero");
        DateTimeOffset from = validFrom ?? DateTimeOffset.UtcNow;
        if (validSeconds > (DateTimeOffset.MaxValue - from).TotalSeconds) throw new StatusListException("date value out of range");
        string id = string.IsNullOrEmpty(credentialId) ? list.StatusListId : credentialId;
        return new JsonObject
        {
            ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2"),
            ["id"] = id,
            ["type"] = new JsonArray("VerifiableCredential", "BitstringStatusListCredential"),
            ["issuer"] = issuerDid,
            ["validFrom"] = ProtocolTime.FormatProtocolTime(from),
            ["validUntil"] = ProtocolTime.FormatProtocolTime(from.AddSeconds(validSeconds)),
            ["credentialSubject"] = new JsonObject
            {
                ["id"] = id + "#list",
                ["type"] = "BitstringStatusList",
                ["statusPurpose"] = list.StatusPurpose,
                ["encodedList"] = list.Encode(),
            },
        }.ToJsonString(TrustNative.Writing);
    }

    /// <summary>The credentialStatus (JSON) of a credential that points at one bit of a published list.</summary>
    public static string BuildStatusListEntry(
        string statusListCredential, long statusListIndex, string statusPurpose = "revocation", string? entryId = null)
    {
        CheckPurpose(statusPurpose);
        if (statusListIndex < 0) throw new StatusListException("status_list_index must be non-negative");
        if (string.IsNullOrEmpty(statusListCredential)) throw new StatusListException("status_list_credential URL is required");
        string index = statusListIndex.ToString(CultureInfo.InvariantCulture);
        return new JsonObject
        {
            ["id"] = string.IsNullOrEmpty(entryId) ? $"{statusListCredential}#{index}" : entryId,
            ["type"] = "BitstringStatusListEntry",
            ["statusPurpose"] = statusPurpose,
            ["statusListIndex"] = index,
            ["statusListCredential"] = statusListCredential,
        }.ToJsonString(TrustNative.Writing);
    }
}

/// <summary>Check that each permission in a chain is no wider than the one before.</summary>
public static class Attenuation
{
    /// <summary>What a chain is checked against.</summary>
    public sealed record Options
    {
        /// <summary>Null: the caller anchors trust elsewhere. Empty: nobody.</summary>
        public IReadOnlyList<string>? TrustedRoot { get; init; }
        public IReadOnlyList<long>? RevokedIndices { get; init; }
        public long? MaxDepth { get; init; }
        public long? MaxCumulativeTtlSeconds { get; init; }
        public string NowIso { get; init; } = "";
        public long ClockSkewSeconds { get; init; } = 30;
    }

    /// <summary><see cref="Code"/> is such as scope_exceeds_parent, null when valid. <see cref="Json"/> is the whole verdict.</summary>
    public sealed record Verdict(bool Valid, string? Code, string? Dimension, string? Detail, string? Json);

    /// <summary>The same verdict text every language gives for a request (see the vectors).</summary>
    public static string ValidateChainJson(string requestJson) => TrustNative.Delegation(requestJson);

    /// <summary>Check a chain of links (each a JSON object), root first.</summary>
    public static Verdict ValidateChain(IReadOnlyList<string> chain, Options? options = null)
    {
        options ??= new Options();
        var links = new JsonArray();
        foreach (string link in chain)
        {
            JsonNode? node = TrustNative.Read(link);
            if (node is null)
                return new Verdict(false, "malformed_delegation", null, "request json: a link is not one JSON value", null);
            links.Add(node);
        }
        var request = new JsonObject { ["chain"] = links };
        if (options.TrustedRoot is not null) request["trustedRoot"] = TrustNative.TextList(options.TrustedRoot);
        if (options.RevokedIndices is { Count: > 0 })
            request["revokedIndices"] = new JsonArray(options.RevokedIndices.Select(i => (JsonNode?)JsonValue.Create(i)).ToArray());
        if (options.MaxDepth is not null || options.MaxCumulativeTtlSeconds is not null)
        {
            var budget = new JsonObject();
            if (options.MaxDepth is long depth) budget["maxDepth"] = depth;
            if (options.MaxCumulativeTtlSeconds is long ttl) budget["maxCumulativeTtlSeconds"] = ttl;
            request["budget"] = budget;
        }
        request["nowIso"] = options.NowIso;
        request["clockSkewSeconds"] = options.ClockSkewSeconds;
        string answer;
        try
        {
            answer = ValidateChainJson(request.ToJsonString(TrustNative.Writing));
        }
        catch (Exception e) when (e is VouchException or InvalidOperationException or ArgumentException)
        {
            return new Verdict(false, "malformed_delegation", null, "request json: " + e.Message, null);
        }
        JsonObject verdict = JsonNode.Parse(answer)!.AsObject();
        return new Verdict(
            verdict["valid"]!.GetValue<bool>(),
            verdict["code"]?.GetValue<string>(),
            verdict["dimension"]?.GetValue<string>(),
            verdict["detail"]?.GetValue<string>(),
            answer);
    }
}

/// <summary>A live pass or a threshold is not usable.</summary>
public sealed class TrustEntropyException : Exception
{
    public TrustEntropyException(string message) : base(message) { }
}

/// <summary>Verify live passes and work out how much trust is left in them.</summary>
public static class LivePass
{
    /// <summary><see cref="Reason"/> is "live_pass_ok" when <see cref="Ok"/>.</summary>
    public sealed record Check(bool Ok, string Reason);

    public sealed record TrustEvaluation(
        double Trust, double Threshold, bool Passed, double ElapsedSeconds, double InitialTrust, double DecayLambda);

    /// <summary>
    /// Check that a live pass is authentic and inside its window. The vitals service key
    /// is a did:key, a Multikey or a JWK; null means none was given.
    /// A live pass has two signatures: give the service's ML-DSA key too
    /// (<paramref name="vitalsMldsaKey"/>, "u...", new in 5.1.0).
    /// <paramref name="requirePostQuantum"/> false checks the Ed25519 one alone.
    /// </summary>
    public static Check Verify(
        string livePassJson, string? vitalsKey, DateTimeOffset? at = null, long clockSkewSeconds = 30,
        bool allowSelfIssued = false, string? subjectPublicKey = null, string? vitalsMldsaKey = null,
        bool requirePostQuantum = true)
    {
        JsonNode vitals = vitalsKey is not null && vitalsMldsaKey is not null
            ? BothKeys(vitalsKey, vitalsMldsaKey)
            : JsonValue.Create(vitalsKey ?? "");
        var request = new JsonObject { ["vitals"] = vitals, ["allowSelfIssued"] = allowSelfIssued, ["requirePostQuantum"] = requirePostQuantum };
        Check check = Ask(request, livePassJson, at, clockSkewSeconds, subjectPublicKey);
        return vitalsKey is null && check.Reason.StartsWith("live_pass_unverified:", StringComparison.Ordinal)
            ? new Check(false, "live_pass_unverified:no vitals service key supplied")
            : check;
    }

    /// <summary>At least <paramref name="threshold"/> of the vitals services (did:key DIDs) signed the live pass.</summary>
    public static Check VerifyQuorum(
        string livePassJson, IReadOnlyList<string> vitalsServices, long threshold, DateTimeOffset? at = null,
        long clockSkewSeconds = 30, string? subjectPublicKey = null, IReadOnlyDictionary<string, string>? mldsaKeys = null,
        bool requirePostQuantum = true)
    {
        JsonNode services = TrustNative.TextList(vitalsServices);
        if (mldsaKeys is not null)
        {
            var keys = new JsonObject();
            foreach (string did in vitalsServices) keys[did] = ServiceKeys(did, did, mldsaKeys);
            services = keys;
        }
        return Quorum(livePassJson, services, vitalsServices.Count, threshold, at, clockSkewSeconds, subjectPublicKey, requirePostQuantum);
    }

    /// <summary>The same with a key for each vitals service DID.</summary>
    public static Check VerifyQuorum(
        string livePassJson, IReadOnlyDictionary<string, string> vitalsServices, long threshold, DateTimeOffset? at = null,
        long clockSkewSeconds = 30, string? subjectPublicKey = null, IReadOnlyDictionary<string, string>? mldsaKeys = null,
        bool requirePostQuantum = true)
    {
        var keys = new JsonObject();
        foreach (var entry in vitalsServices) keys[entry.Key] = ServiceKeys(entry.Key, entry.Value, mldsaKeys);
        return Quorum(livePassJson, keys, vitalsServices.Count, threshold, at, clockSkewSeconds, subjectPublicKey, requirePostQuantum);
    }

    /// <summary>How much trust is left in a live pass, against a threshold.</summary>
    public static TrustEvaluation EvaluateTrust(string livePassJson, double threshold, DateTimeOffset? at = null)
    {
        if (!double.IsFinite(threshold)) throw new TrustEntropyException("the threshold is not a finite number");
        JsonNode livePass = TrustNative.Read(livePassJson) as JsonObject
            ?? throw new TrustEntropyException("live_pass must be a dict");
        JsonObject answer = TrustNative.Ask(
            TrustNative.Trust,
            new JsonObject { ["livePass"] = livePass, ["threshold"] = threshold, ["now"] = Now(at) },
            m => new TrustEntropyException(m));
        double Number(string name) => answer[name]!.GetValue<double>();
        return new TrustEvaluation(
            Number("trust"), threshold, answer["passed"]!.GetValue<bool>(),
            Number("elapsedSeconds"), Number("initialTrust"), Number("decayLambda"));
    }

    private static string Now(DateTimeOffset? at)
        => (at ?? DateTimeOffset.UtcNow).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);

    private static JsonObject BothKeys(string ed25519, string mldsa) => new() { ["ed25519"] = ed25519, ["mldsa"] = mldsa };

    // One service's key, with its ML-DSA key when one is named for its DID.
    private static JsonNode ServiceKeys(string did, string ed25519, IReadOnlyDictionary<string, string>? mldsaKeys)
        => mldsaKeys is not null && mldsaKeys.TryGetValue(did, out string? mldsa) ? BothKeys(ed25519, mldsa) : JsonValue.Create(ed25519)!;

    private static Check Quorum(
        string livePassJson, JsonNode vitalsServices, int count, long threshold, DateTimeOffset? at, long skew, string? subject,
        bool requirePostQuantum)
    {
        if (threshold < 1 || threshold > count)
            throw new VouchException($"threshold must be a whole number from 1 to {count}");
        var request = new JsonObject { ["vitals"] = vitalsServices, ["threshold"] = threshold, ["requirePostQuantum"] = requirePostQuantum };
        return Ask(request, livePassJson, at, skew, subject);
    }

    private static Check Ask(JsonObject request, string livePassJson, DateTimeOffset? at, long skew, string? subject)
    {
        Check check = Judge(request, livePassJson, at, skew, subject);
        Telemetry.LivePassChecked(check.Ok, check.Reason, livePassJson);
        return check;
    }

    private static Check Judge(JsonObject request, string livePassJson, DateTimeOffset? at, long skew, string? subject)
    {
        ProtocolTime.CheckClockSkew(skew);
        var malformed = new Check(false, "live_pass_malformed:not plain JSON");
        JsonNode? livePass = TrustNative.Read(livePassJson);
        if (livePass is null) return malformed;
        request["livePass"] = livePass;
        if (subject is not null) request["subjectKey"] = subject;
        request["now"] = Now(at);
        request["clockSkewSeconds"] = skew;
        try
        {
            JsonObject answer = JsonNode.Parse(TrustNative.LivePass(request.ToJsonString(TrustNative.Writing)))!.AsObject();
            return new Check(answer["ok"]!.GetValue<bool>(), answer["reason"]!.GetValue<string>());
        }
        catch (VouchException e) when (e.Message.StartsWith("json:", StringComparison.Ordinal))
        {
            // A live pass the core cannot read is a refusal, never an exception.
            return malformed;
        }
    }
}

/// <summary>Trust anchored in one pinned Vouch Protocol root: build the chain and walk it.</summary>
public static class RootOfTrust
{
    public const string ActionIssueAgentIdentity = "issueAgentIdentity";

    /// <summary>When a trust credential starts and how long it lasts.</summary>
    public sealed record BuildOptions
    {
        /// <summary>Null: the default for the kind of credential.</summary>
        public long? ValidSeconds { get; init; }
        public DateTimeOffset? ValidFrom { get; init; }
        public DateTimeOffset? Created { get; init; }
        public string? CredentialStatusJson { get; init; }
        public string? CredentialId { get; init; }
        /// <summary>Both proofs, Ed25519 and ML-DSA (the default). False signs with the Ed25519 key alone.</summary>
        public bool PostQuantum { get; init; } = true;
    }

    /// <summary>What a chain is checked with.</summary>
    public sealed record ChainOptions
    {
        public string? ActionCredential { get; init; }
        public string? RootCredential { get; init; }
        public string RequiredAction { get; init; } = ActionIssueAgentIdentity;
        /// <summary>
        /// DID to Ed25519 public key (base64): the keys you already hold. A pinned
        /// key only finds a DID's key and never makes that DID trusted: a chain of
        /// grants the action carries must start at the trusted root.
        /// </summary>
        public IReadOnlyDictionary<string, string>? PinnedKeys { get; init; }
        public long ClockSkewSeconds { get; init; } = 30;
        public Func<string, bool>? IsRevoked { get; init; }
        /// <summary>Where an accepted action is remembered. Null: this process's.</summary>
        public IReplayStore? ReplayStore { get; init; }
        /// <summary>False to accept the same action credential again.</summary>
        public bool Replay { get; init; } = true;
        /// <summary>
        /// DID to ML-DSA public key (base64). A did:key names only its Ed25519
        /// key, so pin the ML-DSA key of the root, the issuer and the agent
        /// here. A pinned key's proof is always required.
        /// </summary>
        public IReadOnlyDictionary<string, string>? MldsaKeys { get; init; }
        /// <summary>
        /// Refuse a credential of the chain, or the action, without its ML-DSA
        /// proof (the default). False accepts the Ed25519 proof alone from an
        /// issuer whose ML-DSA key is not pinned.
        /// </summary>
        public bool RequirePostQuantum { get; init; } = true;
    }

    public sealed record ChainResult(
        bool Ok, string? Reason, string? AgentDid, string? IssuerDid, string? RootDid,
        string? AttributesJson, string? ActionJson);

    private static readonly MemoryReplayStore Used = new();

    /// <summary>A fresh did:key identity.</summary>
    public static AgentIdentity GenerateDidKeyIdentity() => AgentIdentity.Create();

    /// <summary>The root's own credential. No scope is ["ai-agent", "robot"].</summary>
    public static string BuildRootOfTrust(
        AgentIdentity root, string name, IReadOnlyList<string>? scope = null, BuildOptions? options = null)
    {
        var request = new JsonObject { ["kind"] = "root", ["name"] = name };
        if (scope is not null) request["scope"] = TrustNative.TextList(scope);
        return Build(root, request, options);
    }

    /// <summary>The root recognizes <paramref name="issuerDid"/>. No actions is ["issueAgentIdentity"].</summary>
    public static string BuildRecognizedIssuer(
        AgentIdentity root, string issuerDid, IReadOnlyList<string>? recognizedActions = null, BuildOptions? options = null)
    {
        var request = new JsonObject { ["kind"] = "recognizedIssuer", ["subjectDid"] = issuerDid };
        if (recognizedActions is not null) request["recognizedActions"] = TrustNative.TextList(recognizedActions);
        return Build(root, request, options);
    }

    /// <summary>A recognized issuer binds an agent's DID to its attributes (a JSON object).</summary>
    public static string BuildAgentIdentityCredential(
        AgentIdentity issuer, string subjectDid, string attributesJson, BuildOptions? options = null)
        => Build(issuer, new JsonObject
        {
            ["kind"] = "agentIdentity",
            ["subjectDid"] = subjectDid,
            ["attributes"] = TrustNative.Read(attributesJson) ?? throw new VouchException("attributes must be a non-empty dict"),
        }, options);

    // Build the unsigned credential in the core, then sign it there: both
    // proofs by default, the Ed25519 one alone with PostQuantum false.
    private static string Build(AgentIdentity signer, JsonObject request, BuildOptions? options)
    {
        options ??= new BuildOptions();
        request["op"] = "build";
        request["issuerDid"] = signer.Did;
        request["credentialId"] = options.CredentialId ?? "urn:uuid:" + Guid.NewGuid().ToString("D");
        request["validFrom"] = ProtocolTime.FormatProtocolTime(options.ValidFrom ?? DateTimeOffset.UtcNow);
        if (options.ValidSeconds is long seconds) request["validSeconds"] = seconds;
        if (options.CredentialStatusJson is not null)
            request["credentialStatus"] = TrustNative.Read(options.CredentialStatusJson)
                ?? throw new VouchException("credential_status must be a dict");
        JsonObject built = TrustNative.Ask(TrustNative.Root, request, m => new VouchException(m));
        return signer.SignBuilt(built["credential"]!, ProtocolTime.FormatProtocolTime(options.Created ?? DateTimeOffset.UtcNow),
            options.PostQuantum, "set PostQuantum = false in the BuildOptions");
    }

    // The ML-DSA keys as the core takes them: DID to Multikey ("u", base64url).
    private static JsonObject MldsaMultikeys(IReadOnlyDictionary<string, string>? keys)
    {
        var out_ = new JsonObject();
        if (keys is null) return out_;
        foreach (var entry in keys) out_[entry.Key] = Multikey.EncodeMldsaPublic(Convert.FromBase64String(entry.Value));
        return out_;
    }

    /// <summary>
    /// Verify an agent identity against one pinned Vouch Protocol root: the root
    /// recognizes the issuer, the issuer names the agent, and the action (when
    /// given) is the agent's own.
    /// </summary>
    public static ChainResult VerifyIdentityChain(
        string identityCredential, string recognizedIssuerCredential, string trustedRoot, ChainOptions? options = null)
    {
        options ??= new ChainOptions();
        ProtocolTime.CheckClockSkew(options.ClockSkewSeconds);
        // A pinned key that is not an ML-DSA key is the caller's mistake: it throws.
        JsonObject mldsaKeys = MldsaMultikeys(options.MldsaKeys);
        static ChainResult Refuse(string reason) => new(false, reason, null, null, null, null, null);
        JsonNode? identity = TrustNative.Read(identityCredential);
        JsonNode? recognized = TrustNative.Read(recognizedIssuerCredential);
        JsonNode? root = options.RootCredential is null ? null : TrustNative.Read(options.RootCredential);
        if (identity is null || recognized is null || (options.RootCredential is not null && root is null))
            return Refuse("malformed_request");

        var request = new JsonObject
        {
            ["op"] = "verifyChain",
            ["identity"] = identity,
            ["recognized"] = recognized,
            ["trustedRoot"] = trustedRoot ?? "",
            ["hasAction"] = options.ActionCredential is not null,
            ["requiredAction"] = options.RequiredAction,
            ["clockSkewSeconds"] = options.ClockSkewSeconds,
            ["keys"] = new JsonArray(),
            ["checkRevoked"] = options.IsRevoked is not null,
            ["revoked"] = new JsonObject(),
            ["requirePostQuantum"] = options.RequirePostQuantum,
            ["mldsaKeys"] = mldsaKeys.DeepClone(),
        };
        if (root is not null) request["root"] = root;

        Replayable? used = null;
        JsonObject? result = null;
        for (int step = 0; step < 16 && result is null; step++)
        {
            request["now"] = TrustNative.Now();
            JsonObject answer = TrustNative.Ask(TrustNative.Root, request, m => new VouchException(m));
            if (answer["result"] is JsonObject done)
            {
                result = done;
                break;
            }
            JsonObject ask = answer["ask"]!.AsObject();
            string kind = ask["kind"]!.GetValue<string>();
            if (kind == "key")
            {
                string did = ask["did"]!.GetValue<string>();
                string? key = null;
                if (options.PinnedKeys is not null && options.PinnedKeys.TryGetValue(did, out string? pinned)) key = pinned;
                key ??= AgentIdentity.PublicKeyForIssuer(did);
                request["keys"]!.AsArray().Add((JsonNode)new JsonObject
                {
                    ["did"] = did,
                    ["vm"] = ask["vm"]?.DeepClone(),
                    ["publicKey"] = key,
                });
            }
            else if (kind == "revoked" && options.IsRevoked is not null)
            {
                string which = ask["which"]!.GetValue<string>();
                request["revoked"]![which] = options.IsRevoked(which == "identity" ? identityCredential : recognizedIssuerCredential);
            }
            else if (kind == "action" && options.ActionCredential is not null)
            {
                used = DecideAction(trustedRoot, options, mldsaKeys, out string? refusal);
                // The verifier's refusal goes with the verdict, so the core can tell a
                // chain that does not start at the trusted root from a bad signature.
                request["action"] = new JsonObject { ["valid"] = used is not null, ["issuer"] = used?.Issuer, ["reason"] = refusal };
            }
            else
            {
                return Refuse("malformed_request");
            }
        }
        if (result is null) return Refuse("malformed_request");
        if (!result["ok"]!.GetValue<bool>()) return Refuse(result["reason"]?.GetValue<string>() ?? "");

        // Answering took time: a credential that ended meanwhile no longer counts.
        var held = new[]
        {
            ("recognized_issuer_", (string?)recognizedIssuerCredential),
            ("identity_", identityCredential),
            ("root_", options.RootCredential),
        };
        if (Ended(held, options.ClockSkewSeconds) is string over) return Refuse(over);
        if (used is { SingleUse: true } && options.Replay)
        {
            IReplayStore store = options.ReplayStore ?? Used;
            bool first;
            try
            {
                first = store.CheckAndMark(used.Key, DateTimeOffset.UnixEpoch.AddSeconds(used.ExpiresAt), DateTimeOffset.UtcNow);
            }
            catch (Exception)
            {
                return Refuse("the replay store could not answer");
            }
            if (!first) return Refuse("this credential was already used");
            if (Ended(held, options.ClockSkewSeconds) is string late) return Refuse(late);
        }
        return new ChainResult(
            true, null, result["agentDid"]?.GetValue<string>(), result["issuerDid"]?.GetValue<string>(),
            result["rootDid"]?.GetValue<string>(), result["attributes"]?.ToJsonString(TrustNative.Writing),
            options.ActionCredential);
    }

    private sealed record Replayable(string Issuer, string Key, double ExpiresAt, bool SingleUse);

    // The core's decision on the action credential, null when it does not verify.
    // The pinned keys only find keys. A chain of grants the action carries must
    // start at trustedRoot, never at a DID that is only pinned; an action with
    // no chain is the agent's own and needs none.
    private static Replayable? DecideAction(string trustedRoot, ChainOptions options, JsonObject mldsaKeys, out string? refusal)
    {
        refusal = null;
        var request = new JsonObject
        {
            ["trustedRoot"] = new JsonArray(trustedRoot ?? ""),
            ["chainRequiredOutsideRoots"] = false,
            ["requirePostQuantum"] = options.RequirePostQuantum,
            ["mldsaKeys"] = mldsaKeys.DeepClone(),
            ["credential"] = options.ActionCredential,
            ["now"] = TrustNative.Now(),
            ["clockSkewSeconds"] = options.ClockSkewSeconds,
            ["statusLists"] = new JsonObject(),
            ["checkStatus"] = true,
            ["callersByName"] = new JsonArray(),
        };
        try
        {
            if (options.PinnedKeys is { Count: > 0 })
            {
                var keys = new JsonObject();
                foreach (var entry in options.PinnedKeys)
                {
                    string x = entry.Value.TrimEnd('=').Replace('+', '-').Replace('/', '_');
                    keys[entry.Key] = new JsonObject { ["kty"] = "OKP", ["crv"] = "Ed25519", ["x"] = x }.ToJsonString();
                }
                request["trustedKeys"] = keys;
            }
            JsonObject answer = JsonNode.Parse(TrustNative.Decision(request.ToJsonString(TrustNative.Writing)))!.AsObject();
            if (!answer["valid"]!.GetValue<bool>())
            {
                refusal = answer["reason"] is JsonValue why && why.TryGetValue(out string? text) ? text : null;
                return null;
            }
            string? issuer = answer["passport"]?["issuer"]?.GetValue<string>();
            JsonObject replay = answer["replay"]!.AsObject();
            string? key = replay["key"]?.GetValue<string>();
            if (string.IsNullOrEmpty(issuer) || string.IsNullOrEmpty(key)) return null;
            return new Replayable(issuer, key, replay["expiresAt"]!.GetValue<double>(), replay["singleUse"]!.GetValue<bool>());
        }
        catch (Exception e) when (e is VouchException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    // The core's refusal for the first credential of the chain that has ended.
    private static string? Ended(IEnumerable<(string Prefix, string? Credential)> held, long skew)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var (prefix, credential) in held)
        {
            if (credential is null) continue;
            bool over = true;
            try
            {
                string until = TrustNative.Read(credential)!["validUntil"]!.GetValue<string>();
                over = now - ProtocolTime.ParseProtocolTimeNs(until).EpochSeconds > skew;
            }
            catch (Exception e) when (e is ProtocolTimeException or InvalidOperationException or NullReferenceException) { }
            if (over) return prefix + "expired";
        }
        return null;
    }
}
