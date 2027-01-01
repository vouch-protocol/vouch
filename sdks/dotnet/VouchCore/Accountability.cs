// The audit trail, outcomes, history, reasoned actions, limits on a
// permission and actions that wait, over the Rust core.
//
// Each method takes one JSON object as text and answers in JSON text. A member
// that is a signed record ("commitment", "credential", "context", "treeHead"
// ...) is that record's JSON text, so no number in it changes on the way. A
// signer is {"did", "verificationMethod", "created", "seed", "mldsaSecretKey",
// "mldsaPublicKey"}, the keys in standard base64. A record carries two
// signatures, Ed25519 and ML-DSA: "postQuantum": false in the signer signs with
// the first alone. A check takes both public keys ("publicKey" and
// "mldsaPublicKey"), and "requirePostQuantum": false reads a record with one
// signature, made with 5.0.0 or older. A request that cannot be used, or a rule
// that refuses to sign, throws VouchException.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

internal static class AccountabilityCore
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);
    [DllImport(Lib)] private static extern IntPtr vouch_accountability_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_trail_file([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);

    internal static string Accountability(string requestJson) => Take(vouch_accountability_rules(requestJson, out var err), err);
    internal static string Trail(string requestJson) => Take(vouch_trail_file(requestJson, out var err), err);
    internal static string Reasoning(string requestJson) => Vouch.ReasoningRules(requestJson);

    private static string Take(IntPtr result, IntPtr err)
    {
        if (result == IntPtr.Zero)
        {
            string msg = err == IntPtr.Zero ? "unknown error" : (Marshal.PtrToStringUTF8(err) ?? "error");
            if (err != IntPtr.Zero) vouch_string_free(err);
            throw new VouchException(msg);
        }
        string s = Marshal.PtrToStringUTF8(result) ?? string.Empty;
        vouch_string_free(result);
        return s;
    }

    /// <summary>The caller's object with the rule's name. Its own text is kept, so no number changes.</summary>
    internal static string Call(Func<string, string> entry, string rule, string paramsJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(paramsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new VouchException("the request must be an object");
            if (doc.RootElement.TryGetProperty("fn", out _)) throw new VouchException("the request holds a member \"fn\"");
        }
        catch (JsonException e)
        {
            throw new VouchException(e.Message);
        }
        string rest = paramsJson.Trim()[1..].TrimStart();
        return entry("{\"fn\":\"" + rule + "\"" + (rest == "}" ? "" : ",") + rest);
    }

    internal static string Now() => DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
}

// BEGIN rules
/// <summary>The audit trail's signed papers, the public log, outcomes and history. Each method takes one JSON object and answers in JSON text; a refusal to run throws a <see cref="VouchException"/>.</summary>
public static class Accountability
{
    /// <summary>{"document", "publicKey"}: is a signed export whole and signed by this key?</summary>
    public static string VerifyExport(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "verifyExport", paramsJson);

    /// <summary>{"signer", "reviewer", "actionRef", "decision", "note"?, "reviewedAt"?}: record that a person looked.</summary>
    public static string BuildOversight(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "buildOversight", paramsJson);

    /// <summary>{"document", "publicKey"}: is it signed by this key?</summary>
    public static string VerifyOversight(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "verifyOversight", paramsJson);

    /// <summary>{"entry" | "entryText" | "entryBytes"}: the digest a public log keeps.</summary>
    public static string EntryDigest(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "entryDigest", paramsJson);

    /// <summary>{"digests"}: the root of the log.</summary>
    public static string LogRoot(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "logRoot", paramsJson);

    /// <summary>{"digests", "index", "treeSize"?}: that an entry is in the log.</summary>
    public static string InclusionProof(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "inclusionProof", paramsJson);

    /// <summary>{"digests", "oldSize"}: that nothing was taken out of the log.</summary>
    public static string ConsistencyProof(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "consistencyProof", paramsJson);

    /// <summary>{"digests", "logId", "signer"}: the log signs where it stands.</summary>
    public static string SignTreeHead(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "signTreeHead", paramsJson);

    /// <summary>{"treeHead", "logPublicKey", "logId"?}.</summary>
    public static string VerifyTreeHead(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "verifyTreeHead", paramsJson);

    /// <summary>{"entry", "index", "treeHead", "proof", "logPublicKey", "logId"?}.</summary>
    public static string CheckInclusion(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "checkInclusion", paramsJson);

    /// <summary>{"oldHead", "newHead", "proof", "logPublicKey", "logId"?}.</summary>
    public static string CheckConsistency(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "checkConsistency", paramsJson);

    /// <summary>{"signer", "claim", "settlement", ...}: say what you expect, before the action.</summary>
    public static string CommitOutcome(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "commitOutcome", paramsJson);

    /// <summary>{"commitment", "publicKey"}.</summary>
    public static string VerifyCommitment(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "verifyCommitment", paramsJson);

    /// <summary>{"signer", "commitment", "outcome", ...}: sign what came of it.</summary>
    public static string AttestOutcome(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "attestOutcome", paramsJson);

    /// <summary>{"attestation", "publicKey", "commitment"?, "committerPublicKey"?}.</summary>
    public static string VerifyAttestation(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "verifyAttestation", paramsJson);

    /// <summary>{"method", "reference", ...}: a proof that a commitment existed by a time.</summary>
    public static string TimestampAnchor(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "timestampAnchor", paramsJson);

    /// <summary>{"ledger", ...}: where the records of an agent are kept.</summary>
    public static string AccountabilityPointer(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "accountabilityPointer", paramsJson);

    /// <summary>{"did", "auditTrails"?, "auditHeads"?, "flightRecorders"?, "transparency"?, "grants"?, "vitalsDirs"?, "livePasses"?, "keys"?, "auditHeadKey"?, "auditHeadSigners"?, "logPublicKey"?, "mldsaKeys"?}: every record about one agent, each one checked.</summary>
    public static string BuildHistory(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Trail, "history", paramsJson);

    /// <summary>{"did", "records"}: the history as a plain text table.</summary>
    public static string RenderTable(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Accountability, "historyTable", paramsJson);
}

/// <summary>Reasoned actions, limits on a permission, and actions that wait. Each method takes one JSON object and answers in JSON text; a refusal to run throws a <see cref="VouchException"/>.</summary>
public static class Reasoning
{
    /// <summary>sign an action together with its reason. With a "seed" it signs two proofs, Ed25519 and ML-DSA, and needs "mldsaSecretKey" and "mldsaPublicKey"; "postQuantum": false signs with the Ed25519 key alone.</summary>
    public static string SignReasonedAction(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "signReasonedAction", paramsJson);

    /// <summary>why a reasoned action is refused, if it is. "mldsaPublicKey" (a Multikey) is the agent's ML-DSA key; the Ed25519 proof alone is refused unless "requirePostQuantum" is false and no ML-DSA key is given.</summary>
    public static string CheckReasonedAction(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "checkReasonedAction", paramsJson);

    /// <summary>{"justification", "credential", "publicKey", "mldsaPublicKey"?, "requirePostQuantum"?, "artifacts"?}: does the shown reason match the sealed one?</summary>
    public static string VerifyJustification(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "verifyJustification", paramsJson);

    /// <summary>one link of a permission with limits.</summary>
    public static string BuildCapability(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "buildCapability", paramsJson);

    /// <summary>{"caveat", "context"}: does this limit allow the action?</summary>
    public static string EvaluateCaveat(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "evaluateCaveat", paramsJson);

    /// <summary>{"chain"}: every limit of the chain.</summary>
    public static string ChainCaveats(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "chainCaveats", paramsJson);

    /// <summary>announce a big action, and start its waiting time.</summary>
    public static string CommitIntent(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "commitIntent", paramsJson);

    /// <summary>{"credential", "publicKey"}: is the announcement genuine?</summary>
    public static string VerifyIntent(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "verifyIntent", paramsJson);

    /// <summary>stop an announced action.</summary>
    public static string VetoIntent(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "vetoIntent", paramsJson);

    /// <summary>say the waiting time is over and the action runs.</summary>
    public static string Execute(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "execute", paramsJson);

    /// <summary>may the action run? {"ok", "reason"}. A witness of the announcement time is required unless "requireWitness" is false; "minClass" and "minWaitSeconds" are your own rule.</summary>
    public static string CheckExecution(string paramsJson) => AccountabilityCore.Call(AccountabilityCore.Reasoning, "checkExecution", paramsJson);

    /// <summary>May this chain of limited permissions do this action? The request is
    /// {"chain": [link text], "context": text, "now"?, "clockSkewSeconds"?,
    /// "rootIssuer"? | "trustedRoot"?, "maxCaveats"?}; the answer is {"ok",
    /// "reason"}. keyOf gives an issuer's keys: the JSON text
    /// {"ed25519": Multikey, "mldsa": Multikey}, or the Ed25519 Multikey alone for
    /// links with one signature, or null for none (a did:key then uses the key it
    /// holds). "requirePostQuantum": false reads links made with 5.0.0 or older. revoked says whether a link id or a
    /// DID is revoked; left out, nothing is. A lookup that throws refuses.</summary>
    public static string VerifyCapability(string paramsJson, Func<string, string?>? keyOf = null, Func<string, bool>? revoked = null)
    {
        string request = AccountabilityCore.Call(text => text, "verifyCapability", paramsJson);
        using (var doc = JsonDocument.Parse(request))
        {
            if (doc.RootElement.TryGetProperty("answers", out _)) throw new VouchException("the request holds a member this method fills in");
            if (!doc.RootElement.TryGetProperty("now", out _))
            {
                request = request.TrimEnd()[..^1] + ",\"now\":\"" + AccountabilityCore.Now() + "\"}";
            }
        }
        string open = request.TrimEnd()[..^1];
        var keys = new JsonObject();
        var gone = new JsonObject();
        for (int round = 0; round < 4; round++)
        {
            var answers = new JsonObject { ["keys"] = keys.DeepClone(), ["revoked"] = gone.DeepClone() };
            string result = AccountabilityCore.Reasoning(open + ",\"answers\":" + answers.ToJsonString() + "}");
            using var got = JsonDocument.Parse(result);
            if (!got.RootElement.TryGetProperty("ask", out var ask)) return result;
            foreach (var item in ask.GetProperty("keys").EnumerateArray())
            {
                string did = item.GetString()!;
                JsonNode? found = null;
                if (keyOf != null)
                {
                    try { found = keyOf(did) is { Length: > 0 } key ? JsonValue.Create(key) : null; }
                    catch (Exception) { found = JsonValue.Create(false); }
                }
                keys[did] = found;
            }
            foreach (var item in ask.GetProperty("revoked").EnumerateArray())
            {
                string id = item.GetString()!;
                bool isRevoked = false;
                if (revoked != null)
                {
                    try { isRevoked = revoked(id); }
                    catch (Exception) { isRevoked = true; }
                }
                gone[id] = isRevoked;
            }
        }
        throw new VouchException("the capability check still asks for more after its answers");
    }
}

// END rules

/// <summary>A file where each line is chained to the one before, so a changed or
/// missing line shows. Programs in every language can share one trail.</summary>
public sealed class AuditTrail
{
    private readonly string _path;
    private readonly object _lock = new();
    private string _file;

    /// <summary>Open (a missing file is a new trail) and check every line. With a
    /// signed head and its signer's keys, the file must hold at least what the
    /// head covers. A head carries two signatures: give the signer's ML-DSA key
    /// ("u" Multikey) as <paramref name="mldsaPublicKey"/>.
    /// <paramref name="requirePostQuantum"/> false reads a head made with 5.0.0
    /// or older. Both are new in 5.1.0.</summary>
    public AuditTrail(string path, string? signedHead = null, string? publicKey = null, string? mldsaPublicKey = null,
        bool requirePostQuantum = true)
    {
        _path = path;
        var got = Call("open", CheckRequest(path, signedHead, publicKey, mldsaPublicKey, requirePostQuantum));
        _file = (string)got["file"]!;
        State = got["state"]!.ToJsonString();
        ProvenCount = (long)got["provenCount"]!;
    }

    /// <summary>Where the chain stands: {"count", "head"}.</summary>
    public string State { get; private set; }

    /// <summary>How many entries the signed head given at open covers.</summary>
    public long ProvenCount { get; }

    /// <summary>Write one entry and return {"line", "entryHash", "state"}. The
    /// time is now unless given. An entry that is refused (a whole number past
    /// 64 bits, say) writes nothing.</summary>
    public string Append(string action, string? actor = null, string? resource = null, string? decision = null, string? metadataJson = null, string? timestamp = null)
    {
        var members = new List<string>();
        void Put(string name, string? value)
        {
            if (value != null) members.Add(JsonSerializer.Serialize(name) + ":" + Text(value));
        }
        Put("action", action);
        Put("actor", actor);
        Put("resource", resource);
        Put("decision", decision);
        Put("timestamp", timestamp ?? AccountabilityCore.Now());
        // The metadata goes in as written; the core reads the whole request strictly.
        if (metadataJson != null)
        {
            using (JsonDocument.Parse(metadataJson)) { }
            members.Add("\"metadata\":" + metadataJson);
        }
        lock (_lock)
        {
            var got = Call("append", "{\"file\":" + Text(_file) + ",\"entry\":{" + string.Join(",", members) + "}}");
            _file = (string)got["file"]!;
            State = got["state"]!.ToJsonString();
            return new JsonObject
            {
                ["line"] = (string)got["line"]!,
                ["entryHash"] = (string)got["entryHash"]!,
                ["state"] = JsonNode.Parse(State),
            }.ToJsonString();
        }
    }

    /// <summary>Read the file and check every line now.</summary>
    public string Verify(string? signedHead = null, string? publicKey = null, string? mldsaPublicKey = null,
        bool requirePostQuantum = true) => Read(_path, signedHead, publicKey, mldsaPublicKey, requirePostQuantum);

    /// <summary>The state, signed: keep it apart from the trail, so a trail that was cut short shows.</summary>
    public string SignedHead(string signerJson) =>
        AccountabilityCore.Call(AccountabilityCore.Accountability, "signedHead", "{\"state\":" + State + ",\"signer\":" + Signer(signerJson) + "}");

    /// <summary>The whole trail as one signed document.</summary>
    public string SignedExport(string signerJson)
    {
        var text = JsonNode.Parse(Verify())!["text"] ?? throw new VouchException("the trail does not read, so it is not exported");
        return AccountabilityCore.Call(AccountabilityCore.Accountability, "signedExport", "{\"text\":" + Text((string)text!) + ",\"signer\":" + Signer(signerJson) + "}");
    }

    // Caller text goes in only when it reads as exactly one JSON object.
    private static string Signer(string signerJson)
    {
        TrustNative.ObjectPart(signerJson, "signer_json");
        return signerJson;
    }

    /// <summary>Check a trail you did not write: {"ok", "reasons", "brokenAt", "state", "provenCount", "text", ...}.</summary>
    public static string Read(string path, string? signedHead = null, string? publicKey = null, string? mldsaPublicKey = null,
        bool requirePostQuantum = true) =>
        AccountabilityCore.Call(AccountabilityCore.Trail, "read",
            CheckRequest(path, signedHead, publicKey, mldsaPublicKey, requirePostQuantum));

    /// <summary>Cut off a last line that a crash left half written. {"removed"}.</summary>
    public static string TruncateTornTail(string path) =>
        AccountabilityCore.Call(AccountabilityCore.Trail, "truncateTornTail", Request(("path", path)));

    private static string Text(string value) => JsonSerializer.Serialize(value);

    private static string CheckRequest(string path, string? signedHead, string? publicKey, string? mldsaPublicKey,
        bool requirePostQuantum)
    {
        string request = Request(("path", path), ("signedHead", signedHead), ("publicKey", publicKey),
            ("mldsaPublicKey", mldsaPublicKey));
        return requirePostQuantum ? request : request[..^1] + ",\"requirePostQuantum\":false}";
    }

    private static string Request(params (string Name, string? Value)[] members)
    {
        var parts = new List<string>();
        foreach (var (name, value) in members)
        {
            if (value != null) parts.Add(Text(name) + ":" + Text(value));
        }
        return "{" + string.Join(",", parts) + "}";
    }

    private static JsonNode Call(string rule, string paramsJson) =>
        JsonNode.Parse(AccountabilityCore.Call(AccountabilityCore.Trail, rule, paramsJson))!;
}
