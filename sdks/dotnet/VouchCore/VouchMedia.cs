// Vouch Protocol: media, transport and signed tools.
//
// Your program opens files and decodes pictures and sound, and connects to the
// network. The core signs and checks the bytes it is given, and never decodes a
// codec. Every method takes the request's members as a JSON object, with the
// same names in every Vouch Protocol SDK, and gives back the core's answer.
// "now" is the current time unless you give it.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace VouchProtocol.Core;

internal static class VouchRules
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);
    [DllImport(Lib)] private static extern IntPtr vouch_media_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_transport_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_tool_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_media_bytes([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, byte[] data, UIntPtr dataLen, out IntPtr err);

    internal static JsonObject Media(JsonObject request) => Read(vouch_media_rules(request.ToJsonString(), out IntPtr err), err);
    internal static JsonObject Transport(JsonObject request) => Read(vouch_transport_rules(request.ToJsonString(), out IntPtr err), err);
    internal static JsonObject Tool(JsonObject request) => Read(vouch_tool_rules(request.ToJsonString(), out IntPtr err), err);

    // "watermarkEmbed" writes over data.
    internal static JsonObject Bytes(JsonObject request, byte[] data) =>
        Read(vouch_media_bytes(request.ToJsonString(), data, (UIntPtr)data.Length, out IntPtr err), err);

    private static JsonObject Read(IntPtr result, IntPtr err)
    {
        if (result == IntPtr.Zero)
        {
            string message = err == IntPtr.Zero ? "unknown error" : Marshal.PtrToStringUTF8(err)!;
            if (err != IntPtr.Zero) vouch_string_free(err);
            throw new VouchException(message);
        }
        string text = Marshal.PtrToStringUTF8(result)!;
        vouch_string_free(result);
        return JsonNode.Parse(text)!.AsObject();
    }

    // The request for one rule: your members, the rule's name, "now" when the
    // rule reads the time, and each default you did not give.
    internal static JsonObject Request(string fn, JsonObject members, bool needsNow, params (string Name, JsonNode? Value)[] defaults)
    {
        var request = (JsonObject)members.DeepClone();
        foreach (var (name, value) in defaults)
        {
            if (!request.ContainsKey(name)) request[name] = value;
        }
        request["fn"] = fn;
        if (needsNow && !request.ContainsKey("now"))
        {
            request["now"] = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        }
        return request;
    }
}

/// <summary>What only your program can do while a record is checked. With
/// neither, a did:key signer of a format 3.2 record is checked offline.</summary>
public sealed class MediaHost
{
    /// <summary>The pixel digest of an older record (format 3 or 2), or null.</summary>
    public Func<int, string?>? PixelDigest { get; init; }

    /// <summary>The DID document of a did:web signer as JSON text, or null.</summary>
    public Func<string, string?>? FetchDocument { get; init; }
}

/// <summary>Signed media, covenants, and who made what.</summary>
public static class VouchMedia
{
    private static JsonObject Run(string fn, JsonObject members, bool needsNow) =>
        VouchRules.Media(VouchRules.Request(fn, members, needsNow));

    /// <summary>The SHA-256 digest of a file's bytes, as a record holds it.</summary>
    public static string ComputeFileDigest(byte[] data) =>
        (string)VouchRules.Bytes(new JsonObject { ["fn"] = "fileDigest" }, (byte[])data.Clone())["digest"]!;

    /// <summary>Sign a file and get the record that goes beside it. <paramref name="members"/>
    /// takes "did", "displayName" and, as you like, "email", "claim", "exif",
    /// "parent", "credentialType" and "credentials".</summary>
    public static JsonObject SignImageNative(byte[] data, byte[] seed, JsonObject members)
    {
        var all = (JsonObject)members.DeepClone();
        all["seedB64"] = Convert.ToBase64String(seed);
        all["fileDigest"] = ComputeFileDigest(data);
        return Run("recordSign", all, true);
    }

    /// <summary>Check the record that goes beside <paramref name="data"/>. <paramref name="members"/>
    /// takes "publicKey" to pin the signer's key and "minVersion". The answer has
    /// "valid", "reason", "did", "claimed", "keySource" and "warning".</summary>
    public static JsonObject VerifyImageNative(byte[] data, string record, JsonObject? members = null, MediaHost? host = null)
    {
        var request = VouchRules.Request("recordStep", members ?? new JsonObject(), true);
        request["record"] = record;
        request["canFetch"] = host?.FetchDocument != null;
        var digests = new JsonObject();
        var documents = new JsonObject();
        for (int i = 0; i < 16; i++)
        {
            request["answers"] = new JsonObject { ["digests"] = digests.DeepClone(), ["documents"] = documents.DeepClone() };
            var answer = VouchRules.Media(request);
            if ((string)answer["next"]! != "need") return answer;
            if (answer["digest"] is JsonNode version)
            {
                int number = (int)version;
                digests[number.ToString(CultureInfo.InvariantCulture)] =
                    number == 4 ? ComputeFileDigest(data) : host?.PixelDigest?.Invoke(number);
            }
            foreach (var did in answer["documents"]?.AsArray() ?? new JsonArray())
            {
                documents[(string)did!] = host?.FetchDocument?.Invoke((string)did!);
            }
        }
        throw new VouchException("the check did not finish");
    }

    public static JsonObject FinishImageNative(JsonObject members) => Run("recordFinish", members, false);
    public static JsonObject VerifyMediaChain(JsonObject members) => Run("chain", members, false);
    public static JsonObject SuggestClaim(JsonObject members) => Run("suggestClaim", members, true);
    public static JsonObject GenerateVerifyShortlink(JsonObject members) => Run("badge", members, false);
    public static JsonObject SignInferenceProvenance(JsonObject members) => Run("provenanceSign", members, true);
    public static JsonObject VerifyInferenceProvenance(JsonObject members) => Run("provenanceVerify", members, false);
    public static JsonObject CheckReplay(JsonObject members) => Run("replayCheck", members, false);
    public static JsonObject OutputDigest(JsonObject members) => Run("outputDigest", members, false);
    public static JsonObject ContextRoot(JsonObject members) => Run("contextRoot", members, false);
    public static JsonObject ObserveAttribution(JsonObject members) => Run("attributionObserve", members, true);
    public static JsonObject RecordAttributionEdit(JsonObject members) => Run("attributionRecord", members, true);
    public static JsonObject FinalizeAttribution(JsonObject members) => Run("attributionFinalize", members, true);
    public static JsonObject VerifyAttributionManifest(JsonObject members) => Run("attributionVerify", members, false);
    public static JsonObject BlameAttribution(JsonObject members) => Run("attributionBlame", members, false);
    public static JsonObject Covenant(JsonObject members) => Run("covenant", members, false);
    public static JsonObject CheckCovenantCompliance(JsonObject members) => Run("covenantCheck", members, true);
    /// <summary>
    /// What an identity signs for one file and its C2PA manifest. Its credential
    /// carries both proofs by default: give "seedB64" with the identity's ML-DSA
    /// key as "mldsaSecretKey" and "mldsaPublicKey" (standard base64).
    /// "postQuantum": false signs with the Ed25519 key alone. A key held
    /// elsewhere ("publicKeyB64") signs the Ed25519 proof alone, so it needs
    /// "postQuantum": false.
    /// </summary>
    public static JsonObject BindMediaIdentity(JsonObject members) => Run("identityBind", members, true);

    /// <summary>
    /// The same for an identity you hold: its DID and keys go in for you. Both
    /// proofs by default; <paramref name="postQuantum"/> false signs with the
    /// Ed25519 key alone, as an identity whose key is held elsewhere must. That
    /// identity's key signs where it is held.
    /// </summary>
    public static JsonObject BindMediaIdentity(AgentIdentity identity, JsonObject members, bool postQuantum = true)
    {
        if (identity is null) throw new ArgumentNullException(nameof(identity));
        if (members is null) throw new ArgumentNullException(nameof(members));
        JsonObject request = members.DeepClone().AsObject();
        request["did"] = identity.Did;
        request["postQuantum"] = postQuantum;
        if (!request.ContainsKey("now")) request["now"] = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        if (identity.HeldElsewhere)
        {
            request["publicKeyB64"] = identity.StandardPublicKeyB64;
            JsonObject prepared = BindMediaIdentity(request);
            request["issuedAt"] = prepared["issuedAt"]?.DeepClone();
            request["unsigned"] = prepared["unsigned"]?.DeepClone();
            request["signatureB64"] = identity.SignElsewhere(prepared["signingInput"]!.GetValue<string>());
            return BindMediaIdentity(request);
        }
        request["seedB64"] = identity.SeedB64;
        if (postQuantum && identity.MldsaSecretKeyB64 is string secret && identity.MldsaPublicKeyB64 is string pub)
        {
            request["mldsaSecretKey"] = secret;
            request["mldsaPublicKey"] = pub;
        }
        return BindMediaIdentity(request);
    }

    public static JsonObject MediaManifest(JsonObject members) => Run("manifest", members, true);
    public static JsonObject CheckSignedMedia(JsonObject members) => Run("selfCheck", members, false);

    /// <summary>
    /// One step of the check of a file's C2PA manifest. The identity needs its
    /// ML-DSA proof by default: pin each identity's ML-DSA key as "mldsaKeys"
    /// {DID: "u..." Multikey}. "requirePostQuantum": false accepts the Ed25519
    /// proof alone from an identity whose ML-DSA key is not pinned.
    /// </summary>
    public static JsonObject C2paStep(JsonObject members) => Run("c2paStep", members, true);

    /// <summary>The C2PA store in the bytes of a PNG, JPEG, WAV or WebP file.</summary>
    public static JsonObject ManifestStore(byte[] data, string mime) =>
        VouchRules.Bytes(new JsonObject { ["fn"] = "manifestStore", ["mime"] = mime }, (byte[])data.Clone());

    /// <summary>Put a mark people do not hear into 16-bit mono sound ("sampleRate",
    /// "did"). The answer comes with the marked sound.</summary>
    public static (JsonObject Answer, byte[] Sound) EmbedWatermark(byte[] sound, JsonObject members)
    {
        var marked = (byte[])sound.Clone();
        return (VouchRules.Bytes(VouchRules.Request("watermarkEmbed", members, true), marked), marked);
    }

    /// <summary>Whether a sound holds a mark ("sampleRate"). A mark never names a signer.</summary>
    public static JsonObject DetectWatermark(byte[] sound, JsonObject members) =>
        VouchRules.Bytes(VouchRules.Request("watermarkDetect", members, false), (byte[])sound.Clone());
}

/// <summary>A failure of a transport. Any other exception from it is noted and
/// the next transport is tried.</summary>
public class TransportError : Exception
{
    public TransportError(string message) : base(message) { }
}

/// <summary>This transport cannot reach the peer: try the next one.</summary>
public sealed class TransportUnavailable : TransportError
{
    public TransportUnavailable(string message) : base(message) { }
}

/// <summary>The envelope no longer matches its seal: stop, send nothing.</summary>
public sealed class PayloadIntegrityError : TransportError
{
    public PayloadIntegrityError(string message) : base(message) { }
}

/// <summary>One way to reach a peer. It is addressed by DID, never by place, and
/// must not change the wire text it is given.</summary>
public interface ITransport
{
    string Name { get; }
    bool CanRoute(string did);
    /// <summary>Where to reach the DID, or null to try the next transport.</summary>
    Task<string?> ResolveAsync(string did, CancellationToken cancel);
    Task<string> SendAsync(string wire, string to, CancellationToken cancel);
}

/// <summary>What a dispatch did. <c>Attempts</c> lists every transport tried, in order.</summary>
public sealed record DeliveryResult(string Transport, string Locator, string EnvelopeId, string Response, IReadOnlyList<string> Attempts);

/// <summary>Sends an envelope by the first transport that reaches the peer.</summary>
public sealed class TransportManager
{
    private readonly ITransport[] _transports;

    public TransportManager(params ITransport[] transports)
    {
        if (transports.Length == 0) throw new ArgumentException("TransportManager requires at least one transport");
        _transports = (ITransport[])transports.Clone();
    }

    /// <summary>Deliver the envelope to the peer it names. The seal is checked
    /// first: an altered envelope is never routed.</summary>
    public async Task<DeliveryResult> DispatchAsync(string wire, CancellationToken cancel = default)
    {
        JsonObject opened;
        try
        {
            opened = VouchTransport.OpenEnvelope(wire);
        }
        catch (PayloadIntegrityError)
        {
            throw new PayloadIntegrityError("envelope cargo no longer matches the digest it was sealed with");
        }
        string did = (string)opened["to"]!;
        var attempts = new List<string>();
        string? last = null;
        foreach (var transport in _transports)
        {
            try
            {
                if (!transport.CanRoute(did)) continue;
                attempts.Add(transport.Name);
                string? to = await transport.ResolveAsync(did, cancel).ConfigureAwait(false);
                if (to is null) continue;
                string reply = await transport.SendAsync(wire, to, cancel).ConfigureAwait(false);
                return new DeliveryResult(transport.Name, to, (string?)opened["envelopeId"] ?? "", reply, attempts);
            }
            catch (PayloadIntegrityError) { throw; }
            catch (TransportError e) { last = e.Message; }
            catch (Exception e) when (e is not OperationCanceledException || !cancel.IsCancellationRequested)
            {
                last = $"{transport.Name}: {e.Message}";
            }
        }
        string tried = attempts.Count == 0 ? "none" : string.Join(", ", attempts);
        throw new TransportError($"no transport could deliver to {did} (tried: {tried}){(last is null ? "" : ": " + last)}");
    }
}

/// <summary>Sealed envelopes and signed routes. Nothing here connects to anything.</summary>
public static class VouchTransport
{
    private static JsonObject Run(string fn, JsonObject members, bool needsNow, params (string, JsonNode?)[] defaults) =>
        VouchRules.Transport(VouchRules.Request(fn, members, needsNow, defaults));

    /// <summary>Seal a credential ("from", "to", "payload" as JSON text, and as you like
    /// "attestations" and "provenance"). The answer has the "wire" text to send.</summary>
    public static JsonObject BuildEnvelope(JsonObject members) => Run("envelopeSeal", members, true);

    /// <summary>Read an envelope's wire text and check its seal.</summary>
    public static JsonObject OpenEnvelope(string wire)
    {
        var answer = Run("envelopeOpen", new JsonObject { ["wire"] = wire }, false);
        if ((string?)answer["refused"] is string reason)
        {
            if ((bool?)answer["altered"] == true) throw new PayloadIntegrityError(reason);
            throw new TransportError(reason);
        }
        return answer;
    }

    public static JsonObject BuildRouteRecord(JsonObject members) => Run("routeBuild", members, true, ("lastSeq", 0));
    public static JsonObject FinishRouteRecord(JsonObject members) => Run("routeFinish", members, true);
    public static JsonObject VerifyRouteRecord(JsonObject members) => Run("routeVerify", members, true);
    public static JsonObject AcceptRouteRecord(JsonObject members) => Run("routeAccept", members, true, ("highestSeq", null));
    public static JsonObject AnnounceRoute(JsonObject members) => Run("routeAnnounce", members, true, ("held", null), ("floor", null));
    public static JsonObject RouteFloor(JsonObject members) => Run("routeFloor", members, true);
    public static string RouteFingerprint(string did) => (string)Run("fingerprint", new JsonObject { ["did"] = did }, false)["fingerprint"]!;

    /// <summary>The udna:// address of a DID's lane.</summary>
    public static string UdnaAddress(string did, string? facet = null)
    {
        var members = new JsonObject { ["did"] = did };
        if (facet != null) members["facet"] = facet;
        return (string)Run("address", members, false)["address"]!;
    }

    public static JsonObject ParseUdnaAddress(string address) => Run("address", new JsonObject { ["address"] = address }, false);
    public static JsonObject InboxUrl(string did) => Run("inbox", new JsonObject { ["did"] = did }, false);
}

/// <summary>Signed tools, checks for a set of tools, and the key scan.</summary>
public static partial class VouchTools
{
    private static JsonObject Run(string fn, JsonObject members, bool needsNow) =>
        VouchRules.Tool(VouchRules.Request(fn, members, needsNow));

    public static JsonObject SignTool(JsonObject members) => Run("toolSign", members, true);
    public static JsonObject CheckTool(JsonObject members) => Run("toolCheck", members, false);

    /// <summary>Check a tool a person is approving. When allowed, keep its "digest" under its "name".</summary>
    public static JsonObject ApproveTool(JsonObject members)
    {
        var all = (JsonObject)members.DeepClone();
        all["approve"] = true;
        return Run("toolCheck", all, false);
    }

    public static JsonObject ToolDigest(JsonObject members) => Run("toolDigest", members, false);
    public static JsonObject AnalyzeTrifecta(JsonObject members) => Run("trifecta", members, false);

    /// <summary>Find private keys in a text. The answer never holds a letter of a key.</summary>
    public static JsonObject ScanText(string text) => Run("scanText", new JsonObject { ["text"] = text }, false);
}
