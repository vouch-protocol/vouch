using System;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>What <see cref="LiveCosign.Verify"/> found.</summary>
/// <param name="Ok">The co-sign is fresh, signed by the group key, for this nonce, and its status is active.</param>
/// <param name="Reason">A stable reason: "live co-sign fresh and valid", or why not, such as <c>cosign_nonce_mismatch</c>, <c>cosign_stale:age=31s&gt;30s</c> or <c>cosign_signature_invalid</c>.</param>
/// <param name="AuthorityEpoch">The epoch the co-sign states, once its signature verified.</param>
/// <param name="Status">The status the co-sign states, once its signature verified.</param>
public sealed record LiveCosignResult(bool Ok, string Reason, long? AuthorityEpoch, string? Status);

/// <summary>
/// A live authority co-sign: for a critical action, the authority's quorum
/// signs its current state at the moment of that one action. Wire a FROST
/// group's signer in as the sign function, so the quorum must be reachable and
/// willing right now. Its signature is a plain Ed25519 signature, so the
/// verifier needs no FROST code. The same rules as the Python reference
/// (<c>build_live_authority_cosign</c>, <c>verify_live_authority_cosign</c>).
/// </summary>
public static class LiveCosign
{
    /// <summary>How old a co-sign may be, in seconds, when nothing is said.</summary>
    public const long DefaultMaxAgeSeconds = 30;

    /// <summary>
    /// Make a live co-sign. <paramref name="sign"/> gets the bytes to sign and
    /// gives back the 64-byte Ed25519 signature. <paramref name="nonce"/> binds
    /// it to one action: use the nonce the verifier challenged you with. Left
    /// out, a fresh one is made. Returns the co-sign as JSON.
    /// </summary>
    /// <exception cref="VouchException">A status outside the five, an epoch outside 0 to 2^53 - 1, or a sign function that failed or gave no 64-byte signature.</exception>
    public static string Build(string authorityDid, long authorityEpoch, Func<byte[], byte[]> sign,
        string status = "active", string? nonce = null, DateTimeOffset? created = null)
    {
        if (sign is null) throw new VouchException("a live co-sign needs a function that signs");
        var prepare = new JsonObject
        {
            ["fn"] = "liveCosignPrepare",
            ["authority"] = authorityDid,
            ["authorityEpoch"] = authorityEpoch,
            ["status"] = status,
            ["nonce"] = string.IsNullOrEmpty(nonce) ? null : nonce,
            ["created"] = AgentIdentity.Iso(created ?? DateTimeOffset.UtcNow),
        };
        var prepared = (JsonObject)JsonNode.Parse(Vouch.AuthorityStateRules(prepare.ToJsonString()))!;
        byte[]? signature;
        try
        {
            signature = sign(Convert.FromBase64String(prepared["signingInput"]!.GetValue<string>()));
        }
        catch (Exception e) when (e is not VouchException)
        {
            throw new VouchException("the signing function did not sign");
        }
        var attach = new JsonObject
        {
            ["fn"] = "liveCosignAttach",
            ["cosign"] = prepared["cosign"]!.DeepClone(),
            ["signature"] = Convert.ToBase64String(signature ?? Array.Empty<byte>()),
        };
        var made = (JsonObject)JsonNode.Parse(Vouch.AuthorityStateRules(attach.ToJsonString()))!;
        return made["cosign"]!.ToJsonString();
    }

    /// <summary>
    /// Check a live co-sign for a critical action: the nonce you challenged
    /// with (so an old co-sign cannot be replayed), its age (at most
    /// <paramref name="maxAgeSeconds"/>, and not from the future), the
    /// signature under the 32-byte <paramref name="groupPublicKey"/>, and an
    /// active status. Anything malformed is a no, never an exception. Feed
    /// <see cref="LiveCosignResult.Ok"/> to the Authority Freshness check.
    /// </summary>
    public static LiveCosignResult Verify(string cosignJson, byte[] groupPublicKey, string expectedNonce,
        long maxAgeSeconds = DefaultMaxAgeSeconds, DateTimeOffset? now = null)
    {
        var malformed = new LiveCosignResult(false, "cosign_malformed", null, null);
        JsonNode? cosign;
        try
        {
            cosign = JsonNode.Parse(cosignJson ?? "");
        }
        catch (JsonException)
        {
            return malformed;
        }
        var request = new JsonObject
        {
            ["fn"] = "verifyLiveCosign",
            ["cosign"] = cosign,
            ["groupPublicKey"] = Convert.ToBase64String(groupPublicKey ?? Array.Empty<byte>()),
            ["expectedNonce"] = expectedNonce,
            ["maxAgeSeconds"] = maxAgeSeconds,
            ["now"] = (now ?? DateTimeOffset.UtcNow).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture),
        };
        try
        {
            var answer = (JsonObject)JsonNode.Parse(Vouch.AuthorityStateRules(request.ToJsonString()))!;
            return new LiveCosignResult(
                answer["ok"]?.GetValue<bool>() == true,
                answer["reason"]?.GetValue<string>() ?? "cosign_malformed",
                answer["authorityEpoch"]?.GetValue<long>(),
                answer["status"]?.GetValue<string>());
        }
        catch (Exception e) when (e is VouchException or JsonException or InvalidOperationException or FormatException)
        {
            return malformed;
        }
    }
}
