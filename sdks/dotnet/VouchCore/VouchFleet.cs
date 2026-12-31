using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

/// <summary>
/// Cross-device identity by per-device keys and delegation (the OSS path).
///
/// The private key never travels. Each device mints its OWN key locally (see
/// <see cref="AgentIdentity.Create"/>), and the user's root identity delegates
/// scoped, time-bound, revocable authority to that device's DID via
/// <see cref="EnrollDevice"/>. A device signs its own actions with its own
/// key, chained under the root grant, and <see cref="VerifyDelegatedChain"/>
/// checks the whole chain. Losing a device means revoking one delegation, not
/// rotating the whole identity, and no key is ever copied between devices.
///
/// Mirrors <c>vouch.fleet</c> (Python), <c>fleet.ts</c> (TypeScript), and
/// <c>go-sidecar/signer/fleet.go</c> (Go).
/// </summary>
public static class VouchFleet
{
    private const int DefaultValidSeconds = 86400;
    private const long DefaultClockSkewSeconds = 30;

    /// <summary>
    /// Issues a delegation grant from the root agent to a device's DID. The
    /// returned grant authorizes deviceDid to act within the given scope; the
    /// device, holding its own key, signs its actions with this grant as the
    /// parent of its own credential, chaining back to the root. The root
    /// never sees or holds the device's key.
    /// </summary>
    /// <remarks>
    /// The grant carries both proofs, Ed25519 and ML-DSA. <paramref name="postQuantum"/>
    /// false signs it with the Ed25519 key alone.
    /// </remarks>
    public static string EnrollDevice(
        AgentIdentity root, string deviceDid, string action, string target, string resource,
        int validSeconds = DefaultValidSeconds, bool postQuantum = true)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string validFrom = AgentIdentity.Iso(now);
        string validUntil = AgentIdentity.Iso(now.AddSeconds(validSeconds));
        string credentialId = "urn:uuid:" + Guid.NewGuid();
        string unsigned = VouchCredentials.Build(
            root.Did, action, target, resource, deviceDid, validFrom, validUntil, credentialId);
        return root.SignBuilt(JsonNode.Parse(unsigned)!, validFrom, postQuantum, "pass postQuantum: false");
    }

    /// <summary>Reports whether an identifier (a device DID or a credential id) has been revoked.</summary>
    public delegate bool RevocationCheck(string identifier);

    /// <summary>The outcome of verifying a delegated device chain.</summary>
    public sealed class ChainResult
    {
        public bool Ok { get; }
        public string? Reason { get; }
        public VouchCredentials.Credential? Leaf { get; }
        public string? RootDid { get; }

        /// <summary>One fixed word for the refusal, such as <c>scope_exceeds_parent</c>, spelled the same in every language. Null when the chain was accepted, or when the refusal has none. It can say more than <see cref="Reason"/> does, so it is for your own code and your log. Read <see cref="Ok"/> to decide.</summary>
        public string? Code { get; }

        private ChainResult(bool ok, string? reason, VouchCredentials.Credential? leaf, string? rootDid, string? code)
        {
            Ok = ok;
            Reason = reason;
            Leaf = leaf;
            RootDid = rootDid;
            Code = code;
        }

        internal static ChainResult Fail(string reason, VouchCredentials.Credential? leaf, string? code) => new(false, reason, leaf, null, code);
        internal static ChainResult Success(VouchCredentials.Credential leaf, string rootDid) => new(true, null, leaf, rootDid, null);
    }

    /// <summary>
    /// Verifies a delegation chain from a trusted root down to a leaf action.
    /// credentials is ordered root-first: [rootGrant, ...intermediateGrants,
    /// leafAction]. The check is the Rust core's, the same as the reference
    /// <c>vouch.fleet.verify_delegated_chain</c>, with its refusal texts:
    /// every credential is a JSON object; every credential is bound to the
    /// credential before it (by its parentGrantDigest, or by the last link of
    /// the delegationChain it embeds); every credential verifies (proof, window,
    /// and any embedded delegation chain, which must start at a trusted root),
    /// and its status when it carries one; each step is authorized by the step
    /// before it (the child's issuer is the parent's delegatee); no step is
    /// broader than the effective capability above it on action, target,
    /// resource, rate or policy (omitted dimensions are inherited); validity
    /// windows nest; and the leaf meets RequireAction / RequireTarget /
    /// RequireResource exactly. Revoked is asked about every issuer, credential
    /// id and delegatee in the chain. A credential (or an embedded grant) that
    /// carries credentialStatus is checked against StatusListsJson, a JSON
    /// object of statusListCredential URL to the list fetched from it; with no
    /// lists it is refused, as the reference refuses it offline. CheckStatus
    /// false skips the status check. Replay protection is the caller's: mark
    /// the returned leaf in your replay store.
    ///
    /// <see cref="VerifyDelegatedChainOptions.TrustedRoot"/> says who may issue
    /// the first credential. A map from DID to base64 public key names each
    /// accepted root issuer; the first credential's issuer must appear there,
    /// and its keys resolve later issuers before a did:key is decoded. One
    /// did:key DID, or a list of them, also works, because a did:key carries its
    /// own key. Any other DID given without its key, or a did:key whose key does
    /// not read back, is refused, because a fleet root is always a key you hold:
    /// give its key in the map. With no trusted root, or an empty list, nobody
    /// is trusted and nothing passes.
    ///
    /// Each credential needs both proofs, Ed25519 and ML-DSA, by default. A
    /// did:key names only its Ed25519 key, so pin each issuer's ML-DSA key in
    /// <see cref="VerifyDelegatedChainOptions.MldsaKeys"/>. A pinned key's proof
    /// is always required. <see cref="VerifyDelegatedChainOptions.RequirePostQuantum"/>
    /// false accepts a chain signed with the Ed25519 key alone.
    /// </summary>
    public static ChainResult VerifyDelegatedChain(IReadOnlyList<string> credentials, VerifyDelegatedChainOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        TrustedRoot root = options.TrustedRoot ?? default;
        IReadOnlyDictionary<string, string> keys;
        if (root.HasKeys)
        {
            keys = root.Keys;
        }
        else
        {
            // A did:key carries its own key. Nothing is fetched for any other DID.
            // The core reads the key, under the rule every SDK shares: a key that
            // is not a usable Ed25519 public key does not read back.
            var found = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string did in root.Dids)
            {
                string key;
                try
                {
                    key = Vouch.Ed25519FromDidKey(did);
                }
                catch (VouchException)
                {
                    return ChainResult.Fail(TrustedRootNeedsKey, null, null);
                }
                found[did] = key;
            }
            keys = found;
        }
        return VerifyUnderKeys(credentials, keys, options.Revoked, options.ClockSkewSeconds,
            options.RequireAction, options.RequireTarget, options.RequireResource,
            options.CheckStatus, options.StatusListsJson, options.MldsaKeys, options.RequirePostQuantum);
    }

    private static ChainResult VerifyUnderKeys(
        IReadOnlyList<string> credentials,
        IReadOnlyDictionary<string, string> keys,
        RevocationCheck? revoked,
        long clockSkewSeconds,
        string? requireAction,
        string? requireTarget,
        string? requireResource,
        bool checkStatus,
        string? statusListsJson,
        IReadOnlyDictionary<string, string>? mldsaKeys,
        bool requirePostQuantum)
    {
        // The core takes revoked identifiers as a list: ask the callback about
        // every identifier the check looks at.
        List<string> revokedIds = revoked is null
            ? new List<string>()
            : Vouch.FleetRevocationCandidates(credentials).Where(id => revoked(id)).ToList();
        using JsonDocument? lists = statusListsJson is null ? null : JsonDocument.Parse(statusListsJson);
        var options = new Dictionary<string, object?>
        {
            ["nowIso"] = AgentIdentity.Iso(DateTimeOffset.UtcNow),
            ["clockSkewSeconds"] = clockSkewSeconds,
            ["revoked"] = revokedIds,
            ["checkStatus"] = checkStatus,
            ["requirePostQuantum"] = requirePostQuantum,
        };
        if (mldsaKeys is not null)
        {
            // The core takes each ML-DSA key as its Multikey ("u", base64url).
            options["mldsaKeys"] = mldsaKeys.ToDictionary(
                entry => entry.Key, entry => Multikey.EncodeMldsaPublic(Convert.FromBase64String(entry.Value)), StringComparer.Ordinal);
        }
        if (requireAction is not null) options["requireAction"] = requireAction;
        if (requireTarget is not null) options["requireTarget"] = requireTarget;
        if (requireResource is not null) options["requireResource"] = requireResource;
        if (lists is not null) options["statusLists"] = lists.RootElement;

        using JsonDocument verdict = JsonDocument.Parse(
            Vouch.VerifyDelegatedChain(credentials, keys, JsonSerializer.Serialize(options)));
        JsonElement result = verdict.RootElement;
        VouchCredentials.Credential? leaf = result.GetProperty("leaf").ValueKind == JsonValueKind.Object
            ? new VouchCredentials.Credential(credentials[credentials.Count - 1])
            : null;
        if (result.GetProperty("ok").GetBoolean())
        {
            return ChainResult.Success(leaf!, result.GetProperty("rootDid").GetString()!);
        }
        string? code = result.TryGetProperty("code", out JsonElement word) ? word.GetString() : null;
        return ChainResult.Fail(result.GetProperty("reason").GetString()!, leaf, code);
    }

    internal const string TrustedRootNeedsKey =
        "a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold";

    /// <summary>
    /// A small in-memory record of a root's enrolled and revoked devices. Pass
    /// <see cref="IsRevoked"/> straight to <see cref="VerifyDelegatedChain"/>,
    /// or back this with your own store (a database, a BitstringStatusList)
    /// by implementing <see cref="RevocationCheck"/> yourself; this is only
    /// the simplest default.
    /// </summary>
    public sealed class DeviceRegistry
    {
        private readonly HashSet<string> _enrolled = new();
        private readonly HashSet<string> _revoked = new();

        /// <summary>Records a device as enrolled (the grant is not retained).</summary>
        public void Enroll(string deviceDid, string grant)
        {
            _enrolled.Add(deviceDid);
            _revoked.Remove(deviceDid);
        }

        /// <summary>Revokes a device. Chains issued by or delegated to it stop verifying.</summary>
        public void Revoke(string deviceDid) => _revoked.Add(deviceDid);

        public bool IsRevoked(string identifier) => _revoked.Contains(identifier);

        /// <summary>Enrolled devices that have not been revoked.</summary>
        public IReadOnlyList<string> ActiveDevices() => _enrolled.Where(did => !_revoked.Contains(did)).ToList();
    }
}
