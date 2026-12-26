using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>
/// Cross-device identity by per-device keys and delegation (the OSS path).
///
/// The private key never travels. Each device mints its OWN key locally (see
/// <see cref="VouchAgent.Create"/>), and the user's root identity delegates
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
    public static string EnrollDevice(
        VouchAgent root, string deviceDid, string action, string target, string resource,
        int validSeconds = DefaultValidSeconds)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string validFrom = VouchAgent.Iso(now);
        string validUntil = VouchAgent.Iso(now.AddSeconds(validSeconds));
        string credentialId = "urn:uuid:" + Guid.NewGuid();
        string unsigned = VouchCredentials.Build(
            root.Did, action, target, resource, deviceDid, validFrom, validUntil, credentialId);
        return Vouch.Sign(unsigned, root.SeedB64, VouchAgent.SignerMethod(root.Did), validFrom);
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
    /// the delegationChain it embeds); every credential verifies (proof, window, and any embedded delegation
    /// chain, which must start at one of trustedRoots), and its status when it
    /// carries one; each step is authorized by the step before it (the child's
    /// issuer is the parent's delegatee); no step is broader than the
    /// effective capability above it on action, target, resource, rate or
    /// policy (omitted dimensions are inherited); validity windows nest; and
    /// the leaf meets requireAction / requireTarget / requireResource exactly.
    /// trustedRoots maps an accepted root issuer DID to its base64 public key;
    /// the first credential's issuer MUST appear there, and its keys resolve
    /// later issuers before a did:key is decoded. revoked is asked about every
    /// issuer, credential id and delegatee in the chain. Replay protection is
    /// the caller's: mark the returned leaf in your replay store.
    /// </summary>
    public static ChainResult VerifyDelegatedChain(
        IReadOnlyList<string> credentials,
        IReadOnlyDictionary<string, string> trustedRoots,
        RevocationCheck? revoked = null,
        long clockSkewSeconds = DefaultClockSkewSeconds,
        string? requireAction = null,
        string? requireTarget = null,
        string? requireResource = null)
        => VerifyDelegatedChain(credentials, trustedRoots, revoked, clockSkewSeconds,
            requireAction, requireTarget, requireResource, checkStatus: true, statusListsJson: null);

    /// <summary>
    /// <see cref="VerifyDelegatedChain(IReadOnlyList{string}, IReadOnlyDictionary{string, string}, RevocationCheck?, long, string?, string?, string?)"/>
    /// with the status check spelled out. A credential (or an embedded grant)
    /// that carries credentialStatus is checked against statusListsJson, a JSON
    /// object of statusListCredential URL to the list fetched from it; with no
    /// lists it is refused, as the reference refuses it offline. checkStatus
    /// false skips the status check.
    /// </summary>
    public static ChainResult VerifyDelegatedChain(
        IReadOnlyList<string> credentials,
        IReadOnlyDictionary<string, string> trustedRoots,
        RevocationCheck? revoked,
        long clockSkewSeconds,
        string? requireAction,
        string? requireTarget,
        string? requireResource,
        bool checkStatus,
        string? statusListsJson = null)
    {
        // The core takes revoked identifiers as a list: ask the callback about
        // every identifier the check looks at.
        List<string> revokedIds = revoked is null
            ? new List<string>()
            : Vouch.FleetRevocationCandidates(credentials).Where(id => revoked(id)).ToList();
        using JsonDocument? lists = statusListsJson is null ? null : JsonDocument.Parse(statusListsJson);
        var options = new Dictionary<string, object?>
        {
            ["nowIso"] = VouchAgent.Iso(DateTimeOffset.UtcNow),
            ["clockSkewSeconds"] = clockSkewSeconds,
            ["revoked"] = revokedIds,
            ["checkStatus"] = checkStatus,
        };
        if (requireAction is not null) options["requireAction"] = requireAction;
        if (requireTarget is not null) options["requireTarget"] = requireTarget;
        if (requireResource is not null) options["requireResource"] = requireResource;
        if (lists is not null) options["statusLists"] = lists.RootElement;

        using JsonDocument verdict = JsonDocument.Parse(
            Vouch.VerifyDelegatedChain(credentials, trustedRoots, JsonSerializer.Serialize(options)));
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

    /// <summary>
    /// <see cref="VerifyDelegatedChain(IReadOnlyList{string}, IReadOnlyDictionary{string, string}, RevocationCheck?, long, string?, string?, string?)"/>
    /// with named options. <see cref="VerifyDelegatedChainOptions.TrustedRoot"/>
    /// says who may issue the first credential, under the name every Vouch
    /// Protocol SDK shares. A map from DID to key is used exactly as the
    /// positional <c>trustedRoots</c> is, and gives the same answer. One did:key
    /// DID, or a list of them, also works, because a did:key carries its own
    /// key. Any other DID given without its key, or a did:key whose key does not
    /// read back, is refused, because a fleet root is always a key you hold:
    /// give its key in the map. With no trusted root, or an
    /// empty list, nobody is trusted and nothing passes. Each credential is
    /// checked with one signature (Ed25519).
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
        return VerifyDelegatedChain(credentials, keys, options.Revoked, options.ClockSkewSeconds,
            options.RequireAction, options.RequireTarget, options.RequireResource,
            options.CheckStatus, options.StatusListsJson);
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
