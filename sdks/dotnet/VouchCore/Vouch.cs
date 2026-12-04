using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>Thrown when the Vouch core reports an error.</summary>
public sealed class VouchException : Exception
{
    public VouchException(string message) : base(message) { }
}

/// <summary>
/// .NET SDK for the Vouch Protocol core (#34). Calls the canonical Rust core
/// (<c>vouch-core</c>) through its cbindgen C ABI via P/Invoke, so .NET apps
/// verify credentials with the exact same bytes as every other Vouch SDK.
/// Binary values are base64 strings; credentials and proofs are JSON strings.
/// </summary>
public static class Vouch
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);
    [DllImport(Lib)] private static extern IntPtr vouch_version();
    [DllImport(Lib)] private static extern IntPtr vouch_canonicalize([MarshalAs(UnmanagedType.LPUTF8Str)] string json, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_generate_ed25519(out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_sign([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string seedB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string vm, [MarshalAs(UnmanagedType.LPUTF8Str)] string created, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_build_proof([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string seedB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string vm, [MarshalAs(UnmanagedType.LPUTF8Str)] string created, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_proof([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string pubB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string pubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string nowIso, long skew, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_dual([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string edPubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string mldsaPubB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_composite([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string edPubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string mldsaPubB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_status([MarshalAs(UnmanagedType.LPUTF8Str)] string csJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string slJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_replay_key([MarshalAs(UnmanagedType.LPUTF8Str)] string issuer, [MarshalAs(UnmanagedType.LPUTF8Str)] string proofValue, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_grant_digest([MarshalAs(UnmanagedType.LPUTF8Str)] string grantJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_authority_state_digest([MarshalAs(UnmanagedType.LPUTF8Str)] string credentialJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_authority_state_bound([MarshalAs(UnmanagedType.LPUTF8Str)] string credentialJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_voucher_authority([MarshalAs(UnmanagedType.LPUTF8Str)] string voucherJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_check_attached_authority_state([MarshalAs(UnmanagedType.LPUTF8Str)] string? stateJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_equivocation_proof([MarshalAs(UnmanagedType.LPUTF8Str)] string proofJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string publicKey, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_parse_did_webvh([MarshalAs(UnmanagedType.LPUTF8Str)] string did, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_did_webvh_log([MarshalAs(UnmanagedType.LPUTF8Str)] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_with_did_webvh_log([MarshalAs(UnmanagedType.LPUTF8Str)] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_credential_request([MarshalAs(UnmanagedType.LPUTF8Str)] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_presented_chain_problem([MarshalAs(UnmanagedType.LPUTF8Str)] string credentialsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_delegated_chain([MarshalAs(UnmanagedType.LPUTF8Str)] string credentialsJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string trustedRootsJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string optionsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_fleet_revocation_candidates([MarshalAs(UnmanagedType.LPUTF8Str)] string credentialsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_with_keys([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string edPubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string? mldsaPubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string nowIso, long skew, [MarshalAs(UnmanagedType.LPUTF8Str)] string rootsJson, int requirePq, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_with_roots([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string pubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string nowIso, long skew, [MarshalAs(UnmanagedType.LPUTF8Str)] string rootsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_with_root_keys([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string pubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string nowIso, long skew, [MarshalAs(UnmanagedType.LPUTF8Str)] string rootKeysJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_check_credential_status([MarshalAs(UnmanagedType.LPUTF8Str)] string cred, [MarshalAs(UnmanagedType.LPUTF8Str)] string listsJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string? issuerPubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string? issuerMldsaPubB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string nowIso, long skew, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_build_delegation_link([MarshalAs(UnmanagedType.LPUTF8Str)] string issuer, [MarshalAs(UnmanagedType.LPUTF8Str)] string subject, [MarshalAs(UnmanagedType.LPUTF8Str)] string intentJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string? validFrom, [MarshalAs(UnmanagedType.LPUTF8Str)] string? validUntil, [MarshalAs(UnmanagedType.LPUTF8Str)] string? parentProofValue, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_chain_time_bound([MarshalAs(UnmanagedType.LPUTF8Str)] string chainJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string nowIso, long skew, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_threshold_generate_key(ushort minSigners, ushort maxSigners, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_threshold_commit([MarshalAs(UnmanagedType.LPUTF8Str)] string keyShareJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_threshold_sign_share([MarshalAs(UnmanagedType.LPUTF8Str)] string messageB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string keyShareJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string noncesB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string commitmentsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_threshold_aggregate([MarshalAs(UnmanagedType.LPUTF8Str)] string messageB64, [MarshalAs(UnmanagedType.LPUTF8Str)] string commitmentsJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string sharesJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string groupPublicKeyJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_split_secret([MarshalAs(UnmanagedType.LPUTF8Str)] string secretB64, ushort threshold, ushort shares, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_combine_shares([MarshalAs(UnmanagedType.LPUTF8Str)] string sharesJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_split_identity([MarshalAs(UnmanagedType.LPUTF8Str)] string seedB64, ushort threshold, ushort shares, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_split_identity_keys([MarshalAs(UnmanagedType.LPUTF8Str)] string identityJson, ushort threshold, ushort shares, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_recover_identity([MarshalAs(UnmanagedType.LPUTF8Str)] string sharesJson, [MarshalAs(UnmanagedType.LPUTF8Str)] string did, out IntPtr err);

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

    private static bool AsBool(string s) => s == "true";

    /// <summary>Version of the underlying core.</summary>
    public static string Version()
    {
        var p = vouch_version();
        var s = Marshal.PtrToStringUTF8(p) ?? string.Empty;
        vouch_string_free(p);
        return s;
    }

    /// <summary>RFC 8785 canonicalization of a JSON string.</summary>
    public static string Canonicalize(string json)
        => Take(vouch_canonicalize(json, out var err), err);

    /// <summary>Generate an Ed25519 key pair as JSON {seed_b64, public_b64, multikey, did_key}.</summary>
    public static string GenerateEd25519()
        => Take(vouch_generate_ed25519(out var err), err);

    /// <summary>Sign a credential (eddsa-jcs-2022), returning the credential with a proof attached.</summary>
    public static string Sign(string credentialJson, string seedB64, string verificationMethod, string created)
        => Take(vouch_sign(credentialJson, seedB64, verificationMethod, created, out var err), err);

    /// <summary>Build a detached eddsa-jcs-2022 proof object (JSON).</summary>
    public static string BuildProof(string credentialJson, string seedB64, string verificationMethod, string created)
        => Take(vouch_build_proof(credentialJson, seedB64, verificationMethod, created, out var err), err);

    /// <summary>Verify an eddsa-jcs-2022 proof.</summary>
    public static bool VerifyProof(string credentialJson, string publicB64)
        => AsBool(Take(vouch_verify_proof(credentialJson, publicB64, out var err), err));

    /// <summary>Verify proof, validity window and delegation chain, as JSON {proofValid, timeValid, chainValid, valid, chainReason}. A credential carrying a delegation chain needs VerifyWithRoots. credentialStatus is not checked here (call CheckCredentialStatus), and replay protection is the caller's (see ReplayKey).</summary>
    public static string Verify(string credentialJson, string publicB64, string nowIso, long clockSkewSeconds = 30)
        => Take(vouch_verify(credentialJson, publicB64, nowIso, clockSkewSeconds, out var err), err);

    /// <summary>The replay key for a credential (hex of SHA-256(issuer || 0x00 || SHA-256(proofValue))). The core keeps no state: keep a replay store keyed by this.</summary>
    public static string ReplayKey(string issuer, string proofValue)
        => Take(vouch_replay_key(issuer, proofValue, out var err), err);

    /// <summary>The digest of a signed grant (a JSON object, proof included): "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). A sub-grant carries its direct parent grant's digest in credentialSubject.parentGrantDigest; digests compare as exact strings.</summary>
    public static string GrantDigest(string grantJson)
        => Take(vouch_grant_digest(grantJson, out var err), err);

    /// <summary>The content digest of an AuthorityState: "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential without proof))), what a heartbeat signs as authorityStateDigest and a SessionVoucher records. Text that names a key twice is refused.</summary>
    public static string AuthorityStateDigest(string credentialJson)
        => Take(vouch_authority_state_digest(credentialJson, out var err), err);

    /// <summary>Verify an AuthorityState under its own issuer's key. requestJson is {trustedAuthorities?, publicKeyB64?, issuerDid?, nowIso, clockSkewSeconds?}: trustedAuthorities is {DID: base64 key, or null for a did:key} or a list of did:key DIDs. Returns JSON {valid, passport}.</summary>
    public static string VerifyAuthorityStateBound(string credentialJson, string requestJson)
        => Take(vouch_verify_authority_state_bound(credentialJson, requestJson, out var err), err);

    /// <summary>A SessionVoucher's authority fields: JSON {authority, problem}. The four fields are all or nothing; a lone authorityEpoch counts as no authority.</summary>
    public static string VoucherAuthority(string voucherJson)
        => Take(vouch_voucher_authority(voucherJson, out var err), err);

    /// <summary>Check the AuthorityState attached to a call (null for none) against requestJson {trustedAuthorities, voucher?, caller?, nowIso, clockSkewSeconds?}. Returns JSON {ok, reason, passport}; reasons authority_state_missing, authority_issuer_untrusted, authority_state_digest_mismatch.</summary>
    public static string CheckAttachedAuthorityState(string? stateJson, string requestJson)
        => Take(vouch_check_attached_authority_state(stateJson, requestJson, out var err), err);

    /// <summary>Check a heartbeat equivocation proof against the agent's key (a did:key DID or the raw key in base64). Returns JSON {valid, reason}.</summary>
    public static string VerifyEquivocationProof(string proofJson, string publicKey)
        => Take(vouch_verify_equivocation_proof(proofJson, publicKey, out var err), err);

    /// <summary>A did:webvh DID (DIF did:webvh v1.0) split into its parts: JSON {"scid", "host", "port", "path", "url"}, where url is the HTTPS URL of the DID's log (did.jsonl), or {"error": {"code", "text"}} for a refused DID. The core never fetches: fetch the log from url (https only, no redirects, a size cap).</summary>
    public static string ParseDidWebvh(string did)
        => Take(vouch_parse_did_webvh(did, out var err), err);

    /// <summary>Verify a did:webvh log you fetched and resolve one version of it, offline. The request is JSON {"did", "log" or "logB64", "now", "options"} (options: at most one of versionId, versionTime and versionNumber, plus seenVersionId and limits). Returns JSON {"document", "metadata", "versionNumber", "latestVersionId"}, or {"error": {"code", "text", "entry"}} when the DID or the log is refused. Throws VouchException on a malformed request.</summary>
    public static string VerifyDidWebvhLog(string requestJson)
        => Take(vouch_verify_did_webvh_log(requestJson, out var err), err);

    /// <summary>Verify a credential whose issuer is a did:webvh DID, with the issuer's log (which you fetched): the key comes from the latest verified state, listed in its assertionMethod, and a state that lists an ML-DSA-44 assertion key requires the post-quantum proof. The request is JSON {"credential", "issuerLog" or "issuerLogB64", "seenVersionId"} plus the members of VerifyCredentialRequest. Every log is checked against the system clock (or "logNow"), never against the credential's now. Returns JSON {"proofValid", "timeValid", "chainValid", "valid", "chainReason", "issuerVersionId", "issuerLogError", "grantVersionIds", "grantLogErrors"}; remember issuerVersionId, and each DID in grantVersionIds, as the version seen for that DID.</summary>
    public static string VerifyWithDidWebvhLog(string requestJson)
        => Take(vouch_verify_with_did_webvh_log(requestJson, out var err), err);

    /// <summary>Verify a credential with the issuer's keys you hold, as one JSON request that keeps a delegation chain's grant keys apart from its trusted roots: {"credential", "publicKey" (base64 Ed25519), "mldsa44PublicKey" (optional; giving it requires the post-quantum proof), "now", "clockSkewSeconds", "trustedRoots", "requirePostQuantum", "grantKeys" (DID to base64 key: resolves a grant signature, never makes a trusted root), "grantMldsa44Keys", "grantLogs" or "grantLogsB64" (DID to a did:webvh grant issuer's did.jsonl, which you fetched), "grantSeenVersionIds", "limits", "logNow"}. Returns JSON {"proofValid", "timeValid", "chainValid", "valid", "chainReason", "grantVersionIds", "grantLogErrors"}. Throws VouchException on a malformed request.</summary>
    public static string VerifyCredentialRequest(string requestJson)
        => Take(vouch_verify_credential_request(requestJson, out var err), err);

    /// <summary>The binding rule for credentials presented one by one, root first (a fleet chain): "null" when the chain is bound, else JSON {index, code, reason} for the first credential that breaks it. Credential 0 is a root grant (no parentGrantDigest, no non-empty delegationChain); a later credential with a digest carries the digest of the credential before it, and one with a non-empty delegationChain ends it with a link whose grant is the credential before it. A text that is not a JSON object, or a binding field of the wrong shape, is malformed_delegation. Run it before any credential is verified.</summary>
    public static string PresentedChainProblem(IReadOnlyList<string> credentials)
        => Take(vouch_presented_chain_problem(JsonSerializer.Serialize(credentials), out var err), err);

    /// <summary>The fleet verifier (credentials presented one by one, root first): trustedRoots maps each root DID to its base64 Ed25519 key, and optionsJson is {"nowIso", "clockSkewSeconds", "revoked", "requireAction", "requireTarget", "requireResource", "checkStatus", "statusLists"} (nowIso required). Returns JSON {ok, reason, leaf, rootDid}. VouchFleet.VerifyDelegatedChain is the idiomatic entry point.</summary>
    public static string VerifyDelegatedChain(IReadOnlyList<string> credentials, IReadOnlyDictionary<string, string> trustedRoots, string optionsJson)
        => Take(vouch_verify_delegated_chain(JsonSerializer.Serialize(credentials), JsonSerializer.Serialize(trustedRoots), optionsJson, out var err), err);

    /// <summary>Every identifier the fleet revocation check asks about (each credential's issuer and id, then each delegatee).</summary>
    public static IReadOnlyList<string> FleetRevocationCandidates(IReadOnlyList<string> credentials)
        => JsonSerializer.Deserialize<List<string>>(Take(vouch_fleet_revocation_candidates(JsonSerializer.Serialize(credentials), out var err), err))!;

    /// <summary>Verify every proof shape: one eddsa-jcs-2022 proof or a proof set (Ed25519 and ML-DSA-44; pass the ML-DSA-44 key, and a supplied key means post-quantum is required). The earlier composite proof is refused. requirePostQuantum also requires it of every grant. Status and replay are the caller's.</summary>
    public static string VerifyWithKeys(string credentialJson, string ed25519PublicB64, string? mldsaPublicB64, string nowIso, string rootsJson = "[]", bool requirePostQuantum = false, long clockSkewSeconds = 30)
        => Take(vouch_verify_with_keys(credentialJson, ed25519PublicB64, mldsaPublicB64, nowIso, clockSkewSeconds, rootsJson, requirePostQuantum ? 1 : 0, out var err), err);

    /// <summary>Verify with the trusted starting points (root DIDs) a delegation chain must begin from. rootsJson is a JSON array, for example ["did:web:yourcompany.com"].</summary>
    public static string VerifyWithRoots(string credentialJson, string publicB64, string nowIso, string rootsJson, long clockSkewSeconds = 30)
        => Take(vouch_verify_with_roots(credentialJson, publicB64, nowIso, clockSkewSeconds, rootsJson, out var err), err);

    /// <summary>VerifyWithRoots the way a fleet verifier checks each presented credential: rootKeys is the fleet's trusted roots, root DID to base64 Ed25519 key. Its DIDs are the trusted starting points an embedded delegation chain must begin from, and its keys resolve chain grants whose issuer is not a did:key. Every key here also makes its DID a trusted root: for grant issuers that are not trusted roots, use VerifyCredentialRequest ("grantKeys"). Returns JSON {proofValid, timeValid, chainValid, valid, chainReason}.</summary>
    public static string VerifyWithRootKeys(string credentialJson, string publicB64, string nowIso, IReadOnlyDictionary<string, string> rootKeys, long clockSkewSeconds = 30)
        => Take(vouch_verify_with_root_keys(credentialJson, publicB64, nowIso, clockSkewSeconds, JsonSerializer.Serialize(rootKeys), out var err), err);

    /// <summary>Verify a dual proof (Ed25519 + ML-DSA-44).</summary>
    public static bool VerifyDual(string credentialJson, string ed25519PublicB64, string mldsaPublicB64)
        => AsBool(Take(vouch_verify_dual(credentialJson, ed25519PublicB64, mldsaPublicB64, out var err), err));

    /// <summary>Verify a v1.6.x composite hybrid proof.</summary>
    public static bool VerifyComposite(string credentialJson, string ed25519PublicB64, string mldsaPublicB64)
        => AsBool(Take(vouch_verify_composite(credentialJson, ed25519PublicB64, mldsaPublicB64, out var err), err));

    /// <summary>Apply the strict status list profile and read the bit. A verifier must call CheckCredentialStatus, which also checks the list's signature, issuer and window.</summary>
    public static bool VerifyStatus(string credentialStatusJson, string statusListCredentialJson)
        => AsBool(Take(vouch_verify_status(credentialStatusJson, statusListCredentialJson, out var err), err));

    /// <summary>The full status check for a credential that carries credentialStatus. statusListsJson maps each list URL to the fetched list; pass null keys for a did:key issuer. Returns JSON {ok, reason, detail}.</summary>
    public static string CheckCredentialStatus(string credentialJson, string statusListsJson, string? issuerPublicB64, string? issuerMldsaPublicB64, string nowIso, long clockSkewSeconds = 30)
        => Take(vouch_check_credential_status(credentialJson, statusListsJson, issuerPublicB64, issuerMldsaPublicB64, nowIso, clockSkewSeconds, out var err), err);

    /// <summary>Build a delegation link. Pass null for optional validFrom/validUntil/parentProofValue. Returns the link as JSON.</summary>
    public static string BuildDelegationLink(string issuer, string subject, string intentJson,
        string? validFrom = null, string? validUntil = null, string? parentProofValue = null)
        => Take(vouch_build_delegation_link(issuer, subject, intentJson, validFrom, validUntil, parentProofValue, out var err), err);

    /// <summary>Validate the time-bound rule over a delegation chain (a JSON array of links).</summary>
    public static bool VerifyChainTimeBound(string chainJson, string nowIso, long clockSkewSeconds)
        => AsBool(Take(vouch_verify_chain_time_bound(chainJson, nowIso, clockSkewSeconds, out var err), err));

    // -- FROST(Ed25519) threshold signing (RFC 9591) --------------------------
    // The aggregated signature is a standard Ed25519 signature, verifiable with
    // Verify()/VerifyProof() like any other; no new proof type. See
    // vouch_core::threshold for the ceremony and why the full private key is
    // never reconstructed.

    public static string ThresholdGenerateKey(int minSigners, int maxSigners)
        => Take(vouch_threshold_generate_key((ushort)minSigners, (ushort)maxSigners, out var err), err);

    public static string ThresholdCommit(string keyShareJson)
        => Take(vouch_threshold_commit(keyShareJson, out var err), err);

    public static string ThresholdSignShare(string messageB64, string keyShareJson, string noncesB64, string commitmentsJson)
        => Take(vouch_threshold_sign_share(messageB64, keyShareJson, noncesB64, commitmentsJson, out var err), err);

    public static string ThresholdAggregate(string messageB64, string commitmentsJson, string sharesJson, string groupPublicKeyJson)
        => Take(vouch_threshold_aggregate(messageB64, commitmentsJson, sharesJson, groupPublicKeyJson, out var err), err);

    // -- Root-identity recovery by Shamir secret sharing -----------------------
    // Distinct from FROST above: the seed IS reconstructed here, deliberately,
    // for cold recovery of a root identity, not for hot signing. See
    // vouch_core::recovery.

    public static string RecoverySplitSecret(string secretB64, int threshold, int shares)
    {
        CheckSplit(threshold, shares);
        return Take(vouch_recovery_split_secret(secretB64, (ushort)threshold, (ushort)shares, out var err), err);
    }

    // Refuse values the native call would truncate, so 65538 never turns into 2.
    private static void CheckSplit(int threshold, int shares)
    {
        if (threshold < 2 || shares < threshold || shares > 255)
            throw new ArgumentOutOfRangeException(nameof(threshold), "require 2 <= threshold <= shares <= 255");
    }

    public static string RecoveryCombineShares(string sharesJson)
        => Take(vouch_recovery_combine_shares(sharesJson, out var err), err);

    public static string RecoverySplitIdentity(string seedB64, int threshold, int shares)
    {
        CheckSplit(threshold, shares);
        return Take(vouch_recovery_split_identity(seedB64, (ushort)threshold, (ushort)shares, out var err), err);
    }

    // Split a whole identity: identityJson is {"did"?, "seed", "keys"?: [{"id", "alg",
    // "public_key", "private_key"}]}, so the DID and the ML-DSA-44 key come back too.
    public static string RecoverySplitIdentityKeys(string identityJson, int threshold, int shares)
    {
        CheckSplit(threshold, shares);
        return Take(vouch_recovery_split_identity_keys(identityJson, (ushort)threshold, (ushort)shares, out var err), err);
    }

    // Recover an identity from a JSON array of recovery shares. Pass an empty did to use the
    // DID the shares carry, or the did:key of the recovered key when they carry none; a DID
    // that disagrees with the shares is an error. Shares from before the "vouch-recovery-2:"
    // format do not hold the DID, so they need did: with an empty one they are refused.
    // Returns JSON {did, seed, public_key, keys}.
    public static string RecoveryRecoverIdentity(string sharesJson, string did)
        => Take(vouch_recovery_recover_identity(sharesJson, did, out var err), err);
}
