using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>Thrown when the Vouch Protocol core reports an error.</summary>
public sealed class VouchException : Exception
{
    public VouchException(string message) : base(message)
    {
        // A message with no row of its own still gets a next step. One holding a
        // zero character gets none, as in every other language.
        Help = Vouch.HelpFor(message) ?? (message.Contains('\0') ? null : Vouch.HelpFor("the call was refused"));
        Code = Vouch.CodeFor(message);
    }

    /// <summary>What to do next, in one or two plain sentences. A message with no help of its own gets a general line. Fixed text from the core's table. It never repeats what the caller sent.</summary>
    public string? Help { get; }

    /// <summary>One fixed word when a chain of grants was refused or a credential was already used, such as <c>scope_exceeds_parent</c>, or null when there is none. It is spelled the same in every language.</summary>
    public string? Code { get; }
}

/// <summary>
/// .NET SDK for the Vouch Protocol core (#34). Calls the canonical Rust core
/// (<c>vouch-core</c>) through its cbindgen C ABI via P/Invoke, so .NET apps
/// verify credentials with the exact same bytes as every other Vouch Protocol SDK.
/// Binary values are base64 strings; credentials and proofs are JSON strings.
/// </summary>
public static class Vouch
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);
    [DllImport(Lib)] private static extern IntPtr vouch_version();
    // Returns a fixed string owned by the library (never freed), or IntPtr.Zero.
    [DllImport(Lib)] private static extern IntPtr vouch_help_for([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string reason, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? detail);
    // As vouch_help_for: a fixed string that is never freed, or IntPtr.Zero.
    [DllImport(Lib)] private static extern IntPtr vouch_code_for([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string reason, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? detail);

    /// <summary>Help for a refusal reason (and its detail): one or two plain sentences on what to do next, or null when the core has none.</summary>
    public static string? HelpFor(string reason, string? detail = null) => FixedText(vouch_help_for, reason, detail);

    /// <summary>The fixed code for a refusal reason (and its detail), such as <c>scope_exceeds_parent</c> or <c>nonce_replay</c>: one word, spelled the same in every language, or null when the refusal has none. Use it to show, log or test a refusal. The check itself decides whether a call may run.</summary>
    public static string? CodeFor(string reason, string? detail = null) => FixedText(vouch_code_for, reason, detail);

    private delegate IntPtr FixedTextLookup(string reason, string? detail);

    private static string? FixedText(FixedTextLookup lookup, string reason, string? detail)
    {
        // The core reads text up to a zero byte. Text holding one gets no answer,
        // as in every other language, so a cut-off prefix is never looked up.
        if (string.IsNullOrEmpty(reason) || reason.IndexOf('\0') >= 0 || (detail != null && detail.IndexOf('\0') >= 0)) return null;
        IntPtr p;
        try
        {
            p = lookup(reason, string.IsNullOrEmpty(detail) ? null : detail);
        }
        catch (VouchException)
        {
            // Text that is not valid Unicode is never sent to the core, so it gets no help.
            return null;
        }
        catch (EntryPointNotFoundException)
        {
            // A core library built before this lookup existed. The error itself still reaches the caller.
            return null;
        }
        return p == IntPtr.Zero ? null : Marshal.PtrToStringUTF8(p);
    }
    [DllImport(Lib)] private static extern IntPtr vouch_canonicalize([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string json, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_generate_ed25519(out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_sign([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string vm, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string created, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_build_proof([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string vm, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string created, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_proof([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string pubB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string pubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, long skew, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_dual([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string edPubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaPubB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_proof_set([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string edPubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? mldsaPubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? slhdsaPubB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_slhdsa128_generate([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_slhdsa128_public_key([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_slhdsa128_sign([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_slhdsa128_verify([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_status([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string csJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string slJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_replay_key([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string issuer, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string proofValue, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_grant_digest([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string grantJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_authority_state_digest([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_authority_state_bound([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_live_pass_authority([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string livePassJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_check_attached_authority_state([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? stateJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_equivocation_proof([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string proofJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKey, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_parse_did_webvh([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string did, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_did_webvh_log([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_with_did_webvh_log([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_credential_request([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_presented_chain_problem([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_delegated_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string trustedRootsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string optionsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_fleet_revocation_candidates([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_with_keys([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string edPubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? mldsaPubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? slhdsaPubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, long skew, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string rootsJson, int requirePq, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_with_roots([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string pubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, long skew, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string rootsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_with_root_keys([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string pubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, long skew, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string rootKeysJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_check_credential_status([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string listsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerPubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerMldsaPubB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, long skew, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_build_delegation_link([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string issuer, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string subject, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string intentJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? validFrom, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? validUntil, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? parentProofValue, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_chain_time_bound([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string chainJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, long skew, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_ed25519_from_did_key([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string did, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_threshold_generate_key(ushort minSigners, ushort maxSigners, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_threshold_commit([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string keyShareJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_threshold_sign_share([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string messageB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string keyShareJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string noncesB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string commitmentsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_threshold_aggregate([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string messageB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string commitmentsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string sharesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string groupPublicKeyJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_split_secret([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string secretB64, ushort threshold, ushort shares, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_combine_shares([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string sharesJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_split_identity([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, ushort threshold, ushort shares, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_split_identity_keys([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string identityJson, ushort threshold, ushort shares, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_recovery_recover_identity([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string sharesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string did, out IntPtr err);

    [DllImport(Lib)] private static extern IntPtr vouch_verify_decision([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_verify_inputs_needed([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_issue_credential([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_check_parent_grants([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_replay_identity([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_authority_state_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_evaluate_authority_freshness([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_sign_authority_state([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_reasoning_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_lineage_rules([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_live_pass_authority_problem([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string subjectJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_generate_mldsa44(out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_mldsa44_sign([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string secretB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string messageB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_mldsa44_verify([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string messageB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signatureB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_sign_dual([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string cred, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string ed25519SeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaSecretB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string ed25519Vm, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaVm, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string created, out IntPtr err);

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

    /// <summary>Add one signature (Ed25519, the eddsa-jcs-2022 cryptosuite) to a finished credential, and return the credential with that proof on it. A proof that was already there is replaced. Every Vouch Protocol SDK that has this call names it attachProof. <see cref="Sign"/> is the earlier name for the same call.</summary>
    public static string AttachProof(string credentialJson, string seedB64, string verificationMethod, string created)
        => Sign(credentialJson, seedB64, verificationMethod, created);

    /// <summary>Sign a finished credential with one signature (Ed25519, the eddsa-jcs-2022 cryptosuite), returning the credential with a proof attached. <see cref="AttachProof"/> is the same call under the name every SDK shares.</summary>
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

    /// <summary>The Ed25519 public key a did:key carries, as base64 (32 bytes). Refused (a VouchException) when the DID is not an Ed25519 did:key, or its key is not a usable Ed25519 public key: not on the curve, spelled two ways, or of small order. The same rule every core check uses to read a did:key.</summary>
    internal static string Ed25519FromDidKey(string did)
        => Take(vouch_ed25519_from_did_key(did, out var err), err);

    /// <summary>The digest of a signed grant (a JSON object, proof included): "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). A sub-grant carries its direct parent grant's digest in credentialSubject.parentGrantDigest; digests compare as exact strings.</summary>
    public static string GrantDigest(string grantJson)
        => Take(vouch_grant_digest(grantJson, out var err), err);

    /// <summary>The content digest of an AuthorityState: "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential without proof))), what a heartbeat signs as authorityStateDigest and a LivePass records. Text that names a key twice is refused.</summary>
    public static string AuthorityStateDigest(string credentialJson)
        => Take(vouch_authority_state_digest(credentialJson, out var err), err);

    /// <summary>Verify an AuthorityState under its own issuer's key. requestJson is {trustedAuthorities?, publicKeyB64?, issuerDid?, nowIso, clockSkewSeconds?}: trustedAuthorities is {DID: base64 key, or null for a did:key} or a list of did:key DIDs. Returns JSON {valid, passport}.</summary>
    public static string VerifyAuthorityStateBound(string credentialJson, string requestJson)
        => Take(vouch_verify_authority_state_bound(credentialJson, requestJson, out var err), err);

    /// <summary>A LivePass's authority fields: JSON {authority, problem}. The four fields are all or nothing; a lone authorityEpoch counts as no authority.</summary>
    public static string LivePassAuthority(string livePassJson)
        => Take(vouch_live_pass_authority(livePassJson, out var err), err);

    /// <summary>Check the AuthorityState attached to a call (null for none) against requestJson {trustedAuthorities, livePass?, caller?, nowIso, clockSkewSeconds?}. Returns JSON {ok, reason, passport}; reasons authority_state_missing, authority_issuer_untrusted, authority_state_digest_mismatch.</summary>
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

    /// <summary>
    /// Verify a credential with the keys you hold, with named options. This is
    /// the form every Vouch Protocol SDK shares: C++, Java and Swift use the
    /// same option names. It checks the signatures, the dates and the chain of
    /// grants. The Ed25519 signature is always needed. Every other signature on
    /// the credential (ML-DSA-44, SLH-DSA) must check out too, with its key
    /// from the options, and giving one of those keys makes that signature
    /// required. <see cref="VerifyOptions.TrustedRoot"/> says who may start a
    /// chain of grants: one DID, a list of DIDs, or a map from DID to key. With
    /// none, a credential that carries a chain is refused. A map of keys cannot
    /// be used together with a post-quantum key or
    /// <see cref="VerifyOptions.RequirePostQuantum"/>: for that, use
    /// <see cref="VerifyCredentialRequest"/> with <c>grantKeys</c>. Status is
    /// not checked here (see <see cref="CheckCredentialStatus"/>) and used
    /// credentials are not remembered (see <see cref="ReplayKey"/>). Returns
    /// JSON {proofValid, timeValid, chainValid, valid, chainReason}. The
    /// positional <c>VerifyWithKeys</c>, <see cref="VerifyWithRoots"/> and
    /// <see cref="VerifyWithRootKeys"/> are the earlier forms of this call and
    /// give the same answer.
    /// </summary>
    public static string VerifyWithKeys(string credentialJson, VerifyOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        if (string.IsNullOrEmpty(options.PublicKeyB64))
        {
            throw new ArgumentException("PublicKeyB64 is required: give the issuer's Ed25519 public key", nameof(options));
        }
        string now = options.Now ?? VouchAgent.Iso(DateTimeOffset.UtcNow);
        TrustedRoot root = options.TrustedRoot ?? default;
        if (root.HasKeys)
        {
            if (options.Mldsa44PublicKeyB64 is not null || options.Slhdsa128PublicKeyB64 is not null || options.RequirePostQuantum)
            {
                throw new ArgumentException(
                    "a trusted root given as a map of keys cannot be used with Mldsa44PublicKeyB64, Slhdsa128PublicKeyB64 or RequirePostQuantum: use VerifyCredentialRequest, with the roots in trustedRoots and their keys in grantKeys",
                    nameof(options));
            }
            return VerifyWithRootKeys(credentialJson, options.PublicKeyB64, now, root.Keys, options.ClockSkewSeconds);
        }
        return VerifyWithKeys(credentialJson, options.PublicKeyB64, options.Mldsa44PublicKeyB64, now,
            JsonSerializer.Serialize(root.Dids), options.RequirePostQuantum, options.ClockSkewSeconds,
            options.Slhdsa128PublicKeyB64);
    }

    /// <summary>The earlier, positional form of <see cref="VerifyWithKeys(string, VerifyOptions)"/>. It verifies one Ed25519 signature (eddsa-jcs-2022) or a proof set: Ed25519 with ML-DSA-44, SLH-DSA, or both. Pass the ML-DSA-44 key and the SLH-DSA-SHA2-128s key (slhdsaPublicB64) for the proofs the set carries; a supplied key means that suite's proof is required, and a set member with no key is refused. The earlier composite proof is refused. requirePostQuantum also requires a post-quantum proof of every grant. Status and replay are the caller's.</summary>
    public static string VerifyWithKeys(string credentialJson, string ed25519PublicB64, string? mldsaPublicB64, string nowIso, string rootsJson = "[]", bool requirePostQuantum = false, long clockSkewSeconds = 30, string? slhdsaPublicB64 = null)
        => Take(vouch_verify_with_keys(credentialJson, ed25519PublicB64, mldsaPublicB64, slhdsaPublicB64, nowIso, clockSkewSeconds, rootsJson, requirePostQuantum ? 1 : 0, out var err), err);

    /// <summary>Verify with the trusted starting points (root DIDs) a delegation chain must begin from. rootsJson is a JSON array, for example ["did:web:yourcompany.com"].</summary>
    public static string VerifyWithRoots(string credentialJson, string publicB64, string nowIso, string rootsJson, long clockSkewSeconds = 30)
        => Take(vouch_verify_with_roots(credentialJson, publicB64, nowIso, clockSkewSeconds, rootsJson, out var err), err);

    /// <summary>VerifyWithRoots the way a fleet verifier checks each presented credential: rootKeys is the fleet's trusted roots, root DID to base64 Ed25519 key. Its DIDs are the trusted starting points an embedded delegation chain must begin from, and its keys resolve chain grants whose issuer is not a did:key. Every key here also makes its DID a trusted root: for grant issuers that are not trusted roots, use VerifyCredentialRequest ("grantKeys"). Returns JSON {proofValid, timeValid, chainValid, valid, chainReason}.</summary>
    public static string VerifyWithRootKeys(string credentialJson, string publicB64, string nowIso, IReadOnlyDictionary<string, string> rootKeys, long clockSkewSeconds = 30)
        => Take(vouch_verify_with_root_keys(credentialJson, publicB64, nowIso, clockSkewSeconds, JsonSerializer.Serialize(rootKeys), out var err), err);

    /// <summary>Verify a dual proof (Ed25519 + ML-DSA-44).</summary>
    public static bool VerifyDual(string credentialJson, string ed25519PublicB64, string mldsaPublicB64)
        => AsBool(Take(vouch_verify_dual(credentialJson, ed25519PublicB64, mldsaPublicB64, out var err), err));

    /// <summary>Verify a proof set with the issuer's keys (base64): the Ed25519 proof and every post-quantum proof in it (ML-DSA-44, SLH-DSA-SHA2-128s) must verify. Pass null for a post-quantum key that is not known: a proof of that suite then fails the set.</summary>
    public static bool VerifyProofSet(string credentialJson, string ed25519PublicB64, string? mldsaPublicB64, string? slhdsaPublicB64)
        => AsBool(Take(vouch_verify_proof_set(credentialJson, ed25519PublicB64, mldsaPublicB64, slhdsaPublicB64, out var err), err));

    /// <summary>Make an SLH-DSA key pair (SLH-DSA-SHA2-128s, FIPS 205), the signature of the slhdsa128-jcs-2024 cryptosuite. Returns JSON {"publicKey", "secretKey"} (base64: 32 and 64 bytes) and "publicKeyMultibase" (the Multikey: "u" plus base64url). It is named like <see cref="GenerateEd25519"/> and <see cref="GenerateMldsa44"/>. <see cref="Slhdsa128Generate"/> is the earlier name for the same call.</summary>
    public static string GenerateSlhdsa128()
        => Slhdsa128Generate();

    /// <summary>Generate an SLH-DSA-SHA2-128s (FIPS 205) key pair, the signature of the slhdsa128-jcs-2024 cryptosuite. Returns JSON {"publicKey", "secretKey"} (base64: 32 and 64 bytes) and "publicKeyMultibase" (the Multikey: "u" plus base64url). <see cref="GenerateSlhdsa128"/> is the same call under the name every SDK shares.</summary>
    public static string Slhdsa128Generate()
        => Take(vouch_slhdsa128_generate("{}", out var err), err);

    /// <summary>The public key of a saved SLH-DSA-SHA2-128s secret key (base64, 64 bytes): JSON {"publicKey", "publicKeyMultibase"}. A secret key that does not hold its own public key is refused.</summary>
    public static string Slhdsa128PublicKey(string secretKeyB64)
        => Take(vouch_slhdsa128_public_key(JsonSerializer.Serialize(new Dictionary<string, string> { ["secretKey"] = secretKeyB64 }), out var err), err);

    /// <summary>Sign a message (base64) with an SLH-DSA-SHA2-128s secret key (base64, 64 bytes). Returns the signature (base64, 7856 bytes). Signing is hedged, so two signatures over one message differ.</summary>
    public static string Slhdsa128Sign(string secretKeyB64, string messageB64)
    {
        var request = JsonSerializer.Serialize(new Dictionary<string, string> { ["secretKey"] = secretKeyB64, ["message"] = messageB64 });
        using var answer = JsonDocument.Parse(Take(vouch_slhdsa128_sign(request, out var err), err));
        return answer.RootElement.GetProperty("signature").GetString()!;
    }

    /// <summary>Verify an SLH-DSA-SHA2-128s signature (all base64). A key or a signature of the wrong length is not valid.</summary>
    public static bool Slhdsa128Verify(string publicKeyB64, string messageB64, string signatureB64)
    {
        var request = JsonSerializer.Serialize(new Dictionary<string, string> { ["publicKey"] = publicKeyB64, ["message"] = messageB64, ["signature"] = signatureB64 });
        using var answer = JsonDocument.Parse(Take(vouch_slhdsa128_verify(request, out var err), err));
        return answer.RootElement.GetProperty("valid").GetBoolean();
    }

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

    // -- The verifier's decision and the reference issuer, JSON in and out ----
    // The same entry points the Go sidecar and the TypeScript SDK call, so a
    // .NET host decides and signs with the same rules and words.

    /// <summary>Decide whether to accept a credential, with everything the caller fetched in one
    /// JSON request ({"credential", "now", "clockSkewSeconds", "trustedKeys", "resolvedKeys",
    /// "documents", "trustedRoots", "checkStatus", "statusLists", ...}). Returns JSON {"valid",
    /// "reason", "passport", "replay"}.</summary>
    public static string VerifyDecision(string requestJson)
        => Take(vouch_verify_decision(requestJson, out var err), err);

    /// <summary>What to fetch before <see cref="VerifyDecision"/>: the same request plus "phase"
    /// ("documents" or "statusLists"). Returns JSON {"refusal", "dids", "statusLists", "truncated"}.</summary>
    public static string VerifyInputsNeeded(string requestJson)
        => Take(vouch_verify_inputs_needed(requestJson, out var err), err);

    /// <summary>Issue a Vouch Protocol credential as the reference Signer does ({"issuer", "intent", "now",
    /// "validSeconds", "parentCredential", "verificationMethod", "ed25519Seed" (base64),
    /// "postQuantum", ...}). Returns the signed credential.</summary>
    public static string IssueCredential(string requestJson)
        => Take(vouch_issue_credential(requestJson, out var err), err);

    /// <summary>Check the signatures of a parent grant or grant chain with the keys at hand, as
    /// <see cref="IssueCredential"/> does before it signs under one: {"parentCredential", "now",
    /// "documents", "resolvedKeys", "mldsa44Keys", "slhdsa128Keys"}. Returns JSON {"refusal",
    /// "unchecked"}; nothing is fetched.</summary>
    public static string CheckParentGrants(string requestJson)
        => Take(vouch_check_parent_grants(requestJson, out var err), err);

    /// <summary>The replay key and keep-until of a credential that has verified: {"credential",
    /// "now", "clockSkewSeconds", "maxReplayWindowSeconds"} to {"key", "expiresAt", "singleUse"}.</summary>
    public static string ReplayIdentity(string requestJson)
        => Take(vouch_replay_identity(requestJson, out var err), err);

    // -- Authority state, heartbeat lineage and reasoned actions ---------------

    /// <summary>AuthorityState rules, {"fn": "build" | "verify" | "readEpoch" | "readStatus" |
    /// "freshnessRule", ...}.</summary>
    public static string AuthorityStateRules(string requestJson)
        => Take(vouch_authority_state_rules(requestJson, out var err), err);

    /// <summary>Authority Freshness: {"tier", "livePassEpoch", "lastSeenEpoch", "currentStatus",
    /// "liveCosignOk", "policy"?} to {"allow", "tier", "reason"}.</summary>
    public static string EvaluateAuthorityFreshness(string requestJson)
        => Take(vouch_evaluate_authority_freshness(requestJson, out var err), err);

    /// <summary>Build and sign an AuthorityState ({"issuerDid", "credentialId", "authorityEpoch",
    /// "status", "validFrom", "validUntil", "subjectDid"?, "seed" (base64), "verificationMethod",
    /// "created"}).</summary>
    public static string SignAuthorityState(string requestJson)
        => Take(vouch_sign_authority_state(requestJson, out var err), err);

    /// <summary>Why a live pass's authority fields are not well formed: {"problem"} (null when they are).</summary>
    public static string LivePassAuthorityProblem(string subjectJson)
        => Take(vouch_live_pass_authority_problem(subjectJson, out var err), err);

    /// <summary>Heartbeat lineage rules, {"fn", ...} to {"ok"}.</summary>
    public static string LineageRules(string requestJson)
        => Take(vouch_lineage_rules(requestJson, out var err), err);

    /// <summary>Reasoned actions and the event-triggered intent recheck, {"fn":
    /// "checkReasonedAction" | "recheckIntentFreshness" | "signReasonedAction" | ..., ...}.</summary>
    public static string ReasoningRules(string requestJson)
        => Take(vouch_reasoning_rules(requestJson, out var err), err);

    // -- Post-quantum keys and the proof set ----------------------------------

    /// <summary>Generate an ML-DSA-44 key pair as JSON {secret_b64, public_b64, multikey}.</summary>
    public static string GenerateMldsa44()
        => Take(vouch_generate_mldsa44(out var err), err);

    /// <summary>Sign bytes (base64) with an ML-DSA-44 key; returns the signature, base64.</summary>
    public static string Mldsa44Sign(string secretB64, string publicB64, string messageB64)
        => Take(vouch_mldsa44_sign(secretB64, publicB64, messageB64, out var err), err);

    /// <summary>Verify an ML-DSA-44 signature (all base64).</summary>
    public static bool Mldsa44Verify(string publicB64, string messageB64, string signatureB64)
        => AsBool(Take(vouch_mldsa44_verify(publicB64, messageB64, signatureB64, out var err), err));

    /// <summary>Attach the post-quantum proof set (an eddsa-jcs-2022 proof and an mldsa44-jcs-2024
    /// proof) to a credential.</summary>
    public static string SignDual(string credentialJson, string ed25519SeedB64, string mldsaSecretB64, string mldsaPublicB64,
        string ed25519VerificationMethod, string mldsaVerificationMethod, string created)
        => Take(vouch_sign_dual(credentialJson, ed25519SeedB64, mldsaSecretB64, mldsaPublicB64,
            ed25519VerificationMethod, mldsaVerificationMethod, created, out var err), err);
}
