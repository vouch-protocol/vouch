using System;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>
/// .NET SDK for the Vouch Protocol robotics surface. Wraps the robotics C ABI
/// exposed by the canonical Rust core (<c>vouch-core</c>) through its cbindgen
/// C ABI via P/Invoke, so .NET robot fleets mint, verify, and check credentials
/// with the exact same bytes as every other Vouch Protocol SDK. Binary key values are
/// base64 strings; credentials, scopes, actions, and reports are JSON strings.
/// </summary>
/// <remarks>
/// Robot credentials carry two proofs by default: the Ed25519 proof and an ML-DSA-44 proof
/// beside it. A builder's <c>paramsJson</c> gives the signer's <c>mldsaSecretKey</c> and
/// <c>mldsaPublicKey</c> (standard base64), or <c>"postQuantum": false</c> to sign with the
/// Ed25519 key alone; with neither it refuses. Every check that reads a signature takes a last
/// <c>postQuantumJson</c> argument: <c>{"mldsaKeys": {DID: ML-DSA Multikey},
/// "requirePostQuantum": bool}</c>. Null keeps the default rule, which requires the ML-DSA
/// proof: pin the issuer's ML-DSA key in <c>mldsaKeys</c>, or set <c>requirePostQuantum</c>
/// false to accept the Ed25519 proof alone.
/// </remarks>
public static class VouchRobotics
{
    private const string Lib = "vouch_core_uniffi";

    [DllImport(Lib)] private static extern void vouch_string_free(IntPtr s);
    [DllImport(Lib)] private static extern IntPtr vouch_check_json_no_duplicates([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string text, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_mint_identity([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_identity([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_scope([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_check_action([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string scopeCredentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string actionJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? robotDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_passport([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string uri, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_check_conformance([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string profileId, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_conformance_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_conformance_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_sign_pq([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string ed25519SeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaSecretB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string createdIso, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_robot_credential([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string ed25519PublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? mldsaPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, int requirePostQuantum, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_authorize_access([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string operatorPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_fused_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? fusedOutputMb, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_wear_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_attenuate_for_wear([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_consent_evidence([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_continuity_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string agentPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_handoff_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_swarm_membership([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_swarm_membership([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_collective_action([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_collective_action([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_control_handoff([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_control_handoff([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_control_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_controller_at([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_check_control_continuity([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_blackbox_head([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_blackbox_head([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_perception_segment([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_release([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_lease_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_odd_credential([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_odd_credential([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_check_in_domain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_odd_conformance([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_odd_conformance([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_human_handover([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_human_handover([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_handover_ack([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_handover_ack([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_validity_root([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_validity_witness([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_validity_witness([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_evaluate_snapshot_freshness([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_check_credential_status_signed([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_passport_summary([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_safety_evidence([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_safety_evidence([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string entriesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_config_hash([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string configJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_provenance([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_provenance([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string attestationJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? configJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_attenuates([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string parentJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string childJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_hello([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_accept([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string helloJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string helloPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string policyJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_accept([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string acceptJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string acceptPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string helloJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? expectedNonce, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? policyJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? responderDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_confirm([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string fromDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string sessionJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string created, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_confirm([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string confirmJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string confirmPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string acceptJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? initiatorDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_genesis_prev_hash(out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_blackbox_append([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string keyB64, ulong seq, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string eventName, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string payloadJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string timestamp, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string prevHash, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_blackbox_open([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string entryJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string keyB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string entriesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? genesisPrevHash, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_killswitch([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string authoritySeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_killswitch([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? trustedAuthoritiesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_passport([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_encode_passport([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string passportJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_decode_passport([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string uri, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_motion_digest([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_validate_motion_digest([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string digestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_heartbeat([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_heartbeat([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_is_live([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, long intervalSeconds, [MarshalAs(UnmanagedType.U1)] bool hasIntervalSeconds, long graceIntervals, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_status_entry([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string statusListCredential, long statusListIndex, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string statusPurpose, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? entryId, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_attach_status([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_check_status([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string statusListCredentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string statusPurpose, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_safety_append([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_safety_log([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string entriesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? genesisPrevHash, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_summarize_safety([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string entriesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? head, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_safety_record([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_safety_record([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? entriesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_hash_frame([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string frameB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_perception_record([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_perception_log([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string entriesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? genesisPrevHash, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_perception([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_perception([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? frameMb, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_lease([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_lease([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? parentScopeJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string expectedRobot, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_lease_permits([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_action_approval([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string approverSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_action_authorization([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_ownership_transfer([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string currentOwnerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_ownership_transfer([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? robotDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_custody_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_key_rotation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string oldKeySeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_key_rotation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string oldPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? robotDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_key_history([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_decommission([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string signerSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_decommission([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? trustedAuthoritiesJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_report_digest([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string reportJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_is_pq([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_pq([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string ed25519PublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaPublicB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_migrate_to_pq([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string ed25519SeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaSecretB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string mldsaPublicB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string created, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_embodiment([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string agentSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_embodiment([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string agentPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_check_no_fork([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_call([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string name, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_call_limited([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string name, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string requestJson, ulong maxInputBytes, ulong maxItems, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_handoff([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string receiverSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_handoff([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string receiverPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_holder_at([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_locate_condition_change([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_access_grant([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string operatorSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_access_grant([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string credentialJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string operatorPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_access_request([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_attenuates_grant([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_fusion_inputs_digest([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_hash_fused_output([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string outputB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_fused_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_fusion_inputs([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_wear_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_wear_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_hash_capture([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string captureB64, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_consent_token([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string bystanderSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_consent_token([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string bystanderPublicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_consent_evidence([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string robotSeedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_passport_json([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string passportJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string publicKeyB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string nowIso, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? issuerDid, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_revocation_accumulator_root([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_conditional_revocation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_revocation_renewal([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_bind_credential_to_bundle([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_custody_transfer([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_time_quality_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_autonomy_schedule([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_integrity_risk_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_freshness_token([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_geoscoped_grant([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_range_observation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_proof_of_location([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_beam_presence([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_perception_claim([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_interaction_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_presence_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_distress_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_trust_state_update([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_key_continuity_predelegation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_continuity_approval([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_robot_identity([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string seedB64, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_sparse_merkle_root([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_build_non_revocation_proof([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_non_revocation_proof([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_conditional_revocation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_conditional_revocation_active([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_non_revocation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_bundle_trust([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_custody_transfer([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_custody_chain_ok([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_time_quality_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_time_quality_permits([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_schedule_problem([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_autonomy_schedule([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_select_envelope([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_autonomy_permits([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_integrity_attestation_hash([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_integrity_risk_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_integrity_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_integrity_authority_level([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_freshness_token([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_epoch_gap_budget([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_epoch_acceptable([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_nonce_acceptable([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_decay_weight([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_decay_permits([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_region_contains([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_region_attenuates([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_geoscoped_grant([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_geoscope_permits([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_range_observation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_count_consistent([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_location_confirmed([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_kinematically_reachable([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_within_beam([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_beam_presence([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_propagate_two_body([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_reachable_two_body([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_perception_claim([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_cross_check_perception([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_interaction_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_node_standing([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_expected_range_m([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_radial_velocity_mps([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_expected_doppler_hz([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_check_presence([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_presence_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_provenance_attestation_id([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_provenance_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_distress_attestation([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_is_quarantined([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_trust_state_update([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_accept_trust_state_update([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_key_continuity([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, [MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string? postQuantumJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_preserves_or_narrows([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_robot_identity_chain([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_verify_chain_against_head([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);
    [DllImport(Lib)] private static extern IntPtr vouch_robotics_validate_safety_summary([MarshalAs(UnmanagedType.CustomMarshaler, MarshalTypeRef = typeof(NativeText))] string paramsJson, out IntPtr err);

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

    /// <summary>Mint a RobotIdentityCredential (make/model/serial + hardware root). Returns the signed credential JSON. The robot signs its own identity credential.</summary>
    public static string MintRobotIdentity(string robotSeedB64, string paramsJson)
        => Take(vouch_robotics_mint_identity(robotSeedB64, paramsJson, out var err), err);

    /// <summary>Verify a RobotIdentityCredential at the host clock. The public key is trusted for issuerDid (null only for a did:key robot). Returns the credentialSubject JSON or "null".</summary>
    public static string VerifyRobotIdentity(string credentialJson, string publicB64, string? issuerDid = null, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_identity(credentialJson, publicB64, issuerDid, postQuantumJson, out var err), err);

    /// <summary>Build a signed PhysicalCapabilityScope credential. Returns the credential JSON.</summary>
    public static string BuildPhysicalScopeCredential(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_scope(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Check a physical action against a SIGNED physical capability scope credential, verified first (bound to its issuer: publicB64 trusted for issuerDid; for robotDid when given). Returns JSON {ok, reasons}.</summary>
    public static string CheckSignedPhysicalAction(string scopeCredentialJson, string actionJson, string publicB64, string? issuerDid = null, string? robotDid = null, string? postQuantumJson = null)
        => Take(vouch_robotics_check_action(scopeCredentialJson, actionJson, publicB64, issuerDid, robotDid, postQuantumJson, out var err), err);

    /// <summary>Verify a scannable robot passport URI at nowIso. The public key is trusted for issuerDid (null only for a did:key issuer). Returns the credentialSubject JSON or "null".</summary>
    public static string VerifyPassport(string uri, string publicB64, string nowIso, string? issuerDid = null, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_passport(uri, publicB64, nowIso, issuerDid, postQuantumJson, out var err), err);

    /// <summary>Check a set of robot credentials (JSON array) against a named regulatory profile. Returns the report JSON {profileId, regime, conforms, satisfiedCount, totalCount, requirements}.</summary>
    public static string CheckConformance(string credentialsJson, string profileId)
        => Take(vouch_robotics_check_conformance(credentialsJson, profileId, out var err), err);

    /// <summary>Sign a point-in-time conformance attestation over a report. Returns the signed credential JSON.</summary>
    public static string BuildConformanceAttestation(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_conformance_attestation(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Verify a conformance attestation and its bound report digest. Returns the credentialSubject JSON.</summary>
    public static string VerifyConformanceAttestation(string credentialJson, string publicB64, string? issuerDid = null, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_conformance_attestation(credentialJson, publicB64, issuerDid, postQuantumJson, out var err), err);

    /// <summary>Attach a hybrid post-quantum proof (Ed25519 + ML-DSA-44) to a robot credential. Returns the re-signed credential JSON.</summary>
    public static string SignRobotPostQuantum(string credentialJson, string ed25519SeedB64, string mldsaSecretB64, string mldsaPublicB64, string createdIso)
        => Take(vouch_robotics_sign_pq(credentialJson, ed25519SeedB64, mldsaSecretB64, mldsaPublicB64, createdIso, out var err), err);

    /// <summary>Verify a robot credential carrying a hybrid proof set (Ed25519 and ML-DSA), with the issuer's ML-DSA public key (base64). A classical (Ed25519-only) credential is refused unless requirePostQuantum is false and no ML-DSA key is given. nowIso is the moment to check at (RFC 3339 UTC), or null for the host clock.</summary>
    public static bool VerifyRobotCredential(string credentialJson, string ed25519PublicB64, string? mldsaPublicB64 = null, string? issuerDid = null, string? nowIso = null, bool requirePostQuantum = true)
        => AsBool(Take(vouch_robotics_verify_robot_credential(credentialJson, ed25519PublicB64, mldsaPublicB64, issuerDid, nowIso, requirePostQuantum ? 1 : 0, out var err), err));

    /// <summary>Authorize an infrastructure access request offline against an operator grant. paramsJson carries {grant, request, operatorDid?, robotDid?, seenNonces?, now?}. Pass the operator and robot public keys (base64). Returns JSON {ok, reasons, nonce}.</summary>
    public static string AuthorizeAccess(string paramsJson, string operatorPublicB64, string robotPublicB64, string? postQuantumJson = null)
        => Take(vouch_robotics_authorize_access(paramsJson, operatorPublicB64, robotPublicB64, postQuantumJson, out var err), err);

    /// <summary>Verify a fused-sensor provenance attestation. Pass the robot public key (base64) and, optionally, the raw fused output as multibase (or null) to reproduce its hash. Returns the credentialSubject JSON or "null".</summary>
    public static string VerifyFusedAttestation(string credentialJson, string publicB64, string? fusedOutputMb = null, string? issuerDid = null, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_fused_attestation(credentialJson, publicB64, fusedOutputMb, issuerDid, postQuantumJson, out var err), err);

    /// <summary>Verify a robot wear attestation. Pass the robot public key (base64). Returns the credentialSubject JSON or "null".</summary>
    public static string VerifyWearAttestation(string credentialJson, string publicB64, string? issuerDid = null, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_wear_attestation(credentialJson, publicB64, issuerDid, postQuantumJson, out var err), err);

    /// <summary>Derive a physical capability scope narrowed for a wear level. paramsJson carries {scope, wearLevel}. Returns the narrowed scope JSON.</summary>
    public static string AttenuateForWear(string paramsJson)
        => Take(vouch_robotics_attenuate_for_wear(paramsJson, out var err), err);

    /// <summary>Verify bystander-consent evidence. paramsJson carries {evidence, captureMb?, consentTokens?, bystanderKeys?, now?}. Pass the robot public key (base64). Returns the credentialSubject JSON or "null".</summary>
    public static string VerifyConsentEvidence(string paramsJson, string robotPublicB64, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_consent_evidence(paramsJson, robotPublicB64, postQuantumJson, out var err), err);

    /// <summary>Verify a cross-embodiment continuity chain. paramsJson carries {embodiments, originBody?}. Pass the agent public key (base64). Returns JSON {ok, currentBody}.</summary>
    public static string VerifyContinuityChain(string paramsJson, string agentPublicB64, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_continuity_chain(paramsJson, agentPublicB64, postQuantumJson, out var err), err);

    /// <summary>Verify a physical custody handoff chain. paramsJson carries {handoffs, publicKeys, originActor?} where publicKeys maps a receiver DID to its base64url-no-pad Ed25519 public key. Returns JSON {ok, currentHolder}.</summary>
    public static string VerifyHandoffChain(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_handoff_chain(paramsJson, postQuantumJson, out var err), err);

    // Parity: ODD, handover, validity witness, snapshot freshness, signed status.

    /// <summary>Sign a black-box head. params: {robotDid, logHead, entryCount, validFrom, validUntil?}. Returns the signed credential JSON.</summary>
    public static string BuildBlackboxHead(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_blackbox_head(seedB64, paramsJson, out var err), err);

    /// <summary>Verify a black-box log against the robot's signed head. params: {head, entries, genesisPrevHash?}. Pass the robot public key (base64), its DID (null only for a did:key robot), and the moment to check at (nowIso, RFC 3339 UTC) or null for the host clock. Returns {ok, reason}.</summary>
    public static string VerifyBlackboxHead(string paramsJson, string publicB64, string? issuerDid = null, string? nowIso = null, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_blackbox_head(paramsJson, publicB64, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Verify a perception log segment against its signed attestation. params: {entries, attestation, genesisPrevHash?}. nowIso is the moment to check at (RFC 3339 UTC), or null for the host clock. Returns {ok, reason}.</summary>
    public static string VerifyPerceptionSegment(string paramsJson, string publicB64, string? issuerDid = null, string? nowIso = null, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_perception_segment(paramsJson, publicB64, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Sign a custody release. params: {releaserDid, taskId, toActor, releasedAt}.</summary>
    public static string BuildRelease(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_release(seedB64, paramsJson, out var err), err);

    /// <summary>Verify a lease chain root to leaf. params: {leases, publicKeys, expectedRobot, rootIssuers, now?}. Returns {ok, leaf}.</summary>
    public static string VerifyLeaseChain(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_lease_chain(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Sign an OperatingDomainCredential. params: {operatorDid, robotDid, domain, validFrom, validUntil?}.</summary>
    public static string BuildOddCredential(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_odd_credential(seedB64, paramsJson, out var err), err);

    /// <summary>Verify an OperatingDomainCredential. params: {credential, publicKeys, robotDid?, trustedOperators?, now?}. Returns {ok, domain}.</summary>
    public static string VerifyOddCredential(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_odd_credential(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Check observed operating parameters against a domain. params: {domain, observed}. Returns {ok, reasons}.</summary>
    public static string CheckInDomain(string paramsJson)
        => Take(vouch_robotics_check_in_domain(paramsJson, out var err), err);

    /// <summary>Sign an ODDConformanceAttestation. params: {robotDid, domain, observed, intervalIndex, validFrom, validUntil?}.</summary>
    public static string BuildOddConformance(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_odd_conformance(seedB64, paramsJson, out var err), err);

    /// <summary>Verify an ODDConformanceAttestation against the certified domain. params: {credential, publicKeys, domain, now?}. Returns {ok, subject}.</summary>
    public static string VerifyOddConformance(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_odd_conformance(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Sign a HumanHandoverCredential. params: {robotDid, recipient, objectId, forceN, speedMps, scope?, validFrom, validUntil?}.</summary>
    public static string BuildHumanHandover(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_human_handover(seedB64, paramsJson, out var err), err);

    /// <summary>Verify a HumanHandoverCredential. params: {credential, publicKeys, scope?, now?}. Returns {ok, subject}.</summary>
    public static string VerifyHumanHandover(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_human_handover(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Sign a HandoverAcknowledgement. params: {recipientDid, handover, validFrom}.</summary>
    public static string BuildHandoverAck(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_handover_ack(seedB64, paramsJson, out var err), err);

    /// <summary>Verify a HandoverAcknowledgement. params: {credential, publicKeys, handover, now?}. Returns {ok, subject}.</summary>
    public static string VerifyHandoverAck(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_handover_ack(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Sign a PAD-120 valid-set root. params: {authorityDid, validIds, epoch, created}.</summary>
    public static string BuildValidityRoot(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_validity_root(seedB64, paramsJson, out var err), err);

    /// <summary>Build a validity witness. params: {validIds, credentialId}.</summary>
    public static string BuildValidityWitness(string paramsJson)
        => Take(vouch_robotics_build_validity_witness(paramsJson, out var err), err);

    /// <summary>Verify a validity witness. params: {witness, signedRoot, publicKeys, credentialId, verifierEpoch, tier?, maxEpochGap?, seenEpoch?, now?}. Returns {ok, epoch}.</summary>
    public static string VerifyValidityWitness(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_validity_witness(paramsJson, postQuantumJson, out var err), err);

    /// <summary>The verified bounded-staleness gate. params: {tier, credentialStatus?, snapshot?, credentialIssuer, publicKeys, now?, budgetSeconds?, clockSkewSeconds?}. Returns the verdict.</summary>
    public static string EvaluateSnapshotFreshness(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_evaluate_snapshot_freshness(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Check a robot credential's status bit in a list. params: {credential, statusList, statusPurpose?, publicKeys?, now?}. Returns {result}; a wrong list, issuer or signature is an error. The list's signature is checked only when publicKeys is given; <see cref="CheckRobotCredentialStatus"/> always checks it.</summary>
    internal static string CheckCredentialStatusSigned(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_check_credential_status_signed(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Verify a passport and return its summary with the verified issuer. params: {passport (object or URI), publicKeys, trustedIssuers?, now?}. Returns {ok, summary}.</summary>
    public static string VerifyPassportSummary(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_passport_summary(paramsJson, postQuantumJson, out var err), err);

    // Swarm and teleoperation.

    /// <summary>Sign a SwarmMembershipCredential. params: {coordinatorDid, swarmId, robotDid, role?, validFrom, validUntil?}.</summary>
    public static string BuildSwarmMembership(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_swarm_membership(seedB64, paramsJson, out var err), err);

    /// <summary>Verify a SwarmMembershipCredential. params: {credential, publicKeys, swarmId?, coordinatorDid?, now?}. Returns {ok, subject}.</summary>
    public static string VerifySwarmMembership(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_swarm_membership(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Sign a CollectiveActionAttestation. params: {coordinatorDid, swarmId, action, participants, validFrom, validUntil?}.</summary>
    public static string BuildCollectiveAction(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_collective_action(seedB64, paramsJson, out var err), err);

    /// <summary>Verify a CollectiveActionAttestation. params: {credential, publicKeys, memberships?, now?}. Returns {ok, unverified}.</summary>
    public static string VerifyCollectiveAction(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_collective_action(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Sign a ControlHandoffCredential. params: {robotDid, fromController, toController, mode, validFrom, validUntil?, prevHandoffId?, credentialId}.</summary>
    public static string BuildControlHandoff(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_control_handoff(seedB64, paramsJson, out var err), err);

    /// <summary>Verify a ControlHandoffCredential. params: {credential, publicKeys, robotDid?, now?}. Returns {ok, subject}.</summary>
    public static string VerifyControlHandoff(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_control_handoff(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Verify a control handoff chain. params: {handoffs, publicKeys, robotDid, originController?, now?}. Returns {ok, currentController}.</summary>
    public static string VerifyControlChain(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_control_chain(paramsJson, postQuantumJson, out var err), err);

    /// <summary>The controller in charge at a time. params: {handoffs, at}. Returns {controller}.</summary>
    public static string ControllerAt(string paramsJson)
        => Take(vouch_robotics_controller_at(paramsJson, out var err), err);

    /// <summary>Check the control timeline is continuous. params: {handoffs}. Returns {ok, gaps, overlaps}.</summary>
    public static string CheckControlContinuity(string paramsJson)
        => Take(vouch_robotics_check_control_continuity(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_safety_evidence</c> over the C ABI.</summary>
    public static string BuildSafetyEvidence(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_safety_evidence(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_safety_evidence</c> over the C ABI. Pass null for issuerDid when absent.</summary>
    public static string VerifySafetyEvidence(string credentialJson, string robotPublicB64, string entriesJson, string? issuerDid, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_safety_evidence(credentialJson, robotPublicB64, entriesJson, issuerDid, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_config_hash</c> over the C ABI.</summary>
    public static string ConfigHash(string configJson)
        => Take(vouch_robotics_config_hash(configJson, out var err), err);

    /// <summary>Core <c>robotics_build_provenance</c> over the C ABI.</summary>
    public static string BuildProvenanceAttestation(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_provenance(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_provenance</c> over the C ABI. Pass null for configJson, issuerDid, nowIso when absent.</summary>
    public static string VerifyProvenanceAttestation(string attestationJson, string publicKeyB64, string? configJson, string? issuerDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_provenance(attestationJson, publicKeyB64, configJson, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_attenuates</c> over the C ABI.</summary>
    public static string Attenuates(string parentJson, string childJson)
        => Take(vouch_robotics_attenuates(parentJson, childJson, out var err), err);

    /// <summary>Core <c>robotics_build_hello</c> over the C ABI.</summary>
    public static string BuildHello(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_hello(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_accept</c> over the C ABI.</summary>
    public static string BuildAccept(string signerSeedB64, string helloJson, string helloPublicKeyB64, string policyJson, string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_build_accept(signerSeedB64, helloJson, helloPublicKeyB64, policyJson, paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_accept</c> over the C ABI. Pass null for expectedNonce, policyJson, responderDid, nowIso when absent.</summary>
    public static string VerifyAccept(string acceptJson, string acceptPublicKeyB64, string helloJson, string? expectedNonce, string? policyJson, string? responderDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_accept(acceptJson, acceptPublicKeyB64, helloJson, expectedNonce, policyJson, responderDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_confirm</c> over the C ABI. <paramref name="paramsJson"/>
    /// carries only the signer's post-quantum keys: <c>mldsaSecretKey</c> and
    /// <c>mldsaPublicKey</c> (standard base64), or <c>"postQuantum": false</c>.</summary>
    public static string BuildConfirm(string signerSeedB64, string fromDid, string sessionJson, string created, string paramsJson)
        => Take(vouch_robotics_build_confirm(signerSeedB64, fromDid, sessionJson, created, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_confirm</c> over the C ABI. Pass null for initiatorDid, nowIso when absent.</summary>
    public static string VerifyConfirm(string confirmJson, string confirmPublicKeyB64, string acceptJson, string? initiatorDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_confirm(confirmJson, confirmPublicKeyB64, acceptJson, initiatorDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_genesis_prev_hash</c> over the C ABI.</summary>
    public static string GenesisPrevHash()
        => Take(vouch_robotics_genesis_prev_hash(out var err), err);

    /// <summary>Core <c>robotics_blackbox_append</c> over the C ABI.</summary>
    public static string BlackboxAppendEntry(string keyB64, ulong seq, string eventName, string payloadJson, string timestamp, string prevHash)
        => Take(vouch_robotics_blackbox_append(keyB64, seq, eventName, payloadJson, timestamp, prevHash, out var err), err);

    /// <summary>Core <c>robotics_blackbox_open</c> over the C ABI.</summary>
    public static string BlackboxOpenEntry(string entryJson, string keyB64)
        => Take(vouch_robotics_blackbox_open(entryJson, keyB64, out var err), err);

    /// <summary>Core <c>robotics_verify_chain</c> over the C ABI. Pass null for genesisPrevHash when absent. Checks the black-box log's hash chain.</summary>
    public static string VerifyBlackboxChain(string entriesJson, string? genesisPrevHash)
        => Take(vouch_robotics_verify_chain(entriesJson, genesisPrevHash, out var err), err);

    /// <summary>Core <c>robotics_build_killswitch</c> over the C ABI.</summary>
    public static string BuildKillswitchCredential(string authoritySeedB64, string paramsJson)
        => Take(vouch_robotics_build_killswitch(authoritySeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_killswitch</c> over the C ABI. Pass null for trustedAuthoritiesJson, issuerDid, nowIso when absent.</summary>
    public static string VerifyKillswitchCredential(string credentialJson, string publicKeyB64, string? trustedAuthoritiesJson, string? issuerDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_killswitch(credentialJson, publicKeyB64, trustedAuthoritiesJson, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_passport</c> over the C ABI.</summary>
    public static string BuildPassport(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_passport(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_encode_passport</c> over the C ABI.</summary>
    public static string EncodePassport(string passportJson)
        => Take(vouch_robotics_encode_passport(passportJson, out var err), err);

    /// <summary>Core <c>robotics_decode_passport</c> over the C ABI.</summary>
    public static string DecodePassport(string uri)
        => Take(vouch_robotics_decode_passport(uri, out var err), err);

    /// <summary>Core <c>robotics_motion_digest</c> over the C ABI.</summary>
    public static string MotionDigest(string paramsJson)
        => Take(vouch_robotics_motion_digest(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_validate_motion_digest</c> over the C ABI.</summary>
    public static string ValidateMotionDigest(string digestJson)
        => Take(vouch_robotics_validate_motion_digest(digestJson, out var err), err);

    /// <summary>Core <c>robotics_build_heartbeat</c> over the C ABI.</summary>
    public static string BuildRobotHeartbeat(string robotSeedB64, string paramsJson)
        => Take(vouch_robotics_build_heartbeat(robotSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_heartbeat</c> over the C ABI. Pass null for issuerDid, nowIso when absent.</summary>
    public static string VerifyRobotHeartbeat(string credentialJson, string robotPublicKeyB64, string? issuerDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_heartbeat(credentialJson, robotPublicKeyB64, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_is_live</c> over the C ABI. A heartbeat is live only when its motion summary says scopeChecked true.</summary>
    public static string IsLive(string credentialJson, string nowIso, long intervalSeconds, bool hasIntervalSeconds, long graceIntervals)
        => Take(vouch_robotics_is_live(credentialJson, nowIso, intervalSeconds, hasIntervalSeconds, graceIntervals, out var err), err);

    /// <summary>Core <c>robotics_build_status_entry</c> over the C ABI. Pass null for entryId when absent.</summary>
    public static string BuildStatusListEntry(string statusListCredential, long statusListIndex, string statusPurpose, string? entryId)
        => Take(vouch_robotics_build_status_entry(statusListCredential, statusListIndex, statusPurpose, entryId, out var err), err);

    /// <summary>Core <c>robotics_attach_status</c> over the C ABI. The credential comes first, then the seed.</summary>
    public static string AttachCredentialStatus(string credentialJson, string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_attach_status(credentialJson, signerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_check_status</c> over the C ABI. It reads the status bit alone and checks NO signature on the list. <see cref="CheckRobotCredentialStatus"/> checks the list's signature too.</summary>
    public static string CheckStatus(string credentialJson, string statusListCredentialJson, string statusPurpose)
        => Take(vouch_robotics_check_status(credentialJson, statusListCredentialJson, statusPurpose, out var err), err);

    /// <summary>Core <c>robotics_safety_append</c> over the C ABI.</summary>
    public static string SafetyAppendEntry(string paramsJson)
        => Take(vouch_robotics_safety_append(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_safety_log</c> over the C ABI. Pass null for genesisPrevHash when absent.</summary>
    public static string VerifySafetyLog(string entriesJson, string? genesisPrevHash)
        => Take(vouch_robotics_verify_safety_log(entriesJson, genesisPrevHash, out var err), err);

    /// <summary>Core <c>robotics_summarize_safety</c> over the C ABI. Pass null for head when absent.</summary>
    public static string SummarizeEntries(string entriesJson, string? head)
        => Take(vouch_robotics_summarize_safety(entriesJson, head, out var err), err);

    /// <summary>Core <c>robotics_build_safety_record</c> over the C ABI.</summary>
    public static string BuildSafetyRecord(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_safety_record(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_safety_record</c> over the C ABI. Pass null for entriesJson, issuerDid, nowIso when absent.</summary>
    public static string VerifySafetyRecord(string credentialJson, string publicKeyB64, string? entriesJson, string? issuerDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_safety_record(credentialJson, publicKeyB64, entriesJson, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_hash_frame</c> over the C ABI.</summary>
    public static string HashFrame(string frameB64)
        => Take(vouch_robotics_hash_frame(frameB64, out var err), err);

    /// <summary>Core <c>robotics_perception_record</c> over the C ABI.</summary>
    public static string PerceptionRecordEntry(string paramsJson)
        => Take(vouch_robotics_perception_record(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_perception_log</c> over the C ABI. Pass null for genesisPrevHash when absent.</summary>
    public static string VerifyPerceptionLog(string entriesJson, string? genesisPrevHash)
        => Take(vouch_robotics_verify_perception_log(entriesJson, genesisPrevHash, out var err), err);

    /// <summary>Core <c>robotics_build_perception</c> over the C ABI.</summary>
    public static string BuildPerceptionAttestation(string robotSeedB64, string paramsJson)
        => Take(vouch_robotics_build_perception(robotSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_perception</c> over the C ABI. Pass null for frameMb, issuerDid, nowIso when absent.</summary>
    public static string VerifyPerceptionAttestation(string credentialJson, string publicKeyB64, string? frameMb, string? issuerDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_perception(credentialJson, publicKeyB64, frameMb, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_lease</c> over the C ABI.</summary>
    public static string BuildDelegationLease(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_lease(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_lease</c> over the C ABI. Pass null for nowIso, parentScopeJson, issuerDid when absent.</summary>
    public static string VerifyDelegationLease(string credentialJson, string publicKeyB64, string? nowIso, string? parentScopeJson, string? issuerDid, string expectedRobot, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_lease(credentialJson, publicKeyB64, nowIso, parentScopeJson, issuerDid, expectedRobot, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_lease_permits</c> over the C ABI.</summary>
    public static string LeasePermits(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_lease_permits(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_action_approval</c> over the C ABI.</summary>
    public static string BuildActionApproval(string approverSeedB64, string paramsJson)
        => Take(vouch_robotics_build_action_approval(approverSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_action_authorization</c> over the C ABI.</summary>
    public static string VerifyActionAuthorization(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_action_authorization(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_ownership_transfer</c> over the C ABI.</summary>
    public static string BuildOwnershipTransfer(string currentOwnerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_ownership_transfer(currentOwnerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_ownership_transfer</c> over the C ABI. Pass null for issuerDid, robotDid, nowIso when absent.</summary>
    public static string VerifyOwnershipTransfer(string credentialJson, string publicKeyB64, string? issuerDid, string? robotDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_ownership_transfer(credentialJson, publicKeyB64, issuerDid, robotDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_custody_chain</c> over the C ABI. Who owns the robot, sale by sale.</summary>
    public static string VerifyOwnershipChain(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_custody_chain(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_key_rotation</c> over the C ABI.</summary>
    public static string BuildKeyRotation(string oldKeySeedB64, string paramsJson)
        => Take(vouch_robotics_build_key_rotation(oldKeySeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_key_rotation</c> over the C ABI. Pass null for robotDid, nowIso when absent.</summary>
    public static string VerifyKeyRotation(string credentialJson, string oldPublicKeyB64, string? robotDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_key_rotation(credentialJson, oldPublicKeyB64, robotDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_key_history</c> over the C ABI.</summary>
    public static string VerifyKeyHistory(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_key_history(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_decommission</c> over the C ABI.</summary>
    public static string BuildDecommission(string signerSeedB64, string paramsJson)
        => Take(vouch_robotics_build_decommission(signerSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_decommission</c> over the C ABI. Pass null for trustedAuthoritiesJson, issuerDid, nowIso when absent.</summary>
    public static string VerifyDecommission(string credentialJson, string publicKeyB64, string? trustedAuthoritiesJson, string? issuerDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_decommission(credentialJson, publicKeyB64, trustedAuthoritiesJson, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_report_digest</c> over the C ABI.</summary>
    public static string ReportDigest(string reportJson)
        => Take(vouch_robotics_report_digest(reportJson, out var err), err);

    /// <summary>Core <c>robotics_is_pq</c> over the C ABI.</summary>
    public static string IsPostQuantum(string credentialJson)
        => Take(vouch_robotics_is_pq(credentialJson, out var err), err);

    /// <summary>Core <c>robotics_verify_pq</c> over the C ABI.</summary>
    public static string VerifyRobotPostQuantum(string credentialJson, string ed25519PublicB64, string mldsaPublicB64)
        => Take(vouch_robotics_verify_pq(credentialJson, ed25519PublicB64, mldsaPublicB64, out var err), err);

    /// <summary>Core <c>robotics_migrate_to_pq</c> over the C ABI.</summary>
    public static string MigrateToPostQuantum(string credentialJson, string ed25519SeedB64, string mldsaSecretB64, string mldsaPublicB64, string created)
        => Take(vouch_robotics_migrate_to_pq(credentialJson, ed25519SeedB64, mldsaSecretB64, mldsaPublicB64, created, out var err), err);

    /// <summary>Core <c>robotics_build_embodiment</c> over the C ABI.</summary>
    public static string BuildEmbodiment(string agentSeedB64, string paramsJson)
        => Take(vouch_robotics_build_embodiment(agentSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_embodiment</c> over the C ABI. Pass null for issuerDid, nowIso when absent.</summary>
    public static string VerifyEmbodiment(string credentialJson, string agentPublicKeyB64, string? issuerDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_embodiment(credentialJson, agentPublicKeyB64, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_check_no_fork</c> over the C ABI.</summary>
    public static string CheckNoFork(string paramsJson)
        => Take(vouch_robotics_check_no_fork(paramsJson, out var err), err);

    /// <summary>Any robotics facade by name (<c>vouch_robotics_call</c>), for example the segment
    /// entry points <c>verify_log_segment</c>, <c>finish_log_segments</c>,
    /// <c>finish_log_segments_head</c> and <c>check_no_fork_segment</c>. The request holds the
    /// facade's arguments in camelCase.</summary>
    public static string Call(string name, string requestJson)
        => Take(vouch_robotics_call(name, requestJson, out var err), err);

    /// <summary>The reference a robot record gives to another signed record (docs/robotics.md,
    /// "Referring to a signed record"): one proof gives its proofValue, and the Ed25519 and
    /// ML-DSA proof set gives <c>"u"</c> + base64url SHA-256 of the JCS
    /// <c>{cryptosuite: proofValue}</c> over both proofs. Any other record gives null.
    /// <paramref name="recordJson"/> is the signed record.</summary>
    public static string? ProofReference(string recordJson)
    {
        using var record = JsonDocument.Parse(recordJson);
        var request = new System.IO.MemoryStream();
        using (var w = new Utf8JsonWriter(request))
        {
            w.WriteStartObject();
            w.WritePropertyName("params");
            w.WriteStartObject();
            w.WritePropertyName("record");
            record.RootElement.WriteTo(w);
            w.WriteEndObject();
            w.WriteEndObject();
        }
        using var reply = JsonDocument.Parse(Call("proof_reference", System.Text.Encoding.UTF8.GetString(request.ToArray())));
        return reply.RootElement.ValueKind == JsonValueKind.Null ? null : reply.RootElement.GetString();
    }

    /// <summary><see cref="Call"/> with the host's limits for the log and history facades
    /// (0 keeps the default of 64 MiB and 1,000,000 items; refused above 1 GiB and 50,000,000).</summary>
    public static string CallLimited(string name, string requestJson, ulong maxInputBytes, ulong maxItems)
        => Take(vouch_robotics_call_limited(name, requestJson, maxInputBytes, maxItems, out var err), err);

    /// <summary>Core <c>robotics_build_handoff</c> over the C ABI.</summary>
    public static string BuildHandoff(string receiverSeedB64, string paramsJson)
        => Take(vouch_robotics_build_handoff(receiverSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_handoff</c> over the C ABI. Pass null for issuerDid, nowIso when absent.</summary>
    public static string VerifyHandoff(string credentialJson, string receiverPublicKeyB64, string? issuerDid, string? nowIso, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_handoff(credentialJson, receiverPublicKeyB64, issuerDid, nowIso, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_holder_at</c> over the C ABI.</summary>
    public static string HolderAt(string paramsJson)
        => Take(vouch_robotics_holder_at(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_locate_condition_change</c> over the C ABI.</summary>
    public static string LocateConditionChange(string paramsJson)
        => Take(vouch_robotics_locate_condition_change(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_access_grant</c> over the C ABI.</summary>
    public static string BuildAccessGrant(string operatorSeedB64, string paramsJson)
        => Take(vouch_robotics_build_access_grant(operatorSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_access_grant</c> over the C ABI.</summary>
    public static string VerifyAccessGrant(string credentialJson, string operatorPublicKeyB64, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_access_grant(credentialJson, operatorPublicKeyB64, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_access_request</c> over the C ABI.</summary>
    public static string BuildAccessRequest(string robotSeedB64, string paramsJson)
        => Take(vouch_robotics_build_access_request(robotSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_attenuates_grant</c> over the C ABI.</summary>
    public static string AttenuatesGrant(string paramsJson)
        => Take(vouch_robotics_attenuates_grant(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_fusion_inputs_digest</c> over the C ABI.</summary>
    public static string FusionInputsDigest(string paramsJson)
        => Take(vouch_robotics_fusion_inputs_digest(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_hash_fused_output</c> over the C ABI.</summary>
    public static string HashFusedOutput(string outputB64)
        => Take(vouch_robotics_hash_fused_output(outputB64, out var err), err);

    /// <summary>Core <c>robotics_build_fused_attestation</c> over the C ABI.</summary>
    public static string BuildFusedAttestation(string robotSeedB64, string paramsJson)
        => Take(vouch_robotics_build_fused_attestation(robotSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_fusion_inputs</c> over the C ABI.</summary>
    public static string VerifyFusionInputs(string paramsJson)
        => Take(vouch_robotics_verify_fusion_inputs(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_wear_attestation</c> over the C ABI.</summary>
    public static string BuildWearAttestation(string robotSeedB64, string paramsJson)
        => Take(vouch_robotics_build_wear_attestation(robotSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_wear_chain</c> over the C ABI.</summary>
    public static string VerifyWearChain(string paramsJson, string publicKeyB64, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_wear_chain(paramsJson, publicKeyB64, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_hash_capture</c> over the C ABI.</summary>
    public static string HashCapture(string captureB64)
        => Take(vouch_robotics_hash_capture(captureB64, out var err), err);

    /// <summary>Core <c>robotics_build_consent_token</c> over the C ABI.</summary>
    public static string BuildConsentToken(string bystanderSeedB64, string paramsJson)
        => Take(vouch_robotics_build_consent_token(bystanderSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_consent_token</c> over the C ABI.</summary>
    public static string VerifyConsentToken(string paramsJson, string bystanderPublicKeyB64, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_consent_token(paramsJson, bystanderPublicKeyB64, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_consent_evidence</c> over the C ABI.</summary>
    public static string BuildConsentEvidence(string robotSeedB64, string paramsJson)
        => Take(vouch_robotics_build_consent_evidence(robotSeedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_passport_json</c> over the C ABI. Pass null for issuerDid when absent.</summary>
    public static string VerifyPassportJson(string passportJson, string publicKeyB64, string nowIso, string? issuerDid, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_passport_json(passportJson, publicKeyB64, nowIso, issuerDid, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_build_revocation_accumulator_root</c> over the C ABI.</summary>
    public static string BuildRevocationAccumulatorRoot(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_revocation_accumulator_root(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_conditional_revocation</c> over the C ABI.</summary>
    public static string BuildConditionalRevocation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_conditional_revocation(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_revocation_renewal</c> over the C ABI.</summary>
    public static string BuildRevocationRenewal(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_revocation_renewal(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_bind_credential_to_bundle</c> over the C ABI.</summary>
    public static string BindCredentialToBundle(string seedB64, string paramsJson)
        => Take(vouch_robotics_bind_credential_to_bundle(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_custody_transfer</c> over the C ABI. A relay takes a data bundle in its care.</summary>
    public static string BuildBundleCustodyTransfer(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_custody_transfer(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_time_quality_attestation</c> over the C ABI.</summary>
    public static string BuildTimeQualityAttestation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_time_quality_attestation(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_autonomy_schedule</c> over the C ABI.</summary>
    public static string BuildAutonomySchedule(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_autonomy_schedule(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_integrity_risk_attestation</c> over the C ABI.</summary>
    public static string BuildIntegrityRiskAttestation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_integrity_risk_attestation(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_freshness_token</c> over the C ABI.</summary>
    public static string BuildFreshnessToken(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_freshness_token(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_geoscoped_grant</c> over the C ABI.</summary>
    public static string BuildGeoscopedGrant(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_geoscoped_grant(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_range_observation</c> over the C ABI.</summary>
    public static string BuildRangeObservation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_range_observation(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_proof_of_location</c> over the C ABI.</summary>
    public static string BuildProofOfLocation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_proof_of_location(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_beam_presence</c> over the C ABI.</summary>
    public static string BuildBeamPresence(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_beam_presence(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_perception_claim</c> over the C ABI.</summary>
    public static string BuildPerceptionClaim(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_perception_claim(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_interaction_attestation</c> over the C ABI.</summary>
    public static string BuildInteractionAttestation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_interaction_attestation(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_presence_attestation</c> over the C ABI.</summary>
    public static string BuildPresenceAttestation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_presence_attestation(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_distress_attestation</c> over the C ABI.</summary>
    public static string BuildDistressAttestation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_distress_attestation(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_trust_state_update</c> over the C ABI.</summary>
    public static string BuildTrustStateUpdate(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_trust_state_update(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_key_continuity_predelegation</c> over the C ABI.</summary>
    public static string BuildKeyContinuityPredelegation(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_key_continuity_predelegation(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_continuity_approval</c> over the C ABI.</summary>
    public static string BuildContinuityApproval(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_continuity_approval(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_robot_identity</c> over the C ABI. A maker signs a credential about a robot, with two signatures by default: give the maker's mldsaSecretKey and mldsaPublicKey, or postQuantum false for the Ed25519 key alone.</summary>
    public static string BuildRobotIdentityCredential(string seedB64, string paramsJson)
        => Take(vouch_robotics_build_robot_identity(seedB64, paramsJson, out var err), err);

    /// <summary>Core <c>robotics_sparse_merkle_root</c> over the C ABI.</summary>
    public static string SparseMerkleRoot(string paramsJson)
        => Take(vouch_robotics_sparse_merkle_root(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_build_non_revocation_proof</c> over the C ABI.</summary>
    public static string BuildNonRevocationProof(string paramsJson)
        => Take(vouch_robotics_build_non_revocation_proof(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_non_revocation_proof</c> over the C ABI.</summary>
    public static string VerifyNonRevocationProof(string paramsJson)
        => Take(vouch_robotics_verify_non_revocation_proof(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_conditional_revocation</c> over the C ABI.</summary>
    public static string VerifyConditionalRevocation(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_conditional_revocation(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_conditional_revocation_active</c> over the C ABI.</summary>
    public static string ConditionalRevocationActive(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_conditional_revocation_active(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_non_revocation</c> over the C ABI.</summary>
    public static string VerifyNonRevocation(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_non_revocation(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_bundle_trust</c> over the C ABI.</summary>
    public static string VerifyBundleTrust(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_bundle_trust(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_custody_transfer</c> over the C ABI.</summary>
    public static string VerifyBundleCustodyTransfer(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_custody_transfer(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_custody_chain_ok</c> over the C ABI.</summary>
    public static string BundleCustodyChainOk(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_custody_chain_ok(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_time_quality_attestation</c> over the C ABI.</summary>
    public static string VerifyTimeQualityAttestation(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_time_quality_attestation(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_time_quality_permits</c> over the C ABI.</summary>
    public static string TimeQualityPermits(string paramsJson)
        => Take(vouch_robotics_time_quality_permits(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_schedule_problem</c> over the C ABI.</summary>
    public static string ScheduleProblem(string paramsJson)
        => Take(vouch_robotics_schedule_problem(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_autonomy_schedule</c> over the C ABI.</summary>
    public static string VerifyAutonomySchedule(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_autonomy_schedule(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_select_envelope</c> over the C ABI.</summary>
    public static string SelectEnvelope(string paramsJson)
        => Take(vouch_robotics_select_envelope(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_autonomy_permits</c> over the C ABI.</summary>
    public static string AutonomyPermits(string paramsJson)
        => Take(vouch_robotics_autonomy_permits(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_integrity_attestation_hash</c> over the C ABI.</summary>
    public static string IntegrityAttestationHash(string paramsJson)
        => Take(vouch_robotics_integrity_attestation_hash(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_integrity_risk_attestation</c> over the C ABI.</summary>
    public static string VerifyIntegrityRiskAttestation(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_integrity_risk_attestation(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_integrity_chain</c> over the C ABI.</summary>
    public static string VerifyIntegrityChain(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_integrity_chain(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_integrity_authority_level</c> over the C ABI.</summary>
    public static string IntegrityAuthorityLevel(string paramsJson)
        => Take(vouch_robotics_integrity_authority_level(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_freshness_token</c> over the C ABI.</summary>
    public static string VerifyFreshnessToken(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_freshness_token(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_epoch_gap_budget</c> over the C ABI.</summary>
    public static string EpochGapBudget(string paramsJson)
        => Take(vouch_robotics_epoch_gap_budget(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_epoch_acceptable</c> over the C ABI.</summary>
    public static string EpochAcceptable(string paramsJson)
        => Take(vouch_robotics_epoch_acceptable(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_nonce_acceptable</c> over the C ABI.</summary>
    public static string NonceAcceptable(string paramsJson)
        => Take(vouch_robotics_nonce_acceptable(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_decay_weight</c> over the C ABI.</summary>
    public static string DecayWeight(string paramsJson)
        => Take(vouch_robotics_decay_weight(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_decay_permits</c> over the C ABI.</summary>
    public static string DecayPermits(string paramsJson)
        => Take(vouch_robotics_decay_permits(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_region_contains</c> over the C ABI.</summary>
    public static string RegionContains(string paramsJson)
        => Take(vouch_robotics_region_contains(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_region_attenuates</c> over the C ABI.</summary>
    public static string RegionAttenuates(string paramsJson)
        => Take(vouch_robotics_region_attenuates(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_geoscoped_grant</c> over the C ABI.</summary>
    public static string VerifyGeoscopedGrant(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_geoscoped_grant(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_geoscope_permits</c> over the C ABI.</summary>
    public static string GeoscopePermits(string paramsJson)
        => Take(vouch_robotics_geoscope_permits(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_range_observation</c> over the C ABI.</summary>
    public static string VerifyRangeObservation(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_range_observation(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_count_consistent</c> over the C ABI.</summary>
    public static string CountConsistent(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_count_consistent(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_location_confirmed</c> over the C ABI.</summary>
    public static string LocationConfirmed(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_location_confirmed(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_kinematically_reachable</c> over the C ABI.</summary>
    public static string KinematicallyReachable(string paramsJson)
        => Take(vouch_robotics_kinematically_reachable(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_within_beam</c> over the C ABI.</summary>
    public static string WithinBeam(string paramsJson)
        => Take(vouch_robotics_within_beam(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_beam_presence</c> over the C ABI.</summary>
    public static string VerifyBeamPresence(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_beam_presence(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_propagate_two_body</c> over the C ABI.</summary>
    public static string PropagateTwoBody(string paramsJson)
        => Take(vouch_robotics_propagate_two_body(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_reachable_two_body</c> over the C ABI.</summary>
    public static string ReachableTwoBody(string paramsJson)
        => Take(vouch_robotics_reachable_two_body(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_perception_claim</c> over the C ABI.</summary>
    public static string VerifyPerceptionClaim(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_perception_claim(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_cross_check_perception</c> over the C ABI.</summary>
    public static string CrossCheckPerception(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_cross_check_perception(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_interaction_attestation</c> over the C ABI.</summary>
    public static string VerifyInteractionAttestation(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_interaction_attestation(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_node_standing</c> over the C ABI.</summary>
    public static string NodeStanding(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_node_standing(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_expected_range_m</c> over the C ABI.</summary>
    public static string ExpectedRangeM(string paramsJson)
        => Take(vouch_robotics_expected_range_m(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_radial_velocity_mps</c> over the C ABI.</summary>
    public static string RadialVelocityMps(string paramsJson)
        => Take(vouch_robotics_radial_velocity_mps(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_expected_doppler_hz</c> over the C ABI.</summary>
    public static string ExpectedDopplerHz(string paramsJson)
        => Take(vouch_robotics_expected_doppler_hz(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_check_presence</c> over the C ABI.</summary>
    public static string CheckPresence(string paramsJson)
        => Take(vouch_robotics_check_presence(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_presence_attestation</c> over the C ABI.</summary>
    public static string VerifyPresenceAttestation(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_presence_attestation(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_provenance_attestation_id</c> over the C ABI.</summary>
    public static string ProvenanceAttestationId(string paramsJson)
        => Take(vouch_robotics_provenance_attestation_id(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_provenance_chain</c> over the C ABI.</summary>
    public static string VerifyProvenanceChain(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_provenance_chain(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_distress_attestation</c> over the C ABI.</summary>
    public static string VerifyDistressAttestation(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_distress_attestation(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_is_quarantined</c> over the C ABI.</summary>
    public static string IsQuarantined(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_is_quarantined(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_trust_state_update</c> over the C ABI.</summary>
    public static string VerifyTrustStateUpdate(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_trust_state_update(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_accept_trust_state_update</c> over the C ABI.</summary>
    public static string AcceptTrustStateUpdate(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_accept_trust_state_update(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_verify_key_continuity</c> over the C ABI.</summary>
    public static string VerifyKeyContinuity(string paramsJson, string? postQuantumJson = null)
        => Take(vouch_robotics_verify_key_continuity(paramsJson, postQuantumJson, out var err), err);

    /// <summary>Core <c>robotics_preserves_or_narrows</c> over the C ABI.</summary>
    public static string PreservesOrNarrows(string paramsJson)
        => Take(vouch_robotics_preserves_or_narrows(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_robot_identity_chain</c> over the C ABI.</summary>
    public static string VerifyRobotIdentityChain(string paramsJson)
        => Take(vouch_robotics_verify_robot_identity_chain(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_verify_chain_against_head</c> over the C ABI.</summary>
    public static string VerifyChainAgainstHead(string paramsJson)
        => Take(vouch_robotics_verify_chain_against_head(paramsJson, out var err), err);

    /// <summary>Core <c>robotics_validate_safety_summary</c> over the C ABI.</summary>
    public static string ValidateSafetySummary(string paramsJson)
        => Take(vouch_robotics_validate_safety_summary(paramsJson, out var err), err);

    // A JSON object from the caller, read by the core's own JSON reader before it
    // goes into a request: exactly one object, no key named twice, no zero byte.
    // So one part can never close the request early and add members of its own.
    private static string ObjectPart(string text, string name)
    {
        if (text is null) throw new VouchException($"{name} is required");
        if (text.IndexOf('\0') >= 0) throw new VouchException($"{name} must not hold a zero byte");
        try
        {
            Take(vouch_check_json_no_duplicates(text, out var err), err);
        }
        catch (VouchException e)
        {
            throw new VouchException($"{name} is not valid JSON: {e.Message}");
        }
        string start = text.TrimStart(' ', '\t', '\r', '\n');
        if (start.Length == 0 || start[0] != '{') throw new VouchException($"{name} must be a JSON object");
        return text;
    }

    // A JSON string holding value.
    private static string StringPart(string value) => JsonSerializer.Serialize(value);

    /// <summary>Check a physical action against a physical scope object you verified yourself. This checks NO signature: at a trust boundary use <see cref="CheckSignedPhysicalAction"/>, which verifies the scope credential first. scopeJson is the physicalScope object (maxForceN, maxSpeedMps, maxSpeedNearHumansMps, allowedZones, shiftWindows). actionJson may hold forceN, speedMps, nearHumans, zone and timeHm. Leaving nearHumans out counts as a person near; send false to say no one is near. Returns JSON {ok, reasons}.</summary>
    public static string CheckPhysicalAction(string scopeJson, string actionJson)
        => Call("check_physical_action_scope",
            "{\"scope\":" + ObjectPart(scopeJson, "scopeJson") + ",\"action\":" + ObjectPart(actionJson, "actionJson") + "}");

    /// <summary>
    /// Is the robot credential's status bit set in this status list (for example, revoked)?
    /// The list's own signature is always checked: publicKeysJson maps the list issuer's DID
    /// to its Ed25519 key in base64url, as {"did:web:fleet.example.com": "..."}. The list must
    /// be one the credential names and come from the credential's issuer. Any of these that
    /// fails, and a signature that does not verify, throws <see cref="VouchException"/>. False
    /// means the bit is clear, or the credential has no entry for that purpose. nowIso is the
    /// moment to check the list's proof at (RFC 3339 UTC), or null for the host clock.
    /// postQuantumJson is the post-quantum rule for the list's proofs (null keeps the default rule).
    /// <see cref="CheckStatus"/> reads the bit alone and checks no signature.
    /// </summary>
    public static bool CheckRobotCredentialStatus(string credentialJson, string statusListCredentialJson, string publicKeysJson, string statusPurpose = "revocation", string? nowIso = null, string? postQuantumJson = null)
    {
        if (string.IsNullOrEmpty(statusPurpose)) throw new VouchException("statusPurpose must not be empty");
        string paramsJson = "{\"credential\":" + ObjectPart(credentialJson, "credentialJson")
            + ",\"statusList\":" + ObjectPart(statusListCredentialJson, "statusListCredentialJson")
            + ",\"publicKeys\":" + ObjectPart(publicKeysJson, "publicKeysJson")
            + ",\"statusPurpose\":" + StringPart(statusPurpose)
            + (string.IsNullOrEmpty(nowIso) ? "" : ",\"now\":" + StringPart(nowIso))
            + "}";
        string answer = CheckCredentialStatusSigned(paramsJson, postQuantumJson);
        if (answer == "{\"result\":true}") return true;
        if (answer == "{\"result\":false}") return false;
        throw new VouchException("the core gave an answer that is not a status result");
    }

    /// <summary>The robot signs who owns it now and which sale it follows (a RobotCustodyHead). The robot signs one when it accepts a sale, and again when a verifier asks: pass the verifier's challenge so the answer cannot be replayed. params: {robotDid, owner, headTransferId?, challenge?, attestedAt?}; attestedAt is the host clock when left out. Returns the signed credential JSON.</summary>
    public static string BuildOwnershipHead(string robotSeedB64, string paramsJson)
    {
        string paramsPart = ObjectPart(paramsJson, "paramsJson");
        // A base64 seed needs no escaping; anything else is refused before it is
        // copied into the request.
        if (robotSeedB64 is null || !IsBase64Text(robotSeedB64))
            throw new VouchException("robotSeedB64 must be standard base64");
        return Call("build_custody_head", "{\"robotSeed\":\"" + robotSeedB64 + "\",\"params\":" + paramsPart + "}");
    }

    private static bool IsBase64Text(string s)
    {
        foreach (char c in s)
        {
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
            if (!ok) return false;
        }
        return true;
    }

}
