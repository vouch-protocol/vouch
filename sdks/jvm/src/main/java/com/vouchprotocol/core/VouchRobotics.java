package com.vouchprotocol.core;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;

/**
 * Robotics helpers for the Vouch Protocol core.
 *
 * A thin JNA layer over the canonical Rust core's robotics C ABI (the
 * cbindgen-generated {@code vouch_core.h}), matching {@link Vouch}. It mints and
 * verifies robot identity credentials, checks physical actions against a
 * capability scope, verifies scannable robot passports, evaluates regulatory
 * conformance, and signs and verifies post-quantum robot credentials. As with
 * {@link Vouch}, binary values (keys, seeds) are base64 strings and credentials,
 * scopes, actions, and reports are JSON strings; the JVM operates on exactly the
 * same bytes as every other Vouch Protocol SDK.
 *
 * <p>Robot credentials carry two proofs by default: the Ed25519 proof and an
 * ML-DSA-44 proof beside it. A builder's {@code paramsJson} gives the signer's
 * {@code mldsaSecretKey} and {@code mldsaPublicKey} (standard base64), or
 * {@code "postQuantum": false} to sign with the Ed25519 key alone; with neither
 * it refuses. Every check that reads a signature has a form with a last
 * {@code postQuantumJson} argument: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
 * "requirePostQuantum": bool}}. {@code null} (and the form without it) keeps the
 * default rule, which requires the ML-DSA proof: pin the issuer's ML-DSA key in
 * {@code mldsaKeys}, or set {@code requirePostQuantum} false to accept the
 * Ed25519 proof alone.
 */
public final class VouchRobotics {

    /** Direct mapping of the robotics C ABI. Functions return a heap C string (freed here). */
    interface Lib extends Library {
        Pointer vouch_robotics_mint_identity(String robotSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_identity(String credentialJson, String publicB64, String issuerDid, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_scope(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_check_action(String scopeCredentialJson, String actionJson, String publicB64, String issuerDid, String robotDid, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_passport(String uri, String publicB64, String nowIso, String issuerDid, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_check_conformance(String credentialsJson, String profileId, PointerByReference err);
        Pointer vouch_robotics_build_conformance_attestation(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_conformance_attestation(String credentialJson, String publicB64, String issuerDid, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_sign_pq(String credentialJson, String ed25519SeedB64, String mldsaSecretB64, String mldsaPublicB64, String createdIso, PointerByReference err);
        Pointer vouch_robotics_verify_robot_credential(String credentialJson, String ed25519PublicB64, String mldsaPublicB64, String issuerDid, String nowIso, int requirePostQuantum, PointerByReference err);
        Pointer vouch_robotics_authorize_access(String paramsJson, String operatorPublicB64, String robotPublicB64, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_fused_attestation(String credentialJson, String publicB64, String fusedOutputMb, String issuerDid, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_wear_attestation(String credentialJson, String publicB64, String issuerDid, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_attenuate_for_wear(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_consent_evidence(String paramsJson, String robotPublicB64, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_continuity_chain(String paramsJson, String agentPublicB64, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_handoff_chain(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_blackbox_head(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_blackbox_head(String paramsJson, String publicB64, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_perception_segment(String paramsJson, String publicB64, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_release(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_lease_chain(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_odd_credential(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_odd_credential(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_check_in_domain(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_odd_conformance(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_odd_conformance(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_human_handover(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_human_handover(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_handover_ack(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_handover_ack(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_validity_root(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_validity_witness(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_validity_witness(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_evaluate_snapshot_freshness(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_check_credential_status_signed(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_passport_summary(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_swarm_membership(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_swarm_membership(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_collective_action(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_collective_action(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_control_handoff(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_control_handoff(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_control_chain(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_controller_at(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_check_control_continuity(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_safety_evidence(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_safety_evidence(String credentialJson, String robotPublicB64, String entriesJson, String issuerDid, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_config_hash(String configJson, PointerByReference err);
        Pointer vouch_robotics_build_provenance(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_provenance(String attestationJson, String publicKeyB64, String configJson, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_attenuates(String parentJson, String childJson, PointerByReference err);
        Pointer vouch_robotics_build_hello(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_accept(String signerSeedB64, String helloJson, String helloPublicKeyB64, String policyJson, String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_accept(String acceptJson, String acceptPublicKeyB64, String helloJson, String expectedNonce, String policyJson, String responderDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_confirm(String signerSeedB64, String fromDid, String sessionJson, String created, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_confirm(String confirmJson, String confirmPublicKeyB64, String acceptJson, String initiatorDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_genesis_prev_hash(PointerByReference err);
        Pointer vouch_robotics_blackbox_append(String keyB64, long seq, String event, String payloadJson, String timestamp, String prevHash, PointerByReference err);
        Pointer vouch_robotics_blackbox_open(String entryJson, String keyB64, PointerByReference err);
        Pointer vouch_robotics_verify_chain(String entriesJson, String genesisPrevHash, PointerByReference err);
        Pointer vouch_robotics_build_killswitch(String authoritySeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_killswitch(String credentialJson, String publicKeyB64, String trustedAuthoritiesJson, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_passport(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_encode_passport(String passportJson, PointerByReference err);
        Pointer vouch_robotics_decode_passport(String uri, PointerByReference err);
        Pointer vouch_robotics_motion_digest(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_validate_motion_digest(String digestJson, PointerByReference err);
        Pointer vouch_robotics_build_heartbeat(String robotSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_heartbeat(String credentialJson, String robotPublicKeyB64, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_is_live(String credentialJson, String nowIso, long intervalSeconds, boolean hasIntervalSeconds, long graceIntervals, PointerByReference err);
        Pointer vouch_robotics_build_status_entry(String statusListCredential, long statusListIndex, String statusPurpose, String entryId, PointerByReference err);
        Pointer vouch_robotics_attach_status(String credentialJson, String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_check_status(String credentialJson, String statusListCredentialJson, String statusPurpose, PointerByReference err);
        Pointer vouch_robotics_safety_append(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_safety_log(String entriesJson, String genesisPrevHash, PointerByReference err);
        Pointer vouch_robotics_summarize_safety(String entriesJson, String head, PointerByReference err);
        Pointer vouch_robotics_build_safety_record(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_safety_record(String credentialJson, String publicKeyB64, String entriesJson, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_hash_frame(String frameB64, PointerByReference err);
        Pointer vouch_robotics_perception_record(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_perception_log(String entriesJson, String genesisPrevHash, PointerByReference err);
        Pointer vouch_robotics_build_perception(String robotSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_perception(String credentialJson, String publicKeyB64, String frameMb, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_lease(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_lease(String credentialJson, String publicKeyB64, String nowIso, String parentScopeJson, String issuerDid, String expectedRobot, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_lease_permits(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_action_approval(String approverSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_action_authorization(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_ownership_transfer(String currentOwnerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_ownership_transfer(String credentialJson, String publicKeyB64, String issuerDid, String robotDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_custody_chain(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_key_rotation(String oldKeySeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_key_rotation(String credentialJson, String oldPublicKeyB64, String robotDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_key_history(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_decommission(String signerSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_decommission(String credentialJson, String publicKeyB64, String trustedAuthoritiesJson, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_report_digest(String reportJson, PointerByReference err);
        Pointer vouch_robotics_is_pq(String credentialJson, PointerByReference err);
        Pointer vouch_robotics_verify_pq(String credentialJson, String ed25519PublicB64, String mldsaPublicB64, PointerByReference err);
        Pointer vouch_robotics_migrate_to_pq(String credentialJson, String ed25519SeedB64, String mldsaSecretB64, String mldsaPublicB64, String created, PointerByReference err);
        Pointer vouch_robotics_build_embodiment(String agentSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_embodiment(String credentialJson, String agentPublicKeyB64, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_check_no_fork(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_call(String name, String requestJson, PointerByReference err);
        Pointer vouch_robotics_call_limited(String name, String requestJson, long maxInputBytes, long maxItems, PointerByReference err);
        Pointer vouch_robotics_build_handoff(String receiverSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_handoff(String credentialJson, String receiverPublicKeyB64, String issuerDid, String nowIso, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_holder_at(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_locate_condition_change(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_access_grant(String operatorSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_access_grant(String credentialJson, String operatorPublicKeyB64, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_access_request(String robotSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_attenuates_grant(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_fusion_inputs_digest(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_hash_fused_output(String outputB64, PointerByReference err);
        Pointer vouch_robotics_build_fused_attestation(String robotSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_fusion_inputs(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_wear_attestation(String robotSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_wear_chain(String paramsJson, String publicKeyB64, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_hash_capture(String captureB64, PointerByReference err);
        Pointer vouch_robotics_build_consent_token(String bystanderSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_consent_token(String paramsJson, String bystanderPublicKeyB64, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_consent_evidence(String robotSeedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_passport_json(String passportJson, String publicKeyB64, String nowIso, String issuerDid, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_build_revocation_accumulator_root(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_conditional_revocation(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_revocation_renewal(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_bind_credential_to_bundle(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_custody_transfer(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_time_quality_attestation(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_autonomy_schedule(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_integrity_risk_attestation(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_freshness_token(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_geoscoped_grant(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_range_observation(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_proof_of_location(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_beam_presence(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_perception_claim(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_interaction_attestation(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_presence_attestation(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_distress_attestation(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_trust_state_update(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_key_continuity_predelegation(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_continuity_approval(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_robot_identity(String seedB64, String paramsJson, PointerByReference err);
        Pointer vouch_robotics_sparse_merkle_root(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_build_non_revocation_proof(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_non_revocation_proof(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_conditional_revocation(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_conditional_revocation_active(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_non_revocation(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_bundle_trust(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_custody_transfer(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_custody_chain_ok(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_time_quality_attestation(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_time_quality_permits(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_schedule_problem(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_autonomy_schedule(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_select_envelope(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_autonomy_permits(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_integrity_attestation_hash(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_integrity_risk_attestation(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_integrity_chain(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_integrity_authority_level(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_freshness_token(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_epoch_gap_budget(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_epoch_acceptable(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_nonce_acceptable(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_decay_weight(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_decay_permits(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_region_contains(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_region_attenuates(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_geoscoped_grant(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_geoscope_permits(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_range_observation(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_count_consistent(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_location_confirmed(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_kinematically_reachable(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_within_beam(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_beam_presence(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_propagate_two_body(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_reachable_two_body(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_perception_claim(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_cross_check_perception(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_interaction_attestation(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_node_standing(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_expected_range_m(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_radial_velocity_mps(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_expected_doppler_hz(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_check_presence(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_presence_attestation(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_provenance_attestation_id(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_provenance_chain(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_distress_attestation(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_is_quarantined(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_trust_state_update(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_accept_trust_state_update(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_verify_key_continuity(String paramsJson, String postQuantumJson, PointerByReference err);
        Pointer vouch_robotics_preserves_or_narrows(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_robot_identity_chain(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_verify_chain_against_head(String paramsJson, PointerByReference err);
        Pointer vouch_robotics_validate_safety_summary(String paramsJson, PointerByReference err);
        Pointer vouch_check_json_no_duplicates(String text, PointerByReference err);
        void vouch_string_free(Pointer s);
    }

    private static final Lib LIB = NativeText.load(Lib.class);

    private VouchRobotics() {}

    private static String take(Pointer result, PointerByReference err) {
        if (result == null) {
            Pointer e = err.getValue();
            String msg = (e == null) ? "unknown error" : NativeText.read(e);
            if (e != null) LIB.vouch_string_free(e);
            throw new Vouch.VouchException(msg);
        }
        String s = NativeText.read(result);
        LIB.vouch_string_free(result);
        return s;
    }

    private static boolean asBool(String s) { return "true".equals(s); }

    /** Mint a RobotIdentityCredential (make/model/serial + hardware root); returns the signed credential JSON. The robot signs its own identity credential. */
    public static String mintRobotIdentity(String robotSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_mint_identity(robotSeedB64, paramsJson, err), err);
    }

    /**
     * Verify a RobotIdentityCredential at the host clock. The public key is trusted
     * for {@code issuerDid} ({@code null} only for a did:key robot). Returns the
     * credentialSubject JSON or {@code "null"}.
     */
    public static String verifyRobotIdentity(String credentialJson, String publicB64, String issuerDid) {
        return verifyRobotIdentity(credentialJson, publicB64, issuerDid, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyRobotIdentity(String credentialJson, String publicB64, String issuerDid, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_identity(credentialJson, publicB64, issuerDid, postQuantumJson, err), err);
    }

    /** Build a signed PhysicalCapabilityScope credential. Returns the credential JSON. */
    public static String buildPhysicalScopeCredential(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_scope(signerSeedB64, paramsJson, err), err);
    }

    /**
     * Check a physical action against a SIGNED physical capability scope credential,
     * verified first (bound to its issuer: {@code publicB64} trusted for {@code
     * issuerDid}; for {@code robotDid} when not {@code null}). Returns JSON {ok, reasons}.
     */
    public static String checkSignedPhysicalAction(String scopeCredentialJson, String actionJson, String publicB64,
            String issuerDid, String robotDid) {
        return checkSignedPhysicalAction(scopeCredentialJson, actionJson, publicB64, issuerDid, robotDid, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String checkSignedPhysicalAction(String scopeCredentialJson, String actionJson, String publicB64,
            String issuerDid, String robotDid, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_check_action(scopeCredentialJson, actionJson, publicB64, issuerDid, robotDid, postQuantumJson, err), err);
    }

    /**
     * Verify a scannable robot passport URI at {@code nowIso}. The public key is
     * trusted for {@code issuerDid} ({@code null} only for a did:key issuer).
     */
    public static String verifyPassport(String uri, String publicB64, String nowIso, String issuerDid) {
        return verifyPassport(uri, publicB64, nowIso, issuerDid, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyPassport(String uri, String publicB64, String nowIso, String issuerDid, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_passport(uri, publicB64, nowIso, issuerDid, postQuantumJson, err), err);
    }

    /** Check a set of robot credentials (a JSON array) against a named regulatory profile. Returns the report JSON. */
    public static String checkConformance(String credentialsJson, String profileId) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_check_conformance(credentialsJson, profileId, err), err);
    }

    /** Sign a point-in-time conformance attestation over a report. Returns the signed credential JSON. */
    public static String buildConformanceAttestation(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_conformance_attestation(signerSeedB64, paramsJson, err), err);
    }

    /** Verify a conformance attestation and its bound report digest. Returns the credentialSubject JSON. */
    public static String verifyConformanceAttestation(String credentialJson, String publicB64, String issuerDid) {
        return verifyConformanceAttestation(credentialJson, publicB64, issuerDid, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyConformanceAttestation(String credentialJson, String publicB64, String issuerDid, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_conformance_attestation(credentialJson, publicB64, issuerDid, postQuantumJson, err), err);
    }

    /** Attach a hybrid post-quantum proof (Ed25519 + ML-DSA-44) to a robot credential. Returns the re-signed credential JSON. */
    public static String signRobotPostQuantum(String credentialJson, String ed25519SeedB64, String mldsaSecretB64,
            String mldsaPublicB64, String createdIso) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_sign_pq(credentialJson, ed25519SeedB64, mldsaSecretB64, mldsaPublicB64, createdIso, err), err);
    }

    /**
     * Verify a robot credential with its Ed25519 key only. Since 5.0 the
     * post-quantum proof is required, so this refuses every credential: pass the
     * ML-DSA key, or {@code requirePostQuantum} false, with the longer overloads.
     */
    public static boolean verifyRobotCredential(String credentialJson, String ed25519PublicB64, String issuerDid) {
        return verifyRobotCredential(credentialJson, ed25519PublicB64, null, issuerDid);
    }

    /**
     * Verify a robot credential carrying a hybrid proof set, with the issuer's
     * ML-DSA public key (base64). A classical credential is refused unless
     * {@code requirePostQuantum} is false (the longest overload).
     */
    public static boolean verifyRobotCredential(String credentialJson, String ed25519PublicB64, String mldsaPublicB64,
            String issuerDid) {
        return verifyRobotCredential(credentialJson, ed25519PublicB64, mldsaPublicB64, issuerDid, null);
    }

    /** As {@link #verifyRobotCredential(String, String, String, String)}, checked at {@code nowIso} (RFC 3339 UTC), or the host clock when null. */
    public static boolean verifyRobotCredential(String credentialJson, String ed25519PublicB64, String mldsaPublicB64,
            String issuerDid, String nowIso) {
        return verifyRobotCredential(credentialJson, ed25519PublicB64, mldsaPublicB64, issuerDid, nowIso, true);
    }

    /**
     * As {@link #verifyRobotCredential(String, String, String, String, String)}. A classical
     * (Ed25519-only) credential is refused unless {@code requirePostQuantum} is false and no
     * ML-DSA key is given.
     */
    public static boolean verifyRobotCredential(String credentialJson, String ed25519PublicB64, String mldsaPublicB64,
            String issuerDid, String nowIso, boolean requirePostQuantum) {
        PointerByReference err = new PointerByReference();
        return asBool(take(LIB.vouch_robotics_verify_robot_credential(credentialJson, ed25519PublicB64, mldsaPublicB64, issuerDid, nowIso, requirePostQuantum ? 1 : 0, err), err));
    }

    /**
     * Authorize an infrastructure access request offline against an operator grant.
     * {@code paramsJson} carries {@code {grant, request, operatorDid?, robotDid?, seenNonces?, now?}}. Pass the operator
     * and robot public keys (base64). Returns the authorize result JSON {@code {ok,
     * reasons}}.
     */
    public static String authorizeAccess(String paramsJson, String operatorPublicB64, String robotPublicB64) {
        return authorizeAccess(paramsJson, operatorPublicB64, robotPublicB64, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String authorizeAccess(String paramsJson, String operatorPublicB64, String robotPublicB64, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_authorize_access(paramsJson, operatorPublicB64, robotPublicB64, postQuantumJson, err), err);
    }

    /**
     * Verify a fused-sensor provenance attestation without reproducing the fused
     * output hash, under the default rule: both proofs, Ed25519 and ML-DSA. To
     * pass a post-quantum rule here, call
     * {@code verifyFusedAttestation(credentialJson, publicB64, null, issuerDid, postQuantumJson)}:
     * a four-argument rule form would have the same signature as the form that
     * takes the fused output.
     */
    public static String verifyFusedAttestation(String credentialJson, String publicB64, String issuerDid) {
        return verifyFusedAttestation(credentialJson, publicB64, null, issuerDid);
    }

    /**
     * Verify a fused-sensor provenance attestation. Pass the robot public key
     * (base64) and, optionally, the raw fused output as multibase (or {@code null})
     * to reproduce its hash. Returns the credentialSubject JSON or {@code "null"}.
     */
    public static String verifyFusedAttestation(String credentialJson, String publicB64, String fusedOutputMb,
            String issuerDid) {
        return verifyFusedAttestation(credentialJson, publicB64, fusedOutputMb, issuerDid, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyFusedAttestation(String credentialJson, String publicB64, String fusedOutputMb,
            String issuerDid, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_fused_attestation(credentialJson, publicB64, fusedOutputMb, issuerDid, postQuantumJson, err), err);
    }

    /**
     * Verify a robot wear attestation. Pass the robot public key (base64) and the
     * robot DID it is trusted for. Returns the credentialSubject JSON or {@code "null"}.
     */
    public static String verifyWearAttestation(String credentialJson, String publicB64, String issuerDid) {
        return verifyWearAttestation(credentialJson, publicB64, issuerDid, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyWearAttestation(String credentialJson, String publicB64, String issuerDid, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_wear_attestation(credentialJson, publicB64, issuerDid, postQuantumJson, err), err);
    }

    /**
     * Derive a physical capability scope narrowed for a wear level. {@code
     * paramsJson} carries {@code {scope, wearLevel}}. Returns the narrowed scope JSON.
     */
    public static String attenuateForWear(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_attenuate_for_wear(paramsJson, err), err);
    }

    /**
     * Verify bystander-consent evidence. {@code paramsJson} carries {@code {evidence,
     * captureMb?, consentTokens?, bystanderKeys?, now?}}. Pass the robot public key
     * (base64). Returns the credentialSubject JSON or {@code "null"}.
     */
    public static String verifyConsentEvidence(String paramsJson, String robotPublicB64) {
        return verifyConsentEvidence(paramsJson, robotPublicB64, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyConsentEvidence(String paramsJson, String robotPublicB64, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_consent_evidence(paramsJson, robotPublicB64, postQuantumJson, err), err);
    }

    /**
     * Verify a cross-embodiment continuity chain. {@code paramsJson} carries {@code
     * {embodiments, originBody?}}. Pass the agent public key (base64). Returns the
     * result JSON {@code {ok, currentBody}}.
     */
    public static String verifyContinuityChain(String paramsJson, String agentPublicB64) {
        return verifyContinuityChain(paramsJson, agentPublicB64, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyContinuityChain(String paramsJson, String agentPublicB64, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_continuity_chain(paramsJson, agentPublicB64, postQuantumJson, err), err);
    }

    /**
     * Verify a physical custody handoff chain. {@code paramsJson} carries {@code
     * {handoffs, publicKeys, originActor?}} where each {@code publicKeys} value is the
     * receiver's Ed25519 public key as a base64url-no-pad string. Returns the result
     * JSON {@code {ok, currentHolder}}.
     */
    public static String verifyHandoffChain(String paramsJson) {
        return verifyHandoffChain(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyHandoffChain(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_handoff_chain(paramsJson, postQuantumJson, err), err);
    }

    // Parity: ODD, handover, validity witness, snapshot freshness, signed status.

    /** Sign a black-box head. params: &#123;robotDid, logHead, entryCount, validFrom, validUntil?&#125;. Returns the signed credential JSON. */
    public static String buildBlackboxHead(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_blackbox_head(seedB64, paramsJson, err), err);
    }

    /** Verify a black-box log against the robot's signed head. params: &#123;head, entries, genesisPrevHash?&#125;. Pass the robot public key (base64) and its DID (null only for a did:key robot). Returns &#123;ok, reason&#125;. */
    public static String verifyBlackboxHead(String paramsJson, String publicB64, String issuerDid) {
        return verifyBlackboxHead(paramsJson, publicB64, issuerDid, null);
    }

    /** As {@link #verifyBlackboxHead(String, String, String)}, checked at {@code nowIso} (RFC 3339 UTC), or the host clock when null. */
    public static String verifyBlackboxHead(String paramsJson, String publicB64, String issuerDid, String nowIso) {
        return verifyBlackboxHead(paramsJson, publicB64, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyBlackboxHead(String paramsJson, String publicB64, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_blackbox_head(paramsJson, publicB64, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Verify a perception log segment against its signed attestation. params: &#123;entries, attestation, genesisPrevHash?&#125;. Returns &#123;ok, reason&#125;. */
    public static String verifyPerceptionSegment(String paramsJson, String publicB64, String issuerDid) {
        return verifyPerceptionSegment(paramsJson, publicB64, issuerDid, null);
    }

    /** As {@link #verifyPerceptionSegment(String, String, String)}, checked at {@code nowIso} (RFC 3339 UTC), or the host clock when null. */
    public static String verifyPerceptionSegment(String paramsJson, String publicB64, String issuerDid, String nowIso) {
        return verifyPerceptionSegment(paramsJson, publicB64, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyPerceptionSegment(String paramsJson, String publicB64, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_perception_segment(paramsJson, publicB64, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Sign a custody release. params: &#123;releaserDid, taskId, toActor, releasedAt&#125;. */
    public static String buildRelease(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_release(seedB64, paramsJson, err), err);
    }

    /** Verify a lease chain root to leaf. params: &#123;leases, publicKeys, expectedRobot, rootIssuers, now?&#125;. Returns &#123;ok, leaf&#125;. */
    public static String verifyLeaseChain(String paramsJson) {
        return verifyLeaseChain(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyLeaseChain(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_lease_chain(paramsJson, postQuantumJson, err), err);
    }

    /** Sign an OperatingDomainCredential. params: &#123;operatorDid, robotDid, domain, validFrom, validUntil?&#125;. */
    public static String buildOddCredential(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_odd_credential(seedB64, paramsJson, err), err);
    }

    /** Verify an OperatingDomainCredential. params: &#123;credential, publicKeys, robotDid?, trustedOperators?, now?&#125;. Returns &#123;ok, domain&#125;. */
    public static String verifyOddCredential(String paramsJson) {
        return verifyOddCredential(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyOddCredential(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_odd_credential(paramsJson, postQuantumJson, err), err);
    }

    /** Check observed operating parameters against a domain. params: &#123;domain, observed&#125;. Returns &#123;ok, reasons&#125;. */
    public static String checkInDomain(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_check_in_domain(paramsJson, err), err);
    }

    /** Sign an ODDConformanceAttestation. params: &#123;robotDid, domain, observed, intervalIndex, validFrom, validUntil?&#125;. */
    public static String buildOddConformance(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_odd_conformance(seedB64, paramsJson, err), err);
    }

    /** Verify an ODDConformanceAttestation against the certified domain. params: &#123;credential, publicKeys, domain, now?&#125;. Returns &#123;ok, subject&#125;. */
    public static String verifyOddConformance(String paramsJson) {
        return verifyOddConformance(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyOddConformance(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_odd_conformance(paramsJson, postQuantumJson, err), err);
    }

    /** Sign a HumanHandoverCredential. params: &#123;robotDid, recipient, objectId, forceN, speedMps, scope?, validFrom, validUntil?&#125;. */
    public static String buildHumanHandover(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_human_handover(seedB64, paramsJson, err), err);
    }

    /** Verify a HumanHandoverCredential. params: &#123;credential, publicKeys, scope?, now?&#125;. Returns &#123;ok, subject&#125;. */
    public static String verifyHumanHandover(String paramsJson) {
        return verifyHumanHandover(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyHumanHandover(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_human_handover(paramsJson, postQuantumJson, err), err);
    }

    /** Sign a HandoverAcknowledgement. params: &#123;recipientDid, handover, validFrom&#125;. */
    public static String buildHandoverAck(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_handover_ack(seedB64, paramsJson, err), err);
    }

    /** Verify a HandoverAcknowledgement. params: &#123;credential, publicKeys, handover, now?&#125;. Returns &#123;ok, subject&#125;. */
    public static String verifyHandoverAck(String paramsJson) {
        return verifyHandoverAck(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyHandoverAck(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_handover_ack(paramsJson, postQuantumJson, err), err);
    }

    /** Sign a PAD-120 valid-set root. params: &#123;authorityDid, validIds, epoch, created&#125;. */
    public static String buildValidityRoot(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_validity_root(seedB64, paramsJson, err), err);
    }

    /** Build a validity witness. params: &#123;validIds, credentialId&#125;. */
    public static String buildValidityWitness(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_validity_witness(paramsJson, err), err);
    }

    /** Verify a validity witness. params: &#123;witness, signedRoot, publicKeys, credentialId, verifierEpoch, tier?, maxEpochGap?, seenEpoch?, now?&#125;. Returns &#123;ok, epoch&#125;. */
    public static String verifyValidityWitness(String paramsJson) {
        return verifyValidityWitness(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyValidityWitness(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_validity_witness(paramsJson, postQuantumJson, err), err);
    }

    /** The verified bounded-staleness gate. params: &#123;tier, credentialStatus?, snapshot?, credentialIssuer, publicKeys, now?, budgetSeconds?, clockSkewSeconds?&#125;. Returns the verdict. */
    public static String evaluateSnapshotFreshness(String paramsJson) {
        return evaluateSnapshotFreshness(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String evaluateSnapshotFreshness(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_evaluate_snapshot_freshness(paramsJson, postQuantumJson, err), err);
    }

    /**
     * Check a robot credential's status bit in a list. params: &#123;credential, statusList, statusPurpose?, publicKeys?, now?&#125;.
     * Returns &#123;result&#125;; a wrong list, issuer or signature is an error. The list's signature is checked only when
     * publicKeys is given; {@link #checkRobotCredentialStatus(String, String, String)} always checks it.
     */
    static String checkCredentialStatusSigned(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_check_credential_status_signed(paramsJson, postQuantumJson, err), err);
    }

    /** Verify a passport and return its summary with the verified issuer. params: &#123;passport (object or URI), publicKeys, trustedIssuers?, now?&#125;. Returns &#123;ok, summary&#125;. */
    public static String verifyPassportSummary(String paramsJson) {
        return verifyPassportSummary(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyPassportSummary(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_passport_summary(paramsJson, postQuantumJson, err), err);
    }

    // Swarm and teleoperation.

    /** Sign a SwarmMembershipCredential. params: &#123;coordinatorDid, swarmId, robotDid, role?, validFrom, validUntil?&#125;. */
    public static String buildSwarmMembership(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_swarm_membership(seedB64, paramsJson, err), err);
    }

    /** Verify a SwarmMembershipCredential. params: &#123;credential, publicKeys, swarmId?, coordinatorDid?, now?&#125;. Returns &#123;ok, subject&#125;. */
    public static String verifySwarmMembership(String paramsJson) {
        return verifySwarmMembership(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifySwarmMembership(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_swarm_membership(paramsJson, postQuantumJson, err), err);
    }

    /** Sign a CollectiveActionAttestation. params: &#123;coordinatorDid, swarmId, action, participants, validFrom, validUntil?&#125;. */
    public static String buildCollectiveAction(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_collective_action(seedB64, paramsJson, err), err);
    }

    /** Verify a CollectiveActionAttestation. params: &#123;credential, publicKeys, memberships?, now?&#125;. Returns &#123;ok, unverified&#125;. */
    public static String verifyCollectiveAction(String paramsJson) {
        return verifyCollectiveAction(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyCollectiveAction(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_collective_action(paramsJson, postQuantumJson, err), err);
    }

    /** Sign a ControlHandoffCredential. params: &#123;robotDid, fromController, toController, mode, validFrom, validUntil?, prevHandoffId?, credentialId&#125;. */
    public static String buildControlHandoff(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_control_handoff(seedB64, paramsJson, err), err);
    }

    /** Verify a ControlHandoffCredential. params: &#123;credential, publicKeys, robotDid?, now?&#125;. Returns &#123;ok, subject&#125;. */
    public static String verifyControlHandoff(String paramsJson) {
        return verifyControlHandoff(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyControlHandoff(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_control_handoff(paramsJson, postQuantumJson, err), err);
    }

    /** Verify a control handoff chain. params: &#123;handoffs, publicKeys, robotDid, originController?, now?&#125;. Returns &#123;ok, currentController&#125;. */
    public static String verifyControlChain(String paramsJson) {
        return verifyControlChain(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyControlChain(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_control_chain(paramsJson, postQuantumJson, err), err);
    }

    /** The controller in charge at a time. params: &#123;handoffs, at&#125;. Returns &#123;controller&#125;. */
    public static String controllerAt(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_controller_at(paramsJson, err), err);
    }

    /** Check the control timeline is continuous. params: &#123;handoffs&#125;. Returns &#123;ok, gaps, overlaps&#125;. */
    public static String checkControlContinuity(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_check_control_continuity(paramsJson, err), err);
    }

    /** Core {@code robotics_build_safety_evidence} over the C ABI. */
    public static String buildSafetyEvidence(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_safety_evidence(signerSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_safety_evidence} over the C ABI. Pass null for issuerDid when absent. */
    public static String verifySafetyEvidence(String credentialJson, String robotPublicB64, String entriesJson, String issuerDid) {
        return verifySafetyEvidence(credentialJson, robotPublicB64, entriesJson, issuerDid, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifySafetyEvidence(String credentialJson, String robotPublicB64, String entriesJson, String issuerDid, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_safety_evidence(credentialJson, robotPublicB64, entriesJson, issuerDid, postQuantumJson, err), err);
    }

    /** Core {@code robotics_config_hash} over the C ABI. */
    public static String configHash(String configJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_config_hash(configJson, err), err);
    }

    /** Core {@code robotics_build_provenance} over the C ABI. */
    public static String buildProvenanceAttestation(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_provenance(signerSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_provenance} over the C ABI. Pass null for configJson, issuerDid, nowIso when absent. */
    public static String verifyProvenanceAttestation(String attestationJson, String publicKeyB64, String configJson, String issuerDid, String nowIso) {
        return verifyProvenanceAttestation(attestationJson, publicKeyB64, configJson, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyProvenanceAttestation(String attestationJson, String publicKeyB64, String configJson, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_provenance(attestationJson, publicKeyB64, configJson, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_attenuates} over the C ABI. */
    public static String attenuates(String parentJson, String childJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_attenuates(parentJson, childJson, err), err);
    }

    /** Core {@code robotics_build_hello} over the C ABI. */
    public static String buildHello(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_hello(signerSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_accept} over the C ABI. */
    public static String buildAccept(String signerSeedB64, String helloJson, String helloPublicKeyB64, String policyJson, String paramsJson) {
        return buildAccept(signerSeedB64, helloJson, helloPublicKeyB64, policyJson, paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String buildAccept(String signerSeedB64, String helloJson, String helloPublicKeyB64, String policyJson, String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_accept(signerSeedB64, helloJson, helloPublicKeyB64, policyJson, paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_accept} over the C ABI. Pass null for expectedNonce, policyJson, responderDid, nowIso when absent. */
    public static String verifyAccept(String acceptJson, String acceptPublicKeyB64, String helloJson, String expectedNonce, String policyJson, String responderDid, String nowIso) {
        return verifyAccept(acceptJson, acceptPublicKeyB64, helloJson, expectedNonce, policyJson, responderDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyAccept(String acceptJson, String acceptPublicKeyB64, String helloJson, String expectedNonce, String policyJson, String responderDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_accept(acceptJson, acceptPublicKeyB64, helloJson, expectedNonce, policyJson, responderDid, nowIso, postQuantumJson, err), err);
    }

    /**
     * Core {@code robotics_build_confirm} over the C ABI. {@code paramsJson} carries only the
     * signer's post-quantum keys: {@code mldsaSecretKey} and {@code mldsaPublicKey} (standard
     * base64), or {@code "postQuantum": false} for the Ed25519 proof alone.
     */
    public static String buildConfirm(String signerSeedB64, String fromDid, String sessionJson, String created,
            String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_confirm(signerSeedB64, fromDid, sessionJson, created, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_confirm} over the C ABI. Pass null for initiatorDid, nowIso when absent. */
    public static String verifyConfirm(String confirmJson, String confirmPublicKeyB64, String acceptJson, String initiatorDid, String nowIso) {
        return verifyConfirm(confirmJson, confirmPublicKeyB64, acceptJson, initiatorDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyConfirm(String confirmJson, String confirmPublicKeyB64, String acceptJson, String initiatorDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_confirm(confirmJson, confirmPublicKeyB64, acceptJson, initiatorDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_genesis_prev_hash} over the C ABI. */
    public static String genesisPrevHash() {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_genesis_prev_hash(err), err);
    }

    /** Core {@code robotics_blackbox_append} over the C ABI. */
    public static String blackboxAppendEntry(String keyB64, long seq, String event, String payloadJson, String timestamp, String prevHash) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_blackbox_append(keyB64, seq, event, payloadJson, timestamp, prevHash, err), err);
    }

    /** Core {@code robotics_blackbox_open} over the C ABI. */
    public static String blackboxOpenEntry(String entryJson, String keyB64) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_blackbox_open(entryJson, keyB64, err), err);
    }

    /** Core {@code robotics_verify_chain} over the C ABI. Pass null for genesisPrevHash when absent. Checks the black-box log's hash chain. */
    public static String verifyBlackboxChain(String entriesJson, String genesisPrevHash) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_chain(entriesJson, genesisPrevHash, err), err);
    }

    /** Core {@code robotics_build_killswitch} over the C ABI. */
    public static String buildKillswitchCredential(String authoritySeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_killswitch(authoritySeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_killswitch} over the C ABI. Pass null for trustedAuthoritiesJson, issuerDid, nowIso when absent. */
    public static String verifyKillswitchCredential(String credentialJson, String publicKeyB64, String trustedAuthoritiesJson, String issuerDid, String nowIso) {
        return verifyKillswitchCredential(credentialJson, publicKeyB64, trustedAuthoritiesJson, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyKillswitchCredential(String credentialJson, String publicKeyB64, String trustedAuthoritiesJson, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_killswitch(credentialJson, publicKeyB64, trustedAuthoritiesJson, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_passport} over the C ABI. */
    public static String buildPassport(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_passport(signerSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_encode_passport} over the C ABI. */
    public static String encodePassport(String passportJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_encode_passport(passportJson, err), err);
    }

    /** Core {@code robotics_decode_passport} over the C ABI. */
    public static String decodePassport(String uri) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_decode_passport(uri, err), err);
    }

    /** Core {@code robotics_motion_digest} over the C ABI. */
    public static String motionDigest(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_motion_digest(paramsJson, err), err);
    }

    /** Core {@code robotics_validate_motion_digest} over the C ABI. */
    public static String validateMotionDigest(String digestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_validate_motion_digest(digestJson, err), err);
    }

    /** Core {@code robotics_build_heartbeat} over the C ABI. */
    public static String buildRobotHeartbeat(String robotSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_heartbeat(robotSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_heartbeat} over the C ABI. Pass null for issuerDid, nowIso when absent. */
    public static String verifyRobotHeartbeat(String credentialJson, String robotPublicKeyB64, String issuerDid, String nowIso) {
        return verifyRobotHeartbeat(credentialJson, robotPublicKeyB64, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyRobotHeartbeat(String credentialJson, String robotPublicKeyB64, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_heartbeat(credentialJson, robotPublicKeyB64, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /**
     * Core {@code robotics_is_live} over the C ABI. A heartbeat is live only when its motion summary
     * says scopeChecked true.
     */
    public static String isLive(String credentialJson, String nowIso, long intervalSeconds, boolean hasIntervalSeconds, long graceIntervals) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_is_live(credentialJson, nowIso, intervalSeconds, hasIntervalSeconds, graceIntervals, err), err);
    }

    /** Core {@code robotics_build_status_entry} over the C ABI. Pass null for entryId when absent. */
    public static String buildStatusListEntry(String statusListCredential, long statusListIndex, String statusPurpose, String entryId) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_status_entry(statusListCredential, statusListIndex, statusPurpose, entryId, err), err);
    }

    /** Core {@code robotics_attach_status} over the C ABI. The credential comes first, then the seed. */
    public static String attachCredentialStatus(String credentialJson, String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_attach_status(credentialJson, signerSeedB64, paramsJson, err), err);
    }

    /**
     * Core {@code robotics_check_status} over the C ABI. It reads the status bit alone and checks NO signature on the
     * list. {@link #checkRobotCredentialStatus(String, String, String)} checks the list's signature too.
     */
    public static String checkStatus(String credentialJson, String statusListCredentialJson, String statusPurpose) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_check_status(credentialJson, statusListCredentialJson, statusPurpose, err), err);
    }

    /** Core {@code robotics_safety_append} over the C ABI. */
    public static String safetyAppendEntry(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_safety_append(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_safety_log} over the C ABI. Pass null for genesisPrevHash when absent. */
    public static String verifySafetyLog(String entriesJson, String genesisPrevHash) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_safety_log(entriesJson, genesisPrevHash, err), err);
    }

    /** Core {@code robotics_summarize_safety} over the C ABI. Pass null for head when absent. */
    public static String summarizeEntries(String entriesJson, String head) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_summarize_safety(entriesJson, head, err), err);
    }

    /** Core {@code robotics_build_safety_record} over the C ABI. */
    public static String buildSafetyRecord(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_safety_record(signerSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_safety_record} over the C ABI. Pass null for entriesJson, issuerDid, nowIso when absent. */
    public static String verifySafetyRecord(String credentialJson, String publicKeyB64, String entriesJson, String issuerDid, String nowIso) {
        return verifySafetyRecord(credentialJson, publicKeyB64, entriesJson, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifySafetyRecord(String credentialJson, String publicKeyB64, String entriesJson, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_safety_record(credentialJson, publicKeyB64, entriesJson, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_hash_frame} over the C ABI. */
    public static String hashFrame(String frameB64) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_hash_frame(frameB64, err), err);
    }

    /** Core {@code robotics_perception_record} over the C ABI. */
    public static String perceptionRecordEntry(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_perception_record(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_perception_log} over the C ABI. Pass null for genesisPrevHash when absent. */
    public static String verifyPerceptionLog(String entriesJson, String genesisPrevHash) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_perception_log(entriesJson, genesisPrevHash, err), err);
    }

    /** Core {@code robotics_build_perception} over the C ABI. */
    public static String buildPerceptionAttestation(String robotSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_perception(robotSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_perception} over the C ABI. Pass null for frameMb, issuerDid, nowIso when absent. */
    public static String verifyPerceptionAttestation(String credentialJson, String publicKeyB64, String frameMb, String issuerDid, String nowIso) {
        return verifyPerceptionAttestation(credentialJson, publicKeyB64, frameMb, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyPerceptionAttestation(String credentialJson, String publicKeyB64, String frameMb, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_perception(credentialJson, publicKeyB64, frameMb, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_lease} over the C ABI. */
    public static String buildDelegationLease(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_lease(signerSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_lease} over the C ABI. Pass null for nowIso, parentScopeJson, issuerDid when absent. */
    public static String verifyDelegationLease(String credentialJson, String publicKeyB64, String nowIso, String parentScopeJson, String issuerDid, String expectedRobot) {
        return verifyDelegationLease(credentialJson, publicKeyB64, nowIso, parentScopeJson, issuerDid, expectedRobot, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyDelegationLease(String credentialJson, String publicKeyB64, String nowIso, String parentScopeJson, String issuerDid, String expectedRobot, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_lease(credentialJson, publicKeyB64, nowIso, parentScopeJson, issuerDid, expectedRobot, postQuantumJson, err), err);
    }

    /** Core {@code robotics_lease_permits} over the C ABI. */
    public static String leasePermits(String paramsJson) {
        return leasePermits(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String leasePermits(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_lease_permits(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_action_approval} over the C ABI. */
    public static String buildActionApproval(String approverSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_action_approval(approverSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_action_authorization} over the C ABI. */
    public static String verifyActionAuthorization(String paramsJson) {
        return verifyActionAuthorization(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyActionAuthorization(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_action_authorization(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_ownership_transfer} over the C ABI. */
    public static String buildOwnershipTransfer(String currentOwnerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_ownership_transfer(currentOwnerSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_ownership_transfer} over the C ABI. Pass null for issuerDid, robotDid, nowIso when absent. */
    public static String verifyOwnershipTransfer(String credentialJson, String publicKeyB64, String issuerDid, String robotDid, String nowIso) {
        return verifyOwnershipTransfer(credentialJson, publicKeyB64, issuerDid, robotDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyOwnershipTransfer(String credentialJson, String publicKeyB64, String issuerDid, String robotDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_ownership_transfer(credentialJson, publicKeyB64, issuerDid, robotDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_custody_chain} over the C ABI. Who owns the robot, sale by sale. */
    public static String verifyOwnershipChain(String paramsJson) {
        return verifyOwnershipChain(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyOwnershipChain(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_custody_chain(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_key_rotation} over the C ABI. */
    public static String buildKeyRotation(String oldKeySeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_key_rotation(oldKeySeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_key_rotation} over the C ABI. Pass null for robotDid, nowIso when absent. */
    public static String verifyKeyRotation(String credentialJson, String oldPublicKeyB64, String robotDid, String nowIso) {
        return verifyKeyRotation(credentialJson, oldPublicKeyB64, robotDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyKeyRotation(String credentialJson, String oldPublicKeyB64, String robotDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_key_rotation(credentialJson, oldPublicKeyB64, robotDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_key_history} over the C ABI. */
    public static String verifyKeyHistory(String paramsJson) {
        return verifyKeyHistory(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyKeyHistory(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_key_history(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_decommission} over the C ABI. */
    public static String buildDecommission(String signerSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_decommission(signerSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_decommission} over the C ABI. Pass null for trustedAuthoritiesJson, issuerDid, nowIso when absent. */
    public static String verifyDecommission(String credentialJson, String publicKeyB64, String trustedAuthoritiesJson, String issuerDid, String nowIso) {
        return verifyDecommission(credentialJson, publicKeyB64, trustedAuthoritiesJson, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyDecommission(String credentialJson, String publicKeyB64, String trustedAuthoritiesJson, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_decommission(credentialJson, publicKeyB64, trustedAuthoritiesJson, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_report_digest} over the C ABI. */
    public static String reportDigest(String reportJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_report_digest(reportJson, err), err);
    }

    /** Core {@code robotics_is_pq} over the C ABI. */
    public static String isPostQuantum(String credentialJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_is_pq(credentialJson, err), err);
    }

    /** Core {@code robotics_verify_pq} over the C ABI. */
    public static String verifyRobotPostQuantum(String credentialJson, String ed25519PublicB64, String mldsaPublicB64) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_pq(credentialJson, ed25519PublicB64, mldsaPublicB64, err), err);
    }

    /** Core {@code robotics_migrate_to_pq} over the C ABI. */
    public static String migrateToPostQuantum(String credentialJson, String ed25519SeedB64, String mldsaSecretB64, String mldsaPublicB64, String created) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_migrate_to_pq(credentialJson, ed25519SeedB64, mldsaSecretB64, mldsaPublicB64, created, err), err);
    }

    /** Core {@code robotics_build_embodiment} over the C ABI. */
    public static String buildEmbodiment(String agentSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_embodiment(agentSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_embodiment} over the C ABI. Pass null for issuerDid, nowIso when absent. */
    public static String verifyEmbodiment(String credentialJson, String agentPublicKeyB64, String issuerDid, String nowIso) {
        return verifyEmbodiment(credentialJson, agentPublicKeyB64, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyEmbodiment(String credentialJson, String agentPublicKeyB64, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_embodiment(credentialJson, agentPublicKeyB64, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_check_no_fork} over the C ABI. */
    public static String checkNoFork(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_check_no_fork(paramsJson, err), err);
    }

    /**
     * The reference a robot record gives to another signed record (docs/robotics.md,
     * "Referring to a signed record"): one proof gives its proofValue, and the Ed25519 and
     * ML-DSA proof set gives {@code "u"} + base64url SHA-256 of the JCS
     * {@code {cryptosuite: proofValue}} over both proofs. Any other record gives {@code null}.
     *
     * @param recordJson the signed record
     * @throws IllegalArgumentException when {@code recordJson} is not one JSON value
     */
    public static String proofReference(String recordJson) {
        JsonReader.parse(recordJson);
        Object reply = JsonReader.parse(call("proof_reference", "{\"params\":{\"record\":" + recordJson + "}}"));
        return reply instanceof String ? (String) reply : null;
    }

    /**
     * Any robotics facade by name ({@code vouch_robotics_call}), for example the segment entry
     * points {@code verify_log_segment}, {@code finish_log_segments}, {@code finish_log_segments_head}
     * and {@code check_no_fork_segment}. The request holds the facade's arguments in camelCase.
     */
    public static String call(String name, String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_call(name, requestJson, err), err);
    }

    /**
     * {@link #call} with the host's limits for the log and history facades (0 keeps the default of
     * 64 MiB and 1,000,000 items; refused above 1 GiB and 50,000,000 items).
     */
    public static String callLimited(String name, String requestJson, long maxInputBytes, long maxItems) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_call_limited(name, requestJson, maxInputBytes, maxItems, err), err);
    }

    /** Core {@code robotics_build_handoff} over the C ABI. */
    public static String buildHandoff(String receiverSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_handoff(receiverSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_handoff} over the C ABI. Pass null for issuerDid, nowIso when absent. */
    public static String verifyHandoff(String credentialJson, String receiverPublicKeyB64, String issuerDid, String nowIso) {
        return verifyHandoff(credentialJson, receiverPublicKeyB64, issuerDid, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyHandoff(String credentialJson, String receiverPublicKeyB64, String issuerDid, String nowIso, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_handoff(credentialJson, receiverPublicKeyB64, issuerDid, nowIso, postQuantumJson, err), err);
    }

    /** Core {@code robotics_holder_at} over the C ABI. */
    public static String holderAt(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_holder_at(paramsJson, err), err);
    }

    /** Core {@code robotics_locate_condition_change} over the C ABI. */
    public static String locateConditionChange(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_locate_condition_change(paramsJson, err), err);
    }

    /** Core {@code robotics_build_access_grant} over the C ABI. */
    public static String buildAccessGrant(String operatorSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_access_grant(operatorSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_access_grant} over the C ABI. */
    public static String verifyAccessGrant(String credentialJson, String operatorPublicKeyB64) {
        return verifyAccessGrant(credentialJson, operatorPublicKeyB64, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyAccessGrant(String credentialJson, String operatorPublicKeyB64, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_access_grant(credentialJson, operatorPublicKeyB64, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_access_request} over the C ABI. */
    public static String buildAccessRequest(String robotSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_access_request(robotSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_attenuates_grant} over the C ABI. */
    public static String attenuatesGrant(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_attenuates_grant(paramsJson, err), err);
    }

    /** Core {@code robotics_fusion_inputs_digest} over the C ABI. */
    public static String fusionInputsDigest(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_fusion_inputs_digest(paramsJson, err), err);
    }

    /** Core {@code robotics_hash_fused_output} over the C ABI. */
    public static String hashFusedOutput(String outputB64) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_hash_fused_output(outputB64, err), err);
    }

    /** Core {@code robotics_build_fused_attestation} over the C ABI. */
    public static String buildFusedAttestation(String robotSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_fused_attestation(robotSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_fusion_inputs} over the C ABI. */
    public static String verifyFusionInputs(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_fusion_inputs(paramsJson, err), err);
    }

    /** Core {@code robotics_build_wear_attestation} over the C ABI. */
    public static String buildWearAttestation(String robotSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_wear_attestation(robotSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_wear_chain} over the C ABI. */
    public static String verifyWearChain(String paramsJson, String publicKeyB64) {
        return verifyWearChain(paramsJson, publicKeyB64, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyWearChain(String paramsJson, String publicKeyB64, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_wear_chain(paramsJson, publicKeyB64, postQuantumJson, err), err);
    }

    /** Core {@code robotics_hash_capture} over the C ABI. */
    public static String hashCapture(String captureB64) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_hash_capture(captureB64, err), err);
    }

    /** Core {@code robotics_build_consent_token} over the C ABI. */
    public static String buildConsentToken(String bystanderSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_consent_token(bystanderSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_consent_token} over the C ABI. */
    public static String verifyConsentToken(String paramsJson, String bystanderPublicKeyB64) {
        return verifyConsentToken(paramsJson, bystanderPublicKeyB64, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyConsentToken(String paramsJson, String bystanderPublicKeyB64, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_consent_token(paramsJson, bystanderPublicKeyB64, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_consent_evidence} over the C ABI. */
    public static String buildConsentEvidence(String robotSeedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_consent_evidence(robotSeedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_verify_passport_json} over the C ABI. Pass null for issuerDid when absent. */
    public static String verifyPassportJson(String passportJson, String publicKeyB64, String nowIso, String issuerDid) {
        return verifyPassportJson(passportJson, publicKeyB64, nowIso, issuerDid, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyPassportJson(String passportJson, String publicKeyB64, String nowIso, String issuerDid, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_passport_json(passportJson, publicKeyB64, nowIso, issuerDid, postQuantumJson, err), err);
    }

    /** Core {@code robotics_build_revocation_accumulator_root} over the C ABI. */
    public static String buildRevocationAccumulatorRoot(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_revocation_accumulator_root(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_conditional_revocation} over the C ABI. */
    public static String buildConditionalRevocation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_conditional_revocation(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_revocation_renewal} over the C ABI. */
    public static String buildRevocationRenewal(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_revocation_renewal(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_bind_credential_to_bundle} over the C ABI. */
    public static String bindCredentialToBundle(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_bind_credential_to_bundle(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_custody_transfer} over the C ABI. A relay takes a data bundle in its care. */
    public static String buildBundleCustodyTransfer(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_custody_transfer(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_time_quality_attestation} over the C ABI. */
    public static String buildTimeQualityAttestation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_time_quality_attestation(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_autonomy_schedule} over the C ABI. */
    public static String buildAutonomySchedule(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_autonomy_schedule(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_integrity_risk_attestation} over the C ABI. */
    public static String buildIntegrityRiskAttestation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_integrity_risk_attestation(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_freshness_token} over the C ABI. */
    public static String buildFreshnessToken(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_freshness_token(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_geoscoped_grant} over the C ABI. */
    public static String buildGeoscopedGrant(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_geoscoped_grant(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_range_observation} over the C ABI. */
    public static String buildRangeObservation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_range_observation(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_proof_of_location} over the C ABI. */
    public static String buildProofOfLocation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_proof_of_location(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_beam_presence} over the C ABI. */
    public static String buildBeamPresence(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_beam_presence(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_perception_claim} over the C ABI. */
    public static String buildPerceptionClaim(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_perception_claim(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_interaction_attestation} over the C ABI. */
    public static String buildInteractionAttestation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_interaction_attestation(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_presence_attestation} over the C ABI. */
    public static String buildPresenceAttestation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_presence_attestation(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_distress_attestation} over the C ABI. */
    public static String buildDistressAttestation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_distress_attestation(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_trust_state_update} over the C ABI. */
    public static String buildTrustStateUpdate(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_trust_state_update(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_key_continuity_predelegation} over the C ABI. */
    public static String buildKeyContinuityPredelegation(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_key_continuity_predelegation(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_continuity_approval} over the C ABI. */
    public static String buildContinuityApproval(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_continuity_approval(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_build_robot_identity} over the C ABI. A maker signs a credential about a robot, with two signatures by default: give the maker's mldsaSecretKey and mldsaPublicKey, or postQuantum false for the Ed25519 key alone. */
    public static String buildRobotIdentityCredential(String seedB64, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_robot_identity(seedB64, paramsJson, err), err);
    }

    /** Core {@code robotics_sparse_merkle_root} over the C ABI. */
    public static String sparseMerkleRoot(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_sparse_merkle_root(paramsJson, err), err);
    }

    /** Core {@code robotics_build_non_revocation_proof} over the C ABI. */
    public static String buildNonRevocationProof(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_build_non_revocation_proof(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_non_revocation_proof} over the C ABI. */
    public static String verifyNonRevocationProof(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_non_revocation_proof(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_conditional_revocation} over the C ABI. */
    public static String verifyConditionalRevocation(String paramsJson) {
        return verifyConditionalRevocation(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyConditionalRevocation(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_conditional_revocation(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_conditional_revocation_active} over the C ABI. */
    public static String conditionalRevocationActive(String paramsJson) {
        return conditionalRevocationActive(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String conditionalRevocationActive(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_conditional_revocation_active(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_non_revocation} over the C ABI. */
    public static String verifyNonRevocation(String paramsJson) {
        return verifyNonRevocation(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyNonRevocation(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_non_revocation(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_bundle_trust} over the C ABI. */
    public static String verifyBundleTrust(String paramsJson) {
        return verifyBundleTrust(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyBundleTrust(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_bundle_trust(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_custody_transfer} over the C ABI. */
    public static String verifyBundleCustodyTransfer(String paramsJson) {
        return verifyBundleCustodyTransfer(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyBundleCustodyTransfer(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_custody_transfer(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_custody_chain_ok} over the C ABI. */
    public static String bundleCustodyChainOk(String paramsJson) {
        return bundleCustodyChainOk(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String bundleCustodyChainOk(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_custody_chain_ok(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_time_quality_attestation} over the C ABI. */
    public static String verifyTimeQualityAttestation(String paramsJson) {
        return verifyTimeQualityAttestation(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyTimeQualityAttestation(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_time_quality_attestation(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_time_quality_permits} over the C ABI. */
    public static String timeQualityPermits(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_time_quality_permits(paramsJson, err), err);
    }

    /** Core {@code robotics_schedule_problem} over the C ABI. */
    public static String scheduleProblem(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_schedule_problem(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_autonomy_schedule} over the C ABI. */
    public static String verifyAutonomySchedule(String paramsJson) {
        return verifyAutonomySchedule(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyAutonomySchedule(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_autonomy_schedule(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_select_envelope} over the C ABI. */
    public static String selectEnvelope(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_select_envelope(paramsJson, err), err);
    }

    /** Core {@code robotics_autonomy_permits} over the C ABI. */
    public static String autonomyPermits(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_autonomy_permits(paramsJson, err), err);
    }

    /** Core {@code robotics_integrity_attestation_hash} over the C ABI. */
    public static String integrityAttestationHash(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_integrity_attestation_hash(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_integrity_risk_attestation} over the C ABI. */
    public static String verifyIntegrityRiskAttestation(String paramsJson) {
        return verifyIntegrityRiskAttestation(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyIntegrityRiskAttestation(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_integrity_risk_attestation(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_integrity_chain} over the C ABI. */
    public static String verifyIntegrityChain(String paramsJson) {
        return verifyIntegrityChain(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyIntegrityChain(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_integrity_chain(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_integrity_authority_level} over the C ABI. */
    public static String integrityAuthorityLevel(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_integrity_authority_level(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_freshness_token} over the C ABI. */
    public static String verifyFreshnessToken(String paramsJson) {
        return verifyFreshnessToken(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyFreshnessToken(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_freshness_token(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_epoch_gap_budget} over the C ABI. */
    public static String epochGapBudget(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_epoch_gap_budget(paramsJson, err), err);
    }

    /** Core {@code robotics_epoch_acceptable} over the C ABI. */
    public static String epochAcceptable(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_epoch_acceptable(paramsJson, err), err);
    }

    /** Core {@code robotics_nonce_acceptable} over the C ABI. */
    public static String nonceAcceptable(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_nonce_acceptable(paramsJson, err), err);
    }

    /** Core {@code robotics_decay_weight} over the C ABI. */
    public static String decayWeight(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_decay_weight(paramsJson, err), err);
    }

    /** Core {@code robotics_decay_permits} over the C ABI. */
    public static String decayPermits(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_decay_permits(paramsJson, err), err);
    }

    /** Core {@code robotics_region_contains} over the C ABI. */
    public static String regionContains(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_region_contains(paramsJson, err), err);
    }

    /** Core {@code robotics_region_attenuates} over the C ABI. */
    public static String regionAttenuates(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_region_attenuates(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_geoscoped_grant} over the C ABI. */
    public static String verifyGeoscopedGrant(String paramsJson) {
        return verifyGeoscopedGrant(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyGeoscopedGrant(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_geoscoped_grant(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_geoscope_permits} over the C ABI. */
    public static String geoscopePermits(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_geoscope_permits(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_range_observation} over the C ABI. */
    public static String verifyRangeObservation(String paramsJson) {
        return verifyRangeObservation(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyRangeObservation(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_range_observation(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_count_consistent} over the C ABI. */
    public static String countConsistent(String paramsJson) {
        return countConsistent(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String countConsistent(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_count_consistent(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_location_confirmed} over the C ABI. */
    public static String locationConfirmed(String paramsJson) {
        return locationConfirmed(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String locationConfirmed(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_location_confirmed(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_kinematically_reachable} over the C ABI. */
    public static String kinematicallyReachable(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_kinematically_reachable(paramsJson, err), err);
    }

    /** Core {@code robotics_within_beam} over the C ABI. */
    public static String withinBeam(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_within_beam(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_beam_presence} over the C ABI. */
    public static String verifyBeamPresence(String paramsJson) {
        return verifyBeamPresence(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyBeamPresence(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_beam_presence(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_propagate_two_body} over the C ABI. */
    public static String propagateTwoBody(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_propagate_two_body(paramsJson, err), err);
    }

    /** Core {@code robotics_reachable_two_body} over the C ABI. */
    public static String reachableTwoBody(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_reachable_two_body(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_perception_claim} over the C ABI. */
    public static String verifyPerceptionClaim(String paramsJson) {
        return verifyPerceptionClaim(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyPerceptionClaim(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_perception_claim(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_cross_check_perception} over the C ABI. */
    public static String crossCheckPerception(String paramsJson) {
        return crossCheckPerception(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String crossCheckPerception(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_cross_check_perception(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_interaction_attestation} over the C ABI. */
    public static String verifyInteractionAttestation(String paramsJson) {
        return verifyInteractionAttestation(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyInteractionAttestation(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_interaction_attestation(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_node_standing} over the C ABI. */
    public static String nodeStanding(String paramsJson) {
        return nodeStanding(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String nodeStanding(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_node_standing(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_expected_range_m} over the C ABI. */
    public static String expectedRangeM(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_expected_range_m(paramsJson, err), err);
    }

    /** Core {@code robotics_radial_velocity_mps} over the C ABI. */
    public static String radialVelocityMps(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_radial_velocity_mps(paramsJson, err), err);
    }

    /** Core {@code robotics_expected_doppler_hz} over the C ABI. */
    public static String expectedDopplerHz(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_expected_doppler_hz(paramsJson, err), err);
    }

    /** Core {@code robotics_check_presence} over the C ABI. */
    public static String checkPresence(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_check_presence(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_presence_attestation} over the C ABI. */
    public static String verifyPresenceAttestation(String paramsJson) {
        return verifyPresenceAttestation(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyPresenceAttestation(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_presence_attestation(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_provenance_attestation_id} over the C ABI. */
    public static String provenanceAttestationId(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_provenance_attestation_id(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_provenance_chain} over the C ABI. */
    public static String verifyProvenanceChain(String paramsJson) {
        return verifyProvenanceChain(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyProvenanceChain(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_provenance_chain(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_distress_attestation} over the C ABI. */
    public static String verifyDistressAttestation(String paramsJson) {
        return verifyDistressAttestation(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyDistressAttestation(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_distress_attestation(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_is_quarantined} over the C ABI. */
    public static String isQuarantined(String paramsJson) {
        return isQuarantined(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String isQuarantined(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_is_quarantined(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_trust_state_update} over the C ABI. */
    public static String verifyTrustStateUpdate(String paramsJson) {
        return verifyTrustStateUpdate(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyTrustStateUpdate(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_trust_state_update(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_accept_trust_state_update} over the C ABI. */
    public static String acceptTrustStateUpdate(String paramsJson) {
        return acceptTrustStateUpdate(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String acceptTrustStateUpdate(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_accept_trust_state_update(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_verify_key_continuity} over the C ABI. */
    public static String verifyKeyContinuity(String paramsJson) {
        return verifyKeyContinuity(paramsJson, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} ({@code null} keeps the default rule). */
    public static String verifyKeyContinuity(String paramsJson, String postQuantumJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_key_continuity(paramsJson, postQuantumJson, err), err);
    }

    /** Core {@code robotics_preserves_or_narrows} over the C ABI. */
    public static String preservesOrNarrows(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_preserves_or_narrows(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_robot_identity_chain} over the C ABI. */
    public static String verifyRobotIdentityChain(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_robot_identity_chain(paramsJson, err), err);
    }

    /** Core {@code robotics_verify_chain_against_head} over the C ABI. */
    public static String verifyChainAgainstHead(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_verify_chain_against_head(paramsJson, err), err);
    }

    /** Core {@code robotics_validate_safety_summary} over the C ABI. */
    public static String validateSafetySummary(String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_robotics_validate_safety_summary(paramsJson, err), err);
    }

    // A JSON object from the caller, read by the core's own JSON reader before it
    // goes into a request: exactly one object, no key named twice, no zero byte.
    // So one part can never close the request early and add members of its own.
    private static String objectPart(String text, String name) {
        if (text == null) throw new Vouch.VouchException(name + " is required");
        if (text.indexOf('\0') >= 0) throw new Vouch.VouchException(name + " must not hold a zero byte");
        try {
            PointerByReference err = new PointerByReference();
            take(LIB.vouch_check_json_no_duplicates(text, err), err);
        } catch (Vouch.VouchException e) {
            throw new Vouch.VouchException(name + " is not valid JSON: " + e.getMessage());
        }
        int i = 0;
        while (i < text.length() && " \t\r\n".indexOf(text.charAt(i)) >= 0) i++;
        if (i == text.length() || text.charAt(i) != '{') throw new Vouch.VouchException(name + " must be a JSON object");
        return text;
    }

    /**
     * Check a physical action against a physical scope object you verified yourself. This checks NO
     * signature: at a trust boundary use {@link #checkSignedPhysicalAction}, which verifies the scope
     * credential first. {@code scopeJson} is the physicalScope object (maxForceN, maxSpeedMps,
     * maxSpeedNearHumansMps, allowedZones, shiftWindows). {@code actionJson} may hold forceN, speedMps,
     * nearHumans, zone and timeHm. Leaving nearHumans out counts as a person near; send false to say
     * no one is near. Returns JSON {ok, reasons}.
     */
    public static String checkPhysicalAction(String scopeJson, String actionJson) {
        return call("check_physical_action_scope",
            "{\"scope\":" + objectPart(scopeJson, "scopeJson") + ",\"action\":" + objectPart(actionJson, "actionJson") + "}");
    }

    /** As {@link #checkRobotCredentialStatus(String, String, String, String, String)} for revocation, at the host clock. */
    public static boolean checkRobotCredentialStatus(String credentialJson, String statusListCredentialJson, String publicKeysJson) {
        return checkRobotCredentialStatus(credentialJson, statusListCredentialJson, publicKeysJson, "revocation", null);
    }

    /**
     * Is the robot credential's status bit set in this status list (for example, revoked)? The list's
     * own signature is always checked: {@code publicKeysJson} maps the list issuer's DID to its Ed25519
     * key in base64url, as {"did:web:fleet.example.com": "..."}. The list must be one the credential
     * names and come from the credential's issuer. Any of these that fails, and a signature that does
     * not verify, throws {@link Vouch.VouchException}. False means the bit is clear, or the credential
     * has no entry for that purpose. {@code nowIso} is the moment to check the list's proof at (RFC 3339
     * UTC), or null for the host clock. {@link #checkStatus} reads the bit alone and checks no signature.
     */
    public static boolean checkRobotCredentialStatus(String credentialJson, String statusListCredentialJson, String publicKeysJson,
            String statusPurpose, String nowIso) {
        return checkRobotCredentialStatus(credentialJson, statusListCredentialJson, publicKeysJson, statusPurpose, nowIso, null);
    }

    /** As above, with the post-quantum rule {@code postQuantumJson} for the list's proofs ({@code null} keeps the default rule). */
    public static boolean checkRobotCredentialStatus(String credentialJson, String statusListCredentialJson, String publicKeysJson,
            String statusPurpose, String nowIso, String postQuantumJson) {
        if (statusPurpose == null || statusPurpose.isEmpty()) throw new Vouch.VouchException("statusPurpose must not be empty");
        String params = "{\"credential\":" + objectPart(credentialJson, "credentialJson")
            + ",\"statusList\":" + objectPart(statusListCredentialJson, "statusListCredentialJson")
            + ",\"publicKeys\":" + objectPart(publicKeysJson, "publicKeysJson")
            + ",\"statusPurpose\":" + VouchCredentials.str(statusPurpose)
            + (nowIso == null || nowIso.isEmpty() ? "" : ",\"now\":" + VouchCredentials.str(nowIso))
            + "}";
        String answer = checkCredentialStatusSigned(params, postQuantumJson);
        if ("{\"result\":true}".equals(answer)) return true;
        if ("{\"result\":false}".equals(answer)) return false;
        throw new Vouch.VouchException("the core gave an answer that is not a status result");
    }

    /**
     * The robot signs who owns it now and which sale it follows (a RobotCustodyHead). The robot signs
     * one when it accepts a sale, and again when a verifier asks: pass the verifier's challenge so the
     * answer cannot be replayed. params: {robotDid, owner, headTransferId?, challenge?, attestedAt?};
     * attestedAt is the host clock when left out. Returns the signed credential JSON.
     */
    public static String buildOwnershipHead(String robotSeedB64, String paramsJson) {
        String params = objectPart(paramsJson, "paramsJson");
        // A base64 seed needs no escaping; anything else is refused before it is
        // copied into the request.
        if (robotSeedB64 == null || !robotSeedB64.matches("[A-Za-z0-9+/=]*")) {
            throw new Vouch.VouchException("robotSeedB64 must be standard base64");
        }
        return call("build_custody_head", "{\"robotSeed\":\"" + robotSeedB64 + "\",\"params\":" + params + "}");
    }

}
