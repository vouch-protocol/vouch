"""The Ed25519-alone defaults, for tests that are about something else.

Vouch Protocol signs with two proofs (Ed25519 and ML-DSA) and verifiers
require the post-quantum proof, by default. Most tests here check one other
rule (a grant's narrowing, a guard's rules, a status list) with identities
that hold an Ed25519 key alone. ``tests/conftest.py`` runs each of them with
the opt-out: every default below reads False, as if the test passed
``post_quantum=False`` and ``require_post_quantum=False`` itself.

A test about the post-quantum defaults runs with the real ones: mark it
``@pytest.mark.post_quantum_default`` (or the whole module with
``pytestmark``). tests/test_pq_default.py checks that this list names every
default of the package, so a new one cannot be missed.
"""

import importlib
import inspect
from typing import Any, List, Tuple

#: (module, attribute path, parameter): each default that turns post-quantum on.
DEFAULTS: List[Tuple[str, str, str]] = [
    # A new identity holds an Ed25519 key alone, as before: its own ML-DSA
    # key would ask for its proof on every credential it checks.
    ("vouch.keys", "generate_identity", "post_quantum"),
    ("vouch.signer", "Signer.sign", "post_quantum"),
    ("vouch.signer", "Signer.sign_status_list", "post_quantum"),
    ("vouch.agent", "AgentIdentity.sign", "post_quantum"),
    ("vouch.agent", "AgentIdentity.delegate", "post_quantum"),
    ("vouch.agent", "AgentIdentity.helper", "post_quantum"),
    ("vouch.agent", "AgentIdentity.sign_call", "post_quantum"),
    ("vouch.agent", "AgentIdentity.verify", "require_post_quantum"),
    ("vouch.autosign", "_sign_under", "post_quantum"),
    ("vouch.verifier", "Verifier.__init__", "require_post_quantum"),
    ("vouch.verifier", "Verifier.verify", "require_post_quantum"),
    ("vouch.verifier", "_status_list_passes", "require_post_quantum"),
    ("vouch.verifier", "verify_delegation_chain", "require_post_quantum"),
    ("vouch.identity.fleet", "verify_delegated_chain", "require_post_quantum"),
    ("vouch.identity.fleet", "enroll_device", "post_quantum"),
    ("vouch.delegation.replica", "issue_replica_identity", "post_quantum"),
    ("vouch.status.list", "_check_list", "require_post_quantum"),
    ("vouch.status.list", "check_credential_status", "require_post_quantum"),
    ("vouch.policy", "CredentialPolicy.__init__", "require_post_quantum"),
    ("vouch.servers.mcp_signer", "sign", "post_quantum"),
    ("vouch.servers.sidecar.client", "SidecarClient.sign", "post_quantum"),
    ("vouch.integrations.safetensors", "sign_safetensors", "post_quantum"),
    ("vouch.integrations.mlflow", "sign_model", "post_quantum"),
    ("vouch.integrations.a2a", "sign_agent_card", "post_quantum"),
    ("vouch.autosign", "_grant_under", "post_quantum"),
    ("vouch.integrations.gemini_robotics", "RobotTools.__init__", "post_quantum"),
    ("vouch.integrations.gemini_robotics", "check_motor_command", "post_quantum"),
    ("vouch.integrations.gemini_robotics", "issue_robot_grant", "post_quantum"),
    ("vouch.profiles.media.native", "sign_image_native", "post_quantum"),
    ("vouch.profiles.media.native", "verify_image_native", "require_post_quantum"),
    ("vouch.profiles.media.c2pa", "bind_identity", "post_quantum"),
    ("vouch.profiles.media.c2pa", "MediaSigner.__init__", "post_quantum"),
    ("vouch.profiles.media.c2pa", "sign_image", "post_quantum"),
    ("vouch.profiles.media.c2pa", "MediaVerifier.__init__", "require_post_quantum"),
    ("vouch.profiles.media.c2pa", "verify_c2pa_bytes", "require_post_quantum"),
    ("vouch.profiles.media.c2pa", "verify_image", "require_post_quantum"),
    ("vouch.profiles.media.audio", "AudioSigner.__init__", "post_quantum"),
    ("vouch.profiles.media.audio", "AudioVerifier.__init__", "require_post_quantum"),
    ("vouch.identity.root_of_trust", "build_root_of_trust", "post_quantum"),
    ("vouch.identity.root_of_trust", "build_recognized_issuer", "post_quantum"),
    ("vouch.identity.root_of_trust", "build_agent_identity_credential", "post_quantum"),
    ("vouch.identity.spiffe", "issue_binding", "post_quantum"),
    ("vouch.identity.spiffe", "verify_binding", "require_post_quantum"),
    ("vouch.identity.root_of_trust", "verify_identity_chain", "require_post_quantum"),
    ("vouch.identity.root_of_trust", "verify_bundle", "require_post_quantum"),
    (
        "vouch.profiles.robotics.root_identity",
        "build_robot_identity_credential",
        "post_quantum",
    ),
    (
        "vouch.profiles.robotics.root_identity",
        "verify_robot_identity_chain",
        "require_post_quantum",
    ),
    ("vouch.profiles.reasoning", "sign_reasoned_action", "post_quantum"),
    ("vouch.profiles.reasoning", "build_escrow_receipt", "post_quantum"),
    ("vouch.profiles.reasoning", "reseal_intent", "post_quantum"),
    ("vouch.profiles.reasoning", "LocalEscrow.__init__", "post_quantum"),
    ("vouch.profiles.reasoning", "check_reasoned_action", "require_post_quantum"),
    ("vouch.profiles.reasoning", "verify_reasoned_action", "require_post_quantum"),
    ("vouch.heartbeat.intent", "verify_escrow_receipt", "require_post_quantum"),
    ("vouch.heartbeat.intent", "verify_intent_freshness", "require_post_quantum"),
    ("vouch.profiles.reasoning.deliberation", "check_execution", "require_post_quantum"),
    ("vouch.profiles.reasoning.deliberation", "verify_execution", "require_post_quantum"),
    ("vouch.guard._freshness", "intent_refusal", "require_post_quantum"),
    ("vouch.did.webvh", "create_log", "post_quantum"),
    # Records: every builder signs both proofs and every check needs them.
    ("vouch.accountability._owner", "proof_problem", "require_post_quantum"),
    ("vouch.accountability._owner", "unkeyed_problem", "require_post_quantum"),
    ("vouch.accountability.audit_trail", "AuditTrail.__init__", "require_post_quantum"),
    ("vouch.accountability.audit_trail", "build_human_oversight_attestation", "post_quantum"),
    ("vouch.accountability.audit_trail", "load_trail", "require_post_quantum"),
    ("vouch.accountability.audit_trail", "signed_export", "post_quantum"),
    ("vouch.accountability.audit_trail", "signed_head", "post_quantum"),
    ("vouch.accountability.audit_trail", "verify_against_head", "require_post_quantum"),
    ("vouch.accountability.audit_trail", "verify_export", "require_post_quantum"),
    (
        "vouch.accountability.audit_trail",
        "verify_human_oversight_attestation",
        "require_post_quantum",
    ),
    ("vouch.accountability.history", "_Keys.__init__", "require_post_quantum"),
    ("vouch.accountability.history", "build_history", "require_post_quantum"),
    ("vouch.accountability.outcomes", "attest_outcome", "post_quantum"),
    ("vouch.accountability.outcomes", "commit_outcome", "post_quantum"),
    ("vouch.accountability.outcomes", "verify_attestation", "require_post_quantum"),
    ("vouch.accountability.outcomes", "verify_attestation_reasons", "require_post_quantum"),
    ("vouch.accountability.outcomes", "verify_commitment", "require_post_quantum"),
    ("vouch.accountability.outcomes", "verify_commitment_reasons", "require_post_quantum"),
    ("vouch.profiles.pacing.ordering", "TrustedLog.__init__", "require_post_quantum"),
    ("vouch.accountability.transparency", "check_consistency", "require_post_quantum"),
    ("vouch.accountability.transparency", "check_inclusion", "require_post_quantum"),
    ("vouch.accountability.transparency", "sign_tree_head", "post_quantum"),
    ("vouch.accountability.transparency", "verify_tree_head", "require_post_quantum"),
    ("vouch.crypto.record_proofs", "issuer_problem", "require_post_quantum"),
    ("vouch.crypto.record_proofs", "record_problem", "require_post_quantum"),
    ("vouch.crypto.record_proofs", "sign_record", "post_quantum"),
    ("vouch.crypto.record_proofs", "signature_problem", "require_post_quantum"),
    ("vouch.heartbeat.conformance", "build_conformance_receipt", "post_quantum"),
    ("vouch.heartbeat.conformance", "consumable_trust", "require_post_quantum"),
    ("vouch.heartbeat.conformance", "last_conformant", "require_post_quantum"),
    ("vouch.heartbeat.conformance", "should_revoke", "require_post_quantum"),
    ("vouch.heartbeat.conformance", "verify_conformance_receipt", "require_post_quantum"),
    ("vouch.integrations.amnesia", "attest_decision", "post_quantum"),
    ("vouch.integrations.gemini_robotics", "RobotTools.signed_record", "post_quantum"),
    ("vouch.profiles.budgets", "BudgetVerifier.__init__", "require_post_quantum"),
    ("vouch.profiles.budgets", "build_budget_credential", "post_quantum"),
    ("vouch.profiles.budgets", "verify_mandate_within_budget", "require_post_quantum"),
    ("vouch.profiles.governor.authority", "IssuingEpochs.__init__", "post_quantum"),
    ("vouch.profiles.governor.authority", "end_worker_authority", "post_quantum"),
    ("vouch.profiles.governor.records", "sign_decision_record", "post_quantum"),
    ("vouch.profiles.governor.records", "verify_decision_record", "require_post_quantum"),
    ("vouch.profiles.media.attribution", "AttributionSession.__init__", "post_quantum"),
    ("vouch.profiles.media.attribution", "AttributionSession.finalize", "post_quantum"),
    ("vouch.profiles.media.attribution", "verify_manifest", "require_post_quantum"),
    ("vouch.profiles.media.attribution_cli", "_open_session", "post_quantum"),
    ("vouch.profiles.media.provenance", "sign_inference_provenance", "post_quantum"),
    ("vouch.profiles.media.provenance", "verify_inference_provenance", "require_post_quantum"),
    ("vouch.profiles.reasoning.caveats", "build_capability", "post_quantum"),
    ("vouch.profiles.reasoning.caveats", "verify_capability", "require_post_quantum"),
    ("vouch.profiles.reasoning.deliberation", "commit_intent", "post_quantum"),
    ("vouch.profiles.reasoning.deliberation", "execute", "post_quantum"),
    ("vouch.profiles.reasoning.deliberation", "verify_intent", "require_post_quantum"),
    ("vouch.profiles.reasoning.deliberation", "veto_intent", "post_quantum"),
    ("vouch.profiles.reputation.disputes", "build_dispute", "post_quantum"),
    ("vouch.profiles.reputation.disputes", "build_dispute_resolution", "post_quantum"),
    ("vouch.profiles.reputation.disputes", "verify_dispute", "require_post_quantum"),
    ("vouch.profiles.reputation.disputes", "verify_dispute_resolution", "require_post_quantum"),
    ("vouch.profiles.reputation.ledger", "ReputationLedger.__init__", "require_post_quantum"),
    ("vouch.profiles.reputation.ledger", "ReputationLedger.snapshot", "post_quantum"),
    ("vouch.profiles.reputation.ledger", "build_reputation_credential", "post_quantum"),
    ("vouch.profiles.reputation.ledger", "verify_reputation_credential", "require_post_quantum"),
    ("vouch.profiles.reputation.policy", "evaluate_reputation", "require_post_quantum"),
    ("vouch.profiles.reputation.portability", "build_reputation_proof", "post_quantum"),
    ("vouch.profiles.reputation.portability", "verify_reputation_proof", "require_post_quantum"),
    ("vouch.profiles.reputation.receipts", "build_penalty_receipt", "post_quantum"),
    ("vouch.profiles.reputation.receipts", "build_state_receipt", "post_quantum"),
    ("vouch.profiles.reputation.receipts", "verify_penalty_receipt", "require_post_quantum"),
    ("vouch.profiles.reputation.receipts", "verify_state_receipt", "require_post_quantum"),
    ("vouch.status.authority", "AuthorityEpochs.__init__", "require_post_quantum"),
    ("vouch.status.authority", "sign_authority_state", "post_quantum"),
    ("vouch.status.authority", "verify_authority_state", "require_post_quantum"),
    ("vouch.tools.proof_of_integration", "answer_integration_challenge", "post_quantum"),
    ("vouch.tools.proof_of_integration", "verify_integration_response", "require_post_quantum"),
    ("vouch.tools.tool_registry", "ToolGate.__init__", "require_post_quantum"),
    ("vouch.tools.tool_registry", "sign_tool", "post_quantum"),
    ("vouch.tools.tool_registry", "verify_tool", "require_post_quantum"),
    # Fields of a dataclass.
    ("vouch.guard._freshness", "AuthorityFacts.__init__", "require_post_quantum"),
    (
        "vouch.heartbeat.vitals",
        "HeartbeatVitals.__init__",
        "require_post_quantum_authority_states",
    ),
    # Robot credentials: every builder signs both proofs and every check needs them.
    ("vouch.profiles.robotics._core", "verify_params", "require_post_quantum"),
    ("vouch.profiles.robotics._verify", "collect_verified", "require_post_quantum"),
    ("vouch.profiles.robotics._verify", "verify_robotics_credential", "require_post_quantum"),
    ("vouch.profiles.robotics._verify", "verify_typed_credential", "require_post_quantum"),
    ("vouch.profiles.robotics.access", "authorize_access", "require_post_quantum"),
    ("vouch.profiles.robotics.access", "build_access_grant", "post_quantum"),
    ("vouch.profiles.robotics.access", "build_access_request", "post_quantum"),
    ("vouch.profiles.robotics.access", "verify_access_grant", "require_post_quantum"),
    ("vouch.profiles.robotics.blackbox", "build_blackbox_head", "post_quantum"),
    ("vouch.profiles.robotics.blackbox", "build_killswitch_credential", "post_quantum"),
    ("vouch.profiles.robotics.blackbox", "verify_blackbox_head", "require_post_quantum"),
    ("vouch.profiles.robotics.blackbox", "verify_killswitch_credential", "require_post_quantum"),
    ("vouch.profiles.robotics.bundle", "bind_credential_to_bundle", "post_quantum"),
    ("vouch.profiles.robotics.bundle", "build_bundle_custody_transfer", "post_quantum"),
    ("vouch.profiles.robotics.bundle", "bundle_custody_chain_ok", "require_post_quantum"),
    ("vouch.profiles.robotics.bundle", "verify_bundle_custody_transfer", "require_post_quantum"),
    ("vouch.profiles.robotics.bundle", "verify_bundle_trust", "require_post_quantum"),
    ("vouch.profiles.robotics.capability", "build_physical_scope_credential", "post_quantum"),
    ("vouch.profiles.robotics.capability", "check_signed_physical_action", "require_post_quantum"),
    (
        "vouch.profiles.robotics.capability",
        "verify_physical_scope_credential",
        "require_post_quantum",
    ),
    ("vouch.profiles.robotics.conformance", "build_conformance_attestation", "post_quantum"),
    (
        "vouch.profiles.robotics.conformance",
        "verify_conformance_attestation",
        "require_post_quantum",
    ),
    ("vouch.profiles.robotics.consent", "build_consent_evidence", "post_quantum"),
    ("vouch.profiles.robotics.consent", "build_consent_token", "post_quantum"),
    ("vouch.profiles.robotics.consent", "verify_consent_evidence", "require_post_quantum"),
    ("vouch.profiles.robotics.consent", "verify_consent_token", "require_post_quantum"),
    ("vouch.profiles.robotics.custody", "build_handoff", "post_quantum"),
    ("vouch.profiles.robotics.custody", "build_release", "post_quantum"),
    ("vouch.profiles.robotics.custody", "verify_handoff", "require_post_quantum"),
    ("vouch.profiles.robotics.custody", "verify_handoff_chain", "require_post_quantum"),
    ("vouch.profiles.robotics.dtn_revocation", "build_conditional_revocation", "post_quantum"),
    ("vouch.profiles.robotics.dtn_revocation", "build_revocation_accumulator_root", "post_quantum"),
    ("vouch.profiles.robotics.dtn_revocation", "build_revocation_renewal", "post_quantum"),
    ("vouch.profiles.robotics.dtn_revocation", "build_validity_root", "post_quantum"),
    (
        "vouch.profiles.robotics.dtn_revocation",
        "conditional_revocation_active",
        "require_post_quantum",
    ),
    (
        "vouch.profiles.robotics.dtn_revocation",
        "verify_conditional_revocation",
        "require_post_quantum",
    ),
    ("vouch.profiles.robotics.dtn_revocation", "verify_non_revocation", "require_post_quantum"),
    ("vouch.profiles.robotics.dtn_revocation", "verify_validity_witness", "require_post_quantum"),
    ("vouch.profiles.robotics.edge_trust", "_verify_node_attestation", "require_post_quantum"),
    ("vouch.profiles.robotics.edge_trust", "build_autonomy_schedule", "post_quantum"),
    ("vouch.profiles.robotics.edge_trust", "build_integrity_risk_attestation", "post_quantum"),
    ("vouch.profiles.robotics.edge_trust", "build_time_quality_attestation", "post_quantum"),
    ("vouch.profiles.robotics.edge_trust", "verify_autonomy_schedule", "require_post_quantum"),
    ("vouch.profiles.robotics.edge_trust", "verify_integrity_chain", "require_post_quantum"),
    (
        "vouch.profiles.robotics.edge_trust",
        "verify_integrity_risk_attestation",
        "require_post_quantum",
    ),
    (
        "vouch.profiles.robotics.edge_trust",
        "verify_time_quality_attestation",
        "require_post_quantum",
    ),
    ("vouch.profiles.robotics.embodiment", "build_embodiment", "post_quantum"),
    ("vouch.profiles.robotics.embodiment", "verify_continuity_chain", "require_post_quantum"),
    ("vouch.profiles.robotics.embodiment", "verify_embodiment", "require_post_quantum"),
    ("vouch.profiles.robotics.freshness", "build_freshness_token", "post_quantum"),
    ("vouch.profiles.robotics.freshness", "verify_freshness_token", "require_post_quantum"),
    ("vouch.profiles.robotics.fusion", "build_fused_attestation", "post_quantum"),
    ("vouch.profiles.robotics.fusion", "verify_fused_attestation", "require_post_quantum"),
    ("vouch.profiles.robotics.geoscope", "build_geoscoped_grant", "post_quantum"),
    ("vouch.profiles.robotics.geoscope", "verify_geoscoped_grant", "require_post_quantum"),
    ("vouch.profiles.robotics.geoscope", "verify_geoscoped_sub_grant", "require_post_quantum"),
    ("vouch.profiles.robotics.halos", "build_safety_evidence", "post_quantum"),
    ("vouch.profiles.robotics.halos", "verify_safety_evidence", "require_post_quantum"),
    ("vouch.profiles.robotics.handover", "build_handover_ack", "post_quantum"),
    ("vouch.profiles.robotics.handover", "build_human_handover", "post_quantum"),
    ("vouch.profiles.robotics.handover", "verify_handover_ack", "require_post_quantum"),
    ("vouch.profiles.robotics.handover", "verify_human_handover", "require_post_quantum"),
    ("vouch.profiles.robotics.handshake", "build_accept", "post_quantum"),
    ("vouch.profiles.robotics.handshake", "build_accept", "require_post_quantum"),
    ("vouch.profiles.robotics.handshake", "build_confirm", "post_quantum"),
    ("vouch.profiles.robotics.handshake", "build_hello", "post_quantum"),
    ("vouch.profiles.robotics.handshake", "verify_accept", "require_post_quantum"),
    ("vouch.profiles.robotics.handshake", "verify_confirm", "require_post_quantum"),
    ("vouch.profiles.robotics.hardware", "capture_beam_presence", "post_quantum"),
    ("vouch.profiles.robotics.hardware", "capture_integrity_risk", "post_quantum"),
    ("vouch.profiles.robotics.hardware", "capture_presence_attestation", "post_quantum"),
    ("vouch.profiles.robotics.hardware", "capture_range_observation", "post_quantum"),
    ("vouch.profiles.robotics.hardware", "capture_time_quality", "post_quantum"),
    ("vouch.profiles.robotics.hardware", "issue_freshness_token", "post_quantum"),
    ("vouch.profiles.robotics.hardware", "verify_presence_live", "require_post_quantum"),
    ("vouch.profiles.robotics.identity", "mint_robot_identity", "post_quantum"),
    ("vouch.profiles.robotics.identity", "verify_robot_identity", "require_post_quantum"),
    ("vouch.profiles.robotics.lease", "build_delegation_lease", "post_quantum"),
    ("vouch.profiles.robotics.lease", "lease_permits", "require_post_quantum"),
    ("vouch.profiles.robotics.lease", "verify_delegation_lease", "require_post_quantum"),
    ("vouch.profiles.robotics.lease", "verify_lease_chain", "require_post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "build_decommission", "post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "build_key_rotation", "post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "build_ownership_head", "post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "build_ownership_transfer", "post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "verify_decommission", "require_post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "verify_key_history", "require_post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "verify_key_rotation", "require_post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "verify_ownership_chain", "require_post_quantum"),
    ("vouch.profiles.robotics.lifecycle", "verify_ownership_transfer", "require_post_quantum"),
    ("vouch.profiles.robotics.liveness", "build_robot_heartbeat", "post_quantum"),
    ("vouch.profiles.robotics.liveness", "verify_robot_heartbeat", "require_post_quantum"),
    ("vouch.profiles.robotics.localization", "build_beam_presence", "post_quantum"),
    ("vouch.profiles.robotics.localization", "build_proof_of_location", "post_quantum"),
    ("vouch.profiles.robotics.localization", "build_range_observation", "post_quantum"),
    ("vouch.profiles.robotics.localization", "count_consistent", "require_post_quantum"),
    ("vouch.profiles.robotics.localization", "location_confirmed", "require_post_quantum"),
    ("vouch.profiles.robotics.localization", "verify_beam_presence", "require_post_quantum"),
    ("vouch.profiles.robotics.localization", "verify_range_observation", "require_post_quantum"),
    ("vouch.profiles.robotics.odd", "build_odd_conformance", "post_quantum"),
    ("vouch.profiles.robotics.odd", "build_odd_credential", "post_quantum"),
    ("vouch.profiles.robotics.odd", "verify_odd_conformance", "require_post_quantum"),
    ("vouch.profiles.robotics.odd", "verify_odd_credential", "require_post_quantum"),
    ("vouch.profiles.robotics.passport", "build_passport", "post_quantum"),
    ("vouch.profiles.robotics.passport", "verify_passport", "require_post_quantum"),
    ("vouch.profiles.robotics.perception", "build_perception_attestation", "post_quantum"),
    ("vouch.profiles.robotics.perception", "verify_perception_attestation", "require_post_quantum"),
    ("vouch.profiles.robotics.perception", "verify_perception_segment", "require_post_quantum"),
    (
        "vouch.profiles.robotics.perception_consensus",
        "build_interaction_attestation",
        "post_quantum",
    ),
    ("vouch.profiles.robotics.perception_consensus", "build_perception_claim", "post_quantum"),
    (
        "vouch.profiles.robotics.perception_consensus",
        "cross_check_perception",
        "require_post_quantum",
    ),
    ("vouch.profiles.robotics.perception_consensus", "node_standing", "require_post_quantum"),
    (
        "vouch.profiles.robotics.perception_consensus",
        "verify_interaction_attestation",
        "require_post_quantum",
    ),
    (
        "vouch.profiles.robotics.perception_consensus",
        "verify_perception_claim",
        "require_post_quantum",
    ),
    ("vouch.profiles.robotics.physical_quorum", "build_action_approval", "post_quantum"),
    (
        "vouch.profiles.robotics.physical_quorum",
        "verify_action_authorization",
        "require_post_quantum",
    ),
    ("vouch.profiles.robotics.presence", "build_presence_attestation", "post_quantum"),
    ("vouch.profiles.robotics.presence", "verify_presence_attestation", "require_post_quantum"),
    ("vouch.profiles.robotics.provenance", "build_provenance_attestation", "post_quantum"),
    ("vouch.profiles.robotics.provenance", "verify_provenance_attestation", "require_post_quantum"),
    ("vouch.profiles.robotics.provenance", "verify_provenance_chain", "require_post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "accept_trust_state_update", "require_post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "build_continuity_approval", "post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "build_distress_attestation", "post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "build_key_continuity_predelegation", "post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "build_trust_state_update", "post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "is_quarantined", "require_post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "verify_distress_attestation", "require_post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "verify_key_continuity", "require_post_quantum"),
    ("vouch.profiles.robotics.quorum_trust", "verify_trust_state_update", "require_post_quantum"),
    ("vouch.profiles.robotics.revocation", "attach_credential_status", "post_quantum"),
    ("vouch.profiles.robotics.safety_record", "build_safety_record", "post_quantum"),
    ("vouch.profiles.robotics.safety_record", "verify_safety_record", "require_post_quantum"),
    ("vouch.profiles.robotics.segments", "LogSegmentVerifier.finish_head", "require_post_quantum"),
    ("vouch.profiles.robotics.segments", "verify_log_stream", "require_post_quantum"),
    ("vouch.profiles.robotics.swarm", "build_collective_action", "post_quantum"),
    ("vouch.profiles.robotics.swarm", "build_swarm_membership", "post_quantum"),
    ("vouch.profiles.robotics.swarm", "verify_collective_action", "require_post_quantum"),
    ("vouch.profiles.robotics.swarm", "verify_swarm_membership", "require_post_quantum"),
    ("vouch.profiles.robotics.teleop", "build_control_handoff", "post_quantum"),
    ("vouch.profiles.robotics.teleop", "verify_control_chain", "require_post_quantum"),
    ("vouch.profiles.robotics.teleop", "verify_control_handoff", "require_post_quantum"),
    ("vouch.profiles.robotics.wear", "build_wear_attestation", "post_quantum"),
    ("vouch.profiles.robotics.wear", "verify_wear_attestation", "require_post_quantum"),
    ("vouch.profiles.robotics.wear", "verify_wear_chain", "require_post_quantum"),
    ("vouch.job.signed_log", "SignedLog.__init__", "post_quantum"),
    ("vouch.job.signed_log", "SignedLog.__init__", "require_post_quantum"),
    ("vouch.heartbeat.job_freezes", "JobFreezes.__init__", "post_quantum"),
    ("vouch.heartbeat.job_freezes", "JobFreezes.__init__", "require_post_quantum"),
    ("vouch.servers.vitals.pauses", "JobPauses.__init__", "post_quantum"),
    ("vouch.servers.vitals.pauses", "JobPauses.__init__", "require_post_quantum"),
    ("vouch.servers.vitals.count", "_Taken.__init__", "post_quantum"),
    ("vouch.servers.vitals.count", "_Taken.__init__", "require_post_quantum"),
    ("vouch.servers.vitals.count", "VitalsCounter.__init__", "post_quantum_logs"),
    ("vouch.servers.vitals.count", "VitalsCounter.__init__", "require_post_quantum_logs"),
    ("vouch.credential", "sign_live_pass", "post_quantum"),
    ("vouch.guard._freshness", "freshness_refusal", "require_post_quantum"),
    ("vouch.guard._freshness", "intent_refusal", "require_post_quantum"),
    ("vouch.guard._freshness", "_session_refusal", "require_post_quantum"),
    ("vouch.heartbeat._beats", "_Beats.__init__", "post_quantum"),
    ("vouch.heartbeat._paused_note", "sign_paused_note", "post_quantum"),
    ("vouch.heartbeat._paused_note", "paused_note_holds", "require_post_quantum"),
    ("vouch.heartbeat.lineage", "verify_equivocation_proof", "require_post_quantum"),
    ("vouch.heartbeat.lineage", "LineageRegistry.decide", "require_post_quantum"),
    ("vouch.heartbeat.lineage", "freeze_verdict", "require_post_quantum"),
    ("vouch.heartbeat.lineage", "foreign_head_opening", "require_post_quantum"),
    ("vouch.heartbeat.live_pass", "verify_live_pass", "require_post_quantum"),
    ("vouch.heartbeat.live_pass", "_verify_live_pass", "require_post_quantum"),
    ("vouch.heartbeat.live_pass", "verify_live_pass_quorum", "require_post_quantum"),
    ("vouch.heartbeat.scheduler", "_verified_issuer", "require_post_quantum"),
    ("vouch.heartbeat.scheduler", "HeartbeatScheduler.__init__", "require_post_quantum"),
    ("vouch.heartbeat.session", "HeartbeatRequest.sign", "post_quantum"),
    ("vouch.heartbeat.session", "HeartbeatRequest.to_dict", "post_quantum"),
    ("vouch.heartbeat.session", "HeartbeatSession.__init__", "post_quantum"),
    ("vouch.heartbeat.vitals", "HeartbeatVitals.__init__", "require_post_quantum"),
    ("vouch.heartbeat.vitals", "Vitals.__init__", "post_quantum"),
    ("vouch.job._rules", "session_proof", "post_quantum"),
    ("vouch.job._rules", "session_proof_problem", "require_post_quantum"),
    ("vouch.servers.mcp_signer", "create_session", "post_quantum"),
    ("vouch.servers.vitals.server", "create_vitals_app", "post_quantum"),
    ("vouch.servers.vitals.count", "VitalsCounter.__init__", "post_quantum"),
    ("vouch.servers.vitals.count", "VitalsCounter.__init__", "require_post_quantum"),
    ("vouch.servers.vitals.count", "job_pass_refusal", "require_post_quantum"),
    ("vouch.job.vitals", "VitalsJobStore.__init__", "require_post_quantum"),
    ("vouch.job.vitals", "VitalsJobStore.of", "require_post_quantum"),
    ("vouch.job.vitals", "VitalsJobStore.self_report", "post_quantum"),
    ("vouch.guard._reports", "TryReporter.__init__", "post_quantum"),
]

#: Defaults left as they are in every test.
KEPT: List[Tuple[str, str, str]] = [
    ("vouch.tools.onboard", "run_wizard", "post_quantum"),
    # The robot credential tests are about post-quantum checking, so each
    # one says what it wants.
    ("vouch.profiles.robotics.pq", "verify_robot_credential", "require_post_quantum"),
]


def function_of(module: str, path: str) -> Any:
    """The plain function behind ``module.path`` (a staticmethod or a tool
    wrapper included), or None when its module cannot be imported here."""
    try:
        found: Any = importlib.import_module(module)
    except ImportError:
        return None
    for part in path.split("."):
        found = (
            inspect.getattr_static(found, part) if inspect.isclass(found) else getattr(found, part)
        )
        if isinstance(found, (staticmethod, classmethod)):
            found = found.__func__
    return inspect.unwrap(found)


def apply(monkeypatch: Any) -> None:
    """Turn every default in :data:`DEFAULTS` off for one test."""
    for module, path, name in DEFAULTS:
        func = function_of(module, path)
        if func is None:
            continue
        kw = func.__kwdefaults__ or {}
        if name in kw:
            monkeypatch.setitem(kw, name, False)
            continue
        code = func.__code__
        positional = code.co_varnames[: code.co_argcount]
        defaults = list(func.__defaults__ or ())
        index = positional.index(name) - (len(positional) - len(defaults))
        if index < 0 or defaults[index] is not True:
            raise AssertionError(f"{module}.{path} has no default for {name}")
        defaults[index] = False
        monkeypatch.setattr(func, "__defaults__", tuple(defaults))


def apply_here() -> None:
    """Turn the defaults off for the rest of this process: for a vector
    generator whose cases are about something else. Every request it writes
    still says requirePostQuantum or postQuantum itself, so a language that
    replays it with its own defaults gets the same answer."""
    import pytest

    apply(pytest.MonkeyPatch())
