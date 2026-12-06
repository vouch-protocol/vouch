"""
Security claims about verifying a credential, each checked with the same
input in Python, the Rust core, TypeScript and Go (see tests/xlang).

claims.json maps every claim in CHANGELOG.md and the specification to the
test that checks it; tests/claims/check_claims.py fails when one is missing.
"""

import pytest

from claims_support import MARK, assert_accepted, assert_refused, assert_same, outcomes


def test_a_credential_is_valid_only_when_its_proof_verifies(xresults):
    assert_accepted(xresults, "verify.valid")
    assert_accepted(xresults, "verify.valid_multikey_key")
    assert_refused(xresults, "verify.tampered_intent", "the signature does not verify")
    assert_refused(xresults, "verify.signature_other_key")
    assert_refused(xresults, "verify.no_proof", "the credential has no proof")


def test_weak_keys_and_malleable_signatures_are_refused(xresults):
    # S + L still satisfies the group equation; a small-order key with
    # R = identity, S = 0 verifies every message under a lax verifier.
    assert_refused(xresults, "verify.signature_s_not_below_order")
    assert_refused(xresults, "verify.small_order_key_forgery")


def test_oversized_base58_is_refused_before_decoding(xresults):
    assert_refused(xresults, "verify.key_base58_too_long")


def test_expired_and_not_yet_valid_credentials_are_refused(xresults):
    assert_refused(xresults, "verify.expired", "the credential expired")
    assert_refused(xresults, "verify.not_yet_valid", "the credential is not yet valid")
    assert_refused(xresults, "verify.inverted_window")


def test_times_follow_the_protocol_grammar(xresults):
    assert_refused(xresults, "verify.now_without_zone")
    assert_refused(xresults, "verify.time_lowercase_t")


def test_clock_skew_outside_0_to_120_is_refused(xresults):
    assert_refused(xresults, "verify.skew_121")
    assert_refused(xresults, "verify.skew_negative")
    assert_accepted(xresults, "verify.skew_120")


def test_type_must_name_vouch_credential(xresults):
    assert_refused(xresults, "verify.type_missing_vouch")


def test_vouch_version_missing_or_unsupported_is_refused(xresults):
    assert_refused(xresults, "verify.vouch_version_missing")
    assert_refused(xresults, "verify.vouch_version_unsupported")


def test_resource_must_be_a_non_empty_string(xresults):
    for cid in ("verify.resource_missing", "verify.resource_empty", "verify.resource_not_text"):
        assert_refused(xresults, cid, "intent.resource is missing or is not a non-empty string")


def test_every_required_member_must_be_there(xresults):
    for cid in (
        "verify.issuer_missing",
        "verify.valid_from_missing",
        "verify.valid_until_missing",
        "verify.subject_missing",
        "verify.intent_missing",
        "verify.proof_value_missing",
        "verify.proof_value_not_multibase",
    ):
        assert_refused(xresults, cid)


# These members are REQUIRED by Section 5 but the verifiers in the shared core
# still accept a signed credential without them. The test is strict, so it
# fails as soon as the core refuses them: then remove the mark and the
# knownFailure in claims.json.
@pytest.mark.xfail(
    strict=True,
    reason="the shared core does not yet require the Vouch Protocol context, "
    "credentialSubject.id, intent.action, intent.target and proof.created",
)
def test_the_vouch_context_subject_id_action_target_and_proof_time_are_required(xresults):
    for cid in (
        "verify.vouch_context_missing",
        "verify.subject_id_missing",
        "verify.action_missing",
        "verify.target_missing",
        "verify.proof_created_missing",
    ):
        assert_refused(xresults, cid)


def test_the_credential_must_name_exactly_the_call(xresults):
    assert_refused(
        xresults, "verify.expected_resource_differs", "intent.resource is not the expected resource"
    )
    assert_accepted(xresults, "verify.expected_resource_matches")


def test_every_proof_rule_refuses(xresults):
    for cid in (
        "verify.proof_type_wrong",
        "verify.proof_purpose_wrong",
        "verify.proof_method_other_did",
        "verify.proof_cryptosuite_unknown",
    ):
        assert_refused(xresults, cid)


def test_did_document_rules(xresults):
    assert_accepted(xresults, "did.web_resolved")
    for cid in (
        "did.web_not_assertion_method",
        "did.web_controller_other",
        "did.web_document_id_other",
        "did.web_key_rotated_away",
    ):
        assert_refused(xresults, cid)


def test_credential_status_is_checked(xresults):
    assert_accepted(xresults, "status.clear")
    assert_refused(xresults, "status.revoked", "revoked")
    assert_refused(xresults, "status.unavailable", "status_unavailable")
    assert_refused(xresults, "status.list_signed_by_another_key", "status_unavailable")
    # The relying party may turn status checking off explicitly.
    assert_accepted(xresults, "status.turned_off")


def test_post_quantum_proof_set_rules(xresults):
    assert_accepted(xresults, "pq.dual_valid")
    assert_refused(xresults, "pq.classical_only_required", "a post-quantum proof is required")
    assert_refused(xresults, "pq.set_without_ed25519")
    assert_refused(xresults, "pq.mldsa_proof_tampered")
    assert_refused(xresults, "pq.required_no_mldsa_key")


def test_composite_proof_is_refused_by_every_verifier(xresults):
    assert_refused(xresults, "pq.composite_with_ml_key", "a proof uses an unsupported cryptosuite")
    assert_refused(xresults, "pq.composite_required", "a proof uses an unsupported cryptosuite")


def test_composite_proof_is_refused_by_the_public_proof_helpers(xresults):
    assert_refused(xresults, "pq.composite_standalone")


def test_chain_required_outside_the_trusted_roots(xresults):
    assert_accepted(xresults, "roots.root_signs_itself")
    assert_refused(xresults, "roots.outside_no_chain", "delegation_chain_required")
    assert_accepted(xresults, "chain.valid_under_grant")


def test_a_did_no_trusted_party_named_is_never_fetched(xresults):
    got = assert_refused(xresults, "roots.untrusted_did_never_fetched", "delegation_chain_required")
    for impl, o in got.items():
        assert "did:web:untrusted.example" not in (o.get("fetched") or []), impl
    plan = assert_same(xresults, "plan.untrusted_web")
    for impl, o in plan.items():
        assert o.get("dids") == [], (impl, o)


def test_trusted_roots_are_compared_exactly(xresults):
    assert_accepted(xresults, "roots.domain_names_domain")
    for cid in (
        "roots.domain_not_subdomain",
        "roots.domain_not_suffix",
        "roots.root_compared_exactly",
    ):
        assert_refused(xresults, cid, "delegation_chain_required")
    assert_refused(xresults, "chain.grant_from_untrusted_root")


def test_root_names_read_the_same_everywhere(xresults):
    for i in range(5):
        assert_same(xresults, f"rootname.{i}")
    assert outcomes(xresults, "rootname.0")["rust"] == {"did": "did:web:agent.example"}
    assert "error" in outcomes(xresults, "rootname.3")["rust"]
    assert "error" in outcomes(xresults, "rootname.4")["rust"]


def test_a_grant_is_never_widened(xresults):
    assert_refused(xresults, "chain.leaf_broader_than_grant", "scope_exceeds_parent:action")
    assert_refused(xresults, "chain.leaf_resource_outside", "scope_exceeds_parent:resource")


def test_the_chain_is_checked_before_the_issuer(xresults):
    assert_refused(xresults, "chain.chain_broken_only", "delegation_link_tampered")
    assert_refused(xresults, "chain.chain_and_proof_broken", "delegation_link_tampered")


def test_refusals_carry_a_fixed_reason(xresults):
    for cid in [c for c in xresults if c.startswith("reason.")]:
        got = assert_refused(xresults, cid)
        for impl, o in got.items():
            assert MARK not in str(o.get("reason")), (cid, impl, o)
            assert MARK.lower() not in str(o.get("reason")), (cid, impl, o)


def test_refusal_texts_match_word_for_word(xresults):
    for cid in xresults:
        if cid.split(".")[0] in ("verify", "did", "status", "pq", "roots", "chain", "reason"):
            got = outcomes(xresults, cid)
            if "accepted" in next(iter(got.values())):
                continue
            assert_same(xresults, cid, keys=("valid", "reason", "error"))


def test_structure_check_never_reports_an_issuer(xresults):
    for cid in ("shape.structure_only", "shape.structure_only_bad_sig"):
        got = assert_same(xresults, cid)
        for o in got.values():
            assert "issuer" not in o and "passport" not in o and "valid" not in o, o


def test_fetch_plan_stops_at_the_first_refusal(xresults):
    got = assert_same(xresults, "plan.expired_web")
    for o in got.values():
        assert o["refusal"] == "the credential expired"
        assert o["dids"] == [] and o["statusLists"] == []


def test_a_credential_is_accepted_once_and_only_after_every_check(xresults):
    got = assert_same(xresults, "replay.once", keys=("results",))
    for o in got.values():
        r = o["results"]
        assert (
            r[0]["valid"] is False
            and r[0]["reason"] == "intent.resource is not the expected resource"
        )
        assert r[1]["valid"] is True
        assert r[2] == {"valid": False, "reason": "this credential was already used"}
    got = assert_same(xresults, "replay.refusal_uses_nothing", keys=("results",))
    for o in got.values():
        assert [x["valid"] for x in o["results"]] == [False, True, False]


def test_a_replay_store_that_cannot_answer_refuses(xresults):
    got = outcomes(xresults, "replay.store_down")
    for impl, o in got.items():
        assert o["results"][0]["valid"] is False, (impl, o)


def test_replay_store_refusal_same_words(xresults):
    assert_same(xresults, "replay.store_down", keys=("results",))


def test_a_fresh_did_key_given_no_key_source_is_refused():
    import vouch
    from xlang import builders as b

    cred = b.issue(b.Party(31), now=b.wall_now(-10))
    ok, _ = vouch.verify(cred)
    assert ok is False


def test_a_did_key_signer_names_its_key_by_value_or_key_1_only(xresults):
    assert_accepted(xresults, "verify.did_key_names_key_value")
    assert_accepted(xresults, "verify.did_key_names_key_1")
    assert_accepted(xresults, "verify.did_key_earlier_form")
    for cid in (
        "verify.did_key_names_other_key",
        "verify.did_key_names_unknown_label",
        "verify.did_key_names_no_fragment",
    ):
        assert_refused(xresults, cid, "a proof's verificationMethod does not belong to the issuer")


def test_a_proof_context_must_start_the_document_context(xresults):
    assert_accepted(xresults, "verify.proof_context_copy")
    assert_accepted(xresults, "verify.proof_context_absent")
    assert_refused(xresults, "verify.proof_context_reordered")
    assert_refused(xresults, "verify.proof_context_other")
