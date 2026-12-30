"""Tests for the reputation ledger and signed snapshot (Phase 3a)."""

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity
from vouch.crypto.jcs import canonicalize
from vouch.crypto.merkle import verify_inclusion
from vouch.profiles.reputation.aggregate import aggregate_receipts
from vouch.profiles.reputation.disputes import build_dispute, build_dispute_resolution
from vouch.profiles.reputation.receipts import (
    RELIABILITY,
    ReceiptError,
    build_state_receipt,
    _claim_digest,
)
from vouch.profiles.reputation.ledger import (
    REPUTATION_CREDENTIAL_TYPE,
    LedgerError,
    ReputationLedger,
    receipt_digest,
    verify_reputation_credential,
)

AGENT = "did:web:agent.example.com"


def _id(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def _ledger_with(*signers_kp):
    keymap = {s.get_did(): kp.public_key_jwk for kp, s in signers_kp}
    return ReputationLedger(resolver=lambda did: keymap.get(did)), keymap


def test_append_and_score():
    rp_kp, rp = _id("rp.example.com")
    ledger, _ = _ledger_with((rp_kp, rp))
    for i in (1, 2):
        ledger.append(
            build_state_receipt(
                rp, agent=AGENT, interaction_id=str(i), action="x", result="success"
            )
        )
    assert ledger.count(AGENT) == 2
    assert ledger.score(AGENT).dimensions[RELIABILITY] == 100.0


def test_append_rejects_unknown_issuer():
    rp_kp, rp = _id("rp.example.com")
    ledger = ReputationLedger(resolver=lambda did: None)  # resolves nothing
    with pytest.raises(LedgerError):
        ledger.append(
            build_state_receipt(rp, agent=AGENT, interaction_id="1", action="x", result="success")
        )


def test_append_rejects_tampered_receipt():
    rp_kp, rp = _id("rp.example.com")
    ledger, _ = _ledger_with((rp_kp, rp))
    r = build_state_receipt(rp, agent=AGENT, interaction_id="1", action="x", result="failure")
    r["credentialSubject"]["result"] = "success"  # flip after signing
    with pytest.raises(LedgerError):
        ledger.append(r)


def test_root_and_inclusion_proof():
    rp_kp, rp = _id("rp.example.com")
    ledger, _ = _ledger_with((rp_kp, rp))
    receipts = [
        build_state_receipt(rp, agent=AGENT, interaction_id=str(i), action="x", result="success")
        for i in range(3)
    ]
    for r in receipts:
        ledger.append(r)

    assert ledger.root(AGENT) is not None
    tree = ledger.merkle(AGENT)
    leaf = canonicalize(receipts[1])
    assert verify_inclusion(leaf=leaf, proof=tree.proof(1), root=tree.root()) is True


def test_snapshot_signs_and_verifies():
    rp_kp, rp = _id("rp.example.com")
    svc_kp, svc = _id("registry.example.com")
    ledger, _ = _ledger_with((rp_kp, rp))
    ledger.append(
        build_state_receipt(rp, agent=AGENT, interaction_id="1", action="x", result="success")
    )

    snap = ledger.snapshot(svc, AGENT)
    assert REPUTATION_CREDENTIAL_TYPE in snap["type"]
    assert snap["issuer"] == svc.get_did()

    ok, subject = verify_reputation_credential(snap, svc_kp.public_key_jwk)
    assert ok is True
    assert subject["score"]["dimensions"][RELIABILITY] == 100.0
    assert subject["receiptCount"] == 1
    assert subject["evidenceRoot"] == ledger.root(AGENT)


def test_snapshot_tamper_fails():
    rp_kp, rp = _id("rp.example.com")
    svc_kp, svc = _id("registry.example.com")
    ledger, _ = _ledger_with((rp_kp, rp))
    ledger.append(
        build_state_receipt(rp, agent=AGENT, interaction_id="1", action="x", result="success")
    )
    snap = ledger.snapshot(svc, AGENT)
    snap["credentialSubject"]["score"]["composite"] = 99.0  # inflate after signing
    ok, _ = verify_reputation_credential(snap, svc_kp.public_key_jwk)
    assert ok is False


@pytest.mark.parametrize("how", ["id", "digest"])
def test_an_excluded_receipt_signed_again_stays_excluded(how):
    rp_kp, rp = _id("rp.example.com")
    ledger, _ = _ledger_with((rp_kp, rp))

    def receipt(interaction, result="failure"):
        return build_state_receipt(
            rp, agent=AGENT, interaction_id=interaction, action="pay", result=result
        )

    first, again, other = receipt("1"), receipt("1"), receipt("2")
    assert first["id"] != again["id"]
    ledger.append(first)
    if how == "id":
        ledger.exclude(first["id"])
    else:
        ledger.exclude_digest(receipt_digest(first))
    assert ledger.append(again) and ledger.append(other)
    assert ledger.receipts(AGENT) == [other]


@pytest.mark.parametrize("rating", [True, False, None, [4], " 4 ", "lots"])
def test_a_review_rating_that_is_not_a_number_is_refused(rating):
    rp_kp, rp = _id("rp.example.com")
    ledger, _ = _ledger_with((rp_kp, rp))
    review = build_state_receipt(rp, agent=AGENT, interaction_id="1", action="x", result="success")
    del review["proof"]
    review["type"] = ["VerifiableCredential", "ReviewCredential"]
    review["credentialSubject"] = {"id": AGENT, "ratings": {"reliability": rating}}
    review["proof"] = data_integrity.build_proof(review, rp._raw_priv, rp.verification_method_id())
    with pytest.raises(LedgerError, match="rating must be a number"):
        ledger.append(review)
    with pytest.raises(ReceiptError, match="rating must be a number"):
        aggregate_receipts([review], agent=AGENT)


def test_a_disputed_receipt_signed_again_is_left_out_where_the_original_never_arrived():
    rp_kp, rp = _id("rp.example.com")
    shop_kp, shop = _id("shop.example.com")
    arb_kp, arbiter = _id("arbiter.example.com")
    agent_kp, agent = _id("agent.example.com")
    ledger, _ = _ledger_with((rp_kp, rp), (shop_kp, shop))

    def receipt(by, interaction):
        return build_state_receipt(
            by, agent=agent.get_did(), interaction_id=interaction, action="pay", result="failure"
        )

    original = receipt(rp, "1")
    dispute = build_dispute(agent, receipt=original, reason="not mine")
    assert dispute["credentialSubject"]["receipt"]["claim"] == _claim_digest(original)
    ruling = build_dispute_resolution(arbiter, dispute=dispute, upheld=True)
    again, other, elsewhere = receipt(rp, "1"), receipt(rp, "2"), receipt(shop, "1")
    for one in (again, other, elsewhere):
        assert ledger.append(one)
    # The ledger never held the original, so no receipt it holds has that digest.
    assert ledger.apply_resolution(ruling, arb_kp.public_key_jwk) is False
    assert ledger.receipts(agent.get_did()) == [other, elsewhere]


def test_an_issuer_object_counts_by_its_id_in_a_claim():
    rp_kp, rp = _id("rp.example.com")
    receipt = build_state_receipt(
        rp, agent=AGENT, interaction_id="1", action="pay", result="success"
    )
    as_object = {**receipt, "issuer": {"id": receipt["issuer"], "name": "RP"}}
    other = {**receipt, "issuer": {"id": "did:web:other.example.com"}}
    assert _claim_digest(as_object) == _claim_digest(receipt)
    assert _claim_digest(other) != _claim_digest(receipt)
