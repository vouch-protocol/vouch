"""Tests for Reasoned Action Proofs (justification bound to the action)."""

from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair
from vouch.profiles.reasoning import (
    ESCROW_RECEIPT_TYPE,
    REASON_ESCROW_AFTER_EXECUTION,
    REASON_ESCROW_DIGEST_MISMATCH,
    REASON_ESCROW_INVALID,
    REASON_EVIDENCE_HASH_MISMATCH,
    REASON_EVIDENCE_UNRESOLVED,
    REASON_INVALID_PROOF,
    REASON_JUSTIFICATION_DIGEST_MISMATCH,
    REASON_MISSING_ESCROW,
    REASON_UNANCHORED_CLAIM,
    REASONED_ACTION_TYPE,
    LocalEscrow,
    ReasonedActionError,
    artifact_digest,
    build_escrow_receipt,
    build_justification,
    check_reasoned_action,
    evidence_anchor,
    justification_digest,
    sign_reasoned_action,
    verify_escrow_receipt,
    verify_justification,
    verify_reasoned_action,
)


def _identity(domain: str = "agent.example.com"):
    kp = generate_identity(domain=domain)
    return kp, Signer.from_keypair(kp)


USER_MSG = {"from": "did:web:alice.example", "text": "clean up /tmp"}
INTENT = {"action": "delete", "target": "/tmp/cache", "resource": "/tmp/cache/*"}


def _justification():
    return build_justification(
        INTENT,
        [
            evidence_anchor(
                "user asked", ref="msg:1", evidence=USER_MSG, anchor_type="user_message"
            ),
        ],
        commitment_level=3,
    )


def _resolver():
    return {"msg:1": USER_MSG}.get


# Both proofs on every record: the real post-quantum defaults.
pytestmark = pytest.mark.post_quantum_default


def _pq(signer):
    return signer.public_key_mldsa_multikey()


class TestEvidenceAnchor:
    def test_hash_from_evidence(self):
        a = evidence_anchor("c", ref="r", evidence=USER_MSG)
        assert a["evidenceHash"] == artifact_digest(USER_MSG)
        assert a["claim"] == "c" and a["ref"] == "r"

    def test_explicit_hash(self):
        h = artifact_digest(USER_MSG)
        a = evidence_anchor("c", ref="r", evidence_hash=h)
        assert a["evidenceHash"] == h

    def test_requires_evidence_or_hash(self):
        with pytest.raises(ReasonedActionError):
            evidence_anchor("c", ref="r")

    def test_artifact_digest_str_and_dict_differ(self):
        assert artifact_digest("hello") != artifact_digest({"x": "hello"})


class TestJustification:
    def test_digest_is_deterministic(self):
        j1, j2 = _justification(), _justification()
        assert justification_digest(j1) == justification_digest(j2)

    def test_digest_changes_with_intent(self):
        j = _justification()
        other = build_justification(
            {"action": "delete", "target": "/etc/passwd", "resource": "/etc/*"},
            j["evidenceAnchors"],
        )
        assert justification_digest(j) != justification_digest(other)

    def test_empty_anchors_rejected(self):
        with pytest.raises(ReasonedActionError):
            build_justification(INTENT, [])

    def test_intent_must_have_action_target(self):
        with pytest.raises(ReasonedActionError):
            build_justification({"action": "delete"}, [evidence_anchor("c", ref="r", evidence={})])


class TestEscrowReceipt:
    def test_build_and_verify(self):
        kp, escrow_signer = _identity("escrow.example.com")
        digest = justification_digest(_justification())
        receipt = build_escrow_receipt(
            escrow_signer, agent_did="did:web:agent", committed_digest=digest
        )
        assert ESCROW_RECEIPT_TYPE in receipt["type"]
        ok, subject = verify_escrow_receipt(
            receipt, kp.public_key_jwk, escrow_mldsa_public_key=_pq(escrow_signer)
        )
        assert ok is True
        assert subject["committedDigest"] == digest

    def test_wrong_key_fails(self):
        _, escrow_signer = _identity("escrow.example.com")
        other_kp, other = _identity("other.example.com")
        receipt = build_escrow_receipt(escrow_signer, agent_did="a", committed_digest="ux")
        ok, _ = verify_escrow_receipt(
            receipt, other_kp.public_key_jwk, escrow_mldsa_public_key=_pq(escrow_signer)
        )
        assert ok is False
        ok, _ = verify_escrow_receipt(
            receipt, other_kp.public_key_jwk, escrow_mldsa_public_key=_pq(other)
        )
        assert ok is False

    def test_local_escrow_wrapper(self):
        kp, escrow_signer = _identity("escrow.example.com")
        escrow = LocalEscrow(escrow_signer)
        receipt = escrow.deposit(agent_did="did:web:agent", committed_digest="uabc")
        ok, subject = verify_escrow_receipt(
            receipt, kp.public_key_jwk, escrow_mldsa_public_key=_pq(escrow_signer)
        )
        assert ok and subject["committedDigest"] == "uabc"


class TestReasonedAction:
    def test_sign_and_verify_full_flow(self):
        agent_kp, agent = _identity("agent.example.com")
        escrow_kp, escrow_signer = _identity("escrow.example.com")
        just = _justification()
        committed = datetime.now(timezone.utc)
        receipt = build_escrow_receipt(
            escrow_signer,
            agent_did=agent.get_did(),
            committed_digest=justification_digest(just),
            deposited_at=committed,
        )
        cred = sign_reasoned_action(
            agent,
            intent=INTENT,
            justification=just,
            escrow_receipt=receipt,
            valid_from=committed + timedelta(seconds=1),
        )
        assert REASONED_ACTION_TYPE in cred["type"]
        assert (
            check_reasoned_action(
                cred,
                agent_kp.public_key_jwk,
                escrow_public_key=escrow_kp.public_key_jwk,
                require_escrow=True,
                mldsa_public_key=_pq(agent),
                escrow_mldsa_public_key=_pq(escrow_signer),
            )
            is None
        )
        ok, subject = verify_reasoned_action(
            cred,
            agent_kp.public_key_jwk,
            escrow_public_key=escrow_kp.public_key_jwk,
            mldsa_public_key=_pq(agent),
            escrow_mldsa_public_key=_pq(escrow_signer),
        )
        assert ok and subject["intent"] == INTENT

    def test_justification_resolves(self):
        agent_kp, agent = _identity()
        just = _justification()
        cred = sign_reasoned_action(agent, intent=INTENT, justification=just)
        _, subject = verify_reasoned_action(
            cred, agent_kp.public_key_jwk, mldsa_public_key=_pq(agent)
        )
        ok, reason = verify_justification(just, subject, resolver=_resolver())
        assert ok is True and reason is None

    def test_tampered_credential_fails(self):
        agent_kp, agent = _identity()
        cred = sign_reasoned_action(agent, intent=INTENT, justification=_justification())
        cred["credentialSubject"]["intent"]["target"] = "/etc/passwd"
        assert (
            check_reasoned_action(cred, agent_kp.public_key_jwk, mldsa_public_key=_pq(agent))
            == REASON_INVALID_PROOF
        )

    def test_require_escrow_without_receipt(self):
        agent_kp, agent = _identity()
        cred = sign_reasoned_action(agent, intent=INTENT, justification=_justification())
        assert (
            check_reasoned_action(
                cred, agent_kp.public_key_jwk, require_escrow=True, mldsa_public_key=_pq(agent)
            )
            == REASON_MISSING_ESCROW
        )

    def test_escrow_after_execution_rejected(self):
        agent_kp, agent = _identity("agent.example.com")
        escrow_kp, escrow_signer = _identity("escrow.example.com")
        just = _justification()
        executed = datetime.now(timezone.utc)
        # Deposit AFTER execution: temporal ordering violated.
        receipt = build_escrow_receipt(
            escrow_signer,
            agent_did=agent.get_did(),
            committed_digest=justification_digest(just),
            deposited_at=executed + timedelta(seconds=5),
        )
        cred = sign_reasoned_action(
            agent,
            intent=INTENT,
            justification=just,
            escrow_receipt=receipt,
            valid_from=executed,
        )
        assert (
            check_reasoned_action(
                cred,
                agent_kp.public_key_jwk,
                escrow_public_key=escrow_kp.public_key_jwk,
                mldsa_public_key=_pq(agent),
                escrow_mldsa_public_key=_pq(escrow_signer),
            )
            == REASON_ESCROW_AFTER_EXECUTION
        )

    def test_escrow_digest_mismatch_rejected(self):
        agent_kp, agent = _identity("agent.example.com")
        escrow_kp, escrow_signer = _identity("escrow.example.com")
        just = _justification()
        receipt = build_escrow_receipt(
            escrow_signer,
            agent_did=agent.get_did(),
            committed_digest="udifferent",
        )
        cred = sign_reasoned_action(
            agent, intent=INTENT, justification=just, escrow_receipt=receipt
        )
        assert (
            check_reasoned_action(
                cred,
                agent_kp.public_key_jwk,
                escrow_public_key=escrow_kp.public_key_jwk,
                mldsa_public_key=_pq(agent),
                escrow_mldsa_public_key=_pq(escrow_signer),
            )
            == REASON_ESCROW_DIGEST_MISMATCH
        )


class TestAttacksDefeated:
    def test_fabricated_evidence_rejected(self):
        agent_kp, agent = _identity()
        just = _justification()
        cred = sign_reasoned_action(agent, intent=INTENT, justification=just)
        _, subject = verify_reasoned_action(
            cred, agent_kp.public_key_jwk, mldsa_public_key=_pq(agent)
        )
        # A justification whose anchor points at a non-resolvable artifact.
        forged = build_justification(
            INTENT, [evidence_anchor("cfo approved", ref="call:none", evidence={"fake": True})]
        )
        ok, reason = verify_justification(forged, subject, resolver=_resolver())
        # Fails first on digest mismatch (it is not what was committed).
        assert ok is False and reason == REASON_JUSTIFICATION_DIGEST_MISMATCH

    def test_unresolvable_evidence_on_matching_digest(self):
        # Commit a justification whose evidence cannot later be resolved.
        agent_kp, agent = _identity()
        bad = build_justification(
            INTENT, [evidence_anchor("ghost", ref="ghost:1", evidence={"x": 1})]
        )
        cred = sign_reasoned_action(agent, intent=INTENT, justification=bad)
        _, subject = verify_reasoned_action(
            cred, agent_kp.public_key_jwk, mldsa_public_key=_pq(agent)
        )
        ok, reason = verify_justification(bad, subject, resolver={}.get)
        assert ok is False and reason == REASON_EVIDENCE_UNRESOLVED

    def test_evidence_hash_mismatch(self):
        agent_kp, agent = _identity()
        just = _justification()
        cred = sign_reasoned_action(agent, intent=INTENT, justification=just)
        _, subject = verify_reasoned_action(
            cred, agent_kp.public_key_jwk, mldsa_public_key=_pq(agent)
        )
        # Resolver returns a DIFFERENT artifact than the one hashed at commit.
        ok, reason = verify_justification(just, subject, resolver={"msg:1": {"tampered": True}}.get)
        assert ok is False and reason == REASON_EVIDENCE_HASH_MISMATCH

    def test_post_hoc_rewrite_rejected(self):
        agent_kp, agent = _identity()
        just = _justification()
        cred = sign_reasoned_action(agent, intent=INTENT, justification=just)
        _, subject = verify_reasoned_action(
            cred, agent_kp.public_key_jwk, mldsa_public_key=_pq(agent)
        )
        rewritten = build_justification(
            {"action": "delete", "target": "/etc/passwd", "resource": "/etc/*"},
            just["evidenceAnchors"],
        )
        ok, reason = verify_justification(rewritten, subject, resolver=_resolver())
        assert ok is False and reason == REASON_JUSTIFICATION_DIGEST_MISMATCH


class TestPostQuantumByDefault:
    """An action and its receipt need both proofs unless the caller opts out."""

    def setup_method(self):
        self.agent_kp, self.agent = _identity("agent.example.com")
        self.escrow_kp, self.escrow = _identity("escrow.example.com")

    def _action(self, *, receipt_post_quantum=True, post_quantum=True):
        just = _justification()
        executed = datetime.now(timezone.utc)
        receipt = build_escrow_receipt(
            self.escrow,
            agent_did=self.agent.get_did(),
            committed_digest=justification_digest(just),
            deposited_at=executed - timedelta(seconds=1),
            post_quantum=receipt_post_quantum,
        )
        return sign_reasoned_action(
            self.agent,
            intent=INTENT,
            justification=just,
            escrow_receipt=receipt,
            valid_from=executed,
            post_quantum=post_quantum,
        )

    def _check(self, cred, **kw):
        kw.setdefault("escrow_mldsa_public_key", _pq(self.escrow))
        return check_reasoned_action(
            cred,
            self.agent_kp.public_key_jwk,
            escrow_public_key=self.escrow_kp.public_key_jwk,
            **kw,
        )

    def test_the_default_is_two_separate_proofs(self):
        cred = self._action()
        assert [p["cryptosuite"] for p in cred["proof"]] == [
            "eddsa-jcs-2022",
            "mldsa44-jcs-2024",
        ]
        assert self._check(cred, mldsa_public_key=_pq(self.agent)) is None

    def test_an_ed25519_only_action_is_refused_by_default(self):
        cred = self._action(post_quantum=False)
        assert isinstance(cred["proof"], dict)
        assert self._check(cred) == REASON_INVALID_PROOF
        assert self._check(cred, mldsa_public_key=_pq(self.agent)) == REASON_INVALID_PROOF

    def test_the_opt_out_takes_it_while_no_ml_dsa_key_is_given(self):
        cred = self._action(post_quantum=False)
        assert self._check(cred, require_post_quantum=False) is None

    def test_a_known_ml_dsa_key_needs_its_proof_even_on_the_opt_out(self):
        cred = self._action(post_quantum=False)
        refused = self._check(cred, mldsa_public_key=_pq(self.agent), require_post_quantum=False)
        assert refused == REASON_INVALID_PROOF

    @pytest.mark.parametrize("require", [True, False])
    def test_a_stripped_ml_dsa_proof_is_refused(self, require):
        cred = self._action()
        for stripped in (cred["proof"][0], [cred["proof"][0]]):
            refused = self._check(
                dict(cred, proof=stripped),
                mldsa_public_key=_pq(self.agent),
                require_post_quantum=require,
            )
            assert refused == REASON_INVALID_PROOF

    def test_a_wrong_ml_dsa_key_is_refused(self):
        other = generate_mldsa_keypair()[0]
        assert self._check(self._action(), mldsa_public_key=other) == REASON_INVALID_PROOF

    def test_a_proof_set_needs_the_ml_dsa_key(self):
        assert self._check(self._action()) == REASON_INVALID_PROOF

    def test_an_ed25519_only_receipt_is_refused_inside_an_action(self):
        cred = self._action(receipt_post_quantum=False)
        refused = self._check(cred, mldsa_public_key=_pq(self.agent))
        assert refused == REASON_ESCROW_INVALID
        refused = self._check(cred, mldsa_public_key=_pq(self.agent), escrow_mldsa_public_key=None)
        assert refused == REASON_ESCROW_INVALID

    @pytest.mark.parametrize("what", ["action", "receipt"])
    def test_signing_without_an_ml_dsa_key_names_the_fix(self, what):
        kp = generate_identity(domain="classical.example.com", post_quantum=False)
        signer = Signer(private_key=kp.private_key_jwk, did=kp.did)
        with pytest.raises(ReasonedActionError, match="post-quantum key.*post_quantum=False"):
            if what == "action":
                sign_reasoned_action(signer, intent=INTENT, justification=_justification())
            else:
                build_escrow_receipt(signer, agent_did="a", committed_digest="ux")

    def test_a_local_escrow_on_the_opt_out_makes_one_proof(self):
        escrow = LocalEscrow(self.escrow, post_quantum=False)
        receipt = escrow.deposit(agent_did="did:web:agent", committed_digest="uabc")
        assert receipt["proof"]["cryptosuite"] == "eddsa-jcs-2022"
        key = self.escrow_kp.public_key_jwk
        assert verify_escrow_receipt(receipt, key) == (False, None)
        assert verify_escrow_receipt(receipt, key, require_post_quantum=False)[0]
