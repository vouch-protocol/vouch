"""Every check that ties a proof to its signer reads the names the same way.

A did:key signer names its key by value (``did:key:<mb>#<mb>``) or as
``#key-1``; any other signer names a method of its own DID. The rule is the
core's (``data_integrity.proof_names_issuer``), so a record one check accepts
is one every other check, in every language, accepts too.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.accountability import history
from vouch.crypto import data_integrity
from vouch.crypto._proofcore import b64, proof_rules
from vouch.heartbeat.conformance import build_conformance_receipt, verify_conformance_receipt
from vouch.heartbeat.lineage import _checked_link, verify_equivocation_proof
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.validator import HeartbeatValidator
from vouch.tools.proof_of_integration import (
    answer_integration_challenge,
    build_integration_challenge,
    verify_integration_response,
)

T0 = datetime(2026, 12, 24, 6, 0, 0, tzinfo=timezone.utc)
OTHER = "z6MkmtWtY63GQVBrpMyRJWEzsnxfsGkemu6CtMDwGTv4RYj2"


class Named:
    """A signer whose proofs name the method the test chooses."""

    def __init__(self, signer, method):
        self._signer, self._method = signer, method

    def __getattr__(self, name):
        return getattr(self._signer, name)

    def verification_method_id(self):
        return self._method


def _party(domain=None):
    """(signer, its private key as a JWK)."""
    identity = generate_identity(domain)
    return Signer.from_keypair(identity), identity.private_key_jwk


def _methods(did):
    """(method, whether it names the signer)."""
    if did.startswith("did:key:"):
        value = did.split(":")[-1]
        return [
            (f"{did}#{value}", True),
            (f"{did}#key-1", True),
            (f"{did}#key-9", False),
            (f"{did}#{OTHER}", False),
            (did, False),
            (f"did:key:{OTHER}#{value}", False),
        ]
    return [
        (f"{did}#key-1", True),
        (f"{did}#workload", True),
        (f"{did}.test#key-1", False),
        ("did:web:other.example#key-1", False),
    ]


PARTIES = [_party(), _party("agent.example.org")]
CASES = [(party, method, ok) for party in PARTIES for method, ok in _methods(party[0].did)]


def _case_id(did, method):
    """A name without the parts made new in each process: parallel test workers
    have to collect the same names."""
    kind = "did:key " if did.startswith("did:key:") else "did:web "
    name = method.replace(did, "<did>")
    if kind == "did:key ":
        name = name.replace(did.split(":")[-1], "<key>")
    return kind + name


IDS = [_case_id(s.did, method) for (s, _), method, _ in CASES]


def _resigned(document, signer, method):
    body = {k: v for k, v in document.items() if k != "proof"}
    return dict(body, proof=data_integrity.build_proof(body, signer._raw_priv, method))


@pytest.mark.parametrize("party,method,ok", CASES, ids=IDS)
def test_each_check_gives_the_core_answer(party, method, ok, tmp_path):
    signer, private_key = party
    key = signer.get_public_key_multikey()
    named = {"cryptosuite": "eddsa-jcs-2022", "verificationMethod": method}
    assert data_integrity.proof_names_issuer(named, signer.did) is ok

    # A heartbeat, by the validator and as a lineage link.
    session = HeartbeatSession(
        subject_did=signer.did, signer=Named(signer, method), predecessor={"session": "urn:before"}
    )
    beat = session.build_request(now=T0).to_dict()
    assert beat["proof"]["verificationMethod"] == method
    validator = HeartbeatValidator(
        validator_did="did:web:validator.example",
        clock=lambda: T0,
        key_resolver=lambda did: signer.get_public_key_jwk(),
    )
    reason = validator._check_signature(beat, signer.did)
    assert reason == (None if ok else "signature_invalid")
    assert (_checked_link(beat, signer.did, key) is not None) is ok

    # A liveness conformance receipt.
    receipt = build_conformance_receipt(
        subject="did:web:holder.example",
        surface="heartbeat",
        criteria="answers in time",
        result="pass",
        private_key=private_key,
        did=signer.did,
    )
    assert verify_conformance_receipt(_resigned(receipt, signer, method), public_key=key)[0] is ok

    # An answer to an integration challenge.
    challenge = build_integration_challenge(surface="mcp", capability="sign")
    answer = answer_integration_challenge(challenge, private_key=private_key, did=signer.did)
    answer = _resigned(answer, signer, method)
    assert verify_integration_response(answer, challenge, public_key=key)[0] is ok

    # A grant in the agent's history.
    grant = signer.sign(
        {"action": "read", "target": "t", "resource": "r", "delegatee": "did:web:b.example"},
        valid_seconds=600,
    )
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(_resigned(grant, signer, method)))
    record = history.build_history(
        signer.did, grants=[str(path)], keys={signer.did: signer.get_public_key_jwk()}
    )[0]
    assert (record.status, record.reason) == (
        (history.VERIFIED, None) if ok else (history.FAILED, "proof_not_by_signer")
    )


def test_two_openings_the_validator_took_prove_a_copied_key_to_everyone():
    """The validator keeps only heartbeats the core's check accepts, so the
    proof it hands out verifies wherever it is read."""
    agent, _ = _party()
    now = [T0]
    validator = HeartbeatValidator(
        validator_did="did:web:validator.example", clock=lambda: now[0], session_lineage="enforce"
    )
    first = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(first.build_request(now=T0).to_dict()).ok
    first.start_new_session()
    assert validator.validate(first.build_request(now=T0).to_dict()).ok
    followed = first.session_id

    odd = HeartbeatSession(subject_did=agent.did, signer=Named(agent, agent.did + "#key-9"))
    odd.follow(followed)
    refused = validator.validate(odd.build_request(now=T0).to_dict())
    assert not refused.ok and refused.reasons == ["signature_invalid"]

    copy = HeartbeatSession(subject_did=agent.did, signer=Named(agent, agent.did + "#key-1"))
    copy.follow(followed)
    assert validator.validate(copy.build_request(now=T0).to_dict()).ok
    now[0] += timedelta(seconds=60)
    first.start_new_session()
    result = validator.validate(first.build_request(now=now[0]).to_dict())
    assert result.reasons == ["agent_frozen"]
    assert verify_equivocation_proof(result.equivocation, agent.did)[0]


@pytest.mark.parametrize("purpose", ["authentication", "capabilityInvocation", None])
def test_each_check_needs_a_proof_for_assertion(purpose, tmp_path):
    """A proof that names the signer but was made for another purpose, or
    for none, is refused by every check, as the full check refuses it."""
    signer, private_key = _party()
    key = signer.get_public_key_multikey()
    method = signer.verification_method_id()

    def resigned(document):
        """The document signed again, its proof made for ``purpose``."""
        body = {k: v for k, v in document.items() if k != "proof"}
        proof = data_integrity.build_proof(
            body, signer._raw_priv, method, proof_purpose=purpose or "assertionMethod"
        )
        if purpose is None:
            unsigned = {k: v for k, v in proof.items() if k not in ("proofPurpose", "proofValue")}
            signature = signer._raw_priv.sign(data_integrity.hash_data(body, unsigned))
            proof = proof_rules("attach", proof=unsigned, signature=b64(signature))["proof"]
            assert "proofPurpose" not in proof
        return dict(body, proof=proof)

    named = {"verificationMethod": method}
    if purpose is not None:
        named["proofPurpose"] = purpose
    assert data_integrity.proof_names_issuer(named, signer.did)
    assert not data_integrity._proof_bound_to_issuer(named, signer.did)
    assert data_integrity._proof_bound_to_issuer(
        dict(named, proofPurpose="assertionMethod"), signer.did
    )

    session = HeartbeatSession(
        subject_did=signer.did, signer=signer, predecessor={"session": "urn:before"}
    )
    beat = resigned(session.build_request(now=T0).to_dict())
    validator = HeartbeatValidator(
        validator_did="did:web:validator.example",
        clock=lambda: T0,
        key_resolver=lambda did: signer.get_public_key_jwk(),
    )
    assert validator._check_signature(beat, signer.did) == "signature_invalid"
    assert _checked_link(beat, signer.did, key) is None

    receipt = build_conformance_receipt(
        subject="did:web:holder.example",
        surface="heartbeat",
        criteria="answers in time",
        result="pass",
        private_key=private_key,
        did=signer.did,
    )
    assert verify_conformance_receipt(receipt, public_key=key)[0]
    assert not verify_conformance_receipt(resigned(receipt), public_key=key)[0]

    challenge = build_integration_challenge(surface="mcp", capability="sign")
    answer = answer_integration_challenge(challenge, private_key=private_key, did=signer.did)
    assert verify_integration_response(answer, challenge, public_key=key)[0]
    assert not verify_integration_response(resigned(answer), challenge, public_key=key)[0]

    grant = signer.sign(
        {"action": "read", "target": "t", "resource": "r", "delegatee": "did:web:b.example"},
        valid_seconds=600,
    )
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(resigned(grant)))
    record = history.build_history(
        signer.did, grants=[str(path)], keys={signer.did: signer.get_public_key_jwk()}
    )[0]
    assert (record.status, record.reason) == (history.FAILED, "proof_not_by_signer")


def test_a_lineage_link_made_for_another_purpose_freezes_nobody():
    """A copy of the key that sends its opening, signed for authentication, as
    the lineage of a later heartbeat is refused there, so the validator never
    holds a freeze it cannot prove."""
    from vouch.heartbeat.lineage import strip_sidecars

    agent, _ = _party()
    now = [T0]
    validator = HeartbeatValidator(
        validator_did="did:web:validator.example", clock=lambda: now[0], session_lineage="enforce"
    )
    first = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(first.build_request(now=T0).to_dict()).ok
    first.start_new_session()
    assert validator.validate(first.build_request(now=T0).to_dict()).ok
    followed = first.session_id

    copy = HeartbeatSession(subject_did=agent.did, signer=agent)
    copy.follow(followed)
    opening = copy.build_request(now=T0).to_dict()
    body = {k: v for k, v in strip_sidecars(opening).items() if k != "proof"}
    link = dict(
        body,
        proof=data_integrity.build_proof(
            body, agent._raw_priv, agent.verification_method_id(), proof_purpose="authentication"
        ),
    )
    assert _checked_link(link, agent.did, agent.get_public_key_multikey()) is None
    later = copy.build_request(now=T0 + timedelta(seconds=1)).to_dict()
    later["lineage"] = [link]
    validator.validate(later)

    now[0] += timedelta(seconds=60)
    first.start_new_session()
    result = validator.validate(first.build_request(now=now[0]).to_dict())
    if result.equivocation is not None:
        assert verify_equivocation_proof(result.equivocation, agent.did)[0]
    assert result.ok and result.reasons != ["agent_frozen"]
