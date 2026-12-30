"""Robot credentials carry two proofs by default, and every check needs both.

A robot builder signs with the Ed25519 key and the ML-DSA key (two separate
proofs in a ``proof`` array). A robot check refuses a credential with the
Ed25519 proof alone unless it opts out, and a known ML-DSA key always needs
its proof. Each test here tries to get a credential past a check that should
refuse it, across several kinds of robot credential.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.profiles.robotics import handshake, proof_reference
from vouch.profiles.robotics.capability import (
    build_physical_scope_credential,
    verify_physical_scope_credential,
)
from vouch.profiles.robotics.custody import build_handoff, verify_handoff
from vouch.profiles.robotics.edge_trust import (
    build_time_quality_attestation,
    verify_time_quality_attestation,
)
from vouch.profiles.robotics.lease import build_delegation_lease, verify_delegation_lease

pytestmark = pytest.mark.post_quantum_default

EDDSA = "eddsa-jcs-2022"
ML44 = "mldsa44-jcs-2024"


class Party:
    """One identity: its Ed25519 signer with its ML-DSA key, and its keys."""

    def __init__(self, domain: str, post_quantum: bool = True) -> None:
        self.keys = generate_identity(domain=domain, post_quantum=post_quantum)
        pair = self.keys.mldsa_keypair()
        self.signer = Signer(
            private_key=self.keys.private_key_jwk, did=self.keys.did, mldsa_keypair=pair
        )
        self.did = self.keys.did
        self.mldsa_public = pair[0] if pair else None

    def key_map(self) -> Dict[str, Any]:
        return {self.did: self.keys.public_key_jwk}

    def mldsa_map(self) -> Dict[str, Any]:
        return {self.did: self.mldsa_public}


ROBOT_DID = "did:web:robot-1.example.com"


def _scope(signer: Any, **options: Any) -> Dict[str, Any]:
    return build_physical_scope_credential(
        signer, subject_did=ROBOT_DID, max_force_n=40, valid_seconds=600, **options
    )


def _scope_ok(credential: Any, party: Party, **options: Any) -> bool:
    return verify_physical_scope_credential(
        credential, party.key_map(), subject_did=ROBOT_DID, **options
    )[0]


def _lease(signer: Any, **options: Any) -> Dict[str, Any]:
    return build_delegation_lease(
        signer,
        robot_did=ROBOT_DID,
        lease_id="lease-1",
        scope={"maxForceN": 20},
        valid_seconds=600,
        **options,
    )


def _lease_ok(credential: Any, party: Party, **options: Any) -> bool:
    return verify_delegation_lease(
        credential, party.key_map(), expected_robot=ROBOT_DID, **options
    )[0]


def _handoff(signer: Any, **options: Any) -> Dict[str, Any]:
    return build_handoff(
        signer,
        task_id="tote-42",
        from_actor="did:web:picker.example.com",
        to_actor=signer.get_did(),
        **options,
    )


def _handoff_ok(credential: Any, party: Party, **options: Any) -> bool:
    return verify_handoff(credential, party.key_map(), task_id="tote-42", **options)[0]


def _time_quality(signer: Any, **options: Any) -> Dict[str, Any]:
    return build_time_quality_attestation(
        signer,
        source_class="gnss",
        since_discipline_s=1.0,
        uncertainty_s=0.001,
        epoch=7,
        nonce="n-1",
        **options,
    )


def _time_quality_ok(credential: Any, party: Party, **options: Any) -> bool:
    return verify_time_quality_attestation(
        credential, party.key_map(), verifier_epoch=7, expected_nonce="n-1", **options
    )[0]


KINDS: Dict[str, Tuple[Callable[..., Any], Callable[..., bool]]] = {
    "scope": (_scope, _scope_ok),
    "lease": (_lease, _lease_ok),
    "custody": (_handoff, _handoff_ok),
    "edge": (_time_quality, _time_quality_ok),
}

kinds = pytest.mark.parametrize("kind", sorted(KINDS))


def _party(kind: str) -> Party:
    return Party(f"{kind}-issuer.example.com")


# --- signing ---------------------------------------------------------------


@kinds
def test_a_builder_signs_two_proofs_by_default(kind: str) -> None:
    build, ok = KINDS[kind]
    party = _party(kind)
    credential = build(party.signer)
    assert isinstance(credential["proof"], list)
    assert [p["cryptosuite"] for p in credential["proof"]] == [EDDSA, ML44]
    method = credential["proof"][0]["verificationMethod"]
    assert credential["proof"][1]["verificationMethod"] == method.split("#")[0] + "#key-2"
    assert ok(credential, party, mldsa_keys=party.mldsa_map())


@kinds
def test_a_signer_without_an_mldsa_key_is_refused(kind: str) -> None:
    build, _ = KINDS[kind]
    party = Party(f"{kind}-classic.example.com", post_quantum=False)
    with pytest.raises(ValueError) as refused:
        build(party.signer)
    text = str(refused.value)
    assert "holds no post-quantum key" in text
    assert "post_quantum=False" in text


@kinds
def test_post_quantum_false_signs_the_ed25519_proof_alone(kind: str) -> None:
    build, ok = KINDS[kind]
    party = Party(f"{kind}-classic.example.com", post_quantum=False)
    credential = build(party.signer, post_quantum=False)
    assert isinstance(credential["proof"], dict)
    assert credential["proof"]["cryptosuite"] == EDDSA
    assert ok(credential, party, require_post_quantum=False)


def test_post_quantum_takes_only_true_or_false() -> None:
    party = _party("scope")
    for wrong in ("yes", 1, None):
        with pytest.raises(ValueError, match="post_quantum is True or False"):
            _scope(party.signer, post_quantum=wrong)


# --- checking --------------------------------------------------------------


@kinds
def test_the_check_refuses_a_set_without_a_known_mldsa_key(kind: str) -> None:
    build, ok = KINDS[kind]
    party = _party(kind)
    credential = build(party.signer)
    assert not ok(credential, party)
    # With the opt-out, the Ed25519 member of the set carries it.
    assert ok(credential, party, require_post_quantum=False)


@kinds
def test_the_check_refuses_the_ed25519_proof_alone_by_default(kind: str) -> None:
    build, ok = KINDS[kind]
    party = _party(kind)
    credential = build(party.signer, post_quantum=False)
    assert not ok(credential, party)
    assert ok(credential, party, require_post_quantum=False)


@kinds
def test_a_known_mldsa_key_refuses_the_ed25519_proof_alone_even_with_the_opt_out(
    kind: str,
) -> None:
    build, ok = KINDS[kind]
    party = _party(kind)
    credential = build(party.signer, post_quantum=False)
    assert not ok(credential, party, mldsa_keys=party.mldsa_map())
    assert not ok(credential, party, mldsa_keys=party.mldsa_map(), require_post_quantum=False)


@kinds
def test_a_cut_mldsa_proof_is_refused(kind: str) -> None:
    build, ok = KINDS[kind]
    party = _party(kind)
    credential = build(party.signer)
    one = dict(credential, proof=credential["proof"][0])
    alone = dict(credential, proof=[credential["proof"][0]])
    for cut in (one, alone):
        assert not ok(cut, party, mldsa_keys=party.mldsa_map())
        assert not ok(cut, party, mldsa_keys=party.mldsa_map(), require_post_quantum=False)
    only_pq = dict(credential, proof=[credential["proof"][1]])
    assert not ok(only_pq, party, mldsa_keys=party.mldsa_map())
    assert not ok(only_pq, party, require_post_quantum=False)


@kinds
def test_a_wrong_mldsa_key_is_refused(kind: str) -> None:
    build, ok = KINDS[kind]
    party, other = _party(kind), Party("other.example.com")
    credential = build(party.signer)
    wrong = {party.did: other.mldsa_public}
    assert not ok(credential, party, mldsa_keys=wrong)
    assert not ok(credential, party, mldsa_keys=wrong, require_post_quantum=False)


@kinds
def test_a_changed_proof_or_byte_is_refused(kind: str) -> None:
    build, ok = KINDS[kind]
    party = _party(kind)
    credential = build(party.signer)
    known = party.mldsa_map()
    flipped = copy.deepcopy(credential)
    value = flipped["proof"][1]["proofValue"]
    flipped["proof"][1]["proofValue"] = value[:40] + ("A" if value[40] != "A" else "B") + value[41:]
    assert not ok(flipped, party, mldsa_keys=known)
    changed = copy.deepcopy(credential)
    changed["credentialSubject"]["changed"] = True
    assert not ok(changed, party, mldsa_keys=known)
    assert not ok(changed, party, require_post_quantum=False)
    # An ML-DSA proof from another credential of the same signer.
    second = build(party.signer)
    swapped = dict(credential, proof=[credential["proof"][0], second["proof"][1]])
    unsigned = {k: v for k, v in credential.items() if k != "proof"}
    if unsigned != {k: v for k, v in second.items() if k != "proof"}:
        assert not ok(swapped, party, mldsa_keys=known)


def test_the_mldsa_key_can_be_a_multikey_string() -> None:
    party = _party("scope")
    credential = _scope(party.signer)
    text = multikey.encode_mldsa_public(party.mldsa_public)
    assert text.startswith("u")
    assert _scope_ok(credential, party, mldsa_keys={party.did: text})


def test_the_rule_arguments_are_checked() -> None:
    party = _party("scope")
    credential = _scope(party.signer)
    with pytest.raises(ValueError, match="require_post_quantum is True or False"):
        _scope_ok(credential, party, require_post_quantum="no")
    with pytest.raises(ValueError, match="mldsa_keys"):
        _scope_ok(credential, party, mldsa_keys=[party.mldsa_public])
    with pytest.raises(ValueError, match="not a usable ML-DSA key"):
        _scope_ok(credential, party, mldsa_keys={party.did: b"short"})
    # The retired base58btc ("z") spelling is not a usable key.
    z = "z" + multikey._b58encode(bytes([0x90, 0x24]) + party.mldsa_public)
    with pytest.raises(ValueError, match="not a usable ML-DSA key"):
        _scope_ok(credential, party, mldsa_keys={party.did: z})


# --- the robot handshake ---------------------------------------------------


def _handshake(post_quantum: bool = True) -> Dict[str, Any]:
    a = Party("robot-a.example.com", post_quantum=post_quantum)
    b = Party("robot-b.example.com", post_quantum=post_quantum)
    policy_b = handshake.TrustPolicy(trusted_domains={"robot-a.example.com"})
    policy_a = handshake.TrustPolicy(trusted_domains={"robot-b.example.com"})
    hello = handshake.build_hello(
        a.signer, proposed_scope=["move", "lift"], peer_did=b.did, post_quantum=post_quantum
    )
    return {"a": a, "b": b, "hello": hello, "policy_a": policy_a, "policy_b": policy_b}


def test_the_handshake_runs_end_to_end_with_both_proofs() -> None:
    h = _handshake()
    a, b, hello = h["a"], h["b"], h["hello"]
    assert [p["cryptosuite"] for p in hello["proof"]] == [EDDSA, ML44]
    accept = handshake.build_accept(
        b.signer,
        hello=hello,
        hello_public_key=a.key_map(),
        policy=h["policy_b"],
        offered_scope=["move"],
        mldsa_keys=a.mldsa_map(),
    )
    assert [p["cryptosuite"] for p in accept["proof"]] == [EDDSA, ML44]
    ok, session = handshake.verify_accept(
        accept, b.key_map(), hello=hello, policy=h["policy_a"], mldsa_keys=b.mldsa_map()
    )
    assert ok and session is not None and session.scope == ["move"]
    confirm = handshake.build_confirm(a.signer, session=session)
    assert [p["cryptosuite"] for p in confirm["proof"]] == [EDDSA, ML44]
    assert handshake.verify_confirm(confirm, a.key_map(), accept=accept, mldsa_keys=a.mldsa_map())

    # Each step refuses the other side's message without its ML-DSA key, and
    # with a wrong one.
    assert not handshake.verify_accept(accept, b.key_map(), hello=hello, policy=h["policy_a"])[0]
    assert not handshake.verify_accept(
        accept, b.key_map(), hello=hello, policy=h["policy_a"], mldsa_keys={b.did: a.mldsa_public}
    )[0]
    assert not handshake.verify_confirm(confirm, a.key_map(), accept=accept)
    assert not handshake.verify_confirm(
        confirm, a.key_map(), accept=accept, mldsa_keys={a.did: b.mldsa_public}
    )
    with pytest.raises(handshake.HandshakeError):
        handshake.build_accept(
            b.signer,
            hello=hello,
            hello_public_key=a.key_map(),
            policy=h["policy_b"],
            offered_scope=["move"],
        )


def test_the_handshake_refuses_a_cut_mldsa_proof() -> None:
    h = _handshake()
    a, b, hello = h["a"], h["b"], h["hello"]
    cut = dict(hello, proof=hello["proof"][0])
    with pytest.raises(handshake.HandshakeError):
        handshake.build_accept(
            b.signer,
            hello=cut,
            hello_public_key=a.key_map(),
            policy=h["policy_b"],
            offered_scope=["move"],
            mldsa_keys=a.mldsa_map(),
            require_post_quantum=False,
        )


def test_the_handshake_opt_out_runs_with_the_ed25519_proof_alone() -> None:
    h = _handshake(post_quantum=False)
    a, b, hello = h["a"], h["b"], h["hello"]
    assert isinstance(hello["proof"], dict)
    with pytest.raises(handshake.HandshakeError):
        handshake.build_accept(
            b.signer,
            hello=hello,
            hello_public_key=a.key_map(),
            policy=h["policy_b"],
            offered_scope=["move"],
            post_quantum=False,
        )
    accept = handshake.build_accept(
        b.signer,
        hello=hello,
        hello_public_key=a.key_map(),
        policy=h["policy_b"],
        offered_scope=["move"],
        post_quantum=False,
        require_post_quantum=False,
    )
    assert isinstance(accept["proof"], dict)
    assert not handshake.verify_accept(accept, b.key_map(), hello=hello, policy=h["policy_a"])[0]
    ok, session = handshake.verify_accept(
        accept, b.key_map(), hello=hello, policy=h["policy_a"], require_post_quantum=False
    )
    assert ok and session is not None
    with pytest.raises(ValueError, match="holds no post-quantum key"):
        handshake.build_confirm(a.signer, session=session)
    confirm = handshake.build_confirm(a.signer, session=session, post_quantum=False)
    assert not handshake.verify_confirm(confirm, a.key_map(), accept=accept)
    assert handshake.verify_confirm(confirm, a.key_map(), accept=accept, require_post_quantum=False)


def test_a_set_member_signed_at_another_time_is_refused() -> None:
    party = _party("scope")
    t0 = datetime.now(timezone.utc)
    first = _scope(party.signer, valid_from=t0)
    later = _scope(party.signer, valid_from=t0 + timedelta(seconds=1))
    mixed = dict(first, proof=[first["proof"][0], later["proof"][1]])
    assert not _scope_ok(mixed, party, mldsa_keys=party.mldsa_map())


# --- an emergency stop fails safe ---------------------------------------------


def test_a_two_proof_stop_is_honored_without_the_authorities_mldsa_key() -> None:
    from vouch.integrations.gemini_robotics import _stop_in_force
    from vouch.profiles.robotics.blackbox import (
        build_killswitch_credential,
        verify_killswitch_credential,
    )

    authority = Party("control.example.com")
    stop = build_killswitch_credential(authority.signer, target=ROBOT_DID, reason="person in cell")
    assert [p["cryptosuite"] for p in stop["proof"]] == [EDDSA, ML44]
    keys = authority.key_map()
    trusted = {authority.did}
    # The plain check needs the ML-DSA key, as every robot check does.
    assert not verify_killswitch_credential(stop, keys, trusted_authorities=trusted)[0]
    assert verify_killswitch_credential(
        stop, keys, trusted_authorities=trusted, mldsa_keys=authority.mldsa_map()
    )[0]
    now = datetime.now(timezone.utc)
    # A robot that knows only the authority's Ed25519 key still stops.
    assert _stop_in_force(lambda: [stop], keys, {ROBOT_DID}, now)
    # A stop signed by someone it does not trust is still ignored.
    stranger = Party("stranger.example.com")
    other = build_killswitch_credential(stranger.signer, target=ROBOT_DID, reason="x")
    assert not _stop_in_force(lambda: [other], keys, {ROBOT_DID}, now)


# --- records that refer to a two-proof record ----------------------------------


def test_consent_evidence_refers_to_a_two_proof_token() -> None:
    from vouch.profiles.robotics.consent import (
        build_consent_evidence,
        build_consent_token,
        hash_capture,
        verify_consent_evidence,
    )

    robot, person = Party("robot.example.com"), Party("person.example.com")
    frame = b"capture bytes"
    capture = hash_capture(frame)
    token = build_consent_token(
        person.signer, bystander_did=person.did, capture_hash=capture, robot_did=robot.did
    )
    evidence = build_consent_evidence(
        robot.signer,
        robot_did=robot.did,
        capture_hash=capture,
        basis="explicit-consent",
        consent_tokens=[token],
    )
    assert [p["cryptosuite"] for p in evidence["proof"]] == [EDDSA, ML44]
    known = {**robot.mldsa_map(), **person.mldsa_map()}
    common = dict(capture=frame, consent_tokens=[token], bystander_keys=person.key_map())
    assert verify_consent_evidence(evidence, robot.key_map(), mldsa_keys=known, **common)[0]
    assert not verify_consent_evidence(evidence, robot.key_map(), **common)[0]
    # A token whose ML-DSA proof was cut no longer matches the evidence.
    cut = dict(token, proof=[token["proof"][0]])
    common["consent_tokens"] = [cut]
    assert not verify_consent_evidence(evidence, robot.key_map(), mldsa_keys=known, **common)[0]


def test_a_handover_ack_refers_to_a_two_proof_handover() -> None:
    from vouch.profiles.robotics.handover import (
        build_handover_ack,
        build_human_handover,
        verify_handover_ack,
    )

    robot, person = Party("robot.example.com"), Party("person.example.com")
    handover = build_human_handover(
        robot.signer,
        robot_did=robot.did,
        recipient=person.did,
        object_id="tray-7",
        force_n=5.0,
        speed_mps=0.1,
    )
    ack = build_handover_ack(person.signer, recipient_did=person.did, handover=handover)
    assert [p["cryptosuite"] for p in ack["proof"]] == [EDDSA, ML44]
    assert verify_handover_ack(
        ack, person.key_map(), handover=handover, mldsa_keys=person.mldsa_map()
    )[0]
    assert not verify_handover_ack(ack, person.key_map(), handover=handover)[0]
    # The ack does not answer the same handover with its ML-DSA proof cut.
    cut = dict(handover, proof=[handover["proof"][0]])
    assert not verify_handover_ack(
        ack, person.key_map(), handover=cut, mldsa_keys=person.mldsa_map()
    )[0]


# --- the reference to a signed record ------------------------------------------

REFERENCE_VECTOR = (
    Path(__file__).resolve().parent.parent
    / "test-vectors"
    / "robotics"
    / "proof_reference_vector.json"
)


def _reference_cases() -> List[Dict[str, Any]]:
    return json.loads(REFERENCE_VECTOR.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _reference_cases(), ids=lambda c: c["name"])
def test_proof_reference_vector(case: Dict[str, Any]) -> None:
    assert proof_reference(case["record"]) == case["expect"]


def test_a_two_proof_reference_changes_with_either_proof() -> None:
    party = _party("scope")
    credential = _scope(party.signer)
    ref = proof_reference(credential)
    assert ref is not None and ref.startswith("u")
    assert ref != credential["proof"][0]["proofValue"]
    reordered = dict(credential, proof=list(reversed(credential["proof"])))
    assert proof_reference(reordered) == ref
    ed25519_alone = dict(credential, proof=credential["proof"][0])
    assert proof_reference(ed25519_alone) == credential["proof"][0]["proofValue"] != ref
    assert proof_reference(dict(credential, proof=[credential["proof"][0]])) is None
    other = _scope(party.signer)
    mixed = dict(credential, proof=[credential["proof"][0], other["proof"][1]])
    assert proof_reference(mixed) != ref
    assert proof_reference({"proof": None}) is None
    assert proof_reference("not a record") is None


def test_a_wear_chain_links_two_proof_readings() -> None:
    from vouch.profiles.robotics.wear import build_wear_attestation, verify_wear_chain

    robot = Party("robot.example.com")
    first = build_wear_attestation(robot.signer, robot_did=robot.did, wear_level=0.1)
    second = build_wear_attestation(
        robot.signer, robot_did=robot.did, wear_level=0.3, prev_proof=proof_reference(first)
    )
    keys, known = robot.key_map(), robot.mldsa_map()
    ok, latest = verify_wear_chain([first, second], keys, mldsa_keys=known)
    assert ok and latest["wearLevel"] == 0.3
    assert not verify_wear_chain([first, second], keys)[0]
    # The Ed25519 value alone is not the link to a two-proof reading.
    loose = build_wear_attestation(
        robot.signer,
        robot_did=robot.did,
        wear_level=0.3,
        prev_proof=first["proof"][0]["proofValue"],
    )
    assert not verify_wear_chain([first, loose], keys, mldsa_keys=known)[0]
    # A reading whose ML-DSA proof was cut breaks the chain.
    cut = dict(first, proof=first["proof"][0])
    assert not verify_wear_chain([cut, second], keys, mldsa_keys=known)[0]
    assert not verify_wear_chain([cut, second], keys, mldsa_keys=known, require_post_quantum=False)[
        0
    ]
    assert verify_wear_chain([second], keys, mldsa_keys=known, from_proof=proof_reference(first))[0]
