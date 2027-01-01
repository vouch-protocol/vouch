"""
Tests for the Root of Trust for Machine Identity (vouch.identity.root_of_trust).

Covers the happy-path chain (root -> recognized issuer -> agent identity ->
action) plus the forgery vectors the model is designed to stop: a fake root,
self-recognition, tampering, an unrecognized issuer, an unauthorized action,
revocation, and expiry. Everything runs offline with did:key identities.
"""

import copy

import pytest

from vouch.signer import Signer
from vouch.credential import VC_CONTEXT_V2, VOUCH_CONTEXT_V1, VC_TYPE
from vouch.crypto.record_proofs import sign_record
from vouch.identity.root_of_trust import (
    ACTION_ISSUE_AGENT_IDENTITY,
    ACTION_ISSUE_ROBOT_IDENTITY,
    AGENT_IDENTITY_TYPE,
    RECOGNIZED_ISSUER_TYPE,
    build_agent_identity_credential,
    build_recognized_issuer,
    build_root_of_trust,
    generate_did_key_identity,
    register_recognized_issuer,
    verify_identity_chain,
)


def _signer():
    """A fresh did:key signer."""
    return Signer.from_keypair(generate_did_key_identity())


@pytest.fixture
def chain():
    """A valid root -> recognized issuer -> agent identity -> action chain."""
    root = _signer()
    issuer = _signer()
    agent = _signer()

    root_cred = build_root_of_trust(root, name="Vouch Machine Identity Root")
    recognition = build_recognized_issuer(
        root,
        issuer_did=issuer.did,
        recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY],
    )
    identity = build_agent_identity_credential(
        issuer,
        subject_did=agent.did,
        attributes={"owner": "Acme", "model": "gpt-x", "capabilityClass": "shopping"},
    )
    action = agent.sign(
        intent={"action": "buy", "target": "store", "resource": "https://store.example/item/1"}
    )
    return {
        "root": root,
        "issuer": issuer,
        "agent": agent,
        "root_cred": root_cred,
        "recognition": recognition,
        "identity": identity,
        "action": action,
    }


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_full_chain_verifies(chain):
    result = verify_identity_chain(
        chain["identity"],
        chain["recognition"],
        trusted_root=chain["root"].did,
        action_credential=chain["action"],
        root_credential=chain["root_cred"],
    )
    assert result.ok, result.reason
    assert result.agent_did == chain["agent"].did
    assert result.issuer_did == chain["issuer"].did
    assert result.root_did == chain["root"].did
    assert result.attributes["owner"] == "Acme"
    assert result.action is not None
    assert result.action.action == "buy"


def test_identity_only_without_action(chain):
    result = verify_identity_chain(
        chain["identity"],
        chain["recognition"],
        trusted_root=chain["root"].did,
    )
    assert result.ok, result.reason
    assert result.action is None


def test_robot_issuer_scope(chain):
    """An issuer recognized for robot identity verifies for that action."""
    root = chain["root"]
    issuer = chain["issuer"]
    robot = _signer()
    recognition = build_recognized_issuer(
        root, issuer_did=issuer.did, recognized_actions=[ACTION_ISSUE_ROBOT_IDENTITY]
    )
    identity = build_agent_identity_credential(
        issuer, subject_did=robot.did, attributes={"owner": "Acme", "hardwareRoot": "se-050"}
    )
    result = verify_identity_chain(
        identity,
        recognition,
        trusted_root=root.did,
        required_action=ACTION_ISSUE_ROBOT_IDENTITY,
    )
    assert result.ok, result.reason


# ---------------------------------------------------------------------------
# Forgery vectors
# ---------------------------------------------------------------------------


def test_fake_root_rejected(chain):
    """A recognition signed by a different root does not anchor to the pin."""
    fake_root = _signer()
    forged = build_recognized_issuer(fake_root, issuer_did=chain["issuer"].did)
    result = verify_identity_chain(chain["identity"], forged, trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "recognized_issuer_not_from_root"


def test_self_recognition_rejected(chain):
    """An issuer recognizing itself is not the pinned root."""
    issuer = chain["issuer"]
    self_reco = build_recognized_issuer(issuer, issuer_did=issuer.did)
    result = verify_identity_chain(chain["identity"], self_reco, trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "recognized_issuer_not_from_root"


def test_wrong_pinned_root_rejected(chain):
    """Pinning an unrelated root DID rejects a legitimate recognition."""
    result = verify_identity_chain(
        chain["identity"], chain["recognition"], trusted_root="did:key:zSomeoneElse"
    )
    assert not result.ok
    assert result.reason == "recognized_issuer_not_from_root"


def test_tampered_identity_attributes_rejected(chain):
    """Editing identity attributes after signing breaks the proof."""
    tampered = copy.deepcopy(chain["identity"])
    tampered["credentialSubject"]["identity"]["capabilityClass"] = "admin"
    result = verify_identity_chain(tampered, chain["recognition"], trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "identity_proof_invalid"


def test_tampered_recognition_rejected(chain):
    """Adding an action to a signed recognition breaks the proof."""
    tampered = copy.deepcopy(chain["recognition"])
    tampered["credentialSubject"]["recognizedActions"].append(ACTION_ISSUE_ROBOT_IDENTITY)
    result = verify_identity_chain(chain["identity"], tampered, trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "recognized_issuer_proof_invalid"


def test_identity_from_unrecognized_issuer_rejected(chain):
    """An identity signed by an issuer the root never recognized is rejected."""
    other_issuer = _signer()
    identity = build_agent_identity_credential(
        other_issuer,
        subject_did=chain["agent"].did,
        attributes={"owner": "Impostor"},
    )
    result = verify_identity_chain(identity, chain["recognition"], trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "identity_not_from_recognized_issuer"


def test_issuer_not_recognized_for_action(chain):
    """An issuer recognized only for robots cannot mint an agent identity."""
    recognition = build_recognized_issuer(
        chain["root"],
        issuer_did=chain["issuer"].did,
        recognized_actions=[ACTION_ISSUE_ROBOT_IDENTITY],
    )
    result = verify_identity_chain(
        chain["identity"],
        recognition,
        trusted_root=chain["root"].did,
        required_action=ACTION_ISSUE_AGENT_IDENTITY,
    )
    assert not result.ok
    assert result.reason == "issuer_not_recognized_for_action"


def test_action_from_different_agent_rejected(chain):
    """An action signed by an agent other than the identity subject is rejected."""
    other_agent = _signer()
    foreign_action = other_agent.sign(
        intent={"action": "buy", "target": "store", "resource": "https://store.example/item/9"}
    )
    result = verify_identity_chain(
        chain["identity"],
        chain["recognition"],
        trusted_root=chain["root"].did,
        action_credential=foreign_action,
    )
    assert not result.ok
    assert result.reason == "action_not_from_agent"


def test_revoked_recognition_rejected(chain):
    revoked_ids = {chain["recognition"]["id"]}
    result = verify_identity_chain(
        chain["identity"],
        chain["recognition"],
        trusted_root=chain["root"].did,
        is_revoked=lambda cred: cred.get("id") in revoked_ids,
    )
    assert not result.ok
    assert result.reason == "recognized_issuer_revoked"


def test_revoked_identity_rejected(chain):
    revoked_ids = {chain["identity"]["id"]}
    result = verify_identity_chain(
        chain["identity"],
        chain["recognition"],
        trusted_root=chain["root"].did,
        is_revoked=lambda cred: cred.get("id") in revoked_ids,
    )
    assert not result.ok
    assert result.reason == "identity_revoked"


def test_expired_recognition_rejected(chain):
    """A recognition whose validity window has passed is rejected."""
    root = chain["root"]
    issuer = chain["issuer"]
    expired = sign_record(
        root,
        {
            "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
            "id": "urn:uuid:expired-recognition",
            "type": [VC_TYPE, RECOGNIZED_ISSUER_TYPE],
            "issuer": root.did,
            "validFrom": "2020-01-01T00:00:00Z",
            "validUntil": "2020-01-02T00:00:00Z",
            "credentialSubject": {
                "id": issuer.did,
                "recognizedActions": [ACTION_ISSUE_AGENT_IDENTITY],
                "recognizedIn": root.did,
            },
        },
    )
    result = verify_identity_chain(chain["identity"], expired, trusted_root=root.did)
    assert not result.ok
    assert result.reason == "recognized_issuer_expired"


def test_root_credential_self_consistency_checked(chain):
    """A root credential whose subject is not the pinned root is rejected."""
    forged_root_cred = copy.deepcopy(chain["root_cred"])
    forged_root_cred["credentialSubject"]["id"] = "did:key:zNotTheRoot"
    result = verify_identity_chain(
        chain["identity"],
        chain["recognition"],
        trusted_root=chain["root"].did,
        root_credential=forged_root_cred,
    )
    assert not result.ok
    # Editing the subject also breaks the self-issued proof; either reason is a
    # correct rejection of a non-self-issued root.
    assert result.reason in ("root_proof_invalid", "root_not_self_issued")


# ---------------------------------------------------------------------------
# Hardening: malformed inputs, type confusion, key confusion
# ---------------------------------------------------------------------------


def _signed_recognition(
    root,
    issuer,
    *,
    subject=None,
    actions=None,
    types=None,
    valid_from="2020-01-01T00:00:00Z",
    valid_until="2100-01-01T00:00:00Z",
):
    """Root-sign a recognition with arbitrary (possibly malformed) fields."""
    if subject is None:
        subject = {
            "id": issuer.did,
            "recognizedActions": [ACTION_ISSUE_AGENT_IDENTITY] if actions is None else actions,
            "recognizedIn": root.did,
        }
    cred = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "id": "urn:uuid:hardening-test",
        "type": [VC_TYPE, RECOGNIZED_ISSUER_TYPE] if types is None else types,
        "issuer": root.did,
        "validFrom": valid_from,
        "validUntil": valid_until,
        "credentialSubject": subject,
    }
    return sign_record(root, cred)


def test_credential_subject_as_list_does_not_crash(chain):
    """A signed credential whose credentialSubject is an array rejects cleanly."""
    forged = _signed_recognition(chain["root"], chain["issuer"], subject=[{"id": "x"}])
    result = verify_identity_chain(chain["identity"], forged, trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "recognized_issuer_bad_subject"


def test_recognized_actions_as_string_does_not_substring_match(chain):
    """recognizedActions must be a list; a string cannot substring-match past the check."""
    forged = _signed_recognition(
        chain["root"], chain["issuer"], actions="issueAgentIdentityAndMore"
    )
    result = verify_identity_chain(chain["identity"], forged, trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "issuer_not_recognized_for_action"


def test_ambiguous_multi_type_rejected(chain):
    """A credential carrying two trust types cannot be replayed across slots."""
    forged = _signed_recognition(
        chain["root"],
        chain["issuer"],
        types=[VC_TYPE, RECOGNIZED_ISSUER_TYPE, AGENT_IDENTITY_TYPE],
    )
    result = verify_identity_chain(chain["identity"], forged, trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "recognized_issuer_ambiguous_type"


def test_not_yet_valid_recognition_rejected(chain):
    """A recognition whose validFrom is in the future is rejected."""
    forged = _signed_recognition(
        chain["root"],
        chain["issuer"],
        valid_from="2099-01-01T00:00:00Z",
        valid_until="2100-01-01T00:00:00Z",
    )
    result = verify_identity_chain(chain["identity"], forged, trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "recognized_issuer_not_yet_valid"


def test_cross_issuer_key_confusion_rejected(chain):
    """An identity claiming issuer X but signed by key Y is rejected (vm mismatch)."""
    issuer_x = chain["issuer"]
    signer_y = _signer()
    cred = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "id": "urn:uuid:key-confusion",
        "type": [VC_TYPE, AGENT_IDENTITY_TYPE],
        "issuer": issuer_x.did,  # claims to be issued by X
        "validFrom": "2020-01-01T00:00:00Z",
        "validUntil": "2100-01-01T00:00:00Z",
        "credentialSubject": {"id": chain["agent"].did, "identity": {"owner": "x"}},
    }
    forged = sign_record(signer_y, cred)  # but signed by Y, so vm points at Y
    result = verify_identity_chain(forged, chain["recognition"], trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "identity_vm_mismatch"


def test_a_one_proof_array_is_refused_as_malformed(chain):
    """A proof set holds two proofs, Ed25519 and ML-DSA. One proof wrapped in
    an array is no proof set, and it is refused."""
    forged = copy.deepcopy(chain["identity"])
    forged["proof"] = [forged["proof"]]
    result = verify_identity_chain(forged, chain["recognition"], trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "identity_proof_malformed"


# ---------------------------------------------------------------------------
# TrustRegistry wiring
# ---------------------------------------------------------------------------


class _FakeRegistry:
    def __init__(self):
        self.trusted = []

    def trust(self, did):
        self.trusted.append(did)


def test_register_recognized_issuer(chain):
    reg = _FakeRegistry()
    did = register_recognized_issuer(reg, chain["recognition"])
    assert did == chain["issuer"].did
    assert chain["issuer"].did in reg.trusted


# An AgentIdentity Identity Credential's subject MUST NOT be its issuer: the builder
# will not make one, and the chain walk refuses one made by hand.
def test_an_identity_the_issuer_gave_itself_is_rejected(chain):
    issuer = chain["issuer"]
    with pytest.raises(ValueError, match="must not be its issuer"):
        build_agent_identity_credential(
            issuer, subject_did=issuer.did, attributes={"owner": "Acme"}
        )
    made = build_agent_identity_credential(
        issuer, subject_did=chain["agent"].did, attributes={"owner": "Acme"}
    )
    made.pop("proof")
    made["credentialSubject"]["id"] = issuer.did
    identity = sign_record(issuer, made)
    result = verify_identity_chain(identity, chain["recognition"], trusted_root=chain["root"].did)
    assert not result.ok
    assert result.reason == "identity_self_issued"


# ---------------------------------------------------------------------------
# The code of a refusal
# ---------------------------------------------------------------------------


def test_an_action_used_twice_has_the_replay_code(chain):
    from vouch.replay import MemoryReplayStore

    store = MemoryReplayStore()
    without_id = {k: v for k, v in chain["action"].items() if k not in ("id", "proof")}
    without_id = sign_record(chain["agent"], without_id)
    for action in (chain["action"], without_id):
        first = verify_identity_chain(
            chain["identity"],
            chain["recognition"],
            trusted_root=chain["root"].did,
            action_credential=action,
            replay_store=store,
        )
        assert first.ok and first.code is None, first.reason
        again = verify_identity_chain(
            chain["identity"],
            chain["recognition"],
            trusted_root=chain["root"].did,
            action_credential=action,
            replay_store=store,
        )
        assert not again.ok
        assert again.reason == "this credential was already used"
        assert again.code == "nonce_replay"


def test_a_chain_refusal_has_the_code_of_its_reason(chain):
    result = verify_identity_chain(
        chain["identity"], chain["recognition"], trusted_root=chain["issuer"].did
    )
    assert not result.ok
    from vouch.refusals import code_for

    assert result.code == code_for(result.reason)
    with pytest.raises(AttributeError):
        result.code = "nonce_replay"  # type: ignore[misc]
