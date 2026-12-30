"""Python against test-vectors/proof-set/issuer.json (who a proof speaks for).

Every signature in the file is a real one. A proof set verifies only when
every proof in it names a key of the credential's issuer, in the low-level
checks as in the full one. The one-proof check answers for the signature and
the key it is given, so a document signed by someone other than its issuer on
purpose (an endorsement, a delegation link, a co-signed live pass) still checks.
"""

import copy
import json
from datetime import datetime
from pathlib import Path

import pytest

pytest.importorskip("pqcrypto.sign.ml_dsa_44", reason="post-quantum package not installed")

from vouch import Signer, generate_identity  # noqa: E402
from vouch.crypto import data_integrity, multikey  # noqa: E402
from vouch.crypto import data_integrity_hybrid as H  # noqa: E402
from vouch.credential import build_live_pass, sign_live_pass  # noqa: E402
from vouch.crypto.ed25519_check import public_key_from_bytes  # noqa: E402
from vouch.heartbeat.live_pass import verify_live_pass_quorum  # noqa: E402
from vouch.profiles.robotics import pq  # noqa: E402
from vouch.verifier import Verifier  # noqa: E402

VECTORS = Path(__file__).resolve().parent.parent / "test-vectors"
VECTOR = json.loads((VECTORS / "proof-set" / "issuer.json").read_text(encoding="utf-8"))
NOW = datetime.fromisoformat(VECTOR["now"].replace("Z", "+00:00"))
ED = public_key_from_bytes(multikey.decode(VECTOR["publicKey"])[1])
ML = multikey.decode(VECTOR["mldsa44PublicKey"])[1]
SLH = multikey.decode(VECTOR["slhdsa128PublicKey"])[1]
CASES = VECTOR["cases"]
SINGLE = VECTOR["singleCases"]


def _names(cases):
    return [c["name"] for c in cases]


def test_the_vector_is_the_full_one():
    assert len(CASES) >= 40 and len(SINGLE) >= 6
    assert sum(c["valid"] for c in CASES) >= 7


@pytest.mark.parametrize("case", CASES, ids=_names(CASES))
def test_the_low_level_checks(case):
    given = copy.deepcopy(case["credential"])
    got = H.verify_proof_set(
        given,
        ed25519_public_key=ED,
        mldsa44_public_key=ML if H.CRYPTOSUITE_MLDSA44 in case["keys"] else None,
        slhdsa128_public_key=SLH if H.CRYPTOSUITE_SLHDSA128 in case["keys"] else None,
    )
    assert got is case["valid"]
    assert H.verify_dual(given, ed25519_public_key=ED, mldsa44_public_key=ML) is case["dual"]
    assert pq.verify_robot_post_quantum(given, ED, ML) is case["dual"]
    assert given == case["credential"]  # nothing is changed


@pytest.mark.parametrize("case", CASES, ids=_names(CASES))
def test_the_full_check_gives_the_same_answer(case):
    keys = {}
    if H.CRYPTOSUITE_MLDSA44 in case["keys"]:
        keys["mldsa44_public_key"] = VECTOR["mldsa44PublicKey"]
    if H.CRYPTOSUITE_SLHDSA128 in case["keys"]:
        keys["slhdsa128_public_key"] = VECTOR["slhdsa128PublicKey"]
    outcome = Verifier.verify(
        case["credential"],
        public_key=VECTOR["publicKey"],
        now=NOW,
        replay_store=False,
        **keys,
    )
    assert outcome[0] is case["valid"], outcome.reason


@pytest.mark.parametrize("case", SINGLE, ids=_names(SINGLE))
def test_the_one_proof_check_answers_for_the_signature(case):
    assert data_integrity.verify_proof(case["credential"], ED) is case["valid"]


def test_a_name_cannot_be_moved_after_signing():
    """The names are signed: writing the issuer's name over another one, or the
    other way round, breaks the signature."""
    by_name = {c["name"]: c["credential"] for c in CASES}
    renamed = copy.deepcopy(by_name["both proofs name another DID"])
    for member, slot in zip(renamed["proof"], ("#key-1", "#key-2")):
        member["verificationMethod"] = renamed["issuer"] + slot
    moved = copy.deepcopy(by_name["both proofs name another DID"])
    moved["issuer"] = moved["proof"][0]["verificationMethod"].split("#")[0]
    for changed in (renamed, moved):
        assert not H.verify_proof_set(changed, ed25519_public_key=ED, mldsa44_public_key=ML)
        assert not H.verify_dual(changed, ed25519_public_key=ED, mldsa44_public_key=ML)


# ---------------------------------------------------------------------------
# Documents signed by someone who is not the issuer, on purpose
# ---------------------------------------------------------------------------


def _party(name, **options):
    return Signer.from_keypair(generate_identity(name, **options))


def test_an_endorsement_of_someone_elses_record_verifies():
    from vouch.profiles.pacing import QuorumPolicy, endorse_epoch, pace_epoch, verify_epoch

    holders = [_party(f"holder{i}.example.org") for i in range(3)]
    policy = QuorumPolicy(holders=tuple(s.get_did() for s in holders), minimum=2)
    keys = {s.get_did(): s.get_public_key_jwk() for s in holders}
    record = pace_epoch(epoch=7, pace_lambda=0.5, effective_from=NOW)
    endorsements = [endorse_epoch(s, record) for s in holders[:2]]
    assert verify_epoch(record, endorsements, policy, keys) == []


def test_a_post_quantum_endorsement_is_checked_one_proof_at_a_time():
    """B signs A's record with an Ed25519 and ML-DSA-44 proof set. The set
    checks answer for the issuer, so they say no. The Ed25519 proof, given
    alone with B's key, checks with verify_proof, as it did before."""
    author, endorser = _party("author.example.org"), _party(None, post_quantum=True)
    record = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": author.get_did(),
        "credentialSubject": {"id": author.get_did(), "claim": "on time"},
    }
    endorsed = H.sign_proof_set(
        record,
        ed25519_private_key=endorser._raw_priv,
        ed25519_verification_method=endorser.verification_method_id(),
        mldsa44_secret_key=endorser._mldsa44_secret,
        created=NOW,
    )
    ed = endorser._raw_priv.public_key()
    ml = endorser.public_key_mldsa44()
    assert H.verify_proof_set(endorsed, ed25519_public_key=ed, mldsa44_public_key=ml) is False
    assert H.verify_dual(endorsed, ed25519_public_key=ed, mldsa44_public_key=ml) is False

    classical = endorsed["proof"][0]
    assert classical["cryptosuite"] == "eddsa-jcs-2022"
    assert data_integrity.proof_names_issuer(classical, endorser.get_did())
    assert data_integrity.verify_proof(dict(endorsed, proof=classical), ed) is True
    other = _party(None)._raw_priv.public_key()
    assert data_integrity.verify_proof(dict(endorsed, proof=classical), other) is False


def test_a_live_pass_signed_by_two_vitals_verifies():
    """A co-signed live pass names both vitals services as issuers and carries one
    Ed25519 proof from each. It has its own check, and is not a proof set."""
    first, second = _party(None), _party(None)
    keys = [first.get_did(), second.get_did()]
    live_pass = build_live_pass(
        subject_did="did:web:agent.example.org",
        vitals_dids=keys,
        decay_lambda=0.0,
        initial_trust=1.0,
        max_ttl_seconds=60,
        scope=["agent_actions"],
        valid_seconds=120,
        issued_at=NOW,
    )
    for signer in (first, second):
        live_pass = sign_live_pass(live_pass, signer, co_sign=True)
    assert len(live_pass["proof"]) == 2
    assert verify_live_pass_quorum(live_pass, keys, 2, at_time=NOW) == (True, "live_pass_ok")
    # Two proofs by one vitals service are one vitals service, whatever the second says.
    copied = dict(
        live_pass["proof"][0], verificationMethod=live_pass["proof"][1]["verificationMethod"]
    )
    forged = dict(live_pass, proof=[live_pass["proof"][0], copied])
    assert verify_live_pass_quorum(forged, keys, 2, at_time=NOW)[0] is False
    ed = first._raw_priv.public_key()
    assert H.verify_proof_set(live_pass, ed25519_public_key=ed) is False


def test_every_grant_of_a_post_quantum_chain_is_checked_with_its_own_issuer():
    """A grant and the call under it are signed by two parties, each the
    issuer of its own: both proof sets verify, and neither passes for the
    other."""
    owner, agent = _party(None, post_quantum=True), _party(None, post_quantum=True)
    call = {"action": "read", "target": "files", "resource": "reports/q3"}
    grant = owner.sign_post_quantum(dict(call, delegatee=agent.get_did()), valid_seconds=600)
    leaf = agent.sign_post_quantum(call, parent_credential=grant, valid_seconds=60)

    def low(credential, signer):
        return H.verify_dual(
            credential,
            ed25519_public_key=signer._raw_priv.public_key(),
            mldsa44_public_key=signer.public_key_mldsa44(),
        )

    assert low(grant, owner) and low(leaf, agent)
    assert not low(grant, agent) and not low(leaf, owner)
    known = {s.get_did(): s.public_key_mldsa44() for s in (owner, agent)}
    outcome = Verifier.verify(
        leaf,
        mldsa44_key_resolver=known.get,
        trusted_root=[owner.get_did()],
        replay_store=False,
        require_pinned_did_key=False,
    )
    assert outcome[0] is True, outcome.reason


_DID = "did:web:agent.example"
_GOOD = {"verificationMethod": f"{_DID}#key-1", "proofPurpose": "assertionMethod"}


@pytest.mark.parametrize(
    "proof,issuer",
    [
        (dict(_GOOD, proofPurpose="authentication"), _DID),
        ({"verificationMethod": _GOOD["verificationMethod"]}, _DID),
        (dict(_GOOD, verificationMethod="did:web:other.example#key-1"), _DID),
        ({"proofPurpose": "assertionMethod"}, _DID),
        ([_GOOD], _DID),
        (None, _DID),
        (_GOOD, [_DID]),
        # The issuer is a DID, as the full check needs.
        (dict(_GOOD, verificationMethod="https://a.example#key-1"), "https://a.example"),
        (dict(_GOOD, verificationMethod="did:#key-1"), "did:"),
        (dict(_GOOD, verificationMethod="#key-1"), ""),
        (dict(_GOOD, verificationMethod="a"), "a"),
        # Text that is not valid Unicode.
        (dict(_GOOD, verificationMethod=f"{_DID}#key-1\ud800"), _DID),
        (dict(_GOOD, proofPurpose="assertionMethod\ud800"), _DID),
        (dict(_GOOD, cryptosuite="eddsa-jcs-2022\ud800"), _DID),
        (dict(_GOOD, verificationMethod=f"{_DID}\ud800#key-1"), f"{_DID}\ud800"),
    ],
)
def test_the_binding_rule_refuses(proof, issuer):
    assert data_integrity._proof_bound_to_issuer(_GOOD, _DID)
    assert not data_integrity._proof_bound_to_issuer(proof, issuer)
