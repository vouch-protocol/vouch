"""Python runs the shared eddsa-jcs-2022, BitstringStatusList and proof-set vectors."""

import base64
import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from vouch import data_integrity
from vouch.status_list import StatusList, StatusListError, verify_status
from vouch.timefmt import parse_protocol_time

VECTORS = Path(__file__).resolve().parent.parent / "test-vectors"


def _load(*parts):
    return json.loads(VECTORS.joinpath(*parts).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# data-integrity-eddsa-jcs-2022
# ---------------------------------------------------------------------------

EDDSA = _load("data-integrity-eddsa-jcs-2022", "vector.json")


def _eddsa_keys():
    seed = base64.b64decode(EDDSA["ed25519"]["seed_b64"])
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(EDDSA["ed25519"]["public_key_b64"]))
    return priv, pub


def test_eddsa_seed_gives_the_published_key():
    priv, pub = _eddsa_keys()
    assert priv.public_key().public_bytes_raw() == pub.public_bytes_raw()


def test_eddsa_reproduces_proof_value():
    priv, _ = _eddsa_keys()
    proof = data_integrity.build_proof(
        EDDSA["unsigned_credential"],
        priv,
        EDDSA["verificationMethod"],
        created=parse_protocol_time(EDDSA["created"]),
    )
    assert proof["proofValue"] == EDDSA["proofValue"]
    assert proof == EDDSA["signed_credential"]["proof"]


def test_eddsa_signed_credential_verifies():
    _, pub = _eddsa_keys()
    assert data_integrity.verify_proof(EDDSA["signed_credential"], pub)


def test_eddsa_full_verifier_inside_the_window():
    from vouch.verifier import Verifier

    _, pub = _eddsa_keys()
    now = parse_protocol_time(EDDSA["signed_credential"]["validFrom"])
    ok, passport = Verifier.verify(EDDSA["signed_credential"], public_key=pub, now=now)
    assert ok and passport is not None


@pytest.mark.parametrize(
    "path",
    [
        ("credentialSubject", "intent", "action"),
        ("validUntil",),
        ("issuer",),
    ],
)
def test_eddsa_tampering_is_caught(path):
    _, pub = _eddsa_keys()
    cred = copy.deepcopy(EDDSA["signed_credential"])
    node = cred
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = node[path[-1]] + "x"
    try:
        ok = data_integrity.verify_proof(cred, pub)
    except ValueError:
        ok = False
    assert not ok


# ---------------------------------------------------------------------------
# bitstring-status-list (the canonical encoding vector)
# ---------------------------------------------------------------------------

BSL = _load("bitstring-status-list", "vector.json")


def test_status_list_encoding_is_byte_identical():
    lst = StatusList(status_list_id=BSL["status_list_id"], status_purpose=BSL["status_purpose"])
    for index in BSL["revoked_indices"]:
        lst.revoke(index)
    assert lst.length == BSL["bitstring_length_bits"]
    assert lst.encode() == BSL["expected_encoded_list"]
    assert (
        BSL["status_list_credential"]["credentialSubject"]["encodedList"]
        == (BSL["expected_encoded_list"])
    )


def test_status_list_decodes_the_same_bits():
    lst = StatusList.decode(
        BSL["expected_encoded_list"],
        status_list_id=BSL["status_list_id"],
        status_purpose=BSL["status_purpose"],
    )
    for index in BSL["revoked_indices"]:
        assert lst.get_status(index) is True
    for index in BSL["active_indices_sample"]:
        assert lst.get_status(index) is False


def test_status_list_sample_entries():
    credential = BSL["status_list_credential"]
    assert verify_status(
        credential_status=BSL["sample_credential_status_revoked"],
        status_list_credential=credential,
    )
    assert not verify_status(
        credential_status=BSL["sample_credential_status_active"],
        status_list_credential=credential,
    )
    out_of_range = dict(BSL["sample_credential_status_active"], statusListIndex="131072")
    with pytest.raises(StatusListError):
        verify_status(credential_status=out_of_range, status_list_credential=credential)


# ---------------------------------------------------------------------------
# proof-set-eddsa-mldsa44
# ---------------------------------------------------------------------------

PROOF_SET = _load("proof-set-eddsa-mldsa44", "vector.json")


@pytest.mark.parametrize("case", PROOF_SET["cases"], ids=lambda c: c["name"])
def test_proof_set_case(case):
    pytest.importorskip("pqcrypto")
    from vouch.data_integrity_hybrid import verify_dual

    ed = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(PROOF_SET["ed25519"]["public_key_b64"])
    )
    ml = base64.b64decode(PROOF_SET["mldsa44"]["public_key_b64"])
    try:
        got = verify_dual(case["credential"], ed25519_public_key=ed, mldsa44_public_key=ml)
    except ValueError:
        got = False
    assert got is case["expected"]


def test_proof_set_seed_gives_the_published_key():
    seed = base64.b64decode(PROOF_SET["ed25519"]["seed_b64"])
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    assert base64.b64encode(pub).decode() == PROOF_SET["ed25519"]["public_key_b64"]
