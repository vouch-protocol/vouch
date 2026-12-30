"""Python runs the shared justification vector (the other SDKs run the same file)."""

import base64
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch import Signer
from vouch.profiles.reasoning import (
    REASON_JUSTIFICATION_INTENT_MISMATCH,
    ReasonedActionError,
    check_reasoned_action,
    sign_reasoned_action,
    verify_justification,
    verify_reasoned_action,
)
from vouch.timefmt import parse_protocol_time

FOLDER = Path(__file__).resolve().parent.parent / "test-vectors" / "justification"
VECTOR = json.loads((FOLDER / "vector.json").read_text(encoding="utf-8"))
AGENT = Ed25519PublicKey.from_public_bytes(base64.b64decode(VECTOR["public_key_b64"]))
SIGNED_AT = parse_protocol_time(VECTOR["signed_at"])
MLDSA = VECTOR["mldsa_public_multikey"]
# Every credential of the vector carries both proofs, so this runs with the
# real post-quantum defaults.
pytestmark = pytest.mark.post_quantum_default


def _signer():
    def b64u(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "d": b64u(base64.b64decode(VECTOR["seed_b64"])),
        "x": b64u(base64.b64decode(VECTOR["public_key_b64"])),
    }
    mldsa = (
        base64.b64decode(VECTOR["mldsa_public_key_b64"]),
        base64.b64decode(VECTOR["mldsa_secret_key_b64"]),
    )
    return Signer(private_key=json.dumps(jwk), did=VECTOR["did"], mldsa_keypair=mldsa)


def test_the_vector_is_what_the_generator_writes():
    spec = importlib.util.spec_from_file_location("gen_justification", FOLDER / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # The generator makes a new ML-DSA key each run: give it the vector's.
    module.MLDSA_PUBLIC = base64.b64decode(VECTOR["mldsa_public_key_b64"])
    module.MLDSA_SECRET = base64.b64decode(VECTOR["mldsa_secret_key_b64"])
    built = json.loads(json.dumps(module.build()))
    assert _without_mldsa_signatures(built) == _without_mldsa_signatures(VECTOR)


def _without_mldsa_signatures(vector):
    """ML-DSA signing is randomized, so those values differ on every run. The
    verify cases below check each one in the file."""
    out = json.loads(json.dumps(vector))
    for case in out["verify"]:
        ed25519, mldsa = case["credential"]["proof"]
        assert mldsa.pop("proofValue")
    return out


@pytest.mark.parametrize("case", VECTOR["sign"], ids=lambda c: c["name"])
def test_signing(case):
    def sign():
        return sign_reasoned_action(
            _signer(),
            intent=case["intent"],
            justification=case["justification"],
            valid_from=SIGNED_AT,
        )

    if case["expected_reason"] is None:
        subject = sign()["credentialSubject"]
        assert subject["justification"]["commitment"]["digest"] == case["expected_digest"]
    else:
        assert case["expected_reason"] == REASON_JUSTIFICATION_INTENT_MISMATCH
        with pytest.raises(ReasonedActionError, match="^" + case["expected_reason"]):
            sign()


@pytest.mark.parametrize("case", VECTOR["verify"], ids=lambda c: c["name"])
def test_verifying(case):
    credential = case["credential"]
    expected = case["expected_reason"]
    check = check_reasoned_action(credential, AGENT, now=SIGNED_AT, mldsa_public_key=MLDSA)
    if expected == "missing_commitment":
        assert check == expected
        subject = credential["credentialSubject"]
    else:
        # The signature is good: only opening the justification shows the rest.
        assert check is None
        _, subject = verify_reasoned_action(
            credential, AGENT, now=SIGNED_AT, mldsa_public_key=MLDSA
        )
    got = verify_justification(case["justification"], subject, resolver=case["records"].get)
    assert got == (expected is None, expected)
