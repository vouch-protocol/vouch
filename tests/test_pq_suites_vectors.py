"""
The post-quantum suite vectors, read by Python:

  test-vectors/slhdsa128-jcs-2024/vector.json   SLH-DSA-SHA2-128s signatures,
      Multikeys, credentials, and the W3C draft's own vector
  test-vectors/proof-set/all-suites.json        a proof set of all three proofs
  test-vectors/require-suites/vector.json       the requireSuites setting

The Rust core wrote these files (core/vouch-core/examples/gen_pq_vectors.rs).
Here every decision case runs through ``vouch.verifier.Verifier.verify`` (by
way of the verify-decision generator's ``decide``, which maps a decision
request onto the reference API), and the primitives through the functions of
``vouch.crypto``.
"""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest

pytest.importorskip("pqcrypto.sign.ml_dsa_44")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.crypto import data_integrity, multikey
from vouch.crypto import data_integrity_hybrid as H

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "test-vectors"


def _load(rel: str):
    return json.loads((VECTORS / rel).read_text(encoding="utf-8"))


def _decide():
    spec = importlib.util.spec_from_file_location(
        "verify_decision_generate", VECTORS / "verify-decision" / "generate.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.decide


decide = _decide()
SLH = _load("slhdsa128-jcs-2024/vector.json")
ALL = _load("proof-set/all-suites.json")
REQUIRE = _load("require-suites/vector.json")


def _b64(text: str) -> bytes:
    return base64.b64decode(text)


def _check(case, request):
    got = decide(request)
    want = case["expect"]
    if "error" in want:
        assert got == want
    else:
        assert (got["valid"], got["reason"]) == (want["valid"], want["reason"])


# ---------------------------------------------------------------------------
# slhdsa128-jcs-2024
# ---------------------------------------------------------------------------


def test_the_suite_constants_match_the_vector():
    assert SLH["cryptosuite"] == H.CRYPTOSUITE_SLHDSA128 == "slhdsa128-jcs-2024"
    assert SLH["sizes"] == {
        "publicKey": H.SLHDSA128_PUBLIC_KEY_SIZE,
        "secretKey": H.SLHDSA128_SECRET_KEY_SIZE,
        "signature": H.SLHDSA128_SIGNATURE_SIZE,
    }
    assert multikey.SLHDSA128_PUB_PREFIX == bytes([0xA0, 0x24])
    assert multikey.SLHDSA128_PRIV_PREFIX == bytes([0x9D, 0x26])
    assert len(SLH["signatureCases"]) >= 10 and len(SLH["credentialCases"]) >= 10


@pytest.mark.parametrize("case", SLH["signatureCases"], ids=lambda c: c["name"])
def test_slhdsa128_signature_cases(case):
    valid = H.slhdsa128_verify(
        _b64(case["publicKey_b64"]), _b64(case["message_b64"]), _b64(case["signature_b64"])
    )
    assert valid is case["valid"]


def test_the_saved_key_signs_and_its_halves_belong_together():
    public, secret = _b64(SLH["keys"]["publicKey_b64"]), _b64(SLH["keys"]["secretKey_b64"])
    assert H.slhdsa128_public_key(secret) == public
    assert multikey.encode_slhdsa128_public(public) == SLH["keys"]["publicKeyMultibase"]
    signature = H.slhdsa128_sign(secret, b"a new message")
    assert len(signature) == H.SLHDSA128_SIGNATURE_SIZE
    assert H.slhdsa128_verify(public, b"a new message", signature) is True
    assert H.slhdsa128_verify(public, b"another message", signature) is False
    # Signing is hedged: two signatures over one message differ.
    assert H.slhdsa128_sign(secret, b"a new message") != signature
    # A secret key whose public half was swapped for another key's is refused.
    other = _b64(SLH["otherKeys"]["publicKey_b64"])
    with pytest.raises(ValueError):
        H.slhdsa128_public_key(secret[:32] + other)
    with pytest.raises(ValueError):
        H.slhdsa128_sign(secret[:32] + other, b"m")
    with pytest.raises(ValueError):
        H.slhdsa128_public_key(secret[:63])


def test_a_fresh_key_pair_round_trips():
    public, secret = H.generate_slhdsa128_keypair()
    assert (len(public), len(secret)) == (32, 64) and secret[32:] == public
    signature = H.slhdsa128_sign(secret, b"m")
    assert H.slhdsa128_verify(public, b"m", signature)
    assert not H.slhdsa128_verify(_b64(SLH["keys"]["publicKey_b64"]), b"m", signature)


@pytest.mark.parametrize("case", SLH["multikeyCases"], ids=lambda c: c["name"])
def test_slhdsa128_multikey_cases(case):
    try:
        algorithm, raw = multikey.decode(case["multikey"])
    except ValueError:
        assert case["valid"] is False
        return
    assert case["valid"] is True
    assert (algorithm, raw) == (multikey.SLHDSA128, _b64(SLH["keys"]["publicKey_b64"]))


@pytest.mark.parametrize("case", SLH["credentialCases"], ids=lambda c: c["name"])
def test_slhdsa128_credential_cases(case):
    _check(case, case["request"])


def test_the_w3c_draft_vector_verifies():
    """The draft's own signed credential, unchanged: its key decodes as the
    Multikey the draft gives, and its signature verifies over hashData."""
    draft = SLH["w3cDraftVector"]
    algorithm, public = multikey.decode(draft["publicKeyMultibase"])
    assert algorithm == multikey.SLHDSA128 and public.hex() == draft["publicKeyHex"]
    signed = draft["signedCredential"]
    proof = dict(signed["proof"])
    assert proof["cryptosuite"] == H.CRYPTOSUITE_SLHDSA128
    signature = H.decode_slhdsa128_proof_value(proof.pop("proofValue"))
    base = {k: v for k, v in signed.items() if k != "proof"}
    signing_input = data_integrity.hash_data(base, proof)
    assert H.slhdsa128_verify(public, signing_input, signature) is True
    assert H.slhdsa128_verify(public, signing_input[::-1], signature) is False


# ---------------------------------------------------------------------------
# A proof set of all three suites
# ---------------------------------------------------------------------------


# The proofs of the all-suites vector, in proof-set order.
THREE_SUITES = [H.CRYPTOSUITE_EDDSA, H.CRYPTOSUITE_MLDSA44, H.CRYPTOSUITE_SLHDSA128]


def _keys(vector):
    ed = Ed25519PublicKey.from_public_bytes(multikey.decode(vector["publicKey"])[1])
    return (
        ed,
        multikey.decode(vector["mldsaPublicKey"])[1],
        multikey.decode(vector["slhdsa128PublicKey"])[1],
    )


@pytest.mark.parametrize("case", ALL["cases"], ids=lambda c: c["name"])
def test_all_suites_cases(case):
    _check(case, case["request"])


def test_the_proof_set_helpers_on_all_three_proofs():
    credential = ALL["credential"]
    ed, ml, slh = _keys(ALL)
    assert H.proof_suites(credential) == THREE_SUITES
    assert H.verify_proof_set(
        credential, ed25519_public_key=ed, mldsa_public_key=ml, slhdsa128_public_key=slh
    )
    # A post-quantum proof with no key to check it fails the set.
    assert not H.verify_proof_set(credential, ed25519_public_key=ed, mldsa_public_key=ml)
    assert not H.verify_proof_set(credential, ed25519_public_key=ed, slhdsa128_public_key=slh)
    assert not H.verify_dual(credential, ed25519_public_key=ed, mldsa_public_key=ml)
    # Another key, and a truncated SLH-DSA proofValue.
    other = _b64(SLH["otherKeys"]["publicKey_b64"])
    assert not H.verify_proof_set(
        credential, ed25519_public_key=ed, mldsa_public_key=ml, slhdsa128_public_key=other
    )
    short = json.loads(json.dumps(credential))
    short["proof"][2]["proofValue"] = short["proof"][2]["proofValue"][:-4]
    with pytest.raises(ValueError):
        H.verify_proof_set(
            short, ed25519_public_key=ed, mldsa_public_key=ml, slhdsa128_public_key=slh
        )


def _set_case_credential(case):
    """The vector's credential with the case's members as its proof array."""
    own = {p["cryptosuite"]: p for p in ALL["credential"]["proof"]}
    credential = dict(ALL["credential"])
    credential["proof"] = [own[m] if m in own else ALL["extraProofs"][m] for m in case["members"]]
    return credential


def test_the_set_cases_are_the_full_list():
    assert len(ALL["setCases"]) >= 20


@pytest.mark.parametrize("case", ALL["setCases"], ids=lambda c: c["name"])
def test_the_proof_set_primitive_refuses_what_is_not_a_proof_set(case):
    credential = _set_case_credential(case)
    ed, ml, slh = _keys(ALL)
    got = H.verify_proof_set(
        credential,
        ed25519_public_key=ed,
        mldsa_public_key=ml if H.CRYPTOSUITE_MLDSA44 in case["keys"] else None,
        slhdsa128_public_key=slh if H.CRYPTOSUITE_SLHDSA128 in case["keys"] else None,
    )
    assert got is case["valid"]
    assert H.verify_dual(credential, ed25519_public_key=ed, mldsa_public_key=ml) is case["dual"]


def test_a_member_that_is_not_an_object_is_refused():
    credential = dict(ALL["credential"])
    credential["proof"] = list(ALL["credential"]["proof"]) + ["x"]
    ed, ml, slh = _keys(ALL)
    assert not H.verify_proof_set(
        credential, ed25519_public_key=ed, mldsa_public_key=ml, slhdsa128_public_key=slh
    )


# ---------------------------------------------------------------------------
# requireSuites
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", REQUIRE["cases"], ids=lambda c: c["name"])
def test_require_suites_cases(case):
    request = dict(case["request"], credential=REQUIRE["credentials"][case["credential"]])
    _check(case, request)


def test_the_require_suites_reason_is_fixed():
    assert REQUIRE["reason"] == H.REASON_REQUIRED_SUITE_MISSING
    assert REQUIRE["suites"] == THREE_SUITES
    assert all(suite in H.PROOF_SET_SUITES for suite in THREE_SUITES)
    assert len(REQUIRE["cases"]) >= 30
