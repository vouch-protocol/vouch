"""Python against test-vectors/proof-set/vector.json (the post-quantum proof set).

Each case is verified with both public keys supplied, so post-quantum is
required: both members must be present, exact in type and cryptosuite,
strictly encoded, and verify over the same document.
"""

import json
from datetime import datetime
from pathlib import Path

import pytest

pytest.importorskip("pqcrypto.sign.ml_dsa_44", reason="post-quantum package not installed")

from vouch import data_integrity_hybrid as H  # noqa: E402
from vouch import multikey  # noqa: E402
from vouch.verifier import Verifier, _coerce_ed25519_public_key  # noqa: E402

VECTOR = json.loads(
    (
        Path(__file__).resolve().parent.parent / "test-vectors" / "proof-set" / "vector.json"
    ).read_text(encoding="utf-8")
)
NOW = datetime.fromisoformat(VECTOR["now"].replace("Z", "+00:00"))


@pytest.mark.parametrize("case", VECTOR["cases"], ids=[c["name"] for c in VECTOR["cases"]])
def test_proof_set_case(case):
    outcome = Verifier.verify(
        case["credential"],
        public_key=VECTOR["publicKey"],
        mldsa44_public_key=VECTOR["mldsa44PublicKey"],
        now=NOW,
        replay_store=False,  # vector logic, not replay
    )
    assert outcome[0] is case["valid"], outcome.reason


@pytest.mark.parametrize("case", VECTOR["cases"], ids=[c["name"] for c in VECTOR["cases"]])
def test_verify_dual_agrees_on_sets(case):
    proof = case["credential"]["proof"]
    if not isinstance(proof, list):
        return
    ed = _coerce_ed25519_public_key(VECTOR["publicKey"])
    ml = multikey.decode(VECTOR["mldsa44PublicKey"])[1]
    try:
        got = H.verify_dual(case["credential"], ed25519_public_key=ed, mldsa44_public_key=ml)
    except ValueError:
        got = False
    # The proof set rules beyond the two signatures (purpose, the issuer's
    # verificationMethod) belong to the verifier, so only valid cases must
    # agree in both directions.
    if case["valid"]:
        assert got is True
    elif case["name"] not in ("members_signed_for_authentication", "mldsa_member_other_did"):
        assert got is False


def test_a_classical_verifier_still_checks_the_eddsa_member():
    good = next(c for c in VECTOR["cases"] if c["name"] == "valid_proof_set")["credential"]
    eddsa = next(p for p in good["proof"] if p["cryptosuite"] == "eddsa-jcs-2022")
    classical = {k: v for k, v in good.items() if k != "proof"}
    classical["proof"] = eddsa
    assert (
        Verifier.verify(classical, public_key=VECTOR["publicKey"], now=NOW, replay_store=False)[0]
        is True
    )
