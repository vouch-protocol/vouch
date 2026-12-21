"""Python runs the shared issuance vector (the Rust core runs the same file).

Every request is signed again by the reference Signer with its clock fixed at
the request's ``now``: the credential (or the refusal) must be the stored one.
An ML-DSA-44 signature is randomized, so for a post-quantum proof set that
proofValue is verified instead of compared.
"""

import base64
import copy
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent / "test-vectors" / "issuance"
VECTOR = json.loads((ROOT / "vector.json").read_text(encoding="utf-8"))

_spec = importlib.util.spec_from_file_location("issuance_generate", ROOT / "generate.py")
_generate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_generate)


def _without_ml_value(cred):
    out = copy.deepcopy(cred)
    if isinstance(out.get("proof"), list):
        for p in out["proof"]:
            if p.get("cryptosuite") == "mldsa44-jcs-2024":
                p.pop("proofValue", None)
    return out


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_case(case):
    req, expect = case["request"], case["expect"]
    got = _generate.issue(req)
    if "error" in expect or not req.get("postQuantum"):
        assert got == expect
        return
    from vouch.crypto import data_integrity_hybrid

    assert _without_ml_value(got["credential"]) == _without_ml_value(expect["credential"])
    ed = Ed25519PrivateKey.from_private_bytes(base64.b64decode(req["ed25519Seed"])).public_key()
    ml = base64.b64decode(req["mldsa44PublicKey"])
    for cred in (got["credential"], expect["credential"]):
        assert data_integrity_hybrid.verify_dual(cred, ed25519_public_key=ed, mldsa44_public_key=ml)


def test_parent_checks_are_current():
    assert len(VECTOR["parentChecks"]) > 30
    assert _generate.parent_checks(VECTOR["cases"]) == VECTOR["parentChecks"]
