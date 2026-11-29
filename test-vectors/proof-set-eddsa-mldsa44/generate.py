"""
Generate the proof-set vector (test-vectors/proof-set-eddsa-mldsa44/vector.json).

A proof set is two separate Data Integrity proofs on one credential: an
eddsa-jcs-2022 proof (Ed25519, base58btc "z" proofValue) and an
mldsa44-jcs-2024 proof (ML-DSA-44, base64url "u" proofValue). Each proof is
computed over the same unsecured document with only its own proof options,
so each can be checked on its own. It is NOT a composite signature.

Every implementation verifies each case with the Ed25519 and ML-DSA-44 public
keys below, requiring BOTH proofs to be present and valid, and must return
"expected" (true = the proof set verifies).

ML-DSA-44 key generation and signing are not reproducible from a seed in every
library, so the ML-DSA-44 key pair is generated once and the signed
credential is stored; regenerating writes a new, equally valid file. The
Ed25519 key comes from the fixed seed.

Run from the repository root:

    PYTHONPATH=. python test-vectors/proof-set-eddsa-mldsa44/generate.py
"""

import base64
import copy
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import vc
from vouch.data_integrity_hybrid import generate_mldsa44_keypair, sign_dual, verify_dual

SEED = bytes(31) + b"\x02"
ISSUER = "did:web:proofset.example"
ED_VM = ISSUER + "#key-1"
ML_VM = ISSUER + "#key-1-mldsa44"
CREATED = datetime(2026, 4, 26, 10, 0, tzinfo=timezone.utc)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def main() -> None:
    ed_priv = Ed25519PrivateKey.from_private_bytes(SEED)
    ed_pub = ed_priv.public_key()
    ed_raw = ed_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ml_pub, ml_sec = generate_mldsa44_keypair()

    unsigned = vc.build_vouch_credential(
        issuer_did=ISSUER,
        intent={
            "action": "read_database",
            "target": "users_table",
            "resource": "https://api.example.com/v1/users",
        },
        valid_from=CREATED,
        valid_seconds=300,
        credential_id="urn:uuid:00000000-0000-4000-8000-0000000000aa",
    )
    signed = sign_dual(
        unsigned,
        ed25519_private_key=ed_priv,
        mldsa44_secret_key=ml_sec,
        ed25519_verification_method=ED_VM,
        mldsa44_verification_method=ML_VM,
        created=CREATED,
    )
    ed_proof, ml_proof = signed["proof"]

    def with_proofs(proofs):
        doc = copy.deepcopy(signed)
        doc["proof"] = proofs
        return doc

    tampered = copy.deepcopy(signed)
    tampered["credentialSubject"]["intent"]["action"] = "drop_database"

    def flip(value: str) -> str:
        body = value[1:]
        swap = "B" if body[10] != "B" else "C"
        return value[0] + body[:10] + swap + body[11:]

    bad_ml = dict(ml_proof, proofValue=flip(ml_proof["proofValue"]))
    bad_ed = dict(ed_proof, proofValue=flip(ed_proof["proofValue"]))

    cases = [
        ("valid_proof_set", signed, True),
        ("proofs_in_reverse_order", with_proofs([ml_proof, ed_proof]), True),
        ("tampered_credential", tampered, False),
        ("ed25519_proof_only", with_proofs([ed_proof]), False),
        ("mldsa44_proof_only", with_proofs([ml_proof]), False),
        ("ed25519_proof_as_a_single_object", with_proofs(ed_proof), False),
        ("mldsa44_signature_altered", with_proofs([ed_proof, bad_ml]), False),
        ("ed25519_signature_altered", with_proofs([bad_ed, ml_proof]), False),
        ("mldsa44_proof_twice_no_ed25519", with_proofs([ml_proof, ml_proof]), False),
        (
            "good_proof_set_plus_an_altered_ed25519_proof",
            with_proofs([ed_proof, ml_proof, bad_ed]),
            False,
        ),
    ]
    out_cases = []
    for name, credential, expected in cases:
        try:
            got = verify_dual(credential, ed25519_public_key=ed_pub, mldsa44_public_key=ml_pub)
        except ValueError:
            got = False
        if got is not expected:
            raise SystemExit(f"{name}: python gives {got}, expected {expected}")
        out_cases.append({"name": name, "credential": credential, "expected": expected})

    vector = {
        "description": (
            "Proof set: two separate Data Integrity proofs (eddsa-jcs-2022 and "
            "mldsa44-jcs-2024) on one credential, each over the same unsecured document "
            "with its own proof options. Verify every case with ed25519.public_key_b64 "
            "and mldsa44.public_key_b64, requiring both proofs present and every "
            "recognized proof valid; expected true means the proof set verifies. A "
            "malformed proof set counts as false."
        ),
        "version": "1.0",
        "issuer": ISSUER,
        "ed25519": {
            "seed_b64": _b64(SEED),
            "public_key_b64": _b64(ed_raw),
            "verification_method": ED_VM,
        },
        "mldsa44": {"public_key_b64": _b64(ml_pub), "verification_method": ML_VM},
        "cases": out_cases,
    }
    out = Path(__file__).parent / "vector.json"
    out.write_text(json.dumps(vector, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out}: {len(out_cases)} cases, {out.stat().st_size} bytes")


if __name__ == "__main__":
    main()
