"""Write test-vectors/proof-set/vector.json from the Python reference.

Run from the repository root:  python3 test-vectors/proof-set/generate.py

A post-quantum Vouch Credential carries a proof set: two separate Data
Integrity proofs over the same document, one eddsa-jcs-2022 (Ed25519) and one
mldsa44-jcs-2024 (ML-DSA-44). Each is computed with its own proof
configuration; a verifier that requires post-quantum checks both.

The keys are the ones in test-vectors/hybrid-eddsa-mldsa44/vector.json (the
Ed25519 seed and the ML-DSA-44 key pair), so every implementation already has
them. Ed25519 signatures are deterministic; ML-DSA-44 signing is randomized,
so a re-run writes new ML-DSA-44 proof values and every run's output is an
equally valid vector.
"""

import base64
import copy
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from vouch.crypto import data_integrity_hybrid as H, multikey
from vouch import credential as vc
from vouch.crypto.ed25519_check import raw_public_key  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
HYBRID = os.path.join(HERE, "..", "hybrid-eddsa-mldsa44", "vector.json")
DID = "did:web:proof-set.example"
ED_VM = DID + "#key-1"
ML_VM = DID + "#key-2"
NOW = datetime(2026, 11, 29, 0, 0, 0, tzinfo=timezone.utc)
CREATED = NOW - timedelta(seconds=60)
INTENT = {"action": "read", "target": "users", "resource": "https://api.example.com/v1/users"}


def _keys():
    with open(HYBRID, encoding="utf-8") as f:
        hybrid = json.load(f)
    seed = base64.b64decode(hybrid["ed25519"]["seed_b64"])
    ml_public = base64.b64decode(hybrid["mldsa44"]["public_key_b64"])
    ml_secret = base64.b64decode(hybrid["mldsa44"]["secret_key_b64"])
    return Ed25519PrivateKey.from_private_bytes(seed), ml_public, ml_secret


def _credential(credential_id: str, intent=None):
    return vc.build_vouch_credential(
        DID,
        dict(intent or INTENT),
        credential_id=credential_id,
        valid_from=CREATED,
        valid_seconds=300,
    )


def _signed(ed_sk, ml_sk, credential_id: str, intent=None, proof_purpose="assertionMethod"):
    return H.sign_dual(
        _credential(credential_id, intent),
        ed25519_private_key=ed_sk,
        mldsa44_secret_key=ml_sk,
        ed25519_verification_method=ED_VM,
        mldsa44_verification_method=ML_VM,
        proof_purpose=proof_purpose,
        created=CREATED,
    )


def _member(credential, suite_prefix):
    return next(p for p in credential["proof"] if p["cryptosuite"].startswith(suite_prefix))


def _non_canonical_b64u(value: str) -> str:
    """The same bytes, with the unused low bits of the last character set."""
    body = value[1:]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(body[-1])
    # 2420 bytes leave 2 unused bits in the last of 3227 characters.
    changed = alphabet[(last & ~0b11) | 0b01]
    assert changed != body[-1]
    return "u" + body[:-1] + changed


def cases(ed_sk, ml_sk):
    out = []

    def add(name, credential, valid, note):
        out.append({"name": name, "note": note, "credential": credential, "valid": valid})

    good = _signed(ed_sk, ml_sk, "urn:uuid:00000000-0000-4000-8000-0000000000b1")
    add("valid_proof_set", good, True, "both proofs verify")

    reordered = copy.deepcopy(good)
    reordered["proof"] = list(reversed(reordered["proof"]))
    add("valid_proof_set_reordered", reordered, True, "the order of the members does not matter")

    stripped = copy.deepcopy(good)
    stripped["proof"] = [_member(good, "eddsa")]
    add("stripped_mldsa_member", stripped, False, "the ML-DSA-44 member was removed")

    single = copy.deepcopy(good)
    single["proof"] = _member(good, "eddsa")
    add(
        "stripped_to_single_eddsa_proof",
        single,
        False,
        "the set was replaced by its Ed25519 member alone; refused when post-quantum is required",
    )

    only_ml = copy.deepcopy(good)
    only_ml["proof"] = [_member(good, "mldsa")]
    add("stripped_eddsa_member", only_ml, False, "the Ed25519 member was removed")

    other = _signed(
        ed_sk,
        ml_sk,
        "urn:uuid:00000000-0000-4000-8000-0000000000b2",
        intent=dict(INTENT, action="delete"),
    )
    swapped = copy.deepcopy(good)
    swapped["proof"] = [_member(good, "eddsa"), _member(other, "mldsa")]
    add(
        "swapped_mldsa_member", swapped, False, "the ML-DSA-44 member was made for another document"
    )

    swapped_ed = copy.deepcopy(good)
    swapped_ed["proof"] = [_member(other, "eddsa"), _member(good, "mldsa")]
    add(
        "swapped_eddsa_member",
        swapped_ed,
        False,
        "the Ed25519 member was made for another document",
    )

    wrong_type = copy.deepcopy(good)
    _member(wrong_type, "mldsa")["type"] = "Ed25519Signature2020"
    add(
        "mldsa_member_wrong_type",
        wrong_type,
        False,
        "the ML-DSA-44 member's type is not DataIntegrityProof",
    )

    wrong_suite = copy.deepcopy(good)
    _member(wrong_suite, "mldsa")["cryptosuite"] = "MLDSA44-JCS-2024"
    add("mldsa_member_unknown_cryptosuite", wrong_suite, False, "cryptosuite names match exactly")

    lax = copy.deepcopy(good)
    member = _member(lax, "mldsa")
    member["proofValue"] = _non_canonical_b64u(member["proofValue"])
    add(
        "mldsa_proof_value_non_canonical", lax, False, "unused trailing base64url bits are not zero"
    )

    padded = copy.deepcopy(good)
    member = _member(padded, "mldsa")
    member["proofValue"] = member["proofValue"] + "="
    add("mldsa_proof_value_padded", padded, False, "base64url is written without padding")

    base58 = copy.deepcopy(good)
    member = _member(base58, "mldsa")
    member["proofValue"] = "z" + multikey._b58encode(H._b64u_decode(member["proofValue"][1:]))
    add(
        "mldsa_proof_value_base58",
        base58,
        False,
        "an ML-DSA-44 member's proofValue is base64url ('u') only",
    )

    short = copy.deepcopy(good)
    member = _member(short, "mldsa")
    member["proofValue"] = "u" + H._b64u_encode(H._b64u_decode(member["proofValue"][1:])[:-1])
    add("mldsa_proof_value_truncated", short, False, "the ML-DSA-44 signature is 2420 bytes")

    leading = copy.deepcopy(good)
    member = _member(leading, "eddsa")
    member["proofValue"] = "z1" + member["proofValue"][1:]
    add(
        "eddsa_proof_value_leading_zero",
        leading,
        False,
        "the Ed25519 signature is exactly 64 bytes",
    )

    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["intent"]["resource"] = "https://api.example.com/v1/admin"
    add("tampered_document", tampered, False, "the document changed after signing")

    purpose = _signed(
        ed_sk,
        ml_sk,
        "urn:uuid:00000000-0000-4000-8000-0000000000b3",
        proof_purpose="authentication",
    )
    add(
        "members_signed_for_authentication",
        purpose,
        False,
        "both members must be for assertionMethod",
    )

    foreign = copy.deepcopy(good)
    _member(foreign, "mldsa")["verificationMethod"] = "did:web:someone-else.example#key-2"
    add(
        "mldsa_member_other_did",
        foreign,
        False,
        "every member's verificationMethod is the issuer's",
    )
    return out


def main() -> None:
    ed_sk, ml_public, ml_secret = _keys()
    ed_public = raw_public_key(ed_sk.public_key())
    vector = {
        "description": (
            "Post-quantum proof set: a Vouch Credential whose proof is an array of two "
            "separate proofs, eddsa-jcs-2022 and mldsa44-jcs-2024, over the same document. "
            "For each case verify the credential at `now` with publicKey (Ed25519) and "
            "mldsa44PublicKey (ML-DSA-44) supplied, so post-quantum is required; `valid` is "
            "the expected answer. The keys are those of test-vectors/hybrid-eddsa-mldsa44."
        ),
        "version": "1.0",
        "spec": "Specification 13.2 (dual-proof profile)",
        "now": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "publicKey": multikey.encode_ed25519_public(ed_public),
        "mldsa44PublicKey": multikey.encode_mldsa44_public(ml_public),
        "cases": cases(ed_sk, ml_secret),
    }
    path = os.path.join(HERE, "vector.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")
    print(f"wrote {path}: {len(vector['cases'])} cases")


if __name__ == "__main__":
    main()
