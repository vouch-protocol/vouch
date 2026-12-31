"""Generate proof_reference_vector.json: the reference one robot record
carries to another signed record (a wear attestation's prevProof, a consent
evidence's consentTokenRefs, a handover acknowledgement's handoverRef).

- One proof: its proofValue.
- The proof set of the Ed25519 proof and one ML-DSA proof: "u" + base64url
  (no padding) of SHA-256 over the JCS form of {cryptosuite: proofValue} for
  both members.
- Anything else: null.

The rule is computed here on its own (hashlib and sorted-key JSON, which is
JCS for these ASCII strings), so every SDK checks its answer against it.

    python3 test-vectors/robotics/proof_reference_generate.py
"""

import base64
import hashlib
import json
import os

ED = "z" + "3" * 86
ML = "u" + "A" * 3226
ML65 = "u" + "B" * 4412


def proof(suite: str, value: str) -> dict:
    return {
        "type": "DataIntegrityProof",
        "cryptosuite": suite,
        "created": "2026-01-01T00:00:00Z",
        "verificationMethod": "did:web:robot.example#key-1",
        "proofPurpose": "assertionMethod",
        "proofValue": value,
    }


def reference(record: dict):
    p = record.get("proof")
    if isinstance(p, dict):
        v = p.get("proofValue")
        return v if isinstance(v, str) and v else None
    if not isinstance(p, list) or len(p) != 2:
        return None
    suites = {}
    for m in p:
        if not isinstance(m, dict):
            return None
        s, v = m.get("cryptosuite"), m.get("proofValue")
        if not isinstance(s, str) or not isinstance(v, str) or not v or s in suites:
            return None
        suites[s] = v
    if "eddsa-jcs-2022" not in suites or not any(s.startswith("mldsa") for s in suites):
        return None
    text = json.dumps(suites, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return "u" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def main() -> None:
    ed = proof("eddsa-jcs-2022", ED)
    ml = proof("mldsa44-jcs-2024", ML)
    ml65 = proof("mldsa65-jcs-2024", ML65)
    records = [
        ("one Ed25519 proof", {"proof": ed}),
        ("the Ed25519 and ML-DSA-44 proof set", {"proof": [ed, ml]}),
        ("the same set in the other order", {"proof": [ml, ed]}),
        ("the Ed25519 and ML-DSA-65 proof set", {"proof": [ed, ml65]}),
        ("the set stripped to its Ed25519 proof", {"proof": [ed]}),
        (
            "the set with its ML-DSA proof changed",
            {"proof": [ed, proof("mldsa44-jcs-2024", ML[:-1] + "B")]},
        ),
        (
            "the set with its Ed25519 proof changed",
            {"proof": [proof("eddsa-jcs-2022", ED[:-1] + "4"), ml]},
        ),
        ("two Ed25519 proofs", {"proof": [ed, ed]}),
        ("the ML-DSA proof alone in a list", {"proof": [ml]}),
        ("three proofs", {"proof": [ed, ml, ml65]}),
        ("an empty proof list", {"proof": []}),
        ("an empty proof value", {"proof": proof("eddsa-jcs-2022", "")}),
        ("no proof", {}),
    ]
    cases = [{"name": n, "record": r, "expect": reference(r)} for n, r in records]
    by = {c["name"]: c["expect"] for c in cases}
    # The rule's promises, checked as the vector is made.
    assert by["the Ed25519 and ML-DSA-44 proof set"] == by["the same set in the other order"]
    assert by["the set stripped to its Ed25519 proof"] is None
    assert by["one Ed25519 proof"] == ED
    for n in ("the set with its ML-DSA proof changed", "the set with its Ed25519 proof changed"):
        assert by[n] != by["the Ed25519 and ML-DSA-44 proof set"]
    doc = {
        "description": "The reference a robot record carries to another signed record: one proof gives its proofValue; the Ed25519 and ML-DSA proof set gives u + base64url SHA-256 of JCS {cryptosuite: proofValue}; anything else null. Called as proof_reference {params: {record}}.",
        "cases": cases,
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proof_reference_vector.json")
    with open(out, "w") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
