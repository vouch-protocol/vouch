#!/usr/bin/env python3
"""
Generate the shared census and commitment vectors.

Python is the reference. Every SDK plays ``vector.json``:

- ``census.build``: enrollment credentials signed by an operator, and the
  census (or the reasons for none) that ``build_census`` gives.
- ``census.chain``: the next period's census from the last one plus signed
  changes.
- ``census.enrollment`` and ``census.decommission``: what a new record says
  about a device. An SDK signs its own, so only the subject is compared.
- ``commit``: Pedersen commitments. The blindings here are test material made
  from a label with SHA-256. Every commitment, sum and opening answer comes
  from ``_pedersen.py``.

Run:

    PYTHONPATH=. python test-vectors/pacing/generate.py          # write
    PYTHONPATH=. python test-vectors/pacing/generate.py --check  # compare
"""

import base64
import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.crypto import data_integrity
from vouch.profiles.pacing import _common, _pedersen, census

OUT = Path(__file__).resolve().parent / "vector.json"
SIGNED_AT = datetime(2026, 1, 1, tzinfo=timezone.utc)
OPERATOR = "did:web:operator.example"
STRANGER = "did:web:stranger.example"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class _Signer:
    """A signer with a fixed seed (test material only, never for real use)."""

    def __init__(self, did: str, seed: int):
        self._raw_priv = Ed25519PrivateKey.from_private_bytes(bytes([seed] * 32))
        self.did = did
        raw = self._raw_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.jwk = json.dumps({"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw)})

    def get_did(self) -> str:
        return self.did

    def verification_method_id(self) -> str:
        return f"{self.did}#key-1"


def _sign(signer: _Signer, kind: str, subject: dict, number: int) -> dict:
    """``base_credential`` with a fixed id, time and proof time, so the file repeats."""
    credential = {
        "@context": [_common.VC_CONTEXT_V2, _common.VOUCH_CONTEXT_V1, _common.PACING_CONTEXT_V1],
        "type": ["VerifiableCredential", kind],
        "id": f"urn:uuid:{uuid.UUID(int=number)}",
        "issuer": signer.did,
        "validFrom": _common.iso(SIGNED_AT),
        "credentialSubject": subject,
    }
    credential["proof"] = data_integrity.build_proof(
        credential, signer._raw_priv, signer.verification_method_id(), created=SIGNED_AT
    )
    return credential


def _enroll(signer, device: str, number: int) -> dict:
    made = census.enroll_device(
        signer,
        device_did=f"did:web:{device}.example",
        device_id=f"serial-{device}",
        hardware_attestation={"vendor": "example", "quote": f"quote-{device}"},
    )
    return _sign(signer, census.ENROLLMENT_TYPE, made["credentialSubject"], number)


def _decommission(signer, device: str, period: str, number: int, bound: str = None) -> dict:
    made = census.decommission_device(
        signer,
        device_did=f"did:web:{device}.example",
        period=period,
        reason="retired",
        census_commitment=bound,
    )
    return _sign(signer, census.DECOMMISSION_TYPE, made["credentialSubject"], number)


def _answer(made, reasons) -> dict:
    if made is None:
        return {"census": None, "reasons": reasons}
    return {
        "census": {
            "operator": made.operator,
            "root": made.root,
            "cardinality": made.cardinality,
            "deviceDids": list(made.device_dids),
            "commitment": made.commitment,
            "commitmentDigest": made.commitment_digest,
        },
        "reasons": reasons,
    }


def _census() -> dict:
    operator = _Signer(OPERATOR, 41)
    stranger = _Signer(STRANGER, 42)
    keys = {OPERATOR: operator.jwk, STRANGER: stranger.jwk}
    a, b, c = (_enroll(operator, name, i) for i, name in enumerate(("gpu-a", "gpu-b", "gpu-c"), 1))
    forged = dict(b, credentialSubject=dict(b["credentialSubject"], deviceId="serial-changed"))
    other = _sign(stranger, census.ENROLLMENT_TYPE, a["credentialSubject"], 9)

    build = []
    for name, enrollments in (
        ("two devices, given in either order", [b, a]),
        ("one device", [a]),
        ("no devices", []),
        ("a device enrolled twice", [a, a]),
        ("a changed record", [a, forged]),
        ("a record another operator signed", [other]),
    ):
        made = census.build_census(OPERATOR, enrollments, keys)
        build.append(
            {"name": name, "operator": OPERATOR, "enrollments": enrollments, **_answer(*made)}
        )

    prior, _ = census.build_census(OPERATOR, [a, b], keys)
    gone = _decommission(operator, "gpu-a", "2026-02", 20, prior.commitment_digest)
    chain = []
    for name, period, enrollments, decommissions, before in (
        ("one device leaves and one joins", "2026-02", [c], [gone], [a, b]),
        ("an old record cannot remove a device", "2026-03", [], [gone], [a, b]),
        (
            "a device not in the census",
            "2026-02",
            [],
            [_decommission(operator, "gpu-z", "2026-02", 21)],
            [a, b],
        ),
        ("a device enrolled again", "2026-02", [a], [], [a, b]),
        ("a shorter prior list", "2026-02", [], [], [a]),
    ):
        made = census.chain_census(
            prior,
            period=period,
            enrollments=enrollments,
            decommissions=decommissions,
            prior_enrollments=before,
            public_keys=keys,
        )
        chain.append(
            {
                "name": name,
                "prior": _answer(prior, [])["census"],
                "period": period,
                "enrollments": enrollments,
                "decommissions": decommissions,
                "priorEnrollments": before,
                **_answer(*made),
                "deviceDids": census.census_device_dids(enrollments),
            }
        )

    return {
        "publicKeys": keys,
        "enrollment": {
            "deviceDid": "did:web:gpu-a.example",
            "deviceId": "serial-gpu-a",
            "hardwareAttestation": {"vendor": "example", "quote": "quote-gpu-a"},
            "subject": dict(a["credentialSubject"]),
        },
        "decommission": {
            "deviceDid": "did:web:gpu-a.example",
            "period": "2026-02",
            "reason": "retired",
            "censusCommitment": prior.commitment_digest,
            "subject": dict(gone["credentialSubject"]),
        },
        "build": build,
        "chain": chain,
    }


def _blinding(label: str) -> int:
    digest = b"".join(hashlib.sha256(f"{label}/{i}".encode()).digest() for i in range(12))
    return int.from_bytes(digest, "big") % (_pedersen.Q - 1) + 1


def _commitments() -> dict:
    encode = _pedersen.encode
    magnitudes = [0, 1, 1000, _pedersen.MAX_MAGNITUDE - 1]
    blindings = [_blinding(f"pacing-vector-{i}") for i in range(len(magnitudes))]
    # A blinding one below q, so that a sum of blindings wraps.
    blindings[2] = _pedersen.Q - 1
    sealed = [_pedersen.commit(m, r) for m, r in zip(magnitudes, blindings)]

    commits = [
        {"magnitude": m, "blinding": encode(r), "commitment": encode(c)}
        for m, r, c in zip(magnitudes, blindings, sealed)
    ]
    total = _pedersen.aggregate(sealed)
    total_blinding = _pedersen.aggregate_blindings(blindings)
    assert _pedersen.verify_opening(total, sum(magnitudes), total_blinding, record_count=4)

    openings = []
    for name, commitment, magnitude, blinding, count in (
        ("the right number", sealed[2], 1000, blindings[2], 1),
        ("another number", sealed[2], 1001, blindings[2], 1),
        ("another blinding", sealed[2], 1000, blindings[1], 1),
        ("a blinding of zero", sealed[2], 1000, 0, 1),
        ("a total of four records", total, sum(magnitudes), total_blinding, 4),
        ("a total too large for one record", total, sum(magnitudes), total_blinding, 1),
        ("no records", sealed[0], 0, blindings[0], 0),
    ):
        openings.append(
            {
                "name": name,
                "commitment": encode(commitment),
                "magnitude": magnitude,
                "blinding": encode(blinding),
                "recordCount": count,
                "valid": _pedersen.verify_opening(
                    commitment, magnitude, blinding, record_count=count
                ),
            }
        )

    return {
        "commit": commits,
        "refused": [
            {
                "name": "too large",
                "magnitude": _pedersen.MAX_MAGNITUDE,
                "blinding": encode(blindings[0]),
            },
            {"name": "blinding of zero", "magnitude": 1, "blinding": encode(0)},
            {"name": "blinding of q", "magnitude": 1, "blinding": encode(_pedersen.Q)},
        ],
        "aggregate": {
            "commitments": [one["commitment"] for one in commits],
            "commitment": encode(total),
            "blindings": [one["blinding"] for one in commits],
            "blinding": encode(total_blinding),
        },
        "openings": openings,
    }


def build() -> str:
    return json.dumps({"census": _census(), "commit": _commitments()}, indent=1) + "\n"


def main() -> int:
    text = build()
    if "--check" in sys.argv[1:]:
        if OUT.read_text() != text:
            print(f"{OUT} is out of date. Run {__file__}")
            return 1
        return 0
    OUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
