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
  from ``_pedersen.py``, reading each text with its ``decode``. The Rust core
  plays these through the ``pacing.commit`` rules that every SDK reaches.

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
# Number text in digits other than ASCII. Python's int() and float() read
# these; the core does not, so the pacing readers refuse them everywhere.
OTHER_DIGITS = (
    ("Arabic-Indic digits", "\u0660.\u0665"),
    ("full-width digits", "\uff11\uff10"),
    ("a mathematical bold digit", "\U0001d7d3"),
    ("an ASCII digit then an Arabic-Indic one", "1\u0665"),
    ("digits from two scripts", "+\uff11_\u0665"),
)
STRANGER = "did:web:stranger.example"


#: The rules that check a signed record.
CHECKS = {
    "pacing.census.buildCensus",
    "pacing.census.chainCensus",
    "pacing.custody.admissionLimit",
    "pacing.custody.admit",
    "pacing.custody.reconcile",
    "pacing.disclosure.collectRound",
    "pacing.fuse.checkAdvancement",
    "pacing.oversight.accumulate",
    "pacing.oversight.verifyAuthorization",
    "pacing.prereg.decideAdmission",
    "pacing.prereg.checkResults",
    "pacing.recursion.distances",
    "pacing.recursion.stepCredential",
    "pacing.recursion.checkStep",
    "pacing.redline.verifyOpen",
    "pacing.redline.checkOrdering",
    "pacing.redline.verifyAmendmentChain",
    "pacing.restraint.periodAccounting",
    "pacing.restraint.seedReveal",
    "pacing.restraint.buildOpenings",
    "pacing.restraint.attestRestraint",
    "pacing.restraint.verifyRestraint",
}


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


def _eddsa(credential: dict, signer: _Signer) -> dict:
    return data_integrity.build_proof(
        credential, signer._raw_priv, signer.verification_method_id(), created=SIGNED_AT
    )


#: What :func:`_sign` puts on a record, the last one. gen_post_quantum.py adds its own.
PROOF = [_eddsa]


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
    credential["proof"] = PROOF[-1](credential, signer)
    return credential


def _sign_large_float(signer: _Signer, kind: str, subject: dict, number: int) -> dict:
    """:func:`_sign` for a subject holding a float from 2^64 up to 1e21, which
    Python refuses to sign but keeps verifying once signed: the core signs it
    here, as a Rust signer would."""
    from vouch import _corecall

    credential = _sign(signer, kind, {}, number)
    del credential["proof"]
    credential["credentialSubject"] = subject
    prepared = _corecall.call_secret(
        "proof_rules",
        {
            "op": "prepare",
            "document": credential,
            "verificationMethod": signer.verification_method_id(),
            "proofPurpose": "assertionMethod",
            "created": _common.iso(SIGNED_AT),
        },
    )
    signature = signer._raw_priv.sign(data_integrity.unb64(prepared["signingInput"]))
    credential["proof"] = _corecall.call_secret(
        "proof_rules",
        {"op": "attach", "proof": prepared["proof"], "signature": data_integrity.b64(signature)},
    )["proof"]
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
    elsewhere = _sign(
        operator, census.ENROLLMENT_TYPE, dict(c["credentialSubject"], operator=STRANGER), 10
    )
    unsigned = {k: v for k, v in a.items() if k != "proof"}

    build = []
    for name, enrollments in (
        ("two devices, given in either order", [b, a]),
        ("one device", [a]),
        ("no devices", []),
        ("a device enrolled twice", [a, a]),
        ("a changed record", [a, forged]),
        ("a record another operator signed", [other]),
        ("a record that names another operator", [elsewhere]),
        ("a record with no proof", [unsigned]),
        ("a good record next to a changed one", [b, forged]),
    ):
        made = census.build_census(OPERATOR, enrollments, keys)
        build.append(
            {"name": name, "operator": OPERATOR, "enrollments": enrollments, **_answer(*made)}
        )

    prior, _ = census.build_census(OPERATOR, [a, b], keys)
    other_census, _ = census.build_census(OPERATOR, [a], keys)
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
        ("a changed prior record", "2026-02", [], [], [a, forged]),
        (
            "a decommission tied to another census",
            "2026-02",
            [],
            [_decommission(operator, "gpu-a", "2026-02", 22, other_census.commitment_digest)],
            [a, b],
        ),
        (
            "a decommission another operator signed",
            "2026-02",
            [],
            [_decommission(stranger, "gpu-a", "2026-02", 23)],
            [a, b],
        ),
        ("a device decommissioned twice", "2026-02", [], [gone, gone], [a, b]),
        ("a new record another operator signed", "2026-02", [other], [], [a, b]),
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


def _padded(value: int) -> str:
    """The number's text with a leading zero byte: a second text for one number."""
    length = max(1, (value.bit_length() + 7) // 8)
    return _common.mb64(b"\x00" + value.to_bytes(length, "big"))


def _read(text: str):
    """The number a text holds, or None when ``_pedersen.decode`` refuses it."""
    try:
        return _pedersen.decode(text)
    except _common.PacingError:
        return None


def _opens(commitment: str, magnitude, blinding: str, count) -> bool:
    """Python's answer for an opening given as texts, as an SDK gives it."""
    sealed, scalar = _read(commitment), _read(blinding)
    if sealed is None or scalar is None:
        return False
    return _pedersen.verify_opening(sealed, magnitude, scalar, record_count=count)


def _sums(texts) -> bool:
    """True when Python reads and multiplies every commitment text."""
    numbers = [_read(text) for text in texts]
    if any(number is None for number in numbers):
        return False
    try:
        _pedersen.aggregate(numbers)
    except _common.PacingError:
        return False
    return True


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
    # The same number under g in place of h: a commitment from another generator.
    other_generator = (
        pow(_pedersen.G, 1000, _pedersen.P) * pow(_pedersen.G, blindings[1], _pedersen.P)
    ) % _pedersen.P

    openings = []
    for name, commitment, magnitude, blinding, count in (
        ("the right number", encode(sealed[2]), 1000, encode(blindings[2]), 1),
        ("another number", encode(sealed[2]), 1001, encode(blindings[2]), 1),
        ("another blinding", encode(sealed[2]), 1000, encode(blindings[1]), 1),
        ("a blinding of zero", encode(sealed[2]), 1000, encode(0), 1),
        ("a blinding of q", encode(sealed[1]), 1, encode(_pedersen.Q), 1),
        ("a total of four records", encode(total), sum(magnitudes), encode(total_blinding), 4),
        (
            "a total too large for one record",
            encode(total),
            sum(magnitudes),
            encode(total_blinding),
            1,
        ),
        ("no records", encode(sealed[0]), 0, encode(blindings[0]), 0),
        ("a negative number", encode(sealed[1]), -1, encode(blindings[1]), 1),
        ("the number one as a commitment", encode(1), 0, encode(blindings[0]), 1),
        ("a commitment of zero", encode(0), 0, encode(blindings[0]), 1),
        ("a commitment of p", encode(_pedersen.P), 0, encode(blindings[0]), 1),
        (
            "a commitment under another generator",
            encode(other_generator),
            1000,
            encode(blindings[1]),
            1,
        ),
        (
            "a commitment with a leading zero byte",
            _padded(sealed[2]),
            1000,
            encode(blindings[2]),
            1,
        ),
        ("a blinding with a leading zero byte", encode(sealed[2]), 1000, _padded(blindings[2]), 1),
        ("a commitment with padding", encode(sealed[2]) + "=", 1000, encode(blindings[2]), 1),
    ):
        openings.append(
            {
                "name": name,
                "commitment": commitment,
                "magnitude": magnitude,
                "blinding": blinding,
                "recordCount": count,
                "valid": _opens(commitment, magnitude, blinding, count),
            }
        )

    unsummed = []
    for name, texts in (
        ("a commitment of zero", [commits[0]["commitment"], encode(0)]),
        ("a commitment of p", [encode(_pedersen.P)]),
        ("a commitment with a leading zero byte", [_padded(sealed[1])]),
        ("a commitment with padding", [commits[1]["commitment"] + "="]),
    ):
        assert not _sums(texts), name
        unsummed.append({"name": name, "commitments": texts})

    refused = []
    for name, magnitude, blinding in (
        ("too large", _pedersen.MAX_MAGNITUDE, encode(blindings[0])),
        ("a negative number", -1, encode(blindings[0])),
        ("blinding of zero", 1, encode(0)),
        ("blinding of q", 1, encode(_pedersen.Q)),
        ("a blinding with a leading zero byte", 1, _padded(blindings[1])),
    ):
        scalar = _read(blinding)
        try:
            _pedersen.commit(magnitude, scalar)
        except (_common.PacingError, TypeError):
            pass
        else:
            raise AssertionError(f"{name} should be refused")
        refused.append({"name": name, "magnitude": magnitude, "blinding": blinding})

    return {
        "commit": commits,
        "refused": refused,
        "aggregate": {
            "commitments": [one["commitment"] for one in commits],
            "commitment": encode(total),
            "blindings": [one["blinding"] for one in commits],
            "blinding": encode(total_blinding),
        },
        "emptyAggregate": {"commitments": [], "commitment": encode(_pedersen.aggregate([]))},
        "unsummed": unsummed,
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
