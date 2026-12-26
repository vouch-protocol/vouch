"""Answers from the Python reference that every SDK must give again.

Fixed Ed25519 seeds and fixed times, so the file is the same each time.

    python3 test-vectors/trust-wrappers/generate.py
"""

import base64
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from vouch.crypto import data_integrity, multikey
from vouch.did.key import did_key_from_ed25519_public
from vouch.heartbeat.trust import evaluate_trust
from vouch.heartbeat.voucher import verify_session_voucher, verify_session_voucher_quorum
from vouch.status.list import (
    StatusList,
    build_status_list_credential,
    build_status_list_entry,
)

NOW = "2026-07-01T00:00:00Z"
CREATED = datetime(2026, 7, 1, tzinfo=timezone.utc)
LIST_URL = "https://issuer.example/status/1"


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def keys(n):
    seed = bytes([n]) * 32
    private = Ed25519PrivateKey.from_private_bytes(seed)
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, seed, public, did_key_from_ed25519_public(public)


def refused(run):
    try:
        run()
    except Exception as e:
        return str(e)
    raise SystemExit("expected a refusal")


def voucher(validator, subject, *, valid_until="2026-07-01T01:00:00Z"):
    private, _, _, did = validator
    unsigned = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:44444444-4444-4444-4444-444444444444",
        "type": ["VerifiableCredential", "SessionVoucher"],
        "issuer": did,
        "validFrom": "2026-07-01T00:00:00Z",
        "validUntil": valid_until,
        "credentialSubject": {"id": subject, "initialTrust": 1.0, "decayLambda": 0.001},
    }
    unsigned["proof"] = data_integrity.build_proof(
        unsigned, private, f"{did}#{did.split(':')[-1]}", created=CREATED
    )
    return unsigned


def main():
    _, _, ed_public, ed_did = keys(1)
    validator, second, agent = keys(2), keys(4), keys(3)
    ml_public = bytes(range(256)) * 5 + bytes(32)
    slh_public = bytes(range(32))

    out = {
        "did_key": {"publicKey": b64(ed_public), "did": ed_did},
        "multikey": {
            "ed25519": {
                "publicKey": b64(ed_public),
                "text": multikey.encode_ed25519_public(ed_public),
            },
            "mldsa44": {
                "publicKey": b64(ml_public),
                "text": multikey.encode_mldsa44_public(ml_public),
            },
            "slhdsa128": {
                "publicKey": b64(slh_public),
                "text": multikey.encode_slhdsa128_public(slh_public),
            },
            "refused": [
                {"text": t, "error": refused(lambda t=t: multikey.decode(t))}
                for t in [
                    "",
                    "abc",
                    "z",
                    "z!!!",
                    "u" + multikey.encode_ed25519_public(ed_public)[1:],
                ]
            ],
        },
    }

    status = StatusList(LIST_URL)
    for index in (0, 7, 8, 1023, 131071):
        status.revoke(index)
    used = [status.allocate_index() for _ in range(3)]
    credential = build_status_list_credential(
        issuer_did=ed_did, status_list=status, valid_from=CREATED
    )
    out["status_list"] = {
        "id": LIST_URL,
        "set": [0, 7, 8, 1023, 131071],
        "allocated": used,
        "state": status.to_state_dict(),
        "validFrom": NOW,
        "credential": credential,
        "entry": build_status_list_entry(status_list_credential=LIST_URL, status_list_index=7),
        "errors": {
            "purpose": refused(lambda: StatusList(LIST_URL, "other")),
            "short": refused(lambda: StatusList(LIST_URL, length=8)),
            "odd": refused(lambda: StatusList(LIST_URL, length=131073)),
            "noId": refused(lambda: StatusList("")),
            "index": refused(lambda: status.revoke(131072)),
            "negative": refused(lambda: status.revoke(-1)),
            "entryIndex": refused(
                lambda: build_status_list_entry(
                    status_list_credential=LIST_URL, status_list_index=-1
                )
            ),
            "entryUrl": refused(
                lambda: build_status_list_entry(status_list_credential="", status_list_index=1)
            ),
            "validSeconds": refused(
                lambda: build_status_list_credential(
                    issuer_did=ed_did, status_list=status, valid_seconds=0
                )
            ),
        },
    }

    good = voucher(validator, agent[3])
    tampered = json.loads(json.dumps(good))
    tampered["credentialSubject"]["initialTrust"] = 9.0
    own = voucher(validator, validator[3])
    at = datetime(2026, 7, 1, 0, 10, tzinfo=timezone.utc)
    late = datetime(2026, 7, 1, 2, tzinfo=timezone.utc)
    cases = []
    for name, v, key, when in [
        ("ok", good, validator[3], at),
        ("expired", good, validator[3], late),
        ("tampered", tampered, validator[3], at),
        ("wrong key", good, second[3], at),
        ("self issued", own, validator[3], at),
        ("no key", good, None, at),
        ("not a voucher", {"a": 1}, validator[3], at),
    ]:
        ok, reason = verify_session_voucher(v, key, at_time=when)
        cases.append(
            {
                "name": name,
                "voucher": v,
                "key": key or "",
                "now": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "ok": ok,
                "reason": reason,
            }
        )
    ok, reason = verify_session_voucher_quorum(good, [validator[3], second[3]], 2, at_time=at)
    trust = evaluate_trust(good, 0.5, at)
    out["voucher"] = {
        "cases": cases,
        "quorum": {
            "voucher": good,
            "validators": [validator[3], second[3]],
            "threshold": 2,
            "now": "2026-07-01T00:10:00Z",
            "ok": ok,
            "reason": reason,
        },
        "trust": {
            "voucher": good,
            "now": "2026-07-01T00:10:00Z",
            "threshold": 0.5,
            "trust": trust.trust,
            "passed": trust.passed,
        },
    }

    path = Path(__file__).with_name("vector.json")
    path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
