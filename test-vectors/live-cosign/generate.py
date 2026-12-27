"""
Make the live authority co-sign vectors (test-vectors/live-cosign/vector.json)
from the Python reference: ``build_live_authority_cosign`` and
``verify_live_authority_cosign`` in ``vouch.status.authority``.

    PYTHONPATH=. python test-vectors/live-cosign/generate.py          # write it
    PYTHONPATH=. python test-vectors/live-cosign/generate.py --check  # is it up to date?

Keys come from fixed seeds and every time is fixed. The one co-sign a FROST
group signed (2 of 3) is random each time a group is made, so it is made once
and kept; ``--new-threshold`` makes it again. README.md says what each member
is.
"""

import base64
import copy
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
OUT = HERE / "vector.json"
AUTHORITY = "did:web:treasury.example.com"
CREATED = "2026-08-02T10:00:00Z"
NONCE = "6f1c2a9e0b7d4e3f8a5c1d2e3f405162"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _key(n: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(n.to_bytes(32, "big"))


def _public(key: Ed25519PrivateKey) -> str:
    from vouch.crypto.ed25519_check import raw_public_key

    return _b64(raw_public_key(key.public_key()))


def _time(text: str) -> datetime:
    from vouch import timefmt

    return timefmt.parse_protocol_time(text)


def _later(seconds: float) -> str:
    moment = _time(CREATED) + timedelta(seconds=seconds)
    from vouch.verifier import _micro

    return _micro(moment)


GROUP = _key(21)
OUTSIDER = _key(22)


def build_cosign(
    key: Ed25519PrivateKey, epoch: int = 7, status: str = "active", nonce: str = NONCE
) -> Dict[str, Any]:
    from vouch.status.authority import build_live_authority_cosign

    return build_live_authority_cosign(
        authority_did=AUTHORITY,
        authority_epoch=epoch,
        sign=key.sign,
        status=status,
        nonce=nonce,
        created=_time(CREATED),
    )


def prepare_cases() -> List[Dict[str, Any]]:
    """What ``liveCosignPrepare`` gives: the co-sign before its signature,
    and the bytes to sign. A refused one has the reference's words."""
    from vouch.status.authority import (
        AuthorityStateError,
        build_live_authority_cosign,
        cosign_signing_input,
    )

    rows = [
        ("active", AUTHORITY, 7, "active", NONCE),
        ("suspended", AUTHORITY, 8, "suspended", "n-2"),
        ("epoch-zero", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", 0, "active", "n-3"),
        ("largest-epoch", AUTHORITY, 2**53 - 1, "revoked", "n-4"),
        ("bad-status", AUTHORITY, 7, "paused", "n-5"),
        ("negative-epoch", AUTHORITY, -1, "active", "n-6"),
        ("epoch-too-large", AUTHORITY, 2**53, "active", "n-7"),
    ]
    cases = []
    for name, authority, epoch, status, nonce in rows:
        request = {
            "fn": "liveCosignPrepare",
            "authority": authority,
            "authorityEpoch": epoch,
            "status": status,
            "nonce": nonce,
            "created": CREATED,
        }
        try:
            made = build_live_authority_cosign(
                authority_did=authority,
                authority_epoch=epoch,
                sign=lambda data: bytes(64),
                status=status,
                nonce=nonce,
                created=_time(CREATED),
            )
            made.pop("proofValue")
            signing_input = cosign_signing_input(
                authority_did=authority,
                authority_epoch=epoch,
                status=status,
                nonce=nonce,
                created=_time(CREATED),
            )
            expect: Dict[str, Any] = {"cosign": made, "signingInput": _b64(signing_input)}
        except AuthorityStateError as e:
            expect = {"error": str(e)}
        cases.append({"name": name, "request": request, "expect": expect})
    return cases


def build_cases() -> List[Dict[str, Any]]:
    """The whole co-sign, signed with the Ed25519 key of ``seed``."""
    cases = []
    for name, n, epoch, status in (("group-key", 21, 7, "active"), ("incident", 21, 9, "incident")):
        cases.append(
            {
                "name": name,
                "seed": _b64(n.to_bytes(32, "big")),
                "authority": AUTHORITY,
                "authorityEpoch": epoch,
                "status": status,
                "nonce": NONCE,
                "created": CREATED,
                "expect": build_cosign(_key(n), epoch, status),
            }
        )
    return cases


def _threshold(previous: Dict[str, Any]) -> Dict[str, Any]:
    """A co-sign a 2-of-3 FROST group signed, and the group key."""
    if "--new-threshold" not in sys.argv and previous.get("threshold"):
        return previous["threshold"]
    from vouch.identity import threshold

    made = threshold.generate_key(2, 3)
    signer = threshold.ThresholdSigner(shares=made.shares[:2], group_public_key=made.group_public_key)
    from vouch.status.authority import build_live_authority_cosign

    cosign = build_live_authority_cosign(
        authority_did=AUTHORITY,
        authority_epoch=7,
        sign=signer.sign,
        nonce=NONCE,
        created=_time(CREATED),
    )
    return {"cosign": cosign, "groupPublicKey": made.group_public_key.verifying_key}


def verify_cases(threshold_case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """``verifyLiveCosign`` requests and the reference's answers."""
    from vouch.status.authority import verify_live_authority_cosign
    from vouch.verifier import _coerce_ed25519_public_key

    good = build_cosign(GROUP)
    group = _public(GROUP)

    def tampered(**changes: Any) -> Dict[str, Any]:
        out = copy.deepcopy(good)
        out.update(changes)
        return out

    rows = [
        ("fresh", good, group, NONCE, 30, 5),
        ("fresh-at-the-limit", good, group, NONCE, 30, 30),
        ("replayed-nonce", good, group, "another-action", 30, 5),
        ("stale", good, group, NONCE, 30, 31),
        ("stale-float-limit", good, group, NONCE, 2.5, 3),
        ("future-dated", good, group, NONCE, 30, -31),
        ("non-member", build_cosign(OUTSIDER), group, NONCE, 30, 5),
        ("wrong-group-key", good, _public(OUTSIDER), NONCE, 30, 5),
        ("tampered-epoch", tampered(authorityEpoch=8), group, NONCE, 30, 5),
        ("tampered-status", tampered(status="suspended"), group, NONCE, 30, 5),
        ("tampered-authority", tampered(authority="did:web:evil.example.com"), group, NONCE, 30, 5),
        ("tampered-signature", tampered(proofValue=good["proofValue"][:-2] + "11"), group, NONCE, 30, 5),
        ("signed-suspended", build_cosign(GROUP, 8, "suspended"), group, NONCE, 30, 5),
        ("wrong-type", tampered(type="AuthorityState"), group, NONCE, 30, 5),
        ("bad-status", tampered(status="paused"), group, NONCE, 30, 5),
        ("bad-epoch", tampered(authorityEpoch=-1), group, NONCE, 30, 5),
        ("bad-created", tampered(created="yesterday"), group, NONCE, 30, 5),
        ("bad-proof-value", tampered(proofValue="not base58"), group, NONCE, 30, 5),
        ("short-key", good, _b64(bytes(31)), NONCE, 30, 5),
        ("not-an-object", ["AuthorityStateCosign"], group, NONCE, 30, 5),
        ("threshold-group", threshold_case["cosign"], threshold_case["groupPublicKey"], NONCE, 30, 5),
    ]
    cases = []
    for name, cosign, key, nonce, max_age, after in rows:
        now = _time(CREATED) + timedelta(seconds=after)
        raw = base64.b64decode(key)
        try:
            public = _coerce_ed25519_public_key(
                json.dumps({"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()})
            )
        except Exception:  # noqa: BLE001 - a key no verifier reads
            public = None
        if public is None:
            got = {"ok": False, "reason": "cosign_bad_key", "authorityEpoch": None, "status": None}
        else:
            result = verify_live_authority_cosign(
                cosign, public, expected_nonce=nonce, max_age_seconds=max_age, now=now
            )
            got = {
                "ok": result.ok,
                "reason": result.reason,
                "authorityEpoch": result.authority_epoch,
                "status": result.status,
            }
        cases.append(
            {
                "name": name,
                "request": {
                    "fn": "verifyLiveCosign",
                    "cosign": cosign,
                    "groupPublicKey": key,
                    "expectedNonce": nonce,
                    "maxAgeSeconds": max_age,
                    "now": _later(after),
                },
                "expect": got,
            }
        )
    return cases


def build(previous: Dict[str, Any]) -> Dict[str, Any]:
    threshold_case = _threshold(previous)
    return {
        "description": (
            "Live authority co-signs from the Python reference (vouch.status.authority). "
            "README.md says what each member is."
        ),
        "version": "1.0",
        "type": "AuthorityStateCosign",
        "defaultMaxAgeSeconds": 30,
        "groupPublicKey": _public(GROUP),
        "prepare": prepare_cases(),
        "build": build_cases(),
        "verify": verify_cases(threshold_case),
        "threshold": threshold_case,
    }


def main() -> int:
    previous = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    text = json.dumps(build(previous), indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if previous != json.loads(text):
            print("live-cosign/vector.json is out of date", file=sys.stderr)
            return 1
        print("live-cosign/vector.json is up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
