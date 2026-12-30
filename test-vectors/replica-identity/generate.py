"""
Make the replica identity vectors (test-vectors/replica-identity/vector.json)
from the Python reference, ``vouch.delegation.replica.issue_replica_identity``.

    PYTHONPATH=. python test-vectors/replica-identity/generate.py          # write it
    PYTHONPATH=. python test-vectors/replica-identity/generate.py --check  # is it up to date?

Each ``issue`` case is one call of ``vouch_identity_rules`` ``sign``: the
parent's keys K and S with ``delegatee`` (the replica's DID) and ``replicaOf``
(the parent's DID). The answer is what ``issue_replica_identity`` gives with
the clock fixed. The ``act`` cases are the replica signing under the grant.
README.md says what each member is.
"""

import base64
import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent
OUT = HERE / "vector.json"
NOW = "2026-05-01T12:00:00Z"
DAY = 86400
GRANT_ID = "urn:uuid:00000000-0000-4000-8000-00000000e011"


def _load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


issuance = _load(VECTORS / "issuance" / "generate.py", "vectors_issuance_generate")
files = _load(VECTORS / "identity-file" / "generate.py", "vectors_identity_file_generate")
signing = _load(VECTORS / "identity-sign" / "generate.py", "vectors_identity_sign_generate")


def _now() -> Any:
    from vouch import timefmt

    return timefmt.parse_protocol_time(NOW)


def _did_key_keys(n: int) -> Dict[str, Any]:
    """K for the did:key identity of Ed25519 seed ``n`` (32 big-endian bytes)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.crypto.multikey import encode_ed25519_public

    seed = n.to_bytes(32, "big")
    public = raw_public_key(Ed25519PrivateKey.from_private_bytes(seed).public_key())
    return {
        "did": "did:key:" + encode_ed25519_public(public),
        "ed25519Seed": base64.b64encode(seed).decode(),
        "ed25519PublicKey": base64.b64encode(public).decode(),
    }


def _identity(keys: Dict[str, Any]) -> Any:
    from vouch.agent import AgentIdentity

    return AgentIdentity.from_keypair(files.pair_of(keys))


def _signer(keys: Dict[str, Any]) -> Any:
    return _identity(keys).signer


PARENT = _did_key_keys(11)
REPLICA = _did_key_keys(12)
OTHER = _did_key_keys(13)
STATUS = {
    "id": "https://status.example.com/lists/1#42",
    "type": "BitstringStatusListEntry",
    "statusPurpose": "revocation",
    "statusListIndex": "42",
    "statusListCredential": "https://status.example.com/lists/1",
}


def issue(
    name: str,
    action: str,
    target: str,
    resource: str,
    replica: Dict[str, Any],
    valid_seconds: int = DAY,
    credential_status: Any = None,
) -> Dict[str, Any]:
    """One ``issue`` case and the raw grant (id and proof value kept)."""
    from vouch.delegation.replica import REPLICA_OF, issue_replica_identity

    S: Dict[str, Any] = {
        "action": action,
        "target": target,
        "resource": resource,
        "delegatee": replica["did"],
        REPLICA_OF: PARENT["did"],
        "validSeconds": valid_seconds,
    }
    if credential_status is not None:
        S["credentialStatus"] = credential_status
    raw = None
    from unittest import mock

    from vouch import _core

    real = _core.issue_credential

    def fixed_id(text: str) -> str:
        # The id is random in every language; a fixed one keeps this file
        # the same each time it is made.
        request = json.loads(text)
        request.setdefault("credentialId", GRANT_ID)
        return real(json.dumps(request))

    with issuance.frozen_clock(_now()), mock.patch.object(_core, "issue_credential", fixed_id):
        try:
            _, raw = issue_replica_identity(
                _signer(PARENT),
                action=action,
                target=target,
                resource=resource,
                replica=_identity(replica),
                valid_seconds=valid_seconds,
                credential_status=credential_status,
                post_quantum=False,
            )
            expect: Dict[str, Any] = {"credential": signing.blank(raw)}
        except (ValueError, TypeError) as e:
            expect = {"error": str(e)}
    case = {
        "name": name,
        "request": {"fn": "sign", "keys": PARENT, "now": NOW, "sign": S, "postQuantum": False},
        "expect": expect,
    }
    return case, raw


def act(name: str, keys: Dict[str, Any], given: Dict[str, Any]) -> Dict[str, Any]:
    """What ``keys`` signs for S ``given`` (with the grant as its parent)."""
    request = {"fn": "sign", "keys": keys, "now": NOW, "sign": given, "postQuantum": False}
    return {"name": name, "request": request, "expect": signing.sign(request)}


def build() -> Dict[str, Any]:
    cases: List[Dict[str, Any]] = []
    plain, grant = issue("replica-grant", "read", "crm", "customers", REPLICA)
    cases.append(plain)
    cases.append(
        issue("with-status", "pay", "bank", "accounts/7", REPLICA, 3600, copy.deepcopy(STATUS))[0]
    )
    cases.append(issue("own-did", "read", "crm", "customers", PARENT)[0])
    assert "error" in cases[-1]["expect"], cases[-1]
    assert "credential" in cases[0]["expect"] and "credential" in cases[1]["expect"]

    under = {"parentCredential": grant}
    acts = [
        act(
            "replica-acts",
            REPLICA,
            dict(under, action="read", target="crm", resource="customers/7"),
        ),
        act(
            "wider-resource",
            REPLICA,
            dict(under, action="read", target="crm", resource="salaries/7"),
        ),
        act(
            "other-action",
            REPLICA,
            dict(under, action="delete", target="crm", resource="customers/7"),
        ),
        act(
            "replica-delegates",
            REPLICA,
            dict(under, action="read", target="crm", resource="customers", delegatee=OTHER["did"]),
        ),
        act(
            "not-the-replica",
            OTHER,
            dict(under, action="read", target="crm", resource="customers/7"),
        ),
    ]
    assert "credential" in acts[0]["expect"], acts[0]
    for refused in acts[1:]:
        assert "credential" not in refused["expect"], refused
    return {
        "description": (
            "Replica identities from the Python reference "
            "(vouch.delegation.replica.issue_replica_identity). README.md says what each "
            "member is."
        ),
        "version": "1.0",
        "now": NOW,
        "replicaOf": "replicaOf",
        "parent": PARENT,
        "replica": REPLICA,
        "other": OTHER,
        "grant": grant,
        "issue": cases,
        "act": acts,
    }


def main() -> int:
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        old = json.loads(OUT.read_text(encoding="utf-8"))
        new = json.loads(text)
        if old != new:
            print("replica-identity/vector.json is out of date", file=sys.stderr)
            return 1
        print("replica-identity/vector.json is up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
