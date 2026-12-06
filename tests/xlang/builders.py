"""
Fixed parties and credential builders for the cross-language checks.

Everything is built from fixed seeds through the Rust core's issuance
(``vouch._core.issue_credential``), so a case is the same bytes on every run
except where a test asks for the current time.
"""

from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NOW = "2026-05-01T12:00:00Z"
START = "2026-05-01T11:59:00Z"

INTENT = {
    "action": "read",
    "target": "did:web:files.example",
    "resource": "https://files.example/q3",
}


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def protocol_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def wall_now(offset_seconds: int = 0) -> str:
    return protocol_time(datetime.now(timezone.utc) + timedelta(seconds=offset_seconds))


class Party:
    """A signer with a fixed Ed25519 seed (and an optional ML-DSA-44 pair)."""

    def __init__(
        self, seed_byte: int, did: Optional[str] = None, ml: Optional[Tuple[bytes, bytes]] = None
    ):
        from vouch.crypto import multikey

        self.seed = bytes([seed_byte]) * 32
        self.seed_hex = self.seed.hex()
        self.priv = Ed25519PrivateKey.from_private_bytes(self.seed)
        self.pub = self.priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.multikey = multikey.encode_ed25519_public(self.pub)
        self.did = did or f"did:key:{self.multikey}"
        self.ml = ml
        self.jwk_public = json.dumps({"kty": "OKP", "crv": "Ed25519", "x": b64u(self.pub)})

    @property
    def vm(self) -> str:
        from vouch.crypto import data_integrity

        return data_integrity.signer_verification_method(self.did)

    @property
    def pub_b64(self) -> str:
        return base64.b64encode(self.pub).decode()

    def ml_multikey(self) -> str:
        from vouch.crypto import multikey

        assert self.ml is not None
        return multikey.encode_mldsa44_public(self.ml[0])

    def document(self, with_ml: bool = True, assertion: Optional[list] = None) -> Dict[str, Any]:
        methods = [
            {
                "id": f"{self.did}#key-1",
                "type": "Multikey",
                "controller": self.did,
                "publicKeyMultibase": self.multikey,
            }
        ]
        refs = [f"{self.did}#key-1"]
        if self.ml and with_ml:
            methods.append(
                {
                    "id": f"{self.did}#key-2",
                    "type": "Multikey",
                    "controller": self.did,
                    "publicKeyMultibase": self.ml_multikey(),
                }
            )
            refs.append(f"{self.did}#key-2")
        return {
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": self.did,
            "verificationMethod": methods,
            "assertionMethod": refs if assertion is None else assertion,
        }


def issue(
    party: Party,
    intent: Optional[Dict[str, Any]] = None,
    *,
    now: str = START,
    seconds: int = 300,
    credential_id: str = "urn:uuid:00000000-0000-4000-8000-000000000001",
    post_quantum: bool = False,
    **extra: Any,
) -> Dict[str, Any]:
    """A credential signed by ``party`` through the core's issuance."""
    from vouch import _core

    request: Dict[str, Any] = {
        "issuer": party.did,
        "intent": copy.deepcopy(intent if intent is not None else INTENT),
        "now": now,
        "validSeconds": seconds,
        "credentialId": credential_id,
        "ed25519Seed": base64.b64encode(party.seed).decode(),
    }
    if post_quantum:
        assert party.ml is not None
        request["postQuantum"] = True
        request["mldsa44PublicKey"] = base64.b64encode(party.ml[0]).decode()
        request["mldsa44SecretKey"] = base64.b64encode(party.ml[1]).decode()
    request.update(extra)
    return json.loads(_core.issue_credential(json.dumps(request)))


def resign(party: Party, cred: Dict[str, Any], created: str = START) -> Dict[str, Any]:
    """Sign an edited credential again with one eddsa-jcs-2022 proof, so a
    check other than the signature is what refuses it."""
    from vouch import timefmt
    from vouch.crypto import data_integrity

    unsigned = {k: v for k, v in cred.items() if k != "proof"}
    unsigned["proof"] = data_integrity.build_proof(
        unsigned, party.priv, party.vm, created=timefmt.parse_protocol_time(created)
    )
    return unsigned


def edited(party: Party, cred: Dict[str, Any], change) -> Dict[str, Any]:
    c = copy.deepcopy(cred)
    change(c)
    return resign(party, c)


def with_proof(cred: Dict[str, Any], **changes: Any) -> Dict[str, Any]:
    out = copy.deepcopy(cred)
    for k, v in changes.items():
        if v is None:
            out["proof"].pop(k, None)
        else:
            out["proof"][k] = v
    return out


def b58(raw: bytes) -> str:
    from vouch.crypto.multikey import _b58encode

    return "z" + _b58encode(raw)


def b58decode(text: str) -> bytes:
    from vouch.crypto.multikey import _b58decode

    return _b58decode(text[1:])


_ML_CACHE: Dict[int, Tuple[bytes, bytes]] = {}


def mldsa44_pair(slot: int) -> Tuple[bytes, bytes]:
    """An ML-DSA-44 key pair, made once per process and slot."""
    if slot not in _ML_CACHE:
        from vouch.crypto import data_integrity_hybrid

        _ML_CACHE[slot] = data_integrity_hybrid.generate_mldsa44_keypair()
    return _ML_CACHE[slot]


def flip_multibase(value: str, index: int) -> str:
    """A multibase value (base58btc "z" or base64url "u") with one bit of
    byte ``index`` flipped."""
    if value.startswith("u"):
        raw = bytearray(base64.urlsafe_b64decode(value[1:] + "=" * (-len(value[1:]) % 4)))
        raw[index] ^= 1
        return "u" + b64u(bytes(raw))
    raw = bytearray(b58decode(value))
    raw[index] ^= 1
    return b58(bytes(raw))
