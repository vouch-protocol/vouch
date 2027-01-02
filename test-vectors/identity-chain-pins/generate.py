"""
Generator for the identity-chain pinned-keys interop vector.

A pinned key only tells a verifier which key checks a DID's signature. It
never makes that DID a starting point for a chain of grants: the action's
chain must start at the trusted root, as anywhere else. Every SDK runs the
same four cases with verifyIdentityChain and must give the same answer:

  1. a did:key agent acting under a grant from a DID that is only pinned
     is refused;
  2. the same grant from the trusted root passes;
  3. a did:web agent whose key is only pinned passes when its action
     carries no chain;
  4. an action whose chain was forged (the root's grant was widened after
     it was signed) is refused;
  5. a did:web root whose key is only pinned, named as the trusted root,
     has its grant pass: naming it is what trusts it, the pin finds its key.

Each case names its own trustedRoot and recognized credential. The refusal
for case 1 is action_chain_untrusted_root, its own reason, so a language that
refuses it for another reason does not match.

Every credential carries the Ed25519 proof alone, so each case runs with
requirePostQuantum false. Each case is checked with replay protection off.

Run:  python test-vectors/identity-chain-pins/generate.py   # rewrites vector.json
"""

from __future__ import annotations

import base64
import copy
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.crypto import multikey
from vouch.identity.root_of_trust import (
    ACTION_ISSUE_AGENT_IDENTITY,
    _sign,
    build_agent_identity_credential,
    build_recognized_issuer,
    verify_identity_chain,
)
from vouch.signer import Signer

# Fixed 32-byte Ed25519 seeds (test material only, never for production).
ROOT_SEED = bytes([1]) * 32
ISSUER_SEED = bytes([2]) * 32
AGENT_SEED = bytes([3]) * 32
PINNED_SEED = bytes([7]) * 32
WEB_AGENT_SEED = bytes([8]) * 32
WEB_ROOT_SEED = bytes([9]) * 32

PINNED_DID = "did:web:pinned.example"
WEB_AGENT_DID = "did:web:agent.example"
WEB_ROOT_DID = "did:web:root.example"

FIXED_TIME = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
CENTURY_SECONDS = 100 * 365 * 24 * 3600
RESOURCE = "https://store.example/orders"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _public(seed: bytes) -> bytes:
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _signer(seed: bytes, did: str = "") -> Signer:
    pub = _public(seed)
    jwk = json.dumps({"kty": "OKP", "crv": "Ed25519", "d": _b64url(seed), "x": _b64url(pub)})
    return Signer(jwk, did or "did:key:" + multikey.encode_ed25519_public(pub))


def _public_jwk(seed: bytes) -> str:
    return json.dumps(
        {"kty": "OKP", "crv": "Ed25519", "x": _b64url(_public(seed))}, separators=(",", ":")
    )


def _fixed(signer: Signer, credential: Dict[str, Any]) -> Dict[str, Any]:
    """Sign again with the fixed proof time, so the vector is reproducible."""
    body = {k: v for k, v in credential.items() if k != "proof"}
    return _sign(signer, body, created=FIXED_TIME, post_quantum=False)


def _grant(issuer: Signer, delegatee: str, n: int) -> Dict[str, Any]:
    return _fixed(
        issuer,
        issuer.sign(
            intent={
                "action": "buy",
                "target": "store",
                "resource": RESOURCE,
                "delegatee": delegatee,
            },
            valid_seconds=CENTURY_SECONDS,
            valid_from=FIXED_TIME,
            credential_id=f"urn:uuid:00000000-0000-0000-0000-00000000000{n}",
            post_quantum=False,
        ),
    )


def _act(agent: Signer, n: int, parent: Any = None) -> Dict[str, Any]:
    return _fixed(
        agent,
        agent.sign(
            intent={"action": "buy", "target": "store", "resource": RESOURCE + "/1"},
            valid_seconds=CENTURY_SECONDS,
            valid_from=FIXED_TIME,
            credential_id=f"urn:uuid:00000000-0000-0000-0000-0000000000a{n}",
            parent_credential=parent,
            key_resolver=lambda did: {
                PINNED_DID: _public_jwk(PINNED_SEED),
                WEB_ROOT_DID: _public_jwk(WEB_ROOT_SEED),
            }.get(did),
            post_quantum=False,
        ),
    )


def build_vectors() -> Dict[str, Any]:
    root = _signer(ROOT_SEED)
    issuer = _signer(ISSUER_SEED)
    agent = _signer(AGENT_SEED)
    pinned = _signer(PINNED_SEED, PINNED_DID)
    web_agent = _signer(WEB_AGENT_SEED, WEB_AGENT_DID)
    web_root = _signer(WEB_ROOT_SEED, WEB_ROOT_DID)

    def recognition(by: Signer, n: int) -> Dict[str, Any]:
        return build_recognized_issuer(
            by,
            issuer_did=issuer.did,
            recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY],
            valid_seconds=CENTURY_SECONDS,
            valid_from=FIXED_TIME,
            created=FIXED_TIME,
            post_quantum=False,
            credential_id=f"urn:uuid:22222222-2222-2222-2222-22222222222{n}",
        )

    recognized = recognition(root, 2)
    web_recognized = recognition(web_root, 3)

    def identity(subject: str, n: int) -> Dict[str, Any]:
        return build_agent_identity_credential(
            issuer,
            subject_did=subject,
            attributes={"owner": "Acme"},
            valid_seconds=CENTURY_SECONDS,
            valid_from=FIXED_TIME,
            created=FIXED_TIME,
            post_quantum=False,
            credential_id=f"urn:uuid:33333333-3333-3333-3333-33333333333{n}",
        )

    agent_identity = identity(agent.did, 1)
    web_agent_identity = identity(web_agent.did, 2)

    from_pinned = _act(agent, 1, _grant(pinned, agent.did, 1))
    from_root = _act(agent, 2, _grant(root, agent.did, 2))
    web_own = _act(web_agent, 3)
    from_web_root = _act(agent, 5, _grant(web_root, agent.did, 5))

    # The agent widens the root's grant after it was signed and signs its
    # own action over the result: its own proof holds, the grant's does not.
    forged = copy.deepcopy(from_root)
    forged.pop("proof")
    grant = forged["credentialSubject"]["delegationChain"][0]["parentCredential"]
    grant["credentialSubject"]["intent"]["resource"] = "https://store.example"
    forged = _sign(agent, forged, created=FIXED_TIME, post_quantum=False)

    pins = {
        PINNED_DID: _public_jwk(PINNED_SEED),
        WEB_AGENT_DID: _public_jwk(WEB_AGENT_SEED),
        WEB_ROOT_DID: _public_jwk(WEB_ROOT_SEED),
    }
    cases = []
    for name, trusted, recog, ident, action in (
        ("grant_from_pinned_only_did_refused", root.did, recognized, agent_identity, from_pinned),
        ("grant_from_trusted_root_passes", root.did, recognized, agent_identity, from_root),
        (
            "did_web_agent_pinned_key_no_chain_passes",
            root.did,
            recognized,
            web_agent_identity,
            web_own,
        ),
        ("forged_chain_refused", root.did, recognized, agent_identity, forged),
        (
            "pinned_did_web_root_named_as_trusted_root_passes",
            WEB_ROOT_DID,
            web_recognized,
            agent_identity,
            from_web_root,
        ),
    ):
        result = verify_identity_chain(
            ident,
            recog,
            trusted_root=trusted,
            action_credential=action,
            pinned_keys=pins,
            require_post_quantum=False,
            replay_store=False,
        )
        cases.append(
            {
                "name": name,
                "trustedRoot": trusted,
                "recognized": recog,
                "identity": ident,
                "action": action,
                "expected": {"ok": result.ok, "reason": result.reason},
            }
        )

    return {
        "description": (
            "Vouch Protocol identity-chain vector: a pinned key finds a DID's key and never "
            "makes that DID a starting point for the action's chain of grants. Every SDK runs "
            "each case with verifyIdentityChain(identity, recognized, trustedRoot, action, "
            "pinnedKeys), requirePostQuantum false and replay protection off, and must give the "
            "expected ok and reason."
        ),
        "trustedRoot": root.did,
        "pinnedKeys": pins,
        # The same keys as raw Ed25519 public keys in standard base64, for the
        # SDKs that take raw keys.
        "pinnedKeysBase64": {
            PINNED_DID: base64.b64encode(_public(PINNED_SEED)).decode(),
            WEB_AGENT_DID: base64.b64encode(_public(WEB_AGENT_SEED)).decode(),
            WEB_ROOT_DID: base64.b64encode(_public(WEB_ROOT_SEED)).decode(),
        },
        "recognized": recognized,
        "cases": cases,
    }


def main() -> None:
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vector.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(build_vectors(), f, indent=2, sort_keys=False)
        f.write("\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
