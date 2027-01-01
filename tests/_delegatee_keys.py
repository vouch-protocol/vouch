"""Helpers for the tests and the vector about grants that name the
post-quantum keys of the agent they are for."""

from __future__ import annotations

import copy
from datetime import datetime
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwcrypto.common import base64url_decode, json_decode

from vouch import AgentIdentity, Guard, grant_chain
from vouch.crypto import data_integrity, multikey
from vouch.crypto.data_integrity_hybrid import build_proof_set, generate_mldsa_keypair
from vouch.delegation.grants import chain_links, read_agent_line
from vouch.policy import Policy

FIELD = "delegateeKeys"
TARGET = "acme"
EVERYTHING = {"did": "*", "allow": [{"action": "*", "resource": "**"}]}


class Party:
    """Somebody who signs, with keys a test can swap one by one."""

    #: When every proof is made, for a vector whose clock stands still.
    created: Optional[datetime] = None

    def __init__(self, level: int = 44, slhdsa128: bool = False) -> None:
        made = AgentIdentity(
            persist=False,
            allow_key_export=True,
            post_quantum_suite=f"mldsa{level}-jcs-2024",
        )
        if slhdsa128:
            made.add_post_quantum_key("slhdsa128-jcs-2024")
        self.agent = made
        self.did = made.did
        self.line = made.agent_line
        self.keys = read_agent_line(self.line)[1]
        seed = base64url_decode(json_decode(made.private_key_jwk)["d"])
        self.ed25519 = Ed25519PrivateKey.from_private_bytes(seed)
        self.mldsa: Optional[bytes] = made._keypair.mldsa_keypair()[1]
        slh = made._keypair.slhdsa128_keypair() if slhdsa128 else None
        self.slhdsa128: Optional[bytes] = slh[1] if slh else None

    def forged(self) -> "Party":
        """The same name and Ed25519 key, with another ML-DSA key."""
        other = copy.copy(self)
        public, other.mldsa = generate_mldsa_keypair()
        other.keys = {"mldsa": multikey.encode_mldsa_public(public)}
        other.line = f"{self.did}={other.keys['mldsa']}"
        return other

    def on_the_web(self, did: str) -> "Party":
        """The same keys under a did:web name, which publishes them."""
        other = copy.copy(self)
        other.did = other.line = did
        return other

    def seal(self, document: Dict[str, Any], both: bool = True) -> Dict[str, Any]:
        """``document`` signed again as it stands, whatever it says."""
        bare = {k: v for k, v in copy.deepcopy(document).items() if k != "proof"}
        own = self.did.startswith("did:key:")
        method = f"{self.did}#{self.did[len('did:key:') :] if own else 'key-1'}"
        if both and (self.mldsa or self.slhdsa128):
            bare["proof"] = build_proof_set(
                bare,
                ed25519_private_key=self.ed25519,
                ed25519_verification_method=method,
                mldsa_secret_key=self.mldsa,
                slhdsa128_secret_key=self.slhdsa128,
                created=self.created,
            )
        else:
            bare["proof"] = data_integrity.build_proof(
                bare, self.ed25519, method, created=self.created
            )
        return bare

    def pin(self, mldsa: bool = True) -> Dict[str, str]:
        raw = self.ed25519.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return {
            "ed25519": multikey.encode_ed25519_public(raw),
            **((self.keys or {}) if mldsa else {}),
        }


def signed(who: Party, intent: Dict[str, Any], held: Any, both: bool, **options: Any) -> Any:
    """A credential by ``who``: made by the ordinary signer, with an honest
    identity standing in, and then sealed with the keys ``who`` holds. So a
    test can hold what no signer of ours would sign."""
    options = {"valid_seconds": 300, "valid_from": who.created, **options}
    plain = who.agent.signer.sign(intent=intent, post_quantum=False, **options)
    if who.did != who.agent.did:
        plain["issuer"] = plain["credentialSubject"]["id"] = who.did
    if held is not None:
        grants = held if isinstance(held, list) else [held]
        plain["credentialSubject"]["delegationChain"] = chain_links(grants, intent)
        last = grants[-1]
        plain["validFrom"] = max(plain["validFrom"], last["validFrom"])
        plain["validUntil"] = min(plain["validUntil"], last["validUntil"])
    return who.seal(plain, both)


def grant(
    issuer: Party,
    to: Party,
    held: Any = None,
    *,
    names: Any = True,
    both: bool = True,
    resource: str = "docs",
    action: str = "read",
    target: str = TARGET,
    **options: Any,
) -> Any:
    """A grant that names the keys of ``to`` (``names=False``: none, or the
    value to write there). Under ``held`` the whole chain is returned."""
    intent = {"action": action, "target": target, "resource": resource, "delegatee": to.did}
    if names is not False:
        intent[FIELD] = to.keys if names is True else names
    made = signed(issuer, intent, held, both, **options)
    return made if held is None else grant_chain(held, made)


def call(
    who: Party,
    held: Any,
    *,
    resource: str = "docs/q3",
    action: str = "read",
    both: bool = True,
    more: Optional[Dict[str, Any]] = None,
    target: str = TARGET,
    **options: Any,
) -> Dict[str, Any]:
    """A call by ``who`` under ``held``; ``more`` goes into its intent."""
    intent = {"action": action, "target": target, "resource": resource, **(more or {})}
    return signed(who, intent, held, both, **options)


def policy_of(
    roots: List[Party],
    pins: Optional[Dict[str, Any]] = None,
    rules: Optional[List[Dict[str, Any]]] = None,
    trust: Optional[Dict[str, Any]] = None,
    **sections: Any,
) -> Policy:
    """A policy that pins the keys of the first root alone, unless told."""
    document = {
        "version": 1,
        "target": TARGET,
        "trust": {
            "roots": [r.did for r in roots],
            "keys": {roots[0].did: roots[0].pin()} if pins is None else pins,
            **(trust or {}),
        },
        "rules": [EVERYTHING] if rules is None else rules,
        **sections,
    }
    return Policy.from_dict(document, source="<test>", env={})


def guard_of(roots: List[Party], pins: Any = None, rules: Any = None, **more: Any) -> Guard:
    options = {k: more.pop(k) for k in ("job_store", "spiffe", "audit") if k in more}
    return Guard(policy_of(roots, pins, rules, **more), **{"audit": False, **options})
