"""
Signed tool descriptors and a customs-officer client for MCP tools.

An agent reads a tool's description and input schema, then trusts it. Two
attacks follow: an unsigned tool nobody vouched for, and the "rug pull", where a
tool is approved with a benign description and later silently swapped for a
malicious one. This module gives a tool a verifiable publisher signature over
its description and schema, and a gate that refuses unsigned tools and refuses
any tool whose description changed after it was approved.

This is the open format plus a local reference client. A hosted tool registry
service is out of scope here.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from vouch.crypto import jcs
from vouch.crypto.record_proofs import (
    MLDSA_KEY_MISSING,
    POST_QUANTUM_REQUIRED,
    check_rule,
    mldsa_multikey,
    pin_keys,
    record_problem,
    sign_record,
)

# The fields a signature commits to. Volatile transport fields (annotations,
# server-assigned ids) are deliberately excluded so a re-publish with the same
# description verifies identically.
SIGNABLE_FIELDS = ("name", "description", "inputSchema")


def signable_view(tool: Dict[str, Any]) -> Dict[str, Any]:
    """The subset of a tool descriptor that a signature and digest cover."""
    view = {f: tool[f] for f in SIGNABLE_FIELDS if f in tool}
    if "publisher" in tool:
        view["publisher"] = tool["publisher"]
    return view


def tool_digest(tool: Dict[str, Any]) -> str:
    """Stable SHA-256 over the JCS-canonical signable view of a tool."""
    return hashlib.sha256(jcs.canonicalize(signable_view(tool))).hexdigest()


def sign_tool(signer: Any, tool: Dict[str, Any], *, post_quantum: bool = False) -> Dict[str, Any]:
    """
    Return a copy of the tool descriptor with the publisher DID and a Data
    Integrity proof over its signable view attached. ``post_quantum=True`` adds
    a second, ML-DSA proof.
    """
    signed = dict(tool)
    signed["publisher"] = signer.get_did()
    # Build the proof over the signable view so verification is independent of
    # any extra transport fields the descriptor may carry.
    signed["proof"] = sign_record(signer, signable_view(signed), post_quantum=post_quantum)["proof"]
    return signed


def _publisher_key(key: Any) -> Any:
    """A publisher's Ed25519 public key from any form it is written in: a key
    object, a JWK (as text or as an object), a Multikey (``z6Mk...``) or a
    ``did:key``. None when it is none of these, or not a key to trust."""
    from vouch.verifier import _coerce_any_public_key, _resolve_did_key

    if isinstance(key, str) and key.startswith("did:"):
        return _resolve_did_key(key)
    return _coerce_any_public_key(key)


def _tool_problem(
    tool: Dict[str, Any],
    public_key: Any,
    mldsa: Optional[str],
    require_post_quantum: Optional[bool],
) -> Optional[str]:
    """Why a tool's proofs, over its signable view, are not its publisher's."""
    view = signable_view(tool)
    view["proof"] = tool.get("proof")
    return record_problem(
        view,
        tool.get("publisher"),
        _publisher_key(public_key),
        mldsa_public_key=mldsa,
        require_post_quantum=require_post_quantum,
        lone_names_party=False,
    )


def verify_tool(
    signed_tool: Dict[str, Any],
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: Optional[bool] = None,
) -> bool:
    """Verify a signed tool's publisher signature over its signable view.

    ``public_key`` is an ``Ed25519PublicKey``, a JWK (text or object), a
    Multikey or a ``did:key``. Any other key answers False.

    With the publisher's ML-DSA key in ``mldsa_public_key`` (raw bytes or a "u"
    Multikey), both signatures must be good. With no key, one signature is
    checked, and the log says so, and a tool with two answers False.
    ``require_post_quantum=True`` always asks for both, and False checks the
    Ed25519 signature alone.

    Raises:
      ValueError: ``mldsa_public_key`` is not an ML-DSA public key, or
        ``require_post_quantum`` is not None, True or False.
    """
    check_rule(require_post_quantum)
    mldsa = mldsa_multikey(mldsa_public_key)
    return _tool_problem(signed_tool, public_key, mldsa, require_post_quantum) is None


@dataclass
class ToolVerdict:
    allowed: bool
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"allowed": self.allowed, "reasons": list(self.reasons)}


class ToolGate:
    """
    The customs officer. Holds the public keys of trusted publishers and the
    approved digest of each tool it has cleared. On every check it:

      1. refuses an unsigned tool (when require_signed),
      2. refuses a tool whose publisher is not trusted,
      3. refuses an invalid signature,
      4. refuses a tool whose description changed since it was approved
         (rug-pull detection).

    `approve` records the current digest of a verified tool as the baseline.

    A publisher's key can be a JWK (text or object), a Multikey, a `did:key` or
    an `Ed25519PublicKey`. A key that is none of these refuses the tool with the
    reason `unusable_publisher_key:<did>`.

    For a publisher that signs with two keys, write them as in a policy's
    `trust.keys`: `{"ed25519": key, "mldsa": "u..."}`. Its tools must then carry
    both signatures, or they are refused as `post_quantum_required`. A tool with
    two signatures from a publisher with no ML-DSA key here is refused as
    `mldsa_key_missing`. `require_post_quantum=True` asks every publisher for
    both, and False checks the Ed25519 signature alone.
    """

    def __init__(
        self,
        trusted_publishers: Optional[Dict[str, Any]] = None,
        require_signed: bool = True,
        require_post_quantum: Optional[bool] = None,
    ) -> None:
        self._publishers: Dict[str, Any] = dict(trusted_publishers or {})
        self.require_signed = require_signed
        self.require_post_quantum = check_rule(require_post_quantum)
        self._approved: Dict[str, str] = {}  # tool name -> approved digest

    def trust_publisher(self, did: str, public_key: Any, mldsa_public_key: Any = None) -> None:
        """Trust ``did`` under its Ed25519 key, and its ML-DSA key if given.

        Raises:
          ValueError: ``mldsa_public_key`` is not an ML-DSA public key.
        """
        mldsa = mldsa_multikey(mldsa_public_key)
        self._publishers[did] = (
            public_key if mldsa is None else {"ed25519": public_key, "mldsa": mldsa}
        )

    def _verify_signature(self, signed_tool: Dict[str, Any], reasons: List[str]) -> bool:
        proof = signed_tool.get("proof")
        if not proof or not isinstance(proof, (dict, list)):
            if self.require_signed:
                reasons.append("unsigned")
            return not self.require_signed
        publisher = signed_tool.get("publisher")
        pinned = self._publishers.get(publisher) if isinstance(publisher, str) else None
        if pinned is None:
            reasons.append(f"untrusted_publisher:{publisher}")
            return False
        try:
            key, mldsa = pin_keys(pinned)
        except ValueError:
            key, mldsa = None, None
        if _publisher_key(key) is None:
            reasons.append(f"unusable_publisher_key:{publisher}")
            return False
        problem = _tool_problem(signed_tool, key, mldsa, self.require_post_quantum)
        if problem is None:
            return True
        named = problem in (POST_QUANTUM_REQUIRED, MLDSA_KEY_MISSING)
        reasons.append(problem if named else "invalid_signature")
        return False

    def approve(self, signed_tool: Dict[str, Any]) -> ToolVerdict:
        """Verify a tool and record its digest as the approved baseline."""
        reasons: List[str] = []
        if not self._verify_signature(signed_tool, reasons):
            return ToolVerdict(allowed=False, reasons=reasons)
        if not isinstance(signed_tool.get("name"), str):
            return ToolVerdict(allowed=False, reasons=["no_name"])
        self._approved[signed_tool["name"]] = tool_digest(signed_tool)
        return ToolVerdict(allowed=True)

    def check(self, signed_tool: Dict[str, Any]) -> ToolVerdict:
        """
        Check a tool before use: signature, trusted publisher, and that its
        description has not changed since approval.
        """
        reasons: List[str] = []
        signed_ok = self._verify_signature(signed_tool, reasons)

        name = signed_tool.get("name")
        approved_digest = self._approved.get(name) if isinstance(name, str) else None
        if approved_digest is not None and tool_digest(signed_tool) != approved_digest:
            reasons.append("description_changed_since_approval")

        return ToolVerdict(allowed=signed_ok and not reasons, reasons=reasons)
