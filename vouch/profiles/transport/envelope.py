"""
The Vouch transport envelope.

A transport moves bytes; Vouch moves *accountable* statements. The envelope is
the bridge: a thin, transport-neutral container that carries a signed Vouch
credential together with the liability and provenance context a peer needs to
hold the sender accountable, without ever touching the signed bytes
themselves.

Three payload compartments, each preserved verbatim:

  * ``payload``: the signed Vouch credential (an ``eddsa-jcs-2022`` or
    hybrid Verifiable Credential, complete with its ``proof`` block). This is
    opaque to the transport layer and is never re-serialized lossily.
  * ``attestations``, zero or more liability attestations (outcome
    commitments, penalty receipts, delegation links) that bind the sender to
    consequences.
  * ``provenance``: provenance metadata (content hashes, C2PA pointers,
    capture context) describing where the payload's subject came from.

``content_digest()`` is a SHA-256 over the JCS canonicalization of those three
compartments. It is an unkeyed hash that anyone can recompute, so it detects
accidental corruption only (a flipped bit, a truncated copy, a bug that edits
the cargo after sealing). It does not authenticate the envelope: whoever can
alter the cargo can also recompute the digest, and the routing fields (``to``,
``from``, ``created``, ``envelope_id``) are outside it. What authenticates the
cargo is the Data Integrity proof inside ``payload``, which the receiver must
verify with ``vouch.Verifier``; the ``from`` field is only a label until that
check ties it to the credential's issuer. Because the digest is computed over
the canonical form, not the wire bytes, an envelope survives a UDNA→HTTP
transition, re-indentation, or key reordering with its proofs intact.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from vouch.crypto import jcs

logger = logging.getLogger(__name__)

#: Wire-format version. Bump on breaking changes to the envelope shape.
ENVELOPE_VERSION = "1.0"

#: Media type advertised by transports that carry a sealed envelope.
ENVELOPE_CONTENT_TYPE = "application/vouch-envelope+json"


def _now_iso8601() -> str:
    """UTC timestamp, second precision, ``Z`` suffix (matches the signer)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class VouchEnvelope:
    """
    A payload-preserving message addressed by DID.

    The three payload compartments (``payload``, ``attestations``,
    ``provenance``) are treated as immutable cargo: transports route the
    envelope but must not alter them, and the content digest is the proof they
    didn't. Routing metadata (``to_did``, ``from_did``, ``created``,
    ``envelope_id``) lives alongside the cargo but outside the digest, so the
    manager may stamp delivery details without invalidating the seal.
    """

    to_did: str
    from_did: str
    payload: Dict[str, Any]
    attestations: List[Dict[str, Any]] = field(default_factory=list)
    provenance: Dict[str, Any] = field(default_factory=dict)
    created: str = field(default_factory=_now_iso8601)
    envelope_id: str = field(default_factory=lambda: f"urn:uuid:{uuid.uuid4()}")
    content_type: str = ENVELOPE_CONTENT_TYPE
    #: The digest of the cargo when it was sealed (by ``build_envelope`` or
    #: ``from_wire``). ``verify_integrity()`` compares the cargo to it.
    sealed_digest: Optional[str] = None

    # ------------------------------------------------------------------ #
    # Integrity
    # ------------------------------------------------------------------ #
    def _digest_input(self) -> Dict[str, Any]:
        """The exact subtree the content digest covers (cargo only)."""
        return {
            "payload": self.payload,
            "attestations": self.attestations,
            "provenance": self.provenance,
        }

    def content_digest(self) -> str:
        """
        SHA-256 of the JCS-canonical cargo, as a ``sha256:`` hex string.

        Canonicalization (RFC 8785) makes the digest independent of key order
        and whitespace, so it is stable across serialization round-trips and
        across transports.
        """
        canonical = jcs.canonicalize(self._digest_input())
        return "sha256:" + hashlib.sha256(canonical).hexdigest()

    def verify_integrity(self, expected_digest: Optional[str] = None) -> bool:
        """
        Recompute the content digest and compare. With no argument, compares
        against the digest recorded when the envelope was sealed
        (``sealed_digest``); an envelope that was never sealed has nothing to
        compare with and returns False. Pass a digest to compare with that one.

        This catches accidental corruption (and cargo edited after sealing in
        this process). It is not authentication: see the module docstring.
        """
        actual = self.content_digest()
        if expected_digest is None:
            expected_digest = self.sealed_digest
        if expected_digest is None:
            return False
        return _consttime_eq(actual, expected_digest)

    # ------------------------------------------------------------------ #
    # Serialization
    # ------------------------------------------------------------------ #
    def to_wire(self) -> Dict[str, Any]:
        """
        Full wire representation, including the stamped ``content_digest`` so a
        receiver can verify integrity without re-deriving the seal context.
        """
        return {
            "vouch_envelope": ENVELOPE_VERSION,
            "envelope_id": self.envelope_id,
            "to": self.to_did,
            "from": self.from_did,
            "created": self.created,
            "content_type": self.content_type,
            "content_digest": self.content_digest(),
            "payload": self.payload,
            "attestations": self.attestations,
            "provenance": self.provenance,
        }

    @classmethod
    def from_wire(cls, data: Dict[str, Any]) -> "VouchEnvelope":
        """
        Reconstruct an envelope from its wire form and verify its seal.

        An envelope with no ``content_digest`` is opened too, and a warning is
        logged. Call :meth:`verify_integrity` to know whether the cargo
        arrived whole: it is False for such an envelope.

        Raises:
          PayloadIntegrityError: if the recomputed digest does not match the
            ``content_digest`` carried on the wire, the cargo was altered.
          ValueError: if the envelope is structurally malformed.
        """
        if not isinstance(data, dict):
            raise ValueError("an envelope is a JSON object")
        version = data.get("vouch_envelope")
        if version != ENVELOPE_VERSION:
            raise ValueError("unsupported envelope version")

        for name in ("to", "from"):
            if not isinstance(data.get(name), str) or not data[name]:
                raise ValueError(f'the envelope\'s "{name}" must be a DID')
        if not isinstance(data.get("payload"), dict):
            raise ValueError('the envelope\'s "payload" must be a JSON object')
        attestations = data.get("attestations", [])
        if not isinstance(attestations, list) or not all(isinstance(a, dict) for a in attestations):
            raise ValueError('the envelope\'s "attestations" must be a list of JSON objects')
        if not isinstance(data.get("provenance", {}), dict):
            raise ValueError('the envelope\'s "provenance" must be a JSON object')
        for name in ("created", "envelope_id", "content_type"):
            if not isinstance(data.get(name, ""), str):
                raise ValueError(f'the envelope\'s "{name}" must be text')
        stamped = data.get("content_digest")
        if stamped is not None and not isinstance(stamped, str):
            raise ValueError('the envelope\'s "content_digest" must be text')

        env = cls(
            to_did=data["to"],
            from_did=data["from"],
            payload=data["payload"],
            attestations=attestations,
            provenance=data.get("provenance", {}),
            created=data.get("created", _now_iso8601()),
            envelope_id=data.get("envelope_id", f"urn:uuid:{uuid.uuid4()}"),
            content_type=data.get("content_type", ENVELOPE_CONTENT_TYPE),
        )

        if stamped is None:
            logger.warning(
                "an envelope came with no content_digest, so nothing says its cargo arrived whole"
            )
            return env
        env.sealed_digest = stamped
        try:
            whole = env.verify_integrity(stamped)
        except RecursionError:
            raise ValueError("the envelope is nested too deeply") from None
        except TypeError as exc:
            raise ValueError(f"the envelope's cargo is not plain JSON: {exc}") from None
        if not whole:
            # Local import to avoid a circular dependency with base.py.
            from vouch.profiles.transport.base import PayloadIntegrityError

            raise PayloadIntegrityError(
                "envelope content digest mismatch: payload, attestations, or "
                "provenance were altered in transit"
            )
        return env


def _consttime_eq(a: str, b: str) -> bool:
    """Constant-time-ish string compare for digest equality."""
    import hmac

    if not isinstance(a, str) or not isinstance(b, str):
        return False
    # As bytes: compare_digest takes text only when it is ASCII.
    return hmac.compare_digest(
        a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass")
    )


def build_envelope(
    *,
    from_did: str,
    to_did: str,
    payload: Dict[str, Any],
    attestations: Optional[List[Dict[str, Any]]] = None,
    provenance: Optional[Dict[str, Any]] = None,
) -> VouchEnvelope:
    """
    Convenience constructor for a Vouch envelope.

    ``payload`` should be an already-signed Vouch credential, typically the
    dict returned by ``Signer.sign(...)``. It is stored by reference
    and never mutated, so its Data Integrity proof remains valid.
    """
    env = VouchEnvelope(
        to_did=to_did,
        from_did=from_did,
        payload=payload,
        attestations=list(attestations) if attestations else [],
        provenance=dict(provenance) if provenance else {},
    )
    env.sealed_digest = env.content_digest()
    return env
