"""Record which AAT authorised an action on the Vouch Protocol credential it produced.

The link rides inside the credential's existing ``intent`` object. ``intent`` is
validated for ``action``, ``target``, and ``resource`` and placed verbatim into
``credentialSubject.intent``, so extra keys survive into the credential and are
covered by the Data Integrity proof.

Supports both:
- IETF AAT -02 JWS verification results (:class:`integrations.aat.aat_jws.AatJwsResult`)
  with zero dependency on ``tenuo``, and
- Legacy CBOR / Tenuo :class:`integrations.aat.aat_chain.VerifiedChain` objects.
"""

from __future__ import annotations

import hashlib
import math
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from vouch._lifetime import check_valid_seconds
from vouch.crypto import jcs

from .aat_jws import AatJwsResult

__all__ = [
    "AAT_LINK_KEY",
    "build_aat_link",
    "attach_aat_link",
    "extract_aat_link",
    "sign_with_aat_link",
]

#: Key used inside ``intent`` to carry the authorising delegation.
AAT_LINK_KEY = "authorizedBy"


def _parse_rfc3339(value: str) -> datetime:
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"timestamp must include a timezone offset: {value!r}")
    return dt.astimezone(timezone.utc)


def _require_aware_utc(value: datetime, name: str) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a timezone-aware datetime, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware (naive datetimes are refused)")
    return value.astimezone(timezone.utc)


def _expiry_epoch(chain: Any) -> float:
    if isinstance(chain, AatJwsResult):
        if not chain.allowed or chain.leaf is None:
            raise ValueError("cannot link an unverified or denied AAT -02 result")
        return float(chain.leaf.exp)
    expires_at = getattr(chain, "expires_at", None)
    if not isinstance(expires_at, str) or not expires_at:
        raise TypeError(
            f"chain must be an AatJwsResult or legacy VerifiedChain, got {type(chain).__name__}"
        )
    return _parse_rfc3339(expires_at).timestamp()


def build_aat_link(
    chain: Any,
    *,
    args: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Build the link object for a verified AAT -02 JWS result or legacy CBOR chain.

    For AAT -02 JWS results, ``args`` (when provided) is hashed with
    ``SHA-256(JCS(args))`` so raw argument values never enter the credential.
    """
    if isinstance(chain, AatJwsResult):
        if not chain.allowed or chain.leaf is None or chain.root is None:
            raise ValueError("cannot build an AAT link from a denied or empty AatJwsResult")
        link: Dict[str, Any] = {
            "scheme": "aat-02",
            "jti": chain.leaf.jti,
            "chainRoot": chain.root.jti,
            "rootHash": chain.root.signing_input_hash,
            "leafHash": chain.leaf.signing_input_hash,
            "depth": chain.leaf.del_depth,
        }
        if isinstance(chain.pop_claims, Mapping) and isinstance(chain.pop_claims.get("jti"), str):
            link["popJti"] = chain.pop_claims["jti"]
        if args is not None:
            link["argsDigest"] = (
                "sha256:" + hashlib.sha256(jcs.canonicalize(dict(args))).hexdigest()
            )
        return link

    leaf_jti = getattr(chain, "leaf_jti", None)
    root_jti = getattr(chain, "root_jti", None)
    depth = getattr(chain, "depth", None)
    if (
        not isinstance(leaf_jti, str)
        or not isinstance(root_jti, str)
        or isinstance(depth, bool)
        or not isinstance(depth, int)
    ):
        raise TypeError(
            f"chain must be an AatJwsResult or legacy VerifiedChain, got {type(chain).__name__}"
        )
    return {
        "scheme": "aat",
        "jti": leaf_jti,
        "chainRoot": root_jti,
        "depth": depth,
    }


def attach_aat_link(
    intent: Dict[str, Any],
    chain: Any,
    *,
    args: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Return a copy of ``intent`` carrying the AAT link. Never mutates input."""
    enriched = dict(intent)
    enriched[AAT_LINK_KEY] = build_aat_link(chain, args=args)
    return enriched


def extract_aat_link(credential: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Pull the AAT link back out of an issued credential, or ``None``."""
    subject = credential.get("credentialSubject")
    if not isinstance(subject, dict):
        return None
    intent = subject.get("intent")
    if not isinstance(intent, dict):
        return None
    link = intent.get(AAT_LINK_KEY)
    return link if isinstance(link, dict) else None


def _seconds_until_leaf_expiry(chain: Any, moment: datetime) -> int:
    remaining = _expiry_epoch(chain) - moment.timestamp()
    return int(math.floor(remaining))


def sign_with_aat_link(
    signer: Any,
    chain: Any,
    *,
    action: str,
    target: str,
    resource: str,
    args: Optional[Mapping[str, Any]] = None,
    valid_seconds: Optional[int] = None,
    clamp_to_leaf_expiry: bool = True,
    now: Optional[datetime] = None,
    **sign_kwargs: Any,
) -> Dict[str, Any]:
    """Issue a Vouch Protocol credential that records the AAT which authorised the action.

    The credential's validity is clamped so it never outlives the authority that
    justified it. When ``now`` is supplied (timezone-aware UTC ``datetime``), it
    is also forwarded as ``valid_from`` (unless the caller already supplied
    ``valid_from``) so ``validFrom + validSeconds`` never exceeds ``leaf.exp``.
    """
    if valid_seconds is not None:
        check_valid_seconds(valid_seconds)

    explicit_valid_from = sign_kwargs.get("valid_from")
    if explicit_valid_from is not None:
        anchor_dt = _require_aware_utc(explicit_valid_from, "valid_from")
        sign_kwargs["valid_from"] = anchor_dt
    elif now is not None:
        anchor_dt = _require_aware_utc(now, "now")
        sign_kwargs["valid_from"] = anchor_dt
    else:
        anchor_dt = datetime.now(timezone.utc)

    intent = attach_aat_link(
        {"action": action, "target": target, "resource": resource},
        chain,
        args=args,
    )

    requested: Optional[int]
    if valid_seconds is not None:
        requested = valid_seconds
    else:
        default_exp = getattr(signer, "default_expiry", None)
        if default_exp is not None:
            check_valid_seconds(default_exp)
            requested = default_exp
        else:
            requested = None

    if clamp_to_leaf_expiry:
        remaining = _seconds_until_leaf_expiry(chain, anchor_dt)
        if remaining <= 0:
            leaf_id = (
                chain.leaf.jti
                if isinstance(chain, AatJwsResult) and chain.leaf is not None
                else getattr(chain, "leaf_jti", "unknown")
            )
            raise ValueError(
                f"AAT leaf {leaf_id} has expired; refusing to issue a credential for expired authority"
            )
        requested = remaining if requested is None else min(requested, remaining)

    if requested is not None:
        check_valid_seconds(requested)
        sign_kwargs["valid_seconds"] = requested

    return signer.sign(intent=intent, **sign_kwargs)
