"""
Executable caveats: conditional authority that travels inside a delegation chain.

Capability attenuation narrows *static* fields (action, target, resource, time,
rate). Real grants are *conditional*: "approve refunds, but only for orders that
shipped, and never above the customer's lifetime spend," "only during a declared
incident," "never two disbursements to the same payee within an hour." None of
that is a narrowing of a static field.

This module attaches **caveats** to the links of a delegation chain. A caveat is
a deterministic, side-effect-free predicate over a proposed action's context.
Three properties make it real enforcement rather than advice:

  1. Every verifier MUST evaluate every accumulated caveat, and denies if any one
     denies.
  2. Caveats **accumulate** down the chain: a grantor's condition binds every
     descendant, however many hops away.
  3. No descendant can **remove** an ancestor's caveat, because each link signs
     its caveat set and its parent, and a verifier requires the presented chain
     to root at the grantor.

Every link is also bound to its place in the chain: only the delegatee a link
names (`credentialSubject.to`) can issue the next link, a link's attenuation is
never broader than its parent's (the same non-expansion rule as delegation
chains, `vouch.delegation.attenuation`), and each link carries a validity window inside
its parent's. A verifier can pass a revocation oracle to refuse a chain that
includes a revoked link id or a revoked issuer or delegatee DID.

The reference caveats here are a small **standard library** (value and
running-total ceilings, time windows, allow-lists, an incident gate, a rate
limit, a boolean flag). Each is declarative and parameterised, so it evaluates
identically in every language SDK without shipping code. A custom caveat pinned
by module hash is the documented escape hatch for logic the standard set cannot
express. This is the on-protocol form of the method disclosed in PAD-086.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

from vouch._renamed import renamed
from vouch.crypto import data_integrity
from vouch.delegation.attenuation import (
    MAX_JSON_NESTING,
    _is_number,
    _json_equal,
    _string_set,
    chain_budget_exceeded,
    inherit,
    json_nesting_exceeds,
    malformed_dimension,
    non_expansion,
    resource_within,
)
from vouch.crypto.jcs import canonicalize
from vouch.crypto.record_proofs import (
    check_rule,
    issuer_problem,
    look_up_mldsa,
    second_signature,
    sign_record,
    signer_keys,
)
from vouch.timefmt import (
    ProtocolTimeError,
    check_clock_skew,
    parse_protocol_time,
    resolve_now,
    window_state,
)

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

logger = logging.getLogger(__name__)

CAPABILITY_TYPE = "CapabilityDelegation"

# Structured reasons (stable strings, mirrored by the SDKs).
REASON_INVALID_LINK_PROOF = "invalid_link_proof"
REASON_BROKEN_CHAIN = "broken_chain"
REASON_UNROOTED = "unrooted_capability"
REASON_UNKNOWN_TYPE = "caveat_unknown_type"
REASON_MODULE_UNAVAILABLE = "caveat_module_unavailable"
REASON_BUDGET_EXCEEDED = "verifier_budget_exceeded"
REASON_NOT_DELEGATEE = "not_delegatee"
REASON_EXPIRED = "capability_expired"
REASON_NOT_YET_VALID = "capability_not_yet_valid"
REASON_MALFORMED_LINK = "capability_malformed"
REASON_REVOKED = "capability_revoked"
REASON_MALFORMED_CAVEAT = "caveat_malformed"
# The refusal when the caller names no trusted starting point (no root_issuer
# and no trusted_root), the same rule as for delegation chains.
REASON_UNTRUSTED_START = "the chain's starting point is not trusted: pass trusted roots"
# Prefix for a context that leaves out an action, target or resource the chain
# constrains (the full reason is "context_missing:<dimension>").
REASON_CONTEXT_MISSING = "context_missing"
# Prefix for a context whose action, target or resource the chain does not grant
# (the full reason is "outside_capability:<dimension>").
REASON_OUTSIDE_CAPABILITY = "outside_capability"

# Default lifetime of a capability link when the issuer does not choose one.
DEFAULT_CAPABILITY_VALID_SECONDS = 3600


class CaveatError(Exception):
    """Raised on malformed caveat or capability input."""


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]


def _mb64(b: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _digest(obj: Any) -> str:
    return _mb64(hashlib.sha256(canonicalize(obj)).digest())


def _parse_time(value: Any) -> Optional[datetime]:
    """A protocol time (the strict grammar in `vouch.timefmt`), else None."""
    try:
        return parse_protocol_time(value)
    except ProtocolTimeError:
        return None


def _link_view(link: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """A capability link as the six-dimension shape `non_expansion` compares,
    or None when its subject or attenuation is not an object. A key that is
    present keeps its value (null included), so null is refused, not ignored."""
    subject = link.get("credentialSubject")
    if not isinstance(subject, dict):
        return None
    att = subject.get("attenuation", {})
    if not isinstance(att, dict):
        return None
    view: Dict[str, Any] = {
        "intent": {k: att[k] for k in ("action", "target", "resource") if k in att},
        "validFrom": link.get("validFrom"),
        "validUntil": link.get("validUntil"),
    }
    for k in ("rate", "policy"):
        if k in att:
            view[k] = att[k]
    return view


def _revocation_oracle(
    revoked: Optional[Union[Iterable[str], Callable[[str], bool]]],
) -> Callable[[str], bool]:
    if revoked is None:
        return lambda _id: False
    if callable(revoked):
        return revoked
    revoked_set = set(revoked)
    return lambda _id: _id in revoked_set


def _type_list(credential: Dict[str, Any]) -> list:
    t = credential.get("type")
    if isinstance(t, str):
        return [t]
    return list(t) if isinstance(t, list) else []


def _proof_acceptable(link: Dict[str, Any], moment: datetime, skew: Union[int, float]) -> bool:
    """Each of the link's proofs is a Data Integrity proof made for
    assertionMethod by a key of its issuer, whose ``created`` (when present) is
    a protocol time and whose ``expires`` (when present, null included) has not
    passed. Which proofs it needs is :func:`issuer_problem`'s to say."""
    given = link.get("proof")
    issuer = link.get("issuer")
    proofs = given if isinstance(given, list) else [given]
    return (
        isinstance(issuer, str)
        and bool(proofs)
        and all(_one_acceptable(proof, issuer, moment, skew) for proof in proofs)
    )


def _one_acceptable(proof: Any, issuer: str, moment: datetime, skew: Union[int, float]) -> bool:
    if not isinstance(proof, dict):
        return False
    if (
        proof.get("type") != data_integrity.PROOF_TYPE
        or not data_integrity._proof_bound_to_issuer(proof, issuer)
        or not isinstance(proof.get("proofValue"), str)
    ):
        return False
    if "created" in proof and _parse_time(proof["created"]) is None:
        return False
    if "expires" in proof:
        try:
            if window_state(moment, None, proof["expires"], skew) != "ok":
                return False
        except ProtocolTimeError:
            return False
    return True


# The params each standard caveat needs: name -> "str" | "num" | "list".
_CAVEAT_PARAMS: Dict[str, Dict[str, str]] = {
    "value_ceiling": {"field": "str", "max": "num"},
    "running_total_ceiling": {"field": "str", "total_field": "str", "max": "num"},
    "time_window": {"field": "str", "start": "num", "end": "num"},
    "allowlist": {"field": "str", "values": "list"},
    "flag_true": {"field": "str"},
    "incident_gate": {"field": "str"},
    "rate_limit": {"count_field": "str", "max_count": "num"},
}


def _caveat_well_formed(cav: Any) -> bool:
    """A caveat is an object; its id, when present, a string; its params, when
    present, an object. A standard type also needs its params, each of the
    right kind."""
    if not isinstance(cav, dict):
        return False
    if "id" in cav and not isinstance(cav["id"], str):
        return False
    params = cav.get("params", {})
    if not isinstance(params, dict):
        return False
    spec = _CAVEAT_PARAMS.get(cav.get("type"))  # type: ignore[arg-type]
    if spec is None:
        return True  # unknown or custom types deny later with their own reason
    for name, kind in spec.items():
        if name not in params:
            return False
        v = params[name]
        if kind == "str" and not isinstance(v, str):
            return False
        if kind == "num" and not _is_number(v):
            return False
        if kind == "list" and not isinstance(v, list):
            return False
    return True


def _link_caveats(link: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """A link's caveats, or None when they are malformed."""
    subject = link.get("credentialSubject")
    cavs = subject.get("caveats", []) if isinstance(subject, dict) else []
    # A present "caveats": null is malformed, never "no caveats".
    if not isinstance(cavs, list) or not all(_caveat_well_formed(c) for c in cavs):
        return None
    return cavs


def _context_scope_reason(effective: Dict[str, Any], context: Dict[str, Any]) -> Optional[str]:
    """Refuse a context whose action, target or resource the chain does not
    grant. When the chain constrains a dimension, the context must say what it
    is (``context_missing:<dimension>`` otherwise)."""
    intent = effective.get("intent", {})
    for dim in ("action", "target", "resource"):
        if dim in intent and dim not in context:
            return f"{REASON_CONTEXT_MISSING}:{dim}"
    for dim in ("action", "target"):
        if dim in intent:
            value = context[dim]
            if not isinstance(value, str) or value not in _string_set(intent[dim]):
                return f"{REASON_OUTSIDE_CAPABILITY}:{dim}"
    if "resource" in intent:
        value = context["resource"]
        if not isinstance(value, str) or not resource_within(value, intent["resource"]):
            return f"{REASON_OUTSIDE_CAPABILITY}:resource"
    return None


# ---------------------------------------------------------------------------
# Caveat construction and evaluation (the standard library)
# ---------------------------------------------------------------------------


def caveat(cav_id: str, cav_type: str, **params: Any) -> Dict[str, Any]:
    """Build a caveat: an id, a type from the standard library, and its params."""
    if not cav_id or not cav_type:
        raise CaveatError("a caveat needs an id and a type")
    return {"id": cav_id, "type": cav_type, "params": dict(params)}


# Named convenience builders for the standard caveats.
def value_ceiling(cav_id: str, *, field: str = "amount", limit: float) -> Dict[str, Any]:
    return caveat(cav_id, "value_ceiling", field=field, max=limit)


def running_total_ceiling(
    cav_id: str, *, field: str = "amount", total_field: str = "runningTotal", limit: float
) -> Dict[str, Any]:
    return caveat(cav_id, "running_total_ceiling", field=field, total_field=total_field, max=limit)


def time_window(cav_id: str, *, field: str = "hour", start: int, end: int) -> Dict[str, Any]:
    return caveat(cav_id, "time_window", field=field, start=start, end=end)


def allowlist(cav_id: str, *, field: str, values: List[Any]) -> Dict[str, Any]:
    return caveat(cav_id, "allowlist", field=field, values=list(values))


def flag_true(cav_id: str, *, field: str) -> Dict[str, Any]:
    return caveat(cav_id, "flag_true", field=field)


def incident_gate(cav_id: str, *, field: str = "incidentActive") -> Dict[str, Any]:
    return caveat(cav_id, "incident_gate", field=field)


def rate_limit(cav_id: str, *, count_field: str = "recentCount", max_count: int) -> Dict[str, Any]:
    return caveat(cav_id, "rate_limit", count_field=count_field, max_count=max_count)


def _num(ctx: Dict[str, Any], key: str) -> Optional[Union[int, float]]:
    """The context's number at ``key``, or None when it is missing or not a
    number (a caveat that needs it then denies)."""
    v = ctx.get(key)
    return v if _is_number(v) else None


def evaluate_caveat(cav: Dict[str, Any], context: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """
    Evaluate one caveat against an action context.

    Returns ``(True, None)`` if the caveat is satisfied, else
    ``(False, reason)``. Deterministic: no clock, randomness, or I/O; every input
    comes from ``context``. An unknown standard type, or a custom module with no
    registered runtime, denies with a structured reason; so does a caveat whose
    params are malformed (``caveat_malformed``). A number the caveat needs that
    the context lacks denies the caveat.
    """
    if not _caveat_well_formed(cav) or not isinstance(context, dict):
        return (False, REASON_MALFORMED_CAVEAT)
    t = cav.get("type")
    p = cav.get("params", {})
    cav_id = cav.get("id")
    denied = (False, f"caveat_denied:{cav_id}" if isinstance(cav_id, str) else "caveat_denied")

    if t == "value_ceiling":
        v = _num(context, p["field"])
        ok = v is not None and v <= p["max"]
    elif t == "running_total_ceiling":
        total, amount = _num(context, p["total_field"]), _num(context, p["field"])
        ok = total is not None and amount is not None and total + amount <= p["max"]
    elif t == "time_window":
        h = _num(context, p["field"])
        ok = h is not None and p["start"] <= h < p["end"]
    elif t == "allowlist":
        ok = p["field"] in context and any(
            _json_equal(context[p["field"]], allowed) for allowed in p["values"]
        )
    elif t == "flag_true":
        ok = context.get(p["field"]) is True
    elif t == "incident_gate":
        ok = context.get(p["field"]) is True
    elif t == "rate_limit":
        n = _num(context, p["count_field"])
        ok = n is not None and n < p["max_count"]
    elif cav.get("moduleHash"):
        # A custom WASM caveat: the escape hatch. Denies here until a conforming
        # deterministic runtime is registered to evaluate the pinned module.
        return (False, REASON_MODULE_UNAVAILABLE)
    else:
        return (False, REASON_UNKNOWN_TYPE)

    return (True, None) if ok else denied


# ---------------------------------------------------------------------------
# Signed capability links carrying caveats
# ---------------------------------------------------------------------------


def build_capability(
    signer: Any,
    *,
    to: str,
    attenuation: Dict[str, Any],
    caveats: Optional[List[Dict[str, Any]]] = None,
    parent: Optional[Dict[str, Any]] = None,
    credential_id: Optional[str] = None,
    valid_seconds: int = DEFAULT_CAPABILITY_VALID_SECONDS,
    valid_from: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue a signed capability-delegation link, optionally carrying caveats and
    referencing a parent link (whose digest it pins).

    The link is valid for `valid_seconds` from `valid_from` (default now). A
    child link is clamped inside its parent's window.

    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    if isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int) or valid_seconds <= 0:
        raise CaveatError("valid_seconds must be a positive integer")
    try:
        start = resolve_now(valid_from, "valid_from")
    except ProtocolTimeError as e:
        raise CaveatError(str(e)) from e
    start = start.replace(microsecond=0)
    until = start + timedelta(seconds=valid_seconds)

    if not isinstance(attenuation, dict):
        raise CaveatError("attenuation must be an object")
    if caveats and not all(_caveat_well_formed(c) for c in caveats):
        raise CaveatError("every caveat needs a type and well-formed params")
    subject: Dict[str, Any] = {"to": to, "attenuation": dict(attenuation)}
    if caveats:
        subject["caveats"] = list(caveats)
    if parent is not None:
        subject["parent"] = {"id": parent.get("id"), "digest": _digest(parent)}
        parent_from = _parse_time(parent.get("validFrom"))
        parent_until = _parse_time(parent.get("validUntil"))
        if parent_from is None or parent_until is None:
            raise CaveatError("the parent capability has no validity window")
        start = max(start, parent_from)
        until = min(until, parent_until)
        if until <= start:
            raise CaveatError("the parent capability has expired")

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", CAPABILITY_TYPE],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": signer.get_did(),
        "validFrom": _iso(start),
        "validUntil": _iso(until),
        "credentialSubject": subject,
    }
    return sign_record(signer, credential, post_quantum=post_quantum, error=CaveatError)


def chain_caveats(chain: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The accumulated (effective) caveat set of a root-to-leaf chain: every
    link's caveats, ancestors first. Only an exact repeat of a caveat already
    listed is left out, so a descendant's caveat that reuses an ancestor's id,
    or has no id, is still evaluated.

    Raises:
        CaveatError: A link or its caveats are malformed.
    """
    seen = set()
    out: List[Dict[str, Any]] = []
    for link in chain:
        if not isinstance(link, dict):
            raise CaveatError("a capability link is an object")
        cavs = _link_caveats(link)
        if cavs is None:
            raise CaveatError("a capability link's caveats are malformed")
        for cav in cavs:
            if json_nesting_exceeds(cav, MAX_JSON_NESTING):
                raise CaveatError("a caveat nests too deeply")
            try:
                key = json.dumps(cav, sort_keys=True, separators=(",", ":"), allow_nan=False)
            except (TypeError, ValueError) as e:
                raise CaveatError(f"a caveat is not plain JSON: {e}") from e
            if key not in seen:
                seen.add(key)
                out.append(cav)
    return out


def _trusted_starts(root_issuer: Any, trusted_root: Any) -> List[str]:
    """Every trusted starting point the caller named, as DIDs."""
    from vouch.trusted_roots import TrustedRootError, normalize_root

    names: List[Any] = []
    if root_issuer is not None:
        names.append(root_issuer)
    if trusted_root is not None:
        if isinstance(trusted_root, (str, bytes)) or not isinstance(trusted_root, Iterable):
            raise CaveatError("trusted_root must be a list of DIDs or domain names")
        names.extend(trusted_root)
    out = []
    for name in names:
        try:
            out.append(normalize_root(name))
        except TrustedRootError as e:
            raise CaveatError(str(e)) from e
    return out


def _link_key(key_resolver: Callable[[str], Any], issuer: str) -> Tuple[Any, Optional[str]]:
    """The Ed25519 key to check a link with, or None (a refusal), and the
    ML-DSA key that came with it, if any.

    A resolver that raises is a refusal. For a did:key issuer the key is the
    one the DID encodes: a resolver answer must equal it, and a did:key that
    does not decode refuses.
    """
    from vouch.verifier import _coerce_ed25519_public_key, _resolve_did_key

    try:
        key, mldsa = signer_keys(key_resolver(issuer), None, issuer)
    except Exception as e:  # noqa: BLE001 - a resolver failure is a refusal
        logger.debug("capability key resolver failed for %s: %s", issuer[:80], type(e).__name__)
        return None, None
    resolved = _coerce_ed25519_public_key(key) if key is not None else None
    if issuer.startswith("did:key:"):
        own = _resolve_did_key(issuer)
        if own is None:
            return None, None
        if resolved is None:
            return (own if key is None else None), mldsa
        if _raw(resolved) != _raw(own):
            return None, None
    return resolved, mldsa


def _raw(key: Any) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


@renamed(trusted_roots="trusted_root")
def verify_capability(
    chain: List[Dict[str, Any]],
    key_resolver: Callable[[str], Any],
    context: Dict[str, Any],
    *,
    root_issuer: Optional[str] = None,
    max_caveats: Optional[int] = None,
    now: Optional[datetime] = None,
    revoked: Optional[Union[Iterable[str], Callable[[str], bool]]] = None,
    clock_skew_seconds: int = 30,
    trusted_root: Optional[Iterable[str]] = None,
    mldsa_key_resolver: Optional[Callable[[str], Any]] = None,
    require_post_quantum: bool = True,
) -> Optional[str]:
    """
    Verify a capability chain and evaluate its accumulated caveats.

    Returns None if the action is allowed, else a structured reason. First,
    from the link fields alone and before any key is resolved: a trusted
    starting point is named (``root_issuer`` or ``trusted_root``), the first
    link's issuer is one of them, and each link's issuer is the delegatee its
    parent names. Then, per link: its shape, signature (an eddsa-jcs-2022
    proof made for assertionMethod by a key of its issuer, with a valid
    ``created`` and an ``expires`` that has not passed), validity window, and
    revocation status; its parent-digest linkage; that its attenuation is not
    broader than what its ancestors granted (a dimension a link leaves out is
    inherited, and a dimension written as null is refused). Then that the
    context names every action, target and resource the chain constrains and
    stays inside them; an optional caveat-count budget; and finally every
    accumulated caveat against ``context``. Malformed links and caveats, and a
    key resolver that fails, are refused with a reason, never with an
    exception.

    Args:
        chain: The delegation links ordered root-first to leaf-last.
        key_resolver: Maps an issuer DID to its verifying key (JWK/Multikey/key).
            For a did:key issuer the answer must be the key the DID encodes
            (None means "use the DID's own key").
        context: The proposed action's facts the caveats are evaluated against.
            It must carry the ``action``, ``target`` and ``resource`` being
            performed for each of them the chain constrains.
        root_issuer: A trusted starting point: the first link's issuer must
            equal this DID. A descendant therefore cannot shed an ancestor's
            caveat by presenting a shortened chain.
        trusted_root: Trusted starting points (DIDs, or bare domains for
            did:web), when there is more than one. With neither this nor
            ``root_issuer`` every chain is refused.
        mldsa_key_resolver: Maps an issuer DID to its ML-DSA key (raw bytes or
            a "u" Multikey), pinned or from its DID document, or to None when it
            has none. A lookup that raises refuses the chain. Leave it out when
            ``key_resolver`` gives each issuer's own identity, DID document or
            both keys.
        require_post_quantum: Every link needs both proofs. False checks the
            Ed25519 proofs alone, for links made with an older version.
        max_caveats: Optional ceiling on the accumulated caveat count.
        now: Evaluation time for the validity windows (default: now, UTC). A
            datetime without a timezone is refused.
        revoked: Optional revocation oracle: a collection of revoked link ids /
            DIDs, or a callable ``is_revoked(id) -> bool``. A chain containing a
            revoked link id, issuer, or delegatee is refused.
        clock_skew_seconds: Allowed clock drift for the validity windows, 0 to
            120 seconds.

    Raises:
        CaveatError: The chain is empty or not a list, the context is not an
            object, ``now`` has no timezone, the skew is out of range, or a
            trusted root is not a DID or domain name.
    """
    if not isinstance(chain, list) or not chain:
        raise CaveatError("chain must have at least one link")
    if not isinstance(context, dict):
        raise CaveatError("context must be an object")
    try:
        moment = resolve_now(now)
        check_clock_skew(clock_skew_seconds)
    except ProtocolTimeError as e:
        raise CaveatError(str(e)) from e
    roots = _trusted_starts(root_issuer, trusted_root)
    is_revoked = _revocation_oracle(revoked)
    check_rule(require_post_quantum)

    try:
        if chain_budget_exceeded(chain) is not None:
            return REASON_BUDGET_EXCEEDED
    except ValueError:
        return REASON_MALFORMED_LINK

    # From the link fields alone, before any key is resolved.
    if not roots:
        return REASON_UNTRUSTED_START
    for i, link in enumerate(chain):
        if not isinstance(link, dict) or not isinstance(link.get("issuer"), str):
            return REASON_INVALID_LINK_PROOF
        subject = link.get("credentialSubject")
        if not isinstance(subject, dict) or not isinstance(subject.get("to"), str):
            return REASON_MALFORMED_LINK
        if i > 0 and link["issuer"] != chain[i - 1]["credentialSubject"]["to"]:
            return REASON_NOT_DELEGATEE
    if chain[0]["issuer"] not in roots:
        return REASON_UNROOTED

    effective: Dict[str, Any] = {}
    for i, link in enumerate(chain):
        if CAPABILITY_TYPE not in _type_list(link):
            return REASON_INVALID_LINK_PROOF
        resolved, own_mldsa = _link_key(key_resolver, link["issuer"])
        if resolved is None or not _proof_acceptable(link, moment, clock_skew_seconds):
            return REASON_INVALID_LINK_PROOF
        mldsa, failed = look_up_mldsa(
            mldsa_key_resolver, link["issuer"], require_post_quantum, link
        )
        if failed is not None:
            return REASON_INVALID_LINK_PROOF
        problem = issuer_problem(
            link,
            resolved,
            mldsa_public_key=mldsa or own_mldsa,
            require_post_quantum=require_post_quantum,
        )
        if problem is not None:
            return second_signature(problem, REASON_INVALID_LINK_PROOF)

        view = _link_view(link)
        cavs = _link_caveats(link)
        if view is None or cavs is None:
            return REASON_MALFORMED_LINK
        if not isinstance(link.get("validFrom"), str) or not isinstance(
            link.get("validUntil"), str
        ):
            return REASON_MALFORMED_LINK
        try:
            state = window_state(
                moment, link.get("validFrom"), link.get("validUntil"), clock_skew_seconds
            )
        except ProtocolTimeError:
            return REASON_MALFORMED_LINK
        if state == "inverted":
            return REASON_MALFORMED_LINK
        if state == "expired":
            return REASON_EXPIRED
        if state == "not_yet_valid":
            return REASON_NOT_YET_VALID

        subject = link["credentialSubject"]
        for ident in (link.get("id"), link.get("issuer"), subject.get("to")):
            if isinstance(ident, str) and is_revoked(ident):
                return REASON_REVOKED

        if i == 0:
            dimension = malformed_dimension(view)
            if dimension is not None:
                return f"scope_exceeds_parent:{dimension}"
            effective = view
            continue
        parent = chain[i - 1]
        parent_ref = subject.get("parent")
        if not isinstance(parent_ref, dict) or parent_ref.get("digest") != _digest(parent):
            return REASON_BROKEN_CHAIN
        if link.get("issuer") != parent["credentialSubject"].get("to"):
            return REASON_NOT_DELEGATEE
        dimension = non_expansion(effective, view)
        if dimension is not None:
            return f"scope_exceeds_parent:{dimension}"
        effective = inherit(effective, view)

    reason = _context_scope_reason(effective, context)
    if reason is not None:
        return reason

    accumulated = chain_caveats(chain)
    if max_caveats is not None and len(accumulated) > max_caveats:
        return REASON_BUDGET_EXCEEDED

    for cav in accumulated:
        allow, why = evaluate_caveat(cav, context)
        if not allow:
            return why
    return None


__all__ = [
    "DEFAULT_CAPABILITY_VALID_SECONDS",
    "REASON_EXPIRED",
    "REASON_MALFORMED_LINK",
    "REASON_NOT_DELEGATEE",
    "REASON_NOT_YET_VALID",
    "REASON_REVOKED",
    "REASON_MALFORMED_CAVEAT",
    "REASON_OUTSIDE_CAPABILITY",
    "REASON_CONTEXT_MISSING",
    "REASON_UNTRUSTED_START",
    "CaveatError",
    "CAPABILITY_TYPE",
    "caveat",
    "value_ceiling",
    "running_total_ceiling",
    "time_window",
    "allowlist",
    "flag_true",
    "incident_gate",
    "rate_limit",
    "evaluate_caveat",
    "build_capability",
    "chain_caveats",
    "verify_capability",
]
