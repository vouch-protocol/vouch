"""
Authority Freshness: state change as a first-class input to trust freshness.

Time-decay trust (`vouch.heartbeat.trust`, Specification §11.5) answers the
question "how long ago was this trust established". That is necessary but not
sufficient for a high-consequence agent. A treasury or trading agent can hold a
LivePass whose decayed trust is still comfortably above threshold at the
instant its mandate is suspended for fraud. Pure elapsed-time freshness keeps
accepting that live pass until it decays or its ~5 minute revocation cache
refreshes. Authority Freshness closes that window.

The freshness of an action is treated as a function of three inputs, not one:

    freshness(action) = f(elapsed_time, authority_state_version, consequence)

- elapsed_time is the existing time-decay computation.
- authority_state_version is a monotonic `authorityEpoch` published by the
  principal or issuer. Any authority-relevant transition (a fraud signal, a
  mandate suspension, an exposure breach, an incident) bumps the epoch and is
  signed with the same Data Integrity proof as every other credential.
- consequence reuses the tiers already defined for bounded-staleness revocation
  in `vouch.status.list` (`routine`, `sensitive`, `critical`), so a deployment
  has one consequence vocabulary, not two.

This module ships four pieces:

1. The `AuthorityState` credential: `build_authority_state` /
   `verify_authority_state`. It carries `authorityEpoch` and `status`, signed by
   the authority's DID.
2. The collapse rule: `evaluate_authority_freshness`. For a consequence tier
   that requires state-freshness, a live pass minted under an epoch older than the
   highest epoch the verifier has seen for that authority is REJECTED, even when
   its time-decay trust still passes. The window has collapsed to now.
3. The zero-tolerance tier: for `critical` actions the verifier does not trust
   any cached epoch at all. It requires a live M-of-N co-sign
   (`verify_live_authority_cosign`) produced at action time via
   `vouch.identity.threshold`, so the authority's current state is read at the moment of
   the action.
4. A reference epoch source: `AuthorityEpochs`. It keeps the highest epoch
   verified for each DID from the AuthorityStates its trusted authorities
   publish, and serves a guard both as its authority source and as the epochs
   its grant-epoch check compares (`vouch.guard.Guard(authority_source=...)`).

What is enforced locally vs. what needs a live check:

- `routine`  : time-decay only. Authority Freshness adds nothing. Enforced locally.
- `sensitive`: the epoch-collapse rule. Enforced locally against the highest epoch
  the verifier has already verified in an AuthorityState (pass its status and
  epoch as `current_authority_status` and `last_seen_authority_epoch`). No
  network call at action time.
- `critical` : the epoch-collapse rule AND a live co-sign read at action time. The
  co-sign is the only part that requires reaching a live quorum; everything else
  is a local comparison.
"""

from __future__ import annotations

import base64
import uuid
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timedelta
import threading
from typing import Any, Callable, Dict, Mapping, NamedTuple, Optional, Tuple, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.crypto.record_proofs import (
    READ_ONE_SIGNATURE,
    check_rule,
    mldsa_multikey,
    record_problem,
    sign_record,
    signer_keys,
)
from vouch import timefmt
from vouch.status.list import (
    CONSEQUENCE_CRITICAL,
    CONSEQUENCE_ROUTINE,
    CONSEQUENCE_SENSITIVE,
)
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

VC_TYPE = "VerifiableCredential"
AUTHORITY_STATE_TYPE = "AuthorityState"

# Authority status vocabulary. `active` is the only value under which a
# state-freshness-requiring action may proceed; every other value is an
# authority-relevant transition that MUST bump `authorityEpoch`.
STATUS_ACTIVE = "active"
STATUS_SUSPENDED = "suspended"
STATUS_INCIDENT = "incident"
STATUS_EXPOSURE_BREACHED = "exposure_breached"
STATUS_REVOKED = "revoked"

VALID_AUTHORITY_STATUSES = (
    STATUS_ACTIVE,
    STATUS_SUSPENDED,
    STATUS_INCIDENT,
    STATUS_EXPOSURE_BREACHED,
    STATUS_REVOKED,
)

# The label a live co-sign payload is domain-separated under, so a co-sign can
# never be replayed as some other kind of signed object.
LIVE_COSIGN_TYPE = "AuthorityStateCosign"

# Default freshness window for a live co-sign. A co-sign older than this is
# treated as not "read at action time" and rejected. Policy default, not a
# protocol constant.
DEFAULT_COSIGN_MAX_AGE_SECONDS = 30


# Refusal reasons of the authority-state-by-reference rules, the same text in
# every language binding.
AUTHORITY_STATE_MISSING = "authority_state_missing"
AUTHORITY_STATE_DIGEST_MISMATCH = "authority_state_digest_mismatch"
AUTHORITY_ISSUER_UNTRUSTED = "authority_issuer_untrusted"
# The largest AuthorityState a heartbeat carries or a vitals service takes (JCS
# bytes).
MAX_AUTHORITY_STATE_BYTES = 8192

# The largest epoch: every JSON reader (and every language binding) holds whole
# numbers up to 2^53 - 1 exactly. Larger ones are refused everywhere.
MAX_AUTHORITY_EPOCH = 2**53 - 1


def _is_epoch(value: Any) -> bool:
    return (
        isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_AUTHORITY_EPOCH
    )


class AuthorityStateError(Exception):
    """Raised when an AuthorityState credential is malformed."""


# --------------------------------------------------------------------------- #
# The AuthorityState credential
# --------------------------------------------------------------------------- #


def build_authority_state(
    issuer_did: str,
    authority_epoch: int,
    *,
    status: str = STATUS_ACTIVE,
    valid_seconds: int = 300,
    valid_from: Optional[datetime] = None,
    subject_did: Optional[str] = None,
    credential_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Construct an unsigned AuthorityState credential.

    The caller signs it (eddsa-jcs-2022) with the authority's key before
    publishing it (:func:`sign_authority_state` does both in one step). The wire shape is a
    plain VC Data Model 2.0 credential so it canonicalizes byte-identically
    across every language binding.

    Args:
      issuer_did: DID of the authority publishing its state
        (e.g., "did:web:treasury.example.com").
      authority_epoch: Monotonic epoch counter. MUST strictly increase on every
        authority-relevant transition. A non-negative integer.
      status: One of VALID_AUTHORITY_STATUSES. Defaults to "active".
      valid_seconds: Validity window in seconds. Default 300.
      valid_from: Optional override for `validFrom`. Defaults to current UTC.
      subject_did: The DID the state is about. Defaults to `issuer_did` (an
        authority publishing its own state).
      credential_id: Optional credential id. Defaults to a fresh UUID URN.

    Returns:
      A dict suitable for proof attachment.
    """
    check_valid_seconds(valid_seconds)
    if not isinstance(authority_epoch, int) or isinstance(authority_epoch, bool):
        raise AuthorityStateError("authorityEpoch must be an integer")
    issued_at = timefmt.resolve_now(valid_from, "valid_from")
    expires_at = issued_at + timedelta(seconds=valid_seconds)
    # The core checks the epoch (0 to 2^53 - 1), the status and the issuer,
    # and writes the credential every binding writes.
    return _rule(
        "build",
        issuerDid=issuer_did or "",
        credentialId=credential_id or f"urn:uuid:{uuid.uuid4()}",
        authorityEpoch=authority_epoch,
        status=status,
        validFrom=_iso(issued_at),
        validUntil=_iso(expires_at),
        subjectDid=subject_did,
    )


def _rule(rule: str, **arguments: Any) -> Any:
    """One AuthorityState rule, run in the Rust core.

    Raises:
      AuthorityStateError: the core refused it (its text).
    """
    from vouch._corecall import CoreError, call, message

    try:
        return call("authority_state_rules", dict(arguments, fn=rule))
    except CoreError as e:
        raise AuthorityStateError(message(e)) from None


def sign_authority_state(
    signer: Any,
    authority_epoch: int,
    *,
    status: str = STATUS_ACTIVE,
    valid_seconds: int = 300,
    valid_from: Optional[datetime] = None,
    subject_did: Optional[str] = None,
    credential_id: Optional[str] = None,
    created: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build an AuthorityState credential and attach the authority's proof.

    The one-call form, mirroring `root_of_trust.build_root_of_trust`. Works with
    an in-process Signer (raw Ed25519 key) and with a backend Signer whose key
    lives outside the process (a secure element, a sidecar, a KMS, or a quorum).

    Args:
      signer: The authority's Signer. Its DID becomes the issuer.
      authority_epoch: Monotonic epoch counter for this state.
      status: One of VALID_AUTHORITY_STATUSES. Defaults to "active".
      created: Optional override for the proof timestamp, used to produce
        reproducible test vectors.
      post_quantum: The state carries two proofs, Ed25519 and ML-DSA, so
        whoever checks it needs the authority's ML-DSA key too
        (`vouch whoami --mldsa-key` prints it). False signs with the Ed25519
        key alone.
    """
    check_valid_seconds(valid_seconds)
    credential = build_authority_state(
        signer.did,
        authority_epoch,
        status=status,
        valid_seconds=valid_seconds,
        valid_from=valid_from,
        subject_did=subject_did,
        credential_id=credential_id,
    )
    return sign_record(
        signer,
        credential,
        post_quantum=post_quantum,
        created=created,
        error=AuthorityStateError,
    )


@dataclass(frozen=True)
class AuthorityStatePassport:
    """The verified content of an AuthorityState credential."""

    issuer_did: str
    subject_did: str
    authority_epoch: int
    status: str
    valid_from: datetime
    valid_until: datetime

    @property
    def is_active(self) -> bool:
        return self.status == STATUS_ACTIVE


def read_authority_epoch(credential: Dict[str, Any]) -> int:
    """
    Read `credentialSubject.authorityEpoch` from an AuthorityState credential
    without verifying its proof. For deciding which of two credentials is newer;
    never a substitute for `verify_authority_state`.
    """
    from vouch._corecall import json_text

    try:
        text = json_text(credential)
    except (TypeError, ValueError, RecursionError) as e:
        raise AuthorityStateError(f"the AuthorityState is not JSON: {type(e).__name__}") from None
    return int(_rule("readEpoch", credential=text))


def parse_authority_state_text(text: Union[str, bytes]) -> Any:
    """Parse an AuthorityState sent as JSON text. A key named twice in one
    object (which JSON readers resolve differently) and NaN or Infinity are
    refused, so every reader sees the same credential.

    Raises:
      ValueError: the text is not such JSON.
    """
    import json

    from vouch import _core

    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("the text is not UTF-8") from None
    try:
        _core.check_json_no_duplicates(text)
    except (_core.CoreError, UnicodeError) as e:
        raise ValueError(str(e)) from None
    return json.loads(text)


def authority_state_digest(credential: Union[Dict[str, Any], str]) -> str:
    """The content digest of an AuthorityState: what a heartbeat signs as
    `authorityStateDigest` and a LivePass records.

    ``"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential)))`` over the
    credential without its `proof`, the same encoding as
    `grant_chain.grant_digest`. A credential given as text is parsed with
    duplicate keys refused (`parse_authority_state_text`).

    Raises:
      AuthorityStateError: the credential is not a JSON object with a JCS form.
    """
    from vouch._corecall import CoreError, call, json_text, message

    if isinstance(credential, bytes):
        try:
            credential = credential.decode("utf-8")
        except UnicodeDecodeError:
            raise AuthorityStateError("the AuthorityState is not JSON: not UTF-8") from None
    if not isinstance(credential, (str, dict)):
        raise AuthorityStateError("an AuthorityState must be a JSON object")
    try:
        text = credential if isinstance(credential, str) else json_text(credential)
        return call("authority_state_digest", {"credential": text})["digest"]
    except CoreError as e:
        raise AuthorityStateError(f"the AuthorityState has no digest: {message(e)}") from None
    except (TypeError, ValueError, RecursionError) as e:
        raise AuthorityStateError(f"the AuthorityState has no JCS form: {e}") from None


EMPTY_TRUSTED_AUTHORITIES = (
    "the trusted-authority list is empty: name at least one authority, or leave "
    "trusted_authorities out"
)


class AuthorityKeys(NamedTuple):
    """The keys one trusted authority signs with."""

    ed25519: Ed25519PublicKey
    mldsa: Optional[str] = None
    """Its ML-DSA key as a "u" Multikey, or None when it is not known. A state
    with both proofs is refused without it."""

    def to_pin(self) -> Dict[str, Optional[str]]:
        """The keys as the core reads them."""
        raw = base64.b64encode(_raw(self.ed25519)).decode("ascii")
        return {"ed25519": raw, "mldsa": self.mldsa}


def trusted_authority_keys(trusted: Any) -> Dict[str, Ed25519PublicKey]:
    """Normalise trusted authorities to {authority DID: Ed25519 key}.

    Reads what :func:`trusted_authority_pins` reads, and gives the Ed25519 key
    of each authority alone.

    Raises:
      ValueError: as :func:`trusted_authority_pins`.
    """
    return {did: keys.ed25519 for did, keys in trusted_authority_pins(trusted).items()}


def trusted_authority_pins(trusted: Any) -> Dict[str, AuthorityKeys]:
    """Normalise trusted authorities to {authority DID: both its keys}.

    Accepts a mapping {DID: key} (a Multikey, a JWK, or a key object) or a
    list of did:key DIDs (each key is read from its DID). An authority
    signs with two keys, so write them as in a policy's ``trust.keys``:
    ``{"ed25519": key, "mldsa": "u..."}``, where a did:key may leave out
    ``ed25519``, or give the authority's own identity. An authority is
    always a DID bound to its keys: a state counts only when it verifies under
    the keys of the DID it names as its issuer.

    None means no trusted authorities were given ({}). An empty map or list
    is a configuration error: it would trust no one while looking set up.

    Raises:
      ValueError: the map or list is empty, an entry is not a DID with a
        usable Ed25519 key, a did:key entry is given a key other than its
        own, or an ML-DSA key is not one.
    """
    from vouch.verifier import _coerce_ed25519_public_key, _resolve_did_key

    if trusted is None:
        return {}
    if isinstance(trusted, dict):
        items = list(trusted.items())
    elif isinstance(trusted, (list, tuple, set, frozenset)):
        items = [(did, None) for did in trusted]
    else:
        raise ValueError("trusted authorities must be {DID: key} or a list of did:key DIDs")
    if not items:
        raise ValueError(EMPTY_TRUSTED_AUTHORITIES)
    out: Dict[str, AuthorityKeys] = {}
    for did, key in items:
        if not isinstance(did, str) or not did.startswith("did:"):
            raise ValueError(f"trusted authority {did!r} is not a DID")
        mldsa = None
        if isinstance(key, AuthorityKeys):
            key, mldsa = key
        else:
            key, mldsa = signer_keys(key, None, did, name=f"trusted authority {did}")
        own = _resolve_did_key(did) if did.startswith("did:key:") else None
        resolved = _coerce_ed25519_public_key(key) if key is not None else own
        if resolved is None:
            raise ValueError(f"trusted authority {did}: no usable Ed25519 key")
        if own is not None and _raw(resolved) != _raw(own):
            raise ValueError(f"trusted authority {did}: the key is not the one its DID names")
        out[did] = AuthorityKeys(resolved, mldsa_multikey(mldsa, f"trusted authority {did}: mldsa"))
    return out


def _raw(key: Ed25519PublicKey) -> bytes:
    from vouch.crypto.ed25519_check import raw_public_key

    return raw_public_key(key)


def verify_authority_state(
    credential: Union[Dict[str, Any], str],
    public_key: Optional[Union[Ed25519PublicKey, str, Dict[str, Any]]] = None,
    *,
    clock_skew_seconds: int = 30,
    at_time: Optional[datetime] = None,
    trusted_authorities: Optional[Any] = None,
    issuer_did: Optional[str] = None,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, Optional[AuthorityStatePassport]]:
    """
    Verify an AuthorityState credential's proof, timing, and shape.

    Unlike a VouchCredential, an AuthorityState carries no `intent.resource`
    binding, so the generic `Verifier.verify` (which requires one) does not
    apply. This performs the AuthorityState-specific flow:

      1. Resolve the issuer's Ed25519 key and verify the eddsa-jcs-2022 proof,
         and with the issuer's ML-DSA key given, the ML-DSA proof too.
      2. Bind each proof to the issuer and require proofPurpose=assertionMethod.
      3. Validate temporal claims (validFrom, validUntil).
      4. Validate the epoch and status shape.

    A state verifies only under its own issuer's key. With
    `trusted_authorities` (see :func:`trusted_authority_pins`) the keys are
    the ones trusted for the DID the state names as its issuer, and a state
    from any other issuer is refused. With `public_key`, pass `issuer_did`
    too: the state must name that issuer. The issuer's ML-DSA key then goes in
    `mldsa_public_key` (raw bytes or a "u" Multikey). A did:key issuer's state must
    verify under the key its DID names, whatever key is passed. Without
    `trusted_authorities` or `issuer_did`, a `public_key` is taken as the
    issuer's key on the caller's word (the old form, kept for callers that
    already bind it themselves).

    A state needs both proofs. `require_post_quantum=False` checks the Ed25519
    proof alone, for an authority on an older version. `public_key` may also be the
    issuer's own identity, which holds both keys.

    Returns (True, passport) on success, (False, None) otherwise: any
    credential, however malformed (deeply nested text, a `type` that is a
    number, a key named twice), is refused, never raised on.

    Raises:
      ValueError (vouch.timefmt.ProtocolTimeError): `clock_skew_seconds` is
        not a whole number from 0 to 120, the same range the Rust, TypeScript
        and Go bindings accept. A bad argument is the caller's error.
      ValueError: `trusted_authorities` is not well formed, or is an empty
        map or list (a configuration error: it would trust no one), or given
        together with `mldsa_public_key` (write that key in the map).
      ValueError: `mldsa_public_key` is not an ML-DSA public key, or
        `require_post_quantum` is not True or False.
    """
    return _checked_state(
        credential,
        public_key,
        clock_skew_seconds=clock_skew_seconds,
        at_time=at_time,
        trusted_authorities=trusted_authorities,
        issuer_did=issuer_did,
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )


def _checked_state(
    credential: Union[Dict[str, Any], str],
    public_key: Any = None,
    *,
    clock_skew_seconds: int,
    at_time: Optional[datetime],
    trusted_authorities: Any,
    issuer_did: Optional[str] = None,
    mldsa_public_key: Any = None,
    require_post_quantum: bool,
    option: str = READ_ONE_SIGNATURE,
) -> Tuple[bool, Optional[AuthorityStatePassport]]:
    """:func:`verify_authority_state`. ``option`` is how the caller reads a
    state with one signature, for the log."""
    from vouch._corecall import CoreError, call, json_text

    timefmt.check_clock_skew(clock_skew_seconds)
    trusted = (
        trusted_authority_pins(trusted_authorities) if trusted_authorities is not None else None
    )
    if trusted is not None and mldsa_public_key is not None:
        raise ValueError("write each authority's ML-DSA key in trusted_authorities")
    if public_key is not None:
        public_key, mldsa_public_key = signer_keys(public_key, mldsa_public_key, issuer_did)
    mldsa = mldsa_multikey(mldsa_public_key)
    check_rule(require_post_quantum)
    if not credential:
        return False, None
    request: Dict[str, Any] = {
        "requirePostQuantum": require_post_quantum,
        "nowIso": _micro(timefmt.resolve_now(at_time, "at_time")),
        "clockSkewSeconds": clock_skew_seconds,
    }
    if trusted is not None:
        request["trustedAuthorities"] = {did: keys.to_pin() for did, keys in trusted.items()}
    elif mldsa is not None:
        request["mldsaPublicKey"] = mldsa
    if issuer_did is not None:
        request["issuerDid"] = issuer_did
    if trusted is None and public_key is not None:
        from vouch.verifier import _coerce_ed25519_public_key, _resolve_did_key

        if isinstance(public_key, str) and public_key.startswith("did:key:"):
            resolved = _resolve_did_key(public_key)
        else:
            resolved = _coerce_ed25519_public_key(public_key)
        if resolved is None:
            return False, None
        request["publicKeyB64"] = base64.b64encode(_raw(resolved)).decode("ascii")
    try:
        request["credential"] = credential if isinstance(credential, str) else json_text(credential)
        answer = call("verify_authority_state_bound", request)
    except (CoreError, TypeError, ValueError, RecursionError):
        return False, None
    found = answer.get("passport")
    if not answer.get("valid") or not isinstance(found, dict):
        _note_refusal(request, option)
        return False, None
    return True, AuthorityStatePassport(
        issuer_did=found["issuerDid"],
        subject_did=found["subjectDid"],
        authority_epoch=found["authorityEpoch"],
        status=found["status"],
        valid_from=timefmt.parse_protocol_time(found["validFrom"]),
        valid_until=timefmt.parse_protocol_time(found["validUntil"]),
    )


def _document(request: Dict[str, Any]) -> Any:
    """The state of a checked request, or None when its text is not JSON."""
    try:
        return parse_authority_state_text(request["credential"])
    except (ValueError, RecursionError):
        return None


def _note_refusal(request: Dict[str, Any], option: str) -> None:
    """Say in the log when a state was refused only for its second proof."""
    document = _document(request)
    issuer = document.get("issuer") if isinstance(document, dict) else None
    issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
    keys = request.get("trustedAuthorities", {}).get(issuer) if isinstance(issuer, str) else None
    key = (keys or {}).get("ed25519") or request.get("publicKeyB64")
    if not isinstance(issuer, str):
        return
    if key is None and "trustedAuthorities" not in request:
        from vouch.verifier import _resolve_did_key

        own = _resolve_did_key(issuer) if issuer.startswith("did:key:") else None
        key = None if own is None else base64.b64encode(_raw(own)).decode("ascii")
    if key is not None:
        record_problem(
            document,
            issuer,
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key)),
            mldsa_public_key=(keys or {}).get("mldsa") or request.get("mldsaPublicKey"),
            require_post_quantum=request["requirePostQuantum"],
            option=option,
        )


# --------------------------------------------------------------------------- #
# The collapse rule: consequence -> freshness policy
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class FreshnessRule:
    """How a consequence tier treats authority state.

    Attributes:
      enforce_epoch: Reject a live pass minted under an epoch older than the
        highest epoch the verifier has verified for the authority.
      require_live_cosign: Do not trust any cached epoch; require a live M-of-N
        co-sign read at action time.
    """

    enforce_epoch: bool
    require_live_cosign: bool


# The consequence -> policy map. `routine` gets time-decay only; `sensitive`
# collapses the window on a stale epoch; `critical` additionally demands a live
# co-sign. Deployments MAY substitute their own map; the tier ordering is the
# normative part.
AUTHORITY_FRESHNESS_POLICY: Dict[str, FreshnessRule] = {
    CONSEQUENCE_ROUTINE: FreshnessRule(enforce_epoch=False, require_live_cosign=False),
    CONSEQUENCE_SENSITIVE: FreshnessRule(enforce_epoch=True, require_live_cosign=False),
    CONSEQUENCE_CRITICAL: FreshnessRule(enforce_epoch=True, require_live_cosign=True),
}


@dataclass(frozen=True)
class AuthorityFreshnessVerdict:
    """
    Outcome of an Authority Freshness evaluation.

    Attributes:
      allow: Whether the action passes the authority-state gate. This is the
        state-freshness judgement only; a caller still folds in identity,
        revocation, and time-decay trust.
      tier: The consequence tier evaluated against (unknown tiers coerce to
        `critical`).
      reason: A structured, stable reason code, suitable for an audit log
        (e.g., "authority_epoch_stale:seen=7,live_pass=5").
    """

    allow: bool
    tier: str
    reason: str


def evaluate_authority_freshness(
    *,
    tier: str,
    live_pass_epoch: Optional[int],
    last_seen_epoch: Optional[int],
    current_status: Optional[str] = None,
    live_cosign_ok: Optional[bool] = None,
    policy: Optional[Dict[str, FreshnessRule]] = None,
) -> AuthorityFreshnessVerdict:
    """
    Decide whether an action passes the Authority Freshness gate.

    Args:
      tier: One of `routine`, `sensitive`, `critical`. An unknown tier coerces
        to `critical` (fail-closed).
      live_pass_epoch: The `authorityEpoch` the caller's LivePass (or
        heartbeat) was minted under, or None if the live pass carries no epoch.
      last_seen_epoch: The highest epoch the verifier has verified for this
        authority, from a verified AuthorityState (`verify_authority_state`).
        None if the verifier has never seen an epoch for this authority.
      current_status: The authority's current status if known (from a verified
        AuthorityState). When present and not `active`, a state-freshness tier
        fails closed regardless of epochs.
      live_cosign_ok: For the `critical` tier only: whether a live co-sign was
        supplied AND verified fresh (see `verify_live_authority_cosign`). None or
        False on a tier that requires it fails closed.
      policy: Optional consequence -> FreshnessRule map overriding
        AUTHORITY_FRESHNESS_POLICY.

    Raises:
      ValueError: `live_pass_epoch` or `last_seen_epoch` is given but is not a
        whole number from 0 to 2^53 - 1 (the same range every binding takes).
        The guard (vouch.guard) never passes an out-of-range live pass
        epoch on: it refuses the call with `authority_epoch_unknown` instead.
        An out-of-range `last_seen_epoch` is the verifier's own record, so it
        raises there too.

    Decision order (first failure wins):

        tier == routine                               -> ALLOW (time-decay only)
        current_status known and not active           -> DENY  authority_status_not_active
        require_live_cosign and not live_cosign_ok    -> DENY  live_cosign_required
        enforce_epoch, live_pass_epoch < last_seen      -> DENY  authority_epoch_stale
        enforce_epoch, epoch unavailable              -> DENY  authority_epoch_unknown
        otherwise                                     -> ALLOW
    """
    from vouch._corecall import CoreError, call, message

    for name, value in (("live_pass_epoch", live_pass_epoch), ("last_seen_epoch", last_seen_epoch)):
        if value is not None and not _is_epoch(value):
            raise ValueError(f"{name} must be a whole number from 0 to 2^53 - 1")
    request: Dict[str, Any] = {
        "tier": tier,
        "livePassEpoch": live_pass_epoch,
        "lastSeenEpoch": last_seen_epoch,
        "currentStatus": current_status,
        "liveCosignOk": live_cosign_ok,
    }
    if policy:
        request["policy"] = {
            name: {
                "enforceEpoch": rule.enforce_epoch,
                "requireLiveCosign": rule.require_live_cosign,
            }
            for name, rule in policy.items()
        }
    try:
        verdict = call("evaluate_authority_freshness", request)
    except CoreError as e:
        raise ValueError(message(e)) from None
    return AuthorityFreshnessVerdict(verdict["allow"], verdict["tier"], verdict["reason"])


# --------------------------------------------------------------------------- #
# The zero-tolerance tier: live M-of-N co-sign, read at action time
# --------------------------------------------------------------------------- #


def cosign_signing_input(
    *,
    authority_did: str,
    authority_epoch: int,
    status: str,
    nonce: str,
    created: datetime,
) -> bytes:
    """
    The canonical bytes an authority quorum co-signs to attest its CURRENT state
    at action time. Domain-separated by `type` so the signature cannot be
    replayed as any other signed object. JCS-canonicalized so every language
    produces identical bytes.
    """
    import base64

    answer = _rule(
        "cosignSigningInput",
        authority=authority_did,
        authorityEpoch=authority_epoch,
        status=status,
        nonce=nonce,
        created=_iso(created),
    )
    return base64.b64decode(answer["signingInput"])


def build_live_authority_cosign(
    *,
    authority_did: str,
    authority_epoch: int,
    sign: Any,
    status: str = STATUS_ACTIVE,
    nonce: Optional[str] = None,
    created: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Produce a live authority co-sign object.

    `sign` is a callable `sign(signing_input: bytes) -> bytes` returning a
    64-byte Ed25519 signature. Wire a `vouch.identity.threshold.ThresholdSigner.sign`
    here so the signature is an M-of-N FROST aggregate: the group's current
    quorum has to be reachable and willing at this instant to produce it, which
    is the whole point of the zero-tolerance tier. The aggregate is a STANDARD
    Ed25519 signature, so `verify_live_authority_cosign` needs no FROST code.

    `nonce` binds the co-sign to one action; the verifier supplies the nonce it
    challenged with and rejects any co-sign that does not carry it.
    """
    if status not in VALID_AUTHORITY_STATUSES:
        raise AuthorityStateError(f"status must be one of {VALID_AUTHORITY_STATUSES}")
    created = timefmt.resolve_now(created, "created")
    nonce = nonce or uuid.uuid4().hex
    signing_input = cosign_signing_input(
        authority_did=authority_did,
        authority_epoch=authority_epoch,
        status=status,
        nonce=nonce,
        created=created,
    )
    signature = sign(signing_input)
    return {
        "type": LIVE_COSIGN_TYPE,
        "authority": authority_did,
        "authorityEpoch": authority_epoch,
        "status": status,
        "nonce": nonce,
        "created": _iso(created),
        "proofValue": "z" + _b58encode(signature),
    }


@dataclass(frozen=True)
class LiveCosignResult:
    """Outcome of verifying a live authority co-sign."""

    ok: bool
    reason: str
    authority_epoch: Optional[int] = None
    status: Optional[str] = None


def verify_live_authority_cosign(
    cosign: Dict[str, Any],
    group_public_key: Union[Ed25519PublicKey, str],
    *,
    expected_nonce: str,
    max_age_seconds: Union[int, float] = DEFAULT_COSIGN_MAX_AGE_SECONDS,
    now: Optional[datetime] = None,
) -> LiveCosignResult:
    """
    Verify a live authority co-sign for the `critical` tier.

    Checks, in order: the object shape, the nonce matches the one the verifier
    challenged with (anti-replay), the co-sign was produced within
    `max_age_seconds` of now (read at action time, not cached), and the
    aggregated Ed25519 signature verifies against `group_public_key`.

    The signature check uses the standard Ed25519 verifier; the M-of-N ceremony
    that produced it lives entirely on the signing side. Returns a
    LiveCosignResult; feed `.ok` to `evaluate_authority_freshness(live_cosign_ok=...)`.
    Malformed input (a proofValue that is not base58, an authority that is not
    a string) is a refusal, never an exception. ``max_age_seconds`` is a whole
    or fractional number of seconds; anything else is a caller error
    (TypeError, or ValueError for a float that is not finite).
    """
    import base64

    from vouch._corecall import CoreError, call
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.verifier import _coerce_ed25519_public_key

    key = _coerce_ed25519_public_key(group_public_key)
    moment = timefmt.resolve_now(now)
    max_age = _cosign_max_age(max_age_seconds)
    if (
        isinstance(cosign, dict)
        and cosign.get("type") == LIVE_COSIGN_TYPE
        and not (_readable(expected_nonce) and _readable(cosign.get("nonce")))
        and cosign.get("nonce") != expected_nonce
    ):
        # A nonce with no JSON form (a NaN, a lone surrogate) the core cannot
        # be shown: it matches no other nonce, as the reference compares them.
        return LiveCosignResult(False, "cosign_nonce_mismatch")
    request = {
        "fn": "verifyLiveCosign",
        "cosign": cosign,
        "groupPublicKey": None
        if key is None
        else base64.b64encode(raw_public_key(key)).decode("ascii"),
        "expectedNonce": expected_nonce,
        "maxAgeSeconds": max_age,
        "now": _micro(moment),
    }
    try:
        answer = call("authority_state_rules", request)
    except (CoreError, TypeError, ValueError, RecursionError):
        return LiveCosignResult(False, "cosign_malformed")
    return LiveCosignResult(
        bool(answer["ok"]), answer["reason"], answer["authorityEpoch"], answer["status"]
    )


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def _readable(value: Any) -> bool:
    from vouch import _corecall

    return _corecall.readable(value, _corecall._RULE_DEPTH)


def _cosign_max_age(max_age_seconds: Any) -> Union[int, float]:
    """A live co-sign's age limit as the core reads it: a whole number as it
    is (one past 64 bits as a float, which compares the same), a float as it
    is.

    Raises:
      TypeError: not a number (True and False are not numbers of seconds).
      ValueError: a float that is not finite.
    """
    import math

    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, (int, float)):
        raise TypeError(
            f"max_age_seconds must be a number of seconds, not {type(max_age_seconds).__name__}"
        )
    if isinstance(max_age_seconds, float):
        if not math.isfinite(max_age_seconds):
            raise ValueError("max_age_seconds must be finite")
        return float(max_age_seconds)
    if not -(2**63) <= max_age_seconds < 2**63:
        return float(max_age_seconds)
    return int(max_age_seconds)


def _epoch_str(epoch: Optional[int]) -> str:
    """Render an epoch for a reason code; "?" when absent, so the string is
    identical across every language binding."""
    return "?" if epoch is None else str(epoch)


def _micro(moment: datetime) -> str:
    from vouch.verifier import _micro as micro

    return micro(moment)


def _iso(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _b58encode(data: bytes) -> str:
    from vouch.crypto.multikey import _b58encode as _enc

    return _enc(data)


#: Set by a guard while it asks for an epoch: true for the DID of an authority
#: on its revoked list. What that authority said is then left out.
epochs_left_out: "ContextVar[Optional[Callable[[str], bool]]]" = ContextVar(
    "vouch_epochs_left_out", default=None
)


class AuthorityEpochs:
    """A reference epoch source, kept in memory: the highest epoch verified
    for each DID, from the AuthorityStates its trusted authorities publish.

    Give it to a guard as its authority source
    (``Guard(policy, authority_source=epochs)``). The guard's tiers then
    compare a live pass's epoch with the highest one here, and its
    grant-epoch check compares each grant's ``intent.delegateeEpoch`` with
    :meth:`epoch` (strict equality). To end a delegate's grants, the
    authority signs the delegate's next state (:func:`sign_authority_state`)
    and publishes it to every guard before it issues any grant under the new
    epoch.

    What an authority on the guard's revoked list published does not count
    there. That holds inside a source of your own too: a subclass, or a
    function that asks these epochs and adds to the answer.

    Args:
      trusted_authorities: ``{authority DID: key}``, the authorities whose
        states count (see :func:`trusted_authority_pins`).
      require_post_quantum: A state needs both proofs. False checks the
        Ed25519 proof alone, for an authority on an older version.

    Raises:
      ValueError: ``trusted_authorities`` is empty or holds an unusable key.
    """

    def __init__(
        self, trusted_authorities: Mapping[str, Any], *, require_post_quantum: bool = True
    ) -> None:
        self._require_post_quantum = check_rule(require_post_quantum)
        self._trusted = dict(trusted_authorities)
        trusted_authority_pins(self._trusted)  # refuses an empty or unusable map
        #: subject DID -> authority DID -> the highest epoch it said
        self._highest: Dict[str, Dict[str, int]] = {}
        self._states: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def publish(self, state: Dict[str, Any]) -> Optional[int]:
        """Verify ``state`` under a trusted authority and keep it. Returns its
        subject's highest epoch, which never goes down: an older state, sent
        again, changes nothing. (None only while a guard asks, when no
        authority that counts there said one.)

        Raises:
          ValueError: the state does not verify under a trusted authority.
        """
        ok, passport = verify_authority_state(
            state,
            trusted_authorities=self._trusted,
            require_post_quantum=self._require_post_quantum,
        )
        if not ok or passport is None:
            raise ValueError("the authority state does not verify under a trusted authority")
        digest = authority_state_digest(state)
        with self._lock:
            self._states[digest] = state
            said = self._highest.setdefault(passport.subject_did, {})
            by = passport.issuer_did
            said[by] = max(said.get(by, 0), passport.authority_epoch)
        return self._that_counts(passport.subject_did)

    def epoch(self, did: str) -> Optional[int]:
        """The highest epoch verified for ``did``, or None when none was."""
        return self._that_counts(did)

    def _that_counts(self, did: str) -> Optional[int]:
        left_out = epochs_left_out.get()
        with self._lock:
            said = dict(self._highest.get(did, {}))
        counts = [e for by, e in said.items() if left_out is None or not left_out(by)]
        return max(counts, default=None)

    def __call__(self, issuer: str, live_pass: Any) -> Any:
        """The guard's authority facts for ``issuer``: its highest epoch, the
        state the live pass records (by ``authorityStateDigest``), and the
        trusted authorities."""
        from vouch.guard._freshness import AuthorityFacts

        subject = live_pass.get("credentialSubject") if isinstance(live_pass, dict) else None
        digest = subject.get("authorityStateDigest") if isinstance(subject, dict) else None
        with self._lock:
            state = self._states.get(digest) if isinstance(digest, str) else None
        return AuthorityFacts(
            last_seen_epoch=self.epoch(issuer),
            state=state,
            trusted_authorities=self._trusted,
            require_post_quantum=self._require_post_quantum,
        )


__all__ = [
    "AUTHORITY_STATE_TYPE",
    "MAX_AUTHORITY_EPOCH",
    "STATUS_ACTIVE",
    "STATUS_SUSPENDED",
    "STATUS_INCIDENT",
    "STATUS_EXPOSURE_BREACHED",
    "STATUS_REVOKED",
    "VALID_AUTHORITY_STATUSES",
    "LIVE_COSIGN_TYPE",
    "DEFAULT_COSIGN_MAX_AGE_SECONDS",
    "AuthorityStateError",
    "AuthorityStatePassport",
    "AuthorityKeys",
    "trusted_authority_pins",
    "AuthorityEpochs",
    "FreshnessRule",
    "AUTHORITY_FRESHNESS_POLICY",
    "AuthorityFreshnessVerdict",
    "LiveCosignResult",
    "build_authority_state",
    "sign_authority_state",
    "verify_authority_state",
    "authority_state_digest",
    "parse_authority_state_text",
    "trusted_authority_keys",
    "EMPTY_TRUSTED_AUTHORITIES",
    "AUTHORITY_STATE_MISSING",
    "AUTHORITY_STATE_DIGEST_MISMATCH",
    "AUTHORITY_ISSUER_UNTRUSTED",
    "MAX_AUTHORITY_STATE_BYTES",
    "read_authority_epoch",
    "evaluate_authority_freshness",
    "cosign_signing_input",
    "build_live_authority_cosign",
    "verify_live_authority_cosign",
]
