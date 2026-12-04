"""
SessionVoucher verification (Specification section 11.5): one validator's
voucher, or a quorum of them, checked for a subject at a moment.

Trust decay (`evaluate_trust`, thresholds) is in :mod:`vouch.heartbeat.trust`.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch import timefmt
from vouch.heartbeat.trust import (
    TrustEntropyError,
    _parse_iso_utc,
    compute_trust_at,
)

_MAX_SAFE_INTEGER = 2**53 - 1

# A voucher carries at most this many proofs, and a quorum check takes at most
# this many copies: enough for any real quorum, and a bound on the work.
MAX_VOUCHER_PROOFS = 64


def _validator_key(public_key: Any) -> Tuple[Any, Optional[str]]:
    """The Ed25519 key a caller passed for a validator, and the validator DID
    when the key was given as a did:key (None otherwise).

    Accepts an Ed25519PublicKey, a Multikey string, a JWK (dict, JSON text or
    jwcrypto object), or a did:key DID (with or without a fragment).
    """
    from vouch.verifier import _coerce_any_public_key, _resolve_did_key

    if isinstance(public_key, str) and public_key.startswith("did:key:"):
        did = public_key.split("#", 1)[0]
        return _resolve_did_key(did), did
    return _coerce_any_public_key(public_key), None


def _issuer_list(voucher: Dict[str, Any]) -> List[Any]:
    issuers = voucher.get("issuer")
    return issuers if isinstance(issuers, list) else [issuers]


def _proofs_of(voucher: Dict[str, Any]) -> List[Any]:
    raw = voucher.get("proof")
    return raw if isinstance(raw, list) else [raw]


def _voucher_basics(
    voucher: Any, at_time: Optional[datetime]
) -> Tuple[Optional[str], Optional[datetime], Optional[datetime]]:
    """Shape checks shared by both voucher verifiers: (reason, from, until)."""
    if not isinstance(voucher, dict):
        return "voucher_malformed:not an object", None, None
    try:
        compute_trust_at(voucher, at_time)
    except TrustEntropyError as exc:
        return f"voucher_malformed:{str(exc)[:200]}", None, None
    valid_until_str = voucher.get("validUntil")
    if not isinstance(valid_until_str, str) or not valid_until_str:
        return "voucher_malformed:validUntil is required", None, None
    try:
        valid_from = _parse_iso_utc(voucher["validFrom"])
        valid_until = _parse_iso_utc(valid_until_str)
    except (TypeError, ValueError) as exc:
        return f"voucher_malformed:{str(exc)[:200]}", None, None
    if len(_proofs_of(voucher)) > MAX_VOUCHER_PROOFS:
        return "voucher_malformed:too many proofs", None, None
    subject = voucher.get("credentialSubject")
    if isinstance(subject, dict) and "authorityEpoch" in subject:
        epoch = subject["authorityEpoch"]
        if (
            not isinstance(epoch, int)
            or isinstance(epoch, bool)
            or not 0 <= epoch <= _MAX_SAFE_INTEGER
        ):
            return "voucher_malformed:authorityEpoch must be 0 to 2^53 - 1", None, None
    authority_problem = voucher_authority_problem(subject)
    if authority_problem is not None:
        return f"voucher_malformed:{authority_problem}", None, None
    return None, valid_from, valid_until


# The fields a voucher records from a verified AuthorityState: all four or
# none. A lone authorityEpoch (written by validators before authority state
# by reference) is an agent's own claim: it is ignored, never trusted.
VOUCHER_AUTHORITY_FIELDS = (
    "authorityStateDigest",
    "authorityEpoch",
    "authorityStatus",
    "authorityIssuer",
)


def voucher_authority_problem(subject: Any) -> Optional[str]:
    """Why a voucher's authority fields are not well formed, or None."""
    if not isinstance(subject, dict):
        return None
    present = [name for name in VOUCHER_AUTHORITY_FIELDS if name in subject]
    if not present or present == ["authorityEpoch"]:
        return None
    if len(present) != len(VOUCHER_AUTHORITY_FIELDS):
        return "the authority fields must be all present or all absent"
    for name in ("authorityStateDigest", "authorityStatus", "authorityIssuer"):
        if not isinstance(subject[name], str) or not subject[name]:
            return f"{name} must be a non-empty string"
    return None


def voucher_authority(voucher: Any) -> Optional[Dict[str, Any]]:
    """The authority record of a voucher ({"digest", "epoch", "status",
    "issuer"}), or None when it carries none (a lone authorityEpoch counts as
    none, and so does an epoch that is not a whole number from 0 to
    2^53 - 1). Read only after the voucher verified."""
    subject = voucher.get("credentialSubject") if isinstance(voucher, dict) else None
    from vouch.status.authority import _is_epoch

    if not isinstance(subject, dict) or voucher_authority_problem(subject) is not None:
        return None
    if "authorityStateDigest" not in subject:
        return None
    if not _is_epoch(subject["authorityEpoch"]):
        # An epoch that is not a whole number from 0 to 2^53 - 1 is no
        # record: never handed on to be compared.
        return None
    return {
        "digest": subject["authorityStateDigest"],
        "epoch": subject["authorityEpoch"],
        "status": subject["authorityStatus"],
        "issuer": subject["authorityIssuer"],
    }


def _self_issued(voucher: Dict[str, Any]) -> bool:
    """True when the voucher's subject is one of its own issuers."""
    subject = voucher.get("credentialSubject")
    subject_id = subject.get("id") if isinstance(subject, dict) else None
    return isinstance(subject_id, str) and subject_id in _issuer_list(voucher)


def _raw_key(key: Any) -> Optional[bytes]:
    from vouch.crypto.ed25519_check import raw_public_key

    try:
        return raw_public_key(key)
    except Exception:  # noqa: BLE001 - not an Ed25519 key object
        return None


def _subject_keys(voucher: Any, subject_public_key: Any) -> List[bytes]:
    """The raw keys the voucher's subject (the agent) signs with: the one the
    caller passed, and the key a did:key subject carries. A voucher whose
    proof verifies under one of them was signed by the agent itself, under
    whatever DID it named.

    Raises:
      ValueError: `subject_public_key` is given but is not an Ed25519 key.
    """
    from vouch.verifier import _resolve_did_key

    keys: List[bytes] = []
    if subject_public_key is not None:
        key, _ = _validator_key(subject_public_key)
        raw = _raw_key(key) if key is not None else None
        if raw is None:
            raise ValueError("subject_public_key is not an Ed25519 key")
        keys.append(raw)
    subject = voucher.get("credentialSubject") if isinstance(voucher, dict) else None
    subject_id = subject.get("id") if isinstance(subject, dict) else None
    if isinstance(subject_id, str) and subject_id.startswith("did:key:"):
        own = _resolve_did_key(subject_id.split("#", 1)[0])
        raw = _raw_key(own) if own is not None else None
        if raw is not None:
            keys.append(raw)
    return keys


def _proof_verifies(
    unsigned: Dict[str, Any],
    proofs: List[Any],
    issuer_list: List[Any],
    key: Any,
    only_did: Optional[str] = None,
) -> bool:
    """True when one of `proofs` is an assertionMethod proof by one of the
    issuers (by `only_did` when given) that verifies under `key`."""
    from vouch.crypto import data_integrity

    for proof in proofs:
        if not isinstance(proof, dict) or proof.get("proofPurpose") != "assertionMethod":
            continue
        vm = proof.get("verificationMethod")
        if not isinstance(vm, str):
            continue
        vm_did = vm.split("#", 1)[0]
        if vm_did not in issuer_list or (only_did is not None and vm_did != only_did):
            continue
        candidate = dict(unsigned)
        candidate["proof"] = proof
        try:
            if data_integrity.verify_proof(candidate, key):
                return True
        except Exception:  # noqa: BLE001 - any proof error is a failed proof
            continue
    return False


def _window_reason(
    valid_from: datetime,
    valid_until: datetime,
    at_time: Optional[datetime],
    clock_skew_seconds: int,
) -> Optional[str]:
    now = timefmt.resolve_now(at_time, "at_time")
    if (now - valid_until).total_seconds() > clock_skew_seconds:
        return "voucher_expired"
    if (valid_from - now).total_seconds() > clock_skew_seconds:
        return "voucher_not_yet_valid"
    return None


def verify_session_voucher(
    session_voucher: Any,
    public_key: Any,
    *,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    allow_self_issued: bool = False,
    subject_public_key: Any = None,
) -> Tuple[bool, str]:
    """
    Check that a SessionVoucher is authentic and inside its validity window.

    Decayed trust is meaningful only for a voucher a validator actually issued
    and that has not expired, so a verifier runs this before trusting
    `compute_trust_at`. Checks, in order (first failure wins):

      1. Shape: a SessionVoucher with numeric `initialTrust` / `decayLambda`
         and both `validFrom` and `validUntil` -> `voucher_malformed:<why>`.
      2. A validator key was supplied -> `voucher_unverified:<why>`. The key
         may be an Ed25519PublicKey, a Multikey string, a JWK, or the
         validator's did:key DID. Given as a did:key, the proof must also be
         made by that DID.
      3. An `eddsa-jcs-2022` proof with proofPurpose `assertionMethod`, made
         by one of the voucher's issuers, verifies under `public_key`
         -> `voucher_signature_invalid`.
      4. `at_time` (default now) is within [validFrom, validUntil], allowing
         `clock_skew_seconds` -> `voucher_not_yet_valid` / `voucher_expired`.
      5. It was not issued by its own subject (an agent cannot vouch for
         itself) -> `voucher_self_issued`: the subject is not one of its
         issuers, and the key its proof verifies under is not the agent's
         key. The agent's key is `subject_public_key` (the key the caller's
         own credential verifies under; the guard passes it) and,
         for a did:key subject, the key its DID carries. So an agent cannot
         get past this by naming another DID for the same key.
         `allow_self_issued=True` skips this, only for a verifier that
         issued the voucher to itself.

    `clock_skew_seconds` is a whole number from 0 to 120, as for every other
    verifier.

    This checks one proof. A voucher meant to carry the proofs of several
    validators (a quorum) is checked with `verify_session_voucher_quorum`.

    Returns `(True, "voucher_ok")` or `(False, reason)`.

    Raises:
      ProtocolTimeError: `clock_skew_seconds` is out of range.
      ValueError: `subject_public_key` is given but is not an Ed25519 key.
    """
    clock_skew_seconds = timefmt.check_clock_skew(clock_skew_seconds)
    subject_keys = _subject_keys(session_voucher, subject_public_key)
    reason, valid_from, valid_until = _voucher_basics(session_voucher, at_time)
    if reason is not None:
        return False, reason
    assert valid_from is not None and valid_until is not None

    if public_key is None:
        return False, "voucher_unverified:no validator key supplied"
    key, key_did = _validator_key(public_key)
    if key is None:
        return False, "voucher_unverified:validator key is not an Ed25519 key"

    unsigned = {k: v for k, v in session_voucher.items() if k != "proof"}
    if not _proof_verifies(
        unsigned, _proofs_of(session_voucher), _issuer_list(session_voucher), key, key_did
    ):
        return False, "voucher_signature_invalid"

    window = _window_reason(valid_from, valid_until, at_time, clock_skew_seconds)
    if window is not None:
        return False, window
    if not allow_self_issued and (_self_issued(session_voucher) or _raw_key(key) in subject_keys):
        return False, "voucher_self_issued"
    return True, "voucher_ok"


def validator_key_map(expected_validators: Any) -> Dict[str, Any]:
    """Turn the expected validators into {validator DID: Ed25519 key}.

    Accepts a mapping {validator DID: key} (a key may be a Multikey, JWK,
    Ed25519PublicKey or the DID itself; for a did:key DID it may be None,
    and the key is read from the DID), or a list of did:key DIDs.

    Raises:
      ValueError: an entry is not a DID, a key cannot be read, the key given
        for a did:key is not the key that DID carries, or two validators
        share one key (one key must never count as two validators).
    """
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.verifier import _resolve_did_key

    if isinstance(expected_validators, Mapping):
        items = list(expected_validators.items())
    elif isinstance(expected_validators, (list, tuple, set, frozenset)):
        items = [(did, None) for did in expected_validators]
    else:
        raise ValueError("expected validators must be a {DID: key} mapping or a list of did:keys")
    if not items:
        raise ValueError("expected validators must name at least one validator")
    keys: Dict[str, Any] = {}
    seen_raw: Dict[bytes, str] = {}
    for did, given in items:
        if not isinstance(did, str) or not did.startswith("did:"):
            raise ValueError(f"expected validator {did!r} is not a DID")
        own = _resolve_did_key(did) if did.startswith("did:key:") else None
        if given is None:
            key = own
        else:
            key, _ = _validator_key(given)
        if key is None:
            raise ValueError(f"no usable Ed25519 key for expected validator {did}")
        raw = raw_public_key(key)
        if own is not None and raw != raw_public_key(own):
            raise ValueError(f"the key given for {did} is not the key that DID carries")
        if raw in seen_raw:
            raise ValueError(f"{did} and {seen_raw[raw]} share one key")
        seen_raw[raw] = did
        keys[did] = key
    return keys


def verify_session_voucher_quorum(
    session_voucher: Any,
    validator_keys: Any,
    threshold: int,
    *,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    subject_public_key: Any = None,
) -> Tuple[bool, str]:
    """
    Check that at least `threshold` of the expected validators signed a
    SessionVoucher (M-of-N).

    `session_voucher` is one voucher carrying a proof set (each approving
    validator added its proof with `sign_session_voucher(..., co_sign=True)`),
    or a list of copies of one voucher, each signed by one validator. Copies
    must be the same voucher apart from their proofs.

    `validator_keys` names the validators the verifier trusts:
    {validator DID: key} or a list of did:key DIDs (see `validator_key_map`).
    A validator counts once, only when a proof by that DID (its
    verificationMethod) verifies under that validator's key and the DID is
    one of the voucher's issuers. One key cannot count for two DIDs.

    Copies built apart by validators in quorum mode
    (`HeartbeatValidator(quorum_members=...)`) are the same voucher, so a
    list of them is checked like one voucher with every proof.

    Checks, in order: shape (`voucher_malformed:<why>`, `voucher_copies_differ`),
    `voucher_self_issued` (the subject is an issuer, or a counted proof
    verifies under the agent's own key: `subject_public_key`, or the key a
    did:key subject carries), the count
    (`voucher_quorum_not_met:<n><<threshold>`), then the validity window
    (`voucher_expired` / `voucher_not_yet_valid`).

    Returns `(True, "voucher_ok")` or `(False, reason)`.

    Raises:
      ValueError: the caller's arguments are wrong (no validators, a key
        that cannot be read, a threshold that is not 1..N, a
        `subject_public_key` that is not an Ed25519 key).
      ProtocolTimeError: `clock_skew_seconds` is not 0 to 120.
    """
    from vouch.crypto import jcs

    clock_skew_seconds = timefmt.check_clock_skew(clock_skew_seconds)
    given_subject_keys = _subject_keys(None, subject_public_key)
    keys = validator_key_map(validator_keys)
    if (
        not isinstance(threshold, int)
        or isinstance(threshold, bool)
        or not 1 <= threshold <= len(keys)
    ):
        raise ValueError(f"threshold must be a whole number from 1 to {len(keys)}")

    if isinstance(session_voucher, dict):
        copies = [session_voucher]
    elif isinstance(session_voucher, (list, tuple)) and session_voucher:
        copies = list(session_voucher)
    else:
        return False, "voucher_malformed:not an object or a list of copies"
    if len(copies) > MAX_VOUCHER_PROOFS or not all(isinstance(c, dict) for c in copies):
        return False, "voucher_malformed:copies must be 1 to 64 objects"

    base = copies[0]
    reason, valid_from, valid_until = _voucher_basics(base, at_time)
    if reason is not None:
        return False, reason
    assert valid_from is not None and valid_until is not None
    unsigned = {k: v for k, v in base.items() if k != "proof"}
    try:
        canonical = jcs.canonicalize(unsigned)
        for other in copies[1:]:
            if jcs.canonicalize({k: v for k, v in other.items() if k != "proof"}) != canonical:
                return False, "voucher_copies_differ"
    except (TypeError, ValueError, RecursionError):
        return False, "voucher_malformed:cannot be canonicalized"
    if _self_issued(base):
        return False, "voucher_self_issued"
    subject_keys = given_subject_keys + _subject_keys(base, None)

    proofs: List[Any] = []
    for copy in copies:
        proofs.extend(_proofs_of(copy))
    if len(proofs) > MAX_VOUCHER_PROOFS:
        return False, "voucher_malformed:too many proofs"
    issuer_list = _issuer_list(base)
    count = 0
    for did, key in keys.items():
        if did in issuer_list and _proof_verifies(unsigned, proofs, issuer_list, key, did):
            if _raw_key(key) in subject_keys:
                return False, "voucher_self_issued"
            count += 1
    if count < threshold:
        return False, f"voucher_quorum_not_met:{count}<{threshold}"

    window = _window_reason(valid_from, valid_until, at_time, clock_skew_seconds)
    if window is not None:
        return False, window
    return True, "voucher_ok"


__all__ = [
    "verify_session_voucher",
    "verify_session_voucher_quorum",
    "validator_key_map",
    "MAX_VOUCHER_PROOFS",
    "VOUCHER_AUTHORITY_FIELDS",
    "voucher_authority",
    "voucher_authority_problem",
]
