"""
Shared helpers for the Pacing Profile modules.

Every credential in this package is an ordinary Vouch Protocol Verifiable
Credential. It carries an ``eddsa-jcs-2022`` Data Integrity proof, and with
``post_quantum=True`` an ML-DSA one beside it over the same document, so a
pacing artifact verifies through the same path as any other credential and needs
no new proof type. This module holds the small pieces those modules share: canonical
digests, multibase encoding, proof attach and verify, and timestamp handling.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import math
import re
import threading
import uuid
from datetime import datetime, timezone
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Sequence, Set

from vouch.crypto import data_integrity
from vouch import timefmt
from vouch._corecall import exact_canonical_text

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
PACING_CONTEXT_V1 = "https://vouch-protocol.com/pacing/v1"

DIGEST_ALGORITHM = "sha-256-jcs"

REASON_INVALID_PROOF = "invalid_proof"
#: The record has the Ed25519 proof alone, and both are asked for.
REASON_POST_QUANTUM_REQUIRED = "post_quantum_required"
#: No ML-DSA key was given for the signer, so the second proof cannot be checked.
REASON_MLDSA_KEY_MISSING = "mldsa_key_missing"

#: What the log says: the first at most once for each signer, the second once
#: for each refused check. The core says the same.
NOTE_ONE_SIGNATURE = (
    "Vouch Protocol: only the Ed25519 signature of a record from {did} was checked. "
    "Give the ML-DSA key of that DID to check both signatures."
)
NOTE_MLDSA_KEY_MISSING = (
    "Vouch Protocol: a record from {did} has two signatures, and no ML-DSA key was given "
    "for that DID, so the record is refused. Give its ML-DSA key to check both signatures."
)

logger = logging.getLogger(__name__)

#: The signers the log already has the first line for, oldest first.
_NOTED: "OrderedDict[str, None]" = OrderedDict()
_NOTED_LIMIT = 1024
_NOTED_LOCK = threading.Lock()


def _note_one_signature(did: Any) -> None:
    """Log that one signature of ``did``'s record was checked, unless the log
    already says so of that signer."""
    from vouch.verifier import shown_did

    shown = shown_did(did)
    with _NOTED_LOCK:
        if shown in _NOTED:
            return
        _NOTED[shown] = None
        if len(_NOTED) > _NOTED_LIMIT:
            _NOTED.popitem(last=False)
    logger.warning(NOTE_ONE_SIGNATURE.format(did=shown))


_BAD_PROOF = (ValueError, TypeError, KeyError, AttributeError, RecursionError)


class PacingError(Exception):
    """Raised when a pacing artifact is malformed or a rule is violated."""


class LockedState:
    """
    Gives an object one lock of its own, for state that several threads share.

    The lock is made on first use, so a subclass does not have to set it up. It
    is left out of copies and pickles, which get a lock of their own.
    """

    @property
    def _lock(self) -> Any:
        return self.__dict__.setdefault("_state_lock", threading.RLock())

    def __getstate__(self) -> Dict[str, Any]:
        state = dict(self.__dict__)
        state.pop("_state_lock", None)
        return state


def now_utc() -> datetime:
    """Current time in UTC. Isolated so tests can reason about a single source."""
    return datetime.now(timezone.utc)


# The white space the core cuts from both ends of number text: Unicode's
# White_Space set, which is what Rust's char::is_whitespace reads.
_NUMBER_SPACE = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
# ASCII digits, with single underscores only between two of them.
_DIGITS = r"[0-9](?:_?[0-9])*"
_INT_TEXT = re.compile(r"[+-]?" + _DIGITS, re.ASCII)
_FLOAT_TEXT = re.compile(
    r"[+-]?(?:(?:{d}(?:\.(?:{d})?)?|\.{d})(?:[eE][+-]?{d})?|inf|infinity|nan)".format(d=_DIGITS),
    re.ASCII | re.IGNORECASE,
)
# The longest digit text (after any sign, underscores counted) the core reads.
_MAX_INT_TEXT = 4300


def strict_int(value: Any) -> int:
    """
    ``int()`` of a figure from a record or its parameters, read the way the
    core reads it. Text must be ASCII digits, with an optional sign and single
    underscores between digits, padded only by white space. Python's ``int()``
    also takes other scripts' digits (``"١٠"``, ``"１０"``), which the core
    refuses, so two machines could decide differently on one record. Those
    raise ValueError here. Anything that is not text goes to ``int()`` as is.
    """
    if isinstance(value, str):
        text = value.strip(_NUMBER_SPACE)
        digits = text[1:] if text[:1] in ("+", "-") else text
        if len(digits) > _MAX_INT_TEXT or not _INT_TEXT.fullmatch(text):
            raise ValueError("not a whole number")
        return int(text)
    return int(value)


def strict_float(value: Any) -> float:
    """
    ``float()`` of a figure from a record or its parameters, read the way the
    core reads it. Text must be an ASCII decimal number (digits, an optional
    point and exponent, single underscores between digits) or ``inf``,
    ``infinity`` or ``nan`` with an optional sign, padded only by white space.
    Text in other scripts' digits raises ValueError. Anything that is not text
    goes to ``float()`` as is; a caller that needs a finite number checks.
    """
    if isinstance(value, str):
        text = value.strip(_NUMBER_SPACE)
        if not _FLOAT_TEXT.fullmatch(text):
            raise ValueError("not a number")
        return float(text)
    return float(value)


def finite_non_negative(value: Any) -> Optional[float]:
    """
    An int or float that is finite and zero or more, as a float. None for
    anything else: a bool, text, an infinity, NaN, a negative number, or an int
    too large for a float.
    """
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) and number >= 0 else None


def aware(value: Any, name: str) -> datetime:
    """A caller's moment in UTC. Raises PacingError for one with no timezone, or no datetime."""
    try:
        return timefmt.require_aware(value, name)
    except timefmt.ProtocolTimeError as exc:
        raise PacingError(str(exc)) from exc


def iso(dt: datetime) -> str:
    """Format an aware datetime in the second-resolution UTC form Vouch Protocol uses."""
    return timefmt.format_protocol_time(dt)


def parse_iso(value: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt).

    Raises PacingError on anything else."""
    try:
        return timefmt.parse_protocol_time(value)
    except timefmt.ProtocolTimeError as exc:
        raise PacingError(f"malformed timestamp: {str(value)[:64]!r}") from exc


def mb64(raw: bytes) -> str:
    """Multibase base64url-no-pad, the encoding used by the rest of the protocol."""
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unmb64(value: str) -> bytes:
    """Inverse of :func:`mb64`. Raises PacingError on a non-multibase string."""
    if not isinstance(value, str) or not value.startswith("u"):
        raise PacingError(f"expected multibase base64url value, got {value!r}")
    body = value[1:]
    padding = "=" * (-len(body) % 4)
    try:
        return base64.urlsafe_b64decode(body + padding)
    except (ValueError, TypeError) as exc:
        raise PacingError("malformed multibase value") from exc


def _exact_bytes(value: Any, floats: bool = False) -> bytes:
    """The JCS-canonical bytes of a JSON value, with every number exact.

    ``floats`` is for a value about to be committed to: a float whose JSON
    text reads back as another whole number is refused too.

    Raises:
        TypeError: a value or object key has no JSON form.
        ValueError: a number is NaN or infinite, or a whole number is outside
            the 64-bit range (write such a number as text).
    """
    return exact_canonical_text(value, floats=floats).encode("utf-8")


def digest_of(value: Any) -> str:
    """Multibase SHA-256 over the JCS-canonical form of a JSON value."""
    return mb64(hashlib.sha256(_exact_bytes(value)).digest())


def digest_bytes(value: Any) -> bytes:
    """Raw SHA-256 over the JCS-canonical form of a JSON value."""
    return hashlib.sha256(_exact_bytes(value)).digest()


def content_digest_bytes(credential: Any) -> bytes:
    """
    Raw SHA-256 over the canonical unsecured document (the credential without its proof).

    Every identity, duplicate and single-use key in this package uses it rather
    than the digest of the whole credential, because a proof may carry the
    document's ``@context`` or not without changing what was signed. For a JSON
    object with no ``proof`` member it equals :func:`digest_bytes`. See
    ``vouch.crypto.data_integrity.content_digest``.

    Raises:
        PacingError: When ``credential`` is not a JSON object with a JCS form.
    """
    if not isinstance(credential, dict):
        raise PacingError("a content digest needs a JSON object")
    try:
        return data_integrity.content_digest(credential)
    except (ValueError, TypeError, RecursionError) as exc:
        raise PacingError("the record has no canonical form") from exc


def content_digest_of(credential: Any) -> str:
    """Multibase form of :func:`content_digest_bytes`."""
    return mb64(content_digest_bytes(credential))


def proof_carries_context(credential: Any) -> bool:
    """
    True when a credential's proof (or any proof in a proof set) carries an
    ``@context`` other than an exact copy of the credential's own.

    Vouch Protocol writes the credential's ``@context`` into the proof of its
    own record types (records signed before that carry none), so the
    verifiers for those types refuse any other proof ``@context``.
    """
    if not isinstance(credential, dict):
        return False
    proof = credential.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    context = credential.get("@context")
    return any(
        isinstance(item, dict) and "@context" in item and item["@context"] != context
        for item in proofs
    )


def blinded_commitment(value: Any, blinding: bytes, *, new: bool = False) -> str:
    """
    Commit to a canonical JSON value under a blinding secret.

    The commitment is domain-separated so a commitment computed here can never
    collide with a plain content digest computed elsewhere in the protocol.
    Pass ``new`` when making a commitment, not checking one: a float whose
    JSON text reads back as another whole number is refused then, as a
    signed document refuses it.

    Raises:
        PacingError: the blinding is too short, or the value has no exact
            JSON form (a whole number outside the 64-bit range included).
    """
    if not isinstance(blinding, (bytes, bytearray)) or len(blinding) < 16:
        raise PacingError("blinding must be at least 16 bytes")
    try:
        canonical = _exact_bytes(value, floats=new)
    except (TypeError, ValueError, RecursionError):
        # Fixed text: the value may be secret until it is revealed.
        raise PacingError(
            "the value has no exact JSON form: write a whole number past 64 bits "
            "as text, and a large whole float as an int"
        ) from None
    payload = b"vouch-pacing-commitment\x00" + bytes(blinding) + b"\x00" + canonical
    return mb64(hashlib.sha256(payload).digest())


def constant_time_eq(a: str, b: str) -> bool:
    """Constant-time comparison of two ASCII strings."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def raw_priv(signer: Any) -> Any:
    """Extract the raw Ed25519 private key a Signer holds, or fail loudly."""
    raw = getattr(signer, "_raw_priv", None)
    if raw is None:
        raise PacingError("signing requires a Signer holding an Ed25519 key")
    return raw


def attach_proof(
    credential: Dict[str, Any], signer: Any, *, post_quantum: bool = False
) -> Dict[str, Any]:
    """Sign a pacing credential in place and return it.

    With ``post_quantum`` it gets two proofs over the same document: the
    Ed25519 one and an ML-DSA one beside it. Without it, the Ed25519 proof
    alone.

    Raises:
        PacingError: The signer holds no Ed25519 key in this process.
        ValueError: ``post_quantum`` is not True or False, or it is True and
            the signer holds no ML-DSA key. The message says how to add one,
            or to sign with ``post_quantum=False``.
    """
    from vouch.crypto import data_integrity_hybrid
    from vouch.profiles.robotics._core import signing_params

    params = signing_params(signer, post_quantum)
    key, method = raw_priv(signer), signer.verification_method_id()
    if post_quantum:
        credential["proof"] = data_integrity_hybrid.build_dual_proof(
            credential,
            ed25519_private_key=key,
            mldsa_secret_key=base64.b64decode(params["mldsaSecretKey"]),
            ed25519_verification_method=method,
        )
    else:
        credential["proof"] = data_integrity.build_proof(credential, key, method)
    return credential


def type_list(credential: Dict[str, Any]) -> List[str]:
    """Normalize a credential's ``type`` to a list."""
    declared = credential.get("type") or []
    return [declared] if isinstance(declared, str) else list(declared)


class Proofs:
    """How the proofs of pacing records are read, as the robot checks read them.

    ``mldsa_keys`` is ``{DID: ML-DSA public key}`` (raw bytes or a "u" Multikey
    string): the ML-DSA keys the caller knows. A record from one of those DIDs
    needs both proofs, whatever ``require_post_quantum`` says. For a signer with
    no ML-DSA key known, ``require_post_quantum`` decides:

    * True refuses the record.
    * None (the default everywhere) takes a record with the Ed25519 proof alone
      on that proof, and the log says so. A record with two proofs is refused,
      because nothing can check the second.
    * False lets the Ed25519 proof decide for both.

    ``said`` is where a check notes that the log has its line on a missing
    ML-DSA key, for an object that reads one record many times.

    Raises:
        ValueError: ``require_post_quantum`` is not True, False or None, or
            ``mldsa_keys`` is not a map of DIDs to usable ML-DSA public keys.
    """

    def __init__(
        self,
        mldsa_keys: Optional[Dict[str, Any]],
        require_post_quantum: Optional[bool],
        said: Optional[Set[str]] = None,
    ) -> None:
        from vouch.crypto import multikey
        from vouch.profiles.robotics._core import post_quantum_rule

        rule = post_quantum_rule(
            mldsa_keys, False if require_post_quantum is None else require_post_quantum
        )
        self.require = require_post_quantum
        self.said: Set[str] = set() if said is None else said
        self.mldsa_keys = {
            did: multikey.decode(key)[1] for did, key in rule.get("mldsaKeys", {}).items()
        }

    def refusal(
        self,
        credential: Any,
        public_key: Any,
        expected_type: str,
        *,
        signer: Optional[str] = None,
    ) -> Optional[str]:
        """
        Why a pacing credential does not verify, or None when its proofs, its
        declared type and its key all hold.

        ``signer`` is the DID the caller looked the key up by. Without it the
        ML-DSA key is looked up by the credential's own ``issuer``. The record
        says that itself, so when some ML-DSA keys are given and the issuer has
        none, the record is refused.

        Default-deny: any malformed input, unresolvable key, or failed proof is
        a refusal and never an exception, because these functions gate authority
        and a false positive is an escalation. A credential nested deeper than
        ``vouch._limits.MAX_NESTING`` is refused before it is canonicalized.

        A proof ``@context`` must be an exact copy of the credential's own, the
        form Vouch Protocol writes; any other proof ``@context`` is refused. A
        record signed before proofs carried it has none and is checked as before.
        """
        key = _checkable(credential, public_key, expected_type)
        if key is None:
            return REASON_INVALID_PROOF
        named = credential.get("issuer") if signer is None else signer
        mldsa = self.mldsa_keys.get(named) if isinstance(named, str) else None
        unpinned = signer is None and bool(self.mldsa_keys)
        return self.signature_refusal(credential, named, key, mldsa, unpinned=unpinned)

    def signature_refusal(
        self, credential: Dict[str, Any], named: Any, key: Any, mldsa: Any, *, unpinned: bool
    ) -> Optional[str]:
        """:meth:`refusal` once the keys of the signer ``named`` are known.
        ``unpinned`` refuses a signer whose ML-DSA key is not known."""
        from vouch.crypto import data_integrity_hybrid

        proof = credential.get("proof")
        if isinstance(proof, list):
            suites = data_integrity_hybrid.proof_suites(credential)
            if not suites:
                return REASON_INVALID_PROOF
            if mldsa is not None:
                try:
                    held = data_integrity_hybrid.verify_dual(
                        credential, ed25519_public_key=key, mldsa_public_key=mldsa
                    )
                except _BAD_PROOF:
                    held = False
            elif self.require is not False or unpinned:
                self._note_key_missing(named)
                return REASON_MLDSA_KEY_MISSING
            else:
                held = _eddsa_holds(credential, eddsa_proof(proof), key)
        elif mldsa is not None or self.require:
            return REASON_POST_QUANTUM_REQUIRED
        elif unpinned:
            return REASON_MLDSA_KEY_MISSING
        else:
            held = _eddsa_holds(credential, proof, key)
            if held and self.require is None:
                _note_one_signature(named)
        return None if held else REASON_INVALID_PROOF

    def _note_key_missing(self, did: Any) -> None:
        """Log that ``did``'s ML-DSA key is missing, once for this check."""
        from vouch.verifier import shown_did

        shown = shown_did(did)
        if shown not in self.said:
            self.said.add(shown)
            logger.warning(NOTE_MLDSA_KEY_MISSING.format(did=shown))


def eddsa_proof(proofs: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """The Ed25519 proof of a proof set."""
    return next(p for p in proofs if p.get("cryptosuite") == data_integrity.CRYPTOSUITE_ID)


def verify_credential(credential: Any, public_key: Any, expected_type: str) -> bool:
    """
    True when a pacing credential's Ed25519 proof, declared type and key hold.

    It takes no ML-DSA key, so a record with two proofs is refused. Pass the
    keys to the check of the record itself to read one.
    """
    return Proofs(None, None).refusal(credential, public_key, expected_type) is None


def ed25519_signed(credential: Any, public_key: Any, expected_type: str) -> bool:
    """
    Whether the holder of ``public_key`` signed this record with it, whatever
    its other proofs are.

    For a record that can only count against something (an objection, a newer
    policy, a second work record), so that a missing second proof never makes it
    go unseen.
    """
    key = _checkable(credential, public_key, expected_type)
    if key is None:
        return False
    proof = credential.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    return any(_eddsa_holds(credential, item, key) for item in proofs)


def _eddsa_holds(credential: Dict[str, Any], proof: Any, key: Any) -> bool:
    """Whether ``proof`` alone is a good Ed25519 proof of ``credential``."""
    try:
        return bool(data_integrity.verify_proof({**credential, "proof": proof}, key))
    except _BAD_PROOF:
        return False


def _checkable(credential: Any, public_key: Any, expected_type: str) -> Any:
    """The Ed25519 key to check a pacing credential with, once its shape and its
    declared type hold. None on anything malformed."""
    from vouch._limits import too_deep
    from vouch.verifier import _coerce_ed25519_public_key

    if not isinstance(credential, dict) or too_deep(credential):
        return None
    if expected_type not in type_list(credential):
        return None
    if proof_carries_context(credential):
        return None
    if public_key is None:
        return None
    return _coerce_ed25519_public_key(public_key)


def base_credential(
    signer: Any,
    credential_type: str,
    subject: Dict[str, Any],
    *,
    valid_from: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """Build and sign a pacing credential with the standard envelope. See
    :func:`attach_proof` for ``post_quantum``."""
    issued = timefmt.resolve_now(valid_from, "valid_from")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1, PACING_CONTEXT_V1],
        "type": ["VerifiableCredential", credential_type],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": signer.get_did(),
        "validFrom": iso(issued),
        "credentialSubject": dict(subject),
    }
    return attach_proof(credential, signer, post_quantum=post_quantum)


def subject_of(credential: Dict[str, Any]) -> Dict[str, Any]:
    """Return a credential's subject, or raise if it has none."""
    subject = credential.get("credentialSubject")
    if not isinstance(subject, dict):
        raise PacingError("credential has no credentialSubject object")
    return subject


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """
    RFC 6962 tree hash over ordered leaf values, reusing the protocol's Merkle
    domain separation so roots match the transparency log and the heartbeat
    action root.
    """
    from vouch.accountability.transparency import merkle_tree_hash

    return merkle_tree_hash(list(leaves))
