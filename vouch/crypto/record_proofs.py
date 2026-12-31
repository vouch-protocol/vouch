"""How every signed record is signed, and the one check of whose record it is.

A record carries an Ed25519 proof (``eddsa-jcs-2022``). With
``post_quantum=True`` it carries a second, separate ML-DSA proof over the same
content. Each proof names a key of the party that signed it. The ML-DSA key a
check uses is one you pin, or one from the party's DID document. A key that
only the record names is no key.

What a check asks of the second proof is ``require_post_quantum``:

* None (the default): with the signer's ML-DSA key given, both proofs must be
  good, and a missing one is refused. With no key, a record with one proof is
  checked with that, and the log says so. A record with two proofs is refused
  (:data:`MLDSA_KEY_MISSING`): nothing could check the second.
* True: both proofs, always.
* False: the Ed25519 proof alone.

A key that was found and not given (in a saved identity, a DID document or a
status list) checks a second proof that is there, and none is asked for. A
lookup that fails is a refusal (:data:`MLDSA_KEY_LOOKUP_FAILED`).
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple, Type, Union

from vouch.crypto import data_integrity, data_integrity_hybrid, multikey
from vouch.crypto._proofcore import b64, proof_rules
from vouch.crypto.ed25519_check import raw_public_key

logger = logging.getLogger(__name__)

POST_QUANTUM_REQUIRED = "post_quantum_required"
"""The record carries the Ed25519 proof alone, and both are asked for."""

MLDSA_KEY_MISSING = "mldsa_key_missing"
"""The record carries both proofs, and there is no ML-DSA key to check one."""

MLDSA_KEY_LOOKUP_FAILED = "mldsa_key_lookup_failed"
"""The signer's ML-DSA key could not be looked up."""

POST_QUANTUM_REASONS = (POST_QUANTUM_REQUIRED, MLDSA_KEY_MISSING, MLDSA_KEY_LOOKUP_FAILED)

NOTE_ONE_SIGNATURE = (
    "Vouch Protocol: only the Ed25519 signature of a record from {did} was checked. "
    "Give the ML-DSA key of that DID to check both signatures."
)
"""What the log says of a record that was taken on one signature. The core and
the other languages use the same words."""

NOTE_MLDSA_KEY_MISSING = (
    "Vouch Protocol: a record from {did} has two signatures, and no ML-DSA key was given "
    "for that DID, so the record is refused. Give its ML-DSA key to check both signatures."
)
"""What the log says of a refusal with :data:`MLDSA_KEY_MISSING`."""

MAX_NOTED_DIDS = 1000
"""How many signers :data:`NOTE_ONE_SIGNATURE` is remembered for. Past that the
one noted longest ago is forgotten, and noted again when it is next seen."""

_noted: "OrderedDict[str, None]" = OrderedDict()
_noted_lock = threading.Lock()


def sign_record(
    signer: Any,
    record: Dict[str, Any],
    *,
    post_quantum: bool = False,
    created: Optional[datetime] = None,
    error: Type[Exception] = ValueError,
) -> Dict[str, Any]:
    """A copy of ``record`` signed by ``signer`` with its Ed25519 key
    (eddsa-jcs-2022), and with ``post_quantum=True`` with its ML-DSA key too.

    The Ed25519 proof works with in-process signers (raw Ed25519 key) and
    backend signers (a sign-callback whose key lives outside the process). The
    ML-DSA proof needs the keys in this process. ``created`` overrides the
    proof timestamp, which is used to produce reproducible test vectors.
    ``error`` is the class a refusal of the signer's keys is raised as.

    Raises:
      ValueError (or ``error``): ``post_quantum`` is not True or False; or it
        is True and the signer holds no ML-DSA key, or its key is held
        elsewhere. The message says to add a key or sign with
        post_quantum=False.
      ValueError: ``record`` holds a value no signature can cover, such as a
        whole number outside the 64-bit range.
    """
    if post_quantum is not True and post_quantum is not False:
        raise error("post_quantum is True or False")
    raw = getattr(signer, "_raw_priv", None)
    key = raw if raw is not None else getattr(signer, "_sign_func", None)
    if key is None:
        raise error("signer cannot sign: no private key or sign callback available")
    if not post_quantum:
        record = dict(record)
        record["proof"] = data_integrity.build_proof(
            record, key, signer.verification_method_id(), created=created
        )
        return record
    if raw is None:
        raise error(
            f"the key of {signer.did} is held elsewhere, so this identity signs with "
            "the Ed25519 key alone: sign with post_quantum=False"
        )
    try:
        signer._ensure_mldsa_keypair()  # no key: says how to add one, or to opt out
    except ValueError as exc:
        raise error(str(exc)) from None
    return data_integrity_hybrid.sign_proof_set(
        record,
        ed25519_private_key=raw,
        ed25519_verification_method=signer.verification_method_id(),
        mldsa_secret_key=signer._mldsa_secret,
        mldsa_verification_method=signer.mldsa_verification_method_id(),
        created=created,
    )


def mldsa_raw(key: Any, name: str = "mldsa_public_key") -> Optional[bytes]:
    """An ML-DSA public key (raw bytes or a "u" Multikey) as raw bytes. None
    stays None.

    Raises:
      ValueError: ``key`` is not an ML-DSA public key.
    """
    from vouch.verifier import _coerce_mldsa_public_key

    if key is None:
        return None
    raw = _coerce_mldsa_public_key(key)
    if raw is None:
        raise ValueError(f"{name} is not an ML-DSA public key (raw bytes or a 'u' Multikey)")
    return raw


def mldsa_multikey(key: Any, name: str = "mldsa_public_key") -> Optional[str]:
    """:func:`mldsa_raw` as a "u" Multikey."""
    raw = mldsa_raw(key, name)
    return None if raw is None else multikey.encode_mldsa_public(raw)


def proofs_of(record: Any) -> List[Any]:
    """A record's proof, or each proof of its set; empty when it has none."""
    proof = record.get("proof") if isinstance(record, dict) else None
    return list(proof) if isinstance(proof, list) else [proof] if proof else []


def pin_keys(pin: Any, name: str = "key") -> Tuple[Any, Optional[str]]:
    """The keys a caller pins for one party: its Ed25519 key as it was given,
    and its ML-DSA key as a "u" Multikey or None. ``pin`` is written as in a
    policy's ``trust.keys``, ``{"ed25519": key, "mldsa": "u..."}``, or is the
    Ed25519 key alone.

    Raises:
      ValueError: the pin has another member, or its ML-DSA key is not one.
    """
    if not isinstance(pin, dict) or not ("ed25519" in pin or "mldsa" in pin):
        return pin, None
    extra = sorted(str(member) for member in set(pin) - {"ed25519", "mldsa"})
    if extra:
        raise ValueError(f"{name}: unknown key {extra[0]!r}")
    return pin.get("ed25519"), mldsa_multikey(pin.get("mldsa"), f"{name}: mldsa")


def look_up_mldsa(
    resolver: Optional[Callable[[str], Any]],
    did: Any,
    require_post_quantum: Optional[bool] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """``(key, problem)``: the ML-DSA key ``resolver`` gives for ``did``, as a
    "u" Multikey, or None when it knows none. A resolver that raises, or
    answers with something that is no such key, is a failed lookup:
    :data:`MLDSA_KEY_LOOKUP_FAILED`, which refuses the record. With
    ``require_post_quantum=False`` nothing is looked up."""
    if resolver is None or require_post_quantum is False or not isinstance(did, str):
        return None, None
    try:
        return mldsa_multikey(resolver(did)), None
    except Exception as exc:
        logger.warning("the ML-DSA key of %s could not be looked up: %s", did, exc)
        return None, MLDSA_KEY_LOOKUP_FAILED


def check_rule(require_post_quantum: Any) -> Optional[bool]:
    """``require_post_quantum``, which is None, True or False and nothing else."""
    if (
        require_post_quantum is None
        or require_post_quantum is True
        or require_post_quantum is False
    ):
        return require_post_quantum
    raise ValueError("require_post_quantum is True, False or None")


def core_rule(require_post_quantum: Any, *, found: bool = False) -> Union[bool, str, None]:
    """:func:`check_rule` as the core's ``requirePostQuantum``. ``found`` says
    that the ML-DSA key was not given by the caller, so the second proof is
    checked when it is there, and none is asked for."""
    rule = check_rule(require_post_quantum)
    return "whenPresent" if found and rule is None else rule


def note(
    problem: Optional[str],
    record: Any,
    party: Any,
    *,
    require_post_quantum: Optional[bool] = None,
) -> Optional[str]:
    """Say in the log what the check of ``record`` left open, and give its
    ``problem`` back: :data:`NOTE_ONE_SIGNATURE` once for each signer, and
    :data:`NOTE_MLDSA_KEY_MISSING` for each refusal. Nothing for a caller that
    asked for the Ed25519 proof alone."""
    if require_post_quantum is False:
        return problem
    if problem == MLDSA_KEY_MISSING:
        logger.warning(NOTE_MLDSA_KEY_MISSING.format(did=_shown(party)))
    elif (
        problem is None
        and require_post_quantum is None
        and isinstance(party, str)
        and isinstance(record, dict)
        and not isinstance(record.get("proof"), list)
        and _first_time(party)
    ):
        logger.warning(NOTE_ONE_SIGNATURE.format(did=_shown(party)))
    return problem


def _shown(did: Any) -> str:
    """``did`` for one log line. A name out of a record can hold anything."""
    text = did if isinstance(did, str) else "an unnamed signer"
    return "".join(c if c.isprintable() else "?" for c in text[:256])


def _first_time(did: str) -> bool:
    with _noted_lock:
        if did in _noted:
            return False
        _noted[did] = None
        if len(_noted) > MAX_NOTED_DIDS:
            _noted.popitem(last=False)
        return True


def one_proof_is_enough(
    record: Any,
    mldsa: Optional[str],
    require_post_quantum: Optional[bool],
    *,
    found: bool = False,
) -> bool:
    """True when ``record`` carries one proof and nothing asks for a second:
    no ML-DSA key was given for its signer, or the caller asked for the Ed25519
    proof alone. For a check with rules of its own on who the proof names."""
    if not isinstance(record, dict) or not isinstance(record.get("proof"), dict):
        return False
    return require_post_quantum is False or (
        require_post_quantum is None and (mldsa is None or found)
    )


def record_problem(
    record: Any,
    party: Any,
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: Optional[bool] = None,
    found: bool = False,
    lone_names_party: bool = True,
) -> Optional[str]:
    """Why ``record`` is not one ``party`` (a DID) signed, or None when it is.

    ``public_key`` is the party's Ed25519 key object, and ``mldsa_public_key``
    its ML-DSA key (raw bytes or a "u" Multikey). ``found`` says the ML-DSA key
    was found and not given by the caller. ``lone_names_party=False`` is for the
    record types whose lone Ed25519 proof is checked with ``public_key``
    whatever key name it gives, as they always were. Two proofs always name the
    party. The answers are the core's:
    ``proof_missing``, ``proof_malformed``, ``proof_not_by_party``,
    ``proof_invalid``, ``weak_key``, :data:`POST_QUANTUM_REQUIRED` and
    :data:`MLDSA_KEY_MISSING`.

    Raises:
      ValueError: ``require_post_quantum`` is not None, True or False, or
        ``mldsa_public_key`` is not an ML-DSA public key. What the record holds
        never raises.
    """
    rule = core_rule(require_post_quantum, found=found)
    mldsa = mldsa_multikey(mldsa_public_key)
    lone = one_proof_is_enough(record, mldsa, require_post_quantum, found=found)
    try:
        if lone and not lone_names_party and public_key is not None:
            good = data_integrity.verify_proof(record, public_key)
            problem = None if good else "proof_invalid"
        else:
            problem = _problem("recordProblem", record, party, public_key, mldsa, rule)
    except (ValueError, TypeError, RecursionError):
        # The record has no canonical form, so nothing can have signed it.
        problem = "proof_malformed"
    return note(problem, record, party, require_post_quantum=require_post_quantum)


def issuer_problem(
    credential: Any,
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: Optional[bool] = None,
    found: bool = False,
    lone_names_party: bool = True,
) -> Optional[str]:
    """:func:`record_problem` for a credential its ``issuer`` signed.
    ``public_key`` is an Ed25519 key object, Multikey or JWK; one that is not
    an Ed25519 public key gives ``proof_missing``: nothing checks the record."""
    from vouch.verifier import _coerce_ed25519_public_key

    issuer = credential.get("issuer") if isinstance(credential, dict) else None
    return record_problem(
        credential,
        issuer.get("id") if isinstance(issuer, dict) else issuer,
        None if public_key is None else _coerce_ed25519_public_key(public_key),
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
        found=found,
        lone_names_party=lone_names_party,
    )


def signature_problem(
    record: Any,
    party: Any,
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: Optional[bool] = None,
    found: bool = False,
) -> Optional[str]:
    """:func:`record_problem` for a caller that asks on its own whether the
    Ed25519 proof names a key of ``party``.

    Raises:
      ValueError: as :func:`record_problem`, or the record has no canonical
        form."""
    rule = core_rule(require_post_quantum, found=found)
    mldsa = mldsa_multikey(mldsa_public_key)
    problem = _problem("signatureProblem", record, party, public_key, mldsa, rule)
    return note(problem, record, party, require_post_quantum=require_post_quantum)


def _problem(
    op: str,
    record: Any,
    party: Any,
    public_key: Any,
    mldsa: Optional[str],
    rule: Union[bool, str, None],
) -> Optional[str]:
    if public_key is None or not isinstance(record, dict):
        return "proof_missing"
    return proof_rules(
        op,
        document=record,
        party=party if isinstance(party, str) else None,
        publicKey=b64(raw_public_key(public_key)),
        mldsaPublicKey=mldsa,
        requirePostQuantum=rule,
    )["problem"]
