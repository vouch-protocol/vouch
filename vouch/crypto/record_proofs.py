"""How every signed record is signed, and the one check of whose record it is.

A record carries two separate proofs over the same content: Ed25519
(``eddsa-jcs-2022``) and ML-DSA. Each proof names a key of the party that signed
it, and a check needs that party's key for each. The ML-DSA key a check uses is
one you pin, one of an identity you give, or one from the party's DID document.
A key that only the record names is no key.

A record made with an older version carries the Ed25519 proof alone. Such a record is made
with ``post_quantum=False``, and read with ``require_post_quantum=False``: then
a record with the Ed25519 proof alone is taken. A second proof that is there
must still hold under the ML-DSA key the check knows, or the record is refused.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple, Type

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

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

NOTE_POST_QUANTUM_REQUIRED = (
    "Vouch Protocol: a record from {did} has one signature and needs two, so the record is "
    "refused. Records made with an older version have one. To read them, use: {option}"
)
"""What the log says of a refusal with :data:`POST_QUANTUM_REQUIRED`. ``option``
is what the caller writes to read the record. The core and the other languages
use the same words."""

NOTE_MLDSA_KEY_MISSING = (
    "Vouch Protocol: a record from {did} has two signatures, and no ML-DSA key was given "
    "for that DID, so the record is refused. Give its ML-DSA key to check both signatures: the "
    "signer prints it with vouch whoami --mldsa-key"
)
"""What the log says of a refusal with :data:`MLDSA_KEY_MISSING`."""

READ_ONE_SIGNATURE = "require_post_quantum=False"
"""How a caller of the Python functions reads a record with one signature."""


def sign_record(
    signer: Any,
    record: Dict[str, Any],
    *,
    post_quantum: bool = True,
    created: Optional[datetime] = None,
    error: Type[Exception] = ValueError,
) -> Dict[str, Any]:
    """A copy of ``record`` signed by ``signer`` with both its keys, Ed25519
    (eddsa-jcs-2022) and ML-DSA, or with ``post_quantum=False`` with the Ed25519
    key alone.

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
    check_signer(signer, post_quantum, error)
    raw = getattr(signer, "_raw_priv", None)
    if not post_quantum:
        key = raw if raw is not None else signer._sign_func
        record = dict(record)
        record["proof"] = data_integrity.build_proof(
            record, key, signer.verification_method_id(), created=created
        )
        return record
    return data_integrity_hybrid.sign_proof_set(
        record,
        ed25519_private_key=raw,
        ed25519_verification_method=signer.verification_method_id(),
        mldsa_secret_key=signer._mldsa_secret,
        mldsa_verification_method=signer.mldsa_verification_method_id(),
        created=created,
    )


def check_signer(signer: Any, post_quantum: Any, error: Type[Exception] = ValueError) -> None:
    """Refuse a signer that cannot sign as asked: :func:`sign_record`'s own
    refusals of the signer's keys, before there is a record to sign."""
    if post_quantum is not True and post_quantum is not False:
        raise error("post_quantum is True or False")
    raw = getattr(signer, "_raw_priv", None)
    if raw is None and getattr(signer, "_sign_func", None) is None:
        raise error("signer cannot sign: no private key or sign callback available")
    if not post_quantum:
        return
    if raw is None:
        raise error(
            f"the key of {signer.did} is held elsewhere, so this identity signs with "
            "the Ed25519 key alone: sign with post_quantum=False"
        )
    try:
        signer._ensure_mldsa_keypair()  # no key: says how to add one, or to opt out
    except ValueError as exc:
        raise error(str(exc)) from None


def need_keypair(did: str, post_quantum: Any, mldsa_keypair: Any, error: Type[Exception]) -> None:
    """Refuse a signing call that takes its keys apart and got the Ed25519 one
    alone, unless it was asked to sign with that one."""
    if post_quantum is True and mldsa_keypair is None:
        from vouch.signer import no_post_quantum_key

        raise error(
            f"{no_post_quantum_key(did)} This call takes the key as "
            "mldsa_keypair=keys.mldsa_keypair()."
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
        raise ValueError(
            f"{name} must be an ML-DSA public key (raw bytes or a 'u' Multikey): this is "
            "not a usable ML-DSA key"
        )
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


def signer_keys(
    given: Any, mldsa: Any = None, party: Any = None, *, name: str = "public_key"
) -> Tuple[Any, Optional[str]]:
    """The two keys to check a record with: the Ed25519 key, and the ML-DSA key
    as a "u" Multikey or None. ``given`` is the signer's Ed25519 key in any form a
    check takes, a pin (:func:`pin_keys`), or what names both keys: the signer
    itself (a :class:`vouch.Signer` or a :class:`vouch.AgentIdentity`) or its DID
    document (the keys it lists for assertions). ``mldsa`` is the ML-DSA key when
    it is given on its own.

    A signer or a document checks the records of its own DID only: with
    ``party`` (the DID the record names) another DID, there is no key.

    Raises:
      ValueError: the pin has another member, or an ML-DSA key is not one.
    """
    from vouch.did.web import DIDDocument

    own = mldsa_multikey(mldsa)
    signer = getattr(given, "signer", given)
    if callable(getattr(signer, "public_key_mldsa_multikey", None)):
        if party is not None and signer.get_did() != party:
            return None, None
        if own is None:
            try:
                own = signer.public_key_mldsa_multikey()
            except ValueError:  # it holds the Ed25519 key alone
                own = None
        return signer.get_public_key_jwk(), own
    if isinstance(given, dict) and "verificationMethod" in given:
        given = DIDDocument.from_json(given)
    if isinstance(given, DIDDocument):
        if party is not None and given.id != party:
            return None, None
        return _document_key(given, "Ed25519"), own or mldsa_multikey(
            _document_key(given, "ML-DSA")
        )
    key, pinned = pin_keys(given, name)
    return key, own or pinned


def _document_key(document: Any, algorithm: str) -> Any:
    """The first key of ``algorithm`` the DID document lists for assertions."""
    for method in document.assertion_methods():
        try:
            raw = document.assertion_key(document.id, method, algorithm)
        except ValueError:  # another kind of key, or one that may not sign
            continue
        return Ed25519PublicKey.from_public_bytes(raw) if algorithm == "Ed25519" else raw
    return None


def look_up_mldsa(
    resolver: Optional[Callable[[str], Any]],
    did: Any,
    require_post_quantum: bool,
    record: Any = None,
) -> Tuple[Optional[str], Optional[str]]:
    """``(key, problem)``: the ML-DSA key ``resolver`` gives for ``did``, as a
    "u" Multikey, or None when it knows none. A resolver that raises, or
    answers with something that is no such key, is a failed lookup:
    :data:`MLDSA_KEY_LOOKUP_FAILED`, which refuses the record. With
    ``require_post_quantum=False`` the key is looked up only for a ``record``
    that carries a proof set: its ML-DSA proof must then hold under the key
    found. A record with the Ed25519 proof alone needs no lookup."""
    if resolver is None or not isinstance(did, str):
        return None, None
    lone = isinstance(record, dict) and not isinstance(record.get("proof"), list)
    if require_post_quantum is False and (record is None or lone):
        return None, None
    try:
        return mldsa_multikey(resolver(did)), None
    except Exception as exc:
        logger.warning("the ML-DSA key of %s could not be looked up: %s", did, exc)
        return None, MLDSA_KEY_LOOKUP_FAILED


def check_rule(require_post_quantum: Any, name: str = "require_post_quantum") -> bool:
    """``require_post_quantum`` (or ``name``), which is True or False and nothing else."""
    if require_post_quantum is not True and require_post_quantum is not False:
        raise ValueError(f"{name} is True or False")
    return require_post_quantum


def note(problem: Optional[str], party: Any, *, option: str = READ_ONE_SIGNATURE) -> Optional[str]:
    """Say in the log what to do about a record refused for its second
    signature, and give its ``problem`` back. ``option`` is how this caller
    reads a record with one signature."""
    if problem == MLDSA_KEY_MISSING:
        logger.warning(NOTE_MLDSA_KEY_MISSING.format(did=_shown(party)))
    elif problem == POST_QUANTUM_REQUIRED:
        logger.warning(NOTE_POST_QUANTUM_REQUIRED.format(did=_shown(party), option=option))
    return problem


def _shown(did: Any) -> str:
    """``did`` for one log line. A name out of a record can hold anything."""
    text = did if isinstance(did, str) else "an unnamed signer"
    return "".join(c if c.isprintable() else "?" for c in text[:256])


def one_proof_is_enough(record: Any, require_post_quantum: bool) -> bool:
    """True when ``record`` carries one proof and the caller asked for the
    Ed25519 proof alone. For a check with rules of its own on who the proof
    names."""
    return (
        not require_post_quantum
        and isinstance(record, dict)
        and isinstance(record.get("proof"), dict)
    )


def record_problem(
    record: Any,
    party: Any,
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
    lone_names_party: bool = True,
    option: str = READ_ONE_SIGNATURE,
) -> Optional[str]:
    """Why ``record`` is not one ``party`` (a DID) signed, or None when it is.

    ``public_key`` is the party's Ed25519 key object, and ``mldsa_public_key``
    its ML-DSA key (raw bytes or a "u" Multikey). ``option`` is how the caller
    reads a record with one signature. ``lone_names_party=False`` is for the
    record types whose lone Ed25519 proof is checked with ``public_key``
    whatever key name it gives, as they always were. Two proofs always name the
    party. The answers are the core's:
    ``proof_missing``, ``proof_malformed``, ``proof_not_by_party``,
    ``proof_invalid``, ``weak_key``, :data:`POST_QUANTUM_REQUIRED` and
    :data:`MLDSA_KEY_MISSING`.

    Raises:
      ValueError: ``require_post_quantum`` is not True or False, or
        ``mldsa_public_key`` is not an ML-DSA public key. What the record holds
        never raises.
    """
    both, mldsa = check_rule(require_post_quantum), mldsa_multikey(mldsa_public_key)
    lone = one_proof_is_enough(record, both)
    try:
        if lone and not lone_names_party and public_key is not None:
            good = data_integrity.verify_proof(record, public_key)
            problem = None if good else "proof_invalid"
        else:
            problem = _problem("recordProblem", record, party, public_key, mldsa, both)
    except (ValueError, TypeError, RecursionError):
        # The record has no canonical form, so nothing can have signed it.
        problem = "proof_malformed"
    return note(problem, party, option=option)


def second_signature(problem: Optional[str], general: str) -> str:
    """The reason a check gives for ``problem``: what the second signature lacks,
    or the check's own ``general`` reason."""
    return problem if problem is not None and problem in POST_QUANTUM_REASONS else general


def issuer_problem(
    credential: Any,
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
    lone_names_party: bool = True,
) -> Optional[str]:
    """:func:`record_problem` for a credential its ``issuer`` signed.
    ``public_key`` is what :func:`signer_keys` reads: an Ed25519 key object,
    Multikey or JWK, both keys as a pin, or the issuer's own identity. One that
    holds no Ed25519 public key gives ``proof_missing``: nothing checks the
    record."""
    from vouch.verifier import _coerce_ed25519_public_key

    issuer = credential.get("issuer") if isinstance(credential, dict) else None
    issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
    key, mldsa = signer_keys(public_key, mldsa_public_key, issuer)
    return record_problem(
        credential,
        issuer,
        None if key is None else _coerce_ed25519_public_key(key),
        mldsa_public_key=mldsa,
        require_post_quantum=require_post_quantum,
        lone_names_party=lone_names_party,
    )


def signature_problem(
    record: Any,
    party: Any,
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
    option: str = READ_ONE_SIGNATURE,
) -> Optional[str]:
    """:func:`record_problem` for a caller that asks on its own whether the
    Ed25519 proof names a key of ``party``.

    Raises:
      ValueError: as :func:`record_problem`, or the record has no canonical
        form."""
    both, mldsa = check_rule(require_post_quantum), mldsa_multikey(mldsa_public_key)
    problem = _problem("signatureProblem", record, party, public_key, mldsa, both)
    return note(problem, party, option=option)


def _problem(
    op: str,
    record: Any,
    party: Any,
    public_key: Any,
    mldsa: Optional[str],
    both: bool,
) -> Optional[str]:
    if public_key is None or not isinstance(record, dict):
        return "proof_missing"
    return proof_rules(
        op,
        document=record,
        party=party if isinstance(party, str) else None,
        publicKey=b64(raw_public_key(public_key)),
        mldsaPublicKey=mldsa,
        requirePostQuantum=both,
    )["problem"]
