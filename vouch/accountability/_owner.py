"""Whose record a signed record is.

A signed record names the party that made it (``issuer``, ``signedBy``,
``exportedBy``). A signature under a key you trust makes it that party's
record only when the proof says so too. This is the rule
``check_reasoned_action`` and ``vouch.verify`` use, for the records of
``vouch.accountability``.

A did:key party holds its one key, so no other key signs for it. For any other
party, which key may sign for it is the caller's to know: check each record
with the key of the party it names. With no key for such a party the answer is
``key_required``, never a yes: a signature nobody checked proves nothing.

A record may carry an ML-DSA proof beside its Ed25519 one, checked with the
party's ML-DSA key (:mod:`vouch.crypto.record_proofs`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from vouch.crypto import data_integrity
from vouch.crypto.record_proofs import (
    POST_QUANTUM_REASONS,
    READ_ONE_SIGNATURE,
    proofs_of,
    record_problem,
)


def type_list(record: Any) -> List[Any]:
    """A record's ``type`` as a list; empty when it has none."""
    declared = record.get("type") if isinstance(record, dict) else None
    if isinstance(declared, str):
        return [declared]
    return list(declared) if isinstance(declared, list) else []


def issuer_of(credential: Any) -> Optional[str]:
    """The DID in a credential's ``issuer`` (text, or an object with ``id``)."""
    issuer = credential.get("issuer") if isinstance(credential, dict) else None
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer else None


def names_party(record: Any, party: Any) -> bool:
    """True when each proof ``record`` carries was made to assert it, and names
    a key of ``party``."""
    proofs = proofs_of(record)
    return (
        bool(proofs)
        and isinstance(party, str)
        and all(
            isinstance(proof, dict)
            and proof.get("proofPurpose") == "assertionMethod"
            and data_integrity.proof_names_issuer(proof, party)
            for proof in proofs
        )
    )


# A proof that cannot be checked: a malformed proof or document, or a value
# that is not a mapping.
_UNCHECKABLE = (ValueError, TypeError, KeyError, AttributeError, RecursionError)


def proof_problem(
    record: Dict[str, Any],
    party: Any,
    key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
    option: str = READ_ONE_SIGNATURE,
) -> Optional[str]:
    """Why ``record`` is not one ``party`` signed with ``key`` (Ed25519) and
    ``mldsa_public_key``: None when it is, else ``proof_malformed`` (no proof,
    or one that cannot be checked), ``not_by_party`` (a proof names no key of
    the party), ``proof_invalid`` (a key may not sign for the party, or a
    signature does not verify), ``post_quantum_required`` or
    ``mldsa_key_missing``.

    For a party that is not a did:key, the keys are the caller's to know: check
    each record with the keys of the party it names. ``option`` is how the
    caller reads a record with one signature, for the log."""
    if not all(isinstance(p, dict) for p in proofs_of(record) or [None]):
        return "proof_malformed"
    if key is None:
        return "proof_invalid" if names_party(record, party) else "not_by_party"
    problem = record_problem(
        record,
        party,
        key,
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
        option=option,
    )
    if problem is None or problem == "proof_invalid" or problem in POST_QUANTUM_REASONS:
        return problem
    return "not_by_party" if problem == "proof_not_by_party" else "proof_malformed"


KEY_REQUIRED = "key_required"


def holds_own_key(party: Any) -> bool:
    """True when ``party`` is a did:key, which holds its one key."""
    return isinstance(party, str) and party.startswith("did:key:")


def _well_formed(record: Dict[str, Any]) -> bool:
    """True when the record's proofs have the form of proofs made for this
    record: one ``eddsa-jcs-2022`` proof, with at most ML-DSA proofs beside
    it. Says nothing of who signed it."""
    proofs = proofs_of(record)
    first = [p for p in proofs if p.get("cryptosuite") == data_integrity.CRYPTOSUITE_ID]
    if len(first) != 1 or not all(
        str(p.get("cryptosuite")).startswith("mldsa") and isinstance(p.get("proofValue"), str)
        for p in proofs
        if p is not first[0]
    ):
        return False
    proof = first[0]
    if (
        proof.get("type") != "DataIntegrityProof"
        or not isinstance(proof.get("created"), str)
        or not isinstance(proof.get("verificationMethod"), str)
    ):
        return False
    unsigned = {k: v for k, v in proof.items() if k != "proofValue"}
    try:
        data_integrity.decode_proof_value(proof.get("proofValue"))
        data_integrity.hash_data(record, unsigned)
    except _UNCHECKABLE:
        return False
    return data_integrity.proof_context_matches(record, unsigned)


def unkeyed_problem(
    record: Dict[str, Any],
    party: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
    option: str = READ_ONE_SIGNATURE,
) -> Optional[str]:
    """:func:`proof_problem` when the caller gives no Ed25519 key. A did:key
    holds its key, so the proof is checked with it, and the ML-DSA proof beside
    it with ``mldsa_public_key``. For any other party nothing here can
    check the signature, so the answer is never None: ``key_required`` when the
    proof is well formed (pass the party's key to check it), else one of the
    reasons of :func:`proof_problem`."""
    if holds_own_key(party):
        return proof_problem(
            record,
            party,
            _resolved(party),
            mldsa_public_key=mldsa_public_key,
            require_post_quantum=require_post_quantum,
            option=option,
        )
    if not all(isinstance(p, dict) for p in proofs_of(record) or [None]):
        return "proof_malformed"
    if not names_party(record, party):
        return "not_by_party"
    return KEY_REQUIRED if _well_formed(record) else "proof_invalid"


def _resolved(did: str) -> Any:
    from vouch.verifier import _resolve_did_key

    return _resolve_did_key(did)
