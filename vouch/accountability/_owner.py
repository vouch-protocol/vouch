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
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from vouch.crypto import data_integrity
from vouch.crypto.ed25519_check import raw_public_key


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
    """True when ``record`` carries one proof, made to assert it, that names a
    key of ``party``."""
    proof = record.get("proof") if isinstance(record, dict) else None
    return (
        isinstance(proof, dict)
        and proof.get("proofPurpose") == "assertionMethod"
        and isinstance(party, str)
        and data_integrity.proof_names_issuer(proof, party)
    )


def signs_for(party: Any, key: Any) -> bool:
    """True when ``key`` may sign for ``party``. A did:key holds its one key,
    so no other key signs for it. The key of any other DID is the caller's to
    know."""
    if not holds_own_key(party):
        return isinstance(party, str)
    held = _resolved(party)
    return held is not None and raw_public_key(held) == raw_public_key(key)


# A proof that cannot be checked: a malformed proof or document, or a value
# that is not a mapping.
_UNCHECKABLE = (ValueError, TypeError, KeyError, AttributeError, RecursionError)


def proof_problem(record: Dict[str, Any], party: Any, key: Any) -> Optional[str]:
    """Why ``record`` is not one ``party`` signed with ``key``: None when it
    is, else ``proof_malformed`` (no proof, or one that cannot be checked),
    ``not_by_party`` (the proof names no key of the party) or ``proof_invalid``
    (the key may not sign for the party, or the signature does not verify).

    For a party that is not a did:key, the key is the caller's to know: check
    each record with the key of the party it names."""
    if not isinstance(record.get("proof"), dict):
        return "proof_malformed"
    if not names_party(record, party):
        return "not_by_party"
    if key is None:
        return "proof_invalid"
    try:
        if not signs_for(party, key):
            return "proof_invalid"
        return None if data_integrity.verify_proof(record, key) else "proof_invalid"
    except _UNCHECKABLE:
        return "proof_malformed"


def proof_holds(record: Dict[str, Any], key: Any) -> bool:
    """True when the record's proof verifies under ``key``; a record that
    cannot be checked does not."""
    try:
        return data_integrity.verify_proof(record, key)
    except _UNCHECKABLE:
        return False


KEY_REQUIRED = "key_required"


def holds_own_key(party: Any) -> bool:
    """True when ``party`` is a did:key, which holds its one key."""
    return isinstance(party, str) and party.startswith("did:key:")


def _well_formed(record: Dict[str, Any]) -> bool:
    """True when the record's proof has the form of an eddsa-jcs-2022 proof
    made for this record. Says nothing of who signed it."""
    proof = record.get("proof") if isinstance(record, dict) else None
    if (
        not isinstance(proof, dict)
        or proof.get("type") != "DataIntegrityProof"
        or proof.get("cryptosuite") != data_integrity.CRYPTOSUITE_ID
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


def unkeyed_problem(record: Dict[str, Any], party: Any) -> Optional[str]:
    """:func:`proof_problem` when the caller gives no key. A did:key holds its
    key, so the proof is checked with it. For any other party nothing here can
    check the signature, so the answer is never None: ``key_required`` when the
    proof is well formed (pass the party's key to check it), else one of the
    reasons of :func:`proof_problem`."""
    if not isinstance(record.get("proof"), dict):
        return "proof_malformed"
    if not names_party(record, party):
        return "not_by_party"
    if holds_own_key(party):
        held = _resolved(party)
        return None if held is not None and proof_holds(record, held) else "proof_invalid"
    return KEY_REQUIRED if _well_formed(record) else "proof_invalid"


def _resolved(did: str) -> Any:
    from vouch.verifier import _resolve_did_key

    return _resolve_did_key(did)
