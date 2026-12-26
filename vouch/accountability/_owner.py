"""Whose record a signed record is.

A signed record names the party that made it (``issuer``, ``signedBy``,
``exportedBy``). A signature under a key you trust makes it that party's
record only when the proof says so too. This is the rule
``check_reasoned_action`` and ``vouch.verify`` use, for the records of
``vouch.accountability``.

A did:key party holds its one key, so no other key signs for it. For any other
party, which key may sign for it is the caller's to know: check each record
with the key of the party it names.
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
    if not isinstance(party, str) or not party.startswith("did:key:"):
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


def proof_without_key(record: Dict[str, Any], party: Any) -> bool:
    """What can be said of a proof by ``party`` when the caller gives no key.
    A did:key holds its key, so the proof is checked with it. For any other
    DID the record and its proof must only be well formed: nothing here can
    check who signed it."""
    if isinstance(party, str) and party.startswith("did:key:"):
        held = _resolved(party)
        return held is not None and proof_holds(record, held)
    proof = record.get("proof") if isinstance(record, dict) else None
    if (
        not isinstance(proof, dict)
        or proof.get("type") != "DataIntegrityProof"
        or proof.get("cryptosuite") != data_integrity.CRYPTOSUITE_ID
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
    """:func:`proof_problem` when the caller gives no key: the same reasons,
    with the proof checked as :func:`proof_without_key` says."""
    if not isinstance(record.get("proof"), dict):
        return "proof_malformed"
    if not names_party(record, party):
        return "not_by_party"
    return None if proof_without_key(record, party) else "proof_invalid"


def _resolved(did: str) -> Any:
    from vouch.verifier import _resolve_did_key

    return _resolve_did_key(did)
