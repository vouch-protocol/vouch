"""
Outcome-evidence credentials: commit-before-outcome verdicts and settlement.

Vouch answers "is this authentically agent X, acting under this authority?" It
does not, on its own, answer "does agent X have a verifiable record of being
right?" The existing reputation engine (`vouch.profiles.reputation.engine`) keeps a score, but
that score is asserted by whoever runs the engine and can be moved at will. A
record that an agent can edit is not evidence.

This module adds the missing primitive: a verdict, prediction, or recommendation
that an issuer **commits and signs before the outcome is known**, plus a separate
**settlement attestation** that binds the observed outcome back to that
commitment. Two properties make the record hard to game:

  - Commit-before-outcome. The commitment carries a SHA-256 digest over the
    JCS-canonical claim (salted when the claim stays private). The claim may stay
    private until settlement (so it cannot be front-run), yet the digest fixes
    it. The signed `validFrom` is set by the committer, so on its own it is only
    an assertion. Commit-before-outcome holds when the commitment also carries a
    third-party timestamp anchor that the verifier has checked (see
    `timestamp_anchor`), and that anchor's time precedes the outcome. Without a
    verified anchor, a committer can sign a commitment after the outcome and
    date it earlier.
  - Neutral settler. The settlement attestation reproduces the revealed claim and
    salt so any verifier recomputes the digest and confirms it matches what was
    committed. The settler may be a third party, distinct from the committer; the
    attestation binds to the committed digest, not to trust in the committer.

A track record built from these is complete only if the ledger that holds it
publishes losses as well as wins. A committer can make many private commitments
and settle only the winners; nothing in a single credential shows the ones that
were never settled. Consumers should weigh a record by whether its ledger
publishes every commitment (see `accountability_pointer(publishes_losses=...)`).

Both are ordinary `eddsa-jcs-2022` Verifiable Credentials, so they compose with
the rest of the protocol and verify across the language SDKs. The transport for
the public record (a chain, a notary, a feed, a URL) is left open: the settlement
descriptor names a method and a locator and is deliberately vendor-neutral.

An `accountability_pointer(...)` helper builds a small `AccountabilityRecord`
object that any other credential can embed in its subject to reference such a
record, so an identity credential can point at an agent's settled track record.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import uuid
from datetime import datetime
import binascii
from typing import Any, Dict, List, Optional, Tuple

from vouch import timefmt
from vouch._corecall import check_whole_numbers, exact_canonical_text
from vouch.accountability._owner import KEY_REQUIRED, issuer_of, proof_problem, unkeyed_problem
from vouch.accountability._owner import type_list as _type_list
from vouch.crypto.record_proofs import sign_record, signer_keys

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

OUTCOME_COMMITMENT_TYPE = "OutcomeCommitmentCredential"
OUTCOME_ATTESTATION_TYPE = "OutcomeAttestationCredential"
ACCOUNTABILITY_RECORD_TYPE = "AccountabilityRecord"

COMMITMENT_ALGORITHM = "sha-256-jcs"


class AccountabilityError(Exception):
    """Raised on malformed outcome-evidence input."""


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _parse_iso(s: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt)."""
    try:
        return timefmt.parse_protocol_time(s)
    except timefmt.ProtocolTimeError as exc:
        raise AccountabilityError(f"malformed timestamp: {str(s)[:64]!r}") from exc


def _mb64(b: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _unmb64(s: str) -> bytes:
    """Strict multibase-'u' base64url decode: only the url-safe alphabet, canonical form."""
    if not isinstance(s, str) or not s.startswith("u"):
        raise AccountabilityError("expected multibase 'u' prefix")
    payload = s[1:]
    if "+" in payload or "/" in payload or "=" in payload:
        raise AccountabilityError("malformed base64url")
    try:
        raw = base64.b64decode(
            payload.replace("-", "+").replace("_", "/") + "=" * (-len(payload) % 4),
            validate=True,
        )
    except (binascii.Error, ValueError) as exc:
        raise AccountabilityError("malformed base64url") from exc
    if _mb64(raw) != s:
        raise AccountabilityError("non-canonical base64url")
    return raw


def _obj(x: Any) -> Optional[Dict[str, Any]]:
    return x if isinstance(x, dict) else None


def commitment_digest(claim: Dict[str, Any], salt: Optional[bytes] = None) -> bytes:
    """
    The binding digest for a claim: SHA-256 over the JCS-canonical claim, with an
    optional salt appended. The same canonicalization the rest of the SDK uses, so
    the digest is reproducible across languages. The canonical claim is one JSON
    object, which says where it ends, so the claim and the salt stay apart.

    Raises:
        AccountabilityError: ``claim`` is not a JSON object.
        TypeError / ValueError: it has no canonical JSON form, or holds a whole
            number outside the 64-bit range (write such an amount as text).
    """
    if not isinstance(claim, dict):
        raise AccountabilityError("claim must be a JSON object")
    canonical = exact_canonical_text(claim).encode("utf-8")
    return hashlib.sha256(canonical + (salt or b"")).digest()


def _digest_of(claim: Any, salt: Optional[bytes]) -> Optional[str]:
    """:func:`commitment_digest` of a claim read from a record, as its text;
    None when the claim has none."""
    try:
        return _mb64(commitment_digest(claim, salt))
    except (AccountabilityError, TypeError, ValueError, RecursionError):
        return None


def _proof_problem(
    credential: Dict[str, Any], key: Any, mldsa_public_key: Any, require_post_quantum: bool
) -> Optional[str]:
    """Why the credential is not one its ``issuer`` signed with ``key``, or
    None when it is."""
    problem = proof_problem(
        credential,
        issuer_of(credential),
        key,
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )
    return None if problem is None else _issuer_reason(problem)


def _issuer_reason(problem: str) -> str:
    """A reason of :mod:`vouch.accountability._owner` as this module names it."""
    return "proof_not_by_issuer" if problem == "not_by_party" else problem


# ---------------------------------------------------------------------------
# Commitment: a verdict signed before the outcome is known
# ---------------------------------------------------------------------------


PRECEDENCE_PRE_OUTCOME = "pre-outcome-ordering"
PRECEDENCE_EXISTENCE = "existence-only"
_PRECEDENCE_VALUES = (PRECEDENCE_PRE_OUTCOME, PRECEDENCE_EXISTENCE)


def timestamp_anchor(
    method: str,
    reference: str,
    recompute_cmd: Optional[str] = None,
    establishes: str = PRECEDENCE_EXISTENCE,
) -> Dict[str, Any]:
    """
    Build a third-party timestamp anchor for a commitment.

    `method` names the external timestamping service (for example
    ``opentimestamps``, ``rfc3161-tsa``, ``transparency-log``, or an on-chain
    method), `reference` is the proof or locator at that service, and
    `recompute_cmd` is the literal command a verifier runs to check it.

    `establishes` states what the stamp proves. An anchor proves the commitment
    existed by the stamped time; it does not by itself prove that time is before
    the outcome. ``existence-only`` (the default) asserts only existence by the
    stamped time; ``pre-outcome-ordering`` asserts the stamp was a forward
    commitment made before the outcome. A consumer concludes commit-before-outcome
    only when an anchor is ``pre-outcome-ordering`` and it independently confirms,
    via ``recomputeCmd``, that the stamped time precedes the settlement time.
    """
    if not method or not reference:
        raise AccountabilityError("an anchor needs a method and a reference")
    if establishes not in _PRECEDENCE_VALUES:
        raise AccountabilityError("establishes must be 'pre-outcome-ordering' or 'existence-only'")
    entry: Dict[str, Any] = {"method": method, "reference": reference, "establishes": establishes}
    if recompute_cmd is not None:
        entry["recomputeCmd"] = recompute_cmd
    return entry


def _normalize_anchor(anchor: Any) -> Optional[list]:
    if anchor is None:
        return None
    items = anchor if isinstance(anchor, list) else [anchor]
    out = []
    for a in items:
        if not isinstance(a, dict) or not a.get("method") or not a.get("reference"):
            raise AccountabilityError("each anchor needs a method and a reference")
        entry = dict(a)
        entry.setdefault("establishes", PRECEDENCE_EXISTENCE)
        if entry["establishes"] not in _PRECEDENCE_VALUES:
            raise AccountabilityError(
                "anchor establishes must be 'pre-outcome-ordering' or 'existence-only'"
            )
        out.append(entry)
    return out


def claims_precedence(commitment: Dict[str, Any]) -> bool:
    """
    Whether a commitment carries an anchor that claims pre-outcome ordering.

    True only signals the claim; a consumer still confirms, out of band via the
    anchor's ``recomputeCmd``, that the stamped time precedes the settlement time
    before concluding the commitment was made before the outcome.
    """
    subject = _obj(_obj(commitment) and commitment.get("credentialSubject")) or {}
    block = _obj(subject.get("commitment")) or {}
    anchors = block.get("anchor")
    if not isinstance(anchors, list):
        return False
    return any(
        isinstance(a, dict) and a.get("establishes") == PRECEDENCE_PRE_OUTCOME for a in anchors
    )


def commit_outcome(
    signer: Any,
    *,
    claim: Dict[str, Any],
    settlement: Dict[str, Any],
    subject: Optional[str] = None,
    claim_type: str = "prediction",
    private: bool = False,
    salt: Optional[bytes] = None,
    anchor: Any = None,
    valid_from: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Issue an OutcomeCommitmentCredential: a claim committed and signed before its
    outcome is known.

    The credential subject carries a `commitment` block (algorithm + salted
    SHA-256 digest of the claim) and a vendor-neutral `settlement` descriptor that
    says how the truth will be determined and where it will be recorded. When
    `private` is set, the cleartext claim is withheld and only the digest is
    published, so the verdict cannot be read or front-run before settlement; the
    returned secret carries the salt and claim needed to settle later.

    Args:
        signer: A Vouch ``Signer`` (the committer).
        claim: The verdict, prediction, or recommendation as a JSON object.
        settlement: Descriptor of how the outcome is resolved. Must include
            ``method`` and ``resolutionCriteria``; ``locator`` and ``resolveBy``
            are recommended.
        subject: DID whose claim is being judged. Defaults to the committer's DID
            (a self-commitment).
        claim_type: Free-form label for the claim (``prediction``, ``verdict``,
            ``recommendation``, ...).
        private: If True, withhold the cleartext claim and publish only the digest.
        salt: Optional explicit salt. A random 32-byte salt is generated when the
            commitment is private and no salt is supplied.
        anchor: Optional third-party timestamp anchor (one entry or a list of
            tiers), each ``{"method", "reference", "recomputeCmd"?}``. Built with
            :func:`timestamp_anchor`. It makes the pre-outcome timing checkable
            without trusting the committer's own clock; absent it, the timing is
            self-asserted by the signed ``validFrom``.
        valid_from: Commitment time (defaults to now, UTC).
        credential_id: Optional credential id (defaults to a ``urn:uuid``).
        post_quantum: False signs with the Ed25519 key alone.

    Returns:
        ``(credential, secret)`` where ``secret`` is ``{"claim": ..., "salt": ...}``
        and must be retained to settle the commitment later (mandatory when
        private; the salt is multibase-encoded or None).

    Example:
      ```python
      from vouch import Signer, commit_outcome, generate_identity, verify_commitment

      keys = generate_identity(domain="forecaster.example.com")
      signer = Signer.from_keypair(keys)
      commitment, secret = commit_outcome(
          signer,
          claim={"asset": "XYZ", "direction": "up"},
          settlement={"method": "market-settlement", "locator": "https://example.com/markets/42",
                      "resolutionCriteria": "price at expiry", "resolveBy": "2026-07-01T00:00:00Z"},
      )
      ok, subject = verify_commitment(commitment, signer)  # the signer holds both of its public keys
      print(ok)  # True
      ```
    """
    if not isinstance(claim, dict):
        raise AccountabilityError("claim must be a JSON object")
    if not isinstance(settlement, dict):
        raise AccountabilityError("settlement must be a JSON object")
    for required in ("method", "resolutionCriteria"):
        if not settlement.get(required):
            raise AccountabilityError(f"settlement.{required} is required")

    if salt is not None and not private:
        raise AccountabilityError(
            "a salted commitment must be private: a public claim could not be checked against a salted digest"
        )
    if salt is None and private:
        salt = secrets.token_bytes(32)
    # A new commitment refuses a float whose JSON text reads back as another
    # whole number, as a signed document does: write it as an int or as text.
    check_whole_numbers(claim, floats=True)
    digest = commitment_digest(claim, salt)
    normalized_anchor = _normalize_anchor(anchor)

    issuer = signer.get_did()
    issued = timefmt.resolve_now(valid_from, "valid_from")

    commitment_block: Dict[str, Any] = {
        "algorithm": COMMITMENT_ALGORITHM,
        "digest": _mb64(digest),
        "salted": salt is not None,
    }
    if normalized_anchor is not None:
        commitment_block["anchor"] = normalized_anchor

    subject_block: Dict[str, Any] = {
        "id": subject or issuer,
        "claimType": claim_type,
        "commitment": commitment_block,
        "settlement": dict(settlement),
    }
    if not private:
        subject_block["claim"] = claim

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", OUTCOME_COMMITMENT_TYPE],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": issuer,
        "validFrom": _iso(issued),
        "credentialSubject": subject_block,
    }
    credential = sign_record(
        signer, credential, post_quantum=post_quantum, error=AccountabilityError
    )

    secret = {"claim": claim, "salt": _mb64(salt) if salt is not None else None}
    return credential, secret


def verify_commitment_reasons(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]], List[str]]":
    """Like :func:`verify_commitment`, plus a list of reasons when it fails.

    Never raises on malformed signed input. A credential nested deeper than
    ``vouch._limits.MAX_NESTING`` is refused with ``nesting_too_deep``, and one
    whose proof does not name a key of its ``issuer`` with
    ``proof_not_by_issuer``. One with the Ed25519 proof alone is
    ``post_quantum_required`` when both are asked for, and one with both proofs
    and no ``mldsa_public_key`` to check the second is ``mldsa_key_missing``.
    """
    from vouch.verifier import _coerce_ed25519_public_key

    problem = _kind_problem(credential)
    if problem is not None:
        return False, None, [problem]
    key, mldsa = signer_keys(public_key, mldsa_public_key, issuer_of(credential))
    resolved = _coerce_ed25519_public_key(key) if key is not None else None
    if resolved is None:
        return False, None, ["public_key_unusable"]
    problem = _proof_problem(credential, resolved, mldsa, require_post_quantum)
    if problem is not None:
        return False, None, [problem]
    return _commitment_subject(credential)


def _kind_problem(credential: Any) -> Optional[str]:
    """Why this is no commitment that can be checked, or None."""
    from vouch._limits import too_deep

    if not isinstance(credential, dict):
        return "not_a_commitment"
    if too_deep(credential):
        return "nesting_too_deep"
    return None if OUTCOME_COMMITMENT_TYPE in _type_list(credential) else "not_a_commitment"


# Everything else holds, but the committer is not a did:key and no
# committer_public_key was given, so nothing checked the commitment's
# signature. Pass the committer's key.
REASON_COMMITTER_KEY_REQUIRED = "committer_public_key_required"


def _commitment_without_key(
    credential: Any, mldsa_public_key: Any, require_post_quantum: bool
) -> "Tuple[bool, Optional[Dict[str, Any]], List[str]]":
    """:func:`verify_commitment_reasons` when the caller gives no key for the
    committer: a did:key committer's proof is checked with the key its DID
    holds. For any other committer the signature cannot be checked, so the
    answer is never ok: :data:`REASON_COMMITTER_KEY_REQUIRED` once the rest of
    the commitment holds."""
    problem = _kind_problem(credential)
    if problem is not None:
        return False, None, [problem]
    problem = unkeyed_problem(
        credential,
        issuer_of(credential),
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )
    if problem == KEY_REQUIRED:
        ok, _, why = _commitment_subject(credential)
        return False, None, why if not ok else [REASON_COMMITTER_KEY_REQUIRED]
    if problem is not None:
        return False, None, [_issuer_reason(problem)]
    return _commitment_subject(credential)


def _commitment_subject(
    credential: Dict[str, Any],
) -> "Tuple[bool, Optional[Dict[str, Any]], List[str]]":
    """The checks on a commitment's content, once its proof is settled."""
    subject = _obj(credential.get("credentialSubject"))
    if subject is None:
        return False, None, ["subject_malformed"]
    commitment = _obj(subject.get("commitment"))
    if (
        commitment is None
        or not isinstance(commitment.get("digest"), str)
        or not commitment["digest"]
    ):
        return False, None, ["commitment_digest_missing"]

    claim = subject.get("claim")
    if claim is not None:
        # A public claim must be the one the digest commits to. A salted digest
        # cannot be checked against a public claim, so that combination is refused.
        if commitment.get("salted"):
            return False, None, ["public_claim_with_salted_commitment"]
        recomputed = _digest_of(claim, None)
        if recomputed is None:
            return False, None, ["claim_malformed"]
        if recomputed != commitment.get("digest"):
            return False, None, ["claim_digest_mismatch"]

    return True, subject, []


def verify_commitment(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an OutcomeCommitmentCredential's Data Integrity proof and structure.

    When the cleartext claim is present, the published digest is recomputed and
    checked against it; a public claim next to a salted digest is refused, since
    it cannot be checked. The proof must name a key of the credential's
    ``issuer``, and ``public_key`` is that issuer's key as you know it. With
    ``mldsa_public_key``, the issuer's ML-DSA key (raw bytes or a "u"
    Multikey), the commitment must carry both proofs.
    ``public_key`` may also be the issuer's own identity, which holds both keys.
    ``require_post_quantum=False`` checks the Ed25519 proof alone, for a record
    made with an older version. Malformed input returns ``(False, None)``. Returns
    ``(ok, credentialSubject)``; use :func:`verify_commitment_reasons` for the
    reasons.

    Example:
      ```python
      from vouch import Signer, commit_outcome, generate_identity, verify_commitment

      keys = generate_identity(domain="forecaster.example.com")
      signer = Signer.from_keypair(keys)
      commitment, secret = commit_outcome(
          signer,
          claim={"asset": "XYZ", "direction": "up"},
          settlement={"method": "market-settlement", "locator": "https://example.com/markets/42",
                      "resolutionCriteria": "price at expiry", "resolveBy": "2026-07-01T00:00:00Z"},
      )
      ok, subject = verify_commitment(commitment, signer)  # the signer holds both of its public keys
      print(ok)  # True
      ```
    """
    ok, subject, _ = verify_commitment_reasons(
        credential,
        public_key,
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )
    return ok, subject


# ---------------------------------------------------------------------------
# Attestation: bind the observed outcome back to the commitment
# ---------------------------------------------------------------------------


def attest_outcome(
    signer: Any,
    *,
    commitment: Dict[str, Any],
    outcome: Dict[str, Any],
    secret: Optional[Dict[str, Any]] = None,
    claim: Optional[Dict[str, Any]] = None,
    salt: Optional[bytes] = None,
    matches: Optional[bool] = None,
    settlement_venue: Optional[str] = None,
    settlement_ref: Optional[str] = None,
    valid_from: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue an OutcomeAttestationCredential settling a prior commitment.

    The attestation reveals the claim and salt (so any verifier recomputes the
    committed digest), records the observed `outcome`, and is signed by the settler
    (who may differ from the committer). The revealed claim is checked against the
    committed digest before signing, so a settler cannot attach a reveal that does
    not match the commitment. The commitment's own proof is the settler's to check
    first, with :func:`verify_commitment` and the committer's key.

    Args:
        signer: A Vouch ``Signer`` (the settler).
        commitment: The OutcomeCommitmentCredential being settled.
        outcome: The observed result as a JSON object (e.g.
            ``{"result": ..., "evidence": ..., "observedAt": ...}``).
        secret: The ``{"claim", "salt"}`` returned by :func:`commit_outcome`.
            Required when the commitment was private.
        claim: The revealed claim, if not supplied via ``secret`` or already
            public in the commitment.
        salt: The raw salt bytes, if not supplied via ``secret``.
        matches: Optional explicit verdict on whether the claim proved correct;
            recorded as ``outcome.matchesCommitment``.
        settlement_venue: Optional name of the venue where the outcome is recorded
            and the issuer cannot edit it (a chain, a notary, a public feed).
        settlement_ref: Optional locator of the settlement at that venue.
        valid_from: Settlement time (defaults to now, UTC).
        credential_id: Optional credential id (defaults to a ``urn:uuid``).
        post_quantum: False signs with the Ed25519 key alone.

    Returns:
        The signed OutcomeAttestationCredential.

    Example:
      ```python
      from vouch import Signer, attest_outcome, commit_outcome, generate_identity, verify_attestation

      keys = generate_identity(domain="forecaster.example.com")
      signer = Signer.from_keypair(keys)
      commitment, secret = commit_outcome(
          signer,
          claim={"asset": "XYZ", "direction": "up"},
          settlement={"method": "market-settlement", "locator": "https://example.com/markets/42",
                      "resolutionCriteria": "price at expiry", "resolveBy": "2026-07-01T00:00:00Z"},
      )
      attestation = attest_outcome(signer, commitment=commitment, outcome={"result": "up"}, secret=secret)
      ok, subject = verify_attestation(
          attestation, signer,  # the signer holds both of its public keys
          commitment=commitment, committer_public_key=signer,
      )
      print(ok)  # True
      ```
    """
    if not isinstance(outcome, dict):
        raise AccountabilityError("outcome must be a JSON object")

    csubject = commitment.get("credentialSubject") or {}
    ccommit = csubject.get("commitment") or {}
    committed_digest = ccommit.get("digest")
    if not committed_digest:
        raise AccountabilityError("commitment carries no digest")

    revealed_claim = claim
    if revealed_claim is None and secret is not None:
        revealed_claim = secret.get("claim")
    if revealed_claim is None:
        revealed_claim = csubject.get("claim")
    if revealed_claim is None:
        raise AccountabilityError("the revealed claim is required to settle a commitment")

    revealed_salt = salt
    if revealed_salt is None and secret is not None and secret.get("salt"):
        revealed_salt = _unmb64(secret["salt"])
    if revealed_salt is None and ccommit.get("salted"):
        raise AccountabilityError("the salt is required to settle a salted commitment")

    if _mb64(commitment_digest(revealed_claim, revealed_salt)) != committed_digest:
        raise AccountabilityError("revealed claim does not match the commitment digest")

    settled = timefmt.resolve_now(valid_from, "valid_from")

    reveal: Dict[str, Any] = {"claim": revealed_claim}
    if revealed_salt is not None:
        reveal["salt"] = _mb64(revealed_salt)

    outcome_block = dict(outcome)
    if matches is not None:
        outcome_block["matchesCommitment"] = matches

    subject_block: Dict[str, Any] = {
        "id": csubject.get("id", commitment.get("issuer")),
        "commitment": {
            "credentialId": commitment.get("id"),
            "issuer": commitment.get("issuer"),
            "digest": committed_digest,
            "committedAt": commitment.get("validFrom"),
        },
        "reveal": reveal,
        "outcome": outcome_block,
    }
    if settlement_venue is not None or settlement_ref is not None:
        settlement: Dict[str, Any] = {}
        if settlement_venue is not None:
            settlement["venue"] = settlement_venue
        if settlement_ref is not None:
            settlement["reference"] = settlement_ref
        subject_block["settlement"] = settlement

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", OUTCOME_ATTESTATION_TYPE],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": signer.get_did(),
        "validFrom": _iso(settled),
        "credentialSubject": subject_block,
    }
    return sign_record(signer, credential, post_quantum=post_quantum, error=AccountabilityError)


def verify_attestation_reasons(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    commitment: Optional[Dict[str, Any]] = None,
    committer_public_key: Any = None,
    mldsa_public_key: Any = None,
    committer_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]], List[str]]":
    """Like :func:`verify_attestation`, plus a list of reasons when it fails.

    Never raises on malformed signed input. An attestation or commitment nested
    deeper than ``vouch._limits.MAX_NESTING`` is refused with
    ``nesting_too_deep`` before anything canonicalizes it.
    """
    from vouch._limits import too_deep
    from vouch.verifier import _coerce_ed25519_public_key

    if not isinstance(attestation, dict):
        return False, None, ["not_an_attestation"]
    if too_deep(attestation) or (commitment is not None and too_deep(commitment)):
        return False, None, ["nesting_too_deep"]
    if OUTCOME_ATTESTATION_TYPE not in _type_list(attestation):
        return False, None, ["not_an_attestation"]

    key, mldsa = signer_keys(public_key, mldsa_public_key, issuer_of(attestation))
    resolved = _coerce_ed25519_public_key(key) if key is not None else None
    if resolved is None:
        return False, None, ["public_key_unusable"]
    problem = _proof_problem(attestation, resolved, mldsa, require_post_quantum)
    if problem is not None:
        return False, None, [problem]

    subject = _obj(attestation.get("credentialSubject"))
    if subject is None:
        return False, None, ["subject_malformed"]
    reveal = _obj(subject.get("reveal"))
    cited = _obj(subject.get("commitment"))
    if reveal is None or cited is None:
        return False, None, ["reveal_or_commitment_missing"]
    cited_digest = cited.get("digest")
    claim = reveal.get("claim")
    if claim is None or not isinstance(cited_digest, str) or not cited_digest:
        return False, None, ["reveal_or_commitment_missing"]

    try:
        raw_salt = reveal.get("salt")
        salt: Optional[bytes] = None
        if raw_salt is not None:
            salt = _unmb64(raw_salt)
            if not salt:
                return False, None, ["salt_empty"]
    except AccountabilityError:
        return False, None, ["reveal_malformed"]
    recomputed = _digest_of(claim, salt)
    if recomputed is None:
        return False, None, ["reveal_malformed"]
    if recomputed != cited_digest:
        return False, None, ["reveal_digest_mismatch"]

    if commitment is not None:
        if not isinstance(commitment, dict):
            return False, None, ["commitment_malformed"]
        unchecked = False
        if committer_public_key is not None:
            ok, _, why = verify_commitment_reasons(
                commitment,
                committer_public_key,
                mldsa_public_key=committer_mldsa_public_key,
                require_post_quantum=require_post_quantum,
            )
        else:
            ok, _, why = _commitment_without_key(
                commitment, committer_mldsa_public_key, require_post_quantum
            )
            unchecked = why == [REASON_COMMITTER_KEY_REQUIRED]
        if not ok and not unchecked:
            return False, None, [f"commitment_invalid:{w}" for w in why]
        csubject = _obj(commitment.get("credentialSubject"))
        ccommit = _obj(csubject.get("commitment")) if csubject is not None else None
        if csubject is None or ccommit is None:
            return False, None, ["commitment_malformed"]
        reasons: List[str] = []
        if ccommit.get("digest") != cited_digest:
            reasons.append("digest_mismatch")
        if csubject.get("id") != subject.get("id"):
            reasons.append("subject_mismatch")
        if cited.get("credentialId") != commitment.get("id"):
            reasons.append("credential_id_mismatch")
        if cited.get("issuer") != commitment.get("issuer"):
            reasons.append("committer_mismatch")
        if cited.get("committedAt") != commitment.get("validFrom"):
            reasons.append("committed_at_mismatch")
        # The claim the commitment shows publicly must be the claim revealed.
        if csubject.get("claim") is not None and csubject.get("claim") != claim:
            reasons.append("revealed_claim_differs_from_public_claim")
        try:
            if _parse_iso(attestation.get("validFrom")) < _parse_iso(commitment.get("validFrom")):
                reasons.append("settled_before_committed")
        except AccountabilityError:
            reasons.append("time_malformed")
        if reasons:
            return False, None, reasons
        if unchecked:
            return False, None, [REASON_COMMITTER_KEY_REQUIRED]

    return True, subject, []


def verify_attestation(
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    commitment: Optional[Dict[str, Any]] = None,
    committer_public_key: Any = None,
    mldsa_public_key: Any = None,
    committer_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify an OutcomeAttestationCredential.

    Always checks the settler's Data Integrity proof and that the revealed claim
    (with salt, decoded strictly) recomputes to the digest the attestation
    cites. When the original `commitment` is supplied, additionally checks that
    the two digests agree, that the subject is the same, that the cited
    credential id, issuer and commit time are the supplied commitment's, that a
    publicly shown claim equals the revealed one, and that settlement did not
    precede the commitment. The commitment must carry a proof by its own issuer.
    Always pass `committer_public_key`, the committer's key as you know it: the
    commitment's proof is then verified with it. Without it, the proof of a
    did:key committer is checked with the key its DID holds. For any other
    committer nothing here can check the proof, so the answer is not ok, with
    the reason ``committer_public_key_required`` once everything else holds.
    With ``mldsa_public_key`` the attestation must carry both proofs, and with
    ``committer_mldsa_public_key`` so must the commitment.
    ``require_post_quantum`` is that of :func:`verify_commitment`.
    Malformed signed input returns ``(False, None)`` and never raises. Returns
    ``(ok, credentialSubject)``; use :func:`verify_attestation_reasons` to get
    the reasons.

    Example:
      ```python
      from vouch import Signer, attest_outcome, commit_outcome, generate_identity, verify_attestation

      keys = generate_identity(domain="forecaster.example.com")
      signer = Signer.from_keypair(keys)
      commitment, secret = commit_outcome(
          signer,
          claim={"asset": "XYZ", "direction": "up"},
          settlement={"method": "market-settlement", "locator": "https://example.com/markets/42",
                      "resolutionCriteria": "price at expiry", "resolveBy": "2026-07-01T00:00:00Z"},
      )
      attestation = attest_outcome(signer, commitment=commitment, outcome={"result": "up"}, secret=secret)
      ok, subject = verify_attestation(
          attestation, signer,  # the signer holds both of its public keys
          commitment=commitment, committer_public_key=signer,
      )
      print(ok)  # True
      ```
    """
    ok, subject, _ = verify_attestation_reasons(
        attestation,
        public_key,
        commitment=commitment,
        committer_public_key=committer_public_key,
        mldsa_public_key=mldsa_public_key,
        committer_mldsa_public_key=committer_mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )
    return ok, subject


# ---------------------------------------------------------------------------
# Accountability pointer: reference a track record from another credential
# ---------------------------------------------------------------------------


def accountability_pointer(
    *,
    ledger: str,
    record: Optional[str] = None,
    subject: Optional[str] = None,
    digest: Optional[str] = None,
    verifier_key: Optional[str] = None,
    record_pointer: Optional[str] = None,
    verify_endpoint: Optional[str] = None,
    reputation_model: Optional[str] = None,
    publishes_losses: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Build a vendor-neutral ``AccountabilityRecord`` pointer that another credential
    can embed in its subject to reference an agent's settled track record.

    Args:
        ledger: Where the record lives (transport-agnostic locator).
        record: Optional anchor or id of the specific record within the ledger.
        subject: Optional DID the record is about.
        digest: Optional commitment digest the pointer references.
        verifier_key: Optional published key every entry is signed against, so a
            consumer verifies against it rather than trusting the presenter.
        record_pointer: Optional resolvable feed plus per-entry path.
        verify_endpoint: Optional free, no-auth recompute endpoint, a convenience
            on top of self-recompute, not a trust root.
        reputation_model: Optional ``recomputable`` (a consumer derives standing
            from public inputs) or ``asserted-score`` (a stored number to trust).
        publishes_losses: Optional flag asserting the feed publishes losses, not
            only wins.
    """
    if not ledger:
        raise AccountabilityError("ledger is required")
    if reputation_model is not None and reputation_model not in (
        "recomputable",
        "asserted-score",
    ):
        raise AccountabilityError("reputationModel must be 'recomputable' or 'asserted-score'")
    pointer: Dict[str, Any] = {"type": ACCOUNTABILITY_RECORD_TYPE, "ledger": ledger}
    if record is not None:
        pointer["record"] = record
    if subject is not None:
        pointer["subject"] = subject
    if digest is not None:
        pointer["digest"] = digest
    if verifier_key is not None:
        pointer["verifierKey"] = verifier_key
    if record_pointer is not None:
        pointer["recordPointer"] = record_pointer
    if verify_endpoint is not None:
        pointer["verifyEndpoint"] = verify_endpoint
    if reputation_model is not None:
        pointer["reputationModel"] = reputation_model
    if publishes_losses is not None:
        pointer["publishesLosses"] = bool(publishes_losses)
    return pointer


__all__ = [
    "OUTCOME_COMMITMENT_TYPE",
    "OUTCOME_ATTESTATION_TYPE",
    "ACCOUNTABILITY_RECORD_TYPE",
    "COMMITMENT_ALGORITHM",
    "PRECEDENCE_PRE_OUTCOME",
    "PRECEDENCE_EXISTENCE",
    "AccountabilityError",
    "commitment_digest",
    "timestamp_anchor",
    "claims_precedence",
    "commit_outcome",
    "verify_commitment",
    "verify_commitment_reasons",
    "attest_outcome",
    "verify_attestation",
    "verify_attestation_reasons",
    "accountability_pointer",
]
