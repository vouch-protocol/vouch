"""
Vouch Protocol Verifier.

Verifies W3C Verifiable Credentials with Data Integrity proofs
(eddsa-jcs-2022, and the post-quantum proof set) via
``Verifier.verify(credential, ...)`` and ``Verifier.check_vouch_credential``
(see Specification §8).

A verdict of "valid" always means a signature was checked. When no key is
handed over, the verifier finds the issuer's key itself: a ``did:key`` carries
it in the identifier, and a ``did:web`` or ``did:webvh`` issuer's key is read
from its DID document (for did:webvh, the latest state of its verified log),
where it must be listed for assertions. When the key cannot be
found, the answer is "not valid" ("no key to check the signature with").
Checking only the structure and dates of a credential is a separate, plainly
named call: :meth:`Verifier.check_structure_only`.

The order of the checks, the same on every path:

  1. the credential's shape: contexts, types, issuer, vouchVersion, intent
     and its resource (a non-empty string), the validity window, and every proof's type,
     cryptosuite, purpose and verificationMethod;
  2. for a delegation chain, the encoded-size guard (1 MiB), the trusted
     starting points (trusted roots), and that every grant is bound to the
     grant before it, before any signature is checked;
  3. the delegation chain's grants, from the trusted root down: each DID in
     the chain is resolved only after the grant that names it has verified;
  4. the issuer's keys, then the proof (or both proofs of a proof set);
  5. the credential's status (credentialStatus), on by default;
  6. replay, when a replay store is given.
"""

import json
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)
from jwcrypto import jwk

from vouch.crypto import data_integrity, multikey
from vouch.did import web as did_web, webvh as did_webvh
from vouch import timefmt

# REASON_PARENT_MISMATCH ("delegation_parent_mismatch") is re-exported here
# with the other refusal reasons.
from vouch.delegation.grants import (  # noqa: F401
    PARENT_GRANT_DIGEST,
    REASON_PARENT_MISMATCH,
    binding_fields_problem,
    chain_binding_problem,
)


logger = logging.getLogger(__name__)


#: Every vouchVersion this codebase has issued.
SUPPORTED_VOUCH_VERSIONS = ("1.0",)
#: The Verifiable Credentials 2.0 context, which comes first in @context.
VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
#: The types every Vouch Credential carries.
REQUIRED_TYPES = ("VerifiableCredential", "VouchCredential")
#: Largest encoded delegation chain (compact JSON, UTF-8) a verifier looks at.
MAX_CHAIN_BYTES = 1024 * 1024

#: The most time one verification spends fetching DID documents, in seconds.
DEFAULT_FETCH_BUDGET_SECONDS = 20.0
#: The most time one DID document fetch may take, in seconds.
DEFAULT_FETCH_TIMEOUT_SECONDS = 10.0
#: With replay protection on, credentials valid this long or less (12 hours)
#: are single use. A longer-lived credential (a badge, an auditor certificate,
#: a contributor credential) is meant to be shown many times, so it is neither
#: refused nor remembered, and the store never keeps anything longer than this.
DEFAULT_MAX_REPLAY_WINDOW_SECONDS = 12 * 60 * 60

#: The refusal when the issuer's key cannot be established.
REASON_NO_KEY = "no key to check the signature with"
#: The refusal when a chained credential arrives and no trusted roots are known.
#: A refusal names the chain's starting point in place of "<root DID>" (see
#: untrusted_root_reason).
REASON_UNTRUSTED_START = "the chain's starting point is not trusted: run `vouch trust <root DID>`"
#: The refusal when the chain starts somewhere the trusted roots do not name.
REASON_START_NOT_LISTED = (
    "the chain's starting point is not trusted: run `vouch trust <root DID>` "
    "(it is not one of the trusted roots)"
)
REASON_BUDGET = "verifier_budget_exceeded"
#: The refusal when trusted roots are named and a credential without a
#: delegation chain comes from an issuer that is not one of them.
REASON_CHAIN_REQUIRED = "delegation_chain_required"

_ROOT_PLACEHOLDER = "<root DID>"
# A DID shown as it is in a refusal: plain characters only, and not too long.
_SHOWABLE_DID = re.compile(r"did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}")


def untrusted_root_reason(root: Optional[str], *, roots_given: bool) -> str:
    """The refusal for a delegation chain whose starting point is not trusted.

    It names the chain's starting point (the first grant's issuer) in the
    ``vouch trust`` command that trusts it, when that is a DID made of plain
    characters; otherwise it says ``<root DID>``.

    Args:
      root: The issuer of the chain's first link, as the credential states it.
      roots_given: True when trusted roots were known but did not name it.
    """
    template = REASON_START_NOT_LISTED if roots_given else REASON_UNTRUSTED_START
    if isinstance(root, str) and _SHOWABLE_DID.fullmatch(root):
        return template.replace(_ROOT_PLACEHOLDER, root)
    return template


def _chain_root(chain: List[Any]) -> Optional[str]:
    """The issuer the chain's first link names, when it names one."""
    first = chain[0] if chain else None
    root = first.get("issuer") if isinstance(first, dict) else None
    return root if isinstance(root, str) else None


_EDDSA = data_integrity.CRYPTOSUITE_ID
_MLDSA = ("mldsa44-jcs-2024", "mldsa44-jcs-2026")
# The earlier composite proof (hybrid-eddsa-mldsa44-jcs-2026) is not a
# supported cryptosuite: the post-quantum profile is the proof set of two
# separate proofs only.
_PROOF_TYPE = data_integrity.PROOF_TYPE
_ASSERTION = "assertionMethod"
# Errors a hostile credential can raise while it is being read; each one is a
# refusal, never an exception for the caller.
_CONTENT_ERRORS = (
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    RecursionError,
    OverflowError,
    InvalidSignature,
)


class MissingMLDSA44KeyError(ValueError):
    """A credential carries a post-quantum proof (a proof set of eddsa-jcs-2022
    plus mldsa44-jcs-2024) but no ML-DSA-44
    public key was available to check the post-quantum half. Pass
    `mldsa44_public_key=`, or publish the key in the issuer's DID document. A
    did:key identifier encodes only the Ed25519 key."""


class VerifyOutcome(tuple):
    """The answer of a verification: unpacks as ``(is_valid, passport)``.

    It also carries ``reason``: None when valid, otherwise a short, fixed
    explanation of the first check that failed (it never holds fetched data).
    """

    reason: Optional[str]

    def __new__(
        cls, valid: bool, passport: Optional["CredentialPassport"], reason: Optional[str] = None
    ) -> "VerifyOutcome":
        outcome = tuple.__new__(cls, (bool(valid), passport))
        outcome.reason = reason
        return outcome

    @property
    def valid(self) -> bool:
        return self[0]

    @property
    def passport(self) -> Optional["CredentialPassport"]:
        return self[1]


def _refuse(reason: str) -> VerifyOutcome:
    logger.debug("Credential refused: %s", reason)
    return VerifyOutcome(False, None, reason)


@dataclass
class DelegationLink:
    """
    Represents a single link in a delegation chain.

    Attributes:
      iss: Issuer - who delegated authority
      sub: Subject - who received the delegation
      intent: The intent/action that was authorized
      iat: When the delegation was made
      signature: Cryptographic signature of this delegation
    """

    iss: str
    sub: str
    intent: str
    iat: int
    signature: str


@dataclass
class Passport:
    """
    Represents a verified Vouch identity claim.

    Attributes:
      sub: Subject (the agent's DID)
      iss: Issuer (who signed the token)
      iat: Issued-at timestamp
      exp: Expiration timestamp
      jti: JWT ID (unique nonce)
      payload: The signed intent/action data
      raw_claims: Full decoded JWT claims
      reputation_score: Agent's reputation score (0-100) if included in token
      delegation_chain: List of delegation links from root to current agent
    """

    sub: str
    iss: str
    iat: int
    exp: int
    jti: str
    payload: Dict[str, Any]
    raw_claims: Dict[str, Any]
    reputation_score: Optional[int] = None
    delegation_chain: List[DelegationLink] = field(default_factory=list)


class VerificationError(Exception):
    """Raised when token verification fails."""

    pass


@dataclass
class CredentialDelegationLink:
    """
    A single link in a VC delegation chain (Specification §9.2).

    In a verified passport, and in `vouch.Credential.delegation_chain`, every
    field comes from the signed grant the link embeds: who granted (its
    issuer), to whom (its delegatee), what it allows (its intent) and for how
    long (its window). Nothing is taken from the link's own fields, which only
    the outer credential's signature covers.
    """

    issuer: str
    subject: str
    intent: Dict[str, Any]
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    parent_proof_value: Optional[str] = None


@dataclass
class CredentialPassport:
    """
    Verified Verifiable Credential issued under Vouch Protocol v1.0.

    Returned by `Verifier.verify()` and
    `Verifier.check_vouch_credential()`. Parallel to the legacy `Passport`
    dataclass; new code should prefer this type.

    Attributes:
      sub: credentialSubject.id (the agent's DID)
      iss: issuer (DID that signed the credential)
      valid_from: ISO 8601 timestamp string
      valid_until: ISO 8601 timestamp string
      credential_id: The credential's `id` field (e.g. urn:uuid:...)
      intent: Intent payload (action, target, resource)
      reputation_score: Optional self-reported reputation in [0, 100]. The
        issuer says this about itself; treat it as a claim, not a fact.
      delegation_chain: Ordered list of delegation links from root to current,
        each built from the grant it embeds
      raw_credential: Full verified credential dict
      parent_grant_digest: The credential's ``parentGrantDigest`` when it has
        one, else None. A credential that carries one is a sub-grant: it
        verifies on its own (its signature and window), but whether it was
        made under a trusted chain is checked with its grant chain, by
        verifying a credential signed under it or the chain presented as a
        fleet chain (`vouch.identity.fleet.verify_delegated_chain`).
    """

    sub: str
    iss: str
    valid_from: str
    valid_until: str
    credential_id: str
    intent: Dict[str, Any]
    raw_credential: Dict[str, Any]
    reputation_score: Optional[int] = None
    delegation_chain: List[CredentialDelegationLink] = field(default_factory=list)
    parent_grant_digest: Optional[str] = None

    # Convenience accessors so callers can read what was authorized without
    # reaching into `intent` or `raw_credential` by hand.

    @property
    def action(self) -> Optional[str]:
        """The intent action that was signed, if present."""
        return (self.intent or {}).get("action")

    @property
    def target(self) -> Optional[str]:
        """The intent target that was signed, if present."""
        return (self.intent or {}).get("target")

    @property
    def resource(self) -> Optional[str]:
        """The intent resource that was signed, if present."""
        return (self.intent or {}).get("resource")

    @property
    def issuer(self) -> str:
        """The issuer DID. Alias for :attr:`iss`."""
        return self.iss

    @property
    def is_expired(self) -> bool:
        """True if the credential's validity window has passed.

        Independent of the clock skew applied during verification: this is a
        plain "is it past validUntil now" check for display and policy logic.
        """
        expires = _parse_iso8601(self.valid_until)
        if expires is None:
            return False
        return datetime.now(timezone.utc) > expires


# ---------------------------------------------------------------------------
# Where keys come from
# ---------------------------------------------------------------------------


def _has_did_document(did: str) -> bool:
    """True for the methods whose keys come from a fetched DID document:
    did:web and did:webvh. Each prefix keeps its trailing colon, so a
    did:webvh DID never takes the did:web path."""
    return did.startswith("did:web:") or did.startswith(did_webvh.PREFIX)


def _fetch_document(
    did: str,
    timeout: float,
    webvh_record: Optional[Any] = None,
    did_log_fetcher: Optional[Callable[[str], Any]] = None,
) -> did_web.DIDDocument:
    """The DID document of a did:web DID, or the latest state of a did:webvh
    DID's verified log (vouch.did.webvh; a deactivated DID has none). For
    did:webvh, ``webvh_record`` is the record of the highest version seen
    (None: none) and ``did_log_fetcher`` the caller's log fetcher (None: the
    built-in HTTPS fetch).

    Raises:
      Exception: the document could not be fetched or was refused.
    """
    if did.startswith(did_webvh.PREFIX):
        return did_webvh._resolve_for_verifier(
            did, timeout=timeout, record=webvh_record, fetch=did_log_fetcher
        ).document
    return did_web.resolve_did_web_sync(did, timeout=timeout)


def _webvh_record(choice: Any) -> Optional[Any]:
    """The did:webvh version record one verification uses: the process-wide
    ``vouch.did.webvh.DEFAULT_RECORD`` for None (or True), no record for
    False, else the caller's own (anything with ``get`` and ``put``).

    Raises:
      TypeError: ``choice`` is none of these.
    """
    if choice is None or choice is True:
        return did_webvh.DEFAULT_RECORD
    if choice is False:
        return None
    if not (callable(getattr(choice, "get", None)) and callable(getattr(choice, "put", None))):
        raise TypeError("did_webvh_record must have get and put methods, or be False")
    return choice


def _log_fetcher(fetcher: Any) -> Optional[Callable[[str], Any]]:
    """The caller's did:webvh log fetcher, or None.

    Raises:
      TypeError: ``fetcher`` is not callable.
    """
    if fetcher is not None and not callable(fetcher):
        raise TypeError("did_log_fetcher must be a function that takes a URL and returns bytes")
    return fetcher


@dataclass
class _Keys:
    """The keys found for one signer: the Ed25519 key for the proof the
    credential names, the ML-DSA-44 key when it is known, and whether the
    signer publishes a post-quantum key (so the post-quantum proof is
    required)."""

    ed25519: Optional[Ed25519PublicKey] = None
    mldsa44: Optional[bytes] = None
    publishes_mldsa44: bool = False


class _KeySource:
    """Finds a signer's keys for one verification: the caller's trusted keys,
    then the caller's resolver, then the DID itself (did:key offline, did:web
    through its DID document, did:webvh through the latest state of its
    verified log).

    For a did:key, every answer must be the key the DID itself encodes: a
    trusted key, a resolver's answer or an explicit key that is another key
    refuses, and so does a did:key that does not decode (D31).

    Fetching DID documents shares one time budget per verification: once it
    is spent, a DID that still needs fetching has no key.

    A did:webvh log is checked against ``webvh_record`` (the highest version
    seen per DID; None keeps no record) and fetched with ``did_log_fetcher``
    when one is given.
    """

    def __init__(
        self,
        *,
        trusted_keys: Optional[Mapping[str, Any]] = None,
        key_resolver: Optional[Callable[[str], Any]] = None,
        mldsa44_key_resolver: Optional[Callable[[str], Any]] = None,
        allow_did_resolution: bool = False,
        fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
        fetch_timeout: float = DEFAULT_FETCH_TIMEOUT_SECONDS,
        document_loader: Optional[Callable[[str, float], Any]] = None,
        webvh_record: Optional[Any] = None,
        did_log_fetcher: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self._trusted = dict(trusted_keys or {})
        self._resolver = key_resolver
        self._ml_resolver = mldsa44_key_resolver
        self._allow_resolution = allow_did_resolution
        self._documents: Dict[str, Optional[did_web.DIDDocument]] = {}
        self._deadline = time.monotonic() + max(0.0, float(fetch_budget_seconds))
        self._fetch_timeout = float(fetch_timeout)
        self._loader = document_loader
        self._webvh_record = webvh_record
        self._did_log_fetcher = did_log_fetcher

    def remaining(self) -> float:
        """Seconds of fetch time left for this verification."""
        return self._deadline - time.monotonic()

    def pin_roots(self, root_dids: Optional[Iterable[str]]) -> None:
        """Keep the did:webvh trusted roots in the version record for good
        (a record that can pin; see ``MemoryVersionRecord.pin``)."""
        pin = getattr(self._webvh_record, "pin", None)
        if not callable(pin):
            return
        for did in root_dids or ():
            if isinstance(did, str) and did.startswith(did_webvh.PREFIX):
                pin(did)

    def _document(self, did: str) -> Optional[did_web.DIDDocument]:
        if did not in self._documents:
            remaining = self.remaining()
            if remaining <= 0:
                logger.debug("DID resolution skipped: the fetch time budget is spent")
                return None
            timeout = min(self._fetch_timeout, remaining)
            try:
                if self._loader is not None:
                    self._documents[did] = self._loader(did, timeout)
                else:
                    self._documents[did] = _fetch_document(
                        did, timeout, self._webvh_record, self._did_log_fetcher
                    )
            except Exception as e:  # noqa: BLE001 - an unresolvable DID has no key
                logger.debug("DID resolution failed: %s", type(e).__name__)
                self._documents[did] = None
        return self._documents[did]

    def keys(self, did: str, ed_vm: Optional[str], ml_vm: Optional[str]) -> _Keys:
        found = _Keys()
        if self._ml_resolver is not None:
            try:
                ml = self._ml_resolver(did)
            except Exception as e:  # noqa: BLE001
                logger.debug("mldsa44_key_resolver failed: %s", type(e).__name__)
                ml = None
            if ml is not None:
                found.mldsa44 = _coerce_mldsa44_public_key(ml)
        did_key_key = _resolve_did_key(did) if did.startswith("did:key:") else None
        if did.startswith("did:key:") and did_key_key is None:
            return found  # a did:key that does not decode has no key
        # A key the caller named for this DID is the only one used for it,
        # even when it turns out to be unusable.
        if did in self._trusted:
            found.ed25519 = _matching_did_key(
                _coerce_any_public_key(self._trusted[did]), did_key_key
            )
            return found
        if self._resolver is not None:
            try:
                candidate = self._resolver(did)
            except Exception as e:  # noqa: BLE001 - an unresolvable key is a refusal
                logger.debug("key_resolver failed: %s", type(e).__name__)
                candidate = None
            if candidate is not None:
                found.ed25519 = _matching_did_key(_coerce_any_public_key(candidate), did_key_key)
                return found
        if did_key_key is not None:
            found.ed25519 = did_key_key
            return found
        if _has_did_document(did) and self._allow_resolution:
            doc = self._document(did)
            if doc is None or doc.id != did:
                return found
            found.publishes_mldsa44 = doc.publishes_mldsa44_assertion_key(did)
            if ed_vm is not None:
                try:
                    found.ed25519 = _ed25519_from_raw(doc.assertion_key(did, ed_vm, "Ed25519"))
                except ValueError as e:
                    logger.debug("DID document refused the Ed25519 key: %s", e)
            if ml_vm is not None and found.mldsa44 is None:
                try:
                    found.mldsa44 = doc.assertion_key(did, ml_vm, "ML-DSA-44")
                except ValueError as e:
                    logger.debug("DID document refused the ML-DSA-44 key: %s", e)
        return found


def _matching_did_key(
    key: Optional[Ed25519PublicKey], did_key_key: Optional[Ed25519PublicKey]
) -> Optional[Ed25519PublicKey]:
    """``key``, unless the DID is a did:key that encodes another key (D31)."""
    if key is None or did_key_key is None:
        return key
    from vouch.crypto.ed25519_check import raw_public_key

    return key if raw_public_key(key) == raw_public_key(did_key_key) else None


def _ed25519_from_raw(raw: bytes) -> Optional[Ed25519PublicKey]:
    from vouch.crypto.ed25519_check import WeakKeyError, public_key_from_bytes

    try:
        return public_key_from_bytes(raw)
    except WeakKeyError:
        return None


# ---------------------------------------------------------------------------
# Reading a credential's shape
# ---------------------------------------------------------------------------


@dataclass
class _Proofs:
    """A credential's proofs, sorted by kind."""

    kind: str  # "single" or "set"
    eddsa: Optional[Dict[str, Any]] = None
    mldsa: Optional[Dict[str, Any]] = None

    @property
    def ed_vm(self) -> Optional[str]:
        return self.eddsa.get("verificationMethod") if self.eddsa else None

    @property
    def ml_vm(self) -> Optional[str]:
        return self.mldsa.get("verificationMethod") if self.mldsa is not None else None

    @property
    def replay_proof_value(self) -> str:
        return self.eddsa["proofValue"] if self.eddsa else ""


def _issuer_did(credential: Dict[str, Any]) -> Optional[str]:
    """The issuer DID: a string, or the ``id`` of an issuer object."""
    issuer = credential.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    if isinstance(issuer, str) and issuer.startswith("did:") and len(issuer) > 4:
        return issuer
    return None


def _proof_problem(
    proof: Any, issuer: str, moment: datetime, skew: Union[int, float]
) -> Optional[str]:
    if not isinstance(proof, dict):
        return "a proof is not an object"
    if proof.get("type") != _PROOF_TYPE:
        return "a proof is not a DataIntegrityProof"
    if proof.get("cryptosuite") not in (_EDDSA,) + _MLDSA:
        return "a proof uses an unsupported cryptosuite"
    if proof.get("proofPurpose") != _ASSERTION:
        return "a proof's purpose is not assertionMethod"
    vm = proof.get("verificationMethod")
    if not isinstance(vm, str) or vm.split("#", 1)[0] != issuer:
        return "a proof's verificationMethod does not belong to the issuer"
    if not isinstance(proof.get("proofValue"), str) or not proof["proofValue"]:
        return "a proof has no proofValue"
    # created must be a protocol time; expires, when present, must not have
    # passed (the credential's own window decides everything else).
    if "created" in proof and not timefmt.is_protocol_time(proof["created"]):
        return "a proof's created is not a valid time"
    if "expires" in proof:
        if not timefmt.is_protocol_time(proof["expires"]):
            return "a proof's expires is not a valid time"
        try:
            state = timefmt.window_state(moment, None, proof["expires"], skew)
        except timefmt.ProtocolTimeError:
            return "a proof's expires is not a valid time"
        if state != "ok":
            return "a proof expired"
    return None


def _read_proofs(
    cred: Dict[str, Any], issuer: str, moment: datetime, skew: Union[int, float]
) -> Union[_Proofs, str]:
    raw = cred.get("proof")
    if isinstance(raw, dict):
        problem = _proof_problem(raw, issuer, moment, skew)
        if problem:
            return problem
        suite = raw["cryptosuite"]
        if suite == _EDDSA:
            return _Proofs("single", eddsa=raw)
        return "an ML-DSA-44 proof needs its eddsa-jcs-2022 partner in a proof set"
    if isinstance(raw, list):
        for proof in raw:
            problem = _proof_problem(proof, issuer, moment, skew)
            if problem:
                return problem
        suites = sorted("mldsa" if p["cryptosuite"] in _MLDSA else p["cryptosuite"] for p in raw)
        if suites != sorted([_EDDSA, "mldsa"]):
            return "a proof set must be one eddsa-jcs-2022 proof and one mldsa44-jcs-2024 proof"
        eddsa = next(p for p in raw if p["cryptosuite"] == _EDDSA)
        mldsa = next(p for p in raw if p["cryptosuite"] in _MLDSA)
        return _Proofs("set", eddsa=eddsa, mldsa=mldsa)
    return "the credential has no proof"


def _structure_problem(
    cred: Dict[str, Any],
    moment: datetime,
    skew: Union[int, float],
    expected_resource: Optional[str],
) -> Optional[str]:
    """The first rule of a Vouch Credential's shape that ``cred`` breaks.

    The last rule is the credential's own binding fields
    (`binding_fields_problem` in the `vouch.delegation.grants` module): a ``parentGrantDigest``
    that is not a string, a ``delegationChain`` that is not a list, or a
    digest together with a non-empty ``delegationChain`` is
    ``malformed_delegation``. A sub-grant with a string digest and no chain
    passes; its digest is in the passport (``parent_grant_digest``)."""
    context = cred.get("@context")
    if not isinstance(context, list) or not context or context[0] != VC_CONTEXT_V2:
        return "the credential's @context does not start with the VC 2.0 context"
    types = cred.get("type")
    if not isinstance(types, list) or not all(t in types for t in REQUIRED_TYPES):
        return "the credential's type must include VerifiableCredential and VouchCredential"
    if _issuer_did(cred) is None:
        return "the credential's issuer is not a DID"
    subject = cred.get("credentialSubject")
    if not isinstance(subject, dict):
        return "credentialSubject is not an object"
    if subject.get("vouchVersion") not in SUPPORTED_VOUCH_VERSIONS:
        return "credentialSubject.vouchVersion is missing or not supported"
    intent = subject.get("intent")
    if not isinstance(intent, dict):
        return "credentialSubject.intent is not an object"
    resource = intent.get("resource")
    if not isinstance(resource, str) or not resource:
        return "intent.resource is missing or is not a non-empty string"
    if expected_resource is not None and resource != expected_resource:
        return "intent.resource is not the expected resource"
    if not isinstance(cred.get("validFrom"), str) or not isinstance(cred.get("validUntil"), str):
        # Both bounds are required: a missing or null bound is not "open".
        return "the credential has no validity window"
    try:
        state = timefmt.window_state(moment, cred["validFrom"], cred["validUntil"], skew)
    except timefmt.ProtocolTimeError:
        return "the credential's validity window is not valid times"
    if state == "inverted":
        return "the credential's validity window ends before it starts"
    if state == "expired":
        return "the credential expired"
    if state == "not_yet_valid":
        return "the credential is not yet valid"
    # The credential's own binding fields: a present delegationChain is a
    # list and a present parentGrantDigest is a string (null, {}, "", 0 or
    # false is malformed, never absent, D29), and a credential never carries
    # a digest together with a non-empty delegationChain.
    binding = binding_fields_problem(subject)
    if binding is not None:
        return binding
    return None


def _parse_credential(credential: Any) -> Optional[Dict[str, Any]]:
    if isinstance(credential, (str, bytes, bytearray)):
        from vouch.keys import _json_too_deep
        from vouch.net.ssrf import MAX_JSON_DEPTH

        if _json_too_deep(credential, MAX_JSON_DEPTH):
            return None
        try:
            credential = json.loads(credential)
        except (ValueError, RecursionError):
            return None
    return credential if isinstance(credential, dict) else None


def _chain_of(cred: Dict[str, Any]) -> Optional[List[Any]]:
    """The credential's delegation chain, or None when it has none (missing,
    or an empty list). The shape check has already refused a present
    delegationChain that is not a list."""
    subject = cred.get("credentialSubject")
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    return chain if isinstance(chain, list) and chain else None


def _replay_identity(cred: Dict[str, Any], proofs: _Proofs, skew: Union[int, float]):
    from vouch import replay as nonce

    issuer = _issuer_did(cred) or ""
    return (
        nonce.replay_key(issuer, proofs.replay_proof_value),
        nonce.replay_expiry(cred["validUntil"], skew),
    )


def replay_identity(
    credential: Dict[str, Any],
    clock_skew_seconds: Union[int, float] = 30,
    now: Optional[datetime] = None,
):
    """``(replay key, keep-until epoch seconds)`` for a credential that has
    already verified: the key is the issuer plus the SHA-256 of the
    eddsa-jcs-2022 proofValue (vouch.replay.replay_key), kept
    until validUntil plus the skew.

    Raises:
      ValueError: the credential's proofs are not a shape the verifier accepts.
    """
    issuer = _issuer_did(credential) or ""
    proofs = _read_proofs(credential, issuer, timefmt.resolve_now(now), clock_skew_seconds)
    if isinstance(proofs, str):
        raise ValueError(proofs)
    return _replay_identity(credential, proofs, clock_skew_seconds)


def remember_once(
    credential: Dict[str, Any],
    replay_store: Optional[Any] = None,
    clock_skew_seconds: Union[int, float] = 30,
    max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
) -> Optional[str]:
    """Mark a credential that has passed every other check as used, for flows
    that verify it in several steps (a fleet chain, an identity chain).

    ``replay_store`` None means the process-wide default store, False means
    no replay tracking. A credential valid longer than ``max_replay_window``
    is not remembered (it is meant to be shown many times).

    Returns:
      None when it may be accepted, otherwise the refusal ("this credential
      was already used", or why the store could not answer).
    """
    from vouch.replay import NonceStoreError

    store = _replay_store_for(replay_store, default_replay_store)
    if store is None or replay_window_too_long(credential, max_replay_window):
        return None
    mark = getattr(store, "check_and_mark_sync", None)
    if not callable(mark):
        return "the replay store has no synchronous check-and-mark"
    try:
        key, expires_at = replay_identity(credential, clock_skew_seconds)
        first_use = mark(key, expires_at)
    except (NonceStoreError, TypeError, ValueError):
        return "the replay store could not answer"
    return None if first_use is True else REASON_REPLAYED


def replay_window_too_long(
    credential: Dict[str, Any],
    max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
) -> bool:
    """True when a verified credential's validity window is longer than the
    replay window: it is meant to be shown many times, so it is not tracked.

    Raises:
      ValueError: ``max_replay_window`` is not a positive number of seconds.
    """
    from vouch.replay import check_replay_window

    return _window_seconds(credential) > check_replay_window(max_replay_window)


# ---------------------------------------------------------------------------
# Replay protection, on by default
# ---------------------------------------------------------------------------

#: The answer when a credential is presented a second time.
REASON_REPLAYED = "this credential was already used"

_process_store_lock = threading.Lock()
_process_store: Optional[Any] = None


def default_replay_store() -> Any:
    """The in-memory replay store the one-call verifiers share in this
    process (``Verifier.verify``, ``Verifier.averify`` and ``vouch.verify``).
    A ``Verifier`` object keeps its own."""
    global _process_store
    with _process_store_lock:
        if _process_store is None:
            from vouch.replay import MemoryNonceTracker

            _process_store = MemoryNonceTracker()
        return _process_store


def _replay_store_for(choice: Any, default: Callable[[], Any]) -> Optional[Any]:
    """None or the default for "remember credentials" (the default), False
    for "do not", or a store to use (for example a shared Redis store)."""
    if choice is False:
        return None
    if choice is None or choice is True:
        return default()
    return choice


# ---------------------------------------------------------------------------
# Async verification: the same checks on worker threads
# ---------------------------------------------------------------------------

_async_pool_lock = threading.Lock()
_async_pool: Optional[Any] = None
#: Worker threads that run ``Verifier.averify`` and
#: ``Verifier.acheck_vouch_credential``, so fetches never hold up the event loop.
ASYNC_WORKERS = 8


def _worker_pool() -> Any:
    global _async_pool
    with _async_pool_lock:
        if _async_pool is None:
            import concurrent.futures

            _async_pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=ASYNC_WORKERS, thread_name_prefix="vouch-averify"
            )
        return _async_pool


def _loop_fetcher(fetcher: Any, loop: Any, timeout: float) -> Optional[Callable[[str], Any]]:
    """A did:webvh log fetcher a worker thread can call: an ``async`` fetcher
    runs on the caller's event loop, within ``timeout`` seconds."""
    if fetcher is None:
        return None

    def fetch(url: str) -> Any:
        import asyncio
        import concurrent.futures
        import inspect

        answer = fetcher(url)
        if inspect.isawaitable(answer):

            async def awaited() -> Any:
                return await answer

            try:
                answer = asyncio.run_coroutine_threadsafe(awaited(), loop).result(
                    timeout=max(timeout, 0.1)
                )
            except concurrent.futures.TimeoutError:
                raise did_webvh.DIDWebVHError(
                    did_webvh.TIMEOUT, "fetching the DID log took too long"
                ) from None
        return answer

    return fetch


async def _in_worker(call: Callable[[], VerifyOutcome]) -> VerifyOutcome:
    import asyncio

    return await asyncio.get_running_loop().run_in_executor(_worker_pool(), call)


# ---------------------------------------------------------------------------
# The verifier
# ---------------------------------------------------------------------------


class Verifier:
    """
    Verifies Vouch Credentials using Ed25519 (and ML-DSA-44) public keys.

    Validates the Data Integrity proof, the validity window, the intent, any
    delegation chain, and the credential's status, and finds the issuer's key
    from trusted roots, ``did:key`` or the issuer's did:web or did:webvh document.

    Example:
      >>> valid, passport = Verifier.verify(credential, public_key=issuer_key)
      >>> valid, passport = Verifier.verify(credential)  # finds the key itself
    """

    # Cache for resolved DID public keys
    _key_cache: Dict[str, Tuple[jwk.JWK, float]] = {}
    _cache_ttl: int = 300  # 5 minutes
    # Bound the cache so distinct attacker-supplied DIDs cannot grow it without
    # limit (memory DoS).
    _key_cache_max: int = 1024

    def __init__(
        self,
        trusted_roots: Optional[Dict[str, str]] = None,
        allow_did_resolution: bool = True,
        clock_skew_seconds: int = 30,
        *,
        replay_store: Optional[Any] = None,
        check_status: bool = True,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        require_post_quantum: bool = False,
        max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
        fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
        require_trusted_issuer: bool = False,
        did_webvh_record: Optional[Any] = None,
        did_log_fetcher: Optional[Callable[[str], Any]] = None,
    ):
        """
        Initialize the Verifier.

        Args:
          trusted_roots: Dict mapping DIDs (or bare domains, short for their
            did:web) to their public JWK strings. These keys are used for those
            issuers, and these DIDs are the trusted starting points of
            delegation chains.
          allow_did_resolution: If True, fetch did:web documents and did:webvh
            logs for keys.
          clock_skew_seconds: Allowed clock drift for timestamp validation,
            0 to 120 seconds.
          replay_store: Vouch Protocol remembers every short-lived credential
            (valid 12 hours or less) it accepts until it expires, so the same
            credential can never be used twice.
            By default this verifier keeps its own in-memory store. Pass a
            shared store (for example vouch.replay.RedisNonceTracker) when
            several servers verify, or False to turn replay protection off.
          check_status: Check a credential's credentialStatus (default on).
          status_fetch: Optional ``url -> status list credential`` fetcher.
          require_post_quantum: Require the post-quantum proof on every
            credential and grant.
          max_replay_window: With replay protection on, credentials valid this
            long or less (default 12 hours) are single use; a longer-lived
            credential is accepted without being remembered.
          fetch_budget_seconds: The most time one verification spends
            fetching DID documents and status lists.
          require_trusted_issuer: Accept only issuers in ``trusted_roots``
            (an offline allowlist); any other issuer is refused, even a
            did:key whose signature verifies.
          did_webvh_record: The record of the highest version seen of each
            did:webvh issuer, so a log served later rolled back or forked is
            refused. By default the process-wide
            ``vouch.did.webvh.DEFAULT_RECORD``; pass your own (anything with
            ``get`` and ``put``, a shared store for several servers) or
            False to keep none.
          did_log_fetcher: Optional ``url -> bytes`` that gets did:webvh logs
            instead of the built-in HTTPS fetch (a local copy, your own
            cache). The log is checked in full either way.

        Raises:
          ValueError: the clock skew is outside 0 to 120 seconds.
          TypeError: ``did_webvh_record`` or ``did_log_fetcher`` is not usable.
        """
        from vouch.replay import MemoryNonceTracker
        from vouch.trusted_roots import normalize_root

        timefmt.check_clock_skew(clock_skew_seconds)
        _webvh_record(did_webvh_record)  # a bad choice fails here, not per credential
        self._webvh_record_choice = did_webvh_record
        self._did_log_fetcher = _log_fetcher(did_log_fetcher)
        self._trusted_roots: Dict[str, jwk.JWK] = {}
        self._allow_resolution = allow_did_resolution
        self._clock_skew = clock_skew_seconds
        self._replay_store = _replay_store_for(replay_store, MemoryNonceTracker)
        self._check_status = check_status
        self._status_fetch = status_fetch
        self._require_post_quantum = require_post_quantum
        from vouch.replay import check_replay_window

        self._max_replay_window = check_replay_window(max_replay_window)
        self._fetch_budget = fetch_budget_seconds
        self._require_trusted_issuer = require_trusted_issuer

        if trusted_roots:
            for did, key_json in trusted_roots.items():
                try:
                    self._trusted_roots[normalize_root(did)] = jwk.JWK.from_json(key_json)
                except Exception as e:
                    logger.warning(f"Invalid trusted root key ({type(e).__name__})")

    def _get_public_key(self, did: str) -> Optional[jwk.JWK]:
        """Get public key from trusted roots or resolve from DID (legacy)."""

        # Check trusted roots first
        if did in self._trusted_roots:
            return self._trusted_roots[did]

        # Check cache
        if did in self._key_cache:
            key, cached_at = self._key_cache[did]
            if time.time() - cached_at < self._cache_ttl:
                return key

        # Attempt DID resolution
        if self._allow_resolution and did.startswith("did:web:"):
            resolved_key = self._resolve_did_web(did)
            if resolved_key:
                if len(self._key_cache) >= self._key_cache_max and did not in self._key_cache:
                    # Evict the oldest entry to keep the cache bounded.
                    oldest = min(self._key_cache, key=lambda d: self._key_cache[d][1])
                    del self._key_cache[oldest]
                self._key_cache[did] = (resolved_key, time.time())
                return resolved_key

        return None

    def _resolve_did_web(self, did: str) -> Optional[jwk.JWK]:
        """
        Resolve a did:web identifier to its first Ed25519 JWK (legacy helper;
        credential verification uses the key each proof names instead).

        Returns:
          JWK public key or None if resolution fails.

        The DID document is fetched by vouch.did.web, so the fetch is bounded
        in time and size and goes only to a checked public address.
        """
        try:
            doc = did_web.resolve_did_web_sync(did, timeout=10.0)
            # The first Ed25519 key published as a JWK.
            for method in doc.verification_methods:
                pub_key_jwk = method.public_key_jwk
                if (
                    isinstance(pub_key_jwk, dict)
                    and pub_key_jwk.get("kty") == "OKP"
                    and pub_key_jwk.get("crv") == "Ed25519"
                ):
                    return jwk.JWK(**pub_key_jwk)

            return None

        except Exception as e:
            logger.debug(f"DID resolution failed ({type(e).__name__})")
            return None

    def add_trusted_root(self, did: str, public_key_jwk: str) -> None:
        """Add a trusted DID (or bare domain) and its public key."""
        from vouch.trusted_roots import normalize_root

        try:
            self._trusted_roots[normalize_root(did)] = jwk.JWK.from_json(public_key_jwk)
        except Exception as e:
            raise ValueError(f"Invalid JWK: {e}")

    def clear_cache(self) -> None:
        """Clear the resolved key cache."""
        self._key_cache.clear()

    # ------------------------------------------------------------------
    # Modern path: Verifiable Credentials with Data Integrity proofs
    # ------------------------------------------------------------------

    @staticmethod
    def check_structure_only(
        credential: Union[Dict[str, Any], str],
        *,
        now: Optional[datetime] = None,
        clock_skew_seconds: int = 30,
        expected_resource: Optional[str] = None,
    ) -> VerifyOutcome:
        """Check a credential's shape and dates WITHOUT checking any signature.

        This never says who made the credential: anyone can write one that
        passes. Use it to reject junk early or to show a credential, never to
        trust one. It returns no passport.

        Returns:
          ``(shape_ok, None)``, with ``reason`` set when it is not.
        """
        moment = timefmt.resolve_now(now)
        timefmt.check_clock_skew(clock_skew_seconds)
        cred = _parse_credential(credential)
        if cred is None:
            return _refuse("the credential is not a JSON object")
        try:
            problem = _structure_problem(cred, moment, clock_skew_seconds, expected_resource)
            if problem is None:
                proofs = _read_proofs(cred, _issuer_did(cred) or "", moment, clock_skew_seconds)
                problem = proofs if isinstance(proofs, str) else None
        except _CONTENT_ERRORS:
            problem = "the credential is malformed"
        if problem is not None:
            return _refuse(problem)
        return VerifyOutcome(True, None, None)

    @staticmethod
    def verify(
        credential: Union[Dict[str, Any], str],
        public_key: Optional[Union[Ed25519PublicKey, str]] = None,
        clock_skew_seconds: int = 30,
        *,
        key_resolver: Optional[Callable[[str], Any]] = None,
        trusted_roots: Optional[Any] = None,
        now: Optional[datetime] = None,
        mldsa44_public_key: Optional[Union[bytes, str]] = None,
        allow_did_resolution: bool = True,
        require_post_quantum: bool = False,
        expected_resource: Optional[str] = None,
        check_status: bool = True,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        replay_store: Optional[Any] = None,
        max_depth: Optional[int] = None,
        mldsa44_key_resolver: Optional[Callable[[str], Any]] = None,
        max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
        fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
        did_webvh_record: Optional[Any] = None,
        did_log_fetcher: Optional[Callable[[str], Any]] = None,
    ) -> VerifyOutcome:
        """
        Verify a Verifiable Credential issued under Vouch Protocol v1.0.

        A "valid" answer always means the credential's proof was checked:

          1. Parse the credential and check its shape (contexts, types,
             issuer, vouchVersion, intent.resource, validity window, and every
             proof's type, cryptosuite, purpose and verificationMethod).
          2. For a delegation chain: refuse one larger than 1 MiB, and require
             trusted starting points, before any signature is checked.
          3. Verify the delegation chain (Specification §9.3), from the
             trusted root down. Each grant issuer's key is looked up only
             after the grant before it, which names that issuer, has
             verified.
          4. Find the issuer's key: `public_key` when given; otherwise the
             issuer's did:key, or the key its did:web document (or the latest
             state of its did:webvh log) lists under assertionMethod for the
             verificationMethod the proof names. No key means "not valid".
             For a chained credential this happens only after the whole
             chain has verified.
          5. Verify the proof. A proof set (eddsa-jcs-2022 plus
             mldsa44-jcs-2024) needs both to verify. The earlier composite
             `hybrid-eddsa-mldsa44-jcs-2026` proof is refused like any
             unsupported cryptosuite. When the caller
             supplies an ML-DSA-44 key or sets `require_post_quantum`, or the
             issuer's DID document publishes an ML-DSA-44 key, a classical
             proof alone is refused.
          6. Check credentialStatus, when present (unless `check_status=False`).
          7. Accept the credential only once: Vouch Protocol remembers every
             short-lived credential (valid 12 hours or less) it accepts until it
             expires, so the same credential can
             never be used twice.

        Args:
          credential: A Vouch Credential dict OR a JSON-encoded string.
          public_key: The issuer's key (`Ed25519PublicKey`, Multikey or JWK),
            for offline verification. If None, the key is found as in step 4.
            A given key is used as it is and is not checked against a did:web
            issuer's DID document; the caller is responsible for trusting it.
            For a did:key issuer it must be the key the DID encodes.
          clock_skew_seconds: Allowed clock drift, 0 to 120 seconds.
          key_resolver: Optional `did -> key` callable, asked for the issuer's
            key when `public_key` is not given, and for the keys of the
            delegation chain's grant issuers. Returning None passes the
            question on to did:key, did:web and did:webvh resolution.
          trusted_roots: The trusted starting points for a delegation chain:
            a list of DIDs (a bare domain means its did:web), or a
            `{did: key}` map (its keys are also used for those issuers). When
            None, there are none, and a chained credential is refused.
          now: Evaluation time, timezone-aware (default: now, UTC). A naive
            datetime is refused.
          mldsa44_public_key: The issuer's ML-DSA-44 public key (1312 raw bytes
            or a Multikey string). Supplying it requires a post-quantum proof.
          allow_did_resolution: Fetch did:web documents and did:webvh logs for
            keys (default True). With False only `public_key`, `trusted_roots` keys,
            `key_resolver` and did:key are used.
          require_post_quantum: Require the post-quantum proof on the
            credential and on every delegation grant.
          expected_resource: When given, intent.resource must equal it.
          check_status: Check credentialStatus (default True). Turning it off
            means a revoked credential still verifies.
          status_fetch: Optional `url -> status list credential` fetcher.
          replay_store: Where accepted credentials are remembered. By default
            one in-memory store shared by `Verifier.verify` and `vouch.verify`
            in this process; pass a shared store (Redis) when several servers
            verify, or False to turn replay protection off.
          max_depth: Optional most links a delegation chain may have. There is
            no fixed depth limit.
          mldsa44_key_resolver: Optional `did -> ML-DSA-44 key` callable for
            delegation grant issuers.
          max_replay_window: With replay protection on, credentials valid this
            long or less (default 12 hours) are single use; a longer-lived
            credential is accepted without being remembered.
          fetch_budget_seconds: The most time this verification spends
            fetching DID documents and status lists.
          did_webvh_record: The record of the highest version seen of each
            did:webvh issuer: by default ``vouch.did.webvh.DEFAULT_RECORD``,
            or your own, or False for none (see :class:`Verifier`).
          did_log_fetcher: Optional ``url -> bytes`` that gets did:webvh logs
            instead of the built-in HTTPS fetch.

        Returns:
          A :class:`VerifyOutcome`: unpacks as `(is_valid, CredentialPassport
          or None)` and carries `.reason` when not valid.

        Raises:
          MissingMLDSA44KeyError: `public_key` was given, the credential
            carries a post-quantum proof, and no ML-DSA-44 key was given.
          vouch.timefmt.ProtocolTimeError: `now` is naive or the skew is out
            of range.
          TypeError: `trusted_roots` is not a list of DIDs or a map, or
            `did_webvh_record` or `did_log_fetcher` is not usable.
        """
        moment = timefmt.resolve_now(now)
        timefmt.check_clock_skew(clock_skew_seconds)
        return _verify(
            credential,
            explicit_key=public_key,
            explicit_ml_key=mldsa44_public_key,
            source=_KeySource(
                key_resolver=key_resolver,
                mldsa44_key_resolver=mldsa44_key_resolver,
                allow_did_resolution=allow_did_resolution,
                fetch_budget_seconds=fetch_budget_seconds,
                webvh_record=_webvh_record(did_webvh_record),
                did_log_fetcher=_log_fetcher(did_log_fetcher),
            ),
            trusted_roots=trusted_roots,
            moment=moment,
            skew=clock_skew_seconds,
            require_post_quantum=require_post_quantum,
            expected_resource=expected_resource,
            check_status=check_status,
            status_fetch=status_fetch,
            replay_store=_replay_store_for(replay_store, default_replay_store),
            max_depth=max_depth,
            max_replay_window=max_replay_window,
        )

    @staticmethod
    async def averify(
        credential: Union[Dict[str, Any], str],
        public_key: Optional[Union[Ed25519PublicKey, str]] = None,
        clock_skew_seconds: int = 30,
        **options: Any,
    ) -> VerifyOutcome:
        """:meth:`Verifier.verify` for async code: the same checks, with the
        same arguments, run on a worker thread so DID document and status
        list fetches never hold up the event loop.

        A ``did_log_fetcher`` may be a plain or an ``async`` function; an
        async one runs on the caller's event loop.

        Example:
          >>> valid, passport = await Verifier.averify(credential)
        """
        import asyncio
        import functools

        fetcher = options.get("did_log_fetcher")
        if fetcher is not None:
            budget = options.get("fetch_budget_seconds", DEFAULT_FETCH_BUDGET_SECONDS)
            options["did_log_fetcher"] = _loop_fetcher(
                _log_fetcher(fetcher), asyncio.get_running_loop(), budget
            )
        call = functools.partial(
            Verifier.verify, credential, public_key, clock_skew_seconds, **options
        )
        return await _in_worker(call)

    async def acheck_vouch_credential(
        self,
        credential: Union[Dict[str, Any], str],
        **options: Any,
    ) -> VerifyOutcome:
        """:meth:`check_vouch_credential` for async code: the same checks
        with this verifier's settings, run on a worker thread. An ``async``
        ``did_log_fetcher`` given to this verifier runs on the caller's event
        loop."""
        import asyncio
        import functools

        fetcher = _loop_fetcher(
            self._did_log_fetcher, asyncio.get_running_loop(), self._fetch_budget
        )
        call = functools.partial(self._check, credential, did_log_fetcher=fetcher, **options)
        return await _in_worker(call)

    def check_vouch_credential(
        self,
        credential: Union[Dict[str, Any], str],
        *,
        key_resolver: Optional[Callable[[str], Any]] = None,
        trusted_roots: Optional[Any] = None,
        mldsa44_public_key: Optional[Union[bytes, str]] = None,
        now: Optional[datetime] = None,
        expected_resource: Optional[str] = None,
        check_status: Optional[bool] = None,
        replay_store: Optional[Any] = None,
        require_post_quantum: Optional[bool] = None,
        max_depth: Optional[int] = None,
        did_webvh_record: Optional[Any] = None,
    ) -> VerifyOutcome:
        """
        Verify a W3C Vouch Credential, finding the issuer's key from this
        verifier's trusted roots, did:key, or (when allowed) the issuer's
        did:web document or the latest state of its did:webvh log, using the
        verificationMethod each proof names.

        For a post-quantum proof the ML-DSA-44 key comes from
        `mldsa44_public_key` or the issuer's DID document; a did:key issuer
        has none, so its post-quantum credential is refused. When the issuer's
        DID document publishes an ML-DSA-44 key, its credentials must carry
        the post-quantum proof.

        Delegation-chain grant issuers resolve through `key_resolver` when
        given, otherwise through this verifier's trusted roots and DID
        resolution. The chain's trusted starting points are `trusted_roots`,
        else this verifier's trusted roots.

        Other options default to this verifier's settings; see
        :meth:`Verifier.verify`. `did_webvh_record` replaces this verifier's
        record of the highest did:webvh versions seen for this one call (False
        keeps none).
        """
        return self._check(
            credential,
            key_resolver=key_resolver,
            trusted_roots=trusted_roots,
            mldsa44_public_key=mldsa44_public_key,
            now=now,
            expected_resource=expected_resource,
            check_status=check_status,
            replay_store=replay_store,
            require_post_quantum=require_post_quantum,
            max_depth=max_depth,
            did_webvh_record=did_webvh_record,
        )

    def _check(
        self,
        credential: Any,
        *,
        public_key: Any = None,
        key_resolver: Optional[Callable[[str], Any]] = None,
        trusted_roots: Optional[Any] = None,
        mldsa44_public_key: Any = None,
        now: Optional[datetime] = None,
        expected_resource: Optional[str] = None,
        check_status: Optional[bool] = None,
        replay_store: Optional[Any] = None,
        require_post_quantum: Optional[bool] = None,
        max_depth: Optional[int] = None,
        document_loader: Optional[Callable[[str, float], Any]] = None,
        fetch_timeout: float = DEFAULT_FETCH_TIMEOUT_SECONDS,
        did_webvh_record: Optional[Any] = None,
        did_log_fetcher: Optional[Callable[[str], Any]] = None,
    ) -> VerifyOutcome:
        """One verification with this verifier's settings (shared by
        check_vouch_credential and acheck_vouch_credential)."""
        moment = timefmt.resolve_now(now)
        record = self._webvh_record_for(did_webvh_record)
        roots = trusted_roots
        if roots is None and self._trusted_roots:
            roots = list(self._trusted_roots)
        if replay_store is False:
            store = None
        elif replay_store is None or replay_store is True:
            store = self._replay_store
        else:
            store = replay_store
        return _verify(
            credential,
            explicit_key=public_key,
            explicit_ml_key=mldsa44_public_key,
            source=_KeySource(
                trusted_keys=self._trusted_roots,
                key_resolver=key_resolver,
                allow_did_resolution=self._allow_resolution,
                fetch_budget_seconds=self._fetch_budget,
                fetch_timeout=fetch_timeout,
                document_loader=document_loader,
                webvh_record=record,
                did_log_fetcher=did_log_fetcher or self._did_log_fetcher,
            ),
            trusted_roots=roots,
            moment=moment,
            skew=self._clock_skew,
            require_post_quantum=(
                self._require_post_quantum if require_post_quantum is None else require_post_quantum
            ),
            expected_resource=expected_resource,
            check_status=self._check_status if check_status is None else check_status,
            status_fetch=self._status_fetch,
            replay_store=store,
            max_depth=max_depth,
            max_replay_window=self._max_replay_window,
            allowed_issuers=set(self._trusted_roots) if self._require_trusted_issuer else None,
        )

    def _webvh_record_for(self, choice: Optional[Any] = None) -> Optional[Any]:
        """The did:webvh version record for one call: ``choice`` when given
        (False for none), else this verifier's own setting."""
        return _webvh_record(self._webvh_record_choice if choice is None else choice)

    def _key_source(self) -> "_KeySource":
        """A key source for the single-key lookups, with this verifier's
        did:webvh record and log fetcher."""
        return _KeySource(
            allow_did_resolution=True,
            webvh_record=self._webvh_record_for(),
            did_log_fetcher=self._did_log_fetcher,
        )

    def _resolve_mldsa44_public_key(
        self, did: str, verification_method_id: Optional[str] = None
    ) -> Optional[bytes]:
        """The issuer's ML-DSA-44 key from its DID document, for the method
        the proof names (did:web and did:webvh only; did:key encodes only
        Ed25519)."""
        if not (self._allow_resolution and _has_did_document(did) and verification_method_id):
            return None
        return self._key_source().keys(did, None, verification_method_id).mldsa44

    def _resolve_credential_public_key(
        self,
        did: str,
        verification_method_id: Optional[str] = None,
    ) -> Optional[Ed25519PublicKey]:
        """Resolve an Ed25519PublicKey for the modern credential path.

        Trusted roots first, then did:key, then (when allowed) the did:web or
        did:webvh document's assertionMethod key named by
        `verification_method_id`. Without a method id, the document's key is
        used only when the document lists exactly one Ed25519 assertionMethod
        key.
        """
        if did in self._trusted_roots:
            return _coerce_any_public_key(self._trusted_roots[did])
        if did.startswith("did:key:"):
            return _resolve_did_key(did)
        if not (self._allow_resolution and _has_did_document(did)):
            return None
        source = self._key_source()
        if verification_method_id:
            return source.keys(did, verification_method_id, None).ed25519
        doc = source._document(did)
        if doc is None or doc.id != did:
            return None
        found = []
        for ref in doc._assertion_ids(did):
            try:
                found.append(doc.assertion_key(did, ref, "Ed25519"))
            except ValueError:
                continue
        return _ed25519_from_raw(found[0]) if len(found) == 1 else None


def _resolve_roots(trusted_roots: Optional[Any]) -> Tuple[Dict[str, Any], Optional[List[str]]]:
    """The caller's trusted roots. A library verifier never reads a personal
    list or the environment: only the roots it is given count."""
    return _normalize_trusted_roots(trusted_roots)


def _chain_prefilter(cred: Dict[str, Any], chain: List[Any], root_dids: List[str]) -> Optional[str]:
    """What the link fields alone say about a chain, before any key or DID
    document is fetched (D30): every link names an issuer and a subject, each
    link's issuer is the previous link's subject, the last link's subject is
    the credential's issuer, the first link's issuer is a trusted root, and,
    when every link carries its grant as an object, every grant is bound to
    the grant before it (`chain_binding_problem` in the `vouch.delegation.grants` module). The full
    checks, against the signed grants, still run afterwards."""
    for link in chain:
        if (
            not isinstance(link, dict)
            or not isinstance(link.get("issuer"), str)
            or not isinstance(link.get("subject"), str)
        ):
            return "malformed_delegation"
    for i in range(1, len(chain)):
        if chain[i - 1]["subject"] != chain[i]["issuer"]:
            return "delegation_subject_issuer_mismatch"
    if chain[-1]["subject"] != _issuer_did(cred):
        return "delegation_subject_issuer_mismatch"
    if chain[0]["issuer"] not in root_dids:
        return "untrusted_principal"
    # A link without its grant is left to the per-link checks, which report
    # it as delegation_link_unsigned.
    if all(isinstance(link.get("parentCredential"), dict) for link in chain):
        return chain_binding_problem(chain)
    return None


def _window_seconds(cred: Dict[str, Any]) -> float:
    span = timefmt.parse_protocol_time_ns(cred["validUntil"]) - timefmt.parse_protocol_time_ns(
        cred["validFrom"]
    )
    return span / 1_000_000_000


def _verify(
    credential: Any,
    *,
    explicit_key: Any,
    explicit_ml_key: Any,
    source: _KeySource,
    trusted_roots: Optional[Any],
    moment: datetime,
    skew: Union[int, float],
    require_post_quantum: bool,
    expected_resource: Optional[str],
    check_status: bool,
    status_fetch: Optional[Callable[[str], Dict[str, Any]]],
    replay_store: Optional[Any],
    max_depth: Optional[int],
    max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
    allowed_issuers: Optional[Iterable[str]] = None,
    root_issuer_without_chain: Optional[bool] = None,
) -> VerifyOutcome:
    cred = _parse_credential(credential)
    if cred is None:
        return _refuse("the credential is not a JSON object")

    # Caller configuration is checked first, so a bad setting is an error
    # whatever the credential holds.
    from vouch.replay import check_replay_window

    check_replay_window(max_replay_window)
    root_keys, root_dids = _resolve_roots(trusted_roots)
    for did, key in root_keys.items():
        source._trusted.setdefault(did, key)
    source.pin_roots(root_dids)

    try:
        problem = _structure_problem(cred, moment, skew, expected_resource)
        if problem is not None:
            return _refuse(problem)
        issuer = _issuer_did(cred) or ""
        if allowed_issuers is not None and issuer not in allowed_issuers:
            return _refuse("the issuer is not one of the trusted keys")
        proofs = _read_proofs(cred, issuer, moment, skew)
        if isinstance(proofs, str):
            return _refuse(proofs)

        chain = _chain_of(cred)
        subject_fields = cred.get("credentialSubject")
        names_parent = isinstance(subject_fields, dict) and "parentGrantDigest" in subject_fields
        if chain is None and not names_parent and root_dids and issuer not in root_dids:
            # The caller named trusted roots: a credential without a
            # delegation chain is accepted only from a root itself, so leaving
            # the chain off never steps outside a grant.
            if root_issuer_without_chain is True or (
                root_issuer_without_chain is None and trusted_roots is not None
            ):
                return _refuse(REASON_CHAIN_REQUIRED)
        if chain is not None:
            from vouch.delegation.attenuation import chain_budget_exceeded

            try:
                if chain_budget_exceeded(chain, max_depth=max_depth, max_bytes=MAX_CHAIN_BYTES):
                    return _refuse(REASON_BUDGET)
            except ValueError:
                return _refuse("malformed_delegation")
            if not root_dids:
                return _refuse(untrusted_root_reason(_chain_root(chain), roots_given=False))
            # From the link fields alone, before any key or document is
            # fetched: the chain is continuous and starts at a trusted root.
            early = _chain_prefilter(cred, chain, root_dids)
            if early is not None:
                if early == "untrusted_principal":
                    return _refuse(untrusted_root_reason(_chain_root(chain), roots_given=True))
                return _refuse(early)

        # The delegation chain, from its trusted root down, before the issuer's
        # own key is looked up: each DID is resolved only after the grant that
        # names it has verified, so a DID that no trusted party named is never
        # fetched.
        grants: List[Dict[str, Any]] = []
        if chain is not None:
            chain_reason, grants = _check_chain(
                cred,
                chain,
                source=source,
                root_dids=root_dids,
                moment=moment,
                skew=skew,
                require_post_quantum=require_post_quantum,
            )
            if chain_reason is not None:
                if chain_reason == "untrusted_principal":
                    return _refuse(untrusted_root_reason(_chain_root(chain), roots_given=True))
                return _refuse(chain_reason)

        # The issuer's keys.
        if explicit_key is not None:
            pinned = _coerce_ed25519_public_key(explicit_key)
            if pinned is None:
                return _refuse("the public key given is not a usable Ed25519 key")
            if issuer.startswith("did:key:"):
                # For a did:key issuer the key is the one the DID encodes.
                did_key_key = _resolve_did_key(issuer)
                if did_key_key is None or _matching_did_key(pinned, did_key_key) is None:
                    return _refuse("the public key given is not the did:key issuer's key")
            keys = _Keys(ed25519=pinned)
        else:
            keys = source.keys(
                issuer, proofs.ed_vm, proofs.ml_vm if proofs.kind != "single" else None
            )
            if keys.ed25519 is None:
                return _refuse(REASON_NO_KEY)
        if explicit_ml_key is not None:
            keys.mldsa44 = _coerce_mldsa44_public_key(explicit_ml_key)
            if keys.mldsa44 is None:
                return _refuse("the ML-DSA-44 public key given is not a 1312-byte key")

        reason = _check_proofs(
            cred,
            proofs,
            keys,
            post_quantum=(
                require_post_quantum or explicit_ml_key is not None or keys.publishes_mldsa44
            ),
            explicit=explicit_key is not None,
        )
        if reason is not None:
            return _refuse(reason)
    except MissingMLDSA44KeyError:
        raise
    except _CONTENT_ERRORS as e:
        return _refuse(f"the credential is malformed ({type(e).__name__})")

    if check_status:
        # The credential's own status, then every grant's, each checked
        # against a status list signed by that credential's issuer.
        from vouch.status import list as status_list

        for checked, checked_proofs, checked_keys in [(cred, proofs, keys)] + [
            (grant, None, None) for grant in grants
        ]:
            if "credentialStatus" not in checked:
                continue
            if status_fetch is None and not source._allow_resolution:
                # Offline means no fetch: a status that cannot be read is
                # not a good status.
                result = status_list.StatusCheckResult(
                    False, status_list.STATUS_UNAVAILABLE, "offline: the status list is not fetched"
                )
            elif status_fetch is None and source.remaining() <= 0:
                result = status_list.StatusCheckResult(
                    False, status_list.STATUS_UNAVAILABLE, "the fetch time budget is spent"
                )
            else:
                result = status_list.check_credential_status(
                    checked,
                    fetch=status_fetch,
                    key_resolver=_status_key_resolver(
                        _issuer_did(checked) or "", checked_proofs, checked_keys, source
                    ),
                    now=moment,
                    clock_skew_seconds=skew,
                    # The same budget as the DID documents: each list fetch
                    # gets only the time left.
                    deadline=source._deadline,
                )
            if not result.ok:
                # A grant's status has its own reason: "delegation_revoked",
                # "delegation_suspended", "delegation_status_unavailable".
                return _refuse(result.reason if checked is cred else f"delegation_{result.reason}")

    if replay_store is not None:
        from vouch.replay import NonceStoreError

        # Single use applies to credentials valid for the replay window or
        # less; a longer-lived one is meant to be shown again and is not
        # remembered (so the store never keeps anything past that window).
        if replay_window_too_long(cred, max_replay_window):
            return VerifyOutcome(True, _passport(cred, grants), None)
        mark = getattr(replay_store, "check_and_mark_sync", None)
        if not callable(mark):
            return _refuse("the replay store has no synchronous check-and-mark")
        try:
            key, expires_at = _replay_identity(cred, proofs, skew)
            first_use = mark(key, expires_at, moment.timestamp())
        except (NonceStoreError, TypeError, ValueError):
            return _refuse("the replay store could not answer")
        if first_use is not True:
            return _refuse(REASON_REPLAYED)

    return VerifyOutcome(True, _passport(cred, grants), None)


def _check_proofs(
    cred: Dict[str, Any],
    proofs: _Proofs,
    keys: _Keys,
    *,
    post_quantum: bool,
    explicit: bool,
) -> Optional[str]:
    """None when the credential's proof (or both proofs) verify."""
    from vouch.crypto import data_integrity_hybrid as hybrid

    if proofs.kind == "single":
        if post_quantum:
            return "a post-quantum proof is required"
        single = {k: v for k, v in cred.items() if k != "proof"}
        single["proof"] = proofs.eddsa
        if not data_integrity.verify_proof(single, keys.ed25519):
            return "the signature does not verify"
        return None

    if keys.mldsa44 is None:
        if explicit:
            raise MissingMLDSA44KeyError(
                "this credential carries an ML-DSA-44 post-quantum proof; pass "
                "mldsa44_public_key= (raw bytes or Multikey) or publish the key in "
                "the issuer's DID document. A did:key identifier encodes only the "
                "Ed25519 key."
            )
        return "no ML-DSA-44 key to check the post-quantum proof with"

    ok = hybrid.verify_dual(cred, ed25519_public_key=keys.ed25519, mldsa44_public_key=keys.mldsa44)
    return None if ok else "the signature does not verify"


def _status_key_resolver(
    issuer: str, proofs: Optional[_Proofs], keys: Optional[_Keys], source: _KeySource
) -> Callable[[str, str], Any]:
    """Keys for the status list's proof: the issuer's keys already found for
    the same verificationMethod, else the same sources as the credential."""

    def resolve(did: str, vm: str) -> Any:
        if did != issuer:
            return None
        if proofs is not None and keys is not None:
            if vm == proofs.ed_vm and keys.ed25519 is not None:
                return keys.ed25519
            if vm == proofs.ml_vm and keys.mldsa44 is not None:
                return keys.mldsa44
        found = source.keys(did, vm, vm)
        return found.ed25519 if found.ed25519 is not None else found.mldsa44

    return resolve


def _passport(cred: Dict[str, Any], grants: List[Dict[str, Any]]) -> CredentialPassport:
    from vouch.signer import _parent_proof_binding_value

    chain = []
    for grant in grants:
        intent = grant["credentialSubject"]["intent"]
        chain.append(
            CredentialDelegationLink(
                issuer=_issuer_did(grant) or "",
                subject=intent.get("delegatee", ""),
                intent=dict(intent),
                valid_from=grant.get("validFrom"),
                valid_until=grant.get("validUntil"),
                parent_proof_value=_parent_proof_binding_value(grant)[:64],
            )
        )
    subject = cred["credentialSubject"]
    rep_score = subject.get("reputationScore")
    if isinstance(rep_score, bool) or not isinstance(rep_score, int) or not 0 <= rep_score <= 100:
        rep_score = None
    subject_id = subject.get("id")
    credential_id = cred.get("id")
    # The shape check has refused a digest that is not a string.
    digest = subject.get(PARENT_GRANT_DIGEST)
    return CredentialPassport(
        sub=subject_id if isinstance(subject_id, str) else "",
        iss=_issuer_did(cred) or "",
        valid_from=cred["validFrom"],
        valid_until=cred["validUntil"],
        credential_id=credential_id if isinstance(credential_id, str) else "",
        intent=subject["intent"],
        raw_credential=cred,
        reputation_score=rep_score,
        delegation_chain=chain,
        parent_grant_digest=digest if isinstance(digest, str) else None,
    )


# ---------------------------------------------------------------------------
# One-line verification (the receiving-side counterpart to vouch.sign_tools)
# ---------------------------------------------------------------------------


def verify(
    credential: Optional[Union[Dict[str, Any], str]] = None,
    public_key: Optional[Union[Ed25519PublicKey, str]] = None,
    *,
    allow_did_resolution: bool = True,
    key_resolver: Optional[Callable[[str], Any]] = None,
    trusted_roots: Optional[Any] = None,
    mldsa44_public_key: Optional[Union[bytes, str]] = None,
    now: Optional[datetime] = None,
    expected_resource: Optional[str] = None,
    check_status: bool = True,
    replay_store: Optional[Any] = None,
    require_post_quantum: bool = False,
    status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
    max_depth: Optional[int] = None,
    clock_skew_seconds: int = 30,
    mldsa44_key_resolver: Optional[Callable[[str], Any]] = None,
    max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
    fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
    did_webvh_record: Optional[Any] = None,
    did_log_fetcher: Optional[Callable[[str], Any]] = None,
    policy: Optional[Any] = None,
) -> VerifyOutcome:
    """Verify a Vouch Credential in one line.

    The receiving-side counterpart to ``vouch.sign_tools`` / ``vouch.sign_intent``::

        ok, passport = vouch.verify(credential)
        ok, passport = vouch.verify(credential, trusted_roots=["yourcompany.com"])

    Args:
      credential: a Vouch Credential dict or JSON string. If ``None``, verifies
        the credential most recently signed in this execution context
        (``vouch.current_credential()``) - handy right after a protected call.
      public_key: an optional Multikey/JWK/``Ed25519PublicKey`` for OFFLINE
        verification. If omitted, the issuer's key is found from its DID
        (did:key offline, did:web through its DID document, did:webvh through
        its verified log). A key given here
        is used as it is: for a did:web or other non-did:key issuer it is not
        checked against the issuer's DID document, so a credential that names
        any issuer verifies under it. The caller is responsible for trusting
        the key, so pass it only when you know it is that issuer's key (and
        never pass on a key that came with the credential or from the party
        presenting it). For a did:key issuer it must be the key the DID
        encodes.
      allow_did_resolution: set ``False`` to forbid network DID resolution
        (offline-only).
      key_resolver: see :meth:`Verifier.verify`; used for the delegation chain.
      trusted_roots: the trusted starting points of a delegation chain (a bare
        domain means its did:web). When omitted there are none, and a chained
        credential is refused.
      mldsa44_public_key: the issuer's ML-DSA-44 key for a post-quantum proof
        (raw bytes or Multikey). Without it, a did:web issuer's DID document
        (or a did:webvh issuer's latest state) is consulted.
      did_webvh_record: the record of the highest version seen of each
        did:webvh issuer, so a log served later rolled back or forked is
        refused: by default ``vouch.did.webvh.DEFAULT_RECORD``, or your own,
        or False for none.
      did_log_fetcher: optional ``url -> bytes`` that gets did:webvh logs
        instead of the built-in HTTPS fetch (for example a local copy). The
        log is checked in full either way.
      replay_store: Vouch Protocol remembers every short-lived credential
        (valid 12 hours or less) it accepts until it expires, so the same
        credential can never be used twice. By default
        the store is in memory, shared with ``Verifier.verify`` in this process;
        if you run more than one server, give them one shared store (for
        example ``vouch.replay.RedisNonceTracker``). False turns it off.
      now, expected_resource, check_status, require_post_quantum,
      status_fetch, max_depth, clock_skew_seconds, mldsa44_key_resolver,
      max_replay_window, fetch_budget_seconds: see :meth:`Verifier.verify`;
      every one is passed through.
      policy: a :class:`vouch.policy.Policy`, a policy file path or a policy
        dict. Its ``trust``, ``credential``, ``checks`` and ``network``
        sections then apply too (see :func:`_policy_options`): the issuer
        must be one the policy trusts, the credential must fit its size,
        lifetime, resource and chain rules, and its clock skew, post-quantum,
        status, DID resolution, fetch budget and replay store settings are
        used. Arguments given here still apply where they are stricter.
        Without a policy, ``verify`` uses only its arguments.

    Returns:
      ``(is_valid, CredentialPassport | None)``, with ``.reason`` when not
      valid.

    Raises:
      vouch.exceptions.PolicyError: ``policy`` is a path or dict that does
        not load.
    """
    if credential is None:
        # Lazy import avoids a hard dependency cycle at module load time.
        from vouch.autosign import current_credential

        credential = current_credential()
        if credential is None:
            return _refuse("there is no credential to verify")

    if policy is not None:
        options = _policy_options(
            policy,
            credential,
            public_key=public_key,
            mldsa44_public_key=mldsa44_public_key,
            key_resolver=key_resolver,
            trusted_roots=trusted_roots,
            replay_store=replay_store,
        )
        if isinstance(options, str):
            return _refuse(options)
        public_key = options["public_key"]
        mldsa44_public_key = options["mldsa44_public_key"]
        key_resolver = options["key_resolver"]
        trusted_roots = options["trusted_roots"]
        replay_store = options["replay_store"]
        clock_skew_seconds = options["clock_skew_seconds"]
        require_post_quantum = require_post_quantum or options["require_post_quantum"]
        check_status = check_status and options["check_status"]
        allow_did_resolution = allow_did_resolution and options["allow_did_resolution"]
        fetch_budget_seconds = min(fetch_budget_seconds, options["fetch_budget_seconds"])

    return Verifier.verify(
        credential,
        public_key=public_key,
        clock_skew_seconds=clock_skew_seconds,
        key_resolver=key_resolver,
        trusted_roots=trusted_roots,
        now=now,
        mldsa44_public_key=mldsa44_public_key,
        allow_did_resolution=allow_did_resolution,
        require_post_quantum=require_post_quantum,
        expected_resource=expected_resource,
        check_status=check_status,
        status_fetch=status_fetch,
        replay_store=replay_store,
        max_depth=max_depth,
        mldsa44_key_resolver=mldsa44_key_resolver,
        max_replay_window=max_replay_window,
        fetch_budget_seconds=fetch_budget_seconds,
        did_webvh_record=did_webvh_record,
        did_log_fetcher=did_log_fetcher,
    )


#: Refusals of ``vouch.verify(..., policy=)`` before any key is looked up.
REASON_POLICY_UNTRUSTED_ISSUER = "the policy does not trust this issuer"
REASON_POLICY_TOO_LARGE = "credential too large"
REASON_POLICY_LIFETIME = "credential lifetime is longer than the policy's credential.maxLifetime"
REASON_POLICY_NO_RESOURCE = "intent.resource is empty or unspecified (checks.requireResource)"
REASON_POLICY_CHAIN_REQUIRED = "delegation chain required"


def _policy_options(
    policy: Any,
    credential: Any,
    *,
    public_key: Any,
    mldsa44_public_key: Any,
    key_resolver: Optional[Callable[[str], Any]],
    trusted_roots: Optional[Any],
    replay_store: Optional[Any],
) -> Union[str, Dict[str, Any]]:
    """What a policy adds to one ``vouch.verify`` call: the refusal (a
    string) when the credential breaks one of its rules, else the options.

    The rules are read from the credential before any signature is checked;
    verification then proves what they read, so nothing is marked used for a
    credential the policy refuses.

    - ``trust``: the issuer must be in ``issuers`` or ``keys``, be a root, or
      (with ``acceptDelegates``, on by default with roots) carry a chain,
      which verification proves starts at a root; ``allowAnyIssuer`` accepts
      any issuer. A pinned key is the issuer's key and the grant issuers'
      keys. ``roots`` (else the issuers and pinned DIDs) are the chain's
      trusted starting points unless ``trusted_roots`` is given.
    - ``credential``: ``maxBytes``, ``maxLifetime``, ``clockSkew``,
      ``requirePostQuantum``.
    - ``checks``: ``requireResource``, ``chain`` ("required" refuses a
      credential without a chain), ``revocation`` (status checks).
    - ``network``: ``didResolution``, ``fetchBudget``, ``replayStore``.
    """
    from vouch.policy import replay_store_for, resolve_policy

    policy = resolve_policy(policy)
    text = credential if isinstance(credential, str) else None
    if text is None and isinstance(credential, dict):
        try:
            text = json.dumps(credential, separators=(",", ":"))
        except (TypeError, ValueError):
            text = None
    if (
        text is not None
        and len(text.encode("utf-8", "surrogatepass")) > policy.credential.max_bytes
    ):
        return REASON_POLICY_TOO_LARGE
    cred = _parse_credential(credential)
    if cred is None:
        return "the credential is malformed"
    try:
        lifetime = _window_seconds(cred)
    except (KeyError, TypeError, ValueError):
        return "the credential is malformed"
    if lifetime > policy.credential.max_lifetime:
        return REASON_POLICY_LIFETIME
    subject = cred.get("credentialSubject")
    intent = subject.get("intent") if isinstance(subject, dict) else None
    resource = intent.get("resource") if isinstance(intent, dict) else None
    if policy.checks.require_resource and (
        not isinstance(resource, str) or resource.strip() in ("", "unspecified")
    ):
        return REASON_POLICY_NO_RESOURCE
    chain = _chain_of(cred)
    if policy.checks.chain == "required" and chain is None:
        return REASON_POLICY_CHAIN_REQUIRED

    trust = policy.trust
    issuer = _issuer_did(cred) or ""
    listed = issuer in trust.issuers or issuer in trust.keys or issuer in trust.roots
    if not (trust.allow_any_issuer or listed or (chain is not None and trust.delegates_accepted)):
        return REASON_POLICY_UNTRUSTED_ISSUER

    pinned = trust.keys.get(issuer)
    if public_key is None and pinned is not None:
        public_key = pinned.ed25519
        if mldsa44_public_key is None and pinned.mldsa44:
            mldsa44_public_key = pinned.mldsa44
    if key_resolver is None and trust.keys:

        def key_resolver(did: str) -> Any:
            key = trust.keys.get(did)
            return key.ed25519 if key is not None else None

    if trusted_roots is None:
        trusted_roots = trust.chain_roots() or None
    if replay_store is None:
        replay_store = replay_store_for(policy)
    return {
        "public_key": public_key,
        "mldsa44_public_key": mldsa44_public_key,
        "key_resolver": key_resolver,
        "trusted_roots": trusted_roots,
        "replay_store": replay_store,
        "clock_skew_seconds": policy.credential.clock_skew,
        "require_post_quantum": policy.credential.require_post_quantum,
        "check_status": policy.checks.revocation,
        "allow_did_resolution": policy.network.did_resolution,
        "fetch_budget_seconds": policy.network.fetch_budget,
    }


# ---------------------------------------------------------------------------
# Delegation chain verification (Specification §9.3)
# ---------------------------------------------------------------------------


def verify_delegation_chain(
    credential: Union[Dict[str, Any], str],
    *,
    key_resolver: Optional[Callable[[str], Any]] = None,
    trusted_roots: Optional[Any] = None,
    clock_skew_seconds: int = 30,
    now: Optional[datetime] = None,
    require_post_quantum: bool = False,
    mldsa44_key_resolver: Optional[Callable[[str], Any]] = None,
    allow_did_resolution: bool = False,
    max_depth: Optional[int] = None,
    did_webvh_record: Optional[Any] = None,
    did_log_fetcher: Optional[Callable[[str], Any]] = None,
) -> Optional[str]:
    """
    Verify a credential's embedded `delegationChain`. Returns None when the
    chain is valid (or absent), otherwise a stable reason code.

    First, before any signature is checked:

      - the credential's own binding fields: a present
        delegationChain is a list (null, {}, "", 0 or
        false is malformed), a present parentGrantDigest
        is a string, and the credential does not carry a
        digest together with a non-empty delegationChain
        (`binding_fields_problem` in the `vouch.delegation.grants` module)    -> malformed_delegation
      - the chain is encoded no larger than 1 MiB (and no
        longer than `max_depth` links, when given; there
        is no fixed depth limit)                        -> verifier_budget_exceeded
      - trusted starting points are known: `trusted_roots`
                                                        -> untrusted_principal
      - from the link fields alone: each link's issuer is
        the previous link's subject, the last subject is
        the credential's issuer                         -> delegation_subject_issuer_mismatch
        and the first issuer is a trusted root          -> untrusted_principal
      - when every link carries its grant as an object,
        each grant is bound to the grant before it
        (`chain_binding_problem` in the `vouch.delegation.grants` module): the
        first grant is a root grant, and every later
        grant carries the digest of the grant before it
        (`parentGrantDigest`) or embeds a chain equal to
        the links before it                             -> delegation_parent_mismatch
        (a binding field of the wrong type, both
        bindings on one grant, or no JCS form           -> malformed_delegation)

    Each link embeds the signed grant it was derived from (`parentCredential`).
    For every link, in order (first failure wins):

      - the link carries a signed grant              -> delegation_link_unsigned
      - the grant's issuer is the link's issuer      -> delegation_link_issuer_mismatch
      - the issuer's key resolves                    -> delegation_issuer_key_unresolved
      - every proof on the grant is the issuer's, for
        assertionMethod, and its eddsa-jcs-2022 proof
        verifies; with `require_post_quantum` (or
        when the grant issuer's DID document publishes
        an ML-DSA-44 key) its post-quantum proof too  -> delegation_signature_invalid
      - `parentProofValue`, if present, binds to it  -> delegation_link_tampered
      - the grant names a delegatee ...              -> delegation_no_delegatee
        ... who is the link's subject                -> delegation_subject_mismatch
      - the grant is inside its validity window      -> delegation_expired /
                                                        delegation_not_yet_valid

    Then across the chain:

      - each link's subject is the next link's issuer, and the last link's
        subject is the credential's issuer          -> delegation_subject_issuer_mismatch
      - the root issuer is one of the trusted roots -> untrusted_principal
      - no step is broader than its parent on action, target, resource, time,
        rate, or policy (`vouch.delegation.attenuation.non_expansion`; the leaf credential
        is the last step)                           -> scope_exceeds_parent:<dimension>

    Keys resolve from `trusted_roots` (when it is a `{did: key}` map), then
    `key_resolver`, then `did:key` (offline), then (with
    `allow_did_resolution`) the did:web or did:webvh document's assertionMethod
    key that the grant's proof names. A did:webvh log is checked against
    `did_webvh_record` (by default `vouch.did.webvh.DEFAULT_RECORD`; False for
    none) and fetched with `did_log_fetcher` when one is given. Revocation is
    not checked here; the full verifier checks a grant's credentialStatus with
    the credential's.
    """
    moment = timefmt.resolve_now(now)
    timefmt.check_clock_skew(clock_skew_seconds)
    webvh_record = _webvh_record(did_webvh_record)
    log_fetcher = _log_fetcher(did_log_fetcher)
    cred = _parse_credential(credential)
    if cred is None:
        return "malformed_delegation"
    subject = cred.get("credentialSubject")
    if not isinstance(subject, dict):
        return None
    # The credential's own binding fields, the same rule as the full
    # verifiers' shape check: a present delegationChain must be a list and a
    # present parentGrantDigest a string (null, {}, "", 0 or false is
    # malformed, never absent, D29), never both a digest and a chain.
    binding = binding_fields_problem(subject)
    if binding is not None:
        return binding
    chain = subject.get("delegationChain")
    # An absent or empty delegationChain is no chain.
    if not chain:
        return None
    from vouch.delegation.attenuation import chain_budget_exceeded

    try:
        if chain_budget_exceeded(chain, max_depth=max_depth, max_bytes=MAX_CHAIN_BYTES):
            return REASON_BUDGET
    except ValueError:
        return "malformed_delegation"
    root_keys, root_dids = _resolve_roots(trusted_roots)
    if not root_dids:
        return "untrusted_principal"
    # The link fields alone, before any key or DID document is fetched (D30).
    early = _chain_prefilter(cred, chain, root_dids)
    if early is not None:
        return early
    source = _KeySource(
        trusted_keys=root_keys,
        key_resolver=key_resolver,
        mldsa44_key_resolver=mldsa44_key_resolver,
        allow_did_resolution=allow_did_resolution,
        webvh_record=webvh_record,
        did_log_fetcher=log_fetcher,
    )
    source.pin_roots(root_dids)
    try:
        reason, _grants = _check_chain(
            cred,
            chain,
            source=source,
            root_dids=root_dids,
            moment=moment,
            skew=clock_skew_seconds,
            require_post_quantum=require_post_quantum,
        )
    except _CONTENT_ERRORS:
        return "malformed_delegation"
    return reason


def _check_chain(
    cred: Dict[str, Any],
    chain: List[Any],
    *,
    source: _KeySource,
    root_dids: List[str],
    moment: datetime,
    skew: Union[int, float],
    require_post_quantum: bool,
) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """(reason or None, the verified grants in order)."""
    from vouch.delegation.attenuation import capability_view, first_broader_step
    from vouch.signer import _parent_proof_binding_value

    grants: List[Dict[str, Any]] = []
    for link in chain:
        if (
            not isinstance(link, dict)
            or not isinstance(link.get("issuer"), str)
            or not isinstance(link.get("subject"), str)
        ):
            return "malformed_delegation", []
        grant = link.get("parentCredential")
        if not isinstance(grant, dict) or not isinstance(grant.get("proof"), (dict, list)):
            return "delegation_link_unsigned", []
        grant_issuer = _issuer_did(grant)
        if grant_issuer is None or grant_issuer != link["issuer"]:
            return "delegation_link_issuer_mismatch", []
        verdict = _verify_grant(grant, grant_issuer, source, require_post_quantum, moment, skew)
        if verdict is not None:
            return verdict, []
        if "parentProofValue" in link:
            bound = link["parentProofValue"]
            if not isinstance(bound, str):
                return "malformed_delegation", []  # present but null or not text (D29)
            if bound != _parent_proof_binding_value(grant)[:64]:
                return "delegation_link_tampered", []
        grant_subject = grant.get("credentialSubject")
        grant_intent = grant_subject.get("intent") if isinstance(grant_subject, dict) else None
        delegatee = grant_intent.get("delegatee") if isinstance(grant_intent, dict) else None
        if not isinstance(delegatee, str) or not delegatee:
            return "delegation_no_delegatee", []
        if delegatee != link["subject"]:
            return "delegation_subject_mismatch", []
        if grant.get("validFrom") is None or grant.get("validUntil") is None:
            return "malformed_delegation", []
        try:
            state = timefmt.window_state(
                moment, grant.get("validFrom"), grant.get("validUntil"), skew
            )
        except timefmt.ProtocolTimeError:
            return "malformed_delegation", []
        if state == "expired":
            return "delegation_expired", []
        if state == "not_yet_valid":
            return "delegation_not_yet_valid", []
        if state == "inverted":
            return "malformed_delegation", []
        grants.append(grant)

    for i in range(1, len(chain)):
        if chain[i - 1]["subject"] != chain[i]["issuer"]:
            return "delegation_subject_issuer_mismatch", []
    if chain[-1]["subject"] != _issuer_did(cred):
        return "delegation_subject_issuer_mismatch", []

    if chain[0]["issuer"] not in root_dids:
        return "untrusted_principal", []

    views = [capability_view(g) for g in grants] + [capability_view(cred)]
    dimension = first_broader_step(views)
    if dimension is not None:
        return f"scope_exceeds_parent:{dimension}", []
    return None, grants


def _verify_grant(
    grant: Dict[str, Any],
    issuer: str,
    source: _KeySource,
    require_post_quantum: bool,
    moment: datetime,
    skew: Union[int, float],
) -> Optional[str]:
    """None when the grant's proof (or proofs) verify with the issuer's keys."""
    raw = grant.get("proof")
    members = raw if isinstance(raw, list) else [raw]
    for proof in members:
        if not isinstance(proof, dict):
            return "delegation_signature_invalid"
        if proof.get("proofPurpose") != _ASSERTION:
            return "delegation_signature_invalid"
        vm = proof.get("verificationMethod")
        if not isinstance(vm, str) or vm.split("#", 1)[0] != issuer:
            return "delegation_signature_invalid"
    proofs = _read_proofs(grant, issuer, moment, skew)
    if isinstance(proofs, str):
        return "delegation_signature_invalid"
    keys = source.keys(issuer, proofs.ed_vm, proofs.ml_vm if proofs.kind != "single" else None)
    if keys.ed25519 is None:
        return "delegation_issuer_key_unresolved"
    post_quantum = require_post_quantum or keys.publishes_mldsa44
    try:
        if proofs.kind == "single":
            if post_quantum:
                return "delegation_signature_invalid"
            ok = _check_proofs(grant, proofs, keys, post_quantum=False, explicit=False) is None
        elif proofs.kind == "set" and not post_quantum and keys.mldsa44 is None:
            # A classical verifier checks the classical member of the set.
            classical = _Proofs("single", eddsa=proofs.eddsa)
            ok = _check_proofs(grant, classical, keys, post_quantum=False, explicit=False) is None
        else:
            # A set checked for its post-quantum half needs both members
            # to verify.
            ok = _check_proofs(grant, proofs, keys, post_quantum=True, explicit=False) is None
    except (ValueError, InvalidSignature):
        ok = False
    return None if ok else "delegation_signature_invalid"


def _normalize_trusted_roots(
    trusted_roots: Optional[Any],
) -> Tuple[Dict[str, Any], Optional[List[str]]]:
    """`{did: key}` -> (keys, dids); `[did, ...]` / `did` -> ({}, dids); None -> ({}, None).

    A bare domain means its did:web identifier.

    Raises:
      TypeError: trusted_roots is not a map, a string, or a list of strings.
      ValueError: an entry is not a DID or domain name.
    """
    from vouch.trusted_roots import normalize_root

    if trusted_roots is None:
        return {}, None
    if isinstance(trusted_roots, Mapping):
        keys: Dict[str, Any] = {}
        for did, key in trusted_roots.items():
            if not isinstance(did, str):
                raise TypeError("trusted_roots keys must be DIDs (strings)")
            keys[normalize_root(did)] = key
        return keys, list(keys)
    if isinstance(trusted_roots, str):
        return {}, [normalize_root(trusted_roots)]
    if isinstance(trusted_roots, Iterable):
        dids = []
        for did in trusted_roots:
            if not isinstance(did, str):
                raise TypeError("trusted_roots must be a list of DIDs (strings)")
            dids.append(normalize_root(did))
        return {}, dids
    raise TypeError("trusted_roots must be a {did: key} map or a list of DIDs")


def _resolve_chain_key(
    did: Optional[str],
    root_keys: Dict[str, Any],
    key_resolver: Optional[Callable[[str], Any]],
) -> Optional[Ed25519PublicKey]:
    """The Ed25519 key for a grant issuer from the caller's sources (roots,
    resolver, did:key). Kept for callers of the earlier helper."""
    if not did:
        return None
    return (
        _KeySource(trusted_keys=root_keys, key_resolver=key_resolver).keys(did, None, None).ed25519
    )


def _coerce_mldsa44_public_key(key: Union[bytes, str]) -> Optional[bytes]:
    """Raw ML-DSA-44 public key bytes (exactly 1312) from raw bytes or a
    Multikey string."""
    if isinstance(key, (bytes, bytearray)):
        return bytes(key) if len(key) == multikey.PUBLIC_KEY_LENGTHS["ML-DSA-44"] else None
    if isinstance(key, str) and key.startswith("z"):
        try:
            alg, raw = multikey.decode(key)
        except ValueError:
            return None
        return raw if alg == "ML-DSA-44" else None
    return None


def _coerce_any_public_key(key: Any) -> Optional[Ed25519PublicKey]:
    """Like `_coerce_ed25519_public_key`, also accepting a jwcrypto JWK object."""
    if isinstance(key, jwk.JWK):
        try:
            key = json.loads(key.export_public())
        except Exception:  # noqa: BLE001
            return None
    return _coerce_ed25519_public_key(key)


def _verify_grant_proof(grant: Dict[str, Any], issuer_did: str, key: Ed25519PublicKey) -> bool:
    """Verify a grant's eddsa-jcs-2022 proof with `key` (every proof on the
    grant must be the issuer's, for assertionMethod)."""
    source = _KeySource(trusted_keys={issuer_did: key})
    moment = datetime.now(timezone.utc)
    return _verify_grant(grant, issuer_did, source, False, moment, 30) is None


# ---------------------------------------------------------------------------
# Module-private helpers
# ---------------------------------------------------------------------------


def _resolve_did_key(did: str) -> Optional[Ed25519PublicKey]:
    """Decode the Ed25519 public key embedded in a ``did:key`` identifier.

    ``did:key:z6Mk...`` carries the multicodec-tagged public key in the DID
    string, so there is no network resolution. Returns None for non-Ed25519
    did:key values, malformed input, or a key the strict Ed25519 rules refuse.
    """
    from vouch.crypto.ed25519_check import public_key_from_bytes

    if not isinstance(did, str) or not did.startswith("did:key:"):
        return None  # exactly "did:key:" first: no leading space, no prefix text
    try:
        mk = did[len("did:key:") :]
        alg, raw = multikey.decode(mk)
        if alg == "Ed25519":
            return public_key_from_bytes(raw)
    except (IndexError, ValueError, AttributeError):
        return None
    return None


def _coerce_ed25519_public_key(
    public_key: Union[Ed25519PublicKey, str, Dict[str, Any]],
) -> Optional[Ed25519PublicKey]:
    """Accept Ed25519PublicKey, Multikey string, or JWK dict/string.

    Every form is checked with the strict Ed25519 rules
    (vouch.crypto.ed25519_check): a non-canonical, off-curve or small-order key is
    refused (None).
    """
    from vouch.crypto.ed25519_check import (
        WeakKeyError,
        check_public_key,
        public_key_from_bytes,
        raw_public_key,
    )

    if isinstance(public_key, Ed25519PublicKey):
        try:
            check_public_key(raw_public_key(public_key))
        except WeakKeyError:
            return None
        return public_key

    # Multikey string (z-prefixed base58btc)
    if isinstance(public_key, str) and public_key.startswith("z"):
        try:
            alg, raw = multikey.decode(public_key)
            if alg == "Ed25519":
                return public_key_from_bytes(raw)
        except ValueError:
            return None
        return None

    # JWK as JSON string or dict
    jwk_dict: Optional[Dict[str, Any]] = None
    if isinstance(public_key, str):
        try:
            parsed = json.loads(public_key)
        except (ValueError, RecursionError):
            return None
        if not isinstance(parsed, dict):  # JSON text, but not a JWK object
            return None
        jwk_dict = parsed
    elif isinstance(public_key, dict):
        jwk_dict = public_key

    if jwk_dict and jwk_dict.get("kty") == "OKP" and jwk_dict.get("crv") == "Ed25519":
        from jwcrypto.common import base64url_decode

        x = jwk_dict.get("x")
        if not isinstance(x, str):
            return None
        # Base64url with or without its padding: the right number of "="
        # signs is accepted, any other number refused, the same in every
        # jwcrypto version (1.6 refuses padding outright).
        body = x.rstrip("=")
        if len(x) - len(body) not in (0, (-len(body)) % 4) or len(body) % 4 == 1:
            return None
        try:
            return public_key_from_bytes(base64url_decode(body))
        except Exception:
            return None

    return None


def _parse_iso8601(value: Optional[str]) -> Optional[datetime]:
    """Parse a protocol time (the strict grammar of vouch.timefmt). Returns a
    timezone-aware UTC datetime, or None when the value does not follow it."""
    if not isinstance(value, str):
        return None
    try:
        return timefmt.parse_protocol_time(value)
    except timefmt.ProtocolTimeError:
        return None
