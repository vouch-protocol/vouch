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
  4. the issuer's keys, then the proof (or every proof of a proof set:
     Ed25519 with ML-DSA, SLH-DSA, or both);
  5. the credential's status (credentialStatus), on by default;
  6. replay, when a replay store is given.
"""

import base64
import inspect
import json
import logging
import re
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from jwcrypto import jwk

from vouch import _corecall, _forksafe
from vouch._help import code_for, help_for
from vouch.crypto import data_integrity, data_integrity_hybrid, multikey
from vouch.did import web as did_web, webvh as did_webvh
from vouch import timefmt
from vouch.net.hosts import as_hosts, check_did, check_list_url, in_both

# REASON_PARENT_MISMATCH ("delegation_parent_mismatch") is re-exported here
# with the other refusal reasons.
from vouch.delegation.grants import (  # noqa: F401
    PARENT_GRANT_DIGEST,
    REASON_PARENT_MISMATCH,
    binding_fields_problem,
    chain_binding_problem,
)
from vouch._renamed import renamed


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
_NO_KEY_REASONS = (REASON_NO_KEY, "delegation_issuer_key_unresolved")
#: The refusal when a credential carries an ML-DSA proof and no ML-DSA key
#: for its issuer is known (the Rust core's decision::REASON_NO_MLDSA_KEY).
_REASON_NO_MLDSA_KEY = "no ML-DSA key to check the post-quantum proof with"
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


def showable_did(did: Any) -> bool:
    """True for a DID made of plain characters and not too long, which is safe
    to print and to put in a command someone may paste into a shell."""
    return isinstance(did, str) and _SHOWABLE_DID.fullmatch(did) is not None


def shown_did(did: Any) -> str:
    """A DID read from a file or a call, for a message or the log. One with
    characters no DID needs is not repeated: it could change the screen, the
    log, or a command someone pastes."""
    return did if showable_did(did) else "a DID with unusual characters (not shown)"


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
    if showable_did(root):
        return template.replace(_ROOT_PLACEHOLDER, str(root))
    return template


def _chain_root(chain: List[Any]) -> Optional[str]:
    """The issuer the chain's first link names, when it names one."""
    first = chain[0] if chain else None
    root = first.get("issuer") if isinstance(first, dict) else None
    return root if isinstance(root, str) else None


_EDDSA = data_integrity.CRYPTOSUITE_ID
_MLDSA = tuple(data_integrity_hybrid.MLDSA_LEVEL_OF_SUITE)
# Errors a hostile credential can raise while it is turned into JSON for the
# core; each one is a refusal, never an exception for the caller.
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


class MissingMLDSAKeyError(ValueError):
    """A credential carries a post-quantum proof (a proof set of eddsa-jcs-2022
    plus an ML-DSA proof) but no ML-DSA public key was available to check the
    post-quantum half. Pass
    `mldsa_public_key=`, or publish the key in the issuer's DID document. A
    did:key identifier encodes only the Ed25519 key."""


class VerifyOutcome(tuple):
    """The answer of a verification: unpacks as ``(is_valid, passport)``.

    It also carries ``reason``: None when valid, otherwise a short, fixed
    explanation of the first check that failed (it never holds fetched data).
    Beside it, ``help`` says what to do next in one or two plain sentences
    (None when valid, or when the help table has nothing for the reason).
    ``code`` is one fixed word for a refused chain of grants or a credential
    used again, spelled the same in every language, such as ``nonce_replay``
    (None when valid, or when the refusal has no code).

    It also carries ``issuer_key``: the issuer's Ed25519 key the signature
    was checked with (an ``Ed25519PublicKey``), when valid.

    When the reason is ``verifier_budget_exceeded`` it carries ``limit``:
    the budget limit reached (``"size"`` or ``"depth"``); otherwise None.

    When the policy's own revoked list refused it (``vouch revoke``), it
    carries ``revoked_entry``: the DID or the grant's digest on the list.

    When it was refused for want of a key, ``key_not_listed`` is True if the
    issuer's DID document was read and does not list the key the proof names.
    Otherwise the document may not have been read, and may be there later.

    Example:
      ```python
      import vouch
      from vouch import AgentIdentity

      agent = AgentIdentity(persist=False)
      credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
      mldsa = agent.signer.public_key_mldsa_multikey()  # checks the post-quantum proof
      outcome = vouch.verify(credential, agent.public_key_jwk, mldsa_public_key=mldsa)
      print(outcome.valid, outcome.reason)  # True None
      ok, passport = outcome  # it also unpacks as a pair
      again = vouch.verify(credential, agent.public_key_jwk, mldsa_public_key=mldsa)
      print(again.reason)  # this credential was already used
      print(again.help)  # This credential was already accepted once, ...
      print(again.code)  # nonce_replay
      ```
    """

    reason: Optional[str]
    issuer_key: Optional[Ed25519PublicKey]
    limit: Optional[str]
    cause: Optional[str]
    #: For a refusal over the validity window whose signature holds: the
    #: signed end time (expired) or start time (not yet valid), in UTC ISO
    #: 8601 with ``Z``. None otherwise, since unsigned times could be changed.
    window_time: Optional[str]
    revoked_entry: Optional[str]
    key_not_listed: bool

    def __new__(
        cls,
        valid: bool,
        passport: Optional["CredentialPassport"],
        reason: Optional[str] = None,
        issuer_key: Optional[Ed25519PublicKey] = None,
        limit: Optional[str] = None,
        cause: Optional[str] = None,
        revoked_entry: Optional[str] = None,
        window_time: Optional[str] = None,
    ) -> "VerifyOutcome":
        outcome = tuple.__new__(cls, (bool(valid), passport))
        outcome.reason = reason
        outcome.issuer_key = issuer_key
        outcome.limit = limit
        outcome.cause = cause
        outcome.window_time = window_time
        outcome.revoked_entry = revoked_entry
        outcome.key_not_listed = False
        outcome._issuer_mldsa_key = None
        outcome._one_signature = ()
        outcome._mldsa_not_checked = ()
        return outcome

    @property
    def valid(self) -> bool:
        """True when the credential was accepted."""
        return self[0]

    @property
    def passport(self) -> Optional["CredentialPassport"]:
        """What the accepted credential says (None when it was refused)."""
        return self[1]

    @property
    def help(self) -> Optional[str]:
        """What to do next when the credential was refused, in one or two
        plain sentences from the help table for ``reason``.

        It is fixed text, so it never repeats anything from the credential.
        None when the credential was accepted, or when the table has no help
        for the reason.

        Example::

            from vouch.verifier import Verifier

            outcome = Verifier.check_structure_only("not a credential")
            print(outcome.help)
        """
        if self.valid:
            return None
        return help_for(self.reason)

    @property
    def code(self) -> Optional[str]:
        """The fixed code of a refusal, one of a short list that is spelled the
        same in every language, for example ``scope_exceeds_parent``.

        It never holds anything from the credential. It is for showing,
        logging and testing: read ``valid`` to decide. None when the
        credential was accepted, or when the refusal has no code.

        Example::

            from vouch.verifier import Verifier

            outcome = Verifier.check_structure_only("not a credential")
            print(outcome.valid, outcome.code)  # False, and the code when there is one
        """
        return None if self.valid else code_for(self.reason)


def _refuse(
    reason: str,
    limit: Optional[str] = None,
    cause: Optional[str] = None,
    revoked_entry: Optional[str] = None,
    window_time: Optional[str] = None,
) -> VerifyOutcome:
    """A refusal; ``limit`` names the verifier budget limit reached (for
    ``verifier_budget_exceeded``), ``cause`` which proof a grant or a status
    list was refused over, ``revoked_entry`` what the revoked list names, and
    ``window_time`` the signed time of a window refusal whose signature holds."""
    logger.debug("Credential refused: %s%s", reason, f" ({cause})" if cause else "")
    return VerifyOutcome(
        False,
        None,
        reason,
        limit=limit,
        cause=cause,
        revoked_entry=revoked_entry,
        window_time=window_time,
    )


def _refusal_of(answer: Dict[str, Any], reason: str) -> VerifyOutcome:
    """The refusal a core answer gives, with the budget limit, the cause and
    the entry of the revoked list it names."""

    def named(member: str) -> Optional[str]:
        value = answer.get(member)
        return value if isinstance(value, str) else None

    return _refuse(
        reason, named("limit"), named("cause"), named("revokedEntry"), named("windowTime")
    )


_ISS_RENAMED = "iss was renamed: use issuer"


def _old_passport_name(passport: Any, name: str) -> Any:
    """Refuse ``iss`` loudly; any other missing name is a plain AttributeError."""
    if name == "iss":
        raise TypeError(_ISS_RENAMED)
    raise AttributeError(f"{type(passport).__name__!r} object has no attribute {name!r}")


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
      issuer: Issuer (who signed the token)
      iat: Issued-at timestamp
      exp: Expiration timestamp
      jti: JWT ID (unique nonce)
      payload: The signed intent/action data
      raw_claims: Full decoded JWT claims
      reputation_score: Agent's reputation score (0-100) if included in token
      delegation_chain: List of delegation links from root to current agent

    Example:
      ```python
      from vouch import AgentIdentity

      agent = AgentIdentity(persist=False)
      credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
      ok, passport = agent.verify(credential)
      print(passport.issuer == agent.did, passport.intent["action"])  # True read
      ```
    """

    sub: str
    issuer: str
    iat: int
    exp: int
    jti: str
    payload: Dict[str, Any]
    raw_claims: Dict[str, Any]
    reputation_score: Optional[int] = None
    delegation_chain: List[DelegationLink] = field(default_factory=list)

    def __getattr__(self, name: str) -> Any:
        # Only runs when normal lookup fails, so ``iss`` stays out of dir() and
        # tools that walk an object's members keep working. A direct read of
        # the old name raises, so an old caller never gets a silent default.
        return _old_passport_name(self, name)


class VerificationError(Exception):
    """Raised when token verification fails.

    Example:
      ```python
      from vouch import VerificationError

      # Verification reports a refusal in VerifyOutcome.reason. Code written for
      # older releases catches VerificationError, which stays importable.
      try:
          raise VerificationError("the credential expired")
      except VerificationError as err:
          print(err)  # the credential expired
      ```
    """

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

    Returned by `vouch.verify()`, `Verifier.verify()` and
    `Verifier.check_vouch_credential()`: what verify tells you about a
    credential it accepted. `Passport` belongs to the earlier token format;
    this is the type every verify call returns.

    Attributes:
      sub: credentialSubject.id (the agent's DID)
      issuer: DID that signed the credential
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
      key_named_by: The DID whose grant said which post-quantum key is this
        agent's, when that grant is all this verifier has it from. None when
        the key was pinned, looked up or published, or none was used. Keep
        that in mind before you give this DID something of its own: the
        signer of that grant stands behind the key. New in 5.1.0.

    Example:
      ```python
      import vouch
      from vouch import AgentIdentity, CredentialPassport

      agent = AgentIdentity(persist=False)
      credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
      mldsa = agent.signer.public_key_mldsa_multikey()  # checks the post-quantum proof
      ok, passport = vouch.verify(credential, agent.public_key_jwk, mldsa_public_key=mldsa)
      print(isinstance(passport, CredentialPassport))  # True
      print(passport.issuer == agent.did, passport.action, passport.resource)  # True read reports/q3
      ```
    """

    sub: str
    issuer: str
    valid_from: str
    valid_until: str
    credential_id: str
    intent: Dict[str, Any]
    raw_credential: Dict[str, Any]
    reputation_score: Optional[int] = None
    delegation_chain: List[CredentialDelegationLink] = field(default_factory=list)
    parent_grant_digest: Optional[str] = None
    key_named_by: Optional[str] = None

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

    def __getattr__(self, name: str) -> Any:
        # Only runs when normal lookup fails, so ``iss`` stays out of dir() and
        # tools that walk an object's members keep working. A direct read of
        # the old name raises, so an old caller never gets a silent default.
        return _old_passport_name(self, name)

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


#: The codes of a did:webvh log that came and was refused.
_REFUSED_LOG = (did_webvh.INVALID_DID, did_webvh.UNSUPPORTED, did_webvh.TOO_LARGE)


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
    credential names, the ML-DSA and SLH-DSA keys when they are known,
    and whether the signer publishes a post-quantum key of each suite (so
    that suite's proof is required)."""

    ed25519: Optional[Ed25519PublicKey] = None
    mldsa: Optional[bytes] = None
    publishes_mldsa: bool = False
    slhdsa128: Optional[bytes] = None
    publishes_slhdsa128: bool = False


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

    With ``fetch_hosts`` (a policy's ``network.fetchHosts``), DID documents and
    status lists come from those hosts only. A log the ``did_log_fetcher`` says
    it ``holds`` for a DID, as a file here, is read whatever they allow.
    """

    def __init__(
        self,
        *,
        trusted_keys: Optional[Mapping[str, Any]] = None,
        key_resolver: Optional[Callable[[str], Any]] = None,
        mldsa_key_resolver: Optional[Callable[[str], Any]] = None,
        allow_did_resolution: bool = False,
        fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
        fetch_timeout: float = DEFAULT_FETCH_TIMEOUT_SECONDS,
        document_loader: Optional[Callable[[str, float], Any]] = None,
        webvh_record: Optional[Any] = None,
        did_log_fetcher: Optional[Callable[[str], Any]] = None,
        slhdsa128_key_resolver: Optional[Callable[[str], Any]] = None,
        fetch_hosts: Collection[str] = (),
    ) -> None:
        self.fetch_hosts = as_hosts(fetch_hosts)
        self._trusted = dict(trusted_keys or {})
        self._resolver = key_resolver
        self._ml_resolver = mldsa_key_resolver
        self._slh_resolver = slhdsa128_key_resolver
        self._allow_resolution = allow_did_resolution
        self._documents: Dict[str, Optional[did_web.DIDDocument]] = {}
        self._deadline = time.monotonic() + max(0.0, float(fetch_budget_seconds))
        self._fetch_timeout = float(fetch_timeout)
        self._loader = document_loader
        self._webvh_record = webvh_record
        self._did_log_fetcher = did_log_fetcher
        self._unread = False  # some DID document was not read
        self.list_not_asked_for = False  # there was no time left for a status list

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

    def _held(self, did: str) -> bool:
        holds = getattr(self._did_log_fetcher, "holds", None)
        return callable(holds) and did.startswith(did_webvh.PREFIX) and bool(holds(did))

    def reads(self, did: str) -> bool:
        """Whether this DID's keys come from a DID document that may be read."""
        return _has_did_document(did) and (self._allow_resolution or self._held(did))

    def _document(self, did: str) -> Optional[did_web.DIDDocument]:
        if did not in self._documents:
            remaining = self.remaining()
            if remaining <= 0:
                logger.debug("DID resolution skipped: the fetch time budget is spent")
                self._unread = True
                return None
            timeout = min(self._fetch_timeout, remaining)
            try:
                if self.fetch_hosts and not self._held(did):
                    check_did(did, self.fetch_hosts)
                if self._loader is not None:
                    self._documents[did] = self._loader(did, timeout)
                else:
                    self._documents[did] = _fetch_document(
                        did, timeout, self._webvh_record, self._did_log_fetcher
                    )
            except Exception as e:  # noqa: BLE001 - an unresolvable DID has no key
                logger.debug("DID resolution failed: %s", type(e).__name__)
                # An answer that is no document is handed to the core as an empty
                # one, which it refuses, whatever keys are pinned.
                # So is a did:webvh log that came and was refused, and the core is
                # told when its DID is deactivated. Only a fetch that failed
                # leaves the document missing.
                code = e.code if isinstance(e, did_webvh.DIDWebVHError) else None
                stand_in: Optional[Dict[str, Any]] = None
                if code == did_webvh.DEACTIVATED:
                    stand_in = {"deactivated": True}
                elif code in _REFUSED_LOG or isinstance(
                    e, (did_web.UnusableDocumentError, json.JSONDecodeError)
                ):
                    stand_in = {}
                self._documents[did] = (
                    None if stand_in is None else did_web.DIDDocument.from_json(stand_in)
                )
                # A deactivated DID was read: it lists no key any more.
                if code != did_webvh.DEACTIVATED:
                    self._unread = True
        return self._documents[did]

    def read_them_all(self) -> bool:
        """Whether DID documents were looked up, and every one was read."""
        return bool(self._documents) and not self._unread

    def keys(
        self,
        did: str,
        ed_vm: Optional[str],
        ml_vm: Optional[str],
        slh_vm: Optional[str] = None,
    ) -> _Keys:
        found = _Keys()
        if self._ml_resolver is not None:
            try:
                ml = self._ml_resolver(did)
            except Exception as e:  # noqa: BLE001
                logger.debug("mldsa_key_resolver failed: %s", type(e).__name__)
                ml = None
            if ml is not None:
                found.mldsa = _coerce_mldsa_public_key(ml)
        if self._slh_resolver is not None:
            try:
                slh = self._slh_resolver(did)
            except Exception as e:  # noqa: BLE001
                logger.debug("slhdsa128_key_resolver failed: %s", type(e).__name__)
                slh = None
            if slh is not None:
                found.slhdsa128 = _coerce_slhdsa128_public_key(slh)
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
        if self.reads(did):
            doc = self._document(did)
            if doc is None or doc.id != did:
                return found
            found.publishes_mldsa = doc.publishes_mldsa_assertion_key(did)
            if ed_vm is not None:
                try:
                    found.ed25519 = _ed25519_from_raw(doc.assertion_key(did, ed_vm, "Ed25519"))
                except ValueError as e:
                    logger.debug("DID document refused the Ed25519 key: %s", e)
            if ml_vm is not None and found.mldsa is None:
                try:
                    found.mldsa = doc.assertion_key(did, ml_vm, "ML-DSA")
                except ValueError as e:
                    logger.debug("DID document refused the ML-DSA key: %s", e)
            found.publishes_slhdsa128 = doc.publishes_slhdsa128_assertion_key(did)
            if slh_vm is not None and found.slhdsa128 is None:
                try:
                    found.slhdsa128 = doc.assertion_key(did, slh_vm, multikey.SLHDSA128)
                except ValueError as e:
                    logger.debug("DID document refused the SLH-DSA key: %s", e)
        return found


class _Supplied:
    """What a verification hands the core about signers' keys: the keys the
    caller's sources answered (Multikey text, or False for an answer that is
    not a usable key), ML-DSA and SLH-DSA keys, and fetched DID
    documents."""

    def __init__(self) -> None:
        self.keys: Dict[str, Any] = {}
        self.mldsa: Dict[str, str] = {}
        self.slhdsa128: Dict[str, str] = {}
        self.documents: Dict[str, Any] = {}
        self.asked: set = set()
        self.pq_asked: set = set()

    def into(self, request: Dict[str, Any]) -> Dict[str, Any]:
        return dict(
            request,
            resolvedKeys=dict(self.keys),
            mldsaKeys=dict(self.mldsa),
            slhdsa128Keys=dict(self.slhdsa128),
            documents=dict(self.documents),
        )


def _key_text(key: Any) -> Any:
    """A key as the core reads it: Multikey text, or False when it is not a
    usable Ed25519 key (the caller's answer, so the DID has no other key)."""
    from vouch.crypto.ed25519_check import raw_public_key

    coerced = _coerce_any_public_key(key)
    return False if coerced is None else multikey.encode_ed25519_public(raw_public_key(coerced))


#: What a post-quantum key lookup's answer becomes when it failed or is not
#: a key: an unusable key, which the core reads as "this proof is required
#: and nothing can check it", so the credential is refused.
_UNUSABLE_KEY = "unusable"


def _supply_post_quantum(source: "_KeySource", did: str, into: _Supplied) -> None:
    """Ask the caller's ML-DSA and SLH-DSA lookups for ``did``. An
    answer is a key, which makes that proof required; None is no answer; a
    lookup that raises, or answers something that is not a key, gives an
    unusable key, so the requirement stands and the credential is refused."""
    if did in into.pq_asked:
        return
    into.pq_asked.add(did)
    if source._ml_resolver is not None:
        try:
            ml = source._ml_resolver(did)
        except Exception as e:  # noqa: BLE001 - a failed lookup refuses
            logger.debug("mldsa_key_resolver failed: %s", type(e).__name__)
            into.mldsa[did] = _UNUSABLE_KEY
        else:
            if ml is not None:
                coerced = _coerce_mldsa_public_key(ml)
                into.mldsa[did] = (
                    multikey.encode_mldsa_public(coerced) if coerced is not None else _UNUSABLE_KEY
                )
    if source._slh_resolver is not None:
        try:
            slh = source._slh_resolver(did)
        except Exception as e:  # noqa: BLE001 - a failed lookup refuses
            logger.debug("slhdsa128_key_resolver failed: %s", type(e).__name__)
            into.slhdsa128[did] = _UNUSABLE_KEY
        else:
            if slh is not None:
                slh_key = _coerce_slhdsa128_public_key(slh)
                into.slhdsa128[did] = (
                    multikey.encode_slhdsa128_public(slh_key)
                    if slh_key is not None
                    else _UNUSABLE_KEY
                )


def _supply(source: "_KeySource", did: str, into: _Supplied, wanted: Iterable[str]) -> None:
    """Ask the caller's sources for ``did``'s keys, once, in the order the
    core reads them: the ML-DSA and SLH-DSA resolvers, then the trusted
    keys (the only key for that DID), then the key resolver, then (for a did:web or
    did:webvh DID the core named in its fetch plan) the DID document. A
    did:key needs nothing fetched: the core reads its key from the DID."""
    if did in into.asked:
        return
    into.asked.add(did)
    _supply_post_quantum(source, did, into)
    if did.startswith("did:key:") and _resolve_did_key(did) is None:
        return  # a did:key that does not decode has no key
    if did in source._trusted:
        into.keys[did] = _key_text(source._trusted[did])
    elif source._resolver is not None:
        try:
            candidate = source._resolver(did)
        except Exception as e:  # noqa: BLE001 - an unresolvable key is a refusal
            logger.debug("key_resolver failed: %s", type(e).__name__)
            candidate = None
        if candidate is not None:
            into.keys[did] = _key_text(candidate)
    # The DID document is read even when the Ed25519 key was pinned, so the
    # post-quantum keys it publishes are still required.
    _supply_document(source, did, into, wanted)


def _supply_document(
    source: "_KeySource", did: str, into: _Supplied, wanted: Iterable[str]
) -> None:
    """Fetch ``did``'s DID document when the core's fetch plan names it."""
    if did in into.documents or not source.reads(did) or did not in wanted:
        return
    doc = source._document(did)
    if doc is not None:
        into.documents[did] = doc.raw if isinstance(doc, did_web.DIDDocument) else doc


def _needs_lookup(source: "_KeySource", did: str, into: _Supplied, wanted: Iterable[str]) -> bool:
    """True when finding ``did``'s keys asks a caller's callback or fetches."""
    if did in into.asked:
        return False
    if source._ml_resolver is not None or source._slh_resolver is not None:
        return True
    if source.reads(did) and did in wanted:
        return True  # its DID document is fetched, pinned or not
    if did in source._trusted:
        return False
    return source._resolver is not None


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


def _issuer_did(credential: Dict[str, Any]) -> Optional[str]:
    """The issuer DID: a string, or the ``id`` of an issuer object."""
    issuer = credential.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    if isinstance(issuer, str) and issuer.startswith("did:") and len(issuer) > 4:
        return issuer
    return None


def _micro(moment: datetime) -> str:
    """A protocol time to the microsecond, as a datetime holds it."""
    t = moment.astimezone(timezone.utc)
    return "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ" % (
        t.year,
        t.month,
        t.day,
        t.hour,
        t.minute,
        t.second,
        t.microsecond,
    )


def _ask(name: str, request: Dict[str, Any]) -> Union[Dict[str, Any], str]:
    """Ask the core. A refusal the core reports as an error (a post-quantum
    credential with no ML-DSA key handed over, or a credential with no
    JSON form) comes back as a reason; any other error is the caller's
    settings.

    Raises:
      MissingMLDSAKeyError: the issuer's Ed25519 key was handed over, the
        credential carries a post-quantum proof, and no ML-DSA key was.
      TypeError: the request's settings are not acceptable.
    """
    from vouch._corecall import CoreError, call, message

    try:
        return call(name, request)
    except CoreError as e:
        text = message(e)
        if text.startswith("missing_mldsa_key"):
            raise MissingMLDSAKeyError(_MISSING_MLDSA) from None
        if text.startswith("json:"):
            return "the credential is malformed (ValueError)"
        raise TypeError(text) from None
    except _CONTENT_ERRORS as e:
        return f"the credential is malformed ({type(e).__name__})"


_MISSING_MLDSA = (
    "this credential carries an ML-DSA post-quantum proof; pass "
    "mldsa_public_key= (raw bytes or Multikey) or publish the key in "
    "the issuer's DID document. A did:key identifier encodes only the "
    "Ed25519 key."
)


def _credential_text(credential: Any) -> Optional[str]:
    """A credential given as text or bytes, as text: bytes must be UTF-8
    (no byte order mark, no other encoding). None for anything else, or bytes
    that are not UTF-8."""
    if isinstance(credential, str):
        return credential
    if isinstance(credential, (bytes, bytearray)):
        try:
            return bytes(credential).decode("utf-8")
        except UnicodeDecodeError:
            return None
    return None


def _parse_credential(credential: Any) -> Optional[Dict[str, Any]]:
    if isinstance(credential, (bytes, bytearray)):
        credential = _credential_text(credential)
        if credential is None:
            return None
    if isinstance(credential, (str, bytes, bytearray)):
        from vouch.keys import _json_too_deep, _unique_members
        from vouch.net.ssrf import MAX_JSON_DEPTH

        if _json_too_deep(credential, MAX_JSON_DEPTH):
            return None
        try:
            # Readers differ on which copy of a repeated member wins, so text
            # that names a member twice is not a credential.
            credential = json.loads(credential, object_pairs_hook=_unique_members)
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


def replay_identity(
    credential: Dict[str, Any],
    clock_skew_seconds: Union[int, float] = 30,
    now: Optional[datetime] = None,
):
    """``(replay key, keep-until epoch seconds)`` for a credential that has
    already verified: the key is the issuer plus the SHA-256 of the
    eddsa-jcs-2022 proofValue (vouch.replay.replay_key), kept until
    validUntil plus the largest clock skew any verifier may allow (120
    seconds), whatever ``clock_skew_seconds`` is. So every verifier that
    shares the store sees the credential as used for as long as it could
    accept it. ``clock_skew_seconds`` is how the proofs are read, and is
    still checked. The rule runs in the Rust core.

    Raises:
      ValueError: the credential's proofs are not a shape the verifier accepts.
    """
    from vouch._corecall import CoreError, call, message

    request = {
        "credential": credential,
        "now": _micro(timefmt.resolve_now(now)),
        "clockSkewSeconds": clock_skew_seconds,
    }
    try:
        answer = call("replay_identity", request)
    except CoreError as e:
        raise ValueError(message(e)) from None
    return answer["key"], answer["expiresAt"]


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

    The steps before this one take time, so the clock is read again here,
    before and after the store answers: a credential that has ended meanwhile
    is refused, remembered or not. Its own end, the end of every grant above
    it, and the end of every proof count.

    Returns:
      None when it may be accepted, otherwise the refusal ("this credential
      was already used", "the credential expired", or why the store could not
      answer).
    """
    from vouch.replay import ReplayStoreError

    def ended_by_now() -> Optional[str]:
        ended = _has_ended(credential, timefmt.resolve_now(), clock_skew_seconds)
        return REASON_EXPIRED if ended else None

    store = _replay_store_for(replay_store, default_replay_store)
    ended = ended_by_now()
    if ended is not None or store is None or replay_window_too_long(credential, max_replay_window):
        return ended
    mark = getattr(store, "check_and_mark_sync", None)
    if not callable(mark):
        return "the replay store has no synchronous check-and-mark"
    try:
        key, expires_at = replay_identity(credential, clock_skew_seconds)
        first_use = mark(key, expires_at)
    except (ReplayStoreError, TypeError, ValueError):
        return "the replay store could not answer"
    if first_use is not True:
        return REASON_REPLAYED
    return ended_by_now()


def _earliest_end_ns(held: Any, need_valid_until: bool) -> Optional[int]:
    """The earliest of a document's ``validUntil`` and every proof's
    ``expires``, in nanoseconds since the epoch. None when it has neither,
    which only a document that may leave ``validUntil`` out can have
    (``need_valid_until`` False). Raises when a time cannot be read, or when
    ``validUntil`` is needed and missing."""
    proof = held.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    times = [held["validUntil"]] if need_valid_until or "validUntil" in held else []
    times += [p["expires"] for p in proofs if isinstance(p, dict) and "expires" in p]
    return min(timefmt.parse_protocol_time_ns(t) for t in times) if times else None


def _has_ended(
    credential: Dict[str, Any], now: datetime, clock_skew_seconds: Union[int, float]
) -> bool:
    """Whether a credential that has verified has ended by ``now``: its own
    ``validUntil``, that of any grant in its delegation chain, or the
    ``expires`` of a proof on one of them, plus the clock skew, is past. One
    that cannot be read counts as ended.
    """
    latest = timefmt.datetime_to_ns(now) - timefmt.check_clock_skew(clock_skew_seconds) * 10**9
    try:
        chain = _chain_of(credential) or []
        for held in (credential, *(link["parentCredential"] for link in chain)):
            end = _earliest_end_ns(held, need_valid_until=True)
            if end is None or end < latest:
                return True
    except (timefmt.ProtocolTimeError, AttributeError, KeyError, TypeError, ValueError):
        return True
    return False


def _status_ends(lists: Mapping[str, Any], clock_skew_seconds: Union[int, float]) -> Dict[str, int]:
    """For each status list a decision used (``url -> list``), the last moment
    it still counts, in nanoseconds since the epoch: its ``validUntil`` or the
    ``expires`` of a proof on it, the earliest, plus the clock skew (the
    core's rule). A list with neither is left out. One whose time cannot be
    read counts as ended already (0)."""
    skew = int(timefmt.check_clock_skew(clock_skew_seconds) * 10**9)
    ends: Dict[str, int] = {}
    for url, held in lists.items():
        try:
            end = _earliest_end_ns(held, need_valid_until=False)
            if end is not None:
                ends[url] = end + skew
        except (timefmt.ProtocolTimeError, AttributeError, KeyError, TypeError, ValueError):
            ends[url] = 0
    return ends


def _status_refusal(
    credential: Dict[str, Any], ends: Mapping[str, int], now: datetime
) -> Optional[str]:
    """The core's refusal once a status list in ``ends`` (``url -> last
    moment it counts``, in nanoseconds) no longer counts at ``now``:
    ``status_unavailable`` for one of the credential's own lists, otherwise
    ``delegation_status_unavailable`` (a grant's list). None while every one
    still counts."""
    now_ns = timefmt.datetime_to_ns(now)
    ended = {url for url, end in ends.items() if now_ns > end}
    if not ended:
        return None
    return (
        "status_unavailable"
        if ended & _own_status_urls(credential)
        else ("delegation_status_unavailable")
    )


def _own_status_urls(credential: Dict[str, Any]) -> set:
    """The ``statusListCredential`` URLs a credential's own
    ``credentialStatus`` names (one entry or a list of them)."""
    status = credential.get("credentialStatus") if isinstance(credential, dict) else None
    entries = status if isinstance(status, list) else [status]
    return {
        entry["statusListCredential"]
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("statusListCredential"), str)
    }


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
#: The answer when a credential is past its end (the core's words).
REASON_EXPIRED = "the credential expired"

_process_store_lock = threading.Lock()
_process_store: Optional[Any] = None


@_forksafe.on_fork
def _after_fork() -> None:
    global _process_store_lock, _async_pool_lock, _async_pool
    _process_store_lock = threading.Lock()
    _async_pool_lock = threading.Lock()
    _async_pool = None  # its threads are the parent's


def default_replay_store() -> Any:
    """The in-memory replay store the one-call verifiers share in this
    process (``Verifier.verify``, ``Verifier.averify`` and ``vouch.verify``).
    A ``Verifier`` object keeps its own."""
    global _process_store
    with _process_store_lock:
        if _process_store is None:
            from vouch.replay import MemoryReplayStore

            _process_store = MemoryReplayStore()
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


def _trusted_root_key(key: str) -> jwk.JWK:
    """A trusted root's key, given as JWK text or as an Ed25519 Multikey."""
    if isinstance(key, str) and key.startswith("z"):
        import base64

        from vouch.crypto import multikey

        algorithm, raw = multikey.decode(key)
        if algorithm != "Ed25519":
            raise ValueError("the Multikey is not an Ed25519 key")
        x = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        return jwk.JWK(kty="OKP", crv="Ed25519", x=x)
    return jwk.JWK.from_json(key)


class Verifier:
    """
    Verifies Vouch Credentials: the Ed25519 signature always, and the
    ML-DSA and SLH-DSA signatures of a proof set.

    Validates the Data Integrity proof, the validity window, the intent, any
    delegation chain, and the credential's status, and finds the issuer's key
    from trusted roots, ``did:key`` or the issuer's did:web or did:webvh document.

    Example:
      >>> valid, passport = Verifier.verify(credential, public_key=issuer_key)
      >>> valid, passport = Verifier.verify(credential)  # finds the key itself

    Example:
      ```python
      from vouch import AgentIdentity, Verifier

      agent = AgentIdentity(persist=False)
      credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
      mldsa = agent.signer.public_key_mldsa_multikey()  # checks the post-quantum proof
      verifier = Verifier()  # keep one verifier: it remembers used credentials
      ok, passport = verifier.verify(credential, agent.public_key_jwk, mldsa_public_key=mldsa)
      print(ok, passport.issuer == agent.did)  # True True
      print(verifier.verify(credential, agent.public_key_jwk, mldsa_public_key=mldsa).reason)  # this credential was already used
      ```
    """

    # Cache for resolved DID public keys
    _key_cache: Dict[str, Tuple[jwk.JWK, float]] = {}
    _cache_ttl: int = 300  # 5 minutes
    # Bound the cache so distinct attacker-supplied DIDs cannot grow it without
    # limit (memory DoS).
    _key_cache_max: int = 1024

    @renamed(trusted_roots="trusted_root")
    def __init__(
        self,
        trusted_root: Union[None, str, Iterable[str], Mapping[str, Any]] = None,
        allow_did_resolution: bool = True,
        clock_skew_seconds: int = 30,
        *,
        replay_store: Optional[Any] = None,
        check_status: bool = True,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        require_post_quantum: bool = True,
        max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
        fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
        require_trusted_issuer: bool = False,
        did_webvh_record: Optional[Any] = None,
        did_log_fetcher: Optional[Callable[[str], Any]] = None,
        require_suites: Optional[Iterable[str]] = None,
    ):
        """
        Initialize the Verifier.

        Args:
          trusted_root: Who you trust to start a delegation chain: one DID,
            a list of DIDs, or a map from DID to its public key (a bare
            domain is short for its did:web). With a map, the keys are also
            used for those issuers. A DID given without a key may start a
            chain, and its key is found as for any other issuer. An empty
            list or map trusts nobody.
          allow_did_resolution: If True, fetch did:web documents and did:webvh
            logs for keys.
          clock_skew_seconds: Allowed clock drift for timestamp validation,
            0 to 120 seconds.
          replay_store: Vouch Protocol remembers every short-lived credential
            (valid 12 hours or less) it accepts until it expires, so the same
            credential can never be used twice.
            By default this verifier keeps its own in-memory store. Pass a
            shared store (for example vouch.replay.RedisReplayStore) when
            several servers verify, or False to turn replay protection off.
          check_status: Check a credential's credentialStatus (default on).
          status_fetch: Optional ``url -> status list credential`` fetcher.
          require_post_quantum: Require the post-quantum proof on every
            credential and grant (default True). False accepts a credential
            with the Ed25519 proof alone, unless the issuer's ML-DSA key is
            known (handed over, pinned, looked up or published): a known key
            always requires its proof.
          require_suites: Cryptosuite names every credential's proofs must
            include (from ``eddsa-jcs-2022``, ``mldsa44-jcs-2024`` and
            ``slhdsa128-jcs-2024``); a credential without one is refused.
          max_replay_window: With replay protection on, credentials valid this
            long or less (default 12 hours) are single use; a longer-lived
            credential is accepted without being remembered.
          fetch_budget_seconds: The most time one verification spends
            fetching DID documents and status lists.
          require_trusted_issuer: Accept only issuers in ``trusted_root``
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
          ValueError: the clock skew is outside 0 to 120 seconds, or a
            ``trusted_root`` entry names no DID or carries a key that is
            not a JWK.
          TypeError: ``did_webvh_record`` or ``did_log_fetcher`` is not usable.
        """
        from vouch.replay import MemoryReplayStore
        from vouch.trusted_roots import normalize_root

        roots = trusted_root
        # One DID or a list of DIDs may start a chain and brings no key.
        root_dids: List[str] = []
        if trusted_root is not None and not isinstance(trusted_root, Mapping):
            root_dids = _normalize_trusted_roots(trusted_root)[1] or []
            roots = {}
        timefmt.check_clock_skew(clock_skew_seconds)
        _webvh_record(did_webvh_record)  # a bad choice fails here, not per credential
        self._webvh_record_choice = did_webvh_record
        self._did_log_fetcher = _log_fetcher(did_log_fetcher)
        self._trusted_roots: Dict[str, jwk.JWK] = {}
        self._allow_resolution = allow_did_resolution
        self._clock_skew = clock_skew_seconds
        self._replay_store = _replay_store_for(replay_store, MemoryReplayStore)
        self._check_status = check_status
        self._status_fetch = status_fetch
        self._require_post_quantum = require_post_quantum
        self._require_suites = _required_suites(require_suites)
        from vouch.replay import check_replay_window

        self._max_replay_window = check_replay_window(max_replay_window)
        self._fetch_budget = fetch_budget_seconds
        self._require_trusted_issuer = require_trusted_issuer
        # Any map, even an empty one, limits the starting points to the
        # roots it names; leaving trusted_root unset is the only way to
        # trust any issuer. An entry that does not read is an error, so a
        # typo can never turn a configured map into "trust anyone".
        self._roots_given = roots is not None
        self._root_dids = root_dids

        if roots:
            for did, key_json in roots.items():
                root = normalize_root(did)
                try:
                    self._trusted_roots[root] = _trusted_root_key(key_json)
                except Exception as e:
                    raise ValueError(
                        f"trusted root {root[:80]!r} has a key that is neither a JWK "
                        f"nor an Ed25519 Multikey ({type(e).__name__})"
                    ) from None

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
        request: Dict[str, Any] = {
            "credential": cred,
            "now": _micro(moment),
            "clockSkewSeconds": clock_skew_seconds,
        }
        if expected_resource is not None:
            request["expectedResource"] = expected_resource
        answer = _ask("check_structure_only", request)
        if isinstance(answer, str):
            return _refuse("the credential is malformed")
        if answer["problem"] is not None:
            return _refuse(answer["problem"])
        return VerifyOutcome(True, None, None)

    @staticmethod
    @renamed(trusted_roots="trusted_root")
    def verify(
        credential: Union[Dict[str, Any], str],
        public_key: Optional[Union[Ed25519PublicKey, str]] = None,
        clock_skew_seconds: int = 30,
        *,
        key_resolver: Optional[Callable[[str], Any]] = None,
        trusted_root: Union[None, str, Iterable[str], Mapping[str, Any]] = None,
        now: Optional[datetime] = None,
        mldsa_public_key: Optional[Union[bytes, str]] = None,
        allow_did_resolution: bool = True,
        require_post_quantum: bool = True,
        expected_resource: Optional[str] = None,
        check_status: bool = True,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        replay_store: Optional[Any] = None,
        max_depth: Optional[int] = None,
        mldsa_key_resolver: Optional[Callable[[str], Any]] = None,
        max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
        fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
        did_webvh_record: Optional[Any] = None,
        did_log_fetcher: Optional[Callable[[str], Any]] = None,
        require_pinned_did_key: bool = True,
        slhdsa128_public_key: Optional[Union[bytes, str]] = None,
        require_suites: Optional[Iterable[str]] = None,
        slhdsa128_key_resolver: Optional[Callable[[str], Any]] = None,
        as_grant: bool = False,
        revoked_list: Optional[str] = None,
        fetch_hosts: Collection[str] = (),
        _list_ends: Optional[Dict[str, int]] = None,
        _callers_by_name: Sequence[str] = (),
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
             issuer's did:key (accepted only when the caller pinned or listed
             it: `public_key`, `key_resolver` or `trusted_root` names it;
             anyone can make a did:key), or the key its did:web document (or the latest
             state of its did:webvh log) lists under assertionMethod for the
             verificationMethod the proof names. No key means "not valid".
             For a chained credential this happens only after the whole
             chain has verified.
          5. Verify the proof. A proof set (one eddsa-jcs-2022 proof plus an
             ML-DSA proof, mldsa44-jcs-2024 or mldsa65-jcs-2024, an
             slhdsa128-jcs-2024 proof, or both) needs every proof in it to
             verify. The earlier composite `hybrid-eddsa-mldsa44-jcs-2026`
             proof is refused like any unsupported cryptosuite, and so is
             mldsa87-jcs-2024 while the W3C draft does not define it. By
             default (`require_post_quantum`) a classical proof alone is
             refused. When the caller supplies a post-quantum key, or the
             issuer's DID document publishes one, a proof set must carry the
             proof of each suite whose key was supplied or published, even
             with `require_post_quantum=False`.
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
          trusted_root: Who you trust to start a delegation chain: one DID,
            a list of DIDs (a bare domain means its did:web), or a
            `{did: key}` map (its keys are also used for those issuers). When
            None, there are none, and a chained credential is refused. An
            empty list trusts nobody.
          now: Evaluation time, timezone-aware (default: now, UTC). A naive
            datetime is refused.
          mldsa_public_key: The issuer's ML-DSA public key (raw bytes or a
            "u" Multikey string; ML-DSA-44 or ML-DSA-65). Supplying it
            requires the ML-DSA proof, of that key's level.
          slhdsa128_public_key: The issuer's SLH-DSA-SHA2-128s public key (32
            raw bytes or a Multikey string). Supplying it requires the SLH-DSA
            proof.
          require_suites: Cryptosuite names the credential's proofs must
            include (from `eddsa-jcs-2022`, `mldsa44-jcs-2024` and
            `slhdsa128-jcs-2024`). A credential without one of them is
            refused. The Ed25519 proof is always required.
          allow_did_resolution: Fetch did:web documents and did:webvh logs for
            keys (default True). With False only `public_key`, `trusted_root` keys,
            `key_resolver` and did:key are used.
          require_post_quantum: Require the post-quantum proof on the
            credential and on every delegation grant (default True). False
            accepts the Ed25519 proof alone from an issuer whose ML-DSA key is
            not known; a known key always requires its proof.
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
          mldsa_key_resolver: Optional `did -> ML-DSA key` callable for
            the issuer and for delegation grant issuers.
          slhdsa128_key_resolver: Optional `did -> SLH-DSA-SHA2-128s key`
            callable (32 raw bytes or a Multikey), for the issuer and for
            delegation grant issuers, as `mldsa_key_resolver` is for
            ML-DSA. Its key checks an `slhdsa128-jcs-2024` proof the
            credential carries. To require that proof of the issuer, pass
            `slhdsa128_public_key` or name the suite in `require_suites`.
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
          require_pinned_did_key: A did:key issuer is accepted only when
            pinned or listed (step 4); default True. Pass False only when
            your own code decides which issuers to trust after this call.
          as_grant: Check the credential as a delegation grant on its own
            (for example a root grant a host publishes), which may leave
            ``intent.target`` out. Default False: the credential is the one
            presented to act on, and must name its target. Never decide this
            from the credential itself; set it only where the caller knows
            it holds a grant.
          revoked_list: The text of a revoked list (the file ``vouch revoke``
            keeps): what it names is refused, and so is everything when the
            text is not such a list. ``vouch.verify(policy=...)`` reads the
            policy's own.
          fetch_hosts: The only hosts to fetch DID documents and status lists
            from, as in a policy's ``network.fetchHosts``. Default: any.
          _list_ends: Private, for the chain checks in this package only
            (not a supported option): filled with the last moment each status
            list used still counts, so the caller can judge them again later.

        Returns:
          A :class:`VerifyOutcome`: unpacks as `(is_valid, CredentialPassport
          or None)` and carries `.reason` when not valid.

        Raises:
          MissingMLDSAKeyError: `public_key` was given, the credential
            carries a post-quantum proof, and no ML-DSA key was given.
          vouch.timefmt.ProtocolTimeError: `now` is naive or the skew is out
            of range.
          TypeError: `trusted_root` is not a DID, a list of DIDs or a map, or
            `did_webvh_record` or `did_log_fetcher` is not usable.
        """
        moment = timefmt.resolve_now(now)
        timefmt.check_clock_skew(clock_skew_seconds)
        return _verify(
            credential,
            explicit_key=public_key,
            explicit_ml_key=mldsa_public_key,
            explicit_slh_key=slhdsa128_public_key,
            require_suites=require_suites,
            source=_KeySource(
                key_resolver=key_resolver,
                mldsa_key_resolver=mldsa_key_resolver,
                slhdsa128_key_resolver=slhdsa128_key_resolver,
                allow_did_resolution=allow_did_resolution,
                fetch_budget_seconds=fetch_budget_seconds,
                webvh_record=_webvh_record(did_webvh_record),
                did_log_fetcher=_log_fetcher(did_log_fetcher),
                fetch_hosts=fetch_hosts,
            ),
            trusted_root=trusted_root,
            moment=moment,
            clock=timefmt.resolve_now if now is None else None,
            skew=clock_skew_seconds,
            require_post_quantum=require_post_quantum,
            expected_resource=expected_resource,
            check_status=check_status,
            status_fetch=status_fetch,
            replay_store=_replay_store_for(replay_store, default_replay_store),
            max_depth=max_depth,
            max_replay_window=max_replay_window,
            pin_did_key=require_pinned_did_key,
            as_grant=as_grant,
            revoked_list=revoked_list,
            status_ends=_list_ends,
            callers_by_name=_callers_by_name,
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

    @renamed(trusted_roots="trusted_root")
    def check_vouch_credential(
        self,
        credential: Union[Dict[str, Any], str],
        *,
        key_resolver: Optional[Callable[[str], Any]] = None,
        trusted_root: Union[None, str, Iterable[str], Mapping[str, Any]] = None,
        mldsa_public_key: Optional[Union[bytes, str]] = None,
        now: Optional[datetime] = None,
        expected_resource: Optional[str] = None,
        check_status: Optional[bool] = None,
        replay_store: Optional[Any] = None,
        require_post_quantum: Optional[bool] = None,
        max_depth: Optional[int] = None,
        did_webvh_record: Optional[Any] = None,
        require_pinned_did_key: bool = True,
        slhdsa128_public_key: Optional[Union[bytes, str]] = None,
    ) -> VerifyOutcome:
        """
        Verify a W3C Vouch Credential, finding the issuer's key from this
        verifier's trusted roots, did:key, or (when allowed) the issuer's
        did:web document or the latest state of its did:webvh log, using the
        verificationMethod each proof names.

        For a post-quantum proof the ML-DSA key comes from
        `mldsa_public_key` or the issuer's DID document; a did:key issuer
        has none, so its post-quantum credential is refused. When the issuer's
        DID document publishes an ML-DSA key, its credentials must carry
        the post-quantum proof. The SLH-DSA key comes from
        `slhdsa128_public_key` or the issuer's DID document in the same way.
        The Ed25519 signature is always needed.

        Delegation-chain grant issuers resolve through `key_resolver` when
        given, otherwise through this verifier's trusted roots and DID
        resolution. The chain's trusted starting points are `trusted_root`
        (one DID, a list of DIDs, or a `{did: key}` map), else this verifier's
        trusted roots.

        Other options default to this verifier's settings; see
        :meth:`Verifier.verify`. `did_webvh_record` replaces this verifier's
        record of the highest did:webvh versions seen for this one call (False
        keeps none).
        """
        return self._check(
            credential,
            key_resolver=key_resolver,
            trusted_root=trusted_root,
            mldsa_public_key=mldsa_public_key,
            slhdsa128_public_key=slhdsa128_public_key,
            now=now,
            expected_resource=expected_resource,
            check_status=check_status,
            replay_store=replay_store,
            require_post_quantum=require_post_quantum,
            max_depth=max_depth,
            did_webvh_record=did_webvh_record,
            require_pinned_did_key=require_pinned_did_key,
        )

    def _check(
        self,
        credential: Any,
        *,
        public_key: Any = None,
        key_resolver: Optional[Callable[[str], Any]] = None,
        trusted_root: Optional[Any] = None,
        mldsa_public_key: Any = None,
        slhdsa128_public_key: Any = None,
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
        require_pinned_did_key: bool = True,
        list_ends: Optional[Dict[str, int]] = None,
        chain_outside_roots: bool = True,
    ) -> VerifyOutcome:
        """One verification with this verifier's settings (shared by
        check_vouch_credential and acheck_vouch_credential). ``list_ends``,
        when given, is filled with the last moment each status list used still
        counts, so a chain check can judge them again later.
        ``chain_outside_roots`` False accepts a credential with no delegation
        chain from an issuer outside the roots (a host with its own rule)."""
        roots = trusted_root
        moment = timefmt.resolve_now(now)
        record = self._webvh_record_for(did_webvh_record)
        if roots is None and (self._roots_given or self._trusted_roots):
            # The roots this verifier was given with their keys, then the
            # ones it was given as DIDs alone.
            roots = list(self._trusted_roots)
            roots += [did for did in self._root_dids if did not in self._trusted_roots]
        if replay_store is False:
            store = None
        elif replay_store is None or replay_store is True:
            store = self._replay_store
        else:
            store = replay_store
        return _verify(
            credential,
            explicit_key=public_key,
            explicit_ml_key=mldsa_public_key,
            explicit_slh_key=slhdsa128_public_key,
            require_suites=self._require_suites,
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
            trusted_root=roots,
            moment=moment,
            clock=timefmt.resolve_now if now is None else None,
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
            trusted_issuers=dict(self._trusted_roots) if self._require_trusted_issuer else None,
            pin_did_key=require_pinned_did_key,
            status_ends=list_ends,
            chain_outside_roots=chain_outside_roots,
            # The trusted issuers and roots go to the core as such.
            callers_by_name=(),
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

    def _resolve_mldsa_public_key(
        self, did: str, verification_method_id: Optional[str] = None
    ) -> Optional[bytes]:
        """The issuer's ML-DSA key from its DID document, for the method
        the proof names (did:web and did:webvh only; did:key encodes only
        Ed25519)."""
        if not (self._allow_resolution and _has_did_document(did) and verification_method_id):
            return None
        return self._key_source().keys(did, None, verification_method_id).mldsa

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


def _resolve_roots(trusted_root: Optional[Any]) -> Tuple[Dict[str, Any], Optional[List[str]]]:
    """The caller's trusted roots. A library verifier never reads a personal
    list or the environment: only the roots it is given count."""
    return _normalize_trusted_roots(trusted_root)


def _window_seconds(cred: Dict[str, Any]) -> float:
    span = timefmt.parse_protocol_time_ns(cred["validUntil"]) - timefmt.parse_protocol_time_ns(
        cred["validFrom"]
    )
    return span / 1_000_000_000


def _jwk_text(key: Any) -> str:
    """A trusted key as JWK text, the form the core reads trusted keys in
    ('{"kty": "OKP"}' for a key that is not a usable Ed25519 key, so its DID
    stays listed and has no key)."""
    import base64

    from vouch.crypto.ed25519_check import raw_public_key

    coerced = _coerce_any_public_key(key)
    if coerced is None:
        return '{"kty":"OKP"}'
    x = base64.urlsafe_b64encode(raw_public_key(coerced)).rstrip(b"=").decode("ascii")
    return json.dumps({"kty": "OKP", "crv": "Ed25519", "x": x})


def _signers(cred: Dict[str, Any]) -> List[str]:
    """The grant issuers a credential's delegation chain names, root first."""
    return [
        link["issuer"]
        for link in _chain_of(cred) or []
        if isinstance(link, dict) and isinstance(link.get("issuer"), str)
    ]


def _chain_reason(
    request: Dict[str, Any],
    signers: List[str],
    source: _KeySource,
    supplied: _Supplied,
    wanted: Iterable[str],
) -> Optional[str]:
    """:func:`_chain_answer`'s reason alone."""
    answer = _chain_answer(request, signers, source, supplied, wanted)
    return answer if isinstance(answer, str) else answer["reason"]


def _chain_answer(
    request: Dict[str, Any],
    signers: List[str],
    source: _KeySource,
    supplied: _Supplied,
    wanted: Iterable[str],
) -> Union[str, Dict[str, Any]]:
    """Verify a delegation chain in the core, finding each grant issuer's
    keys from the trusted root down: before a grant issuer's resolver is
    asked or its DID document fetched, the core checks every grant above it
    (``throughLink``), so a DID that no verified grant named is never looked
    up. The core's answer (``reason`` None when the chain verifies), or
    the text of a request it could not read."""
    wanted = set(wanted)
    for i, did in enumerate(signers):
        if i > 0 and _needs_lookup(source, did, supplied, wanted):
            probe = _ask(
                "verify_delegation_chain_request", dict(supplied.into(request), throughLink=i)
            )
            if isinstance(probe, str) or probe["reason"] is not None:
                return probe
        _supply(source, did, supplied, wanted)
    return _ask("verify_delegation_chain_request", supplied.into(request))


def _status_list_passes(
    lst: Any,
    source: _KeySource,
    allowed_issuers: Iterable[str],
    moment: datetime,
    skew: Union[int, float],
    require_post_quantum: bool = True,
    require_suites: Optional[List[str]] = None,
    any_window: bool = False,
    named_keys: Optional[Mapping[str, Mapping[str, str]]] = None,
) -> bool:
    """Whether a freshly fetched status list passes the core's checks, so the
    shared fetcher may cache it: the list's issuer is the credential's issuer
    or one of its grant signers, and its window, every proof (with that
    issuer's keys from this verification's key source, each proof with a key
    found for it), the proofs this verification requires (and those of the
    post-quantum keys the issuer's DID document publishes) and its shape
    (type, subject, purpose, size, encodedList) check out. With
    ``any_window``, only that its issuer signed it: the caller judges its age.
    ``named_keys`` are the post-quantum keys the verified grants of this one
    chain name, as the core gave them: each is for its own DID's list."""
    from vouch.status.list import _issuer_id, _time_text

    if not isinstance(lst, dict):
        return False
    issuer = _issuer_id(lst.get("issuer"))
    if issuer is None or issuer not in set(allowed_issuers):
        return False
    try:
        needed = _corecall.call("status_list_rules", {"op": "keysNeeded", "list": lst})
        ed_vm = ml_vm = slh_vm = None
        for proof in needed["proofs"]:
            vm = proof["verificationMethod"]
            if not data_integrity.proof_names_issuer(proof, issuer):
                continue
            suite = proof["cryptosuite"]
            if suite in _MLDSA:
                ml_vm = ml_vm or vm
            elif suite == data_integrity_hybrid.CRYPTOSUITE_SLHDSA128:
                slh_vm = slh_vm or vm
            elif suite == data_integrity_hybrid.CRYPTOSUITE_EDDSA:
                ed_vm = ed_vm or vm
        found = source.keys(issuer, ed_vm, ml_vm, slh_vm)
        by_grant = (named_keys or {}).get(issuer, {})
        if found.mldsa is None and "mldsa" in by_grant:
            found.mldsa = _coerce_mldsa_public_key(by_grant["mldsa"])
            found.publishes_mldsa = True
        if found.slhdsa128 is None and "slhdsa128" in by_grant:
            found.slhdsa128 = _coerce_slhdsa128_public_key(by_grant["slhdsa128"])
            found.publishes_slhdsa128 = True
        if (
            (ed_vm is not None and found.ed25519 is None)
            or (ml_vm is not None and found.mldsa is None)
            or (slh_vm is not None and found.slhdsa128 is None)
        ):
            return False  # a proof with no key to check it is refused
        ed = None
        if found.ed25519 is not None:
            ed = base64.b64encode(
                found.ed25519.public_bytes(Encoding.Raw, PublicFormat.Raw)
            ).decode("ascii")

        def b64(raw: Optional[bytes]) -> Optional[str]:
            return None if raw is None else base64.b64encode(raw).decode("ascii")

        # Each post-quantum key the issuer publishes asks for its own proof,
        # by name: a proof of the other suite does not stand in for it.
        suites = list(require_suites or [])
        publishes_ml, publishes_slh = found.publishes_mldsa, found.publishes_slhdsa128
        if source.reads(issuer):
            # Read even when the Ed25519 key was pinned: the post-quantum keys
            # the document publishes are required on the issuer's lists.
            doc = source._document(issuer)
            if isinstance(doc, dict):
                doc = did_web.DIDDocument.from_json(doc)
            if isinstance(doc, did_web.DIDDocument) and doc.id == issuer:
                publishes_ml = publishes_ml or doc.publishes_mldsa_assertion_key(issuer)
                publishes_slh = publishes_slh or doc.publishes_slhdsa128_assertion_key(issuer)
        published_ml_suite = data_integrity_hybrid.CRYPTOSUITE_MLDSA44
        if found.mldsa is not None:
            try:
                published_ml_suite = data_integrity_hybrid.mldsa_suite_of_public(found.mldsa)
            except ValueError:
                pass
        for published, suite in (
            (publishes_ml, published_ml_suite),
            (publishes_slh, data_integrity_hybrid.CRYPTOSUITE_SLHDSA128),
        ):
            if published and suite not in suites:
                suites.append(suite)
        request: Dict[str, Any] = {
            "op": "signature" if any_window else "validate",
            "list": lst,
            "issuer": issuer,
            "now": _time_text(moment),
            "clockSkewSeconds": skew,
            "ed25519Key": ed,
            "mldsaKey": b64(found.mldsa),
            "slhdsa128Key": b64(found.slhdsa128),
        }
        # Always said: the core requires the proof when it is left out.
        request["requirePostQuantum"] = bool(require_post_quantum)
        if suites:
            request["requireSuites"] = suites
        res = _corecall.call("status_list_rules", request)
    except (_corecall.CoreError, TypeError, ValueError, KeyError, RecursionError):
        return False
    return bool(res["ok"])


def _fetch_status_list(
    url: str,
    status_fetch: Optional[Callable[[str], Dict[str, Any]]],
    source: _KeySource,
    validate: Optional[Callable[[Dict[str, Any]], bool]] = None,
) -> Optional[Dict[str, Any]]:
    """The status list credential at ``url``, or None when it cannot be had:
    offline (no fetcher and no DID resolution), the fetch time budget spent,
    or a failed fetch. The core reads a missing list as status_unavailable.

    With the shared fetcher, ``validate`` decides which lists it caches: only
    a list that passes the core's checks is kept, so a bad list is fetched
    again next time instead of being served from the cache. So is a kept one
    that passes no longer, as when its issuer changed keys. A ``status_fetch``
    that ends in the shared fetcher says so with ``shares_cache``, and is told
    the same. One that holds ``fetch_hosts`` itself says ``checks_hosts``."""
    if status_fetch is None and not source._allow_resolution:
        return None
    if source.remaining() <= 0:
        source.list_not_asked_for = True
        return None
    checks: Dict[str, Any] = {"validate": validate, "usable": validate}
    try:
        if source.fetch_hosts and getattr(status_fetch, "checks_hosts", False) is not True:
            check_list_url(url, source.fetch_hosts)
        if getattr(status_fetch, "shares_cache", False) is True:
            fetched = status_fetch(url, timeout=source.remaining(), **checks)
        elif status_fetch is not None:
            fetched = status_fetch(url)
        else:
            from vouch.net.fetch import default_fetcher

            fetched = default_fetcher().get(url, timeout=source.remaining(), **checks)
    except Exception as e:  # noqa: BLE001 - any fetch failure fails closed
        logger.debug("status list fetch failed: %s", type(e).__name__)
        return None
    return fetched if isinstance(fetched, dict) else None


#: The refusal for a did:key issuer the caller neither pinned nor listed
#: (the same words in every SDK).
REASON_UNPINNED_DID_KEY = (
    "the issuer is a did:key that was not pinned or listed: pass its key, or list its DID "
    "in the trusted roots"
)


def _resolver_names(source: "_KeySource", did: str) -> bool:
    """True when the caller's key resolver answers for ``did``."""
    resolver = source._resolver
    if resolver is None:
        return False
    try:
        return resolver(did) is not None
    except Exception:  # noqa: BLE001 - a resolver that fails names nothing
        return False


def _verified(credential: Any, **options: Any) -> VerifyOutcome:
    """:func:`_verify_core`, which also says whether a missing key was looked for."""
    outcome = _verify_core(credential, **options)
    source: _KeySource = options["source"]
    outcome.key_not_listed = outcome.reason in _NO_KEY_REASONS and source.read_them_all()
    return outcome


def _verify(credential: Any, **options: Any) -> VerifyOutcome:
    """:func:`_verify_core`, inside a ``vouch.verify`` span when telemetry is
    on (vouch.telemetry). The span carries the decision and its fixed reason;
    the issuer, action, credential id and proof suite only when valid."""
    from vouch import telemetry

    if not telemetry.enabled():
        return _verified(credential, **options)
    if _SPAN_HELD.get():
        # verify() records this one itself. A verification that starts
        # inside it, in a resolver say, records its own.
        token = _SPAN_HELD.set(False)
        try:
            return _verified(credential, **options)
        finally:
            _SPAN_HELD.reset(token)
    with telemetry.operation("vouch.verify", "verify") as op:
        outcome = _verified(credential, **options)
        _record_decision(op, outcome)
        return outcome


def _record_decision(op: Any, outcome: VerifyOutcome) -> None:
    """Put one verification's decision on its span: the decision and its
    fixed reason; the issuer, action, credential id and proof suite only
    when valid."""
    from vouch import telemetry

    op.decision(outcome.valid, outcome.reason)
    passport = outcome.passport
    if outcome.valid and passport is not None:
        op.set(telemetry.ATTR_DID, telemetry.showable_text(passport.issuer or None, "<did>"))
        op.set(telemetry.ATTR_ACTION, telemetry.showable_action(passport.action))
        op.set(
            telemetry.ATTR_CREDENTIAL_ID,
            telemetry.showable_text(passport.credential_id, "<credential>"),
        )
        op.set(telemetry.ATTR_PROOF, telemetry.proof_suite(passport.raw_credential))


def _verify_core(
    credential: Any,
    *,
    explicit_key: Any,
    explicit_ml_key: Any,
    source: _KeySource,
    trusted_root: Optional[Any],
    moment: datetime,
    skew: Union[int, float],
    require_post_quantum: bool,
    explicit_slh_key: Any = None,
    require_suites: Optional[Iterable[str]] = None,
    expected_resource: Optional[str],
    check_status: bool,
    status_fetch: Optional[Callable[[str], Dict[str, Any]]],
    replay_store: Optional[Any],
    max_depth: Optional[int],
    max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
    trusted_issuers: Optional[Mapping[str, Any]] = None,
    chain_outside_roots: bool = True,
    callers_by_name: Sequence[str],
    pin_did_key: bool = False,
    as_grant: bool = False,
    revoked_list: Optional[str] = None,
    clock: Optional[Callable[[], datetime]] = None,
    status_ends: Optional[Dict[str, int]] = None,
    under_pinned_card: bool = False,
) -> VerifyOutcome:
    """One verification. Every rule runs in the Rust core (``vouch._core``,
    the decision in core/vouch-core/src/decision.rs, the same code every
    Vouch Protocol SDK runs). This function does the host's part, in order:

      1. Ask the core what has to be fetched. Every check that needs nothing
         fetched runs first (the shape, the trusted issuers, the proofs' own
         fields, and for a delegation chain the 1 MiB guard, the depth
         budget, the trusted roots and the link fields); a refusal there
         fetches nothing.
      2. Find the delegation chain's grant issuers' keys from the trusted
         root down, and have the core verify the chain. A grant issuer's
         resolver is asked, and its DID document fetched, only after every
         grant above it has verified.
      3. Find the issuer's own keys (unless the caller handed them over) and
         ask for the decision without status.
      4. Fetch the status lists the core names (only for a credential whose
         signatures and chain verified), and decide again with them.
      5. Accept a short-lived credential once (the replay store).

    ``trusted_issuers`` (a verifier that requires a trusted issuer) is the
    only set of issuers accepted. With trusted roots named, a credential
    without a delegation chain is accepted only from a root
    (``delegation_chain_required``) unless ``chain_outside_roots`` is False
    (the guard, which applies its own trust rule).

    ``callers_by_name`` are the callers a policy names one by one
    (``DecisionInput::callers_by_name`` in the core), or none with no policy.
    It has no default: the core gives no answer that rests on them unsent.

    With ``pin_did_key`` (the public verifiers), a did:key issuer is accepted
    only when the caller pinned or listed it: its key was handed over, a
    trusted key or the key resolver names it, it is a trusted issuer, it is
    one of the trusted roots, or its delegation chain starts at one. Naming
    trusted roots does not lift the rule for anyone else. A did:key
    carries its own key, so without this anyone could make one and be
    accepted (``REASON_UNPINNED_DID_KEY``).

    Finding keys and lists takes time, so each decision after one, and the
    mark in the replay store, reads the time again from ``clock``. When the
    caller fixed the time (``clock`` is None), every decision and the mark use
    ``moment``. The one exception is the check right after the replay store
    answers: a shared store forgets a key in real time, so there the time
    this check has taken, to the microsecond, is added to ``moment``. A credential that
    ends while it is being checked is refused, and so is one whose status
    list stops counting meanwhile.

    ``status_ends``, when given, is filled with the last moment each status
    list used still counts (:func:`_status_ends`), so a caller with more steps
    to run (the guard) can judge them again later.
    """
    started = time.monotonic()

    def later() -> datetime:
        return clock() if clock is not None else moment

    def after_store() -> datetime:
        if clock is not None:
            return clock()
        return moment + timedelta(seconds=time.monotonic() - started)

    cred = _parse_credential(credential)
    if cred is None:
        return _refuse("the credential is not a JSON object")

    # Caller configuration is checked first, so a bad setting is an error
    # whatever the credential holds.
    from vouch.replay import check_replay_window

    check_replay_window(max_replay_window)
    root_keys, root_dids = _resolve_roots(trusted_root)
    for did, key in root_keys.items():
        source._trusted.setdefault(did, key)
    source.pin_roots(root_dids)

    request: Dict[str, Any] = {
        # A credential received as text goes to the core as that text, so
        # the core's one strict reader decides on the bytes the issuer signed
        # (a member named twice is refused, as in every SDK).
        "credential": _credential_text(credential) or cred,
        "now": _micro(moment),
        "clockSkewSeconds": skew,
        "requirePostQuantum": bool(require_post_quantum),
        "checkStatus": bool(check_status),
        "maxReplayWindowSeconds": max_replay_window,
    }
    if root_dids is not None:
        request["trustedRoot"] = root_dids
        if not chain_outside_roots:
            request["chainRequiredOutsideRoots"] = False
    request["callersByName"] = list(callers_by_name)
    if expected_resource is not None:
        request["expectedResource"] = expected_resource
    if max_depth is not None:
        request["maxDepth"] = max_depth
    if trusted_issuers is not None:
        request["trustedKeys"] = {did: _jwk_text(key) for did, key in trusted_issuers.items()}
        request["requireTrustedIssuer"] = True
    explicit = explicit_key is not None
    if explicit:
        request["publicKey"] = _key_text(explicit_key)
    if explicit_ml_key is not None:
        ml = _coerce_mldsa_public_key(explicit_ml_key)
        if ml is not None:
            request["mldsaPublicKey"] = multikey.encode_mldsa_public(ml)
        else:
            # A key in the retired "z" spelling goes to the core as written,
            # so the refusal names the spelling, as in every language.
            request["mldsaPublicKey"] = _retired_or_false(explicit_ml_key)
    if explicit_slh_key is not None:
        slh = _coerce_slhdsa128_public_key(explicit_slh_key)
        if slh is not None:
            request["slhdsa128PublicKey"] = multikey.encode_slhdsa128_public(slh)
        else:
            request["slhdsa128PublicKey"] = _retired_or_false(explicit_slh_key)
    suites = _required_suites(require_suites)
    if suites:
        request["requireSuites"] = suites
    if as_grant:
        request["credentialRole"] = "grant"
    if under_pinned_card:
        # A guard that pins the owner of the call's job card: an agent below
        # the card whose ML-DSA key is not known is checked on Ed25519.
        request["mldsaMayBeUncheckedUnderCard"] = True

    # 1. Everything that needs nothing fetched.
    plan = _ask("verify_inputs_needed", dict(request, phase="documents"))
    if isinstance(plan, str):
        return _refuse(plan)
    if plan["refusal"] is not None:
        return _refusal_of(plan, plan["refusal"])
    wanted = set(plan["dids"])

    # 2. The delegation chain, from its trusted root down, before the
    # issuer's own key is looked up.
    supplied = _Supplied()
    issuer = _issuer_did(cred) or ""
    signers = _signers(cred)
    if signers:
        chain = _chain_answer(request, signers, source, supplied, wanted)
        if isinstance(chain, str):
            return _refuse(chain)
        if chain["reason"] is not None:
            return _refusal_of(chain, chain["reason"])

    # 3. The issuer's keys, then the decision without status.
    if not explicit:
        _supply(source, issuer, supplied, wanted)
    else:
        # A handed-over Ed25519 key does not turn off what the post-quantum
        # lookups, or the issuer's DID document, require of the issuer.
        _supply_post_quantum(source, issuer, supplied)
        _supply_document(source, issuer, supplied, wanted)
    first = dict(supplied.into(request), checkStatus=False, now=_micro(later()))
    if revoked_list is not None:
        # The policy's own revoked list, as text: the core reads it.
        first["revokedList"] = revoked_list
    decision = _ask("verify_decision", first)
    if isinstance(decision, str):
        return _refuse(decision)
    if not decision["valid"]:
        return _refusal_of(decision, decision["reason"] or "the credential did not verify")
    if (
        pin_did_key
        and issuer.startswith("did:key:")
        and not explicit
        and trusted_issuers is None
        # Named roots lift the rule only for a root itself, or for an issuer
        # a root's delegation chain vouches for. A credential that names a
        # parent grant by digest alone carries no such proof.
        and not signers
        and (root_dids is None or issuer not in root_dids)
        and issuer not in source._trusted
        and not _resolver_names(source, issuer)
    ):
        return _refuse(REASON_UNPINNED_DID_KEY)

    # 4. Status lists, only for a credential whose signatures and chain
    # verified: the credential's own, then every grant's.
    ends: Dict[str, int] = {}
    if check_status:
        full = supplied.into(request)
        lists = _ask("verify_inputs_needed", dict(full, phase="statusLists"))
        if isinstance(lists, str):
            return _refuse(lists)
        if lists["refusal"] is not None:
            return _refusal_of(lists, lists["refusal"])
        if lists["statusLists"]:
            fetched: Dict[str, Any] = {}
            for url in lists["statusLists"]:
                status_list_credential = _fetch_status_list(
                    url,
                    status_fetch,
                    source,
                    validate=lambda lst: _status_list_passes(
                        lst,
                        source,
                        [issuer] + signers,
                        moment,
                        skew,
                        require_post_quantum,
                        suites,
                        named_keys=lists.get("namedKeys"),
                    ),
                )
                if status_list_credential is not None:
                    fetched[url] = status_list_credential
            # A list may be signed with another key of its issuer than the
            # one the credential used: its DID document is needed too. The
            # document is fetched even when the Ed25519 key was pinned, so a
            # post-quantum key it publishes is required on its lists.
            for did in [issuer] + signers:
                if source.reads(did) and did not in supplied.documents:
                    doc = source._document(did)
                    if doc is not None:
                        supplied.documents[did] = (
                            doc.raw if isinstance(doc, did_web.DIDDocument) else doc
                        )
            decision = _ask(
                "verify_decision",
                dict(supplied.into(request), statusLists=fetched, now=_micro(later())),
            )
            if isinstance(decision, str):
                return _refuse(decision)
            if not decision["valid"]:
                return _refusal_of(decision, decision["reason"] or "the credential did not verify")
            ends = _status_ends(fetched, skew)
            if status_ends is not None:
                status_ends.update(ends)

    # A credential given as text is read by the core alone: the passport
    # carries the core's reading of the intent and window, never this
    # module's own parse of the same text.
    passport = _passport(
        cred, decision["passport"], from_core=isinstance(request["credential"], str)
    )

    # 5. Accept each short-lived credential once. A credential valid longer
    # than the replay window is meant to be shown again and is not
    # remembered (so the store never keeps anything past that window).
    replay = decision.get("replay")
    if replay_store is not None and replay and replay.get("singleUse"):
        refusal = _mark_used(replay_store, replay, later())
        if refusal is not None:
            return _refuse(refusal)
        # A store keeps a key until its credential ends, so its answer counts
        # only up to then. A status list counts only up to its own end.
        now = after_store()
        if _has_ended(cred, now, skew):
            return _refuse(REASON_EXPIRED)
        ended_list = _status_refusal(cred, ends, now)
        if ended_list is not None:
            return _refuse(ended_list)

    issuer_key = decision.get("issuerKey")
    outcome = VerifyOutcome(
        True,
        passport,
        None,
        _coerce_ed25519_public_key(issuer_key) if isinstance(issuer_key, str) else None,
    )
    # The ML-DSA key its proof held under, for the guard's workspace check.
    ml = decision.get("issuerMldsaKey")
    outcome._issuer_mldsa_key = _coerce_mldsa_public_key(ml) if isinstance(ml, str) else None
    # Who was checked on Ed25519 alone, for a guard's answer and its log.
    outcome._one_signature = tuple(decision.get("oneSignature") or ())
    outcome._mldsa_not_checked = tuple(decision.get("mldsaNotChecked") or ())
    return outcome


def _mark_used(replay_store: Any, replay: Dict[str, Any], moment: datetime) -> Optional[str]:
    """Mark one credential used (``replay`` is the core's ``{"key",
    "expiresAt"}``): None the first time, else the refusal."""
    from vouch.replay import ReplayStoreError

    mark = getattr(replay_store, "check_and_mark_sync", None)
    if not callable(mark):
        return "the replay store has no synchronous check-and-mark"
    try:
        first_use = mark(replay["key"], replay["expiresAt"], moment.timestamp())
    except (ReplayStoreError, TypeError, ValueError):
        return "the replay store could not answer"
    if first_use is not True:
        return REASON_REPLAYED
    return None


def _passport(
    cred: Dict[str, Any], found: Dict[str, Any], from_core: bool = False
) -> CredentialPassport:
    """The passport of a verified credential, from the core's: for a
    credential handed over as an object, its own intent object and the
    credential itself are kept, so a caller reads exactly what it handed
    over; for one handed over as text (``from_core``), the intent and the
    validity window are the core's reading of the signed text."""
    chain = [
        CredentialDelegationLink(
            issuer=link["issuer"],
            subject=link["subject"],
            intent=link["intent"],
            valid_from=link["validFrom"],
            valid_until=link["validUntil"],
            parent_proof_value=link["parentProofValue"],
        )
        for link in found["delegationChain"]
    ]
    return CredentialPassport(
        sub=found["sub"],
        issuer=found["issuer"],
        valid_from=found["validFrom"] if from_core else cred["validFrom"],
        valid_until=found["validUntil"] if from_core else cred["validUntil"],
        credential_id=found["credentialId"],
        intent=found["intent"] if from_core else cred["credentialSubject"]["intent"],
        raw_credential=cred,
        reputation_score=found["reputationScore"],
        delegation_chain=chain,
        parent_grant_digest=found["parentGrantDigest"],
        key_named_by=found.get("keyNamedBy"),
    )


# ---------------------------------------------------------------------------
# One-line verification (the receiving-side counterpart to vouch.sign_tools)
# ---------------------------------------------------------------------------


@renamed(trusted_roots="trusted_root")
def verify(
    credential: Optional[Union[Dict[str, Any], str]] = None,
    public_key: Optional[Union[Ed25519PublicKey, str]] = None,
    *,
    allow_did_resolution: bool = True,
    key_resolver: Optional[Callable[[str], Any]] = None,
    trusted_root: Union[None, str, Iterable[str], Mapping[str, Any]] = None,
    mldsa_public_key: Optional[Union[bytes, str]] = None,
    now: Optional[datetime] = None,
    expected_resource: Optional[str] = None,
    check_status: bool = True,
    replay_store: Optional[Any] = None,
    require_post_quantum: Optional[bool] = None,
    status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
    max_depth: Optional[int] = None,
    clock_skew_seconds: int = 30,
    mldsa_key_resolver: Optional[Callable[[str], Any]] = None,
    max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
    fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
    did_webvh_record: Optional[Any] = None,
    did_log_fetcher: Optional[Callable[[str], Any]] = None,
    policy: Optional[Any] = None,
    require_pinned_did_key: bool = True,
    slhdsa128_public_key: Optional[Union[bytes, str]] = None,
    require_suites: Optional[Iterable[str]] = None,
    slhdsa128_key_resolver: Optional[Callable[[str], Any]] = None,
    as_grant: bool = False,
    revoked_list: Optional[str] = None,
    fetch_hosts: Collection[str] = (),
    _list_ends: Optional[Dict[str, int]] = None,
    _mldsa_key_error: bool = False,
    _callers_by_name: Sequence[str] = (),
) -> VerifyOutcome:
    """Verify a Vouch Credential in one line.

    The receiving-side counterpart to ``vouch.sign_tools`` / ``vouch.sign_intent``::

        ok, passport = vouch.verify(credential)
        ok, passport = vouch.verify(credential, trusted_root="yourcompany.com")

    Args:
      credential: a Vouch Credential dict or JSON string. If ``None``, verifies
        the credential most recently signed in this execution context
        (``vouch.current_credential()``) - handy right after a protected call.
      public_key: an optional Multikey/JWK/``Ed25519PublicKey`` for OFFLINE
        verification. If omitted, the issuer's key is found from its DID
        (did:key offline, when pinned or listed; did:web through its DID
        document; did:webvh through its verified log). A key given here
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
      trusted_root: who you trust to start a delegation chain: one DID, a
        list of DIDs, or a ``{did: key}`` map (a bare domain means its
        did:web). When omitted there are none, and a chained credential is
        refused. An empty list trusts nobody.
      mldsa_public_key: the issuer's ML-DSA key for a post-quantum proof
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
        example ``vouch.replay.RedisReplayStore``). False turns it off.
      now, expected_resource, check_status, require_post_quantum,
      status_fetch, max_depth, clock_skew_seconds, mldsa_key_resolver,
      max_replay_window, fetch_budget_seconds: see :meth:`Verifier.verify`;
      every one is passed through.
      policy: a :class:`vouch.policy.Policy`, :class:`vouch.policy.Rules`, a
        policy file path or a policy dict. Its ``trust``, ``credential``,
        ``checks``, ``network`` and ``rules`` sections then apply too (see :func:`_policy_options`): the
        issuer must be one the policy trusts, the credential must fit its
        size, lifetime, resource and chain rules, and when the policy has
        rules its action, target and resource must be allowed by them, as in
        a guard. Under rules the target must be the policy's own ``target``
        when it names one, and the resource is one name with no ``*``, unless
        it is a tool's whole arguments as canonical JSON. A rules section
        with no rule allows nothing, and so do rules that did not load. The
        rules are checked once the credential has verified. A rule whose
        freshness tier needs a live session, a fresh intent seal or a
        written authority check refuses, as only a guard sees those, and a
        status list older than the tier's ``statusMaxAge`` is not used. Its
        clock skew, post-quantum, status, DID resolution, fetch budget and
        replay store settings are used. Arguments given here still apply
        where they are stricter.
        With ``credential.maxGrantLifetime``, every grant the credential
        carries (and the credential itself, with ``as_grant``) must end, and
        last no longer than that; its signature is checked first.
        Without a policy, ``verify`` uses only its arguments. A policy that
        names the issuer (or sets ``allowAnyIssuer``) pins a did:key issuer.
      require_pinned_did_key: a did:key issuer is accepted only when its key
        is passed, or ``key_resolver`` or ``trusted_root`` names it (default
        True). Anyone can make a did:key, so pass False only when your own
        code decides which issuers to trust after this call.
      as_grant: check the credential as a delegation grant on its own (a
        grant may leave ``intent.target`` out); see :meth:`Verifier.verify`.
        With a policy, a grant (a credential whose intent names a
        ``delegatee``) is accepted only this way: a grant is never the
        credential for a call, so without ``as_grant`` it is refused. And
        with ``as_grant``, a credential that is not a grant is refused. With
        ``as_grant``, the policy checks who signed the grant and its
        signature. When the policy has rules, the grant must name the
        policy's own ``target`` (or no target), and rules that allow
        nothing refuse it. The policy's rules apply to each call made
        under it.
      revoked_list: the text of a revoked list (the file ``vouch revoke``
        keeps). What it names is refused, and so is everything when the text
        is not such a list. It counts beside the policy's own.
      fetch_hosts: the only hosts to fetch DID documents and status lists
        from. With a policy that names some too, a host must be in both.
      _list_ends: private, for the chain checks in this package only (not a
        supported option); see :meth:`Verifier.verify`.
      _mldsa_key_error: private, for the callers in this package that say
        themselves which ML-DSA key is missing (not a supported option): the
        Ed25519 key was given and no ML-DSA key, so raise
        :class:`MissingMLDSAKeyError` as :meth:`Verifier.verify` does.

    Which signatures: the Ed25519 signature is always needed, and every other
    signature the credential carries (ML-DSA, SLH-DSA) must check out too.
    Giving ``mldsa_public_key`` or ``slhdsa128_public_key`` makes that
    signature required, and so does a DID document that publishes the key,
    or a key pinned in the policy, whatever ``require_post_quantum`` says.
    ``require_post_quantum`` (on by default) needs one of the two: a
    credential signed with the Ed25519 key alone is refused. Left out, it is
    True, or with ``policy`` the policy's ``credential.requirePostQuantum``
    (true unless the file says false). Pass ``require_post_quantum=False``
    to accept a credential with the Ed25519 proof alone from an issuer whose
    post-quantum key is not known. ``require_suites`` names the proofs
    needed. A credential that carries an ML-DSA proof is checked with its
    key, also with the opt-out: when no ML-DSA key for its issuer is given
    or published, it is refused with "no ML-DSA key to check the
    post-quantum proof with" (:class:`Verifier` raises
    :class:`MissingMLDSAKeyError` there instead).

    Returns:
      ``(is_valid, CredentialPassport | None)``, with ``.reason`` when not
      valid.

    Raises:
      vouch.exceptions.PolicyError: ``policy`` is a path or dict that does
        not load.

    Example:
      ```python
      import vouch
      from vouch import AgentIdentity

      agent = AgentIdentity(persist=False)
      credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
      mldsa = agent.signer.public_key_mldsa_multikey()  # checks the post-quantum proof
      ok, passport = vouch.verify(credential, agent.public_key_jwk, mldsa_public_key=mldsa)
      print(ok, passport.issuer == agent.did)  # True True
      ```
    """
    if credential is None:
        # Lazy import avoids a hard dependency cycle at module load time.
        from vouch.autosign import current_credential

        credential = current_credential()
        if credential is None:
            return _refuse("there is no credential to verify")

    rules: Any = None
    freshness: Any = None
    target: Optional[str] = None
    grant_limit: Optional[float] = None
    too_long = False
    if policy is not None:
        from vouch.policy._revoked import joined

        options = _policy_options(
            policy,
            credential,
            public_key=public_key,
            mldsa_public_key=mldsa_public_key,
            slhdsa128_public_key=slhdsa128_public_key,
            key_resolver=key_resolver,
            trusted_root=trusted_root,
            replay_store=replay_store,
            grant=as_grant and _names_delegatee(credential),
        )
        if isinstance(options, str):
            return _refuse(options)
        if not as_grant and _names_delegatee(credential):
            # A grant hands authority on to its delegatee, which signs its own
            # credential for each call: a grant is never the credential for a
            # call, as a guard reading the same policy says too.
            return _refuse(REASON_POLICY_GRANT)
        if as_grant and not _names_delegatee(credential):
            # Checked as a grant, a credential must be one: a call credential
            # never escapes the policy's rules this way.
            return _refuse(REASON_POLICY_NOT_GRANT)
        rules = options["rules"]
        _callers_by_name = [*options["callers_by_name"], *_callers_by_name]
        freshness = options["freshness"]
        target = options["target"]
        public_key = options["public_key"]
        mldsa_public_key = options["mldsa_public_key"]
        slhdsa128_public_key = options["slhdsa128_public_key"]
        key_resolver = options["key_resolver"]
        trusted_root = options["trusted_root"]
        replay_store = options["replay_store"]
        clock_skew_seconds = options["clock_skew_seconds"]
        if require_post_quantum is None:
            require_post_quantum = options["require_post_quantum"]
        else:
            require_post_quantum = require_post_quantum or options["require_post_quantum"]
        # The suites the policy requires are added to the ones asked for here.
        require_suites = list(require_suites or ()) + [
            suite for suite in options["require_suites"] if suite not in (require_suites or ())
        ]
        check_status = check_status and options["check_status"]
        revoked_list = joined(options["revoked_list"], revoked_list)
        allow_did_resolution = allow_did_resolution and options["allow_did_resolution"]
        fetch_budget_seconds = min(fetch_budget_seconds, options["fetch_budget_seconds"])
        if options["issuer_listed"]:
            require_pinned_did_key = False
        mldsa_key_resolver = _first_answer(options["mldsa_key_resolver"], mldsa_key_resolver)
        slhdsa128_key_resolver = _first_answer(
            options["slhdsa128_key_resolver"], slhdsa128_key_resolver
        )

        fetch_hosts = in_both(options["fetch_hosts"], as_hosts(fetch_hosts))
        grant_limit = options["max_grant_lifetime"]
        if grant_limit is not None:
            from vouch.policy import grant_too_long

            claimed = _grant_windows(options["credential"], as_grant)
            if grant_too_long(claimed, grant_limit) is not None:
                # The signature is checked first, and nothing is marked used:
                # a forged grant is refused as forged, and a real one that is
                # too long is refused for that.
                replay_store = False
                too_long = True

    if require_post_quantum is None:
        # The default of Verifier.verify itself (under the wrapper that
        # refuses old option names).
        verify_of = inspect.unwrap(Verifier.verify)
        require_post_quantum = verify_of.__kwdefaults__["require_post_quantum"]
    # One set of options for every verification below, so none is left out of one.
    given: Dict[str, Any] = dict(
        public_key=public_key,
        clock_skew_seconds=clock_skew_seconds,
        key_resolver=key_resolver,
        trusted_root=trusted_root,
        mldsa_public_key=mldsa_public_key,
        allow_did_resolution=allow_did_resolution,
        require_post_quantum=require_post_quantum,
        expected_resource=expected_resource,
        check_status=check_status,
        status_fetch=status_fetch,
        max_depth=max_depth,
        mldsa_key_resolver=mldsa_key_resolver,
        max_replay_window=max_replay_window,
        fetch_budget_seconds=fetch_budget_seconds,
        did_webvh_record=did_webvh_record,
        did_log_fetcher=did_log_fetcher,
        require_pinned_did_key=require_pinned_did_key,
        slhdsa128_public_key=slhdsa128_public_key,
        require_suites=require_suites,
        slhdsa128_key_resolver=slhdsa128_key_resolver,
        as_grant=as_grant,
        revoked_list=revoked_list,
        fetch_hosts=fetch_hosts,
        _list_ends=_list_ends,
        _callers_by_name=_callers_by_name,
    )

    def decide() -> VerifyOutcome:
        try:
            if rules is not None:
                outcome = _verified_under_rules(
                    credential, given, rules, freshness, target, now, replay_store, as_grant
                )
            else:
                outcome = Verifier.verify(credential, now=now, replay_store=replay_store, **given)
        except MissingMLDSAKeyError:
            if _mldsa_key_error:
                raise
            # The one-line verify refuses it, as vouch.AgentIdentity.verify
            # and the other languages do, with or without the opt-out.
            return _refuse(_REASON_NO_MLDSA_KEY)
        return _held_to_grant_limit(outcome, grant_limit, too_long, as_grant)

    if rules is not None:
        return _decided_once(decide)
    return decide()


def _held_to_grant_limit(
    outcome: VerifyOutcome, grant_limit: Optional[float], too_long: bool, as_grant: bool
) -> VerifyOutcome:
    """``outcome``, or the refusal when a policy's
    ``credential.maxGrantLifetime`` (``grant_limit``) refuses a grant of a
    credential that verified: one the credential carries, or the credential
    itself with ``as_grant``. ``too_long`` says the windows as written already
    broke it (nothing was marked used then)."""
    if grant_limit is None or not outcome[0]:
        return outcome
    from vouch.policy import grant_too_long

    passport = outcome[1]
    verified = [(link.valid_from, link.valid_until) for link in passport.delegation_chain]
    if as_grant:
        verified.append((passport.valid_from, passport.valid_until))
    if too_long or grant_too_long(verified, grant_limit) is not None:
        return _refuse(REASON_POLICY_GRANT_LIFETIME)
    return outcome


def _verified_under_rules(
    credential: Any,
    given: Dict[str, Any],
    rules: Any,
    freshness: Any,
    target: Optional[str],
    now: Optional[datetime],
    replay_store: Optional[Any],
    as_grant: bool = False,
) -> VerifyOutcome:
    """One verification under a policy's rules and its ``target``, as in a
    guard: the credential is verified first and not marked used, so one that
    does not verify learns nothing of the rules. Then :func:`_refusal_under`
    decides, and only a credential it allows is marked used, so one it
    refuses can still be used once.

    The time is read again as :func:`_verify_core` reads it: when the caller
    did not fix it, each decision and the mark read the clock, and a
    credential (or a status list it used) that ends while it is being
    checked is refused after the store answers."""
    started = time.monotonic()
    moment = timefmt.resolve_now(now)

    def later() -> datetime:
        return timefmt.resolve_now() if now is None else moment

    def after_store() -> datetime:
        if now is None:
            return timefmt.resolve_now()
        return moment + timedelta(seconds=time.monotonic() - started)

    given = dict(
        given,
        status_fetch=_rules_status_fetch(
            given, rules, freshness, credential, target, as_grant, moment
        ),
    )
    # The caller's own map, when it gave one, is filled too.
    ends: Optional[Dict[str, int]] = given.get("_list_ends")
    if ends is None:
        ends = {}
        given["_list_ends"] = ends
    outcome = Verifier.verify(credential, now=now, replay_store=False, **given)
    passport = outcome.passport
    if not outcome.valid or passport is None:
        return outcome
    refusal = _refusal_under(
        rules,
        freshness,
        target,
        passport.intent,
        passport.issuer,
        as_grant,
        chain=_agents_of(passport),
    )
    if refusal is None:
        refusal = _use_once(
            passport.raw_credential,
            replay_store,
            given["clock_skew_seconds"],
            given["max_replay_window"],
            later,
            after_store,
            ends,
        )
    return outcome if refusal is None else _refuse(refusal)


def _rules_status_fetch(
    given: Dict[str, Any],
    rules: Any,
    freshness: Any,
    credential: Any,
    target: Optional[str],
    as_grant: bool,
    moment: datetime,
) -> Optional[Callable[..., Any]]:
    """The status fetch for a check under a policy's rules, as a guard makes
    it: the tier of the rule that allows the call is worked out before the
    status list is fetched, and a list older than that tier's
    ``statusMaxAge`` is not used. Offline (no ``status_fetch`` given and no
    DID resolution) it stays None, so nothing is fetched and a status that
    cannot be read refuses, as in a guard. ``given`` holds
    ``check_status``, ``status_fetch`` and ``allow_did_resolution``."""
    base = given.get("status_fetch")
    offline = base is None and not given.get("allow_did_resolution")
    if not given.get("check_status") or freshness is None or offline:
        return base
    tier = _allowing_tier(rules, freshness, credential, target, as_grant)
    return _status_fetch_within(base, freshness.tier(tier).status_max_age, moment)


def _allowing_tier(
    rules: Any, freshness: Any, credential: Any, target: Optional[str], as_grant: bool
) -> str:
    """The freshness tier of the rule that allows the credential's call, read
    before it is verified (the rules check the verified intent again after),
    else the policy's ``defaultTier``. A grant is not a call: it takes the
    default tier."""
    from vouch.guard._engine import _claimed_chain

    tier = freshness.default_tier
    cred = _parse_credential(credential)
    subject = cred.get("credentialSubject") if cred is not None else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    said = [intent.get(key) if isinstance(intent, dict) else None for key in _RULE_KEYS]
    if as_grant or cred is None or not all(isinstance(value, str) and value for value in said):
        return tier
    action, claimed_target, resource = said
    decision = rules.check(_issuer_did(cred) or "", action, target or claimed_target, resource)
    if not decision.allow:
        return tier
    chain = [did for did in _claimed_chain(cred) if isinstance(did, str)]
    return rules.strictest_tier(
        decision.tier, action, target or claimed_target, resource, chain, tier
    )


def _agents_of(passport: CredentialPassport) -> List[str]:
    """The DIDs of a verified credential's delegation chain, root first."""
    return [did for link in passport.delegation_chain for did in (link.issuer, link.subject)]


def _status_fetch_within(
    base: Optional[Callable[..., Any]], max_age: float, moment: datetime
) -> Callable[..., Dict[str, Any]]:
    """A status list fetch that refuses a list older than ``max_age``
    seconds at ``moment``, as a guard's fetch does for a tier's
    ``statusMaxAge``. It fetches with ``base`` when given, else with the
    shared fetcher. A fetch that shares a cache (the shared one, or a
    ``base`` that says ``shares_cache``) keeps only a list young enough."""
    from vouch.guard._engine import _check_age

    def young(document: Any) -> bool:
        try:
            _check_age(document, moment, max_age)
        except ValueError:
            return False
        return True

    def fetch(url: str, **options: Any) -> Dict[str, Any]:
        usable = options.get("usable")

        def wanted(doc: Any) -> bool:
            return young(doc) and (usable is None or usable(doc))

        if base is None:
            from vouch.status.list import _default_fetch

            document = _default_fetch(
                url,
                validate=options.get("validate"),
                timeout=options.get("timeout"),
                usable=wanted,
            )
        elif getattr(base, "shares_cache", False) is True:
            # A fetch that shares a cache is told which lists the tier can
            # use, so it fetches afresh in place of serving an old one.
            document = base(url, **{**options, "usable": wanted})
        else:
            document = base(url)
        _check_age(document, moment, max_age)
        return document

    fetch.shares_cache = True  # type: ignore[attr-defined]
    fetch.checks_hosts = getattr(base, "checks_hosts", False)  # type: ignore[attr-defined]
    return fetch


def _grant_windows(cred: Dict[str, Any], as_grant: bool) -> List[Tuple[Any, Any]]:
    """The ``(validFrom, validUntil)`` of every grant a credential carries, as
    written, root first: each link's grant, then the credential itself when it
    is checked as a grant. Nothing here is verified yet."""
    windows: List[Tuple[Any, Any]] = []
    for link in _chain_of(cred) or []:
        grant = link.get("parentCredential") if isinstance(link, dict) else None
        source = grant if isinstance(grant, dict) else link
        if not isinstance(source, dict):
            windows.append((None, None))
            continue
        windows.append((source.get("validFrom"), source.get("validUntil")))
    if as_grant:
        windows.append((cred.get("validFrom"), cred.get("validUntil")))
    return windows


#: Refusals of ``vouch.verify(..., policy=)`` before any key is looked up.
REASON_POLICY_UNTRUSTED_ISSUER = "the policy does not trust this issuer"
REASON_POLICY_TOO_LARGE = "credential too large"
REASON_POLICY_KEY_NOT_PINNED = "the public key given is not the key the policy pins for this issuer"
REASON_POLICY_GRANT = (
    "a delegation grant is not a call credential: to check a grant, pass as_grant=True"
)
REASON_POLICY_NOT_GRANT = (
    "as_grant=True checks a delegation grant, and this credential is not one "
    "(its intent names no delegatee)"
)


def _names_delegatee(credential: Any) -> bool:
    """True when the credential's intent names a delegatee (with any value),
    so it is a grant. The guard reads it the same way."""
    cred = _parse_credential(credential)
    subject = cred.get("credentialSubject") if cred is not None else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    return isinstance(intent, dict) and "delegatee" in intent


def _same_ed25519(given: Any, pinned: Any) -> bool:
    """True when two Ed25519 public keys (Multikey, JWK or raw) are the same."""
    try:
        a = _coerce_ed25519_public_key(given)
        b = _coerce_ed25519_public_key(pinned)
    except Exception:  # noqa: BLE001 - an unusable key is not the pinned one
        return False
    if a is None or b is None:
        return False
    from cryptography.hazmat.primitives import serialization

    raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    return a.public_bytes(*raw) == b.public_bytes(*raw)


REASON_POLICY_LIFETIME = "credential lifetime is longer than the policy's credential.maxLifetime"
REASON_POLICY_NO_RESOURCE = "intent.resource is empty or unspecified (checks.requireResource)"
REASON_POLICY_CHAIN_REQUIRED = "delegation chain required"
REASON_POLICY_GRANT_LIFETIME = (
    "a grant lasts longer than the policy's credential.maxGrantLifetime, or has no end date"
)


def _first_answer(
    first: Optional[Callable[[str], Any]], second: Optional[Callable[[str], Any]]
) -> Optional[Callable[[str], Any]]:
    """A resolver that asks ``first`` (a policy's pinned keys) and, when it
    names nothing, ``second`` (the caller's)."""
    if first is None:
        return second
    if second is None:
        return first

    def resolve(did: str) -> Any:
        found = first(did)
        return found if found is not None else second(did)

    return resolve


def _within_policy(policy: Any, credential: Any, grant: bool = False) -> Union[str, Dict[str, Any]]:
    """The parsed credential, or (a string) the refusal when it breaks a rule
    of the policy's ``credential`` or ``checks`` section. No signature is
    checked here.

    A ``grant`` is no call: as in a guard, it may last longer than
    ``maxLifetime`` (a grant is made for days), and ``chain: required`` asks
    for the chain a call carries, which the first grant of a chain cannot.
    The size limit and ``requireResource`` hold a grant too."""
    if isinstance(credential, (bytes, bytearray)) and len(credential) > policy.credential.max_bytes:
        return REASON_POLICY_TOO_LARGE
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
    if not grant and lifetime > policy.credential.max_lifetime:
        return REASON_POLICY_LIFETIME
    subject = cred.get("credentialSubject")
    intent = subject.get("intent") if isinstance(subject, dict) else None
    resource = intent.get("resource") if isinstance(intent, dict) else None
    if policy.checks.require_resource and (
        not isinstance(resource, str) or resource.strip() in ("", "unspecified")
    ):
        return REASON_POLICY_NO_RESOURCE
    if not grant and policy.checks.chain == "required" and _chain_of(cred) is None:
        return REASON_POLICY_CHAIN_REQUIRED
    return cred


#: A credential checked under a policy's rules must say what they check.
REASON_POLICY_NO_INTENT = (
    "the credential does not say the action, target and resource the policy's rules check"
)


#: The rule that allows a call names a freshness tier whose checks only a
#: guard can make, because they need what comes with the call.
REASON_POLICY_GUARD_TIER = (
    "the rule that allows this needs a live session, a fresh intent seal or an authority "
    "check, which only a guard makes"
)


def _leaves_out_what_rules_check(intent: Any) -> bool:
    """True when ``intent`` does not name the action, target and resource
    (each a non-empty string) that a policy's rules check."""
    said = [intent.get(key) if isinstance(intent, dict) else None for key in _RULE_KEYS]
    return not all(isinstance(value, str) and value for value in said)


def _rules_refusal(
    rules: Any,
    freshness: Any,
    intent: Any,
    issuer: str,
    target: Optional[str] = None,
    *,
    chain: Sequence[str],
) -> Optional[str]:
    """Why ``rules`` do not allow a verified credential's intent for its
    issuer, or None when they do.

    As in a guard, the rules are checked for the policy's ``target`` (the
    service it guards) when it names one; :func:`_refusal_under` has already
    held the credential's target to it. The resource is one name, so a resource that holds ``*``
    (which a rule reads as a pattern for many names) is refused, unless it
    is a tool's whole arguments as canonical JSON (a guard takes ``*`` in an
    argument value as it is). The rule
    that allows it names a freshness tier (its own, else the policy's
    ``defaultTier``). A tier that needs a live session, a fresh intent seal
    or a written authority check cannot be checked here, so the credential
    is refused. The strictest tier counts: the caller's, or the one the policy
    asks of an agent in its ``chain``."""
    if _leaves_out_what_rules_check(intent):
        return REASON_POLICY_NO_INTENT
    action, claimed_target, resource = (intent[key] for key in _RULE_KEYS)
    if "*" in resource and not _all_arguments_text(resource):
        return REASON_POLICY_STAR
    from vouch.policy.rules import REASON_UNKNOWN_DID

    decision = rules.check(issuer, action, target or claimed_target, resource)
    if not decision.allow:
        if decision.reason == REASON_UNKNOWN_DID:
            return REASON_POLICY_NO_RULE_FOR_CALLER
        return str(decision.reason)
    # A tier that does not say whether it needs a live pass asks for one, as
    # a guard reads it once a vitals service is named: a freshness resolved
    # for a policy (``FreshnessPolicy.resolved``) says it on every tier, and
    # only an explicit False lets verify take the call.
    if freshness is not None:
        tier = rules.strictest_tier(
            decision.tier,
            action,
            target or claimed_target,
            resource,
            chain,
            freshness.default_tier,
        )
        if _guard_only(freshness.tier(tier, True)):
            return REASON_POLICY_GUARD_TIER
    return None


#: Rules that allow nothing (none written, or they did not load) allow no
#: call under any grant either.
REASON_POLICY_GRANT_RULES_ALLOW_NOTHING = (
    "the policy's rules allow nothing, so no call can be made under this grant"
)


def _grant_refusal(rules: Any) -> Optional[str]:
    """Why a verified delegation grant is refused under a policy's rules, or
    None. A grant checked as a grant (``as_grant``) is not a call, so the
    call rules of :func:`_rules_refusal` do not apply to it: its scope is
    held to the rules at each call made under it. Here rules that allow
    nothing refuse every grant (:func:`_refusal_under` has already checked
    its target)."""
    if not rules.ok or not any(rules.by_did.values()):
        return REASON_POLICY_GRANT_RULES_ALLOW_NOTHING
    return None


def _target_refusal(target: Optional[str], intent: Any, as_grant: bool) -> Optional[str]:
    """Why a verified credential's ``intent.target`` is not the policy's own
    ``target``, or None. A call must name it; a grant may also name no
    target, and then takes the policy's. With no ``target`` in the policy,
    any target is fine."""
    if target is None:
        return None
    claimed = intent.get("target") if isinstance(intent, dict) else None
    if claimed == target or (as_grant and claimed is None):
        return None
    if as_grant and not isinstance(claimed, str):
        return "the grant's intent.target is not a string"
    return f"intent.target is {_shown(claimed)}, this server is {target!r}"


def _refusal_under(
    rules: Any,
    freshness: Any,
    target: Optional[str],
    intent: Any,
    issuer: str,
    as_grant: bool,
    *,
    chain: Sequence[str],
) -> Optional[str]:
    """Why a policy refuses a credential that has verified, or None. The one
    sequence ``vouch.verify(policy=)`` and ``vouch verify --policy`` share.
    ``rules`` is None when the policy has none, and then nothing more is
    checked here. Under rules the credential must name the policy's own
    ``target`` when it names one, as in a guard: this is the one place that
    checks it."""
    if rules is None:
        return None
    if not as_grant and _leaves_out_what_rules_check(intent):
        # Under rules a call that leaves out what they check says so first.
        return REASON_POLICY_NO_INTENT
    refusal = _target_refusal(target, intent, as_grant)
    if refusal is not None:
        return refusal
    if as_grant:
        return _grant_refusal(rules)
    return _rules_refusal(rules, freshness, intent, issuer, target, chain=chain)


def _all_arguments_text(resource: str) -> bool:
    """True when ``resource`` is a JSON object in its canonical (JCS) form:
    the resource of a tool that signs all of its arguments. A ``*`` in it is
    a value, as the guard takes it, and never a pattern."""
    if not resource.startswith("{"):
        return False
    from vouch.guard._resource import args_text

    def no_constant(name: str) -> Any:
        raise ValueError(name)

    try:
        parsed = json.loads(resource, parse_constant=no_constant)
        # The one maker of this text that the signer and the guard share.
        return isinstance(parsed, dict) and args_text(parsed) == resource
    except Exception:  # noqa: BLE001 - text that is not canonical JSON is a name
        return False


#: The resource a rule checks is one name: ``*`` in it would read as a pattern.
REASON_POLICY_STAR = (
    "intent.resource holds '*', which a rule reads as a pattern for many names: "
    "a credential names one resource"
)

#: The rules name no block for this issuer (the rules engine says "unknown
#: did"): the policy may trust the issuer and still allow it nothing.
REASON_POLICY_NO_RULE_FOR_CALLER = "no rule in the policy allows this caller"


def _shown(value: str) -> str:
    """A bounded repr of a claimed value, as a guard shows it."""
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _guard_only(tier: Any) -> bool:
    """True when a freshness tier checks what only a guard sees: a session
    live_pass, an intent seal, or the authority state (a written rule)."""
    authority = getattr(tier, "authority", None)
    return bool(
        getattr(tier, "require_session", False)
        or getattr(tier, "intent_seal_max_age", None) is not None
        or (authority is not None and (authority.enforce_epoch or authority.require_live_cosign))
    )


def _policy_refusal(
    policy: Any, intent: Any, issuer: str, as_grant: bool, *, chain: Sequence[str]
) -> Optional[str]:
    """:func:`_refusal_under` for a loaded policy, as ``vouch verify
    --policy`` applies it once a credential has verified."""
    rules = policy.rules if policy.rules.present else None
    freshness = policy.freshness.resolved(bool(policy.heartbeat.trusted_vitals))
    return _refusal_under(rules, freshness, policy.target, intent, issuer, as_grant, chain=chain)


def _policy_status_fetch(
    policy: Any, credential: Any, as_grant: bool
) -> Optional[Callable[..., Any]]:
    """The status fetch :func:`verify` uses with ``policy=``, for ``vouch
    verify --policy``: held to the ``statusMaxAge`` of the tier of the rule
    that allows the call when the policy has rules, and None when it reads
    nothing from the network or has no rules."""
    if not policy.rules.present:
        return None
    given = {
        "check_status": policy.checks.revocation,
        "status_fetch": None,
        "allow_did_resolution": policy.network.did_resolution,
    }
    moment = timefmt.resolve_now(None)
    return _rules_status_fetch(
        given, policy.rules, policy.freshness, credential, policy.target, as_grant, moment
    )


#: Set while :func:`verify` records the ``vouch.verify`` span itself, so the
#: verification inside it records none of its own.
_SPAN_HELD: "ContextVar[bool]" = ContextVar("vouch_verify_span_held", default=False)


def _decided_once(decide: Callable[[], VerifyOutcome]) -> VerifyOutcome:
    """``decide()``, recorded as one ``vouch.verify`` span (when telemetry is
    on) with the decision it ends with: a credential the rules or the replay
    store refuse after it verified is recorded as refused."""
    from vouch import telemetry

    if not telemetry.enabled():
        return decide()
    with telemetry.operation("vouch.verify", "verify") as op:
        token = _SPAN_HELD.set(True)
        try:
            outcome = decide()
        finally:
            _SPAN_HELD.reset(token)
        _record_decision(op, outcome)
        return outcome


def _use_once(
    credential: Dict[str, Any],
    replay_store: Any,
    clock_skew_seconds: int,
    max_replay_window: Union[int, float],
    later: Callable[[], datetime],
    after_store: Callable[[], datetime],
    ends: Mapping[str, int],
) -> Optional[str]:
    """Mark a credential that passed every check as used, as
    :func:`_verify_core` does: None when it may be accepted, else the
    refusal. A credential valid longer than the replay window is not
    remembered. ``later`` is the time to mark at; ``after_store`` the time
    once the store has answered, when a credential that has ended, or a
    status list in ``ends`` that no longer counts, is refused."""
    store = _replay_store_for(replay_store, default_replay_store)
    if store is None:
        return None
    moment = later()
    replay = _ask(
        "replay_identity",
        {
            "credential": credential,
            "now": _micro(moment),
            "clockSkewSeconds": clock_skew_seconds,
            "maxReplayWindowSeconds": max_replay_window,
        },
    )
    if isinstance(replay, str):
        return replay
    if not replay.get("singleUse"):
        return None
    refusal = _mark_used(store, replay, moment)
    if refusal is not None:
        return refusal
    now = after_store()
    if _has_ended(credential, now, clock_skew_seconds):
        return REASON_EXPIRED
    return _status_refusal(credential, ends, now)


_RULE_KEYS = ("action", "target", "resource")


def _policy_options(
    policy: Any,
    credential: Any,
    *,
    public_key: Any,
    mldsa_public_key: Any,
    key_resolver: Optional[Callable[[str], Any]],
    trusted_root: Optional[Any],
    replay_store: Optional[Any],
    slhdsa128_public_key: Any = None,
    grant: bool = False,
) -> Union[str, Dict[str, Any]]:
    """What a policy adds to one ``vouch.verify`` call: the refusal (a
    string) when the credential breaks one of its rules, else the options.

    The sections below other than ``rules`` are read from the credential
    before any signature is checked; verification then proves what they
    read, so nothing is marked used for a credential the policy refuses.

    - ``trust``: the issuer must be in ``issuers`` or ``keys``, be a root, or
      (with ``acceptDelegates``, on by default with roots) carry a chain,
      which verification proves starts at a root; ``allowAnyIssuer`` accepts
      any issuer. A pinned key is the issuer's key and the grant issuers'
      keys; a pinned ML-DSA or SLH-DSA key is the issuer's too, and makes
      that suite's proof required. ``roots`` (else the issuers and pinned DIDs) are the chain's
      trusted starting points unless ``trusted_root`` is given.
    - ``credential``: ``maxBytes``, ``maxLifetime``, ``maxGrantLifetime``, ``clockSkew``,
      ``requirePostQuantum``, ``requireSuites`` (the cryptosuites the
      credential's proofs must include).
    - ``checks``: ``requireResource``, ``chain`` ("required" refuses a
      credential without a chain), ``revocation`` (status checks).
    - ``network``: ``didResolution``, ``fetchHosts``, ``fetchBudget``,
      ``replayStore``.
    - ``rules``: when the policy has rules (a rules section, rules made in
      code, or rules that did not load and so allow nothing), the
      credential's action, target and resource must be allowed for its
      issuer, as a guard reading the same policy checks a call. They are
      returned as ``options["rules"]``, with ``options["freshness"]``, for
      ``vouch.verify`` to apply once the credential has verified. A rule
      whose freshness tier needs a live session, a fresh intent seal or a
      written authority check refuses, as only a guard can check those. A
      grant is held to :func:`_grant_refusal` instead.
    - ``target``: returned as ``options["target"]``. When the policy has
      rules, a credential that has verified must name it (a grant may name
      no target), as in a guard: see :func:`_refusal_under`.
    """
    from vouch.policy import replay_store_for, resolve_policy
    from vouch.policy._names import callers_by_name, names_document
    from vouch.policy._revoked import RevokedList

    policy = resolve_policy(policy)
    revoked = RevokedList.of(policy)
    cred = _within_policy(policy, credential, grant)
    if isinstance(cred, str):
        return cred
    chain = _chain_of(cred)
    trust = policy.trust
    issuer = _issuer_did(cred) or ""
    listed = issuer in trust.issuers or issuer in trust.keys or issuer in trust.roots
    if not (trust.allow_any_issuer or listed or (chain is not None and trust.delegates_accepted)):
        return REASON_POLICY_UNTRUSTED_ISSUER

    pinned = trust.keys.get(issuer)
    if pinned is not None:
        # The pinned key is the issuer's only key: a caller's key that is not
        # it is refused, and the pinned post-quantum keys always apply.
        if public_key is None:
            public_key = pinned.ed25519
        elif not _same_ed25519(public_key, pinned.ed25519):
            return REASON_POLICY_KEY_NOT_PINNED
        if mldsa_public_key is None and pinned.mldsa:
            mldsa_public_key = pinned.mldsa
        if slhdsa128_public_key is None and pinned.slhdsa128:
            slhdsa128_public_key = pinned.slhdsa128
    if trust.keys:
        given_resolver = key_resolver

        # A pinned key is the only key for its DID; any other DID goes to
        # the caller's resolver, when there is one.
        def key_resolver(did: str) -> Any:
            key = trust.keys.get(did)
            if key is not None:
                return key.ed25519
            return given_resolver(did) if given_resolver is not None else None

    # Pinned post-quantum keys reach the grant issuers too: a pinned key's
    # proof is required on every grant that DID issues, as on its own
    # credentials.
    def pinned_pq(kind: str) -> Optional[Callable[[str], Any]]:
        if not any(getattr(k, kind, None) for k in trust.keys.values()):
            return None

        def resolve(did: str) -> Any:
            key = trust.keys.get(did)
            return getattr(key, kind, None) if key is not None else None

        return resolve

    if trusted_root is None:
        trusted_root = trust.chain_roots() or None
    if replay_store is None:
        replay_store = replay_store_for(policy)
    return {
        "public_key": public_key,
        "mldsa_public_key": mldsa_public_key,
        "slhdsa128_public_key": slhdsa128_public_key,
        "key_resolver": key_resolver,
        "mldsa_key_resolver": pinned_pq("mldsa"),
        "slhdsa128_key_resolver": pinned_pq("slhdsa128"),
        "trusted_root": trusted_root,
        "replay_store": replay_store,
        "clock_skew_seconds": policy.credential.clock_skew,
        "require_post_quantum": policy.credential.require_post_quantum,
        "require_suites": policy.credential.require_suites,
        "check_status": policy.checks.revocation,
        "revoked_list": revoked.text() if revoked is not None else None,
        "allow_did_resolution": policy.network.did_resolution,
        "fetch_hosts": policy.network.fetch_hosts,
        "fetch_budget_seconds": policy.network.fetch_budget,
        # The policy names this issuer (or accepts any issuer), which pins
        # a did:key issuer.
        "issuer_listed": bool(trust.allow_any_issuer or listed),
        # Whom the policy names one by one, which the core has to know.
        "callers_by_name": callers_by_name(names_document(policy)),
        "rules": policy.rules if policy.rules.present else None,
        "freshness": policy.freshness.resolved(bool(policy.heartbeat.trusted_vitals)),
        "target": policy.target,
        # credential.maxGrantLifetime, which vouch.verify checks on every
        # grant the credential carries, and on the credential itself when it
        # is checked as a grant.
        "max_grant_lifetime": policy.credential.max_grant_lifetime,
        "credential": cred,
    }


# ---------------------------------------------------------------------------
# Delegation chain verification (Specification §9.3)
# ---------------------------------------------------------------------------


@renamed(trusted_roots="trusted_root")
def verify_delegation_chain(
    credential: Union[Dict[str, Any], str],
    *,
    key_resolver: Optional[Callable[[str], Any]] = None,
    trusted_root: Union[None, str, Iterable[str], Mapping[str, Any]] = None,
    clock_skew_seconds: int = 30,
    now: Optional[datetime] = None,
    require_post_quantum: bool = True,
    mldsa_key_resolver: Optional[Callable[[str], Any]] = None,
    allow_did_resolution: bool = False,
    max_depth: Optional[int] = None,
    did_webvh_record: Optional[Any] = None,
    did_log_fetcher: Optional[Callable[[str], Any]] = None,
    slhdsa128_key_resolver: Optional[Callable[[str], Any]] = None,
) -> Optional[str]:
    """
    Verify a credential's embedded `delegationChain`. Returns None when the
    chain is valid (or absent), otherwise a stable reason code.

    `trusted_root` says who you trust to start the chain: one DID, a list of
    DIDs, or a `{did: key}` map. Without it, or with an empty list, nobody is
    trusted and a chain is refused.

    Which signatures: each grant's Ed25519 signature is always checked. With
    `require_post_quantum` (the default), each grant needs a post-quantum
    signature too (ML-DSA or SLH-DSA).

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
      - trusted starting points are known: `trusted_root`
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
        an ML-DSA key) its post-quantum proof too     -> delegation_signature_invalid
      - `parentProofValue` is required and binds to it -> delegation_link_tampered (missing: malformed_delegation)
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

    Keys resolve from `trusted_root` (when it is a `{did: key}` map), then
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
    # verifiers' shape check.
    binding = binding_fields_problem(subject)
    if binding is not None:
        return binding
    # An absent or empty delegationChain is no chain.
    if not subject.get("delegationChain"):
        return None
    root_keys, root_dids = _resolve_roots(trusted_root)
    request: Dict[str, Any] = {
        "credential": cred,
        "now": _micro(moment),
        "clockSkewSeconds": clock_skew_seconds,
        "requirePostQuantum": bool(require_post_quantum),
        # No roots named trusts nobody: the chain's start is not trusted.
        "trustedRoot": root_dids or [],
    }
    if max_depth is not None:
        request["maxDepth"] = max_depth
    # The link fields alone, before any key or DID document is looked up.
    links = _ask("verify_delegation_chain_request", dict(request, linksOnly=True))
    if isinstance(links, str):
        return "malformed_delegation"
    if links["reason"] is not None:
        return links["reason"]
    source = _KeySource(
        trusted_keys=root_keys,
        key_resolver=key_resolver,
        mldsa_key_resolver=mldsa_key_resolver,
        slhdsa128_key_resolver=slhdsa128_key_resolver,
        allow_did_resolution=allow_did_resolution,
        webvh_record=webvh_record,
        did_log_fetcher=log_fetcher,
    )
    source.pin_roots(root_dids)
    signers = _signers(cred)
    reason = _chain_reason(
        request,
        signers,
        source,
        _Supplied(),
        [did for did in signers if _has_did_document(did)],
    )
    if reason is not None and reason.startswith("the credential is malformed"):
        return "malformed_delegation"
    return reason


def _normalize_trusted_roots(
    trusted_root: Optional[Any],
) -> Tuple[Dict[str, Any], Optional[List[str]]]:
    """`{did: key}` -> (keys, dids); `[did, ...]` / `did` -> ({}, dids); None -> ({}, None).

    A bare domain means its did:web identifier.

    Raises:
      TypeError: trusted_root is not a map, a string, or a list of strings.
      ValueError: an entry is not a DID or domain name.
    """
    from vouch.trusted_roots import normalize_root

    if trusted_root is None:
        return {}, None
    if isinstance(trusted_root, Mapping):
        keys: Dict[str, Any] = {}
        for did, key in trusted_root.items():
            if not isinstance(did, str):
                raise TypeError("trusted_root keys must be DIDs (strings)")
            keys[normalize_root(did)] = key
        return keys, list(keys)
    if isinstance(trusted_root, str):
        return {}, [normalize_root(trusted_root)]
    if isinstance(trusted_root, Iterable):
        dids = []
        for did in trusted_root:
            if not isinstance(did, str):
                raise TypeError("trusted_root must be a list of DIDs (strings)")
            dids.append(normalize_root(did))
        return {}, dids
    raise TypeError("trusted_root must be a {did: key} map or a list of DIDs")


def _coerce_slhdsa128_public_key(key: Any) -> Optional[bytes]:
    """An SLH-DSA-SHA2-128s public key as 32 raw bytes: raw bytes, or a
    Multikey string ("u", base64url). None for anything else."""
    if isinstance(key, (bytes, bytearray)):
        return bytes(key) if len(key) == 32 else None
    if isinstance(key, str) and key.startswith("u"):
        try:
            alg, raw = multikey.decode(key)
        except ValueError:
            return None
        return raw if alg == multikey.SLHDSA128 else None
    return None


def _required_suites(require_suites: Optional[Iterable[str]]) -> List[str]:
    """The cryptosuites a caller requires, checked: each one a suite a proof
    set can carry, each at most once.

    Raises:
      ValueError: a name is not one of those suites, or is given twice.
    """
    if require_suites is None:
        return []
    if isinstance(require_suites, (str, bytes)):
        raise ValueError("require_suites is a list of cryptosuite names")
    from vouch.crypto import data_integrity_hybrid as hybrid

    out: List[str] = []
    for suite in require_suites:
        if suite == hybrid.CRYPTOSUITE_MLDSA87 and not hybrid.mldsa87_on():
            raise ValueError(hybrid.REASON_SUITE_NOT_DEFINED)
        if suite not in hybrid.PROOF_SET_SUITES or suite in out:
            raise ValueError(
                "require_suites names eddsa-jcs-2022, mldsa44-jcs-2024, mldsa65-jcs-2024 or "
                "slhdsa128-jcs-2024, each at most once"
            )
        out.append(suite)
    return out


def _coerce_mldsa_public_key(key: Union[bytes, str]) -> Optional[bytes]:
    """Raw ML-DSA public key bytes, of any level (1312, 1952 or 2592 bytes),
    from raw bytes or a Multikey string ("u", base64url). A "z" ML-DSA
    Multikey is refused (None), as the core refuses it."""
    if isinstance(key, (bytes, bytearray)):
        return bytes(key) if multikey.mldsa_algorithm_of_length(len(key)) else None
    if isinstance(key, str) and key.startswith("u"):
        try:
            alg, raw = multikey.decode(key)
        except ValueError:
            return None
        return raw if alg in multikey.MLDSA_ALGORITHMS else None
    return None


def _retired_or_false(key: Any) -> Any:
    """``key`` itself when it is a post-quantum Multikey in the retired
    base58btc ("z") spelling, which the core refuses with
    multikey.REASON_PQ_KEY_NOT_BASE64URL; otherwise False (a key that is not
    usable)."""
    if isinstance(key, str) and key.startswith("z"):
        try:
            multikey.decode(key)
        except ValueError as e:
            if str(e) == multikey.REASON_PQ_KEY_NOT_BASE64URL:
                return key
    return False


def _coerce_any_public_key(key: Any) -> Optional[Ed25519PublicKey]:
    """Like `_coerce_ed25519_public_key`, also accepting a jwcrypto JWK object."""
    if isinstance(key, jwk.JWK):
        try:
            key = json.loads(key.export_public())
        except Exception:  # noqa: BLE001
            return None
    return _coerce_ed25519_public_key(key)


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

    # Multikey text, or a JWK as JSON text or an object: read in the Rust
    # core, strictly, the way every SDK reads them.
    if not isinstance(public_key, (str, dict)):
        return None
    from vouch.crypto._proofcore import proof_rules, unb64

    key: Any = public_key
    if isinstance(public_key, str) and not public_key.startswith("z"):
        # JWK text is read as Python reads JSON (NaN and the like included);
        # only its kty, crv and x decide.
        try:
            key = json.loads(public_key)
        except (ValueError, RecursionError):
            return None
        if not isinstance(key, dict):  # JSON text, but not a JWK object
            return None
    if isinstance(key, dict):
        key = {k: key[k] for k in ("kty", "crv", "x") if k in key}
    try:
        raw = proof_rules("keyFrom", key=key)["publicKey"]
    except (TypeError, ValueError, RecursionError):
        return None
    if raw is None:
        return None
    try:
        return public_key_from_bytes(unb64(raw))
    except (WeakKeyError, ValueError):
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
