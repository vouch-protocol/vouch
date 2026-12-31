"""
Proof of Deliberation: a risky action is announced, waits, and can be stopped.

Identity, delegation, reasoning and reputation answer questions after an action
takes effect. For an action you can undo, that is enough. For one you cannot
undo (wiring money, deleting with no backup, publishing, moving a machine) you
want the pause to come first. Here the action runs in two steps:

  1. :func:`commit_intent`: the agent signs an announcement (a
     ``VouchIntentCredential``). It names the action, how hard the action is to
     undo (its class), how long to wait, and who may object. A digest fixes the
     exact action.
  2. :func:`execute`: after the wait, the agent signs a
     ``VouchExecuteCredential`` for that announcement.

In between, anyone the announcement names may sign a ``VouchVetoCredential``
with :func:`veto_intent`.

What :func:`check_execution` checks, using your own clock (``now``):

- The execution has a good signature under the key you give
  (``executor_public_key``). So does the announcement, under that key or under
  ``intent_public_key``. An announcement no key checked is refused.
- The execution and the announcement name the same agent as issuer.
- The execution is for this announcement (``intentRef`` is its ``id``) and for
  exactly the action it announced.
- With ``min_class`` (your own rule for this action), the announcement gives
  the action a class at least that careful.
- An action of a risky class has a wait above zero.
- The wait is over. The closing time in the execution is no later than your
  clock (plus the clock skew), and the wait fits between its start (the
  opening time, or the witness time when that is later) and the closing time.
- No person who may object has signed a veto you passed in. That is a person
  the announcement names, or one you gave a key for. A veto counts for the
  exact action it was signed for, every member the same. When a veto you pass
  names such a person as its issuer and this action's digest, and the key you
  gave for them does not verify it, the answer is a refusal that names the
  person. You gave no key, the veto names another key (for example a newer
  one), or something in the veto was changed after it was signed, its type or
  its decision too. A veto may carry a proof set, such as an Ed25519 proof next
  to an ML-DSA-44 one; it counts when its Ed25519 proof verifies, and with the
  person's ML-DSA key given, when both do.
- With ``other_intents`` (announcements you kept): the exact same action was not
  also announced with a riskier class, a longer wait or more people who may
  object. Such a kept announcement that the agent's key you gave does not
  verify is a refusal too.

A witness says when the wait began: the time you first saw the announcement
(``seen_at``), an escrow receipt for it, or a transparency log receipt for it.
The wait counts from the witness, or from the opening time when that is later.
It must be over on your own clock, and the closing time the agent wrote must be
a full wait after that start too, so no clock skew shortens it. An action that
is risky or that sets a wait above zero is refused when no witness is given
(``window_not_witnessed``). The one line to add is ``seen_at=first_seen``, the
time from your own records.

With ``require_witness=False`` an action with no witness is checked against the
opening time the agent wrote. When you leave ``require_witness`` out,
:data:`REQUIRE_WITNESS_BY_DEFAULT` decides. It ships as True.

What stays with you:

- The keys. Take the agent's key, and each objector's key, from a source you
  trust, such as that party's DID document.
- The class is the agent's own word. Pass your own rule for that kind of action
  as ``min_class``, and a safer-looking class is refused.
- An escrow receipt fixes only the time the announcement existed. The escrow
  takes a digest, so it shows the announcement to nobody. The people who may
  object must get the announcement itself, through its broadcast channels or a
  log they read.
- A veto counts when you pass it in, so collect vetoes before you check. It
  counts for the exact action it was signed for. Keep the announcements you
  saw and pass them as ``other_intents``.
- Nothing is remembered between calls. Keep the ids of the executions you
  accepted, so that each one counts once.

Everything here is an ordinary ``eddsa-jcs-2022`` Verifiable Credential (with a
second, ML-DSA proof on request), so the announcement, the veto and the
execution verify across the language SDKs. This
is the on-protocol form of the method disclosed in PAD-085.
"""

from __future__ import annotations

import base64
import hashlib
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple, Union

from vouch.crypto import data_integrity
from vouch import timefmt
from vouch.crypto.jcs import canonicalize
from vouch.crypto.record_proofs import issuer_problem, mldsa_raw, sign_record

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

INTENT_TYPE = "VouchIntentCredential"
EXECUTE_TYPE = "VouchExecuteCredential"
VETO_TYPE = "VouchVetoCredential"

DIGEST_ALGORITHM = "sha-256-jcs"

# Reversibility classes. Those in REVERSIBLE_CLASSES need no deliberation window;
# the rest require one before they may execute.
CLASS_REVERSIBLE = "reversible"
CLASS_REVERSIBLE_COSTLY = "reversible-costly"
CLASS_IRREVERSIBLE_FINANCIAL = "irreversible-financial"
CLASS_IRREVERSIBLE_DESTRUCTIVE = "irreversible-destructive"
CLASS_IRREVERSIBLE_EXTERNAL = "irreversible-external"

REVERSIBLE_CLASSES = frozenset({CLASS_REVERSIBLE, CLASS_REVERSIBLE_COSTLY})
IRREVERSIBLE_CLASSES = frozenset(
    {
        CLASS_IRREVERSIBLE_FINANCIAL,
        CLASS_IRREVERSIBLE_DESTRUCTIVE,
        CLASS_IRREVERSIBLE_EXTERNAL,
    }
)
KNOWN_CLASSES = REVERSIBLE_CLASSES | IRREVERSIBLE_CLASSES

# Whether an action that is risky or sets a wait needs a witness for the start
# of its wait when the caller does not say (``require_witness``). This is the one
# place to change it in code. The module text above, the refusal text for
# window_not_witnessed and the shared vector say its value too.
REQUIRE_WITNESS_BY_DEFAULT = True

# How much care each known class takes, for ``min_class``. A class nobody knows
# counts as risky.
_CLASS_RANK = {
    CLASS_REVERSIBLE: 0,
    CLASS_REVERSIBLE_COSTLY: 1,
    CLASS_IRREVERSIBLE_FINANCIAL: 2,
    CLASS_IRREVERSIBLE_DESTRUCTIVE: 2,
    CLASS_IRREVERSIBLE_EXTERNAL: 2,
}

# Structured verification reasons (stable strings, mirrored by the SDKs).
REASON_INVALID_PROOF = "invalid_proof"
REASON_NOT_EXECUTE = "not_execute_credential"
REASON_INTENT_MISMATCH = "intent_mismatch"
REASON_UNAUTHORIZED_EXECUTOR = "unauthorized_executor"
REASON_WINDOW_NOT_ELAPSED = "challenge_window_not_elapsed"
REASON_VETOED = "vetoed"
# The announcement's signature was not checked: the key given did not sign it.
REASON_INTENT_NOT_CHECKED = "intent_not_checked"
# The announcement of a risky action sets no wait that can be read.
REASON_WINDOW_MISSING = "window_missing"
# The closing time is later than the checker's clock.
REASON_CLOSED_IN_FUTURE = "closed_in_future"
# Nobody but the agent says when the wait began.
REASON_WINDOW_NOT_WITNESSED = "window_not_witnessed"
# A veto names a person who may object, and the key given for that person does
# not verify it. Carries whose, when that is a plain DID:
# ``veto_not_checked:issuer=<did>``.
REASON_VETO_NOT_CHECKED = "veto_not_checked"
# The announcement gives the action a safer class than the caller's own rule.
REASON_CLASS_BELOW_MINIMUM = "class_below_minimum"
# The same action was also announced with more care than this announcement.
REASON_INTENT_WEAKENED = "intent_weakened"
# One of ``other_intents`` takes more care for the same action, and the key
# given does not verify it, so it was not checked here.
REASON_OTHER_INTENT_NOT_CHECKED = "other_intent_not_checked"
# A time in the announcement or the execution cannot be read.
REASON_MALFORMED_TIME = "malformed_time"

_NS = 1_000_000_000

# How many proofs of a proof set are looked at. Vouch Protocol makes sets of
# up to three.
_MAX_PROOFS = 8

# The longest DID copied into a refusal.
_MAX_DID_IN_REASON = 256

# A DID as plain text: no spaces, no control characters. Only such a DID is
# copied into a refusal.
_PLAIN_DID = re.compile(r"did:[a-z0-9]+:[A-Za-z0-9._:%-]*[A-Za-z0-9._%-]")

# A witness's time in nanoseconds, or the reason it does not hold up.
_Witness = Tuple[Optional[int], Optional[str]]


class DeliberationError(Exception):
    """Raised on malformed deliberation input."""


# ---------------------------------------------------------------------------
# Low-level helpers (kept local so the module stands alone, matching
# vouch.accountability.outcomes and vouch.profiles.reasoning)
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _mb64(b: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _type_list(credential: Any) -> List[Any]:
    t = credential.get("type") if isinstance(credential, dict) else None
    if isinstance(t, str):
        return [t]
    return t if isinstance(t, list) else []


def _obj(value: Any, *names: str) -> Dict[str, Any]:
    """The JSON object at ``names`` inside ``value``; {} when there is none."""
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _issuer(credential: Any) -> Optional[str]:
    """The issuer's DID, written as text or as an object with an ``id``."""
    issuer = credential.get("issuer") if isinstance(credential, dict) else None
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer else None


class _Keys(NamedTuple):
    """The keys you know for one signer, and what is asked of the second proof
    (``require_post_quantum``)."""

    ed25519: Any
    mldsa: Any
    both: Optional[bool]


def _signed_by(credential: Any, keys: _Keys) -> bool:
    """True when ``credential`` carries good proofs made with ``keys``."""
    from vouch._limits import too_deep

    if not isinstance(credential, dict) or too_deep(credential):
        return False
    problem = issuer_problem(
        credential,
        keys.ed25519,
        mldsa_public_key=keys.mldsa,
        require_post_quantum=keys.both,
        lone_names_party=False,
    )
    return problem is None


def _speaks_against(credential: Any, keys: _Keys) -> bool:
    """Whether a record that speaks against the action (a veto, or another
    announcement with more care) carries good proofs made with ``keys``. With
    the signer's ML-DSA key given it needs both. With no such key, one good
    ``eddsa-jcs-2022`` proof of a proof set is enough: counting such a record
    can only refuse the action. Each proof of a set is made over the same
    document, so each is checked on its own copy."""
    proofs = credential.get("proof") if isinstance(credential, dict) else None
    if keys.both or (keys.both is None and keys.mldsa is not None) or not isinstance(proofs, list):
        return _signed_by(credential, keys)
    return any(
        isinstance(proof, dict)
        and proof.get("cryptosuite") == data_integrity.CRYPTOSUITE_ID
        and _signed_by(dict(credential, proof=proof), keys)
        for proof in proofs[:_MAX_PROOFS]
    )


def _whole_seconds(value: Any) -> Optional[int]:
    """A wait: a whole number of seconds, zero or more. None for anything else."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not value.is_integer():
        return None
    return int(value) if value >= 0 else None


def _dids(value: Any) -> Optional[Set[str]]:
    """The people who may object, as a set. None when it is not a list of text."""
    if value is None:
        return set()
    if not isinstance(value, list) or not all(isinstance(d, str) for d in value):
        return None
    return set(value)


def action_digest(intent: Dict[str, Any]) -> str:
    """Multibase SHA-256 over the JCS-canonical action, so the executed action
    must be byte-identical to the announced one."""
    if not isinstance(intent, dict):
        raise DeliberationError("intent must be a JSON object")
    return _mb64(hashlib.sha256(canonicalize(intent)).digest())


def announcement_digest(intent_credential: Dict[str, Any]) -> str:
    """The digest that names one announcement: SHA-256 of its canonical JSON
    without the proof, in the form an escrow takes (``committed_digest``).

    It covers everything the announcement says, the wait and the class included.
    Keep the time you first saw an announcement under this digest, and deposit
    this digest with an escrow.
    """
    if not isinstance(intent_credential, dict):
        raise DeliberationError("the announcement must be a JSON object")
    return _mb64(data_integrity.content_digest(intent_credential))


def requires_window(reversibility_class: str) -> bool:
    """True if the class must deliberate before executing."""
    return not isinstance(reversibility_class, str) or reversibility_class not in REVERSIBLE_CLASSES


# ---------------------------------------------------------------------------
# Phase one: the Intent Credential
# ---------------------------------------------------------------------------


def _listed(value: Optional[Iterable[str]]) -> List[str]:
    """``value`` as a list; one DID or address given as text is a list of one."""
    items = [value] if isinstance(value, str) else list(value or [])
    if not all(isinstance(item, str) for item in items):
        raise DeliberationError("veto_authorities and broadcast are lists of text")
    return items


def commit_intent(
    signer: Any,
    *,
    intent: Dict[str, Any],
    reversibility_class: str,
    min_seconds: int = 0,
    veto_authorities: Optional[Iterable[str]] = None,
    broadcast: Optional[Iterable[str]] = None,
    opens_at: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Issue a ``VouchIntentCredential`` announcing an action before it executes.

    The credential fixes the exact action by digest and declares a challenge
    window: how long a verifier must wait (``min_seconds``), when it opens, which
    DIDs may object (``veto_authorities``), and where the intent is broadcast.
    Broadcast the returned credential to those channels so objectors can see it.

    Args:
        signer: The acting agent's ``Signer``.
        intent: The action to be taken (``action``/``target``/``resource``).
        reversibility_class: One of the module's class constants. Irreversible
            classes require ``min_seconds > 0``.
        min_seconds: How long to wait, a whole number of seconds.
        veto_authorities: DIDs of the people who may stop the action.
        broadcast: Opaque channel locators the intent is published to.
        opens_at: Window open time (defaults to now, UTC).
        credential_id: Optional credential id (defaults to a ``urn:uuid``).
        post_quantum: True adds a second, ML-DSA proof.
    """
    if not isinstance(intent, dict) or not intent.get("action") or not intent.get("target"):
        raise DeliberationError("intent must be a dict with at least action and target")
    if reversibility_class not in KNOWN_CLASSES:
        raise DeliberationError(f"unknown reversibility class: {reversibility_class!r}")
    wait = _whole_seconds(min_seconds)
    if wait is None:
        raise DeliberationError("min_seconds must be a whole number of seconds, zero or more")
    if requires_window(reversibility_class) and wait == 0:
        raise DeliberationError(
            f"class {reversibility_class!r} is irreversible and requires min_seconds > 0"
        )

    opened = timefmt.resolve_now(opens_at, "opens_at")
    window: Dict[str, Any] = {
        "minSeconds": wait,
        "opensAt": _iso(opened),
        "vetoAuthorities": _listed(veto_authorities),
    }
    if broadcast:
        window["broadcast"] = _listed(broadcast)

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", INTENT_TYPE],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": signer.get_did(),
        "validFrom": _iso(opened),
        "credentialSubject": {
            "intent": dict(intent),
            "actionDigest": {"algorithm": DIGEST_ALGORITHM, "digest": action_digest(intent)},
            "reversibilityClass": reversibility_class,
            "challengeWindow": window,
        },
    }
    return sign_record(signer, credential, post_quantum=post_quantum, error=DeliberationError)


def verify_intent(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: Optional[bool] = None,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Verify an announcement's proof and structure. Returns (ok, subject).

    The action people read (``intent``) must be the action the digest fixes.
    With the agent's ML-DSA key in ``mldsa_public_key`` (raw bytes or a "u"
    Multikey) both proofs must be good. With no such key, one proof is checked,
    and the log says so, and an announcement with two is refused.
    ``require_post_quantum=True`` always asks for both, and False checks the
    Ed25519 proof alone.
    """
    keys = _Keys(public_key, mldsa_public_key, require_post_quantum)
    if INTENT_TYPE not in _type_list(credential) or not _signed_by(credential, keys):
        return False, None
    subject = _obj(credential, "credentialSubject")
    if _announced_digest(subject) is None:
        return False, None
    return True, subject


def _announced_digest(subject: Dict[str, Any]) -> Optional[str]:
    """The digest of the announced action, or None when the announcement has
    none, or shows another action than the one its digest fixes."""
    digest = _obj(subject, "actionDigest").get("digest")
    if not isinstance(digest, str) or not digest:
        return None
    return digest if _is_action(subject.get("intent"), digest) else None


def _is_action(intent: Any, digest: str) -> bool:
    try:
        return action_digest(intent) == digest
    except (DeliberationError, TypeError, ValueError, RecursionError):
        return False


# ---------------------------------------------------------------------------
# The Veto Credential (issued during the window by an authorized objector)
# ---------------------------------------------------------------------------


def veto_intent(
    veto_signer: Any,
    *,
    intent_credential: Dict[str, Any],
    reason: str = "",
    credential_id: Optional[str] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Issue a ``VouchVetoCredential`` blocking a committed intent.

    Signed by an objector (whose DID should appear in the intent's
    ``vetoAuthorities``), it binds to the intent's action digest so a verifier can
    match it to exactly this intent.

    ``post_quantum=True`` adds a second, ML-DSA proof.
    """
    digest = _obj(intent_credential, "credentialSubject", "actionDigest").get("digest")
    if not digest:
        raise DeliberationError("intent credential has no action digest to veto")

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", VETO_TYPE],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": veto_signer.get_did(),
        "validFrom": _iso(datetime.now(timezone.utc)),
        "credentialSubject": {
            "intentDigest": {"algorithm": DIGEST_ALGORITHM, "digest": digest},
            "decision": "block",
            "reason": reason,
        },
    }
    return sign_record(veto_signer, credential, post_quantum=post_quantum, error=DeliberationError)


def _subjects(credential: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The credential's subjects: one object, or each object of a list."""
    subject = credential.get("credentialSubject")
    items = subject if isinstance(subject, list) else [subject]
    return [item for item in items if isinstance(item, dict)]


def _veto_problem(
    vetoes: Iterable[Any],
    intent_digest: str,
    veto_authorities: Set[str],
    veto_keys: Dict[str, _Keys],
) -> Optional[str]:
    """The reason the vetoes give, or None.

    A veto blocks when a person who may object signed it, it says ``block`` and
    it is for this exact action (the same digest). A person who may object is
    one the announcement names, or one you gave a key for in
    ``veto_keys``: a veto already filed still counts when the exact same
    action is announced again without that person.

    A veto for another action does not count here. A veto is picked by its
    issuer and the digest it names, and only then is its signature checked.
    When the keys you gave for that person do not verify it (no key, another
    key of theirs, a proof that names another key, or any change after
    signing, to its type or its decision too), nobody here can tell whether it
    is theirs, so that is a refusal too (:func:`_speaks_against`). A veto
    that verifies blocks when it is a ``VouchVetoCredential`` that says
    ``block``; one that verifies and says anything else does not block.
    """
    unchecked: Optional[str] = None
    for veto in vetoes:
        if not isinstance(veto, dict):
            raise DeliberationError("each veto must be a VouchVetoCredential, as a JSON object")
        issuer = _issuer(veto)
        subjects = _subjects(veto)
        if (
            issuer is None
            or (issuer not in veto_authorities and issuer not in veto_keys)
            or not any(_obj(s, "intentDigest").get("digest") == intent_digest for s in subjects)
        ):
            continue
        if issuer not in veto_keys or not _speaks_against(veto, veto_keys[issuer]):
            unchecked = unchecked or issuer
            continue
        if VETO_TYPE in _type_list(veto) and any(
            s.get("decision") == "block" and _obj(s, "intentDigest").get("digest") == intent_digest
            for s in subjects
        ):
            return REASON_VETOED
    if unchecked is None:
        return None
    if len(unchecked) <= _MAX_DID_IN_REASON and _PLAIN_DID.fullmatch(unchecked):
        return f"{REASON_VETO_NOT_CHECKED}:issuer={unchecked}"
    return REASON_VETO_NOT_CHECKED


# ---------------------------------------------------------------------------
# Phase two: the Execute Credential
# ---------------------------------------------------------------------------


def execute(
    signer: Any,
    *,
    intent_credential: Dict[str, Any],
    closed_at: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = False,
) -> Dict[str, Any]:
    """
    Issue a ``VouchExecuteCredential`` for a committed intent after its window.

    ``closed_at`` (now, unless you give it) records when the window closed. A
    verifier refuses it when it is earlier than ``opensAt + minSeconds``, and
    when it is later than the verifier's own clock. The credential references the
    announcement and repeats its digest, so the executed action is bound to
    exactly what was announced.

    ``post_quantum=True`` adds a second, ML-DSA proof.
    """
    subject = _obj(intent_credential, "credentialSubject")
    digest = _obj(subject, "actionDigest").get("digest")
    if not digest:
        raise DeliberationError("intent credential has no action digest")

    closed = timefmt.resolve_now(closed_at, "closed_at")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", EXECUTE_TYPE],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": signer.get_did(),
        "validFrom": _iso(closed),
        "credentialSubject": {
            "intentRef": intent_credential.get("id"),
            "intentDigest": {"algorithm": DIGEST_ALGORITHM, "digest": digest},
            "intent": dict(_obj(subject, "intent")),
            "windowEvidence": {"mode": "timestamp", "closedAt": _iso(closed)},
        },
    }
    return sign_record(signer, credential, post_quantum=post_quantum, error=DeliberationError)


def _escrow_time(receipt: Any, keys: _Keys, intent_credential: Dict[str, Any]) -> _Witness:
    """When an escrow took in the announcement's digest.

    The receipt is checked as a whole: both proofs when the escrow's ML-DSA
    key is given. A receipt with the Ed25519 proof alone holds only with
    ``require_post_quantum`` False and no ML-DSA key given, and a receipt
    with an ML-DSA proof needs the key to check it."""
    from vouch.heartbeat.intent import (
        REASON_ESCROW_AGENT_MISMATCH,
        REASON_ESCROW_DIGEST_MISMATCH,
        REASON_ESCROW_INVALID,
        verify_escrow_receipt,
    )

    if keys.ed25519 is None:
        return None, REASON_ESCROW_INVALID
    ok, subject = verify_escrow_receipt(
        receipt,
        keys.ed25519,
        escrow_mldsa_public_key=keys.mldsa,
        require_post_quantum=keys.both,
    )
    if not ok or subject is None:
        return None, REASON_ESCROW_INVALID
    if subject.get("agent") != _issuer(intent_credential):
        return None, REASON_ESCROW_AGENT_MISMATCH
    if subject.get("committedDigest") != announcement_digest(intent_credential):
        return None, REASON_ESCROW_DIGEST_MISMATCH
    return timefmt.parse_protocol_time_ns(subject["depositedAt"]), None


def _log_time(receipt: Any, keys: _Keys, intent_credential: Dict[str, Any]) -> _Witness:
    """When a transparency log signed a tree head that holds the announcement."""
    from vouch._limits import too_deep
    from vouch.accountability import transparency as log
    from vouch.crypto.merkle import MerkleError

    head = _obj(receipt, "sth")
    if keys.ed25519 is None or too_deep(head):
        return None, log.REASON_INVALID_STH
    try:
        ok, subject = log.verify_tree_head(
            head,
            keys.ed25519,
            log_mldsa_public_key=keys.mldsa,
            require_post_quantum=keys.both,
        )
        signed_at = timefmt.parse_protocol_time_ns(head.get("validFrom"))
    except (AttributeError, TypeError, ValueError, RecursionError):
        return None, log.REASON_INVALID_STH
    if not ok or subject is None or isinstance(subject.get("treeSize"), bool):
        return None, log.REASON_INVALID_STH
    index, steps = _obj(receipt).get("index"), _obj(receipt).get("proof")
    if isinstance(index, bool) or not isinstance(index, int) or not isinstance(steps, list):
        return None, log.REASON_INCLUSION_FAILED
    try:
        problem = log.check_inclusion(
            intent_credential,
            index,
            head,
            steps,
            log_public_key=keys.ed25519,
            log_mldsa_public_key=keys.mldsa,
            require_post_quantum=keys.both,
        )
    except (log.TransparencyError, MerkleError, TypeError, ValueError, RecursionError):
        return None, log.REASON_INCLUSION_FAILED
    return (signed_at, None) if problem is None else (None, problem)


def _same_key(a: Any, b: Any) -> bool:
    from vouch.heartbeat.intent import _raw_key_b64

    return _raw_key_b64(a) == _raw_key_b64(b)


def _witnessed_ns(
    intent_credential: Dict[str, Any],
    agent_keys: Tuple[Any, ...],
    seen_at: Optional[Union[str, datetime]],
    escrow: Tuple[Any, _Keys],
    log: Tuple[Any, _Keys],
) -> _Witness:
    """The latest time a witness gives, ``(None, None)`` with no witness, or
    ``(None, reason)`` when a witness does not hold up."""
    times: List[int] = []
    if seen_at is not None:
        times.append(
            timefmt.parse_protocol_time_ns(seen_at)
            if isinstance(seen_at, str)
            else timefmt.datetime_to_ns(timefmt.require_aware(seen_at, "seen_at"))
        )
    agent = _issuer(intent_credential)
    for (receipt, keys), read in ((escrow, _escrow_time), (log, _log_time)):
        if receipt is None:
            continue
        when, reason = read(receipt, keys, intent_credential)
        if when is None:
            return None, reason
        # A witness is somebody else: the agent cannot vouch for its own time.
        signer = _issuer(receipt if read is _escrow_time else _obj(receipt, "sth"))
        if signer == agent or any(_same_key(keys.ed25519, k) for k in agent_keys if k is not None):
            return None, REASON_WINDOW_NOT_WITNESSED
        times.append(when)
    return (max(times), None) if times else (None, None)


def _class_rank(cls: Any) -> int:
    """How much care a class takes: 0 reversible, 1 costly, 2 risky. A class
    nobody knows counts as risky."""
    return _CLASS_RANK.get(cls, 2) if isinstance(cls, str) else 2


def _care(subject: Dict[str, Any]) -> Optional[Tuple[int, int, Set[str]]]:
    """How much care an announcement takes: class, wait, people who may object.
    None when its wait or its people cannot be read."""
    window = _obj(subject, "challengeWindow")
    wait = _whole_seconds(window.get("minSeconds", 0))
    people = _dids(window.get("vetoAuthorities"))
    if wait is None or people is None:
        return None
    return _class_rank(subject.get("reversibilityClass")), wait, people


def _weakened(
    intent_credential: Dict[str, Any],
    intent_digest: str,
    others: Iterable[Any],
    keys: _Keys,
) -> Optional[str]:
    """The reason when the same agent also announced the same action with more
    care: a riskier class, a longer wait, or more people who may object.

    A kept announcement is picked by its issuer and the action it names. One
    whose wait or people cannot be read counts as taking more care. Its
    signature is checked next: one the keys given do not verify is
    ``other_intent_not_checked``, and one that verifies counts when it is a
    ``VouchIntentCredential``."""
    care = _care(_obj(intent_credential, "credentialSubject"))
    if care is None:
        return REASON_WINDOW_MISSING
    rank, wait, people = care
    for other in others:
        if not isinstance(other, dict):
            raise DeliberationError("each of other_intents must be an announcement (JSON object)")
        subject = _obj(other, "credentialSubject")
        if _issuer(other) != _issuer(intent_credential) or not (
            _obj(subject, "actionDigest").get("digest") == intent_digest
            or _is_action(subject.get("intent"), intent_digest)
        ):
            continue
        other_care = _care(subject)
        if other_care is not None:
            other_rank, other_wait, other_people = other_care
            if rank >= other_rank and wait >= other_wait and people >= other_people:
                continue
        if not _speaks_against(other, keys):
            # The key given does not verify it (another key of the agent, the
            # same key id after a key change, or a changed copy). Nobody
            # checked it here.
            return REASON_OTHER_INTENT_NOT_CHECKED
        if INTENT_TYPE in _type_list(other):
            return REASON_INTENT_WEAKENED
    return None


def check_execution(
    execute_credential: Dict[str, Any],
    intent_credential: Dict[str, Any],
    executor_public_key: Any,
    *,
    executor_mldsa_public_key: Any = None,
    intent_public_key: Any = None,
    intent_mldsa_public_key: Any = None,
    vetoes: Optional[List[Dict[str, Any]]] = None,
    veto_public_keys: Optional[Dict[str, Any]] = None,
    veto_mldsa_public_keys: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
    seen_at: Optional[Union[str, datetime]] = None,
    escrow_receipt: Optional[Dict[str, Any]] = None,
    escrow_public_key: Any = None,
    escrow_mldsa_public_key: Any = None,
    require_post_quantum: Optional[bool] = True,
    log_receipt: Optional[Dict[str, Any]] = None,
    log_public_key: Any = None,
    log_mldsa_public_key: Any = None,
    other_intents: Optional[Iterable[Dict[str, Any]]] = None,
    require_witness: Optional[bool] = None,
    min_class: Optional[str] = None,
) -> Optional[str]:
    """
    Verify a two-phase execution; return None on success or a structured reason.

    The checks, in order:

    1. The type (``not_execute_credential``) and the executor's proof under
       ``executor_public_key`` (``invalid_proof``).
    2. The executor is the agent that made the announcement
       (``unauthorized_executor``).
    3. The announcement's own proof: under ``intent_public_key`` when you give
       it (``invalid_proof``), else under ``executor_public_key``
       (``intent_not_checked``: give the key that signed the announcement).
    4. The execution names this announcement (``intentRef`` is its ``id``) and
       exactly the action it announced (``intent_mismatch``).
    5. With ``min_class``, the announced class takes at least that much care
       (``class_below_minimum``).
    6. The announcement sets a wait that can be read, above zero for a risky
       class (``window_missing``), and its times can be read
       (``malformed_time``).
    7. The closing time is no later than ``now`` plus the skew
       (``closed_in_future``).
    8. Any witness you give holds up: ``escrow_receipt_invalid``,
       ``escrow_agent_mismatch``, ``escrow_digest_mismatch``,
       ``invalid_signed_tree_head`` or ``inclusion_failed`` when it does not, and
       ``window_not_witnessed`` when the agent is its own witness, or when a
       witness is needed and none is given. The escrow's receipt carries both
       proofs, the ML-DSA one under ``escrow_mldsa_public_key``. With
       ``require_post_quantum=False``, a receipt with the Ed25519 proof alone
       is taken from an escrow whose ML-DSA key is not given.
    9. The wait is over (``challenge_window_not_elapsed``). It starts at
       ``opensAt``, or at the witness time when that is later. With a witness,
       it must be over on your clock (``now``) with no skew allowed, and the
       closing time the agent wrote must be a full wait after that start (to
       the whole second, as closing times are written). With no witness, the
       closing time must be a full wait after ``opensAt``.
    10. No veto from a person who may object (``vetoed``): one the announcement
        names, or one you gave a key for in ``veto_public_keys``, for this exact
        action. A veto that names such a person as its issuer and this
        action's digest, and that the key you gave does not verify, is
        ``veto_not_checked:issuer=<did>``: you gave no key, the veto names
        another key, or something in it was changed after signing, its type
        or its decision too.
        Fetch their current key. If the veto still does not verify with it, it
        is not theirs: leave it out of ``vetoes``. A veto with a proof set
        counts when one of its ``eddsa-jcs-2022`` proofs verifies, and with
        that person's ML-DSA key given, when both proofs do.
    11. ``other_intents`` holds no announcement of the exact same action by the
        same agent with more care (``intent_weakened``). One the agent's key
        does not verify is ``other_intent_not_checked``.

    A signer whose ML-DSA key you give must sign with both keys, and both
    proofs must be good. Each ``..._mldsa_public_key`` is a "u" Multikey or its
    raw bytes, pinned or from the signer's DID document. From a signer with no
    such key, one proof is checked, and the log says so, and an announcement, an
    execution or a log receipt with two is refused.

    Args:
        execute_credential: The execution to check.
        intent_credential: The announcement it is for.
        executor_public_key: The agent's key.
        executor_mldsa_public_key: The agent's ML-DSA key.
        intent_public_key: The key that signed the announcement, when it is
            another one than the executor's.
        intent_mldsa_public_key: The ML-DSA key beside ``intent_public_key``.
        vetoes: The vetoes you collected.
        veto_public_keys: The key of each person who may object, by DID. A
            veto for this action from any DID here counts, even when the
            announcement does not name that DID.
        veto_mldsa_public_keys: The ML-DSA key of each of them, by DID.
        now: Your clock, an aware ``datetime`` (the current time by default).
        clock_skew_seconds: How far the agent's clock may run ahead of yours.
        seen_at: When you first saw this announcement, from your own records.
            Keep it under :func:`announcement_digest`.
        escrow_receipt: A receipt from an escrow you trust, for
            ``announcement_digest(intent_credential)``.
        escrow_public_key: That escrow's key.
        escrow_mldsa_public_key: That escrow's ML-DSA public key. Its receipt
            must then carry an ML-DSA proof that this key verifies, next to the
            Ed25519 proof.
        require_post_quantum: True (the default, also for None) refuses an
            escrow receipt with the Ed25519 proof alone. False takes one from
            an escrow whose ML-DSA key is not given, and checks the other
            records by their Ed25519 proofs alone.
        log_receipt: A receipt from a transparency log you trust:
            ``{"index": n, "proof": [...], "sth": <SignedTreeHead>}``, with the
            announcement as the log's entry. The time is the tree head's.
        log_public_key: That log's key.
        log_mldsa_public_key: That log's ML-DSA key.
        other_intents: Other announcements you kept from this agent.
        require_witness: True refuses an action that is risky or sets a wait
            above zero when no witness is given. False checks it against the
            opening time the agent wrote. None uses
            :data:`REQUIRE_WITNESS_BY_DEFAULT`, which is True.
        min_class: Your own rule for this kind of action: one of the class
            constants. An announcement that gives the action a class taking
            less care is refused. Leave it out to take the agent's class.

    With more than one witness the wait counts from the latest of them.

    Raises:
        vouch.timefmt.ProtocolTimeError: ``now`` or ``seen_at`` is not usable, or
            the skew is outside 0..120 (a caller error).
        DeliberationError: a veto or an other announcement is not a JSON object,
            ``veto_public_keys`` or ``veto_mldsa_public_keys`` is not a dict,
            ``require_witness`` or ``require_post_quantum`` is not True, False
            or None, an ML-DSA key is not an ML-DSA public key or has no
            Ed25519 key beside it, or ``min_class`` is not a known class.
    """
    now_ns = timefmt.datetime_to_ns(timefmt.resolve_now(now))
    skew_ns = timefmt.check_clock_skew(clock_skew_seconds) * _NS
    if isinstance(vetoes, dict) or isinstance(other_intents, dict):
        raise DeliberationError("vetoes and other_intents are lists of credentials")
    if veto_public_keys is not None and not isinstance(veto_public_keys, dict):
        raise DeliberationError("veto_public_keys is a dict of DID to key")
    if require_witness is None:
        require_witness = REQUIRE_WITNESS_BY_DEFAULT
    if not isinstance(require_witness, bool):
        raise DeliberationError("require_witness is True, False or None")
    if min_class is not None and (not isinstance(min_class, str) or min_class not in _CLASS_RANK):
        raise DeliberationError(f"min_class is one of the class constants, not {min_class!r}")
    if require_post_quantum is None:
        require_post_quantum = True
    if not isinstance(require_post_quantum, bool):
        raise DeliberationError("require_post_quantum is True, False or None")
    if veto_mldsa_public_keys is not None and not isinstance(veto_mldsa_public_keys, dict):
        raise DeliberationError("veto_mldsa_public_keys is a dict of DID to key")

    # The escrow receipt always needed both proofs. The other records need them
    # from a signer whose ML-DSA key is given.
    rest = None if require_post_quantum else False

    def keys_of(ed25519: Any, mldsa: Any, name: str, both: Optional[bool] = rest) -> _Keys:
        try:
            raw = mldsa_raw(mldsa, name)
        except ValueError as exc:
            raise DeliberationError(str(exc)) from None
        if ed25519 is None and raw is not None and name != "escrow_mldsa_public_key":
            raise DeliberationError(f"{name} needs the Ed25519 key beside it")
        return _Keys(ed25519, raw, both)

    executor_keys = keys_of(
        executor_public_key, executor_mldsa_public_key, "executor_mldsa_public_key"
    )
    intent_keys = keys_of(intent_public_key, intent_mldsa_public_key, "intent_mldsa_public_key")
    escrow_keys = keys_of(
        escrow_public_key,
        escrow_mldsa_public_key,
        "escrow_mldsa_public_key",
        require_post_quantum,
    )
    log_keys = keys_of(log_public_key, log_mldsa_public_key, "log_mldsa_public_key")
    veto_mldsa = dict(veto_mldsa_public_keys or {})
    veto_keys = {
        did: keys_of(key, veto_mldsa.pop(did, None), "veto_mldsa_public_keys")
        for did, key in (veto_public_keys or {}).items()
    }
    if veto_mldsa:
        raise DeliberationError("veto_mldsa_public_keys names a DID that veto_public_keys does not")

    if EXECUTE_TYPE not in _type_list(execute_credential):
        return REASON_NOT_EXECUTE
    if not _signed_by(execute_credential, executor_keys):
        return REASON_INVALID_PROOF

    # Only the agent that made the announcement may execute it.
    agent = _issuer(intent_credential)
    if agent is None or _issuer(execute_credential) != agent:
        return REASON_UNAUTHORIZED_EXECUTOR

    announcer_keys = executor_keys if intent_public_key is None else intent_keys
    if INTENT_TYPE not in _type_list(intent_credential) or not _signed_by(
        intent_credential, announcer_keys
    ):
        return REASON_INTENT_NOT_CHECKED if intent_public_key is None else REASON_INVALID_PROOF

    # The execution is for this announcement, and for exactly its action.
    esub = _obj(execute_credential, "credentialSubject")
    isub = _obj(intent_credential, "credentialSubject")
    intent_digest = _announced_digest(isub)
    announced_id = intent_credential.get("id")
    if (
        intent_digest is None
        or not isinstance(announced_id, str)
        or not announced_id
        or esub.get("intentRef") != announced_id
        or _obj(esub, "intentDigest").get("digest") != intent_digest
        or ("intent" in esub and not _is_action(esub["intent"], intent_digest))
    ):
        return REASON_INTENT_MISMATCH
    cls = isub.get("reversibilityClass")
    if min_class is not None and _class_rank(cls) < _CLASS_RANK[min_class]:
        return REASON_CLASS_BELOW_MINIMUM

    window = _obj(isub, "challengeWindow")
    wait = _whole_seconds(window.get("minSeconds", 0))
    authorities = _dids(window.get("vetoAuthorities"))
    risky = requires_window(cls)
    if wait is None or authorities is None or (risky and wait == 0):
        return REASON_WINDOW_MISSING
    try:
        opened = timefmt.parse_protocol_time_ns(window.get("opensAt"))
        closed = timefmt.parse_protocol_time_ns(_obj(esub, "windowEvidence").get("closedAt"))
    except timefmt.ProtocolTimeError:
        return REASON_MALFORMED_TIME
    if closed > now_ns + skew_ns:
        return REASON_CLOSED_IN_FUTURE

    witnessed, reason = _witnessed_ns(
        intent_credential,
        (executor_public_key, intent_public_key),
        seen_at,
        (escrow_receipt, escrow_keys),
        (log_receipt, log_keys),
    )
    if reason is not None:
        return reason
    if witnessed is None:
        if (risky or wait > 0) and require_witness:
            return REASON_WINDOW_NOT_WITNESSED
    elif wait > 0:
        # The wait starts at the later of the opening time and the witness. It
        # must be over on your own clock, and the closing time the agent wrote
        # must say so too: no skew shortens it. Closing times are written in
        # whole seconds, so that one compares with the start's whole second.
        opened = max(opened, witnessed)
        if now_ns - opened < wait * _NS:
            return REASON_WINDOW_NOT_ELAPSED
        opened = opened // _NS * _NS
    if closed - opened < wait * _NS:
        return REASON_WINDOW_NOT_ELAPSED

    reason = _veto_problem(vetoes or [], intent_digest, authorities, veto_keys)
    if reason is not None:
        return reason
    return _weakened(intent_credential, intent_digest, other_intents or [], announcer_keys)


def verify_execution(
    execute_credential: Dict[str, Any],
    intent_credential: Dict[str, Any],
    executor_public_key: Any,
    *,
    executor_mldsa_public_key: Any = None,
    intent_public_key: Any = None,
    intent_mldsa_public_key: Any = None,
    vetoes: Optional[List[Dict[str, Any]]] = None,
    veto_public_keys: Optional[Dict[str, Any]] = None,
    veto_mldsa_public_keys: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
    seen_at: Optional[Union[str, datetime]] = None,
    escrow_receipt: Optional[Dict[str, Any]] = None,
    escrow_public_key: Any = None,
    escrow_mldsa_public_key: Any = None,
    require_post_quantum: Optional[bool] = True,
    log_receipt: Optional[Dict[str, Any]] = None,
    log_public_key: Any = None,
    log_mldsa_public_key: Any = None,
    other_intents: Optional[Iterable[Dict[str, Any]]] = None,
    require_witness: Optional[bool] = None,
    min_class: Optional[str] = None,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """
    Convenience wrapper over :func:`check_execution` (the same checks and
    arguments) returning ``(ok, credentialSubject)`` in the style of the rest of
    the SDK.

    It gives no reason. Call :func:`check_execution` to see why an action is
    refused, for example ``window_not_witnessed``.
    """
    reason = check_execution(
        execute_credential,
        intent_credential,
        executor_public_key,
        executor_mldsa_public_key=executor_mldsa_public_key,
        intent_public_key=intent_public_key,
        intent_mldsa_public_key=intent_mldsa_public_key,
        vetoes=vetoes,
        veto_public_keys=veto_public_keys,
        veto_mldsa_public_keys=veto_mldsa_public_keys,
        now=now,
        clock_skew_seconds=clock_skew_seconds,
        seen_at=seen_at,
        escrow_receipt=escrow_receipt,
        escrow_public_key=escrow_public_key,
        escrow_mldsa_public_key=escrow_mldsa_public_key,
        require_post_quantum=require_post_quantum,
        log_receipt=log_receipt,
        log_public_key=log_public_key,
        log_mldsa_public_key=log_mldsa_public_key,
        other_intents=other_intents,
        require_witness=require_witness,
        min_class=min_class,
    )
    if reason is not None:
        return False, None
    return True, execute_credential.get("credentialSubject") or {}


__all__ = [
    "DeliberationError",
    "INTENT_TYPE",
    "EXECUTE_TYPE",
    "VETO_TYPE",
    "CLASS_REVERSIBLE",
    "CLASS_REVERSIBLE_COSTLY",
    "CLASS_IRREVERSIBLE_FINANCIAL",
    "CLASS_IRREVERSIBLE_DESTRUCTIVE",
    "CLASS_IRREVERSIBLE_EXTERNAL",
    "REVERSIBLE_CLASSES",
    "IRREVERSIBLE_CLASSES",
    "REQUIRE_WITNESS_BY_DEFAULT",
    "action_digest",
    "announcement_digest",
    "requires_window",
    "commit_intent",
    "verify_intent",
    "veto_intent",
    "execute",
    "check_execution",
    "verify_execution",
]
