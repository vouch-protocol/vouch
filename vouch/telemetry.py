"""
OpenTelemetry spans for Vouch Protocol operations. Off by default.

Call :func:`enable` once and every sign, verify, delegate, guard decision,
heartbeat and session voucher check in this process becomes a span::

    import vouch.telemetry
    vouch.telemetry.enable()  # the global tracer provider
    vouch.telemetry.enable(tracer_provider=provider)  # or your own

The spans carry what an operator needs to see a decision and nothing more:
who signed or was verified, the action name, the credential id, the proof
suite, the decision and its fixed refusal reason. They never carry the
call's arguments, the intent's resource, keys, proofs or anything fetched.
A refusal reason that would name a DID has it replaced with ``<did>``. An
action name that is not plain printable text of at most 160 characters is
replaced with ``<action>``, so a caller cannot write lines or megabytes into
the trace.

A refused call puts no text the caller chose on its span: its action is
always ``<action>``, and its session and credential ids are left off. A
refused issuer's DID is never recorded, because a refused credential's
issuer is only what the credential claims. An operator who wants to see
refusals from known partners can name them: ``enable(...,
record_refused_issuers=[...])`` records the claimed issuer as
``vouch.refusal.issuer`` on a refused guard span when, and only when, it is
exactly one of the DIDs named.

Every attribute name is ``vouch.*`` and is listed in
``docs/observability/opentelemetry.md``, the one place the names are
documented for Python, TypeScript and the Go sidecar.

It needs the OpenTelemetry API (``pip install "vouch-protocol[tracing]"``).
Without :func:`enable`, nothing is imported and each operation pays one
``if`` on a module flag.
"""

from __future__ import annotations

import hashlib
import re
from contextlib import contextmanager
from typing import Any, Dict, Iterable, Iterator, Optional

__all__ = [
    "enable",
    "disable",
    "enabled",
    "operation",
    "fixed_reason",
    "proof_suite",
    "showable_action",
    "refused_issuer",
    "ACTION_STAND_IN",
    "ATTR_OPERATION",
    "ATTR_DID",
    "ATTR_ACTION",
    "ATTR_CREDENTIAL_ID",
    "ATTR_PROOF",
    "ATTR_DECISION",
    "ATTR_REASON",
    "ATTR_DETAIL",
    "ATTR_REFUSED_ISSUER",
    "ATTR_DELEGATEE",
    "ATTR_TRANSPORT",
    "ATTR_RULE_ID",
    "ATTR_TIER",
    "ATTR_SESSION_ID",
    "ATTR_INTERVAL",
    "ATTR_VALIDATOR",
    "EVENT_DECISION",
    "EVENT_EQUIVOCATION",
    "EVENT_VOUCHER_ISSUED",
]

#: The tracer's instrumentation scope name.
SCOPE = "vouch-protocol"

# -- the attribute names (docs/observability/opentelemetry.md) ---------------

ATTR_OPERATION = "vouch.operation"
ATTR_DID = "vouch.did"
ATTR_ACTION = "vouch.intent.action"
ATTR_CREDENTIAL_ID = "vouch.credential.id"
ATTR_PROOF = "vouch.proof"
ATTR_DECISION = "vouch.decision"
ATTR_REASON = "vouch.refusal.reason"
ATTR_DETAIL = "vouch.refusal.detail"
ATTR_REFUSED_ISSUER = "vouch.refusal.issuer"
ATTR_DELEGATEE = "vouch.delegation.delegatee"
ATTR_TRANSPORT = "vouch.guard.transport"
ATTR_RULE_ID = "vouch.guard.rule_id"
ATTR_TIER = "vouch.guard.tier"
ATTR_SESSION_ID = "vouch.heartbeat.session_id"
ATTR_INTERVAL = "vouch.heartbeat.interval_index"
ATTR_VALIDATOR = "vouch.heartbeat.validator"

EVENT_DECISION = "vouch.decision"
EVENT_EQUIVOCATION = "vouch.heartbeat.equivocation"
EVENT_VOUCHER_ISSUED = "vouch.voucher.issued"

ALLOW = "allow"
REFUSE = "refuse"

#: What an action name that may not go on a span is replaced with.
ACTION_STAND_IN = "<action>"

_tracer: Any = None
_refused_issuers: frozenset = frozenset()


def enable(
    tracer_provider: Any = None, *, record_refused_issuers: Optional[Iterable[str]] = None
) -> None:
    """Turn the spans on.

    Args:
      tracer_provider: an OpenTelemetry ``TracerProvider``; by default the
        global one (``opentelemetry.trace.get_tracer_provider()``).
      record_refused_issuers: DIDs of partners whose refusals you want to
        see. When a guard refuses a credential whose claimed issuer is
        exactly one of these, the span carries it as
        ``vouch.refusal.issuer``. Any other refused issuer is never
        recorded. Off (no DIDs) by default; each call replaces the list.

    Raises:
      ImportError: the OpenTelemetry API is not installed.
      ValueError: an entry of ``record_refused_issuers`` is not a DID of
        plain printable text (at most 160 characters).
    """
    global _tracer, _refused_issuers
    partners = _partner_dids(record_refused_issuers)
    try:
        from opentelemetry import trace
    except ImportError as exc:  # the tracing extra is missing
        raise ImportError(
            'vouch.telemetry needs the OpenTelemetry API: pip install "vouch-protocol[tracing]"'
        ) from exc
    from vouch._version import __version__

    _tracer = trace.get_tracer(SCOPE, __version__, tracer_provider=tracer_provider)
    _refused_issuers = partners


def _partner_dids(dids: Optional[Iterable[str]]) -> frozenset:
    if dids is None:
        return frozenset()
    if isinstance(dids, str):
        raise ValueError("record_refused_issuers takes a list of DIDs, not one string")
    out = set()
    for did in dids:
        if not isinstance(did, str) or not did.startswith("did:") or not _SHOWABLE.fullmatch(did):
            raise ValueError(f"record_refused_issuers: {did!r} is not a DID")
        out.add(did)
    return frozenset(out)


def disable() -> None:
    """Turn the spans off again, and forget the partner list."""
    global _tracer, _refused_issuers
    _tracer = None
    _refused_issuers = frozenset()


def refused_issuer(issuer: Any) -> Optional[str]:
    """The claimed issuer of a refused credential, when the operator named it
    in ``record_refused_issuers``; else None."""
    if isinstance(issuer, str) and issuer in _refused_issuers:
        return issuer
    return None


def enabled() -> bool:
    """True after :func:`enable`."""
    return _tracer is not None


# -- what may go on a span ----------------------------------------------------

# Upper or lower case, as the core reads a DID (span.rs names_a_did).
_DID = re.compile(r"did:[^\s`'\"()]+", re.IGNORECASE)
_SHOWABLE = re.compile(r"[ -~]{1,160}")


def log_digest(value: Any) -> str:
    """Text a caller chose, as a log line shows it for a refused call:
    ``sha256:`` and the first 16 hex digits of the SHA-256 of its UTF-8
    bytes. The same text always gives the same digest, so repeated tries
    can be matched up, and the text itself never reaches the log. ``-``
    when there is no text.

    A lone surrogate (half of a UTF-16 pair, which JSON can carry) counts as
    U+FFFD, as TypeScript and Go read it, so every language writes the same
    digest for the same text."""
    if not isinstance(value, str) or not value:
        return "-"
    data = value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace").encode("utf-8")
    return "sha256:" + hashlib.sha256(data).hexdigest()[:16]


def fixed_reason(reason: Any) -> str:
    """A refusal reason as it may go on a span: any DID in it replaced with
    ``<did>``, anything in brackets and anything after the first colon that
    follows a reason code dropped, at most 160 plain characters. Text that
    does not fit becomes ``refused``."""
    if not isinstance(reason, str) or not reason:
        return "refused"
    text = _DID.sub("<did>", reason)
    text = text.split(" (", 1)[0]
    head, sep, _rest = text.partition(":")
    # A reason code with details after it ("voucher_unverified:<why>",
    # "schema_invalid:<message>") keeps only the code.
    if sep and re.fullmatch(r"[a-z0-9_]+", head):
        text = head
    text = text.strip()
    return text if _SHOWABLE.fullmatch(text) else "refused"


def showable_action(action: Any) -> Optional[str]:
    """An action name as it may go on a span: plain printable text of at most
    160 characters, else ``<action>``. None when there is no action."""
    if action is None:
        return None
    if isinstance(action, str) and _SHOWABLE.fullmatch(action):
        return action
    return ACTION_STAND_IN


def showable_text(value: Any, stand_in: str) -> Optional[str]:
    """Any other caller-chosen text (a session id, a delegatee DID) as it may
    go on a span: plain printable text of at most 160 characters, else
    ``stand_in``. None when there is none."""
    if value is None:
        return None
    if isinstance(value, str) and _SHOWABLE.fullmatch(value):
        return value
    return stand_in


def proof_suite(credential: Any) -> Optional[str]:
    """The proof suite as the Go sidecar names it: ``eddsa-jcs-2022``, or the
    suites of a proof set joined with ``+``."""
    proof = credential.get("proof") if isinstance(credential, dict) else None
    proofs = proof if isinstance(proof, list) else [proof]
    suites = [p.get("cryptosuite") for p in proofs if isinstance(p, dict)]
    suites = [s for s in suites if isinstance(s, str) and _SHOWABLE.fullmatch(s)]
    return "+".join(suites) if suites else None


class _Op:
    """One operation's span. Every method is a no-op when telemetry is off."""

    __slots__ = ("_span",)

    def __init__(self, span: Any) -> None:
        self._span = span

    def set(self, key: str, value: Any) -> None:
        """Set an attribute (skipped when the value is None or empty)."""
        if self._span is None or value is None or value == "":
            return
        if isinstance(value, bool) or isinstance(value, (int, float, str)):
            self._span.set_attribute(key, value)

    def decision(self, allowed: bool, reason: Any = None, detail: Optional[str] = None) -> None:
        """Record the decision: ``vouch.decision`` and, for a refusal, the
        fixed reason (and the fixed detail, when the caller has one), as
        attributes and as one ``vouch.decision`` event."""
        if self._span is None:
            return
        attrs: Dict[str, Any] = {ATTR_DECISION: ALLOW if allowed else REFUSE}
        if not allowed:
            attrs[ATTR_REASON] = fixed_reason(reason)
            if detail:
                attrs[ATTR_DETAIL] = fixed_reason(detail)
        for key, value in attrs.items():
            self._span.set_attribute(key, value)
        # A refusal is the protocol working, so the span status stays unset;
        # only an operation that raised is marked as an error (failed()).
        self._span.add_event(EVENT_DECISION, attrs)

    def event(self, name: str, **attrs: Any) -> None:
        """Add an event with plain attributes."""
        if self._span is None:
            return
        clean = {k: v for k, v in attrs.items() if isinstance(v, (bool, int, float, str))}
        self._span.add_event(name, clean)

    def failed(self, exc: BaseException) -> None:
        """Mark the span as failed with the exception's type name only (its
        message can hold caller data)."""
        if self._span is None:
            return
        from opentelemetry.trace import Status, StatusCode

        self._span.set_attribute("error.type", type(exc).__name__)
        self._span.set_status(Status(StatusCode.ERROR))


_OFF = _Op(None)


@contextmanager
def operation(name: str, kind: str, **attrs: Any) -> Iterator[_Op]:
    """A span for one operation, or a no-op when telemetry is off.

    Args:
      name: the span name, ``vouch.sign``, ``vouch.verify`` and so on.
      kind: the ``vouch.operation`` attribute.
      attrs: attributes known at the start (None values are skipped).
    """
    tracer = _tracer
    if tracer is None:
        yield _OFF
        return
    with tracer.start_as_current_span(
        name, record_exception=False, set_status_on_exception=False
    ) as span:
        op = _Op(span)
        op.set(ATTR_OPERATION, kind)
        for key, value in attrs.items():
            op.set(key, value)
        try:
            yield op
        except BaseException as exc:
            op.failed(exc)
            raise
