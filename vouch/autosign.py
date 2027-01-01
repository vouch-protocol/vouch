"""
Zero-prompt, deterministic signing for agent tool calls.

Historically every Vouch framework integration shipped a *"make a token"* tool
that the model had to remember to call, in prose, on every action. That is
fragile: security that depends on a well-worded prompt and a cooperative LLM is
not security. If the model forgets, paraphrases, or hallucinates a token,
nothing is signed and nothing fails loudly.

This module flips it. You wrap the real tool **once**; every invocation is
signed in Python, deterministically, *before* the tool body runs. The signed
credential is published on a context variable so the outbound request (or the
receiving verifier) can pick it up. No prompt, no LLM compliance, no per-call
effort. A call that cannot be signed does not run: it raises
:class:`SigningRefusedError`, which says why and what to run.

Three tiers of effort, smallest first::

    sign_tools([charge_invoice, send_email])   # one line: wrap a list of tools
    @signed                                  # one decorator: annotate one tool
    <framework>.autosign()                   # near-zero: sign every tool, framework-wide

Identity resolves the same way ``vouch init`` set it up - environment variables
first, then the on-disk keystore (``~/.vouch/keys``), then (opt-in) an ephemeral
key. Configure it once and forget it, exactly like ``vouch git init``.

This is the issuance (signing) half. The verification half already exists:
``vouch.guard.Guard`` and ``vouch.verify`` consume the
credentials produced here.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import copy
import functools
import inspect
import math
import json
import logging
import os
import sys
import time
import warnings
from contextvars import ContextVar
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    NoReturn,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from vouch import _person, _wrapped
from vouch._operator_grant import (
    OperatorGrantError,
    Under,
    _bound_same,
    check_credential,
    checks_so_far,
    intent_copy,
    held_grant,
    signer_grant,
)
from vouch._template import field_names, fill_template, plain_number
from vouch.keys import (
    IdentityDamagedError,
    IdentityExposedError,
    IdentityVaultError,
    IdentityError,
    KeyManager,
    KeyPair,
    WrongPasswordError,
    keystore_problem,
    passphrase_from_env,
)
from vouch.signer import ParentCredential, Signer

if TYPE_CHECKING:
    from vouch.guard import Decision, Guard
from vouch._renamed import renamed

logger = logging.getLogger(__name__)

# The most recently signed credential for the current execution context. An
# outbound HTTP layer (or a test) reads this to attach the token to the real
# request without the tool body having to thread it through by hand.
_current_credential: ContextVar[Optional[Dict[str, Any]]] = ContextVar(
    "vouch_current_credential", default=None
)

#: What a look for the identity found: ``(signer, problem, failed,
#: looked_at)``. ``problem`` says why there is no signer (None when there is
#: one). ``failed`` is True when the look raised, and then ``problem`` is its
#: error.
_Answer = Tuple[Optional[Signer], Optional[str], bool, float]


class _Generation:
    """What looks found since the last reset, kept so keys are not read on
    every call. An answer without a signer never replaces one with a signer,
    whichever is written last."""

    __slots__ = ("answer",)

    def __init__(self) -> None:
        self.answer: Optional[_Answer] = None

    def keep(self, answer: _Answer) -> None:
        kept = self.answer
        if answer[0] is not None or kept is None or kept[0] is None:
            self.answer = answer


#: A new one for each reset_default_signer(). An answer from before a reset
#: never counts again, wherever the reset lands, so no reset is ever undone.
_GENERATION = _Generation()
#: Why the last look in this context gave no signer: ``(problem, failed)``.
_USED: ContextVar[Optional[Tuple[Optional[str], bool]]] = ContextVar(
    "vouch_identity_answer", default=None
)

#: What identity_problem() says when no identity is saved at all.
NO_IDENTITY_PROBLEM = "no identity is saved: run `vouch init`"
#: Why a call is refused when the signer it was given in code holds no key.
NO_KEY = "the signer it was given holds no key"
#: Why a call made inside a look for the identity (from a signal handler, or a
#: log handler for a line written during the look) is refused at once, when
#: no answer is kept yet: it never starts a look inside the look.
INSIDE = "it was made while this thread was looking for the identity; calls sign once the look ends"

#: With no identity saved, how often to look again, for one `vouch init` saves.
_LOOK_AGAIN_SECONDS = 2.0


# Sentinel kwargs the wrapper will populate if (and only if) the wrapped tool
# declares them, so a tool body can opt in to seeing its own credential.
INJECT_CREDENTIAL_KW = "vouch_credential"

#: What ``on_signed=`` receives: the credential signed for one call.
OnSigned = Callable[[Dict[str, Any]], Any]

#: How an intent field (``target`` or ``resource``) can be given: a fixed
#: string, a template such as ``"invoices/{invoice_id}"`` filled from the
#: call's arguments, or a function of the call's arguments.
IntentField = Union[str, Callable[[Dict[str, Any]], str]]

#: How a wrapper finds a call's amount (``intent.amount``, checked against a
#: grant's ``maxSpend``): the name of the argument that holds it, or a
#: function of the call's arguments (a dict) that returns it.
AmountField = Union[str, Callable[[Dict[str, Any]], Any]]


class SigningRefusedError(PermissionError):
    """A call that was to be signed could not be signed, so it is not run.

    This happens when no identity can sign it (none is saved, it is locked or
    damaged, ``VOUCH_KEY`` is broken, or the signer fails), and under a
    delegation grant when the call reaches outside the grant (another action,
    target or resource than the grant allows). The message says what to do,
    for example run ``vouch init``. ``help`` says what to do next in one or
    two plain sentences (None when the help table has nothing for it); it is
    fixed text, so it never repeats anything from the message. ``code`` is one
    fixed word when a grant is the reason, for example ``scope_exceeds_parent``
    (None otherwise).
    """

    def __init__(
        self,
        *args: Any,
        signer_said: Optional[str] = None,
        decision: Optional["Decision"] = None,
    ) -> None:
        """``signer_said`` is what the signer or the grant check itself said,
        when the message puts words around it. Only those words can give the
        code; words from anywhere else never do. ``decision`` is the guard's,
        when a wrapper's own ``guard=`` refused the call: its help and code
        are this error's."""
        super().__init__(*args)
        self._signer_said = signer_said
        self.decision = decision

    @property
    def help(self) -> Optional[str]:
        """What to do next, in one or two plain sentences, or None."""
        from vouch._help import help_for

        decision = getattr(self, "decision", None)
        return help_for(str(self)) if decision is None else decision.help

    @property
    def code(self) -> Optional[str]:
        """The fixed code when a grant is the reason, or the guard given as
        ``guard=`` refused the call, or None. It is spelled the same in every
        language."""
        from vouch._help import code_for

        decision = getattr(self, "decision", None)
        if decision is not None:
            return decision.code

        # A subclass that skips this __init__ has no signer's words.
        return code_for(str(self)) or code_for(getattr(self, "_signer_said", None))


def reset_default_signer() -> None:
    """Forget the cached auto-resolved signer (mainly for tests). The next
    call looks again. What a look already running finds is never kept, so it
    never undoes the reset. It is one step and takes no lock, so it never
    waits, from any thread or a signal handler."""
    global _GENERATION
    _GENERATION = _Generation()


def keep_signer(signer: Signer) -> None:
    """Sign the calls that find no other answer with ``signer`` until the
    next reset: the identity just made at the question. After a reset, the
    look opens it from the keystore like any saved identity."""
    _GENERATION.keep((signer, None, False, time.monotonic()))


def identity_problem() -> Optional[str]:
    """Why no identity could be used for signing, as a sentence to show the
    person running the agent, or None.

    It is set when no identity can be used: none is saved ("no identity is
    saved: run `vouch init`"), several are saved and VOUCH_DID names none of
    them, VOUCH_DID names one that is not saved, the identity is locked and no
    passphrase is set, it is damaged, VOUCH_KEY names no usable key, or the
    key VOUCH_KEY names and VOUCH_DID cannot sign together (a did:key of a
    different key).

    When looking for the identity fails with an error (an OS vault that is
    locked, for example), it is "looking for the identity failed (<that
    error>)", and the next look comes two seconds later.
    """
    try:
        _, problem, failed, _ = _answer()
    except Exception as e:  # noqa: BLE001 - a look that failed is said as its problem
        problem, failed = str(e), True
    return f"looking for the identity failed ({problem})" if failed else problem


def no_signer_reason(under: str = "") -> str:
    """Why a call has no identity to sign it, said after "<action> was not
    run: ", from the answer the call's own look gave, and never a second look.
    "There is no identity" only when none is saved; when the one saved cannot
    be used (locked, damaged, several and none named, a broken ``VOUCH_KEY``),
    the call "could not be signed", and the reason says why. After a look that
    failed, the call "cannot be signed", with the error: the words the call
    that looked got, with a grant or without."""
    problem, failed = _USED.get() or (None, False)
    if failed:
        return f"it cannot be signed ({problem})"
    problem = problem or NO_IDENTITY_PROBLEM
    if problem == NO_IDENTITY_PROBLEM:
        return f"there is no identity to sign it{under} ({problem})"
    return f"it could not be signed{under} ({problem})"


def cannot_sign(
    name: str,
    cause: str,
    parent: Any,
    error: Optional[BaseException] = None,
    not_run: str = "was not run",
    kind: Optional[str] = None,
) -> None:
    """A call to ``name`` cannot be signed, and ``cause`` says why. Raise
    :class:`SigningRefusedError`, unless the call is not under a grant
    (``parent_credential`` or ``VOUCH_GRANT``) and the computer's admin account let
    calls that cannot be signed run unsigned (see ``vouch unsigned``): then
    this returns, and the call runs with no credential, and the log warns
    once for each ``kind`` of reason (default: the type of ``error``, else
    "no identity").

    Raises:
        SigningRefusedError: "<name> <not_run>: <cause>", from ``error``.
    """
    if kind is None:
        kind = "no identity" if error is None else f"error {type(error).__qualname__}"
    if _person.may_run_unsigned(name, cause, parent is not None, kind):
        return
    if error is None:
        raise SigningRefusedError(f"{name} {not_run}: {cause}")
    raise SigningRefusedError(f"{name} {not_run}: {cause}", signer_said=str(error)) from error


def refuse_call(
    name: str,
    cause: str,
    error: Optional[BaseException] = None,
    not_run: str = "was not run",
) -> NoReturn:
    """A call to ``name`` is refused for its own arguments (``cause`` says
    why): a template they do not fill, an amount that is no amount,
    arguments passed where they cannot be named, or a value the signer
    would refuse (see :func:`check_signable`). Such a call never runs,
    whatever the admin account set: running calls unsigned (see
    :func:`cannot_sign`) is only for a missing identity or a signer that
    fails.

    Raises:
        SigningRefusedError: "<name> <not_run>: <cause>", from ``error``.
    """
    refusal = SigningRefusedError(f"{name} {not_run}: {cause}")
    if error is None:
        raise refusal
    raise refusal from error


def intent_of(
    action: Any,
    target: Any,
    resource: Any,
    amount: Optional[Union[int, float]] = None,
    extra: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """The intent :func:`sign_intent` signs for these fields: ``action``,
    ``target``, ``resource`` and ``amount``, then the fields of ``extra``
    alongside them, never over them."""
    intent: Dict[str, Any] = {"action": action, "target": target, "resource": resource}
    if amount is not None:
        intent["amount"] = plain_number(amount)
    for k, v in (extra or {}).items():
        intent.setdefault(k, v)
    return intent


#: How deep an intent may nest. The core reads a signing request 128 levels
#: deep, and the intent sits inside it.
SIGNABLE_DEPTH = 126


def _scope_value(value: Any) -> bool:
    """A non-empty string, or a non-empty list of non-empty strings: what an
    action or a target must be."""
    if isinstance(value, str):
        return bool(value)
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) and item for item in value)
    )


def check_signable(intent: Mapping[str, Any]) -> None:
    """Refuse ``intent`` when the signer would refuse it for what it holds,
    so a call is refused for its own arguments before any signer is asked
    (see :func:`refuse_call`).

    Raises:
        ValueError: an action or target that is not a non-empty string (or
            a non-empty list of them), a resource that is not a non-empty
            string, a value with no exact JSON form (text that is not valid
            Unicode, NaN or an infinity, a set or another type JSON does
            not have, an object key that is not text), a whole number
            outside 64 bits, nesting deeper than :data:`SIGNABLE_DEPTH`, or
            a value the signer reads otherwise than JSON writes it.
    """
    from vouch import _corecall
    from vouch.crypto import jcs

    for name in ("action", "target"):
        if not _scope_value(intent.get(name)):
            raise ValueError(
                f"its {name} must be a non-empty string or a non-empty list of them, "
                f"not {_shown(intent.get(name))}"
            )
    resource = intent.get("resource")
    if not isinstance(resource, str) or not resource:
        raise ValueError(f"its resource must be a non-empty string, not {_shown(resource)}")
    try:
        jcs.canonicalize(intent)
    except UnicodeError:
        raise ValueError("a text it holds is not valid Unicode (it has a lone surrogate)") from None
    except (TypeError, ValueError, RecursionError) as e:
        raise ValueError(f"a value it holds has no exact JSON form: {e}") from None
    # A float such as 1e20 counts: the signer refuses it, as RFC 8785 writes
    # it with every digit. The message is the one Signer.sign gives.
    _corecall.check_whole_numbers(intent, floats=True)
    if _corecall._nesting(intent) > SIGNABLE_DEPTH:
        raise ValueError(f"what it holds nests more than {SIGNABLE_DEPTH} levels deep")
    # The signer reads it once (intent_copy); JSON writes it as it is. A
    # value that reads two ways (an int with its own __int__, a dict whose
    # keys and items disagree, a range or a deque) is not signed as it is.
    meant = intent_copy(intent)
    try:
        written = json.loads(json.dumps(intent, allow_nan=False))
    except (TypeError, ValueError, RecursionError):
        written = None
    if meant is None or written is None or not _bound_same(written, meant):
        raise ValueError(
            "a value it holds is not plain JSON: pass text, numbers, true or false, None, "
            "lists and dicts"
        )


def _shown(value: Any) -> str:
    """``value`` for a message: short, and always printable."""
    text = ascii(value)
    return text if len(text) <= 60 else text[:57] + "..."


def names_card(resource: Any) -> Callable[[ParentCredential], bool]:
    """Whether ``resource`` is on the job card a lead keeps: then a credential
    for it is one under that card (see :func:`vouch._operator_grant.held_grant`)."""

    def for_grant(held: ParentCredential) -> bool:
        granted = _parent_intent(held).get("resource")
        return isinstance(resource, str) and resource.split("/")[0] == granted

    return for_grant


def for_card(action: str, target: Any = None) -> Callable[[ParentCredential], bool]:
    """Whether a tool call is one for the job card a lead keeps: the card
    names its action, and its target when that is plain text."""

    def for_grant(held: ParentCredential) -> bool:
        granted = _parent_intent(held)
        actions = granted.get("action")
        named = action == actions or (isinstance(actions, list) and action in actions)
        return named and (not _as_text(target) or target == granted.get("target"))

    return for_grant


def signing_grant(
    name: str,
    signer: Any,
    parent: Any,
    not_run: str = "was not run",
    *,
    action: Optional[str] = None,
    target: Any = None,
) -> Under:
    """What a call to ``name`` is signed under (see :func:`signer_grant`):
    ``parent``, else the grant ``signer`` holds, else the one ``VOUCH_GRANT``
    names, else none. ``action`` (default: ``name``) and ``target`` say
    whether a call of a lead is for the job card it keeps.

    Raises:
        SigningRefusedError: the grant cannot be used, so the call must not
            run: "<name> <not_run>: <why>".
    """
    try:
        return signer_grant(signer, parent, for_card(action or name, target))
    except OperatorGrantError as e:
        raise SigningRefusedError(f"{name} {not_run}: {e}") from e
    except Exception as e:  # noqa: BLE001 - only a grant can fail here, and it refuses
        raise SigningRefusedError(
            f"{name} {not_run}: it cannot be signed ({e})", signer_said=str(e)
        ) from e


def find_signer(
    name: str,
    signer: Any,
    parent: Any = None,
    not_run: str = "was not run",
    under: Optional[Under] = None,
) -> Tuple[Optional[Signer], Under]:
    """Who signs one call to ``name``, and what it is signed under: every
    signing helper finds them this way. ``signer`` is the one the call was
    given (None: the identity of this process). ``under`` is what the call is
    signed under when the caller knows it already, else
    :func:`signing_grant` finds it from ``parent``.

    With no identity saved at all, the person at the terminal may make one
    now (see :func:`vouch._person.offer_identity`). Returns ``(None, under)``
    when the call cannot be signed and a person let such calls run unsigned
    (see :func:`cannot_sign`).

    Raises:
        SigningRefusedError: the call cannot be signed, so it must not run:
            "<name> <not_run>: <why>".
    """
    if under is None:
        under = signing_grant(name, signer, parent, not_run)
    found = resolve_signer(signer)  # a look that failed: no_signer_reason() says so
    if found is None and signer is not None:  # given in code: no look was made
        cannot_sign(name, NO_KEY + under.words, under.parent, not_run=not_run, kind=NO_KEY)
    elif found is None:
        found = _person.offer_identity(name, signer, under.parent)
        if found is None:
            reason = no_signer_reason(under.words)
            cannot_sign(name, reason, under.parent, not_run=not_run, kind=reason.split(" (")[0])
    return found, under


def plain_on_signed(on_signed: Optional[OnSigned]) -> Optional[OnSigned]:
    """``on_signed``, checked when a tool is wrapped: nothing awaits it, so an
    async one would never run.

    Raises:
        TypeError: ``on_signed`` is an async function.
    """
    if on_signed is not None and is_async_callable(on_signed):
        raise TypeError(
            "on_signed must be a plain function: an async one is never awaited, so it "
            "would never run. Pass a plain function"
        )
    return on_signed


def tell_signed(
    on_signed: OnSigned, credential: Dict[str, Any], name: str, not_run: str = "was not run"
) -> None:
    """Give ``on_signed`` the credential for a call to ``name``. When it fails,
    or returns a coroutine nobody started (nothing awaits it), the call does
    not run, so no credential is left current for it. A task or future it
    started is its own, and the call runs.

    Raises:
        SigningRefusedError: ``on_signed`` returned a coroutine.
        BaseException: whatever ``on_signed`` raised.
    """
    try:
        result = on_signed(credential)
    except BaseException:
        _current_credential.set(None)
        raise
    if inspect.iscoroutine(result):
        result.close()  # it never started: no "never awaited" warning
        _current_credential.set(None)
        raise SigningRefusedError(
            f"{name} {not_run}: on_signed returned a coroutine; the audit did not run"
        )
    # on_signed may have signed something of its own (an audit note), which
    # made that current: the call runs with its own credential.
    _current_credential.set(credential)


async def in_thread(func: Callable[..., Any], *args: Any) -> Any:
    """``func(*args)``, on a worker thread so that the event loop keeps
    running. Under an event loop that is not asyncio's it runs here."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return func(*args)
    return await asyncio.to_thread(func, *args)


def session_passes(signer: Any, credential: Dict[str, Any]) -> Dict[str, Any]:
    """What goes with a call under a job card that a vitals service counts:
    the agent's job pass and its proof for this ``credential``, as
    :class:`vouch.guard.Call` takes them. ``{}`` for any other call, and for a
    ``signer`` that is not an ``AgentIdentity``, which has no heartbeats. The
    pass is fetched from the vitals service when the one held runs out."""
    from vouch.agent import AgentIdentity
    from vouch.job._rules import pass_context

    if not isinstance(signer, AgentIdentity) or pass_context(credential) is None:
        return {}
    return {"live_pass": signer.job_pass, "session_proof": signer.session_proof(credential)}


def guard_setting(guard: Any) -> Optional["Guard"]:
    """``guard=`` as a wrapper takes it.

    Raises:
      TypeError: it is not a :class:`vouch.Guard`.
    """
    for one in _wrapped.guards_in(guard):
        from vouch.guard import Guard

        if not isinstance(one, Guard):
            raise TypeError(f"guard= takes a vouch.Guard, not a {type(one).__name__}")
    return guard


class GuardCheck(NamedTuple):
    """A signed call on its way to its tool. :meth:`run` (or :meth:`arun`,
    which leaves the event loop free) comes after the call is signed and kept
    by ``on_signed``, right before the tool: the wrapper's own ``guard=``, when
    there is one, has to allow the call (each of them, for a tool that was given
    several: the job card still counts one call), and under a job card the arguments
    must still be the ones that were signed. ``now`` gives the arguments as
    the tool would get them at that moment, and ``takes`` says which arguments
    the tool takes (:func:`vouch.guard._resource.what_it_takes`), for one that
    is handed the model's arguments before anything checked them: the guard
    refuses one the tool does not take."""

    guard: Optional["Guard"]
    signer: Any
    parent: Optional[ParentCredential]
    name: str
    action: str
    now: Callable[[], Mapping[str, Any]]
    credential: Optional[Dict[str, Any]]
    takes: Mapping[str, Any] = {}

    def run(self) -> None:
        """Returns when the tool may run with the arguments it has now.

        Raises:
          SigningRefusedError: the guard refuses the call, or its arguments
            changed since it was signed, so the tool must not run. ``code``
            and ``help`` are the guard's.
        """
        with _none_current_on_failure():
            for guard, counted in self._guards():
                self._settle(self._decide(guard, counted), counted)
            self._still_signed()

    async def arun(self) -> None:
        """:meth:`run` for an async call: the guard, which may read a file or
        ask a server, checks it on a worker thread. A call that is cancelled
        meanwhile leaves no credential current."""
        with _none_current_on_failure():
            for guard, counted in self._guards():
                self._settle(await in_thread(self._decide, guard, counted), counted)
            self._still_signed()

    @contextlib.contextmanager
    def counted(self) -> Iterator[None]:
        """Around the tool, once :meth:`run` returned: when a call the guard
        counted then fails, its error says that it still counts."""
        try:
            yield
        except Exception as e:
            if self.guard is not None:
                _say_it_counted(self.name, e)
            raise

    def _guards(self) -> List[Tuple["Guard", bool]]:
        """Each guard, and whether one before it counted the call."""
        return [(guard, at > 0) for at, guard in enumerate(_wrapped.guards_in(self.guard))]

    def _decide(self, guard: "Guard", counted: bool) -> Union["Decision", str]:
        """What ``guard`` decides, or why there is no decision."""
        from vouch.guard import Decision
        from vouch.guard._engine import counted_already
        from vouch.guard._resource import json_ready

        if self.credential is None or _job_card_id(self.parent) is None:
            return "guard= checks calls under a job card, and this call is under none"
        try:
            before = [one for one, _ in self._guards()]
            before = before[: next(at for at, one in enumerate(before) if one is guard)]
            with counted_already(self.credential, [one.replay_store for one in before]):
                decision = guard.check_call(
                    {
                        "action": self.action,
                        "arguments": json_ready(dict(self.now())),
                        "credential": self.credential,
                    },
                    **self.takes,
                    **session_passes(self.signer, self.credential),
                )
        except Exception as e:  # noqa: BLE001 - a check that fails refuses the call
            logger.warning("The guard could not check %s: %s", self.name, type(e).__name__)
            return "the guard could not check it"
        if not isinstance(decision, Decision):
            return "the guard gave no decision"
        return decision

    def _settle(self, decision: Union["Decision", str], counted: bool) -> None:
        still = ". Another guard let it through first, so the call still counts" if counted else ""
        if isinstance(decision, str):
            raise SigningRefusedError(f"{self.name} was not run: {decision}{still}")
        if decision.allowed is True:
            return
        why = f"{decision.reason} ({decision.detail})" if decision.detail else decision.reason
        raise SigningRefusedError(
            f"{self.name} was not run: the guard refused it: {why}{still}", decision=decision
        )

    def _still_signed(self) -> None:
        """Whether a call under a job card would still sign for the same
        arguments. The caller keeps the lists and dicts it passed, and may
        have changed them while the guard was asked."""
        from vouch.job import _rules as job_rules

        card_id = None if self.credential is None else _job_card_id(self.parent)
        if self.credential is None or card_id is None:
            return
        try:
            resource = job_rules.call_resource(card_id, self.now())
        except Exception as e:  # noqa: BLE001 - what cannot be hashed is not what was signed
            resource = type(e).__name__
        if resource != self.credential["credentialSubject"]["intent"]["resource"]:
            raise SigningRefusedError(
                f"{self.name} was not run: its arguments changed after the call was signed"
            )


@contextlib.contextmanager
def _none_current_on_failure() -> Iterator[None]:
    """A call that stops here, a cancelled one too, leaves no credential current."""
    try:
        yield
    except BaseException:
        _current_credential.set(None)
        raise


def _say_it_counted(name: str, error: Exception) -> None:
    """Tell whoever reads ``error``, or the log, that the failed call counts."""
    said = f"{name} was let through under its job card before it failed, so the call still counts."
    logger.warning("%s", said)
    add_note = getattr(error, "add_note", None)  # Python 3.11 and later
    if callable(add_note):
        add_note(said)


#: A call about to run: the signed call (None: the tool around this function
#: signed it already), and what runs the tool.
Ready = Tuple[Optional[GuardCheck], Callable[[], Any]]


def run_signed(
    prepare: Callable[[], Ready],
    refused: Optional[Callable[[SigningRefusedError], Any]] = None,
    by: Any = None,
    named: Optional[Callable[[], Mapping[str, Any]]] = None,
) -> Any:
    """One call of a tool, in the order every wrapper keeps: ``prepare`` signs
    it, the guard given allows it, its arguments are still the signed ones,
    and only then the tool runs. ``refused`` gives the answer to a refused
    call; without it the refusal is raised. ``by`` is the signing wrapper and
    ``named`` gives the call's arguments, for :func:`vouch._wrapped.note`.

    Raises:
      SigningRefusedError: the call must not run.
    """
    try:
        check, tool = prepare()
        if check is not None:
            check.run()
    except SigningRefusedError as e:
        _wrapped.note(by, e, named)
        if refused is None:
            raise
        return refused(e)
    _wrapped.note(by, None, named)
    with _wrapped.nothing_handed(), contextlib.nullcontext() if check is None else check.counted():
        return tool()


async def arun_signed(
    prepare: Callable[[], Ready],
    refused: Optional[Callable[[SigningRefusedError], Any]] = None,
    by: Any = None,
    named: Optional[Callable[[], Mapping[str, Any]]] = None,
) -> Any:
    """:func:`run_signed` for a tool that is awaited."""
    try:
        check, tool = prepare()
        if check is not None:
            await check.arun()
    except SigningRefusedError as e:
        _wrapped.note(by, e, named)
        if refused is None:
            raise
        return refused(e)
    _wrapped.note(by, None, named)
    with _wrapped.nothing_handed(), contextlib.nullcontext() if check is None else check.counted():
        return await tool()


class _Look:
    """One call's look for the identity: why it found no signer, and the
    lines it logs once its answer is kept, so a log handler that signs finds
    that answer. It is running until those lines are written."""

    def __init__(self) -> None:
        self.running = True
        self.seen: Optional[str] = None  # what the look before it found, so a warning comes once
        self.problem: Optional[str] = None
        self.lines: List[Tuple[int, str, Tuple[Any, ...]]] = []

    def log(self, level: int, message: str, *args: Any) -> None:
        self.lines.append((level, message, args))

    def refuse(self, problem: str) -> None:
        """Record and log why no saved identity is used."""
        from vouch.keys import with_key_advice

        self.problem = with_key_advice(problem)
        self.log(
            logging.ERROR,
            "Vouch autosign: %s. Calls that must be signed are refused until then.",
            self.problem,
        )


#: The look running in this context. Each thread, asyncio task and greenlet
#: has its own; a signal handler or a log handler runs in the one it
#: interrupts.
_LOOKING: ContextVar[Optional[_Look]] = ContextVar("vouch_identity_look", default=None)


def resolve_signer(signer: Optional[Signer] = None) -> Optional[Signer]:
    """Resolve the Signer to use, cheapest source first.

    Resolution order, mirroring how ``vouch init`` / ``vouch git init`` already
    provision identity:

      1. An explicit ``signer`` argument (a Signer or an AgentIdentity).
      2. ``VOUCH_KEY``: a key inline or in a key file, with ``VOUCH_DID``,
         or the DID the key file
         names, or the key's did:key; or ``ephemeral[:<domain>]`` (a freshly generated
         key, logged loudly, because ephemeral identities are not auditable
         across restarts). See :mod:`vouch.keys.source`.
      3. The on-disk keystore at ``$VOUCH_DIR/keys``: the identity
         ``VOUCH_DID`` names, else the only one saved. With several saved and
         no ``VOUCH_DID``, none is picked (see :func:`identity_problem`). A
         locked identity opens with ``VOUCH_KEY_PASSPHRASE``.

    Returns ``None`` if no identity can be resolved; :func:`identity_problem`
    says why. A signed call then does not run, unless a person let such
    calls run unsigned (see :func:`cannot_sign`). The answer is kept. Only when
    it is "no identity is saved", or after a look that failed with an error
    (an OS vault that is locked, for example), does this look again, at
    most every two seconds, so an identity ``vouch init`` saves later, or a
    vault that opens later, is used without a restart. Any other problem (a
    locked or damaged identity, a broken ``VOUCH_KEY``) is kept: once it is
    fixed, restart the program and it signs. Two threads may look at once;
    neither waits for the other.
    """
    if signer is not None:
        # An AgentIdentity signs with the signer it holds.
        return getattr(signer, "signer", signer)
    try:
        return _answer()[0]
    except Exception:  # noqa: BLE001 - identity_problem() and the refusal say why
        return None


def _answer() -> _Answer:
    """The answer to sign with: the kept one while it counts, else what a new
    look finds. When a reset lands during the look, what it found is not
    kept, and the call looks once more. It uses what that second look finds,
    even when another reset lands in it, as if it ran just before that reset.
    A call made inside a look, while no answer is kept, gets :data:`INSIDE`
    at once. Raises as :func:`resolve_signer`."""
    kept = _GENERATION.answer
    inside = _LOOKING.get()
    if kept is not None and not _look_again(kept):
        answer = kept
    elif inside is not None and inside.running:  # never a look inside a look
        answer = (None, INSIDE, False, time.monotonic())
    else:
        # The look runs in a copy of this context, so it is never left marked
        # here: a Ctrl-C at any moment, even as the look ends, cannot leave
        # every later call of this thread refused with INSIDE.
        answer, error = contextvars.copy_context().run(_look)
        if error is not None:
            _USED.set((answer[1], True))
            raise error
    _USED.set((answer[1], answer[2]))
    return answer


def _look() -> Tuple[_Answer, Optional[Exception]]:
    """One look for the identity, and the error it failed with, if any. Run
    it in a context of its own (see :func:`_answer`): it marks that context
    as looking and never unmarks it."""
    look, error = _Look(), None
    _LOOKING.set(look)
    try:
        for _ in range(2):
            token = _GENERATION
            kept = token.answer
            look.seen, look.problem = (kept[1] if kept is not None else None), None
            try:
                found = _build_default_signer(look)
                answer, error = (found, look.problem, False, time.monotonic()), None
            except Exception as e:
                answer, error = (None, str(e), True, time.monotonic()), e
            if token is _GENERATION:  # an answer a reset overtook is never kept
                token.keep(answer)
                break
        for level, message, args in look.lines:  # once kept: a log handler that signs finds it
            logger.log(level, message, *args)
    finally:
        look.running = False  # for a context copied during the look
    return answer, error


def _look_again(answer: _Answer) -> bool:
    """Whether to look past ``answer``: none was saved, or the look failed, two
    seconds ago or more."""
    _, problem, failed, looked_at = answer
    return (failed or problem == NO_IDENTITY_PROBLEM) and (
        time.monotonic() - looked_at >= _LOOK_AGAIN_SECONDS
    )


def _saved_post_quantum_provider(
    km: KeyManager, did: str, passphrase: Optional[str] = None
) -> Callable[[], Tuple[bytes, bytes]]:
    """Fetch the identity's saved ML-DSA key on first use, creating and
    saving it if it has none yet, so the same key signs on every run."""

    def provide() -> Tuple[bytes, bytes]:
        try:
            keypair = km.ensure_post_quantum_key(did, passphrase).mldsa_keypair()
        except OSError as e:
            raise ValueError(
                f"cannot save the post-quantum key for {did}: {e.strerror or e}"
            ) from None
        if keypair is None:  # pragma: no cover - ensure always adds one
            raise ValueError(f"no post-quantum key could be saved for {did}")
        return keypair

    return provide


def attach_saved_post_quantum_key(signer: Signer, did: str) -> None:
    """Let a signer made from VOUCH_KEY use its identity's saved post-quantum key.

    VOUCH_KEY holds the Ed25519 key only. When the keystore holds the same
    identity (the same public key), unlocked, its saved ML-DSA key is used,
    so post-quantum proofs carry the same key on every run. Otherwise nothing
    changes.

    Raises:
      Exception: the keystore entry is locked or damaged; the signer is left
        as it was.
    """
    km = KeyManager()
    stored = km.get_public_key(did)
    same = stored is not None and _public_x(stored) == _public_x(signer.get_public_key_jwk())
    passphrase = passphrase_from_env() if same and km.is_locked(did) else None
    if same and km.load_identity(did, passphrase) is not None:
        signer._mldsa_provider = _saved_post_quantum_provider(km, did, passphrase)


def _public_x(jwk_json: str) -> Optional[str]:
    try:
        value = json.loads(jwk_json).get("x")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str) else None


def open_saved_identity(
    km: KeyManager, wanted_did: Optional[str] = None, vault_errors: bool = False
) -> Tuple[Optional[KeyPair], Optional[str], Optional[str]]:
    """The saved identity this process signs as, the passphrase that opened
    it, and why none can be used: ``(keypair, passphrase, problem)``.

    That is the identity ``wanted_did`` or VOUCH_DID names, else the only one
    in the keystore. Nothing saved at all gives ``(None, None, None)``. When
    several are saved and none is named, when the named one is not saved,
    when it is locked with no passphrase set, or when a saved identity is
    damaged or cannot be opened, the problem says so: never another identity,
    and never a throwaway one. With ``vault_errors``, an OS vault that does
    not give the lock back (it may open later) raises IdentityVaultError
    instead.
    """
    saved = sorted({entry["did"] for entry in km.list_identities()})
    wanted = wanted_did or os.getenv("VOUCH_DID") or None
    problem = km.damaged()
    if problem is None and (wanted not in saved if wanted else not saved):
        problem = km.file_problem(wanted)
    if problem is not None:
        return None, None, problem
    if not saved:
        # Nothing is saved at all: the usual "no identity" path applies.
        return None, None, None
    if wanted:
        if wanted not in saved:
            return (
                None,
                None,
                f"VOUCH_DID is {wanted}, but no identity is saved for it in {km.key_dir}. "
                "Set VOUCH_DID to a saved identity (`vouch whoami` prints it), or unset it"
                if not wanted_did
                else f"no identity is saved for {wanted} in {km.key_dir}. "
                "`vouch whoami` prints the saved one",
            )
        did = wanted
    elif len(saved) > 1:
        return (
            None,
            None,
            f"several identities are saved ({', '.join(saved)}): set VOUCH_DID to the one "
            "to sign as",
        )
    else:
        did = saved[0]

    locked = km.is_locked(did)
    passphrase = passphrase_from_env() if locked else None
    if locked and not passphrase:
        return (
            None,
            None,
            f"the identity {did} is locked with a passphrase: set VOUCH_KEY_PASSPHRASE to it",
        )
    try:
        return km.load_identity(did, passphrase), passphrase, None
    except IdentityDamagedError as e:
        # Never sign as someone else, or as a throwaway identity, because a
        # real identity is broken. Say so plainly instead.
        return (
            None,
            None,
            f"the identity in {km._get_filename(did)} is damaged ({e}). Restore it from a backup",
        )
    except WrongPasswordError:
        return None, None, f"VOUCH_KEY_PASSPHRASE is not the passphrase of {did}"
    except IdentityExposedError as e:
        return None, None, str(e)
    except IdentityVaultError as e:
        if vault_errors:
            raise
        return None, None, str(e)
    except (IdentityError, OSError) as e:
        return None, None, f"the identity {did} cannot be read ({e})"


def _signer_from_keystore(
    km: KeyManager, look: _Look, wanted_did: Optional[str] = None
) -> Tuple[Optional[Signer], bool]:
    """The saved identity to sign as (see :func:`open_saved_identity`), and
    whether to stop looking: no signer is returned when none can be used, and
    the search stops unless nothing is saved at all."""
    # A vault that does not give the lock back may open later (a keyring
    # that unlocks at login): that look fails, and the next one tries again.
    kp, passphrase, problem = open_saved_identity(km, wanted_did, vault_errors=True)
    if problem is not None:
        look.refuse(problem)
        return None, True
    if kp is None:
        return None, False
    try:
        signer = Signer(
            private_key=kp.private_key_jwk,
            did=kp.did,
            mldsa_keypair=kp.mldsa_keypair(),
            slhdsa128_keypair=kp.slhdsa128_keypair(),
            mldsa_provider=_saved_post_quantum_provider(km, kp.did, passphrase),
        )
    except ValueError as e:
        # For example a did:key file whose key is not the one its DID names.
        look.refuse(
            f"the identity in {km._get_filename(kp.did)} is damaged ({e}). Restore it from a backup"
        )
        return None, True
    look.log(logging.INFO, "Vouch autosign using keystore identity %s", kp.did)
    return signer, False


def _build_default_signer(look: _Look) -> Optional[Signer]:
    """The signer a look finds. When there is none, ``look.problem`` says why."""
    from vouch.keys.source import KeySourceError, check_private_half, did_key_for, key_place
    from vouch.keys.source import key_spec, load_keys

    # 2. VOUCH_KEY: where the key is.
    try:
        spec = key_spec()
    except KeySourceError as e:
        look.refuse(str(e))
        return None
    wanted_did: Optional[str] = None
    if spec is not None and spec.kind == "ephemeral":
        from vouch.keys import generate_identity

        kp = generate_identity(domain=spec.value or "ephemeral.agent.local")
        look.log(
            logging.WARNING,
            "Vouch autosign generated an EPHEMERAL identity (%s). It is not "
            "persisted; run `vouch init` for a stable, auditable identity.",
            kp.did,
        )
        return Signer(private_key=kp.private_key_jwk, did=kp.did)
    if spec is not None and spec.kind == "kms":
        look.refuse(
            "VOUCH_KEY names a cloud key (kms:), which only `vouch sidecar` signs with; "
            "run the sidecar and sign through it"
        )
        return None
    if spec is not None:
        try:
            # The key file's post-quantum keys come with it, so the default
            # (both signatures) works for an identity copied by its key file.
            private_key, file_did, mldsa_pair, slhdsa_pair = load_keys(spec, passphrase_from_env())
        except KeySourceError as e:
            look.refuse(str(e))
            return None
        try:
            check_private_half(private_key, spec)
            did = os.getenv("VOUCH_DID") or file_did or did_key_for(private_key, spec)
        except KeySourceError as e:
            look.refuse(str(e))
            return None
        try:
            signer = Signer(
                private_key=private_key,
                did=did,
                mldsa_keypair=mldsa_pair,
                slhdsa128_keypair=slhdsa_pair,
            )
        except ValueError as e:
            # Never fall back to another identity: the environment names the
            # one to sign as (for example a did:key of a different key).
            both = "VOUCH_KEY and VOUCH_DID" if os.getenv("VOUCH_DID") else key_place(spec)
            look.refuse(f"{both} cannot sign: {e}")
            return None
        else:
            try:
                attach_saved_post_quantum_key(signer, did)
            except Exception as e:  # a locked or damaged keystore entry
                look.log(logging.DEBUG, "No saved post-quantum key for %s: %s", did, e)
            if not signer.has_saved_mldsa_key():
                look.log(
                    logging.INFO,
                    "Vouch autosign: %s comes from VOUCH_KEY, which carries no "
                    "post-quantum key, so it signs only with post_quantum=False. To sign "
                    "with both proofs, use the identity `vouch init` saved with its ML-DSA key.",
                    did,
                )
            return signer

    # 3. On-disk keystore: whatever `vouch init` saved. A locked identity needs
    #    its passphrase in the environment, as nobody can be asked for it here.
    try:
        km = KeyManager()
    except OSError as e:
        problem = keystore_problem()
        if problem is not None:
            look.refuse(problem)
            return None
        # No keystore folder, and none can be made (for example in a home
        # folder that cannot be written). There is no saved identity.
        look.log(logging.DEBUG, "Keystore unavailable: %s", e)
    else:
        signer, damaged = _signer_from_keystore(km, look, wanted_did)
        if signer is not None or damaged:
            return signer

    look.problem = NO_IDENTITY_PROBLEM
    once = logging.DEBUG if look.seen == NO_IDENTITY_PROBLEM else logging.WARNING
    look.log(
        once,
        "Vouch Protocol autosign found no identity (no VOUCH_KEY, no keystore identity), "
        "so the calls it is asked to sign are refused, unless the admin account let such calls "
        "run unsigned. Run `vouch init` to fix, or set VOUCH_KEY.",
    )
    return None


def _truthy(value: Optional[str]) -> bool:
    return bool(value) and value.strip().lower() not in {"0", "false", "no", "off", ""}


def current_credential() -> Optional[Dict[str, Any]]:
    """The credential signed for the most recent protected call, or None when
    that call could not be signed (no identity to sign as).

    Example:
      ```python
      from vouch import AgentIdentity, current_credential, sign_intent

      agent = AgentIdentity(persist=False)
      sign_intent("read", target="reports-api", resource="reports/q3", signer=agent.signer)
      print(current_credential()["issuer"] == agent.did)  # True
      ```
    """
    return _current_credential.get()


def current_token_header(header: str = "Vouch-Credential") -> Dict[str, str]:
    """A ready-to-attach HTTP header dict for the current credential.

    Empty if nothing has been signed in this context yet. Lets a tool body do::

        requests.post(url, json=body, headers=current_token_header())
    """
    import json

    cred = _current_credential.get()
    if cred is None:
        return {}
    return {header: json.dumps(cred)}


@renamed(parent="parent_credential")
def sign_intent(
    action: str,
    *,
    target: str = "unspecified",
    resource: str = "unspecified",
    amount: Optional[Union[int, float]] = None,
    signer: Optional[Signer] = None,
    extra: Optional[Dict[str, Any]] = None,
    parent_credential: Optional[ParentCredential] = None,
    publish: bool = True,
    valid_seconds: Optional[int] = None,
    post_quantum: Optional[bool] = None,
) -> Optional[Dict[str, Any]]:
    """Sign a single intent and (by default) publish it as the current credential.

    This is the one place signing happens for the whole autosign layer. All
    three intent fields required by Specification §5.4.1 (``action``,
    ``target``, ``resource``) are always populated, defaulting to sensible
    placeholders so a caller can sign with just an action.

    ``amount`` states what the action spends (``intent.amount``), for a grant
    that caps spending. Give 0 for an action that spends nothing.

    Pass ``parent_credential`` (a delegation grant credential from
    :func:`delegate`, or the grant chain a delegatee was handed) to chain this
    credential under it; the protocol's resource-narrowing rule (§9.3) is
    enforced - a child can only narrow the granted authority. Without it, a
    helper (:meth:`vouch.AgentIdentity.helper`) given as ``signer`` signs
    under the grant it holds, and so does the agent that made it for a
    ``resource`` on that job card. Else the grant the environment variable
    ``VOUCH_GRANT`` names is used, when there is one.

    The credential carries two proofs by default, Ed25519 and ML-DSA (and
    SLH-DSA too when the signer holds that key). ``post_quantum=False`` signs
    with the Ed25519 key alone, for a key held elsewhere or a verifier that
    accepts that. For a helper (:meth:`vouch.AgentIdentity.helper`) under its
    job card the default is the Ed25519 proof alone, as with
    :meth:`vouch.AgentIdentity.sign_call`; ``post_quantum=True`` adds the
    others.

    With ``publish`` on, the current credential is cleared first, so when
    signing fails (no identity, or a call outside the grant) no earlier
    credential is left looking like this call's.

    Returns the signed Verifiable Credential dict, or ``None`` if no identity
    could be resolved (:func:`identity_problem` says why). A signed function
    or tool does not run then, unless a person let such calls run unsigned.

    Raises:
      ValueError: the intent reaches outside the grant (the narrowing rule), or
        ``VOUCH_GRANT`` names no usable grant.

    Example:
      ```python
      from vouch import AgentIdentity, sign_intent

      agent = AgentIdentity(persist=False)
      credential = sign_intent("read", target="reports-api", resource="reports/q3", signer=agent.signer)
      print(credential["credentialSubject"]["intent"]["action"])  # read
      ```
    """
    if publish:
        _current_credential.set(None)
    under = signer_grant(signer, parent_credential, names_card(resource))
    return _sign_under(
        under,
        action,
        target=target,
        resource=resource,
        amount=amount,
        signer=signer,
        extra=extra,
        publish=publish,
        valid_seconds=valid_seconds,
        **proofs_for(_wrapped.post_quantum_setting(post_quantum), under.parent, signer),
    )


def _sign_under(
    under: Under,
    action: str,
    *,
    target: str,
    resource: str,
    amount: Optional[Union[int, float]] = None,
    signer: Optional[Signer] = None,
    extra: Optional[Dict[str, Any]] = None,
    publish: bool = True,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Optional[Dict[str, Any]]:
    """:func:`sign_intent`, once it is known what the credential is signed under."""
    if publish:
        _current_credential.set(None)
    resolved = resolve_signer(signer)
    if resolved is None:
        if signer is not None:  # given a signer, but it holds none
            under.refuse(ValueError(NO_KEY))
        return None

    intent = intent_of(action, target, resource, amount, extra)
    under.check(intent)
    issue = functools.partial(resolved.sign, post_quantum=post_quantum)
    meant = intent_copy(intent)  # the one reading of it: checked, signed and compared
    try:
        since = checks_so_far()
        made = issue(
            copy.deepcopy(intent if meant is None else meant),
            parent_credential=under.parent,
            valid_seconds=valid_seconds,
        )
        credential = check_credential(made, meant, resolved, under.parent, since=since)
    except ValueError as e:
        under.refuse(e)
    if publish:
        _current_credential.set(credential)
    return credential


def _job_card_id(parent: Optional[ParentCredential]) -> Optional[str]:
    """The card id when the grant a call is signed under is a job card or a
    grant under one (its resource is ``job:<card id>``), else None."""
    from vouch.job._rules import card_id_of

    granted = _parent_intent(parent).get("resource")
    if not isinstance(granted, str) or "/" in granted:
        return None
    return card_id_of(granted)


def card_resource(
    parent: Optional[ParentCredential], action: str, target: str, arguments: Any
) -> Optional[str]:
    """What a call signed under a job card acts on: ``job:<card
    id>/sha256:<hash of its arguments>``, whatever ``resource=`` or a server's
    template says. None when ``parent`` is not a job card or a grant under
    one. Every wrapper that signs a call asks here.

    Raises:
      ValueError: the call is off the card, or its arguments cannot be hashed.
    """
    card_id = _job_card_id(parent)
    if card_id is None:
        return None
    if not isinstance(arguments, Mapping):
        raise ValueError("a call under a job card takes its arguments by name")
    return _job_call(card_id, parent, action, target, arguments)


def proofs_for(
    post_quantum: Optional[bool],
    parent: Optional[ParentCredential],
    signer: Any,
) -> Dict[str, bool]:
    """The ``post_quantum`` option a wrapper signs one call with, for the
    ``signer`` it was given. What was chosen counts. Else a call by a helper
    (:meth:`vouch.AgentIdentity.helper`) under its job card carries the Ed25519
    proof alone, as :meth:`vouch.AgentIdentity.sign_call` signs it. Any other
    call, a lead's under its card included, is signed as :func:`sign_intent`
    signs by default, with both proofs."""
    if post_quantum is not None:
        return {"post_quantum": post_quantum}
    helper = getattr(signer, "_is_helper", False) is True and _job_card_id(parent) is not None
    return {"post_quantum": False} if helper else {}


def _job_call(
    card_id: str,
    parent: Optional[ParentCredential],
    action: str,
    target: str,
    arguments: Mapping[str, Any],
) -> str:
    """The resource of a call under a job card. When the whole chain is at
    hand, the core's job step runs first, so a call the card does not allow
    is never signed.

    Raises:
      ValueError: the call is off the card, or its arguments cannot be hashed.
    """
    resource, refusal = job_call_checked(card_id, parent, action, target, arguments)
    if refusal is not None:
        raise ValueError(f"{refusal.get('reason')}: {refusal.get('detail')}")
    return resource


def job_call_checked(
    card_id: str,
    parent: Optional[ParentCredential],
    action: str,
    target: str,
    arguments: Mapping[str, Any],
) -> Tuple[str, Optional[Dict[str, Any]]]:
    """``(the resource of a call under a job card, None)``, or ``("", the
    core's refusal)`` when the card is at hand and does not allow the call.

    Raises:
      ValueError: the arguments cannot be hashed (the core's words).
    """
    from vouch.job import _rules as job_rules

    resource = job_rules.call_resource(card_id, arguments)
    chain = list(parent) if isinstance(parent, (list, tuple)) else [parent]
    if chain and job_rules.job_of(chain[0]) is not None:
        made = {
            "issuer": "did:example:signer",
            "credentialSubject": {
                "intent": {"action": action, "target": target, "resource": resource},
                "delegationChain": [{"parentCredential": g} for g in chain],
            },
        }
        try:
            checked = job_rules.check(
                made,
                action=action,
                target=target,
                resource=resource,
                arguments=arguments,
                store_id=None,
                chain=chain,
            )
        except ValueError as e:
            # The guard's words for a card it cannot read.
            detail = f"the job card could not be checked: {e}"
            return "", {"code": "job_outside", "reason": "outside the job card", "detail": detail}
        if checked.get("kind") == "refused":
            return "", dict(checked.get("refusal") or {})
    return resource, None


def _parent_intent(parent: Optional[ParentCredential]) -> Dict[str, Any]:
    """The granted intent inside a delegation grant credential (the last
    grant of a grant chain), or {} (also for something that is not shaped like a
    grant, which signing refuses)."""
    if isinstance(parent, (list, tuple)):
        parent = parent[-1] if parent else None
    subject = parent.get("credentialSubject") if isinstance(parent, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    return intent if isinstance(intent, dict) else {}


@renamed(parent="parent_credential")
def delegate(
    *,
    action: str,
    target: str,
    resource: str,
    to: Optional[str] = None,
    signer: Optional[Signer] = None,
    valid_seconds: Optional[int] = None,
    reputation_score: Optional[int] = None,
    parent_credential: Optional[ParentCredential] = None,
    max_spend: Optional[Union[int, float]] = None,
    policy: Optional[Dict[str, Any]] = None,
    post_quantum: Optional[bool] = None,
) -> Optional[Union[Dict[str, Any], List[Dict[str, Any]]]]:
    """Issue a delegation grant in one call (the principal/supervisor side).

    The principal (resolved signer) authorizes ``action`` on ``target`` /
    ``resource`` for the agent named by ``to``. Hand the returned grant to that
    agent and pass it as ``parent_credential=`` to :func:`sign_tools` /
    :func:`signed` / :func:`sign_intent`; every action the agent signs is
    then chained under
    this grant and can only *narrow* the authority, never widen it, on action,
    target, resource, time, rate and policy (Specification §9.3)::

        grant = vouch.delegate(action="charge", target="api.bank",
                               resource="https://api.bank/invoices",
                               to=agent.get_did(), signer=principal)
        agent_tools = sign_tools([charge_invoice], parent_credential=grant,
                              action="charge",
                              resource="https://api.bank/invoices/{invoice_id}")

    Each call is signed for its own resource (here filled from its
    ``invoice_id`` argument). A call outside the grant is refused with
    :class:`SigningRefusedError` and does not run.

    ``to`` is the delegatee's DID, and an agent can only chain under a grant
    that names it. The grant records it as ``intent.delegatee``; the agent's
    signer refuses a grant that names no delegatee or someone else, and a
    verifier refuses a chain whose link does not match it. A grant issued
    without ``to`` is a plain credential that nobody can delegate under.

    To pass on part of a grant you hold, give it (or the grant chain you were
    handed, a list with the root first) as ``parent_credential``. The result
    is a sub-grant that names its parent grant by digest; hand the delegatee
    ``vouch.grant_chain(parent_credential, sub_grant)``.

    When the environment variable ``VOUCH_GRANT`` names the grant this agent
    holds, leave ``parent_credential`` out: the sub-grant is made under that
    grant, and what comes back is the whole chain (a list), ready to hand to
    ``to``. The same goes for a helper made under a job card
    (:meth:`vouch.AgentIdentity.helper`) as ``signer``: the sub-grant is made
    under the grant it holds, and ``to`` signs its calls with the chain that
    comes back, ``worker.sign_call(..., parent_credential=chain)``.

    The grant carries two proofs, Ed25519 and ML-DSA. ``post_quantum=False``
    signs it with the Ed25519 key alone, for a key held elsewhere (a key
    service holds no ML-DSA key) or a verifier that accepts that.

    ``max_spend`` caps what each action under the grant may spend: it becomes
    ``policy.maxSpend``, and an action signed under the grant then states its
    ``amount``, which must be at most the cap (pass ``amount=`` to
    :func:`signed` or :func:`sign_tools`). ``policy`` sets the grant's other
    policy keys; a sub-grant may only make them stricter.

    Returns the signed grant credential (under ``VOUCH_GRANT``, or the grant
    ``signer`` holds, the grant chain), or ``None`` if no identity resolved.

    Raises:
      ValueError: ``max_spend`` is not a finite number of zero or more,
        ``policy`` is not a dict, the grant reaches outside the one it is made
        under, or ``VOUCH_GRANT`` names no usable grant.

    Example:
      ```python
      from vouch import AgentIdentity, delegate

      boss = AgentIdentity(persist=False)
      helper = AgentIdentity(persist=False)
      grant = delegate(action="read", target="reports-api", resource="reports",
                       to=helper.did, signer=boss.signer, valid_seconds=3600)
      print(grant["credentialSubject"]["intent"]["delegatee"] == helper.did)  # True
      ```
    """
    grant_policy: Optional[Dict[str, Any]] = None
    if policy is not None:
        if not isinstance(policy, dict):
            raise ValueError("policy must be a dict, for example {'maxSpend': 100}")
        grant_policy = dict(policy)
    if max_spend is not None:
        grant_policy = dict(grant_policy or {})
        grant_policy["maxSpend"] = check_amount(max_spend, "max_spend")

    held = held_grant(signer, names_card(resource)) if parent_credential is None else None
    under = signer_grant(signer, parent_credential if held is None else held)
    resolved = resolve_signer(signer)
    if resolved is None:
        return None

    intent: Dict[str, Any] = {"action": action, "target": target, "resource": resource}
    if to:
        intent["delegatee"] = to
    if grant_policy is not None:
        intent["policy"] = grant_policy
    chosen = _wrapped.post_quantum_setting(post_quantum)
    proofs = {} if chosen is None else {"post_quantum": chosen}
    made = _grant_under(
        under,
        resolved,
        intent,
        valid_seconds=valid_seconds,
        reputation_score=reputation_score,
        **proofs,
    )
    if held is None:
        return made
    from vouch.delegation.grants import grant_chain

    return grant_chain(held, made)


def _grant_under(
    under: Under,
    signer: Signer,
    intent: Dict[str, Any],
    *,
    valid_seconds: Optional[int],
    reputation_score: Optional[int],
    post_quantum: bool = True,
) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
    """:func:`delegate`, once it is known what the grant is made under."""
    return under.grant(
        signer,
        intent,
        valid_seconds=valid_seconds,
        reputation_score=reputation_score,
        post_quantum=post_quantum,
    )


#: The largest whole number every language reads exactly. A guard refuses more.
MAX_AMOUNT = 2**53 - 1


def check_amount(value: Any, what: str = "amount") -> Union[int, float]:
    """``value`` as an amount: a finite number of zero or more (not a bool), and
    at most 2**53 - 1, the largest whole number every language reads exactly.

    Raises:
      ValueError: it is not one.
    """
    value = plain_number(value)
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or (isinstance(value, float) and not math.isfinite(value))
        or value < 0
    ):
        raise ValueError(f"{what} must be a finite number of zero or more, not {value!r}")
    if value > MAX_AMOUNT:
        raise ValueError(f"{what} must be at most {MAX_AMOUNT}, not {value!r}")
    return value


def granted_max_spend(parent: Optional[ParentCredential]) -> Optional[Any]:
    """The ``maxSpend`` a grant (or the last grant of a grant chain) caps each
    action at, or None."""
    policy = _parent_intent(parent).get("policy")
    if isinstance(policy, dict):
        return policy.get("maxSpend")
    return None


def call_amount(
    spec: Optional[AmountField],
    arguments: Dict[str, Any],
    parent: Optional[ParentCredential] = None,
) -> Optional[Union[int, float]]:
    """The ``intent.amount`` of one call, or None when there is none.

    ``spec`` names the argument that holds the amount, or is a function of the
    arguments that returns it. Under a grant that caps spend (``maxSpend``) an
    amount is required, so a call can never get past the cap by not stating
    one.

    Raises:
      ValueError: the amount is missing (when ``spec`` names it, or the grant
        caps spend) or is not a finite number of zero or more.
    """
    if spec is None:
        if granted_max_spend(parent) is not None:
            raise ValueError(
                "the grant caps spend (maxSpend), so each call must state its amount: pass "
                "amount= (the argument that holds it, or a function of the arguments)"
            )
        return None
    if callable(spec):
        value = spec(dict(arguments))
    else:
        if spec not in arguments:
            raise ValueError(f"amount={spec!r} names an argument this call does not pass")
        value = arguments[spec]
    return check_amount(value)


def _call_signature(func: Callable[..., Any]) -> Optional[inspect.Signature]:
    """The arguments a caller passes to ``func``, as its outermost layer takes
    them (``follow_wrapped=False``): what a call must fit. None when Python
    cannot say what ``func`` takes."""
    try:
        return inspect.signature(func, follow_wrapped=False)
    except (TypeError, ValueError):
        return None


_BY_POSITION = (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)


def _by_position(sig: inspect.Signature) -> List[str]:
    return [p.name for p in sig.parameters.values() if p.kind in _BY_POSITION]


def _naming_signature(func: Callable[..., Any]) -> Tuple[Optional[inspect.Signature], bool]:
    """The signature a call through ``func`` is named by, and whether it is
    a decorator's own because it differs from the function inside.

    A decorator that takes ``*args, **kwargs`` (as logging, tracing, retry,
    cache and validation decorators do, with keyword arguments of its own or
    without) passes the arguments on, so the function inside names them:
    the signature ``inspect.signature`` shows through ``__wrapped__``. So
    does a decorator whose signature Python cannot read (``lru_cache``), and
    one that takes the same arguments by position. A decorator whose own
    arguments by position are others (one that supplies a session, or a
    ``functools.partial``) names them as the caller passes them. None when
    Python cannot read any signature."""
    try:
        shown: Optional[inspect.Signature] = inspect.signature(func)
    except (TypeError, ValueError):
        shown = None
    layer = func
    for _ in range(_wrapped._MOST_LAYERS):
        inner = _wrapped._read(layer, "__wrapped__")
        if inner is None:
            break
        own = _call_signature(layer)
        mine = [] if own is None else _by_position(own)
        if mine:
            theirs = [] if shown is None else _by_position(shown)
            same = mine[: len(theirs)] == theirs[: len(mine)]
            if same and shown is not None:
                return shown, False
            return own, True
        layer = inner
    return shown, False


#: Wrappers known to hand on exactly the arguments they get.
_PASSES_ON = (type(functools.lru_cache()(lambda: None)),)


def through_args(func: Callable[..., Any], args: Sequence[Any]) -> str:
    """A call to ``func`` passes arguments by position into the ``*args`` of
    a decorator around the function, which hands them on where nobody can
    see. They are named by the function inside (see
    :func:`_naming_signature`), as they are when the decorator passes them
    on as they came, which almost every one does. One that puts a session
    first moves each of them one place, so the names would not be what the
    function gets. So a signing wrapper refuses such a call when what it
    signs comes from the arguments, with a grant or without (see
    :func:`by_keyword`).

    Returns "" when the call does not, else what it passes that way:
    ``"self"`` for a method (its first parameter is ``self`` or ``cls``),
    which can never pass that one by name, else ``"arguments"``.
    """
    layer = func
    for _ in range(_wrapped._MOST_LAYERS):
        if not args or _wrapped._read(layer, "__wrapped__") is None:
            return ""
        if not isinstance(layer, _PASSES_ON):
            break
        layer = _wrapped._read(layer, "__wrapped__")  # hands on exactly what it got
    own = _call_signature(layer)
    if own is not None:
        takes_args = any(p.kind == p.VAR_POSITIONAL for p in own.parameters.values())
        if not takes_args or len(args) <= len(_by_position(own)):
            return ""
    return "self" if _first_parameter(func) in ("self", "cls") else "arguments"


def _first_parameter(func: Callable[..., Any]) -> Optional[str]:
    """The name of the first parameter of the function inside every
    decorator around ``func``, when it takes one by position."""
    inner = func
    for _ in range(_wrapped._MOST_LAYERS):
        below = _wrapped._read(inner, "__wrapped__")
        if below is None:
            break
        inner = below
    own = _call_signature(inner)
    first = next(iter(own.parameters.values()), None) if own is not None else None
    if first is None or first.kind not in (first.POSITIONAL_ONLY, first.POSITIONAL_OR_KEYWORD):
        return None
    return first.name


def by_keyword(name: str, moved: str = "arguments") -> str:
    """Why a call to ``name`` that passes arguments by position into a
    decorator's ``*args`` (see :func:`through_args`) is refused, and what to
    do. ``moved``: what :func:`through_args` said the call passes that way."""
    if moved == "self":
        return (
            f"the decorator around {name} takes *args, so the method gets self by position "
            "where nobody can name it: put the signing directly on the method, under the other "
            "decorators"
        )
    return (
        f"the decorator around {name} takes *args, so its arguments must come by keyword: "
        f"call {name} with each argument by name, or put @signed directly on the function, "
        "under the other decorators"
    )


def _as_text(spec: Any) -> bool:
    """``spec`` is plain text, with no ``{field}`` filled from the arguments."""
    return isinstance(spec, str) and not field_names(spec)


def from_arguments(target: Any, resource: Any, amount: Any) -> bool:
    """What a call is signed for comes from its arguments: a target or a
    resource that is not given as plain text, or an amount."""
    return not _as_text(target) or not _as_text(resource) or amount is not None


#: What a template, or ``amount=``, that names an argument the decorator
#: outside the function does not take is told to do.
SIGN_ON_THE_FUNCTION = (
    "put @signed directly on the function, under the other decorators, so it signs the "
    "arguments the function gets"
)


def _check_names(
    template: Optional[str],
    amount: Optional[AmountField],
    func: Callable[..., Any],
    skip: Iterable[str],
    name: str,
) -> None:
    """Say, when a function is made to sign, what none of its calls could ever
    fill: a name it has no argument for, or two fields with nothing between
    them. Over a decorator that takes other arguments by position than the
    function inside (see :func:`_naming_signature`), a name counts only when
    the decorator itself takes it by name.

    Raises:
      ValueError: ``template`` or ``amount`` is such a one.
    """
    named = {}
    if template is not None:
        fields = field_names(template)
        fill_template(template, dict.fromkeys(fields, "\ue000"))
        named = {field: f"the template {template!r} names {{{field}}}" for field in fields}
    if isinstance(amount, str):
        named[amount] = f"amount={amount!r} names an argument"
    sig, its_own = _naming_signature(func)
    if sig is None:
        return  # Python cannot say what it takes: see check_layout
    takes = {n: p for n, p in sig.parameters.items() if n not in {*skip, INJECT_CREDENTIAL_KW}}
    if its_own:
        by_name = [n for n, p in takes.items() if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
        for field, says in named.items():
            if field not in by_name:
                raise ValueError(
                    f"{name}: {says}, which the decorator around {name} does not take by "
                    f"name: {SIGN_ON_THE_FUNCTION}"
                )
        return
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in takes.values()):
        return
    for field, says in named.items():
        if field not in takes:
            raise ValueError(
                f"{name}: {says}, which is not one of the arguments "
                f"({', '.join(takes) or 'there are none'})"
            )


def check_layout(
    func: Callable[..., Any],
    name: str,
    *,
    target: Any = None,
    resource: Any = None,
    amount: Any = None,
    skip: Iterable[str] = (),
    always: bool = False,
    advice: str = "sign a function whose arguments Python can read, or pass resource= and "
    "target= as text",
) -> None:
    """Say, when a function is made to sign, that Python cannot read what
    arguments ``func`` takes, while what is signed comes from them (see
    :func:`from_arguments`). ``always``: the arguments themselves are signed
    or checked, so it is always so. Its calls would then be named by how
    their arguments are passed, so one call could sign two ways.

    Raises:
      ValueError: it is so; the message says what to do instead (``advice``).
    """
    if _naming_signature(func)[0] is not None:
        return
    if not always and not from_arguments(target, resource, amount):
        return
    raise ValueError(
        f"{name}: Python cannot read the arguments {name} takes, so a call could sign other "
        f"values than {name} gets: {advice}"
    )


class Injected(NamedTuple):
    """The objects a framework itself passes to a tool, which are no part of
    the call. ``is_object`` tells one from the argument's name and its value:
    a tool may have an argument of its own by the same name, and that one is
    signed. ``names`` are the parameters they come in: one that is None by
    default is not an argument the call left out."""

    names: Tuple[str, ...]
    is_object: Callable[[str, Any], bool]


#: What JSON writes, and what it would have to be written as.
_PLAIN = (type(None), str, bytes, bytearray, int, float, complex, list, tuple, dict, set, frozenset)


def _holds_data(value: Any) -> bool:
    """``value`` is plain data, or an object that JSON can write as such:
    something a caller could choose, and no object the program made."""
    from vouch.guard._resource import json_ready

    return isinstance(value, _PLAIN) or json_ready(value) is not value


def without_skipped(
    arguments: Mapping[str, Any],
    skip: Iterable[str],
    parent: Optional[ParentCredential],
    first: Optional[str] = None,
) -> Dict[str, Any]:
    """``arguments`` without the ones ``skip_arguments=`` names. Under a job
    card every value the tool gets is signed, so there only an object may be
    left out (a session, a client), never plain data. ``first`` is the
    function's first parameter: its ``self`` or ``cls`` is the object the
    method is called on.

    Raises:
      ValueError: under a job card, one that is left out holds plain data.
    """
    names = set(skip)
    if _job_card_id(parent) is not None:
        for name in names.intersection(arguments):
            value = arguments[name]
            own = name == first and name in ("self", "cls") and not isinstance(value, _PLAIN)
            if not own and _holds_data(value):
                raise ValueError(
                    f"skip_arguments leaves out {name!r}, and under a job card every value the "
                    "tool gets is signed: take it out of skip_arguments"
                )
    return {name: value for name, value in arguments.items() if name not in names}


def with_own_defaults(
    func: Callable[..., Any], arguments: Dict[str, Any], skip: Iterable[str] = ()
) -> Dict[str, Any]:
    """``arguments`` and the default of each one the call leaves out, as
    ``func`` runs with it (see :func:`vouch._wrapped.own_defaults`)."""
    left_out = {*arguments, *skip, INJECT_CREDENTIAL_KW}
    defaults = _wrapped.own_defaults(func).items()
    return {**arguments, **{n: v for n, v in defaults if n not in left_out}}


def _fits(
    sig: inspect.Signature, args: Sequence[Any], kwargs: Dict[str, Any], injected: bool
) -> bool:
    """Whether a call fits ``sig``, counting the ``vouch_credential`` the
    wrapper passes in when ``injected``."""
    try:
        sig.bind(*args, **kwargs)
        return True
    except TypeError:
        if not injected or INJECT_CREDENTIAL_KW in kwargs:
            return False
    try:
        sig.bind(*args, **kwargs, **{INJECT_CREDENTIAL_KW: None})
        return True
    except TypeError:
        return False


def call_arguments(
    func: Callable[..., Any],
    args: Sequence[Any],
    kwargs: Dict[str, Any],
    *,
    skip: Iterable[str] = (),
) -> Dict[str, Any]:
    """Name every argument of one call by its parameter.

    ``f("Paris")`` and ``f(city="Paris")`` both give ``{"city": "Paris"}``, so
    a positional call binds the same intent as a keyword call. Defaults the
    call did not pass are left out, ``**kwargs`` are spread into the result,
    ``*args`` stay a list under their parameter name, and the names in
    ``skip`` (plus ``vouch_credential``) are dropped. Through a decorator,
    the names are the ones the function inside takes, unless the decorator
    takes other arguments by position (see :func:`_naming_signature`). When
    the call does not fit, the keyword arguments are kept as given and the
    positional ones go under ``"args"``; the call itself then fails as usual.

    Raises:
      ValueError: one name has two values, by position and in ``**kwargs``.
    """
    dropped = set(skip)
    dropped.add(INJECT_CREDENTIAL_KW)
    bound = None
    sig = _naming_signature(func)[0]
    if sig is not None:
        try:
            bound = sig.bind_partial(*args, **kwargs)
        except TypeError:
            bound = None
    out: Dict[str, Any] = {}
    if bound is None or sig is None:
        out.update(kwargs)
        if args:
            out["args"] = list(args)
    else:
        for name, value in bound.arguments.items():
            kind = sig.parameters[name].kind
            if kind == inspect.Parameter.VAR_KEYWORD:
                twice = [k for k in value if k in out]
                if twice:
                    raise ValueError(f"the call passes {twice[0]!r} by position and by keyword")
                out.update(value)
            elif kind == inspect.Parameter.VAR_POSITIONAL:
                if value:
                    out[name] = list(value)
            else:
                out[name] = value
    for name in dropped:
        out.pop(name, None)
    return out


def _takes_more_by_position(func: Callable[..., Any]) -> bool:
    """Whether ``func`` has ``*args``."""
    sig = _naming_signature(func)[0]
    kinds = [] if sig is None else [p.kind for p in sig.parameters.values()]
    return inspect.Parameter.VAR_POSITIONAL in kinds


def check_fits(func: Callable, args: tuple, kwargs: Dict[str, Any], injected: bool) -> None:
    """Raise the ``TypeError`` of a call that does not fit ``func``'s
    arguments before anything is signed for it, so no credential is current
    for a call whose body never starts. ``injected``: the credential is passed
    in as ``vouch_credential``. The arguments are the ones the caller passes
    (see :func:`_call_signature`)."""
    sig = _call_signature(func)
    if sig is None or _fits(sig, args, kwargs, injected):
        return
    try:
        sig.bind(*args, **kwargs)
    except TypeError as e:
        raise TypeError(f"{getattr(func, '__name__', 'the function')}(): {e}") from None


def what_a_function_takes(func: Callable[..., Any], schema: Any = None) -> Dict[str, Any]:
    """:func:`vouch.guard._resource.what_it_takes` for a tool made from
    ``func``. A call that does not fit a function never runs, so this is only
    for one that takes any argument (``**kwargs``, its own or a decorator's),
    or whose arguments Python cannot read. It takes its own, those of the
    tool's JSON ``schema`` when it has one, and any other."""
    from vouch.guard._resource import what_it_takes

    spread = inspect.Parameter.VAR_KEYWORD
    named, outer = _naming_signature(func)[0], _call_signature(func)
    seen = [p for sig in (named, outer) if sig is not None for p in sig.parameters.values()]
    if named is not None and all(p.kind is not spread for p in seen):
        return {}
    own = [] if named is None else [p.name for p in named.parameters.values() if p.kind != spread]
    listed = [] if schema is None else what_it_takes(schema)["takes"]
    # A schema made from the function lists its **kwargs as one more argument.
    whole = {p.name for p in seen if p.kind is spread}
    return {"takes": [*own, *(n for n in listed if n not in whole)], "takes_any": True}


def _intent_field(spec: Optional[IntentField], arguments: Dict[str, Any]) -> Optional[str]:
    """The value of an intent field given as a string, template or function."""
    if spec is None:
        return None
    if callable(spec):
        value = spec(dict(arguments))
        if not isinstance(value, str) or not value:
            raise ValueError("a target= or resource= function must return a non-empty string")
        return value
    return fill_template(spec, arguments)


def _derive_target(arguments: Dict[str, Any]) -> Optional[str]:
    for key in ("target", "url", "endpoint", "to", "host", "service"):
        if isinstance(arguments.get(key), str):
            return arguments[key]
    return None


def _derive_resource(arguments: Dict[str, Any], action: str) -> str:
    for key in ("resource", "path", "id", "invoice_id", "query", "table"):
        if arguments.get(key) is not None:
            return str(arguments[key])
    return action


def _resource_hint(parent: Optional[ParentCredential], arguments: Mapping[str, Any]) -> str:
    """For a refusal under a grant of a tool that does not say what it acts on:
    what to write, from the granted resource and the call's own arguments."""
    granted = _parent_intent(parent).get("resource")
    if parent is None or _job_card_id(parent) is not None:
        # Under a job card the resource is always the card's: no hint fits.
        return ""
    example = "'invoices/{invoice_id}'"
    plain = [n for kind in (str, int) for n, v in arguments.items() if isinstance(v, kind)]
    if isinstance(granted, str) and granted.isprintable() and "{" not in granted and plain:
        base = granted.rstrip("/")
        whole = [n for n in plain if str(arguments[n]).startswith(f"{base}/")]
        example = f"'{{{whole[0]}}}'" if whole else f"'{base}/{{{plain[0]}}}'"
    return f". Pass resource= (for example {example}) to say which resource this call acts on"


def is_async_callable(func: Any) -> bool:
    """True when calling ``func`` gives a coroutine to await."""
    if inspect.iscoroutinefunction(func):
        return True
    if inspect.isroutine(func) or inspect.isclass(func):
        return False
    # The __call__ it runs, which may come from a base class.
    owner = next((c for c in type(func).__mro__ if "__call__" in c.__dict__), None)
    return owner is not None and inspect.iscoroutinefunction(owner.__dict__["__call__"])


def _set_injected(
    func: Callable[..., Any], args: tuple, kwargs: Dict[str, Any], credential: Any
) -> Tuple[tuple, Dict[str, Any]]:
    """Put ``credential`` in the call's ``vouch_credential`` argument.

    Whatever the caller put there is replaced: the body only ever sees the
    credential signed for this call, never one a caller (or a model) chose.
    The call is bound as the layer the caller calls names that argument, else
    (a decorator that passes ``**kwargs`` on) as the function inside it does.
    """
    own = _call_signature(func)
    try:
        if own is not None and INJECT_CREDENTIAL_KW in own.parameters:
            sig = own
        else:
            sig = inspect.signature(func)
        bound = sig.bind_partial(*args, **kwargs)
    except (TypeError, ValueError):
        kwargs = dict(kwargs)
        kwargs[INJECT_CREDENTIAL_KW] = credential
        return args, kwargs
    if INJECT_CREDENTIAL_KW in sig.parameters:
        bound.arguments[INJECT_CREDENTIAL_KW] = credential
        return tuple(bound.args), dict(bound.kwargs)
    kwargs = dict(kwargs)
    kwargs[INJECT_CREDENTIAL_KW] = credential
    return args, kwargs


@renamed(parent="parent_credential")
def signed(
    fn: Optional[Callable] = None,
    *,
    action: Optional[str] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    on_signed: Optional[OnSigned] = None,
    valid_seconds: Optional[int] = None,
    skip_arguments: Iterable[str] = (),
    amount: Optional[AmountField] = None,
    post_quantum: Optional[bool] = None,
    guard: Optional["Guard"] = None,
):
    """Wrap a callable so every invocation is signed before it runs.

    Usable as a bare decorator or with arguments::

        @signed
        def charge_invoice(invoice_id, amount): ...

        @signed(action="charge", target="api.payments.example.com")
        def charge_invoice(invoice_id, amount): ...

    On each call it names the call's arguments by parameter (so positional and
    keyword calls bind alike), then signs an intent:

    * ``action``: explicit, else the function name.
    * ``target``: explicit, else the granted target when ``parent_credential``
      is given,
      else a ``target`` / ``url`` / ``endpoint`` / ``to`` / ``host`` /
      ``service`` argument, else ``"agent:tool-call"``.
    * ``resource``: explicit, else a ``resource`` / ``path`` / ``id`` /
      ``invoice_id`` / ``query`` / ``table`` argument, else the action. It is
      always this call's own resource, never the grant's.

    ``target`` and ``resource`` take a fixed string, a template such as
    ``"invoices/{invoice_id}"`` filled from the call's arguments, or a
    function of the call's arguments (a dict) that returns the string.

    ``amount`` names the argument that holds what the call spends (or is a
    function of the arguments that returns it). It is signed as
    ``intent.amount``, which a grant's ``maxSpend`` caps. Under a grant with
    ``maxSpend`` it is required, and a call over the cap is not run.

    The credential is published via :func:`current_credential`, passed to
    ``on_signed`` (a plain function of one argument, the credential), and given to
    the body as ``vouch_credential`` when the function declares that
    parameter. Then the function runs unchanged. An ``async def`` stays a
    coroutine function: it is signed when awaited.

    A call that cannot be signed is not run: :class:`SigningRefusedError`
    is raised, saying why and what to do (for example "run `vouch init`"
    when no identity is saved). That is so with no identity, a locked or
    damaged one, a broken ``VOUCH_KEY`` or a signer that fails, and under a
    grant (``parent_credential``, or the file the environment variable
    ``VOUCH_GRANT`` names) for a call outside it. A generator function is
    refused when it is called, so none of its body runs.

    ``parent_credential`` is the grant to sign under: a grant from
    :func:`delegate`, or a list of grants with the root first. Without it, an
    ``AgentIdentity`` given as ``signer`` signs under the grant it holds: pass
    a helper itself (``signer=helper``) and its calls are signed under its job
    card. Under a job card ``resource`` is not used: a call is signed for the
    hash of its own arguments, and one the card does not allow is not run. Nor
    is one whose arguments changed after it was signed. The agent that made
    the helpers keeps its card: ``signer=lead`` signs under it the actions the
    card names, and any other call as it would without a helper. Give the card
    as ``parent_credential`` to hold the lead to it.

    ``skip_arguments`` names arguments that are no part of the call, such as a
    session your program passes. What you leave out is not signed, so nobody
    can tell later what it was. Under a job card only an object may be left
    out: a call that passes plain data in one of them is not run.

    Each credential made here carries two proofs, Ed25519 and ML-DSA.
    ``post_quantum=False`` signs with the Ed25519 key alone, for a verifier
    that takes it. A helper's calls under its job card carry the Ed25519 proof
    alone, as with :meth:`vouch.AgentIdentity.sign_call`; ``post_quantum=True``
    signs them with both, for a helper whose ML-DSA key the guard pins.

    ``guard`` (a :class:`vouch.Guard`) checks each call under a job card right
    here, after it is signed and given to ``on_signed`` and before the
    function runs, so the card's limits hold for a tool in this process. A
    call the guard refuses raises :class:`SigningRefusedError` with the
    guard's ``code``. A call that was let through stays counted when the
    function then fails, and its error says so (a note on it, from Python
    3.11 on, and a line in the log). Leave ``guard`` out for a function that sends the
    credential to a server with a guard of its own: that server checks and
    counts the call, and a second check would refuse it or count it twice.

    Each call is signed once. Signing a signed function again changes the
    settings you give and keeps every other one, the grant and the signer
    included. Only a signed function inside another decorator is refused new
    settings (``ValueError``): sign it once, on the outside.

    Example:
      ```python
      from vouch import AgentIdentity, current_credential, signed

      agent = AgentIdentity(persist=False)

      @signed(action="charge", target="billing-api", signer=agent.signer)
      def charge(invoice_id: str, amount: int) -> str:
          return f"charged {amount} on {invoice_id}"

      print(charge("inv-42", 10))  # charged 10 on inv-42
      print(current_credential()["issuer"] == agent.did)  # True
      ```
    """
    given = {
        "action": action,
        "target": target,
        "resource": resource,
        "signer": signer,
        "parent_credential": parent_credential,
        "on_signed": on_signed,
        "valid_seconds": valid_seconds,
        "skip_arguments": tuple(skip_arguments),
        "amount": amount,
        "post_quantum": _wrapped.post_quantum_setting(post_quantum),
        "guard": guard_setting(guard),
    }

    def decorate(func: Callable) -> Callable:
        return sign_function(func, given)

    # Support both @signed and @signed(...)
    if fn is not None and callable(fn):
        return decorate(fn)
    return decorate


#: The settings of one signing wrapper: the keywords of :func:`signed`.
_SETTINGS = (
    "action",
    "target",
    "resource",
    "signer",
    "parent_credential",
    "on_signed",
    "valid_seconds",
    "skip_arguments",
    "amount",
    "post_quantum",
    "guard",
)


def with_earlier(
    given: Mapping[str, Any], earlier: Mapping[str, Any], around: bool = False
) -> Dict[str, Any]:
    """The settings to sign a tool with: the ones ``given`` now and, for every
    other one, what it was signed with before. A grant, a signer or a spending
    cap that is already on a tool is never dropped by giving another setting.

    A guard that is on the tool stays beside another one given now, so both
    check each call. Only when you give ``sign_tools()`` your own tool again
    for another agent is the guard given for that agent the only one: not in
    what goes ``around`` the tool and runs it."""
    out = {**earlier, **{name: v for name, v in given.items() if has_options(v)}}
    anew = earlier.get("original") is not None and _wrapped.known_other_agent(earlier, given)
    if around or not anew:
        out["guard"] = _wrapped.all_guards(earlier.get("guard"), given.get("guard"))
    return out


def settings_action(settings: Mapping[str, Any], tool_name: str) -> str:
    """The intent's action under ``settings``: what they name (a string, or a
    function of the tool's name), else ``tool_name``."""
    action = settings.get("action")
    if not action:
        return tool_name
    return action if isinstance(action, str) else action(settings.get("tool_name") or tool_name)


def sign_function(
    func: Callable,
    given: Mapping[str, Any],
    *,
    options: Optional[bool] = None,
    default_action: Optional[str] = None,
    also_skip: Iterable[str] = (),
    injected: Optional[Injected] = None,
    original: Optional[_wrapped.Original] = None,
    schema: Any = None,
    inside: Sequence[Any] = (),
) -> Callable:
    """What :func:`signed` does with one function and the settings ``given``.

    ``options`` says whether any of them counts as a new setting (default:
    any that is given), ``default_action`` is the action when neither they nor
    an earlier signature name one, and ``also_skip`` names the object a method
    is called on. ``injected`` tells the objects the framework itself passes.
    ``original`` marks a tool that was signed where it is (see
    :func:`vouch._wrapped.signed_copy`). ``schema`` is the JSON Schema of the
    tool made from ``func`` (see :func:`what_a_function_takes`). ``inside``
    are signed functions that ``func`` may go on to: when it passes its very
    call on, they get the credential of it, and sign nothing themselves."""
    for name in given:
        if name not in _SETTINGS:
            raise TypeError(f"signing got an unexpected keyword argument {name!r}")
    if "post_quantum" in given:
        _wrapped.post_quantum_setting(given["post_quantum"])
    guard_setting(given.get("guard"))
    if options is None:
        options = _wrapped.new_options(func, given)
    settings = with_earlier(given, _wrapped.settings_of(func))
    kept, func = func, to_wrap(func, options)
    if func is None:
        return kept  # signed already, and nothing new to sign it with
    wants_injection = _accepts_kwarg(func, INJECT_CREDENTIAL_KW)
    own_name = default_action or getattr(func, "__name__", None) or "tool_call"
    resolved_action = settings_action(settings, own_name)
    target, resource = settings.get("target"), settings.get("resource")
    signer = settings.get("signer")
    on_signed, amount = plain_on_signed(settings.get("on_signed")), settings.get("amount")
    valid_seconds, guard = settings.get("valid_seconds"), settings.get("guard")
    skipped = tuple(settings.get("skip_arguments", ()))
    of_method = tuple(also_skip)
    not_signed = (*skipped, *of_method)
    injected = injected or settings.get("injected")

    def default_target(arguments: Dict[str, Any]) -> str:
        return _derive_target(arguments) or "agent:tool-call"

    def default_resource(arguments: Dict[str, Any]) -> str:
        return _derive_resource(arguments, resolved_action)

    default_target = settings.get("default_target", default_target)
    default_resource = settings.get("default_resource", default_resource)
    for template in (target, resource):
        _check_names(
            template if isinstance(template, str) else None,
            amount,
            func,
            not_signed,
            resolved_action,
        )
    check_layout(
        func, resolved_action, target=target, resource=resource, amount=amount, skip=not_signed
    )
    named_by_arguments = from_arguments(target, resource, amount)

    def own_arguments(args: Sequence[Any], kwargs: Dict[str, Any]) -> Dict[str, Any]:
        """The arguments by name, without the objects the framework passes."""
        return {
            name: value
            for name, value in call_arguments(func, args, kwargs, skip=of_method).items()
            if injected is None or not injected.is_object(name, value)
        }

    def this_call(args: tuple, kwargs: Dict[str, Any]) -> _wrapped.Given:
        """What tells this call from another one of the same tool."""
        arguments = own_arguments(args, kwargs)
        on = args[0] if of_method and args else None
        raw = None
        if inside and _takes_more_by_position(func):
            passed = {n: v for n, v in kwargs.items() if n in arguments}
            raw = (args[1:] if of_method else args, passed)
        free = not _wrapped.guards_in(settings.get("guard"))
        return _wrapped.Given(func, arguments, on, raw, own_arguments, free)

    def handing_on(
        func: Any, args: tuple, kwargs: Dict[str, Any], credential: Any, chain: tuple = ()
    ) -> Any:
        run = functools.partial(func, *args, **kwargs)
        if not inside:
            return run
        call, chain = this_call(args, kwargs), (*chain, wrapper)
        if is_async_callable(func):

            async def arun() -> Any:
                with _wrapped.handing_down(inside, credential, call, chain):
                    return await run()

            return arun

        def signed_run() -> Any:
            with _wrapped.handing_down(inside, credential, call, chain):
                return run()

        return signed_run

    def sign_call(args: tuple, kwargs: Dict[str, Any]) -> Ready:
        if not wants_injection and _wrapped.was_handed(kwargs.get(INJECT_CREDENTIAL_KW)):
            # A method with **kwargs passes on the one it was given.
            kwargs = {k: v for k, v in kwargs.items() if k != INJECT_CREDENTIAL_KW}
        handed = _wrapped.signed_outside(wrapper, lambda: this_call(args, kwargs))
        if handed is not None:  # signed by the tool made from this function
            _current_credential.set(handed.credential)
            if wants_injection:
                args, kwargs = _set_injected(func, args, kwargs, handed.credential)
            return None, handing_on(func, args, kwargs, handed.credential, handed.chain)
        # Nothing signed yet for this call: no earlier credential may stand in for it.
        _current_credential.set(None)
        if original is not None:
            original.check(resolved_action)
        check_fits(func, args, kwargs, wants_injection)
        given_under = signing_grant(
            resolved_action, signer, settings.get("parent_credential"), target=target
        )
        parent, under = given_under.parent, given_under.words
        # What the call is signed for comes from its own arguments first: a
        # call refused for them never runs, whatever the admin account set.
        moved = through_args(func, args) if named_by_arguments else ""
        if moved:
            refuse_call(
                resolved_action, f"it cannot be signed{under}: {by_keyword(resolved_action, moved)}"
            )
        arguments: Dict[str, Any] = {}
        try:
            arguments = own_arguments(args, kwargs)
            arguments = without_skipped(arguments, skipped, parent, _first_parameter(func))
            filled = with_own_defaults(func, arguments, not_signed)
            for name in () if injected is None else injected.names:
                if name not in arguments and filled.get(name) is None:
                    filled.pop(name, None)
            eff_target = (
                _intent_field(target, filled)
                or _parent_intent(parent).get("target")
                or default_target(arguments)
            )
            # Under a job card a call signs the hash of its own arguments,
            # and a call off the card is refused before it is signed.
            eff_resource = (
                card_resource(parent, resolved_action, eff_target, arguments)
                or _intent_field(resource, filled)
                or default_resource(arguments)
            )
            spend = call_amount(amount, filled, parent)
            # Whatever the signer would refuse in them refuses the call here.
            check_signable(
                intent_of(
                    resolved_action,
                    eff_target,
                    eff_resource,
                    extra=None if spend is None else {"amount": spend},
                )
            )
        except Exception as e:
            hint = "" if resource is not None else _resource_hint(parent, arguments)
            refuse_call(resolved_action, f"it cannot be signed{under} ({e}){hint}", e)
        found, _ = find_signer(resolved_action, signer, under=given_under)
        cred = None  # a person may let calls that cannot be signed run unsigned
        try:
            if found is not None:
                cred = sign_intent(
                    resolved_action,
                    target=eff_target,
                    resource=eff_resource,
                    signer=found,  # the one this call found: signing does not look again
                    parent_credential=parent,
                    valid_seconds=valid_seconds,
                    extra=None if spend is None else {"amount": spend},
                    **proofs_for(settings.get("post_quantum"), parent, signer),
                )
        except Exception as e:
            hint = "" if resource is not None else _resource_hint(parent, arguments)
            cannot_sign(resolved_action, f"it cannot be signed{under} ({e}){hint}", parent, e)
        if cred is not None and on_signed is not None:
            tell_signed(on_signed, cred, resolved_action)
        check = GuardCheck(
            guard,
            signer,
            parent,
            resolved_action,
            resolved_action,
            lambda: arguments,
            cred,
            what_a_function_takes(func, schema),
        )
        if wants_injection:
            args, kwargs = _set_injected(func, args, kwargs, cred)
        return check, handing_on(func, args, kwargs, cred)

    if is_async_callable(func):

        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            await _person.offer_identity_soon(
                resolved_action, signer, settings.get("parent_credential"), wrapper
            )
            return await arun_signed(
                lambda: sign_call(args, kwargs), None, wrapper, lambda: own_arguments(args, kwargs)
            )

        wrapper: Callable = async_wrapper
    else:

        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs):
            return run_signed(
                lambda: sign_call(args, kwargs), None, wrapper, lambda: own_arguments(args, kwargs)
            )

        wrapper = sync_wrapper

    settings.update(
        action=resolved_action,
        skip_arguments=skipped,
        default_target=default_target,
        default_resource=default_resource,
        injected=injected,
        original=original,
    )
    mark_signed(wrapper, func, gives_way=True, settings=settings)
    return wrapper


def mark_signed(
    wrapper: Any,
    original: Any,
    gives_way: bool = False,
    settings: Optional[Mapping[str, Any]] = None,
) -> None:
    """Mark ``wrapper`` as a Vouch Protocol signing wrapper of ``original``
    (None: one that another signing call must not take off). ``gives_way``:
    it asks :func:`vouch._wrapped.signed_outside` before it signs.
    ``settings``: what it signs with (see :func:`vouch._wrapped.settings_of`)."""
    _wrapped.mark(
        wrapper, _wrapped.SIGNED, original, gives_way=gives_way, settings=dict(settings or {})
    )
    wrapper.__vouch_signed__ = True
    if original is not None:
        wrapper.__wrapped__ = original


def has_options(*values: Any, **named: Any) -> bool:
    """True when any signing option was actually given (not None or empty)."""
    return any(v not in (None, "", (), []) for v in list(values) + list(named.values()))


to_wrap = _wrapped.to_sign


def _accepts_kwarg(func: Callable, name: str) -> bool:
    """Whether a call to ``func`` can pass the argument ``name``: both the
    layer the caller calls and the function inside it take it, by name or
    through ``**kwargs``. A decorator that takes only some arguments cannot
    pass it on."""
    try:
        shown = inspect.signature(func)
    except (TypeError, ValueError):
        return False
    own = _call_signature(func)
    for sig in (shown,) if own is None else (shown, own):
        kinds = [p.kind for p in sig.parameters.values()]
        if name not in sig.parameters and inspect.Parameter.VAR_KEYWORD not in kinds:
            return False
    return True


def _rebind_decorator(original: Any, patched: Any, family: Sequence[str], what: str) -> List[str]:
    """Point the framework's own aliases of a tool decorator at the patched one.

    A framework often re-exports its decorator from several modules. Every
    module whose name starts with one of ``family`` is switched to the patched
    decorator. Any other module still holding the original was imported before
    autosign() ran; those are returned and warned about, because tools made
    there are not signed.
    """
    stale: List[str] = []
    for mod_name, mod in list(sys.modules.items()):
        namespace = getattr(mod, "__dict__", None)
        if not isinstance(namespace, dict):
            continue
        for key, value in list(namespace.items()):
            if value is not original:
                continue
            if any(mod_name == f or mod_name.startswith(f + ".") for f in family):
                setattr(mod, key, patched)
            else:
                stale.append(f"{mod_name}.{key}")
    if stale:
        message = (
            f"Vouch autosign(): {', '.join(sorted(stale))} took {what} before autosign() "
            "ran, so tools made with it there are NOT signed. Call autosign() before that "
            "import, or wrap those tools with sign_tools([...])."
        )
        logger.warning(message)
        warnings.warn(message, RuntimeWarning, stacklevel=3)
    return stale


def install_decorator_autosign(
    module: Any,
    attr: str,
    *,
    signer: Optional[Signer] = None,
    wrap_tool: Optional[Callable[[Any], Any]] = None,
    is_tool: Optional[Callable[[Any], bool]] = None,
    family: Sequence[str] = (),
) -> bool:
    """Monkeypatch a framework's tool-*decorator* so every tool it produces is
    sign-wrapped.

    This is the engine behind each framework's ``autosign()``. It handles both
    decorator styles:

      * bare        ``@tool`` applied straight to a function, and
      * factory     ``@tool("name", ...)`` that returns a decorator.

    With ``wrap_tool`` and ``is_tool``, the tool object the decorator makes is
    handed to ``wrap_tool`` (the framework's ``sign_tools``), so the action is the
    tool's own name and async tools stay async. Without them, the function is
    sign-wrapped before the decorator sees it.

    Modules named by ``family`` (the framework's own packages) that re-export
    the decorator are switched too. Any other module that already imported
    the decorator is named in a warning: tools made there are not signed.

    Idempotent: patching an already-patched decorator is a no-op. Returns
    ``True`` if it patched, ``False`` if it was already patched.

    Only frameworks that expose a single global tool-decorator (CrewAI,
    LangChain, AutoGPT) can use this. AutoGen has no decorator but registers
    tools through a call, so it uses :func:`install_callable_arg_autosign`
    instead. Frameworks whose tools are plain functions with no global hook
    (Vertex AI, Google, ADK) use ``sign_tools([...])`` - the one-line equivalent.
    """
    original = getattr(module, attr)
    if getattr(original, "__vouch_autosign__", False):
        return False

    if wrap_tool is not None and is_tool is not None:

        def finish(result: Any) -> Any:
            if is_tool(result):
                # A tool made from a signed function keeps its own signer and
                # grant: what is given here is for the tools nobody signed.
                made_from = (getattr(result, name, None) for name in ("func", "coroutine"))
                if any(_wrapped.is_signed(fn) for fn in made_from if fn is not None):
                    return result
                return wrap_tool(result)
            if callable(result) and not inspect.isclass(result):
                # A factory call: the result is the real decorator.
                @functools.wraps(result)
                def decorator(*args: Any, **kwargs: Any) -> Any:
                    return finish(result(*args, **kwargs))

                return decorator
            return result

        @functools.wraps(original)
        def patched(*args, **kwargs):
            return finish(original(*args, **kwargs))

    else:

        def signed_once(func: Callable) -> Callable:
            return func if _wrapped.is_signed(func) else signed(func, signer=signer)

        @functools.wraps(original)
        def patched(*args, **kwargs):
            # Bare use: the decorator is applied directly to the function.
            if len(args) == 1 and not kwargs and callable(args[0]):
                return original(signed_once(args[0]))

            # Factory use: calling the decorator returns the real decorator, which
            # we wrap so it sign-wraps the function it receives.
            decorator = original(*args, **kwargs)

            def wrapping(func):
                return decorator(signed_once(func))

            return wrapping

    patched.__vouch_autosign__ = True  # type: ignore[attr-defined]
    setattr(module, attr, patched)
    _rebind_decorator(original, patched, tuple(family), f"`{attr}`")
    return True


def install_callable_arg_autosign(
    module: Any,
    attr: str,
    *,
    signer: Optional[Signer] = None,
    arg_index: int = 0,
    action_kwarg: Optional[str] = None,
    arg_name: Optional[str] = None,
) -> bool:
    """Monkeypatch a module-level function that *takes a tool function as an
    argument* so the tool is sign-wrapped before it is used.

    This is the engine behind frameworks that register tools through a call
    rather than a decorator - e.g. ``autogen.register_function(fn, caller=...,
    executor=...)``. The function at ``arg_index`` (positional), or passed by
    the keyword ``arg_name``, is wrapped with :func:`signed`; everything else
    is passed through untouched. When ``action_kwarg`` names a keyword
    (``name`` for AutoGen) and the call passes it, that is the action signed,
    as it is the name the tool is called by.

    Idempotent; returns ``True`` if it patched, ``False`` if already patched.
    """
    original = getattr(module, attr)
    if getattr(original, "__vouch_autosign__", False):
        return False

    def sign_one(fn: Any, kwargs: Dict[str, Any]) -> Any:
        if not callable(fn) or _wrapped.is_signed(fn):
            return fn
        name = kwargs.get(action_kwarg) if action_kwarg else None
        return signed(fn, signer=signer, action=name if isinstance(name, str) and name else None)

    @functools.wraps(original)
    def patched(*args, **kwargs):
        args_list = list(args)
        if len(args_list) > arg_index:
            args_list[arg_index] = sign_one(args_list[arg_index], kwargs)
        elif arg_name in kwargs:
            kwargs[arg_name] = sign_one(kwargs[arg_name], kwargs)
        return original(*args_list, **kwargs)

    patched.__vouch_autosign__ = True  # type: ignore[attr-defined]
    setattr(module, attr, patched)
    _rebind_decorator(original, patched, (), f"`{attr}`")
    return True


def _framework_protect(tool: Any) -> Optional[Callable[..., List[Any]]]:
    """The framework adapter's ``sign_tools`` for a framework tool object, or None
    for a plain function (or anything else)."""
    if inspect.isroutine(tool) or isinstance(tool, functools.partial):
        return None
    roots = {(cls.__module__ or "").split(".")[0] for cls in type(tool).__mro__}
    names = {cls.__name__ for cls in type(tool).__mro__}
    if roots & {"langchain_core", "langchain", "langchain_community"} and "BaseTool" in names:
        from vouch.integrations.langchain import sign_tools as lc_protect

        return lc_protect
    if "crewai" in roots and "BaseTool" in names:
        from vouch.integrations.crewai import sign_tools as crew_protect

        return crew_protect
    if "agents" in roots and "FunctionTool" in names:
        from vouch.integrations.openai import sign_tools as openai_protect

        return openai_protect
    if roots & {"autogen_core", "autogen_ext", "autogen_agentchat"} and hasattr(tool, "run_json"):
        from vouch.integrations.autogen import _is_function_tool
        from vouch.integrations.autogen import sign_tools as autogen_protect

        if not _is_function_tool(tool):  # the AutoGen helper would hand it back here
            raise TypeError(
                f"vouch sign_tools() cannot sign a {type(tool).__name__}: it signs an AutoGen "
                "FunctionTool. Pass the tool's function instead."
            )
        return autogen_protect
    return None


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap a list of tools, preserving their signatures.

    The framework-agnostic counterpart to the per-framework ``sign_tools``
    adapters. Plain functions (sync or ``async def``) are wrapped with
    :func:`signed`. Tool objects from LangChain, CrewAI, the OpenAI Agents SDK
    and AutoGen are handed to that framework's ``sign_tools``, which gives back
    signed copies. Anything else raises ``TypeError``: a tool is never passed
    through unsigned::

        agent.tools = sign_tools([search_db, send_email])

    Give each agent the list that came back for it. The same tools can be signed
    for a lead and for each helper, and each signs its own calls. A tool object
    you passed is signed too, for the first agent, so code that ignores the
    list never runs it unsigned; signed for a second agent, it refuses to run.

    Pass ``parent_credential`` (a grant from :func:`delegate`) to chain every
    call under a delegation, narrowing-enforced; a call outside the grant
    raises :class:`SigningRefusedError` and does not run::

        agent.tools = sign_tools([charge_invoice], parent_credential=grant,
                              resource="invoices/{invoice_id}")

    An agent that holds a grant signs under it on its own. Make a helper under
    a job card, pass the helper itself, and every call of its tools is signed
    under that card::

        helper = lead.helper(actions=["look_up"], parent_credential=card)
        agent.tools = sign_tools([look_up], signer=helper, guard=guard)

    ``guard`` is for tools that run in this process: it checks each call
    against the job card, and counts it, before the tool runs (see
    :func:`signed`). Leave it out when a server with its own guard checks the
    call.

    Each credential carries two proofs, Ed25519 and ML-DSA (and SLH-DSA too
    when the signer holds that key). Pass ``post_quantum=False`` to sign
    with the Ed25519 key alone, for a key held elsewhere. A helper's calls under
    its job card carry the Ed25519 proof alone unless you pass
    ``post_quantum=True``.

    Pass ``on_signed=`` (a plain function of one argument) to receive each
    credential, for example ``on_signed=seen.append``. It reaches you even
    where :func:`current_credential` cannot, such as after a LangChain or
    LangGraph tool call, which runs in a copied context.

    Example:
      ```python
      from vouch import AgentIdentity, current_credential, sign_tools

      agent = AgentIdentity(persist=False)

      def read_report(name: str) -> str:
          return f"contents of {name}"

      (read_report,) = sign_tools([read_report], signer=agent.signer, target="reports-api")
      print(read_report("q3"))  # contents of q3
      print(current_credential()["credentialSubject"]["intent"]["action"])  # read_report
      ```
    """
    out: List[Any] = []
    for tool in tools:
        adapter = _framework_protect(tool)
        if adapter is not None:
            out.append(
                adapter(
                    [tool], signer=signer, parent_credential=parent_credential, **signed_kwargs
                )[0]
            )
        elif callable(tool):
            out.append(
                signed(tool, signer=signer, parent_credential=parent_credential, **signed_kwargs)
            )
        else:
            raise TypeError(
                f"vouch sign_tools() cannot sign a {type(tool).__name__}: it is not a function "
                "or a tool object it knows. Pass the tool's function instead."
            )
    return out


__all__ = [
    "signed",
    "sign_tools",
    "SigningRefusedError",
    "call_arguments",
    "fill_template",
    "check_amount",
    "call_amount",
    "AmountField",
    "is_async_callable",
    "delegate",
    "install_decorator_autosign",
    "install_callable_arg_autosign",
    "sign_intent",
    "resolve_signer",
    "reset_default_signer",
    "identity_problem",
    "current_credential",
    "current_token_header",
    "INJECT_CREDENTIAL_KW",
]
