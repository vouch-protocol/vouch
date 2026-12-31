"""One signing path for MCP tool calls.

Two ways to call a guarded MCP server sign through this module, so a call is
signed the same way whichever one sends it:

* :class:`vouch.integrations.langchain.mcp.SignEachCall`, a LangChain tool
  interceptor, for agents that load MCP tools with langchain-mcp-adapters;
* :meth:`vouch.AgentIdentity.call`, one line from plain Python.

For one call to tool ``name`` with arguments ``args``, :meth:`CallSigning.meta_for`:

1. finds the grant the call is signed under: ``parent``, else the one the
   ``AgentIdentity`` that signs holds (a helper's), else the one
   ``VOUCH_GRANT`` names;
2. works out the intent: the action (the tool's name, or ``action=``), the
   target (the caller's, never the server's), the resource and the amount
   (:meth:`CallSigning.intent`);
3. signs it, checks the credential is the one asked for, and gives back the
   call's ``_meta``: ``{"com.vouch-protocol/credential": credential}``
   (:meth:`CallSigning.sign`).

Under a job card the resource is the card's: the hash of the call's arguments,
as a guard reads it. A helper's credential then carries the Ed25519 proof alone,
as ``AgentIdentity.sign_call`` signs it, and under a card that a vitals service
counts, the agent's job pass and session proof go in the ``_meta`` as well.

Otherwise the resource is ``resource=`` (a template, a function of the arguments, or a
map of them by tool name). Else, with ``use_published_resource=True``, the
template the server publishes for the tool in its listing
(``_meta["com.vouch-protocol/intent"]``). Else the JCS form of the arguments,
which is what a guarded tool checks by default.

``strict=True`` is how :meth:`vouch.AgentIdentity.call` signs: only what the server
publishes, and never unsigned. The listing is read in full, and checked (see
:func:`read_listing`). A tool whose entry is missing or unclear is refused, and
so is a call that does not fit it. A call that cannot be signed is refused
too, where the default lets a computer's admin account send such calls
unsigned (``vouch unsigned``). SignEachCall keeps the defaults.

A refused call raises :class:`NotSent`, whose text is the whole message
("<name> was not sent: <why>"). SignEachCall hands that text to the model as
the tool's error; ``AgentIdentity.call`` raises it as
:class:`vouch.exceptions.CallNotSent`.
"""

from __future__ import annotations

import copy
import json
import logging
import unicodedata
import weakref
from typing import Any, Dict, FrozenSet, List, Mapping, NamedTuple, Optional, Tuple, Union

from vouch._operator_grant import check_credential, checks_so_far, intent_copy
from vouch._person import offer_identity_soon
from vouch._template import (
    FIELD,
    NOT_SIGNED_FOR_FIXED,
    TemplateError,
    check_resource,
    field_names,
    field_text,
    fill_template,
    names_no_argument,
)
from vouch.autosign import (
    AmountField,
    IntentField,
    OnSigned,
    _current_credential,
    _parent_intent,
    call_amount,
    cannot_sign,
    card_resource,
    find_signer,
    granted_max_spend,
    in_thread,
    proofs_for,
    session_passes,
    signing_grant,
    tell_signed,
)
from vouch._wrapped import post_quantum_setting
from vouch.guard._resource import (
    CREDENTIAL_ARG,
    CREDENTIAL_META_KEY,
    INTENT_META_KEY,
    LIVE_PASS_META_KEY,
    SESSION_PROOF_META_KEY,
    args_text,
)
from vouch.signer import ParentCredential, Signer

logger = logging.getLogger(__name__)

__all__ = [
    "MAX_ROUNDS",
    "MAX_STATE_ONLY_ROUNDS",
    "TOO_MANY_ROUNDS",
    "CallSigning",
    "NotSent",
    "call_tool",
    "check_resource_option",
    "check_strictly",
    "guard_credential",
    "published_intent",
    "read_listing",
]

#: What ``resource=`` takes: one template or function for every tool, or a
#: ``{tool_name: template_or_function}`` map.
ResourceSpec = Union[IntentField, Mapping[str, IntentField]]

#: The most pages of tools, and tools, a strict listing reads from one server.
MAX_PAGES = 200
MAX_TOOLS = 10_000

#: The longest resource template a strict listing signs for.
MAX_TEMPLATE = 4096

#: The most rounds one call may take on MCP 2.x (the 2026-07-28 revision),
#: each signed with a credential of its own: the call, and two more rounds that
#: answer the server's questions. At most one of the later rounds may carry no
#: answers (the server sent only a request state). A server that asks for more
#: gets no more credentials. ``AgentIdentity.call`` and ``vouch connect`` both keep to it.
MAX_ROUNDS = 3
MAX_STATE_ONLY_ROUNDS = 1

#: Why a later round is not sent (``.format(tool=...)``).
TOO_MANY_ROUNDS = (
    "the next round of {tool} was not sent: the server asked for more rounds than one call "
    f"may take ({MAX_ROUNDS} in all, and at most {MAX_STATE_ONLY_ROUNDS} with nothing to "
    "answer), so it gets no more credentials. The rounds before were sent"
)

#: The keys a published intent may hold. ``target`` is an older form some
#: example servers publish; it is compared, never used.
_KEYS = frozenset({"version", "resource", "arguments", "amount", "target"})

#: A strict listing, by the session it was read on. The first intent read for
#: a tool stays for that session.
_READ: "weakref.WeakKeyDictionary[Any, Dict[str, Any]]" = weakref.WeakKeyDictionary()


class NotSent(Exception):
    """A call that is not sent. Its text is the whole message:
    "<name> was not sent: <why>"."""


class Listed(NamedTuple):
    """What a strict listing says to sign for one tool, once it is clear."""

    intent: Dict[str, Any]  # as published_intent gives it: the entry, and "defaults"
    target: Optional[str]  # a target the server publishes: compared, never used
    names: FrozenSet[str]  # the arguments the tool's input schema lists
    required: Tuple[str, ...]


class _Unclear(NamedTuple):
    """A tool a strict listing cannot sign for, and why."""

    why: str


# -- what a server publishes ---------------------------------------------------------


def published_intent(tool: Any) -> Optional[Dict[str, Any]]:
    """What a listed MCP tool says to sign: its ``resource`` template, and the
    ``defaults`` of the arguments a call may leave out."""
    spec = (getattr(tool, "meta", None) or {}).get(INTENT_META_KEY)
    if not isinstance(spec, dict):
        return None
    schema = getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None)
    return {**spec, "defaults": _defaults(schema)}


def _defaults(schema: Any) -> Dict[str, Any]:
    properties = schema.get("properties") if isinstance(schema, dict) else None
    return {
        name: field["default"]
        for name, field in (properties.items() if isinstance(properties, dict) else ())
        if isinstance(field, dict) and field.get("default") is not None
    }


async def read_listing(session: Any, low: Any, tool: str, not_sent: str) -> Listed:
    """What the server publishes for ``tool``, read strictly.

    Every page of the listing is read, and the first entry read for each tool
    stays for the session (``low``). The entry must be an object of known
    keys and version 1 that says either ``"resource"`` (a template whose
    fields are arguments of the tool) or ``"arguments": "all"``, and may say
    ``"amount"`` (an argument of the tool).

    Raises:
      NotSent: the tool is not listed, its entry is missing or unclear, or
        it changed since this session first read it.
    """
    try:
        read = _READ.setdefault(low, {})
    except TypeError:  # a session that cannot be held: read afresh each time
        read = {}
    if tool not in read:
        listed = await _listing(session, not_sent)
        for name, entry in listed.items():
            if name not in read:
                read[name] = entry
            elif _canonical(read[name][0]) != _canonical(entry[0]):
                read[name] = (read[name][0], _Unclear(_CHANGED))
    found = read.get(tool)
    if found is None:
        raise NotSent(f"{not_sent}: the server lists no tool named {tool!r}")
    if isinstance(found[1], _Unclear):
        raise NotSent(f"{not_sent}: {found[1].why}")
    entry: Listed = found[1]
    return entry


_CHANGED = (
    "the server now says something else to sign for this tool than it said first in this "
    "session. Open a new session if the change is expected"
)
_TWICE = "the server lists this tool twice, and says two different things about it"


async def _listing(session: Any, not_sent: str) -> Dict[str, Tuple[Any, Any]]:
    """Every tool the server lists: ``{name: (what it publishes, Listed or _Unclear)}``."""
    out: Dict[str, Tuple[Any, Any]] = {}
    shown_as: Dict[str, str] = {}
    cursor: Optional[str] = None
    for _ in range(MAX_PAGES):
        page = await _page(session, cursor)
        for tool in getattr(page, "tools", None) or ():
            listed = _as_json(tool)
            name = listed.get("name")
            if not isinstance(name, str):
                continue
            meta = listed.get("_meta")
            said = meta.get(INTENT_META_KEY) if isinstance(meta, dict) else None
            shown = _canonical([said, listed.get("inputSchema")])
            if name in shown_as and shown_as[name] != shown:
                out[name] = (out[name][0], _Unclear(_TWICE))
            elif name not in out:
                out[name] = (said, _read_entry(listed, said))
                shown_as[name] = shown
            if len(out) > MAX_TOOLS:
                raise NotSent(f"{not_sent}: the server lists more than {MAX_TOOLS} tools")
        cursor = getattr(page, "nextCursor", None) or getattr(page, "next_cursor", None)
        if not cursor:
            return out
    raise NotSent(f"{not_sent}: the server lists its tools on more than {MAX_PAGES} pages")


async def _page(session: Any, cursor: Optional[str]) -> Any:
    import inspect

    lister = session.list_tools
    if cursor is None:
        return await lister()
    try:
        takes = inspect.signature(lister).parameters
    except (TypeError, ValueError):
        takes = {}
    if "params" in takes:
        import mcp.types as types

        return await lister(params=types.PaginatedRequestParams(cursor=cursor))
    return await lister(cursor=cursor)


def _as_json(tool: Any) -> Dict[str, Any]:
    """A listed tool as the server wrote it (``inputSchema``, ``_meta``)."""
    if isinstance(tool, Mapping):
        return dict(tool)
    dump = getattr(tool, "model_dump", None)
    if callable(dump):
        out = dump(by_alias=True, mode="json", exclude_none=True)
        return out if isinstance(out, dict) else {}
    return {}


#: How much of a value the server published a refusal repeats. The rest is
#: cut, so a server cannot put a long text of its choice in front of whoever
#: reads the refusal, often a language model.
_SHOWN_CHARS = 60


def _published(text: str) -> str:
    """Plain ASCII ``text`` cut to 60 characters, with ``...`` at the end when
    something was cut."""
    if len(text) <= _SHOWN_CHARS:
        return text
    return text[: _SHOWN_CHARS - 3] + "..."


def _shown(text: str) -> str:
    """A text the server published, as a refusal repeats it: ``ascii()``, cut
    short."""
    return _published(ascii(text))


def _field(name: str) -> str:
    """A template's ``{field}``, cut short. A field name is plain ASCII
    already, but may be long."""
    return _published("{" + name + "}")


def _template_shown(why: str, template: str) -> str:
    """A refusal about the server's template, with the template and its
    fields put as :func:`_shown` and :func:`_field` show them."""
    shown = _shown(template)
    why = why.replace(repr(template), shown).replace(f"'{template}'", shown)
    for name in field_names(template):
        whole = "{" + name + "}"
        if len(whole) > _SHOWN_CHARS:
            why = why.replace(whole, _field(name))
    # The character that ends a field is the template's too.
    for piece in FIELD.split(template)[2::2]:
        end = piece[:1]
        if end and not " " <= end <= "~":
            why = why.replace(
                f"holds '{end}', which ends that field",
                f"holds {_shown(end)}, which ends that field",
            )
    return why


def _amount_shown(why: str, args: Dict[str, Any], filled: Dict[str, Any]) -> str:
    """A refusal about the amount, with a default the server published put
    as :func:`_published` shows it: ``ascii()``, cut short."""
    added = [name for name in filled if name not in args]
    if not added:
        return why
    value = filled[added[0]]
    if not why.endswith(repr(value)):
        return why
    return why[: len(why) - len(repr(value))] + _published(ascii(value))


def _fixed_text_problem(template: str) -> Optional[str]:
    """Why the template's own text, the part around its fields, cannot be
    signed as it is: the same checks a value put in a field gets."""
    pieces = FIELD.split(template)[::2]
    if any("*" in piece for piece in pieces):
        what = "has '*' in its own text, which a rule reads as a pattern for many names"
        return f"the template {_shown(template)} {what}"
    for piece in pieces:
        if not piece.isprintable():
            what = (
                "has a character in its own text that cannot be seen (a control character, a "
                "line break or an invisible mark), so it may not be read as it looks"
            )
        elif unicodedata.normalize("NFC", piece) != piece:
            what = (
                "writes a letter and its accent as two characters in its own text. Unicode also "
                "writes them as one (NFC), so the same word could be two different texts"
            )
        elif unicodedata.normalize("NFKC", piece) != piece:
            what = (
                "has a character in its own text that Unicode reads as another one (such as a "
                "full-width / or . or a ligature), so it may be read as something else"
            )
        else:
            continue
        return f"the template {_shown(template)} {what}"
    return None


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return repr(value)


def _read_entry(listed: Dict[str, Any], said: Any) -> Any:
    """``said`` (what a tool's listing publishes) as :class:`Listed`, or
    :class:`_Unclear` with the reason."""
    if said is None:
        return _Unclear(
            "the server publishes nothing about what to sign for this tool, so it cannot be "
            "signed. Ask its owner to update the server's guard to the current Vouch Protocol, "
            "which publishes it for each guarded tool, and to give the tool's resource and "
            "amount as a template and an argument name, which a client can read, in place of "
            "a function"
        )
    if not isinstance(said, dict):
        return _Unclear("what the server publishes for this tool is not a JSON object")
    unknown = sorted(set(said) - _KEYS)
    if unknown:
        return _Unclear(
            f"the server publishes {_published(', '.join(map(ascii, unknown)))} for this tool, "
            "which this "
            "release does not know. Update vouch-protocol"
        )
    version = said.get("version", 1)
    # JSON has one kind of number, so 1.0 is version 1, as every language reads it.
    if isinstance(version, bool) or not isinstance(version, (int, float)) or version != 1:
        return _Unclear(
            f"the server publishes version {_published(json.dumps(version))} of what to sign, "
            "and this "
            "release reads only version 1. If the server is newer, update vouch-protocol"
        )
    schema = listed.get("inputSchema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    names = set(properties) if isinstance(properties, dict) else set()
    if guard_credential(schema):
        names.discard(CREDENTIAL_ARG)
    required = schema.get("required") if isinstance(schema, dict) else None
    required = [r for r in required if isinstance(r, str)] if isinstance(required, list) else []
    if ("resource" in said) == ("arguments" in said):
        return _Unclear(
            "the server should publish either a resource template or that all the arguments "
            "are signed, and it publishes " + ("both" if "resource" in said else "neither")
        )
    if "arguments" in said:
        if said["arguments"] != "all":
            return _Unclear(
                f"the server publishes arguments = {_published(json.dumps(said['arguments']))}, "
                "and only "
                '"all" is known'
            )
    else:
        template = said["resource"]
        if not isinstance(template, str) or not template or len(template) > MAX_TEMPLATE:
            return _Unclear(
                "the server's resource template for this tool is not text of 1 to "
                f"{MAX_TEMPLATE} characters"
            )
        try:
            check_resource(template, sorted(names), "the tool")
        except (TypeError, ValueError) as e:
            # check_resource starts with the tool's name ("'the tool': the
            # resource template ..."), which says nothing here.
            why = (
                str(e)
                .replace("'the tool': ", "", 1)
                .replace("the resource template ", "the template ", 1)
            )
            return _Unclear(
                f"the server's resource template is unclear: {_template_shown(why, template)}"
            )
        problem = _fixed_text_problem(template)
        if problem:
            return _Unclear(f"the server's resource template is unclear: {problem}")
    amount = said.get("amount")
    if "amount" in said and (not isinstance(amount, str) or amount not in names):
        return _Unclear(
            f"the server says what a call spends is in {_published(json.dumps(amount))}, "
            "which is not one "
            "of the tool's arguments"
        )
    target = said.get("target")
    if "target" in said and (not isinstance(target, str) or not target):
        return _Unclear("the server publishes a target for this tool that is not text")
    intent = {**said, "defaults": _defaults(schema)}
    return Listed(intent, target, frozenset(names), tuple(required))


def guard_credential(schema: Any) -> bool:
    """Whether the ``credential`` argument in a tool's schema is the caller's
    credential: a guard adds it as text that may be left out."""
    if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
        return False
    given = schema["properties"].get(CREDENTIAL_ARG)
    required = schema.get("required")
    return (
        isinstance(given, dict)
        and given.get("type") == "string"
        and not (isinstance(required, list) and CREDENTIAL_ARG in required)
    )


# -- the resource= option ---------------------------------------------------------------


def check_resource_option(resource: Any) -> None:
    """Check ``resource=``: a template, a function, or a map of them by tool name."""
    if resource is None or isinstance(resource, str) or callable(resource):
        return
    if isinstance(resource, Mapping):
        for tool_name, value in resource.items():
            if not isinstance(tool_name, str) or not (isinstance(value, str) or callable(value)):
                raise ValueError(
                    "resource= as a map takes tool names to templates or functions, such as "
                    '{"read_file": "files/{path}"}'
                )
        return
    raise ValueError(
        "resource= must be a template, a function of the call's arguments, or a "
        "{tool_name: template_or_function} map"
    )


def fill_resource(template: str, args: Dict[str, Any]) -> str:
    """Fill a resource template, saying plainly which argument is missing."""
    for name in field_names(template):
        if args.get(name) is None:
            raise ValueError(
                f"the resource template needs the argument {_published(repr(name))}, which "
                "this call does not pass"
            )
    return fill_template(template, args)


def resource_value(given: IntentField, args: Dict[str, Any]) -> str:
    """The resource from a template or function given in ``resource=``."""
    if callable(given):
        value = given(dict(args))
        if not isinstance(value, str) or not value:
            raise ValueError(
                "the resource= function must return a non-empty string. To give only some "
                'tools a resource, pass a map such as resource={"read_file": ...}'
            )
        return value
    return fill_resource(given, args)


# -- one call ----------------------------------------------------------------------


def granted_target(name: str, parent: Any) -> str:
    """The target of a call that was given none: the one its grant is for.

    Raises:
      NotSent: there is no grant, or it does not name one target.
    """
    granted = _parent_intent(parent).get("target")
    if not isinstance(granted, str) or not granted or "*" in granted:
        raise NotSent(
            f"{name} was not sent: say which server this is, with target= (the name its policy "
            "checks calls against, by default the server's own name). It is never read "
            "from the server, so that a credential for one server cannot be used at "
            "another"
        )
    return granted


class CallSigning:
    """How the calls to one MCP server are signed: the shared core of
    :class:`~vouch.integrations.langchain.mcp.SignEachCall` and
    :meth:`vouch.AgentIdentity.call`.

    Args:
      signer: who signs. Default: the identity of this process.
      parent: the grant (or grant chain) to sign under. Default: the one
        ``signer`` holds when it is an ``AgentIdentity``, else the one
        ``VOUCH_GRANT`` names, when there is one.
      action: the action to sign instead of the tool's name.
      resource: ``resource=`` as SignEachCall takes it.
      use_published_resource: sign the template the server publishes, when
        ``resource=`` gives none.
      amount: which argument holds what a call spends, or a function of the
        arguments.
      valid_seconds: how long each credential stays valid.
      on_signed: called with each credential before the call is sent.
      published: the intents the server published, by tool name, when known.
      session: the session to list the tools on, when they are needed.
      strict: sign only what the server publishes, read with
        :func:`read_listing`, and never send a call unsigned.
      post_quantum: True signs each call with both proofs, Ed25519 and
        ML-DSA. False signs with the Ed25519 key alone, for a server that
        takes it (``require_post_quantum=False``). Default: both proofs, or
        Ed25519 alone for a helper under its job card.
    """

    def __init__(
        self,
        *,
        signer: Optional[Signer] = None,
        parent: Optional[ParentCredential] = None,
        action: Optional[str] = None,
        resource: Optional[ResourceSpec] = None,
        use_published_resource: bool = False,
        amount: Optional[AmountField] = None,
        valid_seconds: Optional[int] = 60,
        on_signed: Optional[OnSigned] = None,
        published: Optional[Dict[str, Any]] = None,
        session: Any = None,
        strict: bool = False,
        post_quantum: Optional[bool] = None,
    ) -> None:
        self.signer = signer
        self.parent = parent
        self.action = action
        self.resource = resource
        self.use_published = bool(use_published_resource) or strict
        self.amount = amount
        self.valid_seconds = valid_seconds
        self.on_signed = on_signed
        self.published: Optional[Dict[str, Any]] = dict(published) if published else None
        self.session = session
        self.strict = strict
        self.post_quantum = post_quantum_setting(post_quantum)

    async def meta_for(
        self, name: str, args: Dict[str, Any], target: Optional[str]
    ) -> Dict[str, Any]:
        """Sign one call, and give back its ``_meta``: the credential, or
        ``{}`` when the call may be sent unsigned (never with ``strict``).
        Without a ``target``, it is the one the grant is for.

        Raises:
          NotSent: the call is not sent: the resource or the amount does not
            fit it, or it is outside the grant.
          SigningRefusedError: no identity can sign it, or its grant cannot
            be used.
        """
        grant = signing_grant(
            name,
            self.signer,
            self.parent,
            "was not sent",
            action=self.action or name,
            target=target,
        )
        target = granted_target(name, grant.parent) if target is None else target
        spec = await self.published_intent(name)
        try:
            intent = self.intent(name, args, target, spec, grant.parent)
        except ValueError as e:  # the template, or the amount, does not fit the call
            raise NotSent(f"{name} was not sent: {e}") from e
        return await self.sign(name, intent, grant)

    def intent(
        self,
        name: str,
        args: Dict[str, Any],
        target: Optional[str],
        spec: Optional[Dict[str, Any]],
        parent: Any,
    ) -> Dict[str, Any]:
        """The intent of one call: action, target, resource and amount.

        Raises:
          ValueError: the resource or the amount does not fit the call.
        """
        action = self.action or name
        resource = card_resource(parent, action, target or "", args)
        intent = {
            "action": action,
            "target": target,
            "resource": self.resource_for(name, args, spec) if resource is None else resource,
        }
        filled = self.filled(args, spec)
        try:
            spend = call_amount(self.amount_for(spec), filled, parent)
        except ValueError as e:
            raise type(e)(_amount_shown(str(e), args, filled)) from e
        if spend is not None:
            intent["amount"] = spend
        return intent

    async def sign(self, name: str, intent: Dict[str, Any], grant: Any) -> Dict[str, Any]:
        """Sign ``intent`` under ``grant`` (what :func:`signing_grant` found),
        and give back the call's ``_meta``. Each call to this signs afresh.

        Raises:
          NotSent: the signer refuses it: it is outside the grant (or, with
            ``strict``, it cannot be signed at all).
          SigningRefusedError: it cannot be signed, and may not run unsigned.
        """
        parent, under, _ = grant
        cannot = f"{name} was not sent: it cannot be signed{under}"
        await offer_identity_soon(name, self.signer, parent)
        signer, _ = find_signer(name, self.signer, not_run="was not sent", under=grant)
        if signer is None:  # a person let calls that cannot be signed run unsigned
            if self.strict:
                raise NotSent(f"{cannot}: no identity can sign it")
            return {}
        meant = intent_copy(intent)
        since = checks_so_far()
        try:
            made = signer.sign(
                copy.deepcopy(intent),
                parent_credential=parent,
                valid_seconds=self.valid_seconds,
                **proofs_for(self.post_quantum, parent, self.signer),
            )
        except ValueError as e:
            # Outside the grant: nothing widened is signed, and nothing is sent.
            hint = await self.published_hint(name) if parent is not None else ""
            raise NotSent(f"{cannot} ({e}){hint}") from e
        except Exception as e:  # noqa: BLE001 - any other signer failure refuses the call
            return self._unsigned(name, under, parent, e)
        try:
            credential = check_credential(made, meant, signer, parent, since=since)
        except ValueError as e:  # nothing, or not a credential: as a signer that fails
            return self._unsigned(name, under, parent, e)
        _current_credential.set(credential)
        if self.on_signed is not None:
            tell_signed(self.on_signed, credential, name, "was not sent")
        meta = {CREDENTIAL_META_KEY: credential}
        try:  # the job pass may be fetched from the vitals service
            passes = await in_thread(session_passes, self.signer, credential)
        except Exception as e:  # noqa: BLE001 - the server refuses a call without them
            logger.warning("No job pass for %s: %s", name, type(e).__name__)
            passes = {}
        for key, what in (
            (LIVE_PASS_META_KEY, "live_pass"),
            (SESSION_PROOF_META_KEY, "session_proof"),
        ):
            if passes.get(what) is not None:
                meta[key] = passes[what]
        return meta

    def _unsigned(self, name: str, under: str, parent: Any, error: BaseException) -> Dict[str, Any]:
        """A call that cannot be signed (``error`` says why): refused, unless
        the computer's admin account let such calls run unsigned and this is
        not ``strict``; then its ``_meta`` is ``{}``.

        Raises:
          NotSent: with ``strict``.
          SigningRefusedError: the call is refused, and nothing is sent.
        """
        cause = f"it cannot be signed{under} ({error})"
        if self.strict:
            raise NotSent(f"{name} was not sent: {cause}") from error
        cannot_sign(name, cause, parent, error, "was not sent")
        return {}

    # -- what to sign ------------------------------------------------------------

    def resource_for(self, name: str, args: Dict[str, Any], spec: Optional[Dict[str, Any]]) -> str:
        given = self.resource
        if isinstance(given, Mapping):
            given = given.get(name)
        if given is not None:
            return resource_value(given, args)
        template = (spec or {}).get("resource") if self.use_published else None
        if isinstance(template, str):
            if names_no_argument(template, args):
                raise ValueError(
                    f"{NOT_SIGNED_FOR_FIXED}; pass resource= to say what the call acts on"
                )
            # The server fills an argument the call leaves out with its default.
            try:
                return fill_resource(template, {**(spec or {}).get("defaults", {}), **args})
            except ValueError as e:
                raise type(e)(_template_shown(str(e), template)) from e
        return args_text(args)

    def amount_for(self, spec: Optional[Dict[str, Any]]) -> Any:
        """Which argument holds what a call spends: ``amount=``, else the one
        the server names when its templates are used."""
        published = (spec or {}).get("amount")
        if self.amount is None and isinstance(published, str) and published:
            return published
        return self.amount

    def filled(self, args: Dict[str, Any], spec: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """The arguments, with the tool's default for a published amount the
        call leaves out."""
        name = (spec or {}).get("amount") if self.amount is None else None
        defaults = (spec or {}).get("defaults", {})
        return {**args, name: defaults[name]} if name in defaults and name not in args else args

    # -- what the server publishes (the default listing) ---------------------------

    async def published_intent(self, name: str) -> Optional[Dict[str, Any]]:
        if not self.use_published:
            return None  # the server's templates are only signed on request
        return await self.listed_intent(name)

    async def listed_intent(self, name: str) -> Optional[Dict[str, Any]]:
        """What the server's listing says to sign for the tool ``name``."""
        if self.published is None:
            self.published = {}
            if self.session is not None:
                try:
                    listed = await self.session.list_tools()
                except Exception as e:  # the defaults still apply
                    logger.debug("Could not list MCP tools for their intents: %s", e)
                else:
                    self.published = {tool.name: published_intent(tool) for tool in listed.tools}
        spec = self.published.get(name)
        return spec if isinstance(spec, dict) else None

    async def published_hint(self, name: str) -> str:
        """What to turn on, when the server says what to sign for this tool and
        this was not told to use it."""
        given = self.resource.get(name) if isinstance(self.resource, Mapping) else self.resource
        if self.use_published or given is not None:
            return ""
        template = (await self.listed_intent(name) or {}).get("resource")
        if not isinstance(template, str):
            return ""
        return (
            f". The server says to sign {_published(json.dumps(template))} for this tool: "
            "use_published_resource=True does that, if you trust the server to describe its tools"
        )


# -- strict: only what the server publishes ----------------------------------------------


def check_strictly(name: str, listed: Listed, sent: Dict[str, Any], parent: Any) -> None:
    """The checks ``strict`` adds before the intent is worked out: the call
    must fit what the server publishes for the tool exactly.

    Raises:
      NotSent: it does not.
    """
    not_sent = f"{name} was not sent"
    missing = [arg for arg in listed.required if arg not in sent]
    if missing:
        raise NotSent(f"{not_sent}: the tool needs {_names(missing)}, which this call leaves out")
    said = listed.intent
    template = said.get("resource")
    if isinstance(template, str):
        extra = sorted(arg for arg in sent if arg not in listed.names)
        if extra:
            raise NotSent(
                f"{not_sent}: the tool does not take {_names(extra)}. With a resource template, "
                "every argument must be one the tool lists"
            )
        fields = field_names(template)
        if sent and not fields:
            raise NotSent(
                f"{not_sent}: the server's resource template for this tool names none of the "
                "call's arguments, so a credential for it would cover any arguments"
            )
        values = {**said.get("defaults", {}), **sent}
        for field in fields:
            if values.get(field) is None:
                raise NotSent(
                    f"{not_sent}: the server's resource template "
                    f"{_published(json.dumps(template))} needs the argument "
                    f"{_published(repr(field))}; pass it"
                )
            try:
                text = field_text(values[field], field)
            except TemplateError as e:
                raise NotSent(f"{not_sent}: {_template_shown(str(e), template)}") from e
            if not text.isprintable():
                raise NotSent(
                    f"{not_sent}: {_field(field)} holds a character that cannot be seen (a control "
                    "character, a line break or an invisible mark), so it may not be read as it "
                    "looks"
                )
            if unicodedata.normalize("NFC", text) != text:
                raise NotSent(
                    f"{not_sent}: {_field(field)} holds a letter and its accent written as two "
                    "characters (such as e and a separate accent mark), which Unicode also "
                    "writes as one, so the same word could be two different texts. Write each "
                    "accented letter as one character (Unicode NFC)"
                )
            if unicodedata.normalize("NFKC", text) != text:
                raise NotSent(
                    f"{not_sent}: {_field(field)} holds a character that Unicode reads as another one "
                    "(such as a full-width / or . or a ligature), so it may be read as something "
                    "else. Write it with the usual characters"
                )
    amount = said.get("amount")
    if isinstance(amount, str) and amount not in sent and amount not in said.get("defaults", {}):
        raise NotSent(
            f"{not_sent}: the server says what a call spends is in "
            f"{_published(ascii(amount))}; pass it"
        )
    if amount is None and granted_max_spend(parent) is not None:
        raise NotSent(
            f"{not_sent}: the grant caps what each call spends, and the server does not say "
            "which argument of this tool holds the amount"
        )


def _names(names: List[str]) -> str:
    """Names as a refusal lists them, ``'a', 'b'``, in ASCII and cut short:
    the server published them."""
    return _published(", ".join(ascii(n) for n in names))


# -- sending -----------------------------------------------------------------------


async def call_tool(session: Any, name: str, args: Any, meta: Dict[str, Any]) -> Any:
    """Send one call with its ``_meta`` on an MCP session."""
    try:
        return await session.call_tool(name, args, meta=meta)
    except TypeError as e:
        if "meta" not in str(e):
            raise
        raise RuntimeError(
            "this MCP SDK cannot send _meta on a tool call; upgrade it: pip install -U mcp"
        ) from e
