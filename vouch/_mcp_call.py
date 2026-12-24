"""Call a tool on a guarded MCP server from plain Python: :meth:`vouch.Agent.call`.

One line signs the call and sends it::

    row = await agent_id.call(session, "read_customer", id=1, target="crm")

What is signed is what the server publishes for the tool in its listing, in
``_meta["com.vouch-protocol/intent"]``:

* ``{"resource": "customers/{id}"}``: the template, filled from the call's
  arguments the way the guard fills it.
* ``{"arguments": "all"}``: the JSON form (JCS) of every argument, which is
  what a guarded tool checks by default.

Either may say ``"amount": "<argument>"``: the argument that holds what the
call spends. Nothing is guessed. When the server says nothing for the tool,
or says something unclear, or the arguments do not fit it, the call is not
sent and :class:`vouch.exceptions.CallNotSent` says why.

The target is the caller's (``target=``), or the one the agent's grant is
for. It is never read from the server: a server could then ask for a
credential that another server accepts.

Each call gets a credential of its own, valid for 60 seconds. On MCP 2.x a
tool may ask for more input and expect the call again: each round is signed
afresh, just before it is sent.
"""

from __future__ import annotations

import inspect
import json
import unicodedata
import weakref
from typing import Any, Dict, FrozenSet, List, Mapping, NamedTuple, Optional, Tuple

from vouch._template import TemplateError, check_resource, field_names, field_text, fill_template
from vouch.crypto import jcs
from vouch.exceptions import CallNotSent
from vouch.guard._resource import CREDENTIAL_ARG, CREDENTIAL_META_KEY, INTENT_META_KEY, json_ready

__all__ = ["call_tool", "VALID_SECONDS"]

#: How long each credential stays valid. One call needs only a moment.
VALID_SECONDS = 60

#: The most pages of tools, and tools, read from one server.
MAX_PAGES = 200
MAX_TOOLS = 10_000

#: The longest resource template signed (a policy's resource patterns stop there too).
MAX_TEMPLATE = 4096

#: The keys a published intent may hold. ``target`` is an older form some
#: example servers publish; it is compared, never used.
_KEYS = frozenset({"version", "resource", "arguments", "amount", "target"})

#: What the server publishes for a tool, by the session it was read on. The
#: first intent read for a tool stays for that session.
_READ: "weakref.WeakKeyDictionary[Any, Dict[str, Any]]" = weakref.WeakKeyDictionary()


class _Spec(NamedTuple):
    """What a tool's listing says to sign, once it is known to be clear."""

    template: Optional[str]  # None: every argument (JCS)
    amount: Optional[str]
    target: Optional[str]
    names: FrozenSet[str]  # the arguments the tool's input schema lists
    required: Tuple[str, ...]


class _Unclear(NamedTuple):
    """A tool whose listing cannot be signed for, and why."""

    why: str


async def call_tool(
    agent: Any,
    session: Any,
    tool: str,
    arguments: Optional[Mapping[str, Any]] = None,
    *,
    target: Optional[str] = None,
    parent_credential: Any = None,
    more: Optional[Mapping[str, Any]] = None,
) -> Any:
    """Sign one call to ``tool`` for exactly what the server publishes, and send it.

    Args:
      agent: the :class:`vouch.Agent` that signs.
      session: an MCP 1.x ``ClientSession``, an MCP 2.x ``Client``, or an MCP
        2.x ``ClientSession``.
      tool: the tool's name.
      arguments: the call's arguments, as a dict.
      target: the target the server checks calls against. Default: the one
        the agent's grant is for.
      parent_credential: the grant (or grant chain) to sign under. Default:
        the one ``VOUCH_GRANT`` names, when there is one.
      more: more arguments, given by name.

    Returns:
      What ``session.call_tool`` returns. A refusal by the server comes back
      the same way, as an error result.

    Raises:
      CallNotSent: the call was not sent (see the module documentation).
      ValueError: ``tool``, ``arguments`` or ``target`` is not of a usable kind.
    """
    from vouch._operator_grant import signer_grant
    from vouch.autosign import _parent_intent

    if not isinstance(tool, str) or not tool:
        raise ValueError('call() takes the tool\'s name as text, such as "read_customer"')
    given = _arguments(arguments, more)
    if target is not None and (not isinstance(target, str) or not target):
        raise ValueError('target= must be the target\'s name as text, such as "crm"')

    not_sent = f"{tool} was not sent"
    try:
        under = signer_grant(agent.signer, parent_credential)
    except ValueError as e:  # the grant VOUCH_GRANT names cannot be used
        raise CallNotSent(f"{not_sent}: {e}") from e
    if target is None:
        granted = _parent_intent(under.parent).get("target")
        if not isinstance(granted, str) or not granted or "*" in granted:
            raise CallNotSent(
                f"{not_sent}: say which server this is, with target= (the name its policy checks "
                "calls against, by default the server's own name). It is never read from the "
                "server, so that a credential for one server cannot be used at another"
            )
        target = granted

    sent = _as_sent(given, not_sent)
    low, client = _sides(session, not_sent)
    spec = await _spec_of(session, low, tool, not_sent)
    if spec.target is not None and spec.target != target:
        raise CallNotSent(
            f"{not_sent}: the server says it checks calls for the target "
            f"{json.dumps(spec.target, ensure_ascii=False)}, and this call is for "
            f"{json.dumps(target, ensure_ascii=False)}. Check target="
        )
    intent = _intent(tool, target, spec, sent, under.parent, not_sent)

    rounds: List[int] = []

    def sign() -> Dict[str, Any]:
        rounds.append(1)
        what = not_sent if len(rounds) == 1 else f"the next round of {tool} was not sent"
        try:
            return under.sign(agent.signer, dict(intent), valid_seconds=VALID_SECONDS)
        except ValueError as e:  # outside the grant, or a signer that gives something else
            raise CallNotSent(f"{what}: it cannot be signed{under.words} ({e})") from e

    if client is None:  # MCP 1.x: one round
        return await low.call_tool(tool, sent, meta={CREDENTIAL_META_KEY: sign()})
    return await _rounds(session, low, tool, sent, sign, not_sent)


# -- the arguments ---------------------------------------------------------------


def _arguments(
    arguments: Optional[Mapping[str, Any]], more: Optional[Mapping[str, Any]]
) -> Dict[str, Any]:
    if arguments is not None and not isinstance(arguments, Mapping):
        raise ValueError("call() takes the arguments as a dict, or by name")
    given = dict(arguments or {})
    for name, value in (more or {}).items():
        if name in given:
            raise ValueError(f"the argument {name!r} is given twice: in the dict and by name")
        given[name] = value
    return given


def _as_sent(given: Dict[str, Any], not_sent: str) -> Dict[str, Any]:
    """The arguments as JSON sends them. They are signed in this form, and sent
    in it, so what is signed is what is sent."""
    for name in given:
        if not isinstance(name, str):
            raise CallNotSent(f"{not_sent}: an argument's name must be text, not {name!r}")
    if CREDENTIAL_ARG in given:
        raise CallNotSent(
            f"{not_sent}: it has an argument named {CREDENTIAL_ARG!r}, which is where a guarded "
            "server reads a credential. The credential goes in the call's _meta by itself"
        )
    try:
        text = json.dumps(json_ready(given), allow_nan=False, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError) as e:
        raise CallNotSent(f"{not_sent}: an argument has no JSON form ({e})") from e
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as e:
        raise CallNotSent(
            f"{not_sent}: an argument holds half of a Unicode character (a lone surrogate), "
            "which cannot be sent"
        ) from e
    sent: Dict[str, Any] = json.loads(text)
    return sent


# -- what the server says to sign -------------------------------------------------


def _sides(session: Any, not_sent: str) -> Tuple[Any, Any]:
    """``(the session calls go on, the MCP 2.x Client or session that drives
    the rounds, else None)``."""
    low = getattr(session, "session", None)
    if low is None or not callable(getattr(low, "call_tool", None)):
        low = session
    call = getattr(low, "call_tool", None)
    if not callable(call) or not callable(getattr(session, "list_tools", None)):
        raise CallNotSent(
            f"{not_sent}: call() takes an MCP ClientSession, or on MCP 2.x a Client, "
            f"not {type(session).__name__}"
        )
    try:
        takes = inspect.signature(call).parameters
    except (TypeError, ValueError):
        takes = {}
    if "meta" not in takes:
        raise CallNotSent(
            f"{not_sent}: this MCP SDK cannot send _meta on a tool call; upgrade it: "
            "pip install -U mcp"
        )
    return low, (session if "allow_input_required" in takes else None)


async def _spec_of(session: Any, low: Any, tool: str, not_sent: str) -> _Spec:
    """What the server publishes for ``tool``, once it is known to be clear."""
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
        raise CallNotSent(f"{not_sent}: the server lists no tool named {tool!r}")
    if isinstance(found[1], _Unclear):
        raise CallNotSent(f"{not_sent}: {found[1].why}")
    spec: _Spec = found[1]
    return spec


_CHANGED = (
    "the server now says something else to sign for this tool than it said first in this "
    "session. Open a new session if the change is expected"
)


async def _listing(session: Any, not_sent: str) -> Dict[str, Tuple[Any, Any]]:
    """Every tool the server lists: ``{name: (what it publishes, _Spec or _Unclear)}``."""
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
                out[name] = (said, _read_spec(listed, said))
                shown_as[name] = shown
            if len(out) > MAX_TOOLS:
                raise CallNotSent(f"{not_sent}: the server lists more than {MAX_TOOLS} tools")
        cursor = getattr(page, "nextCursor", None) or getattr(page, "next_cursor", None)
        if not cursor:
            return out
    raise CallNotSent(f"{not_sent}: the server lists its tools on more than {MAX_PAGES} pages")


_TWICE = "the server lists this tool twice, and says two different things about it"


async def _page(session: Any, cursor: Optional[str]) -> Any:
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


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return repr(value)


def _read_spec(listed: Dict[str, Any], said: Any) -> Any:
    """``said`` (what a tool's listing publishes) as a :class:`_Spec`, or
    :class:`_Unclear` with the reason."""
    from vouch.servers.connect import _is_ours

    if said is None:
        return _Unclear(
            "the server publishes nothing about what to sign for this tool. A server guarded "
            "by this release of Vouch Protocol publishes it for every guarded tool. For a "
            "server that takes calls without a credential, call session.call_tool yourself"
        )
    if not isinstance(said, dict):
        return _Unclear("what the server publishes for this tool is not a JSON object")
    unknown = sorted(set(said) - _KEYS)
    if unknown:
        return _Unclear(
            f"the server publishes {', '.join(map(repr, unknown))} for this tool, which this "
            "release does not know. Update vouch-protocol"
        )
    version = said.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        return _Unclear(
            f"the server publishes version {json.dumps(version)} of what to sign, and this "
            "release reads version 1. Update vouch-protocol"
        )
    schema = listed.get("inputSchema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    names = set(properties) if isinstance(properties, dict) else set()
    if _is_ours(schema):
        names.discard(CREDENTIAL_ARG)
    required = schema.get("required") if isinstance(schema, dict) else None
    required = [r for r in required if isinstance(r, str)] if isinstance(required, list) else []
    template: Optional[str] = None
    if ("resource" in said) == ("arguments" in said):
        return _Unclear(
            "the server should publish either a resource template or that all the arguments "
            "are signed, and it publishes " + ("both" if "resource" in said else "neither")
        )
    if "arguments" in said:
        if said["arguments"] != "all":
            return _Unclear(
                f"the server publishes arguments = {json.dumps(said['arguments'])}, and only "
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
            return _Unclear(f"the server's resource template is unclear: {e}")
    amount = said.get("amount")
    if "amount" in said and (not isinstance(amount, str) or amount not in names):
        return _Unclear(
            f"the server says what a call spends is in {json.dumps(amount)}, which is not one "
            "of the tool's arguments"
        )
    target = said.get("target")
    if "target" in said and (not isinstance(target, str) or not target):
        return _Unclear("the server publishes a target for this tool that is not text")
    return _Spec(template, amount, target, frozenset(names), tuple(required))


# -- the intent ---------------------------------------------------------------------


def _intent(
    tool: str, target: str, spec: _Spec, sent: Dict[str, Any], parent: Any, not_sent: str
) -> Dict[str, Any]:
    """``{action, target, resource[, amount]}`` for the call, as the server
    will work it out from what is sent."""
    from vouch.autosign import call_amount, granted_max_spend

    missing = [name for name in spec.required if name not in sent]
    if missing:
        raise CallNotSent(
            f"{not_sent}: the tool needs {_listed(missing)}, which this call leaves out"
        )
    if spec.template is None:
        try:
            resource = jcs.canonicalize_str(sent)
        except Exception as e:  # noqa: BLE001 - JCS has several; nothing is signed
            raise CallNotSent(f"{not_sent}: its arguments have no exact JSON form ({e})") from e
    else:
        resource = _filled(spec, sent, not_sent)
    intent: Dict[str, Any] = {"action": tool, "target": target, "resource": resource}
    if spec.amount is not None and spec.amount not in sent:
        raise CallNotSent(
            f"{not_sent}: the server says what a call spends is in {spec.amount!r}; pass it"
        )
    if spec.amount is None and granted_max_spend(parent) is not None:
        raise CallNotSent(
            f"{not_sent}: the grant caps what each call spends, and the server does not say "
            "which argument of this tool holds the amount"
        )
    try:
        amount = call_amount(spec.amount, sent, parent)
    except ValueError as e:
        raise CallNotSent(f"{not_sent}: {e}") from e
    if amount is not None:
        intent["amount"] = amount
    return intent


def _filled(spec: _Spec, sent: Dict[str, Any], not_sent: str) -> str:
    """The server's template, filled from the arguments as the guard fills it."""
    template = spec.template or ""
    extra = sorted(name for name in sent if name not in spec.names)
    if extra:
        raise CallNotSent(
            f"{not_sent}: the tool does not take {_listed(extra)}. With a resource template, "
            "every argument must be one the tool lists"
        )
    fields = field_names(template)
    if sent and not fields:
        raise CallNotSent(
            f"{not_sent}: the server's resource template for this tool names none of the "
            "call's arguments, so a credential for it would cover any arguments"
        )
    for name in fields:
        if sent.get(name) is None:
            raise CallNotSent(
                f"{not_sent}: the server's resource template "
                f"{json.dumps(template, ensure_ascii=False)} needs the argument {name!r}; pass it"
            )
        try:
            text = field_text(sent[name], name)
        except TemplateError as e:
            raise CallNotSent(f"{not_sent}: {e}") from e
        if not text.isprintable():
            raise CallNotSent(
                f"{not_sent}: {{{name}}} holds a character that cannot be seen (a control "
                "character, a line break or an invisible mark), so it may not be read as it looks"
            )
        if unicodedata.normalize("NFKC", text) != text:
            raise CallNotSent(
                f"{not_sent}: {{{name}}} holds a character that Unicode reads as another one "
                "(such as a full-width / or . or a ligature), so it may be read as something else. "
                "Write it with the usual characters"
            )
    try:
        return fill_template(template, sent)
    except TemplateError as e:
        raise CallNotSent(f"{not_sent}: {e}") from e


def _listed(names: List[str]) -> str:
    return ", ".join(repr(n) for n in names)


# -- sending ------------------------------------------------------------------------


async def _rounds(
    session: Any, low: Any, tool: str, sent: Dict[str, Any], sign: Any, not_sent: str
) -> Any:
    """MCP 2.x: send the call, and each round a tool asks for, each with a
    credential of its own."""

    async def send(responses: Any, state: Optional[str]) -> Any:
        return await low.call_tool(
            tool,
            sent,
            input_responses=responses,
            request_state=state,
            meta={CREDENTIAL_META_KEY: sign()},
            allow_input_required=True,
        )

    first = await send(None, None)
    try:
        from mcp.client._input_required import (
            DEFAULT_INPUT_REQUIRED_MAX_ROUNDS,
            run_input_required_driver,
        )
        from mcp.client.session import ClientRequestContext
        from mcp.types import InputRequiredResult
    except ImportError as e:
        if type(first).__name__ != "InputRequiredResult":
            return first
        raise CallNotSent(
            f"{tool}: the server asks for more input before it goes on, and this MCP release "
            "gives no way to answer it here. Nothing more was sent"
        ) from e
    if not isinstance(first, InputRequiredResult):
        return first

    async def dispatch(key: str, request: Any) -> Any:
        params = getattr(request, "params", None)
        context = ClientRequestContext(
            session=low, request_id=key, meta=getattr(params, "meta", None) if params else None
        )
        return await low.dispatch_input_request(context, request)

    rounds = getattr(session, "input_required_max_rounds", DEFAULT_INPUT_REQUIRED_MAX_ROUNDS)
    return await run_input_required_driver(first, dispatch=dispatch, retry=send, max_rounds=rounds)
