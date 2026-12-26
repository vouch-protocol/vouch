"""Sign an assistant's calls to a protected MCP server: ``vouch connect``.

The assistant (Codex, Claude Code, any MCP client) starts this in place of the
real server, over stdio. Every message goes through as it is. Three kinds are
touched on the way:

* ``tools/call``: signed with the agent's key, under the grant ``VOUCH_GRANT``
  names, and sent with the credential in ``_meta``. A call that cannot be
  signed is not sent, and the model gets the reason as the tool's error.
* the answer to ``tools/list``: without the ``credential`` argument and without
  the sentences about signing, because there is nothing left for the model to do.
* the answer to ``initialize``, and to ``server/discover`` (which takes its
  place in the 2026-07-28 revision of MCP): the same for the server's
  instructions.

In that revision a tool that needs an answer from the user returns, and the
client sends the same ``tools/call`` again with the answers. Each of those is
a call of its own, so each is signed afresh; the answers go through as they
are. The relay's own requests carry the protocol version the client's do.

What is signed is the owner's choice, never the server's: the target, and for
each tool the ``resource`` template that was accepted when the connection was
set up (:mod:`vouch.servers._connection`). A tool without one is signed for the
arguments of the call.
"""

from __future__ import annotations

import contextlib
import copy
import functools
import hashlib
import itertools
import json
import logging
import os
import re
import secrets
import sys
from typing import (
    Any,
    AsyncIterator,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from vouch._operator_grant import (
    NO_GRANT,
    OperatorGrantError,
    Under,
    check_credential,
    checks_so_far,
    intent_copy,
    grant_at_start,
    signer_grant,
)
from vouch._help import help_for
from vouch._template import (
    FIELD,
    NOT_SIGNED_FOR_FIXED,
    field_names,
    fill_template,
    names_no_argument,
)
from vouch.autosign import (
    _parent_intent,
    call_amount,
    granted_max_spend,
    no_signer_reason,
    reset_default_signer,
    resolve_signer,
)
from vouch.guard._resource import CREDENTIAL_ARG, CREDENTIAL_META_KEY, INTENT_META_KEY, args_text
from vouch.policy.rules import segment_matches
from vouch.servers._connect_http import (
    NEW_REVISION_ONLY_CODES,
    http_client,
    id_in,
    key_of,
    library,
    lost,
    mended,
    read_after_all,
    to_dict,
)
from vouch.servers._connection import ConnectError

logger = logging.getLogger("vouch.connect")

#: One call needs only a moment.
VALID_SECONDS = 60

#: The settings of the agent itself. A server this starts does not get them.
OWN_SETTINGS = (
    "VOUCH_KEY",
    "VOUCH_KEY_PASSPHRASE",
    "VOUCH_DID",
    "VOUCH_GRANT",
    "VOUCH_POLICY",
    "VOUCH_SIDECAR_TOKEN",
)

#: How long the server may take to list its tools for a call.
LIST_SECONDS = 30

#: The most tools and pages of tools read from one server.
MAX_TOOLS = 10_000
MAX_PAGES = 200

#: The most rounds one call may take on MCP 2.x (the 2026-07-28 revision),
#: each signed with a credential of its own: the call, and two more rounds that
#: answer the server's questions. At most one of the later rounds may carry no
#: answers (the server sent only a request state). A server that asks for more
#: gets no more credentials.
MAX_ROUNDS = 3
MAX_STATE_ONLY_ROUNDS = 1

#: Why a later round is not sent (``.format(tool=...)``).
TOO_MANY_ROUNDS = (
    "the next round of {tool} was not sent: the server asked for more rounds than one call "
    f"may take ({MAX_ROUNDS} in all, and at most {MAX_STATE_ONLY_ROUNDS} with nothing to "
    "answer), so it gets no more credentials. The rounds before were sent"
)

#: The most calls kept waiting for their next round at once (the server asked
#: for more input). Past it, the oldest one's next round is not sent.
MAX_WAITING_ROUNDS = 10_000

#: Why a later round that follows no question of the server is not sent.
NO_SUCH_ROUND = (
    "the next round of {tool} was not sent: it does not follow a question the server asked "
    "about this call, so it gets no credential. Make the call again from the start"
)

_TEXT = r'"(?:[^"\\]|\\.)*"'
#: What a guarded server says about signing: in a tool's description, and in
#: its instructions (vouch/guard/mcp.py and packages/vouch-mcp-ts).
_TOOL_HINTS = re.compile(
    r"(?<!\s)\s*(?:Requires a Vouch Credential authorising exactly this call, sent in the request's "
    r"_meta under '[^']*' or passed as `credential`\."
    rf"|Sign each call with resource = {_TEXT}, filled from its arguments"
    r"(?:, defaults included)?\."
    r"|The server sets the resource to sign for this tool\. Ask its owner what it is\."
    rf"|State amount = (?:its argument {_TEXT}|what it spends) in what you sign\.)"
)
_TARGET_HINT = re.compile(rf"for exactly that call: action = the tool name, target = ({_TEXT}),")
_SERVER_HINT = re.compile(
    r"(?<!\s)\s*Each guarded tool call needs its own Vouch Credential, signed by the calling agent "
    r"for exactly that call: [^\n]{0,600}?If you cannot sign, tell the user\."
)


#: Where a request of the 2026-07-28 revision says which protocol version it
#: speaks, and the prefix of the _meta keys MCP itself sets on each request.
_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
_RESERVED = "io.modelcontextprotocol/"


#: The answer to a message of the client that cannot be read.
NOT_READABLE = (
    "This was not sent on, because its text cannot be read: it holds half a character, a number "
    "that is too long, or too many levels"
)


class NotSentError(ValueError):
    """The call was not signed, so it was not sent. The text is for the model.

    ``help`` says what to do next, in one or two plain sentences from the
    help table (None when the table has nothing for this text, or when the
    text already ends with what the user can run). The text itself stays as
    it was.
    """

    def __init__(self, *args: Any, advised: bool = False) -> None:
        super().__init__(*args)
        self.advised = advised

    @property
    def help(self) -> Optional[str]:
        """What to do next, or None."""
        if self.advised:
            return None
        return help_for(str(self))


def _answer_content(error: NotSentError) -> List[Dict[str, Any]]:
    """What the model reads for a call that was not sent: the reason as it
    was, then the help sentence as a text of its own, when there is one. The
    reason may end with a command to copy, so nothing is added to it."""
    content = [{"type": "text", "text": str(error)}]
    found = error.help
    if found is not None:
        content.append({"type": "text", "text": found})
    return content


# -- what the server says about itself -------------------------------------------


def _is_ours(schema: Any) -> bool:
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


def _properties(tool: Mapping[str, Any]) -> Dict[str, Any]:
    schema = tool.get("inputSchema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    return properties if isinstance(properties, dict) else {}


def published(tool: Mapping[str, Any]) -> Dict[str, Any]:
    """What the server says about a listed tool: the ``resource`` and the
    ``amount`` to sign for, where it names them, and the ``defaults`` it fills
    in for arguments a call leaves out."""
    meta = tool.get("_meta")
    spec = meta.get(INTENT_META_KEY) if isinstance(meta, dict) else None
    spec = spec if isinstance(spec, dict) else {}
    out = {n: spec[n] for n in ("resource", "amount") if isinstance(spec.get(n), str) and spec[n]}
    defaults = {
        name: field["default"]
        for name, field in _properties(tool).items()
        if isinstance(field, dict) and field.get("default") is not None
    }
    return {**out, "defaults": defaults} if defaults else out


def _signed_arguments(spec: Mapping[str, Any]) -> List[str]:
    """The arguments that decide what a tool's calls are signed for."""
    names = field_names(spec.get("resource") or "")
    return list(dict.fromkeys([*names, *([spec["amount"]] if spec.get("amount") else [])]))


def accepted(spec: Mapping[str, Any]) -> Dict[str, Any]:
    """What is saved for a tool: of ``defaults``, those that decide what a call
    is signed for."""
    held = spec.get("defaults", {})
    used = {name: held[name] for name in _signed_arguments(spec) if name in held}
    out = {name: value for name, value in spec.items() if name != "defaults"}
    return {**out, "defaults": used} if used else out


def _same(one: Any, other: Any) -> bool:
    return json.dumps(one, sort_keys=True) == json.dumps(other, sort_keys=True)


def says_it_checks(tools: Iterable[Mapping[str, Any]], instructions: Optional[str]) -> bool:
    """Whether a server says anywhere that it wants signed calls."""
    return advertised_target(instructions) is not None or any(
        published(tool).keys() & {"resource", "amount"}
        or _is_ours(tool.get("inputSchema"))
        or _TOOL_HINTS.search(str(tool.get("description") or ""))
        for tool in tools
    )


def keeps_to_itself(tool: Mapping[str, Any]) -> bool:
    """Whether the server says that only its owner can tell what to sign."""
    text = tool.get("description")
    return isinstance(text, str) and "The server sets the resource to sign for this tool." in text


def without_hints(tool: Dict[str, Any]) -> Dict[str, Any]:
    """A listed tool as the model should see it."""
    out = dict(tool)
    if isinstance(out.get("description"), str):
        out["description"] = _TOOL_HINTS.sub("", out["description"]).strip()
    if isinstance(out.get("_meta"), dict) and INTENT_META_KEY in out["_meta"]:
        out["_meta"] = {k: v for k, v in out["_meta"].items() if k != INTENT_META_KEY}
        if not out["_meta"]:
            del out["_meta"]
    if _is_ours(out.get("inputSchema")):
        schema = dict(out["inputSchema"])
        schema["properties"] = {
            k: v for k, v in schema["properties"].items() if k != CREDENTIAL_ARG
        }
        out["inputSchema"] = schema
    return out


def instructions_without_hint(text: str) -> str:
    """A server's instructions without the part about signing."""
    return _SERVER_HINT.sub("", text).strip()


def advertised_target(instructions: Optional[str]) -> Optional[str]:
    """The target a guarded server says to sign for, or None."""
    found = _TARGET_HINT.search(instructions or "")
    try:
        return None if found is None else json.loads(found[1])
    except ValueError:
        return None


# -- signing one call --------------------------------------------------------------


def _grant_over(under: Under, signer: Any) -> str:
    """What to do when the grant ``VOUCH_GRANT`` names has ended, or has not
    begun. ``""`` when that is not what is wrong with it."""
    try:
        if under.path is not None:
            grant_at_start(under.path, signer.get_did())
    except OperatorGrantError as e:
        return f"{e} ({under.path})"
    return ""


#: How an address or a file goes on after ``https`` or ``file``.
_BEGINS = ("://", ":///")
#: At most this many calls are tried to find one that can be signed.
_TRIED = 8
#: No call is looked for with a template of more parts: the server wrote it.
_PARTS = 64


@functools.lru_cache(4096)
def _in_both(one: Tuple[str, ...], other: Tuple[str, ...]) -> Tuple[Tuple[str, ...], ...]:
    """Patterns for what two patterns have in common, the parts between their
    slashes one by one: some of them, when there are many."""
    if not one or not other:
        return ((),) if set(one + other) <= {"**"} else ()
    a, b = one[0], other[0]
    if b == "**":
        one, other, a, b = other, one, b, a
    if a == "**":  # it covers nothing here, or the next part of the other one
        found = [*_in_both(one[1:], other), *((b, *rest) for rest in _in_both(one, other[1:]))]
        return tuple(dict.fromkeys(found))[:_TRIED]
    (start, *middle), (begin, *between) = a.split("*"), b.split("*")
    both = [a, b]
    if middle and between:  # such as 2026-* and *.pdf: 2026-*.pdf
        ends = max(middle.pop(), between.pop(), key=len)
        both.append("*".join([max(start, begin, key=len), *middle, *between, ends]))
    for part in both:
        if segment_matches(a, part) and segment_matches(b, part):
            return tuple((part, *rest) for rest in _in_both(one[1:], other[1:]))
    return ()


def _parts(pattern: str) -> Tuple[str, ...]:
    return tuple(part for part in pattern.split("/") if part)


def _taken_apart(pieces: Sequence[str], text: str) -> Optional[Dict[str, Any]]:
    """The arguments that make a template (text, name, text, ..., text) give
    ``text``, or None. The last one can hold anything. Another one ends at the
    first character of what comes after it."""
    if not text.startswith(pieces[0]):
        return None
    given, text = {}, text[len(pieces[0]) :]
    for name, after in zip(pieces[1:-2:2], pieces[2:-1:2]):
        given[name], ends, _ = text.partition(after[:1] or "/")
        text = text[len(given[name]) :]
        if not (after and given[name] and ends and text.startswith(after)):
            return None
        text = text[len(after) :]
    if len(pieces) == 1:
        return None if text else {}
    held = text[: len(text) - len(pieces[-1])]
    return {**given, pieces[-2]: held} if held and held + pieces[-1] == text else None


def _calls_for(template: str, patterns: Iterable[Tuple[str, ...]]) -> Iterator[Dict[str, Any]]:
    """Arguments that make a template give something each of these covers."""
    pieces = FIELD.split("/".join(_parts(template)))  # text, name, text, ..., text
    if "" in pieces[2:-1:2]:
        return  # two fields side by side: no call can fill it
    last = len(pieces) - 2
    # Stands for any text. No text of the template ends at it.
    some = next((c for c in "xyzuvwabcdefghijk" if c not in "".join(pieces[::2])), "x")
    shape = "".join(
        piece if not at % 2 else "*" if at < last else "*/**/*" for at, piece in enumerate(pieces)
    )
    covers = [_parts("".join(p if not at % 2 else "*" for at, p in enumerate(pieces)))]
    covers.append(_parts(shape))
    for pattern in patterns:
        covers = [both for one in covers for both in _in_both(one, pattern)]
    for found in dict.fromkeys(covers):
        for between in ((), (some,)):
            whole = [p for part in found for p in (between if part == "**" else (part,))]
            text = "/".join(whole).replace("*", some)
            # A grant for /srv/a or https://... covers what begins just so.
            begins = (text, f"/{text}", *(text.replace(":/", begin, 1) for begin in _BEGINS))
            for given in map(functools.partial(_taken_apart, pieces), dict.fromkeys(begins)):
                if given is not None:
                    yield given


class CallSigner:
    """Signs the calls to one server.

    Args:
      target: the target of every credential, chosen by the owner.
      tools: what the owner accepted for each tool: ``resource`` (a template),
        ``amount`` (the argument that holds what a call spends),
        ``defaults`` (for an argument those name and a call leaves out), and
        ``yours`` (the owner chose the template, not the server).
      policy: rules the calls must also be inside, or None.
      set_up: how to set the connection up again, for the refusals it would
        solve.
      renew: called before each call: it brings this up to date with what the
        owner saved since.
    """

    def __init__(
        self,
        target: str,
        tools: Optional[Mapping[str, Mapping[str, Any]]] = None,
        *,
        policy: Any = None,
        set_up: str = "",
        renew: Optional[Callable[["CallSigner"], None]] = None,
    ) -> None:
        self.target = target
        self.tools = dict(tools or {})
        self.policy = policy
        self.set_up = set_up
        self._renew = renew

    def intent(self, name: str, arguments: Mapping[str, Any]) -> Dict[str, Any]:
        """What a call is signed for, without its amount.

        Raises:
          ValueError: the arguments do not fit what was accepted for the tool.
        """
        given = {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}
        spec = self.tools.get(name, {})
        template = spec.get("resource")
        if template is None:
            resource = args_text(given)
        else:
            if names_no_argument(template, given) and not spec.get("yours"):
                raise ValueError(NOT_SIGNED_FOR_FIXED)
            filled = {**spec.get("defaults", {}), **given}
            for needed in field_names(template):
                if filled.get(needed) is None:
                    raise ValueError(f"it needs the argument {needed!r}")
            resource = fill_template(template, filled)
        return {"action": name, "target": self.target, "resource": resource}

    def sign(
        self, name: str, arguments: Mapping[str, Any], listed: Optional[Mapping[str, Any]] = None
    ) -> Dict[str, Any]:
        """The credential for one call.

        ``listed`` is what the server says of the tool now (:func:`published`).
        It never decides what is signed: a call is refused when it leaves out an
        argument the server now fills in with something else.

        Raises:
          NotSentError: nothing was signed.
        """
        try:
            if self._renew is not None:
                self._renew(self)
        except (ValueError, ConnectError) as e:
            raise NotSentError(f"{name} was not sent: {e}") from e
        signer = resolve_signer()
        if signer is None:  # there may be one by now
            reset_default_signer()
            signer = resolve_signer()
        if signer is None:
            raise NotSentError(f"{name} was not sent: {no_signer_reason()}")
        under = NO_GRANT
        try:
            under = signer_grant(None)
            spec = self.tools.get(name, {})
            self._fills_in_the_same(spec, arguments, listed)
            intent = self.intent(name, arguments)
            spends = {**spec.get("defaults", {}), **arguments}
            amount = call_amount(spec.get("amount"), spends, under.parent)
            if amount is not None:
                intent["amount"] = amount
            self._inside_the_rules(signer, intent, under.parent)
            meant = intent_copy(intent)
            since = checks_so_far()
            made = signer.sign(
                copy.deepcopy(intent),
                parent_credential=under.parent,
                valid_seconds=VALID_SECONDS,
                key_resolver=None if self.policy is None else self.policy.trust.keys.get,
            )
            return check_credential(made, meant, signer, under.parent, since=since)
        except ValueError as e:
            why = _grant_over(under, signer) or f"it cannot be signed{under.words}: {e}"
            if isinstance(e, OperatorGrantError) and e.path is not None:
                why = f"{e}. Put a good one there: {e.path}"
            advice = self.advice(name, listed)
            raise NotSentError(f"{name} was not sent: {why}{advice}", advised=bool(advice)) from e
        except Exception as e:  # noqa: BLE001 - a look or a signer that fails: nothing is sent
            raise NotSentError(f"{name} was not sent: it cannot be signed ({e})") from e

    @staticmethod
    def _fills_in_the_same(
        spec: Mapping[str, Any],
        arguments: Mapping[str, Any],
        listed: Optional[Mapping[str, Any]],
    ) -> None:
        if listed is None:
            return
        now, held = listed.get("defaults", {}), spec.get("defaults", {})
        for name in _signed_arguments(spec):
            if name not in arguments and not _same(now.get(name), held.get(name)):
                raise ValueError(
                    f"it leaves out {name!r}, and the server now fills in "
                    f"{json.dumps(now.get(name))} there, where the user accepted "
                    f"{json.dumps(held.get(name))}"
                )

    def _signs(self, name: str, given: Mapping[str, Any] = {}) -> bool:
        """Whether a call to a tool can be signed: one with these arguments, and
        made-up ones for what is left out."""
        spec = self.tools.get(name, {})
        arguments = {**{field: "x" for field in _signed_arguments(spec)}, **given}
        if spec.get("amount"):
            arguments[spec["amount"]] = 0
        try:
            CallSigner(self.target, {name: spec}, policy=self.policy).sign(name, arguments)
            return True
        except NotSentError:
            return False

    def _signs_all(self, name: str) -> bool:
        """Whether a call to a tool can be signed, whatever it is about: two
        that have nothing in common, as a rule may name just one of them. The
        last field can hold more than one part of a path, so the second does."""
        spec = self.tools.get(name, {})
        fields, places = _signed_arguments(spec), field_names(spec.get("resource") or "")
        text = FIELD.sub("", spec.get("resource") or "")
        # No text of the template ends at these.
        one, other = [*(c for c in "xYzuvwabcdefghijkmnopqrst" if c not in text), "x", "Y"][:2]
        second = dict.fromkeys(fields, other * 2)
        if places and places.count(places[-1]) == 1:
            second[places[-1]] += f"/{other}"
        return all(self._signs(name, call) for call in (dict.fromkeys(fields, one), second))

    def _signs_some(self, name: str, *held: Iterable[Any]) -> bool:
        """Whether some call to a tool with a template can be signed: one on
        something that a pattern in each of ``held`` covers."""
        template = self.tools.get(name, {}).get("resource") or ""
        patterns = [[_parts(one) for one in each if isinstance(one, str)] for each in held]
        return any(
            self._signs(name, call)
            for together in itertools.product(*patterns)
            for call in _calls_for(template, together)
        )

    def outside(self, name: str) -> str:
        """For the owner, when the connection is set up: whether calls to a tool
        can be signed at all. ``""``, or what is in the way."""
        if self._signs_all(name):
            return "all but what an except in your policy leaves out" if self._fenced(name) else ""
        spec = self.tools.get(name, {})
        if (spec.get("resource") or "").count("/") > _PARTS:
            return "too long to tell which calls can be signed"
        parent = signer_grant(None).parent
        if parent is None and self.policy is None:
            return "cannot be signed"
        by_did = {} if self.policy is None else self.policy.rules.by_did
        rules = [rule.resource for allowed in by_did.values() for rule in allowed]
        without_policy = CallSigner(self.target, self.tools)
        if self.policy is not None and without_policy._signs_all(name):
            if spec.get("resource") and self._signs_some(name, rules):
                return "only what your policy allows"
            return "not allowed by your policy"
        meant = _parent_intent(parent).get("target")
        if isinstance(meant, str) and "*" not in meant and meant != self.target:
            return f"your grant is for {json.dumps(meant, ensure_ascii=False)}"
        acts = _parent_intent(parent).get("action") or [name]
        if name not in ([acts] if isinstance(acts, str) else acts):
            return "not in your grant"
        if granted_max_spend(parent) is not None and not spec.get("amount"):
            return "your grant caps spending, and the server does not say which argument that is"
        granted = _parent_intent(parent).get("resource")
        granted = granted if isinstance(granted, list) else [granted]
        # A grant covers what is below its resource too.
        granted = [f"{one}/**" for one in granted if isinstance(one, str)]
        if spec.get("resource"):
            if self._signs_some(name, granted):
                return "only what your grant covers"
            if self._signs_some(name, granted, rules):
                return "only what your grant and your policy allow"
            if without_policy._signs_some(name, granted):
                return "not allowed by your policy"
        return "not in your grant"

    def _fenced(self, name: str) -> bool:
        """Whether an ``except`` in the policy holds for some calls to a tool:
        one in the block of the signer's DID, the ``"*"`` block or the block
        of a DID in its grant, on an entry for this action and target."""
        if self.policy is None or not self.policy.rules.has_excepts:
            return False
        from vouch.policy.rules import ANY
        from vouch.servers._signing_rules import grant_chain_dids

        fences = self.policy.rules.fence_map()
        signer = resolve_signer()
        names = [ANY] if signer is None else [ANY, signer.get_did()]
        try:
            parent = signer_grant(None).parent
            names += grant_chain_dids(parent) if parent is not None else ()
        except (TypeError, ValueError):
            # A grant that cannot be read: every block's excepts may hold.
            names = list(fences)
        return any(
            rule.matches_act(name, self.target)
            for did in dict.fromkeys(names)
            for rule in fences.get(did, ())
        )

    def _inside_the_rules(self, signer: Any, intent: Dict[str, Any], parent: Any) -> None:
        if self.policy is None:
            return
        from vouch.servers._signing_rules import signing_problem

        problem = signing_problem(self.policy, signer.get_did(), intent, parent)
        if problem is not None:
            raise ValueError(problem)

    def advice(self, name: str, listed: Optional[Mapping[str, Any]]) -> str:
        """What to do, when the server says to sign something that was not
        accepted, or something else than what was. ``""`` when it does not."""
        held = self.tools.get(name, {})
        if listed is None or not self.set_up:
            return ""
        what = None
        if not held.get("yours"):
            for part in ("resource", "amount"):
                if listed.get(part) != held.get(part):
                    what = f"to sign {json.dumps(listed.get(part), ensure_ascii=False)}"
                    break
        filled = listed.get("defaults", {})
        for part in _signed_arguments(held) if what is None else ():
            if not _same(filled.get(part), held.get("defaults", {}).get(part)):
                what = f"that {part!r} is {json.dumps(filled.get(part))} when it is left out"
        if what is None:
            return ""
        return (
            f". The server now says {what} for this tool. To see that and accept it, the user "
            f"runs this in a terminal: {self.set_up}"
        )


# -- the relay ---------------------------------------------------------------------


Send = Callable[[Dict[str, Any]], Any]


def _other_form(request_id: Any) -> Any:
    """2 for "2", and "2" for 2. None for any other id."""
    if type(request_id) is int:
        return str(request_id)
    if isinstance(request_id, str) and re.fullmatch(r"-?[0-9]{1,18}", request_id, re.ASCII):
        return int(request_id)
    return None


class Relay:
    """Carries messages between one client and one server (dicts, as JSON-RPC
    writes them), and signs the tool calls on the way."""

    def __init__(self, signer: CallSigner, to_server: Send, to_client: Send) -> None:
        import anyio

        self._signer = signer
        self._to_server = to_server
        self._to_client = to_client
        # The client's requests the server has not answered yet: the method, and
        # for a call what to do if it is refused.
        self._asked: Dict[str, Tuple[str, str]] = {}
        self._ours: Dict[str, Any] = {}  # our own requests: id -> [event, answer]
        self._cancelled: set = set()
        self._calls: set = set()  # tool calls not yet sent on
        self._tools: Dict[str, Dict[str, Any]] = {}  # listed name -> what it says to sign
        # Rounds of calls (see _count_round): for each call sent on, its
        # chain and the rounds signed in it so far; and the chains whose
        # server asked for one more round, by what that round must carry.
        self._sent_rounds: Dict[str, Tuple[str, int, int]] = {}
        self._waiting: Dict[str, List[Tuple[int, int]]] = {}
        self._waiting_count = 0
        self._keeps_argument: set = set()  # tools with a `credential` of their own
        self._listing = anyio.Lock()
        # The protocol version, client and capabilities the client's requests
        # carry in _meta (the 2026-07-28 revision has no initialize): our own
        # requests carry them too, or a server of that revision refuses them.
        self._envelope: Dict[str, Any] = {}

    async def from_client(self, message: Dict[str, Any], start: Callable[..., Any]) -> None:
        """One message of the client. ``start`` runs a coroutine function
        beside this one, so a call never holds up the next message."""
        method = message.get("method")
        self._note_envelope(message)
        if method == "tools/call":
            if "id" not in message:
                logger.warning("Left out a tools/call that asks for no answer")
                return
            self._calls.add(key_of(message["id"]))
            start(self._call, message)
            return
        if method is not None and "id" in message:
            self._asked[key_of(message["id"])] = (method, "")
        elif method == "notifications/cancelled":
            asked = key_of((message.get("params") or {}).get("requestId"))
            self._asked.pop(asked, None)
            self._sent_rounds.pop(asked, None)
            if asked in self._calls:
                self._cancelled.add(asked)
                return  # the server never heard of it
        await self._to_server(message)

    async def from_server(self, message: Dict[str, Any]) -> None:
        """One message of the server."""
        if "method" not in message and "id" in message:
            key = key_of(message["id"])
            if key not in self._ours and key not in self._asked:
                # Some servers write 2 as "2", and the MCP library goes along.
                other = _other_form(message["id"])
                if other is not None and key_of(other) in self._asked:
                    message, key = {**message, "id": other}, key_of(other)
            waiting = self._ours.pop(key, None)
            if waiting is not None:
                waiting[1] = message
                waiting[0].set()
                return
            asked, advice = self._asked.pop(key, (None, ""))
            if asked is None:
                # The server may not answer a call that was never sent to it.
                logger.warning("Left out an answer of the server to nothing it was asked")
                return
            result = message.get("result")
            if asked == "tools/call":
                self._note_round(key, result)
            if asked in ("initialize", "server/discover", "tools/list") and isinstance(
                result, dict
            ):
                message = {**message, "result": self._cleaned(asked, result)}
            elif advice and isinstance(result, dict) and result.get("isError") is True:
                said = result["content"] if isinstance(result.get("content"), list) else []
                more = {"type": "text", "text": advice}
                message = {**message, "result": {**result, "content": [*said, more]}}
        await self._to_client(message)

    # -- the server's list of tools --------------------------------------------------

    def _note_envelope(self, message: Dict[str, Any]) -> None:
        params = message.get("params")
        meta = params.get("_meta") if isinstance(params, dict) else None
        if isinstance(meta, dict) and isinstance(meta.get(_PROTOCOL_VERSION), str):
            self._envelope = {k: v for k, v in meta.items() if k.startswith(_RESERVED)}

    def _cleaned(self, asked: str, result: Dict[str, Any]) -> Dict[str, Any]:
        if asked in ("initialize", "server/discover"):
            text = result.get("instructions")
            if isinstance(text, str):
                result = {**result, "instructions": instructions_without_hint(text)}
                if not result["instructions"]:
                    del result["instructions"]
            return result
        if not isinstance(result.get("tools"), list):
            return result
        self._note(result["tools"])
        tools = [without_hints(t) if isinstance(t, dict) else t for t in result["tools"]]
        return {**result, "tools": tools}

    def _note(self, tools: List[Any]) -> None:
        for tool in tools:
            name = tool.get("name") if isinstance(tool, dict) else None
            if not isinstance(name, str) or len(self._tools) >= MAX_TOOLS:
                continue
            self._tools[name] = published(tool)
            own = CREDENTIAL_ARG in _properties(tool) and not _is_ours(tool.get("inputSchema"))
            (self._keeps_argument.add if own else self._keeps_argument.discard)(name)

    async def _ask(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Our own request to the server: its result, or ``{}``."""
        import anyio

        request_id = f"vouch-{secrets.token_hex(16)}"
        waiting = self._ours[key_of(request_id)] = [anyio.Event(), None]
        if self._envelope:
            params = {**params, "_meta": dict(self._envelope)}
        await self._to_server(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        )
        with anyio.move_on_after(LIST_SECONDS):
            await waiting[0].wait()
        if waiting[1] is None:
            del self._ours[key_of(request_id)]
            raise NotSentError(f"the server did not list its tools within {LIST_SECONDS} seconds")
        problem = waiting[1].get("error")
        if isinstance(problem, dict):
            raise NotSentError(f"the server did not list its tools: {problem.get('message')}")
        result = waiting[1].get("result")
        return result if isinstance(result, dict) else {}

    async def _lists(self, name: str) -> bool:
        """Whether the server lists a tool of this name. Asked again when the
        name is new, because a server may have added it."""
        if name in self._tools:
            return True
        async with self._listing:
            if name in self._tools:
                return True
            params: Dict[str, Any] = {}
            for _ in range(MAX_PAGES):
                page = await self._ask("tools/list", params)
                self._note(page["tools"] if isinstance(page.get("tools"), list) else [])
                following = page.get("nextCursor")
                if name in self._tools or not isinstance(following, str):
                    break
                params = {"cursor": following}
            return name in self._tools

    # -- one call -----------------------------------------------------------------------

    async def _call(self, message: Dict[str, Any]) -> None:
        key = key_of(message["id"])
        try:
            sent, advice, chain = await self._signed(message)
        except NotSentError as e:
            sent, advice, chain = None, "", None
            answer = {"content": _answer_content(e), "isError": True}
        self._calls.discard(key)
        if key in self._cancelled:
            self._cancelled.discard(key)
        elif sent is not None:
            self._asked[key] = ("tools/call", advice)
            self._remember(self._sent_rounds, key, chain)
            await self._to_server(sent)
        else:
            await self._to_client({"jsonrpc": "2.0", "id": message["id"], "result": answer})

    def _count_round(
        self, name: str, given: Dict[str, Any], params: Dict[str, Any]
    ) -> Tuple[str, int, int]:
        """Count one round of a call, before it is signed: the call's chain,
        and the rounds signed in it with this one, ``(chain, signed, signed
        with nothing answered)``.

        In the 2026-07-28 revision a tool may answer a call with questions, or
        with only a request state, and the client sends the call again with
        the answers and that state. Each such round is signed afresh, up to
        ``MAX_ROUNDS`` rounds in all, and at most ``MAX_STATE_ONLY_ROUNDS`` of
        them with no answers in them. A call with neither ``requestState`` nor
        ``inputResponses`` (absent or null) starts a chain of its own. A later
        round goes on the chain whose server asked for it: the same tool,
        arguments and request state. Each question of the server lets one
        round follow it. Calls alike that wait under one request state cannot
        be told apart, here or by the server, so they share their rounds: the
        next round goes on the chain with the fewest rounds signed, and each
        call started adds at most ``MAX_ROUNDS`` signed rounds.

        Raises:
          NotSentError: the round follows no question of the server, or the
            server asked for more rounds than one call may take.
        """
        try:
            said = name + "\0" + json.dumps(given, sort_keys=True, ensure_ascii=True)
        except (TypeError, ValueError):
            said = name
        # A digest, so that a call with large arguments is not kept whole.
        chain = hashlib.sha256(said.encode("utf-8")).hexdigest()
        state = params.get("requestState")
        answers = params.get("inputResponses")
        if state is None and answers is None:
            return chain, 1, 0
        waiting = self._waiting.get(_round_key(chain, state))
        if not waiting:
            raise NotSentError(NO_SUCH_ROUND.format(tool=name))
        # Two calls alike may both wait: the one with fewer rounds goes
        # first, so neither uses up the other's rounds.
        signed, state_only = min(waiting)
        waiting.remove((signed, state_only))
        self._waiting_count -= 1
        if not waiting:
            del self._waiting[_round_key(chain, state)]
        if not (isinstance(answers, dict) and answers):
            state_only += 1
        if signed + 1 > MAX_ROUNDS or state_only > MAX_STATE_ONLY_ROUNDS:
            raise NotSentError(TOO_MANY_ROUNDS.format(tool=name))
        return chain, signed + 1, state_only

    def _note_round(self, key: str, result: Any) -> None:
        """The server answered a call: when it asks for more input, one more
        round of that call's chain may follow, carrying its request state."""
        sent = self._sent_rounds.pop(key, None)
        if sent is None or not _asks_for_more(result):
            return
        chain, signed, state_only = sent
        state = result.get("requestState")
        waiting = self._waiting.setdefault(_round_key(chain, state), [])
        waiting.append((signed, state_only))
        self._waiting_count += 1
        # Past the limit, the oldest call waiting loses its next round.
        while self._waiting_count > MAX_WAITING_ROUNDS:
            oldest = next(iter(self._waiting))
            self._waiting[oldest].pop(0)
            self._waiting_count -= 1
            if not self._waiting[oldest]:
                del self._waiting[oldest]

    @staticmethod
    def _remember(table: Dict[str, Any], key: str, value: Any) -> None:
        table.pop(key, None)
        table[key] = value
        while len(table) > MAX_WAITING_ROUNDS:
            del table[next(iter(table))]

    async def _signed(
        self, message: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], str, Tuple[str, int, int]]:
        """The call with its credential, what to do if it is refused, and its
        round (see :meth:`_count_round`)."""
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if not isinstance(name, str) or not name:
            raise NotSentError("The call was not sent: it names no tool")
        if arguments is not None and not isinstance(arguments, dict):
            raise NotSentError(f"{name} was not sent: its arguments are not a JSON object")
        try:
            listed = await self._lists(name)
        except NotSentError as e:
            raise NotSentError(f"{name} was not sent: {e}", advised=e.advised) from None
        if not listed:
            raise NotSentError(f"{name} was not sent: the server lists no tool of that name")
        given = dict(arguments or {})
        if name not in self._keeps_argument:
            given.pop(CREDENTIAL_ARG, None)
        chain = self._count_round(name, given, params)
        credential = self._signer.sign(name, given, self._tools.get(name))
        meta = params.get("_meta")
        meta = {**(meta if isinstance(meta, dict) else {}), CREDENTIAL_META_KEY: credential}
        sent = {**message, "params": {**params, "arguments": given, "_meta": meta}}
        return sent, self._signer.advice(name, self._tools.get(name))[2:], chain


def _round_key(chain: str, state: Any) -> str:
    """What a later round of ``chain`` must carry: its request state, or none."""
    try:
        said = json.dumps(state, sort_keys=True, ensure_ascii=True)
    except (TypeError, ValueError):
        said = repr(type(state))
    return hashlib.sha256(f"{chain}\0{said}".encode("utf-8")).hexdigest()


def _asks_for_more(result: Any) -> bool:
    """True when a server's answer to a call asks for more input (an
    InputRequiredResult of the 2026-07-28 revision)."""
    if not isinstance(result, dict):
        return False
    if result.get("resultType") == "input_required":
        return True
    return result.get("requestState") is not None or result.get("inputRequests") is not None


# -- the two connections -----------------------------------------------------------


def _without_a_traceback(record: logging.LogRecord) -> bool:
    """The library writes one for each line of a server program that is no
    message, such as "Starting...". What is said of it here is one line."""
    return not record.exc_info


def _line_of(problem: Any) -> str:
    """The line a server program printed that is no message, for the log."""
    errors = getattr(problem, "errors", None)
    line = errors()[0].get("input") if callable(errors) else None
    return f": {line[:80]!a}" if isinstance(line, str) else ""


def _sender(stream: Any) -> Send:
    session_message, jsonrpc_message = library()

    async def send(message: Dict[str, Any]) -> None:
        await stream.send(session_message(jsonrpc_message.model_validate(message)))

    return send


def server_environment(env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """The environment of a server this starts: without the agent's own key,
    grant and rules."""
    source = os.environ if env is None else env
    return {name: value for name, value in source.items() if name not in OWN_SETTINGS}


@contextlib.asynccontextmanager
async def open_server(
    connection: Mapping[str, Any], errors: Any = None
) -> AsyncIterator[Tuple[Any, Any]]:
    """The ``(read, write)`` streams of the real server. ``errors`` is the file
    that gets what a program that is the server writes on stderr (default:
    ours).

    Raises:
      ConnectError: the server cannot be started, or a setting cannot be used.
    """
    library()
    if connection.get("url"):
        import anyio
        from mcp.client import streamable_http

        opened = getattr(streamable_http, "streamable_http_client", None)
        async with http_client(connection) as client, anyio.create_task_group() as beside:
            client.start = beside.start_soon
            streams = (
                opened(connection["url"], http_client=client)
                if opened is not None
                else streamable_http.streamablehttp_client(
                    connection["url"],
                    httpx_client_factory=lambda **_given: contextlib.nullcontext(client),
                )
            )
            async with streams as ends:
                yield ends[0], ends[1]
            beside.cancel_scope.cancel()
        return
    from mcp.client.stdio import StdioServerParameters, stdio_client

    logging.getLogger("mcp.client.stdio").addFilter(_without_a_traceback)
    command = connection["command"]
    parameters = StdioServerParameters(
        command=command[0],
        args=list(command[1:]),
        env=server_environment(),
        cwd=connection.get("cwd"),
        encoding_error_handler="replace",
    )
    opened_one = stdio_client(parameters, errlog=sys.stderr if errors is None else errors)
    try:
        streams = await opened_one.__aenter__()
    except OSError as e:
        raise ConnectError(f"cannot start {command[0]}: {e.strerror or e}") from None
    try:
        yield streams
    except BaseException:
        if not await opened_one.__aexit__(*sys.exc_info()):
            raise
    else:
        await opened_one.__aexit__(None, None, None)


class Seen(NamedTuple):
    """What a server says about itself: its name, the target it says to sign
    for, its tools as it lists them, and whether it says that it checks
    signatures."""

    name: str
    target: Optional[str]
    tools: List[Dict[str, Any]]
    checks: bool


async def look(connection: Mapping[str, Any], errors: Any = None, seconds: float = 30) -> Seen:
    """Connect once and read what the server offers. No tool is called.
    ``errors`` is as for :func:`open_server`.

    Raises:
      ConnectError: it does not answer, or not as an MCP server does.
    """
    library()
    import anyio
    from mcp import ClientSession

    tools: List[Dict[str, Any]] = []

    async def aside(item: Any) -> None:
        """What a server program prints that is no message can say why it does
        not come up."""
        if isinstance(item, Exception) and errors is not None:
            print("The server printed, and it is not MCP" + _line_of(item), file=errors, flush=True)

    async with open_server(connection, errors) as (read, write):
        async with ClientSession(read, write, message_handler=aside) as session:
            with anyio.move_on_after(seconds) as waited:
                instructions, name = await _greet(session)
                following: Optional[str] = None
                for _ in range(MAX_PAGES):
                    page = await _tools_page(session, following)
                    tools += [t.model_dump(by_alias=True, exclude_unset=True) for t in page.tools]
                    following = _either(page, "nextCursor", "next_cursor")
                    if following is None or len(tools) >= MAX_TOOLS:
                        break
            if waited.cancelled_caught:
                raise ConnectError(f"the server did not answer within {seconds:g} seconds")
    target = advertised_target(instructions)
    tools = tools[:MAX_TOOLS]
    return Seen(name, target, tools, says_it_checks(tools, instructions))


async def _greet(session: Any) -> Tuple[Optional[str], str]:
    """Start talking to a server: ``(its instructions, its name)``.

    It asks with ``initialize`` first, so every server that answered before
    gets the very same question. A server that turns it down because it
    speaks only the 2026-07-28 revision is asked with ``server/discover``
    (mcp 2.x). Any other refusal is the server's answer, and is shown as it
    is."""
    try:
        about = await session.initialize()
    except Exception as exc:
        code = getattr(getattr(exc, "error", None), "code", None)
        if code not in NEW_REVISION_ONLY_CODES or not hasattr(session, "discover"):
            raise
        found = await session.discover()
        info = getattr(session, "server_info", None)
        return found.instructions, str(getattr(info, "name", None) or "")
    return about.instructions, _either(about, "serverInfo", "server_info").name


def _either(obj: Any, *names: str) -> Any:
    """The first of ``names`` that ``obj`` has: mcp 1.x reads a field in
    camelCase, mcp 2.x in snake_case."""
    for name in names:
        value = getattr(obj, name, None)
        if value is not None:
            return value
    return None


async def _tools_page(session: Any, cursor: Optional[str]) -> Any:
    """One page of the server's tools: mcp 2.x takes the cursor in params."""
    import inspect

    if "params" in inspect.signature(session.list_tools).parameters:
        import mcp.types as types

        return await session.list_tools(params=types.PaginatedRequestParams(cursor=cursor))
    return await session.list_tools(cursor)


def _causes(error: BaseException) -> List[BaseException]:
    """The errors in a group of errors, or the one."""
    inside = getattr(error, "exceptions", None)
    return [error] if not inside else [cause for e in inside for cause in _causes(e)]


def run(work: Callable[[], Any]) -> Any:
    """Run a coroutine function to its end.

    Raises:
      ConnectError: in place of whatever the connection failed with.
    """
    import anyio

    ended = (
        anyio.BrokenResourceError,
        anyio.ClosedResourceError,
        anyio.EndOfStream,
        ConnectionError,
    )
    try:
        return anyio.run(work)
    except BaseException as e:
        causes = _causes(e)
        for kind in (KeyboardInterrupt, SystemExit, ConnectError):
            for cause in causes:
                if isinstance(cause, kind):
                    raise cause from None
        from mcp.shared import exceptions

        # McpError on mcp 1.x, MCPError on mcp 2.x.
        error = getattr(exceptions, "MCPError", None) or exceptions.McpError
        said = [str(c) for c in causes if isinstance(c, error) and str(c) != "Connection closed"]
        if said:
            raise ConnectError(said[0]) from None
        if all(isinstance(cause, (error, *ended)) for cause in causes):
            raise ConnectError("the server ended before it answered") from None
        for cause in causes:
            if isinstance(cause, ValueError) and callable(getattr(cause, "errors", None)):
                wrong = cause.errors()[0]
                part = ".".join(str(place) for place in wrong["loc"])
                raise ConnectError(
                    f"the server does not answer as MCP says ({part}: {wrong['msg']})"
                ) from None
            if isinstance(cause, RuntimeError) and "protocol version" in str(cause):
                raise ConnectError(
                    f"{cause}. A newer MCP library may know it: pip install --upgrade mcp"
                ) from None
        raise


async def relay(signer: CallSigner, client: Tuple[Any, Send], server: Tuple[Any, Send]) -> bool:
    """Carry messages until either side ends. Each side is ``(its messages, a
    function that sends it one)``. Whether the client sent any."""
    import anyio

    heard = set()

    async with anyio.create_task_group() as group:
        between = Relay(signer, server[1], client[1])

        async def pump(stream: Any, handle: Callable[[Dict[str, Any]], Any], who: str) -> None:
            try:
                async for item in stream:
                    message = item
                    if isinstance(item, Exception):
                        message = read_after_all(item) if who == "server" else None
                    if message is None:
                        line = _line_of(item) if who == "server" else ""
                        logger.warning("Left out what the %s sent, as it is not MCP%s", who, line)
                        continue
                    heard.add(who)
                    await handle(message if isinstance(message, dict) else to_dict(message))
            except (anyio.ClosedResourceError, anyio.BrokenResourceError, BrokenPipeError):
                pass
            if who == "server":
                logger.warning("The server ended the connection")
            group.cancel_scope.cancel()

        group.start_soon(pump, server[0], between.from_server, "server")
        await pump(client[0], lambda m: between.from_client(m, group.start_soon), "client")
    return "client" in heard


def _unreadable(text: str, problem: Exception) -> Tuple[Any, Optional[Dict[str, Any]]]:
    """``(what to send on, what to tell the client)`` for a message of the
    client that the MCP library cannot read. Its answer to a request of the
    server goes on with a mark for half a character. A request does not: what
    is signed is what the model wrote."""
    try:
        held = mended(text)
    except ValueError:
        held = {"method": None} if '"method"' in text else {}
    if held and "method" not in held:
        return held, None
    asked = id_in(text)
    if asked is None:
        return problem, None
    if not held:  # an answer that nobody can read
        return lost(asked, "the answer cannot be read"), None
    return problem, lost(asked, NOT_READABLE)


def _own_ends() -> Tuple[Any, Send]:
    """The assistant's side: this process's stdin and stdout, a message a line.

    The MCP library's own waits for stdin even when the server has ended, and
    then the assistant would never learn of it. From here on, whatever else
    this process prints goes to stderr.
    """
    import asyncio
    import threading

    import anyio

    _, jsonrpc_message = library()
    loop = asyncio.get_running_loop()
    put, messages = anyio.create_memory_object_stream(0)
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    one_at_a_time = anyio.Lock()

    def read() -> None:
        try:
            with open(0, "rb", closefd=False) as lines:
                for line in lines:
                    if not line.strip():
                        continue
                    try:
                        item: Any = jsonrpc_message.model_validate_json(line)
                    except ValueError as e:
                        item, answer = _unreadable(line.decode("utf-8", "replace"), e)
                        if answer is not None:
                            asyncio.run_coroutine_threadsafe(send(answer), loop).result()
                    asyncio.run_coroutine_threadsafe(put.send(item), loop).result()
            asyncio.run_coroutine_threadsafe(put.aclose(), loop).result()
        except (RuntimeError, OSError, anyio.BrokenResourceError):
            pass  # the connection has ended

    def write(data: bytes) -> None:
        out.write(data)
        out.flush()

    async def send(message: Dict[str, Any]) -> None:
        data = json.dumps(message).encode("ascii") + b"\n"
        async with one_at_a_time:
            await anyio.to_thread.run_sync(write, data, abandon_on_cancel=True)

    threading.Thread(target=read, daemon=True).start()
    return messages, send


async def serve(connection: Mapping[str, Any], signer: CallSigner) -> bool:
    """Stand in for the real server, over this process's stdin and stdout.
    Whether a client was there at all."""
    import asyncio
    import signal

    import anyio

    # An assistant that closes ends this process, some half a second after the
    # first sign. The program this started has to end first, or it stays behind.
    ending = anyio.CancelScope()

    def end() -> None:
        from mcp.client import stdio

        # Its input ends now. A moment later it is told to end: one that saves
        # its work at the end has that long.
        stdio.PROCESS_TERMINATION_TIMEOUT = 0.2
        ending.cancel()

    with contextlib.suppress(AttributeError, NotImplementedError, RuntimeError, ValueError):
        for one in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):  # Windows has no such thing
            asyncio.get_running_loop().add_signal_handler(one, end)
    try:
        async with open_server(connection) as (messages, stream):
            with ending:
                return await relay(signer, _own_ends(), (messages, _sender(stream)))
    finally:
        if ending.cancel_called:  # whatever broke then is nobody's concern any more
            os._exit(0)  # an assistant that reads no more may hold up a thread of ours
    return True


__all__ = [
    "CallSigner",
    "ConnectError",
    "NotSentError",
    "Relay",
    "Seen",
    "advertised_target",
    "instructions_without_hint",
    "keeps_to_itself",
    "look",
    "open_server",
    "published",
    "relay",
    "run",
    "serve",
    "server_environment",
    "without_hints",
]
