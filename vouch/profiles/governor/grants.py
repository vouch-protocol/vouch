"""The governor side of actions: task policies and task grants.

The owner holds standing authority and hands the governor a standing grant
for the tools the worker may ever use. For each task a policy compiler of
the governor's choice (:class:`PolicyCompiler`: a hand-written policy,
static rules, or one call to a capable language model) turns the owner's
request into a task policy, and the governor issues it as short-lived
sub-grants to the worker, one per tool (:func:`compile_task`,
:func:`issue_task_grant`). Each carries:

- ``intent.action``: its one tool;
- ``intent.rate``: how many calls it allows, ``{"limit": n, "window": w}``,
  with the window covering its lifetime, so ``n`` is the
  most calls it allows; the tool counts them;
- ``intent.policy``: the standing grant's policy carried forward unchanged
  (a spend cap, say), plus ``toolArguments`` (the tool's argument rules, as
  caveats) and, for a tool that spends, ``toolAmounts`` (the argument that
  holds the amount).

Vouch Protocol attenuation keeps a rate and a policy within their parent's
in every grant below, so none of these can be widened or dropped, and a
standing grant's own rate bounds each task grant's limit. The worker's side
and the check at the tool are in :mod:`.calls`.

A task policy maps each tool to its argument rules, or to
``{"arguments": <rules>, "calls": <n>, "amount": "<argument>"}``::

    {"send_email": {"to": {"source": "owner", "value": "ana@example.com"},
                    "subject": {"source": "data", "type": "string", "maxLength": 120}},
     "transfer": {"arguments": {"to_account": {"source": "owner", "value": "LANDLORD-7"},
                                "amount": {"source": "owner", "value": 1200}},
                  "calls": 1, "amount": "amount"}}

Argument rules: ``owner`` pins values the owner wrote (Level 2 text),
``vouched`` values a signed peer wrote (Level 1 text), each as a ``value``
or a ``oneOf`` list; ``data`` gives shape rules only (``type``,
``minLength``, ``maxLength``, ``minimum``, ``maximum``). :func:`compile_task`
checks every pinned value against that text (:mod:`.matching`) and records
where it was found (:func:`argument_sources`). A pinned value becomes the
reasoning profile's ``allowlist`` caveat and a ``maximum`` its
``value_ceiling``. The argument names and the other shape rules have no
standard caveat, so they use two caveat types defined here,
``argument_set`` and ``argument_shape``; a verifier that does not know them
refuses (the reasoning profile denies an unknown caveat type). The argument
name ``credential`` is reserved and refused.
"""

from __future__ import annotations

import copy
import hashlib
import math
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Protocol, Tuple

from vouch._corecall import WholeNumberError, exact_canonical_text
from vouch.delegation.attenuation import _is_number, parse_duration_seconds
from vouch.delegation.grants import grant_chain
from vouch.guard import CREDENTIAL_ARG, GRANT_EPOCH_KEY
from vouch.guard._resource import json_ready
from vouch.profiles.reasoning.caveats import allowlist, caveat, evaluate_caveat, value_ceiling

from vouch.profiles.governor._common import content_bytes
from vouch.profiles.governor.inputs import LEVEL_OWNER, LEVEL_PEER, LevelAssignment, Span
from vouch.profiles.governor.matching import value_appears_in
from vouch.profiles.governor.uses import MAX_USES

#: The resource a standing or task grant names; each call is ``<this>/sha256:<hex>``.
CALL_RESOURCE = "tool-call"
#: Where a task grant keeps its argument rules: ``intent.policy.toolArguments``.
ARGUMENTS_KEY = "toolArguments"
#: Where a task grant names a spending tool's amount argument.
AMOUNTS_KEY = "toolAmounts"
#: Where a task grant records the worker's authority epoch it was issued
#: under: ``intent.delegateeEpoch``, the core grant epoch
#: (:data:`vouch.guard.GRANT_EPOCH_KEY`) that a guard checks.
EPOCH_KEY = GRANT_EPOCH_KEY
TASK_KEYS = (ARGUMENTS_KEY, AMOUNTS_KEY)
#: The argument name a guard adapter uses for the credential; reserved.
RESERVED_ARGUMENT = CREDENTIAL_ARG
ARGUMENT_SET = "argument_set"
ARGUMENT_SHAPE = "argument_shape"
KINDS = ("string", "number", "integer", "boolean")
SOURCE_OWNER = "owner"
SOURCE_VOUCHED = "vouched"
SOURCE_DATA = "data"
SOURCES = (SOURCE_OWNER, SOURCE_VOUCHED, SOURCE_DATA)
DEFAULT_TASK_SECONDS = 120
MAX_TASK_SECONDS = 3600
#: The calls a task grant allows when the compiler names no count.
DEFAULT_TOOL_CALLS = 1
#: The most calls one task grant may allow.
MAX_TOOL_CALLS = MAX_USES

_RULE_KEYS = {"source", "value", "oneOf", "type", "minLength", "maxLength", "minimum", "maximum"}


def call_resource(arguments: Mapping[str, Any]) -> str:
    """The ``intent.resource`` a call signs: the hash of the JCS form of its
    arguments.

    Raises:
      ValueError: the arguments have no JSON form, hold a whole number
        outside the 64-bit range (write such an amount as text), or use the
        reserved argument name ``credential`` (the credential travels apart
        from the arguments).
    """
    if RESERVED_ARGUMENT in arguments:
        raise ValueError(f"the argument name {RESERVED_ARGUMENT!r} is reserved")
    try:
        # The same rule as the guard's call resource: write a whole number
        # past 64 bits as text. The core's message says so.
        canonical = exact_canonical_text(json_ready(dict(arguments)), floats=True)
    except WholeNumberError:
        raise
    except (TypeError, ValueError, RecursionError, UnicodeError) as exc:
        raise ValueError(f"the arguments have no JSON form ({type(exc).__name__})") from None
    return f"{CALL_RESOURCE}/sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def argument_caveats(tool: str, rules: Mapping[str, Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The caveats for one tool's argument rules (see the module docs).

    Raises:
      ValueError: a rule is not one of the shapes above.
    """
    if not isinstance(rules, Mapping) or not all(isinstance(k, str) for k in rules):
        raise ValueError(f"{tool}: rules must map argument names to rules")
    if RESERVED_ARGUMENT in rules:
        raise ValueError(f"{tool}: the argument name {RESERVED_ARGUMENT!r} is reserved")
    out = [caveat(f"{tool}:arguments", ARGUMENT_SET, names=sorted(rules))]
    for name, rule in sorted(rules.items()):
        where = f"{tool}.{name}"
        if not isinstance(rule, Mapping) or set(rule) - _RULE_KEYS:
            raise ValueError(f"{where}: unknown rule keys")
        source = rule.get("source")
        if source in (SOURCE_OWNER, SOURCE_VOUCHED):
            if ("value" in rule) == ("oneOf" in rule) or set(rule) - {"source", "value", "oneOf"}:
                raise ValueError(f"{where}: a {source} rule has exactly one of value or oneOf")
            values = [rule["value"]] if "value" in rule else rule["oneOf"]
            if not isinstance(values, list) or not values:
                raise ValueError(f"{where}: oneOf must be a non-empty list")
            out.append(allowlist(where, field=name, values=values))
        elif source == SOURCE_DATA:
            if rule.get("type") not in KINDS or "value" in rule or "oneOf" in rule:
                raise ValueError(f"{where}: a data rule has a type, one of {KINDS}")
            shape: Dict[str, Any] = {"field": name, "kind": rule["type"]}
            for key in ("minLength", "maxLength"):
                if key in rule:
                    if not _count(rule[key]) or rule["type"] != "string":
                        raise ValueError(f"{where}: {key} is a count, for strings")
                    shape[key] = rule[key]
            for key in ("minimum", "maximum"):
                if key in rule and (
                    not _is_number(rule[key]) or rule["type"] in ("string", "boolean")
                ):
                    raise ValueError(f"{where}: {key} is a number, for numbers")
            if "minimum" in rule:
                shape["minimum"] = rule["minimum"]
            out.append(caveat(where, ARGUMENT_SHAPE, **shape))
            if "maximum" in rule:
                out.append(value_ceiling(f"{where}:max", field=name, limit=rule["maximum"]))
        else:
            raise ValueError(f"{where}: source must be one of {SOURCES}")
    return out


def is_amount(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


def tool_spec(tool: str, entry: Any) -> Tuple[Mapping[str, Any], int, Optional[str]]:
    """``(argument rules, calls, amount argument)`` of one tool's entry in a
    task policy: its argument rules alone (one call, no amount), or
    ``{"arguments": ..., "calls": n, "amount": "<argument>"}``.

    Raises:
      ValueError: the entry is malformed, the count is outside 1 to
        :data:`MAX_TOOL_CALLS`, or the amount argument is missing or not a
        number of zero or more.
    """
    if not isinstance(entry, Mapping):
        raise ValueError(f"{tool}: a tool's entry must be a mapping")
    arguments = entry.get("arguments")
    if not (isinstance(arguments, Mapping) and "source" not in arguments):
        argument_caveats(tool, entry)
        return entry, DEFAULT_TOOL_CALLS, None
    if set(entry) - {"arguments", "calls", "amount"}:
        raise ValueError(f"{tool}: unknown keys beside arguments, calls and amount")
    argument_caveats(tool, arguments)
    calls = entry.get("calls", DEFAULT_TOOL_CALLS)
    if isinstance(calls, bool) or not isinstance(calls, int) or not 0 < calls <= MAX_TOOL_CALLS:
        raise ValueError(f"{tool}: calls must be 1 to {MAX_TOOL_CALLS}")
    amount = entry.get("amount")
    if amount is not None:
        rule = arguments.get(amount) if isinstance(amount, str) else None
        if rule is None:
            raise ValueError(f"{tool}: amount must name one of its arguments")
        values = [rule["value"]] if "value" in rule else rule.get("oneOf", [])
        numeric = (
            rule["type"] in ("number", "integer")
            if rule["source"] == SOURCE_DATA
            else all(is_amount(v) for v in values)
        )
        if not numeric:
            raise ValueError(f"{tool}.{amount}: an amount is a number of zero or more")
    return arguments, calls, amount


def _effective(standing: Any, key: str) -> Optional[Dict[str, Any]]:
    """``intent[key]`` in force at the end of ``standing`` (a grant or a
    grant chain): the last one a grant states, as a grant that leaves a
    dimension out inherits it and one that states it stays within it."""
    grants = list(standing) if isinstance(standing, (list, tuple)) else [standing]
    for grant in reversed(grants):
        subject = grant.get("credentialSubject") if isinstance(grant, dict) else None
        intent = subject.get("intent") if isinstance(subject, dict) else None
        value = intent.get(key) if isinstance(intent, dict) else None
        if isinstance(value, dict):
            return copy.deepcopy(value)
    return None


def _task_rate(calls: int, valid_seconds: int, standing: Any = None) -> Dict[str, Any]:
    """A task grant's ``intent.rate``: ``calls`` per a window that covers
    its lifetime, so ``calls`` is the most it allows. Under a standing rate
    with a longer window, the window is the standing one, so attenuation
    compares the limits directly (a shorter window would be read as a burst
    that repeats)."""
    window = valid_seconds
    parent = _effective(standing, "rate")
    if parent is not None:
        try:
            window = max(window, parse_duration_seconds(parent.get("window")))
        except ValueError:
            pass  # the signer refuses a grant under a malformed rate
    return {"limit": calls, "window": f"PT{window}S"}


def issue_task_grant(
    governor_signer: Any,
    standing: Any,
    *,
    worker_did: str,
    tools: Mapping[str, Mapping[str, Mapping[str, Any]]],
    target: str,
    valid_seconds: int = DEFAULT_TASK_SECONDS,
    worker_epoch: Optional[int] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """Issue this task's grants to the worker, one per tool, under the
    governor's ``standing`` grant (or grant chain). Returns
    ``{tool: grant chain}``; the worker signs each call under its tool's
    chain.

    ``tools`` is the task policy (see the module docs). Each grant carries
    the standing grant's policy forward unchanged and adds the task's keys,
    and allows the tool's count of calls as its ``rate``.
    With ``worker_epoch`` (the worker's current authority epoch, as the
    governor last published it), each grant records it as
    ``intent.delegateeEpoch``, so a tool that checks grant epochs (a guard
    with an authority source, or ``TaskGrantGuard(epochs=...)``) refuses the
    grant once the epoch is raised (:func:`end_worker_authority`).
    The Vouch Protocol signer refuses a grant broader than ``standing`` (a
    tool, target, window, rate or policy outside it). This checks the rules'
    shapes only; :func:`compile_task` also checks where pinned values came
    from.

    Raises:
      ValueError: a rule is malformed, the lifetime is above
        :data:`MAX_TASK_SECONDS`, ``worker_epoch`` is not a whole number of
        zero or more, the standing policy already has a task key, or a grant
        would widen ``standing`` (a count above its rate, say).
    """
    if not tools or not all(isinstance(tool, str) and tool for tool in tools):
        raise ValueError("a task grant names at least one tool, each by a non-empty string")
    if isinstance(valid_seconds, bool) or not 0 < valid_seconds <= MAX_TASK_SECONDS:
        raise ValueError(f"valid_seconds must be 1 to {MAX_TASK_SECONDS}")
    if not isinstance(worker_did, str) or not worker_did:
        raise ValueError("worker_did is required")
    if worker_epoch is not None and (
        isinstance(worker_epoch, bool) or not isinstance(worker_epoch, int) or worker_epoch < 0
    ):
        raise ValueError("worker_epoch must be a whole number of zero or more")
    specs = {tool: tool_spec(tool, entry) for tool, entry in tools.items()}
    base = _effective(standing, "policy") or {}
    if any(key in base for key in TASK_KEYS):
        raise ValueError(f"the standing grant's policy must not carry {', '.join(TASK_KEYS)}")
    out: Dict[str, List[Dict[str, Any]]] = {}
    for tool in sorted(specs):
        arguments, calls, amount = specs[tool]
        policy = copy.deepcopy(base)
        policy[ARGUMENTS_KEY] = {tool: argument_caveats(tool, arguments)}
        if amount is not None:
            policy[AMOUNTS_KEY] = {tool: amount}
        intent = {
            "action": tool,
            "target": target,
            "resource": CALL_RESOURCE,
            "delegatee": worker_did,
            "rate": _task_rate(calls, valid_seconds, standing),
            "policy": policy,
        }
        if worker_epoch is not None:
            intent[EPOCH_KEY] = worker_epoch
        grant = governor_signer.sign(
            intent, valid_seconds=valid_seconds, parent_credential=standing
        )
        out[tool] = grant_chain(standing, grant)
    return out


#: A task policy: each tool the task may call, mapped to its argument rules.
TaskPolicy = Mapping[str, Mapping[str, Mapping[str, Any]]]


class PolicyCompiler(Protocol):
    """Turns the owner's request into a task policy. Any compiler fits the
    same grant, signing and guard path: a hand-written policy, static rules,
    or one call to a capable language model. It is handed the Level 2
    spans (the owner's request) and the Level 1 spans (vouched data), and
    never a Level 0 span. Each pinned value it returns must be written in
    the text its source names, or :func:`compile_task` refuses the task. A
    tool's entry may also declare its call count, which becomes the tool's
    grant ``rate``, and its amount argument (see :func:`tool_spec`)."""

    def __call__(self, owner: Tuple[Span, ...], vouched: Tuple[Span, ...]) -> TaskPolicy: ...


@dataclass(frozen=True)
class TaskPlan:
    """A compiled task: its policy (``tools``), the grant chain issued for
    each tool (``grants``), and where each argument came from
    (:func:`argument_sources`), for the decision record."""

    tools: Dict[str, Any]
    grants: Dict[str, List[Dict[str, Any]]]
    sources: Dict[str, Dict[str, Dict[str, Any]]]


def _span_texts(spans: Tuple[Span, ...]) -> List[Tuple[str, str]]:
    out = []
    for span in spans:
        try:
            out.append((span.sha256, content_bytes(span.content).decode("utf-8")))
        except (ValueError, UnicodeError):
            continue  # text that cannot be read supplies no value
    return out


def argument_sources(
    tools: Mapping[str, Mapping[str, Mapping[str, Any]]], assignment: LevelAssignment
) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Where each argument of a task policy came from:
    ``{tool: {argument: {"source": ..., "spans": [sha256, ...]}}}``.

    Every pinned value of an ``owner`` rule must be written in a Level 2
    span, and of a ``vouched`` rule in a Level 2 or Level 1 span
    (:mod:`.matching`). A value found in Level 2 text is recorded as
    ``owner`` whatever its label; an argument with any value found only in
    Level 1 text is recorded as ``vouched``. ``spans`` lists the spans the
    values were found in. ``data`` arguments are recorded without spans.

    Raises:
      ValueError: a pinned value is not written where its source says,
        naming the tool and argument; or a rule is malformed.
    """
    owner = _span_texts(assignment.at_level(LEVEL_OWNER))
    vouched = _span_texts(assignment.at_level(LEVEL_PEER))
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for tool, entry in tools.items():
        rules = tool_spec(tool, entry)[0]  # the shapes, before reading them
        for name, rule in rules.items():
            if rule["source"] == SOURCE_DATA:
                out.setdefault(tool, {})[name] = {"source": SOURCE_DATA}
                continue
            found, recorded = set(), SOURCE_OWNER
            for value in [rule["value"]] if "value" in rule else rule["oneOf"]:
                hits = [h for h, text in owner if value_appears_in(value, text)]
                if not hits and rule["source"] == SOURCE_VOUCHED:
                    hits = [h for h, text in vouched if value_appears_in(value, text)]
                    recorded = SOURCE_VOUCHED if hits else recorded
                if not hits:
                    where = "owner" if rule["source"] == SOURCE_OWNER else "owner or vouched"
                    raise ValueError(f"{tool}.{name}: a pinned value is not in the {where} text")
                found.update(hits)
            out.setdefault(tool, {})[name] = {"source": recorded, "spans": sorted(found)}
    return out


def compile_task(
    compiler: PolicyCompiler,
    assignment: LevelAssignment,
    *,
    governor_signer: Any,
    standing: Any,
    worker_did: str,
    target: str,
    valid_seconds: int = DEFAULT_TASK_SECONDS,
    worker_epoch: Optional[int] = None,
) -> TaskPlan:
    """Run ``compiler`` on a request's levels, check where its pinned
    values came from (:func:`argument_sources`), and issue the task grants
    (``worker_epoch``: see :func:`issue_task_grant`).

    Raises:
      ValueError: the request is refused, the compiler failed or returned
        rules that cannot be compiled, a pinned value is not written where
        its source says, or the grant would widen ``standing``.
    """
    if assignment.deny:
        raise ValueError("the request is refused: " + ", ".join(assignment.denied))
    try:
        tools = compiler(assignment.at_level(LEVEL_OWNER), assignment.at_level(LEVEL_PEER))
        tools = copy.deepcopy(dict(tools))
    except Exception as exc:  # noqa: BLE001 - any compiler failure refuses the task
        raise ValueError(f"the policy compiler failed ({type(exc).__name__})") from None
    if not tools or not all(isinstance(tool, str) and tool for tool in tools):
        raise ValueError("a task grant names at least one tool, each by a non-empty string")
    sources = argument_sources(tools, assignment)
    grants = issue_task_grant(
        governor_signer,
        standing,
        worker_did=worker_did,
        tools=tools,
        target=target,
        valid_seconds=valid_seconds,
        worker_epoch=worker_epoch,
    )
    return TaskPlan(tools, grants, sources)


def check_arguments(caveats: Any, arguments: Mapping[str, Any]) -> Optional[str]:
    """None when ``arguments`` satisfy every caveat, else the first refusal
    (``caveat_denied:<id>`` or ``caveat_malformed``)."""
    if not isinstance(caveats, list) or not caveats:
        return "caveat_malformed"
    context = dict(arguments)
    if not all(isinstance(k, str) for k in context):
        return "arguments_malformed"
    for cav in caveats:
        if not isinstance(cav, dict) or not isinstance(cav.get("params"), dict):
            return "caveat_malformed"
        kind, params = cav.get("type"), cav["params"]
        if kind not in (ARGUMENT_SET, ARGUMENT_SHAPE):
            ok, why = evaluate_caveat(cav, context)
            if not ok:
                return why
            continue
        if kind == ARGUMENT_SET:
            names = params.get("names")
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                return "caveat_malformed"
            ok_or_none: Optional[bool] = set(context) == set(names)
        else:
            ok_or_none = _shape_ok(params, context)
        if ok_or_none is None:
            return "caveat_malformed"
        if not ok_or_none:
            return f"caveat_denied:{cav.get('id')}"
    return None


def _shape_ok(params: Mapping[str, Any], context: Mapping[str, Any]) -> Optional[bool]:
    """Whether the argument has the shape; None when the shape is malformed."""
    name, kind = params.get("field"), params.get("kind")
    if not isinstance(name, str) or kind not in KINDS:
        return None
    if name not in context:
        return False
    value = context[name]
    if kind == "string":
        if not isinstance(value, str):
            return False
        low, high = params.get("minLength", 0), params.get("maxLength")
        if not _count(low) or (high is not None and not _count(high)):
            return None
        return low <= len(value) and (high is None or len(value) <= high)
    if kind == "boolean":
        return isinstance(value, bool)
    if not _is_number(value) or (kind == "integer" and value != int(value)):
        return False
    minimum = params.get("minimum")
    if minimum is not None and not _is_number(minimum):
        return None
    return minimum is None or value >= minimum
