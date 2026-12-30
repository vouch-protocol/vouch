"""A job's counts, family and requests in plain words.

``vouch job`` prints these lines, and the MCP signer's ``job_status`` tool
returns them, so a person at a terminal and an agent see the same words.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from vouch.job._rules import job_of, rule

#: The most family members the report lists one by one.
FAMILY_SHOWN = 50


def family_lines(family: Mapping[str, Any]) -> List[str]:
    """The family as a tree: the agent first, each helper under the agent
    that made it."""
    count, helpers, depth = family["count"], family["helpers"], family["depth"]
    if not count:
        return ["family: no calls yet"]
    lines = [
        f"family: the agent and {helpers} helper{'' if helpers == 1 else 's'}, "
        f"{depth} level{'' if depth == 1 else 's'} deep"
    ]
    members = family.get("members") or []
    known = {m["did"] for m in members}
    children: Dict[Optional[str], List[str]] = {}
    for m in members:
        parent = m.get("parent") if m.get("parent") in known else None
        children.setdefault(parent, []).append(m["did"])
    shown = 0
    todo = [(did, 0) for did in reversed(children.get(None, []))]
    while todo and shown < FAMILY_SHOWN:
        did, level = todo.pop()
        role = "agent " if level == 0 else "helper"
        lines.append(f"  {'  ' * level}{role} {did}")
        shown += 1
        todo.extend((kid, level + 1) for kid in reversed(children.get(did, [])))
    if count > shown:
        lines.append(f"  ... and {count - shown} more")
    return lines


def count_lines(card: Optional[Mapping[str, Any]], state: Mapping[str, Any]) -> List[str]:
    """One line for each limited line of the card: how much of it is used."""
    if card is None:
        return []
    counted = {line["keyHex"]: line for line in state.get("lines") or []}
    out = []
    for line in rule("job.lines", card=dict(card))["lines"]:
        if "max" not in line and "total" not in line:
            continue
        got = counted.get(line["keyHex"], {})
        limit = line.get("max") or (line.get("total") or {}).get("max")
        used = got.get("total", 0) if "total" in line else got.get("n", 0)
        out.append(f"{line['action']}: {used} of {limit} {line['counts']} used")
    return out


def request_lines(
    state: Mapping[str, Any],
    card: Optional[Mapping[str, Any]] = None,
    command: Optional[str] = None,
) -> List[str]:
    """The open requests, in the core's words (``job.requests``): one entry
    per card line and kind, whoever asked ("crm_lookup: 80 calls from 20
    agents wait for you, because its limit of 20 is reached."), each agent
    under it with how many times it asked and the command that says yes to
    its first, ask-first lines at the top, then the ones said yes to
    already. ``command`` is how the owner says yes, with ``{n}`` for the
    number."""
    job = job_of(card) if card else None
    asked: Dict[str, Any] = {"requests": list(state.get("requests") or [])}
    if job is not None:
        asked["card"] = dict(job)
    if command is not None:
        asked["command"] = command
    return list(rule("job.requests", **asked)["lines"])


def report_lines(
    store_id: str,
    card: Optional[Mapping[str, Any]],
    state: Mapping[str, Any],
    *,
    stopped: bool = False,
) -> List[str]:
    """The whole report of one job: its title, then what waits for the
    owner (its open requests), its counts and its family, each indented
    under it."""
    title = (job_of(card) or {}).get("title", "") if card else "(its card cannot be checked)"
    head = f"{store_id}  {title}" + ("  (stopped)" if stopped else "")
    family = rule("job.family", members=state.get("members") or [])
    # What waits for the owner comes first.
    body = request_lines(state, card) + count_lines(card, state) + family_lines(family)
    return [head] + ["  " + line for line in body]
