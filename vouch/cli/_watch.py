"""``vouch job watch CARD``: the job's family, live, in the terminal.

It reads the family from the vitals service that counts the card, as the
card's owner, and prints the tree: the lead at the top, each helper under
the agent that made it, what each has used, and who is quiet, paused or
stopped. In a terminal it redraws in place, in colour; piped, it prints the
tree once and then one line per change. It also prints the link to the live
page, with a one-time code, when the vitals service runs on this computer.

Read-only: to stop the job, ``vouch revoke <card file> --vitals URL``.
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any, Dict, List, Mapping, Optional, TextIO

#: The longest the terminal tree gets, in rows, when the screen size is unknown.
DEFAULT_ROWS = 40
#: How many times in a row the watch reads the family again after a pause
#: before it gives up.
CATCH_UP_TRIES = 3
#: Redraw at most this often, in seconds.
REDRAW_SECONDS = 0.25

_COLOURS = {
    "running": "\x1b[32m",
    "quiet": "\x1b[90m",
    "paused": "\x1b[33m",
    "stopped": "\x1b[31m",
    "bold": "\x1b[1m",
    "dim": "\x1b[2m",
    "gold": "\x1b[33;1m",
    "reset": "\x1b[0m",
}


def _cleaned(value: Any) -> Any:
    """``value`` with every control and format character taken out of its
    text (escape codes, carriage returns, direction marks): an agent names
    its own actions, and no text it sends may move the cursor or recolour
    the screen."""
    import unicodedata

    if isinstance(value, str):
        return "".join(ch for ch in value if not unicodedata.category(ch).startswith("C"))[:300]
    if isinstance(value, list):
        return [_cleaned(v) for v in value]
    if isinstance(value, dict):
        return {_cleaned(k): _cleaned(v) for k, v in value.items()}
    return value


def short_did(did: Any) -> str:
    """The first and last 6 characters of a DID's own part."""
    text = str(did or "")
    tail = text.rsplit(":", 1)[-1]
    return tail if len(tail) <= 14 else f"{tail[:6]}…{tail[-6:]}"


class Family:
    """The family as the terminal shows it: a snapshot, kept up to date
    with each change from the stream."""

    def __init__(self, view: Mapping[str, Any]) -> None:
        view = _cleaned(dict(view))
        self.view = dict(view)
        self.members: Dict[str, Dict[str, Any]] = {}
        self.order: List[str] = []
        for m in view.get("members") or []:
            self._add(dict(m))
        self.lines = {line["keyHex"]: dict(line) for line in view.get("lines") or []}
        self.stopped = bool(view.get("stopped"))
        self.growth: Optional[Dict[str, Any]] = view.get("growth")
        self.note: Optional[str] = view.get("note")
        #: Who opened the live page, as the vitals service said.
        self.viewer: Optional[str] = None
        seen = view.get("viewer") if isinstance(view.get("viewer"), Mapping) else {}
        for what in ("opened", "refused"):
            if seen.get(what):
                self.apply("viewer", {what: True})

    def _add(self, member: Dict[str, Any]) -> None:
        member.setdefault("used", {})
        member.setdefault("refused", 0)
        member.setdefault("state", "running")
        if member["did"] not in self.members:
            self.order.append(member["did"])
        self.members[member["did"]] = member

    def apply(self, name: str, data: Mapping[str, Any]) -> Optional[str]:
        """Apply one change; returns the line to print for it when piped."""
        data = _cleaned(dict(data))
        did = data.get("did")
        who = self.members.get(did) if isinstance(did, str) else None
        if name == "member" and isinstance(did, str):
            self._add(
                {
                    "did": did,
                    "parent": data.get("parent"),
                    "replica": data.get("replica"),
                    "may": data.get("may") or [],
                }
            )
            role = "replica" if data.get("replica") else self.role(did)
            maker = self.members.get(str(data.get("parent")))
            made = f", made by {self.role(maker['did'])} {short_did(maker['did'])}" if maker else ""
            return f"+ {role} {short_did(did)} joined{made}"
        if name == "count" and who is not None:
            who["used"][data.get("keyHex")] = data.get("used")
            line = self.lines.get(str(data.get("keyHex")))
            if line is not None:
                line["used"] = data.get("lineUsed", line.get("used"))
                return (
                    f"  {self.role(did)} {short_did(did)} used {line.get('action')}: "
                    f"{self._meter_text(line)}"
                )
            return None
        if name == "refusal" and who is not None:
            who["refused"] = int(who.get("refused") or 0) + 1
            return (
                f"! {self.role(did)} {short_did(did)} tried {data.get('action')}: refused "
                f"({data.get('reason') or data.get('code')})"
            )
        if name == "state" and who is not None:
            who["state"], who["why"] = data.get("state"), data.get("why")
            why = f" ({data.get('why')})" if data.get("why") else ""
            return f"~ {self.role(did)} {short_did(did)} is {data.get('state')}{why}"
        if name == "stop":
            self.stopped = True
            for m in self.members.values():
                m["state"], m["why"] = "stopped", "the owner stopped the job"
            return "x You stopped this job. Every agent is refused."
        if name == "growth":
            self.growth = dict(data)
            if data.get("unusual"):
                return f"i Unusual growth: {data.get('text')}. This is information; nothing was blocked."
            return None
        if name == "note":
            self.note = str(data.get("text") or "")
            return f"i {self.note}"
        if name == "viewer":
            if data.get("opened"):
                self.viewer = "The live page was opened in a browser. The link works no more."
                return f"i {self.viewer}"
            if data.get("refused"):
                self.viewer = (
                    "Someone tried the page link after it was used, and was refused. "
                    "If your browser shows no family, someone else opened it first."
                )
                return f"! {self.viewer}"
        return None

    def role(self, did: str) -> str:
        m = self.members.get(did) or {}
        if m.get("replica"):
            return "replica"
        parent = m.get("parent")
        return "helper" if parent in self.members else "lead"

    @staticmethod
    def _meter_text(line: Mapping[str, Any]) -> str:
        used, limit = line.get("used") or 0, line.get("limit")
        if limit is None:
            return f"{used} used"
        full = " (full)" if limit and used >= limit else ""
        return f"{used} of {limit} {line.get('counts') or ''}".rstrip() + full

    def _children(self) -> Dict[Optional[str], List[str]]:
        kids: Dict[Optional[str], List[str]] = {}
        for did in self.order:
            parent = self.members[did].get("parent")
            kids.setdefault(parent if parent in self.members else None, []).append(did)
        return kids

    def depth(self) -> int:
        """Levels of helpers below the lead, as the page and the note count
        them: a lead with helpers of its own is 1 level deep."""
        kids = self._children()
        deepest, todo, seen = 0, [(d, 0) for d in kids.get(None, [])], set()
        while todo:
            did, level = todo.pop()
            if did in seen:
                continue
            seen.add(did)
            deepest = max(deepest, level)
            todo.extend((k, level + 1) for k in kids.get(did, []))
        return deepest

    def render(self, colour: bool, rows: int = DEFAULT_ROWS) -> List[str]:
        """The tree as lines of text."""

        def c(name: str, text: str) -> str:
            return f"{_COLOURS[name]}{text}{_COLOURS['reset']}" if colour else text

        states: Dict[str, int] = {}
        for m in self.members.values():
            states[m.get("state") or "running"] = states.get(m.get("state") or "running", 0) + 1
        leads = sum(1 for d in self.order if self.role(d) == "lead")
        helpers = len(self.order) - leads
        out = [c("bold", str(self.view.get("title") or "(job)"))]
        if not self.order:
            out.append("No agent has called under this card yet.")
        out.append(
            ""
            if not self.order
            else f"{leads} lead{'' if leads == 1 else 's'}, {helpers} helper{'' if helpers == 1 else 's'}"
            + f", {self.depth()} level{'' if self.depth() == 1 else 's'} deep"
            + "  "
            + "  ".join(
                f"{c(s, s)} {states[s]}"
                for s in ("running", "quiet", "paused", "stopped")
                if states.get(s)
            )
        )
        if self.stopped:
            out.append(c("stopped", "You stopped this job. Every agent is refused."))
        for line in self.lines.values():
            used, limit = line.get("used") or 0, line.get("limit")
            bar = ""
            if limit:
                filled = min(20, round(20 * used / limit))
                bar = "[" + "#" * filled + "." * (20 - filled) + "] "
            text = f"  {line.get('action')}: {bar}{self._meter_text(line)}"
            out.append(c("stopped", text) if limit and used >= limit else text)
        if self.growth and self.growth.get("unusual"):
            out.append(
                c(
                    "gold",
                    f"  i Unusual growth: {self.growth.get('text')}. "
                    "This is information; nothing was blocked.",
                )
            )
        if self.note:
            out.append(c("gold", f"  i {self.note}"))
        if self.viewer:
            out.append(c("dim", f"  i {self.viewer}"))
        kids = self._children()
        shown = 0
        room = max(5, rows - len(out) - 2)
        todo = [(d, 0) for d in reversed(kids.get(None, []))]
        tree: List[str] = []
        while todo and shown < room:
            did, level = todo.pop()
            m = self.members[did]
            state = m.get("state") or "running"
            used = "  ".join(
                f"{(self.lines.get(k) or {}).get('action', k[:6])} {n}"
                for k, n in sorted((m.get("used") or {}).items())
                if n
            )
            refused = f"  refused {m['refused']}" if m.get("refused") else ""
            why = f" ({m['why']})" if m.get("why") and state != "running" else ""
            role = self.role(did)
            tree.append(
                f"  {'  ' * level}{role:<7} {short_did(did)}  {c(state, state)}{why}"
                + (f"  {used}" if used else "")
                + (c("stopped", refused) if refused else "")
            )
            shown += 1
            todo.extend((k, level + 1) for k in reversed(kids.get(did, [])))
        out.extend(tree)
        if len(self.order) > shown:
            out.append(f"  ... and {len(self.order) - shown} more")
        return out


def _is_loopback_url(url: str) -> bool:
    import urllib.parse

    from vouch.servers.common import is_loopback_host

    host = urllib.parse.urlsplit(url).hostname or ""
    return is_loopback_host(host)


def watch(
    store: Any,
    owner: Any,
    card: Mapping[str, Any],
    *,
    once: bool = False,
    link: bool = True,
    out: TextIO = sys.stdout,
    colour: Optional[bool] = None,
) -> int:
    """Print the family of ``card`` and follow it until the stream ends or
    the person presses Ctrl-C."""
    from vouch.job.vitals import NotConfirmed

    tty = out.isatty() if colour is None else colour
    try:
        return _watch(store, owner, card, once=once, link=link, out=out, tty=tty)
    except NotConfirmed as e:
        # Never a view the vitals service did not sign: clear what is on the
        # screen and say so.
        text = (
            f"NOT confirmed: {e}.\nNothing is shown, because the answer did not come from "
            f"the vitals service {store.vitals}. Check the address, and that the vitals "
            "service runs."
        )
        if tty:
            out.write("\x1b[H\x1b[2J" + _COLOURS["stopped"] + _COLOURS["bold"] + text)
            out.write(_COLOURS["reset"] + "\n")
        else:
            out.write(text + "\n")
        out.flush()
        return 1


def _watch(
    store: Any,
    owner: Any,
    card: Mapping[str, Any],
    *,
    once: bool,
    link: bool,
    out: TextIO,
    tty: bool,
) -> int:
    from vouch.job.family import family_as, family_code_as, family_events_as, view_link

    if link and _is_loopback_url(store.url):
        code = family_code_as(store, owner, card)
        print(
            f"Live page (this computer only, the link works once, within 2 minutes):\n"
            f"  {view_link(store, code)}",
            file=out,
            flush=True,
        )
    elif link:
        print(
            "The live page opens only on the computer that runs the vitals service.",
            file=out,
            flush=True,
        )
    if once:
        family = Family(family_as(store, owner, card))
        print("\n".join(family.render(tty, 10**6)), file=out, flush=True)
        return 0
    family: Optional[Family] = None  # type: ignore[no-redef]
    last_draw = 0.0
    dirty = False
    try:
        rows = os.get_terminal_size(out.fileno()).lines if tty else DEFAULT_ROWS
    except (OSError, ValueError, AttributeError):
        rows = DEFAULT_ROWS

    def draw() -> None:
        assert family is not None
        text = "\n".join(family.render(True if tty else False, rows))
        if tty:
            out.write("\x1b[H\x1b[2J" + text + "\n")
        else:
            out.write(text + "\n")
        out.flush()

    from vouch.job.family import StaleAnswer, StreamLost
    from vouch.job.vitals import NotConfirmed

    # After a pause (the terminal stopped, the computer asleep) the changes
    # waiting to be read have run out, or the stream went quiet. That is no
    # failed check: read the family again, signed and fresh. Only a change
    # that does not check out says NOT confirmed.
    late = 0
    try:
        while True:
            try:
                for _, name, data in family_events_as(store, owner, card):
                    if name == "snapshot":
                        seen = family.viewer if family is not None else None
                        family = Family(data)
                        family.viewer = family.viewer or seen
                        draw()
                        last_draw = time.monotonic()
                        late = 0
                        continue
                    if family is None:
                        continue
                    said = family.apply(name, data)
                    if not tty:
                        if said:
                            print(said, file=out, flush=True)
                        continue
                    dirty = True
                    if time.monotonic() - last_draw >= REDRAW_SECONDS:
                        draw()
                        last_draw, dirty = time.monotonic(), False
                if dirty and family is not None:
                    draw()
                break
            except (StaleAnswer, StreamLost) as e:
                late += 1
                if late > CATCH_UP_TRIES:
                    if isinstance(e, StaleAnswer):
                        raise NotConfirmed(
                            "the family read again is still not fresh: check this computer's "
                            "clock and the vitals service's"
                        ) from None
                    raise ValueError("the vitals service stopped answering") from None
                if not tty:
                    print(
                        "i Catching up: reading the family again from the vitals service.",
                        file=out,
                        flush=True,
                    )
    except KeyboardInterrupt:
        return 0
    print("The vitals service ended the stream.", file=out, flush=True)
    return 0


__all__ = ["Family", "short_did", "watch"]
