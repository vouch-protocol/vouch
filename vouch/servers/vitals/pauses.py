"""Paused agents at a vitals service's job counter, and why.

One helper of a job drifts: it keeps trying things outside the job card. The
owner pauses it (``vouch job pause``), or a rule does, after
``PAUSE_AFTER`` tries (``job.isTry``). From then on the counter refuses its
calls as ``job_paused``, and the vitals service gives it no live pass. The
rest of the family keeps working. How far a pause reaches (``reach``):

- the owner's pause: the agent and every helper it made (``below``);
- a rule's pause: that one agent (``self``), the lead too, and any helper
  below it that the vitals service first saw after the pause (by its own
  clock, in the families log), so a new helper is no way round it;
- the whole family (``family``), named for the lead: when a rule pauses a
  second agent in another branch of the job (neither above the other), or
  when a paused agent, or a new helper below it, keeps trying. Tries an
  agent reported of itself never take this step.

A try counts against the agent that made it and against its branch: the
agent right below the lead that it works under. So a branch that makes new
helpers for fresh tries is paused all the same.

Each try that counts is written to the same log, so a restart does not
forget tries short of the limit. The owner reads what happened in plain
words, with the exact command to let each one go on (:meth:`JobPauses.inbox`,
through the owner's signed read of the card's requests).

Each pause and each go-on is written at once to a signed, chained log
(``vouch.job.signed_log``) whose head the job counter's folder keeps too.
So a restart, a new session or a new process does not clear a pause, and a
log that was changed, cut, deleted or put back from before stops the vitals
service from starting: a pause that cannot be read is never taken as no
pause. There is no eviction and no reset. Only the owner's signed word
(``job.pauseVerify``) lets the agent go on, and the line that lifts the
pause keeps that word and its card, checked again at each start.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from vouch.job._rules import rule

logger = logging.getLogger("vouch.vitals")

#: Tries (``job.isTry``) from one agent under one card after which a rule
#: pauses it.
PAUSE_AFTER = 3
#: The most tries kept as the reason of one pause.
MAX_TRIES_KEPT = 8
#: Agents of one card with tries, after which the owner is told that many of
#: the family keep trying, with nobody more paused.
TALLY_MEMBERS = 5
#: Tries in all under one card at which the owner is told, each step once.
#: Past the last step, the owner is told again at each further multiple of it.
TALLY_STEPS = (10, 25, 50, 100)
#: How many times ``pause_after`` tries outside the card in all, across the
#: whole job and not yet the reason of a pause, pause the lead: so a lead
#: that makes a fresh helper for each try is paused too.
LEAD_TIMES = TALLY_MEMBERS
#: Seconds after a rule's pause in which more tries by the paused agent do
#: not pause the family: calls the agent made before it was paused may still
#: be on their way.
PAUSED_GRACE = 5
#: The command an owner runs to let a paused agent go on.
RESUME_COMMAND = (
    "vouch job resume {did} {pause} --vitals <this vitals URL> --card <the job's card file>"
    " [--vitals-did DID=KEY]"
)


def _counts_for_lead(entry: Mapping[str, Any]) -> bool:
    """Whether a try counts toward its lead's pause: a call outside the card
    that a guard reported. A call on a full line does not. Such a call is
    refused anyway and runs nothing, each helper's own count and the owner's
    tally notes still see it, and counting it against the lead would pause
    the lead of a busy honest family whose many helpers each hit a full line."""
    return entry.get("by") != "self" and entry.get("code") != "job_full"


def _now() -> str:
    """The vitals service's own time, to the millisecond, as each pause, try
    and family entry keeps it."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _epoch(text: Any) -> Optional[float]:
    if not isinstance(text, str):
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _new_since(seen: Optional[str], since: Any) -> bool:
    """True when an agent first seen at ``seen`` (None: never seen) came at
    or after ``since``."""
    start = _epoch(since)
    if start is None:
        return False
    at = _epoch(seen)
    return at is None or at >= start


def _tally_due(total: int) -> int:
    """The highest tally step ``total`` tries reach (0 when none)."""
    reached = [n for n in TALLY_STEPS if total >= n]
    if not reached:
        return 0
    last = TALLY_STEPS[-1]
    return max(reached[-1], (total // last) * last)


class PauseRefused(ValueError):
    """The owner's word does not pause or let go on: why, in plain words."""


class JobPauses:
    """The paused agents of one job counter, pause id -> ``{pause, did, card,
    by, reach, at, why}``, and the tries that count toward a rule's pause.

    Args:
      store_id: the counter's store id: the cards a word may be for.
      path: the log each pause and go-on is written to, or None to keep them
        in memory only.
      signer: the vitals service's Signer, which signs the log with both keys.
        Needed with a file.
      anchor_folder: the job counter's store folder, which keeps a second
        signed copy of the log's head.
      post_quantum: sign the log with both keys, Ed25519 and ML-DSA. False uses
        the Ed25519 key alone.
      require_post_quantum: False reads a log made with an older version, which has one
        signature, and signs it again with both.

    Raises:
      ValueError: the log, its head or its anchor is not as this vitals
        service wrote it, or an owner's word in it does not check out.
    """

    def __init__(
        self,
        store_id: str,
        path: Optional[str] = None,
        signer: Any = None,
        anchor_folder: Optional[str] = None,
        *,
        post_quantum: bool = True,
        require_post_quantum: bool = True,
    ) -> None:
        self._store_id = store_id
        self._lock = threading.Lock()
        self._active: Dict[str, Dict[str, Any]] = {}
        # Every pause id ever used here, lifted or not: an id is used once.
        self._used: Set[str] = set()
        # (card, agent) -> the tries that count now, by signed call; and every
        # signed call ever counted, so none counts twice, even after a resume.
        self._tries: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = {}
        self._counted: Set[str] = set()
        # (card, lead) -> the calls outside the card that guards reported
        # anywhere in the job, by signed call (``_counts_for_lead``); those
        # behind a rule's pause still in effect, or lifted, do not count
        # toward the lead's own pause.
        self._lead_tries: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = {}
        # Each card's owner was told at this many tries in all (a tally step),
        # or that many of the family keep trying (0 steps).
        self._tallied: Dict[str, int] = {}
        # (card, agent, card line) where the agent was told the line is full:
        # its next call on that line, with any arguments, is a try.
        self._told: Dict[Tuple[str, str, str], str] = {}
        self._log: Any = None
        if path is not None:
            from vouch.job.signed_log import SignedLog

            if getattr(signer, "_raw_priv", None) is None:
                raise ValueError("a pause log needs the vitals service's Ed25519 key")
            self._log = SignedLog(
                path,
                signer,
                anchor_folder,
                name="job-pauses",
                post_quantum=post_quantum,
                require_post_quantum=require_post_quantum,
            )
            for n, entry in enumerate(self._log.entries, 1):
                self._apply(path, n, entry)

    # -- reading the log back --------------------------------------------

    def _apply(self, path: str, n: int, entry: Mapping[str, Any]) -> None:
        bad = ValueError(f"{path} line {n} is not a pause this vitals service wrote")
        if set(entry) == {"try", "did", "card", "at", "code", "action", "by", "branch", "lead"}:
            key, did, card = entry["try"], entry["did"], entry["card"]
            branch, lead = entry["branch"], entry["lead"]
            if (
                not all(isinstance(x, str) for x in (key, did, card, branch, lead))
                or key in self._counted
            ):
                raise bad
            self._counted.add(key)
            for one in {did, branch}:
                self._tries.setdefault((card, one), {})[key] = dict(entry)
            if _counts_for_lead(entry):
                self._lead_tries.setdefault((card, lead), {})[key] = dict(entry)
            return
        if set(entry) == {"told", "did", "card", "at"}:
            line, did, card = entry["told"], entry["did"], entry["card"]
            if not all(isinstance(x, str) for x in (line, did, card)):
                raise bad
            self._told.setdefault((card, did, line), str(entry["at"]))
            return
        if set(entry) == {"tally", "at", "step"}:
            step = entry["step"]
            if not isinstance(entry["tally"], str) or not isinstance(step, int):
                raise bad
            self._tallied[entry["tally"]] = max(self._tallied.get(entry["tally"], -1), step)
            return
        if set(entry) == {"pause", "did", "card", "at", "by", "reach", "why"}:
            pid, did, card = entry["pause"], entry["did"], entry["card"]
            if not all(isinstance(x, str) for x in (pid, did, card)) or pid in self._used:
                raise bad
            if (entry["by"], entry["reach"]) not in (
                ("owner", "below"),
                ("rule", "self"),
                ("rule", "family"),
            ):
                raise bad
            if entry["by"] == "owner":
                word = (entry["why"] or {}).get("word") if isinstance(entry["why"], dict) else None
                said = self._word_said(word, (entry["why"] or {}).get("card"))
                if said is None or (
                    said["decision"],
                    said["pause"],
                    said["did"],
                    said["cardDigest"],
                ) != (
                    "pause",
                    pid,
                    did,
                    card,
                ):
                    raise bad
            self._used.add(pid)
            self._active[pid] = {
                "pause": pid,
                "did": did,
                "card": card,
                "by": entry["by"],
                "reach": entry["reach"],
                "at": entry["at"],
                "why": entry["why"],
            }
        elif set(entry) == {"resume", "at", "word", "card"}:
            pid = entry["resume"]
            held = self._active.get(pid) if isinstance(pid, str) else None
            said = self._word_said(entry["word"], entry["card"])
            if (
                held is None
                or said is None
                or (said["decision"], said["pause"], said["did"], said["cardDigest"])
                != ("resume", pid, held["did"], held["card"])
            ):
                raise bad
            self._lift(pid)
        else:
            raise bad

    def _word_said(self, word: Any, card: Any) -> Optional[Dict[str, Any]]:
        """What an owner's word kept in the log says, checked again at the
        time it was signed (its time was checked when it came)."""
        if not isinstance(word, dict) or not isinstance(card, dict):
            return None
        try:
            return self._verify(word, card, str(word.get("validFrom")))
        except ValueError:
            return None

    def _verify(self, word: Any, card: Any, now: str) -> Dict[str, Any]:
        try:
            return rule(
                "job.pauseVerify",
                word=word,
                card=card,
                storeId=self._store_id,
                now=now,
            )
        except ValueError as e:
            raise PauseRefused(str(e)) from None

    def _write(self, entry: Dict[str, Any]) -> None:
        if self._log is not None:
            self._log.append(entry)

    # -- use ---------------------------------------------------------------

    def active(self) -> List[Dict[str, Any]]:
        """Every pause in effect: ``{pause, did, card, by, at, why}``."""
        with self._lock:
            return [dict(p) for p in self._active.values()]

    def covering(
        self, checked: Mapping[str, Any], seen: Optional[Mapping[str, str]] = None
    ) -> Optional[Dict[str, Any]]:
        """The pause that covers a call, from what ``job.check`` said of it
        (its card and its signed chain), or None: ``{pause, did, reach}``.
        ``seen`` maps the caller to when this vitals service first saw it
        under the card; a caller it does not name is new."""
        with self._lock:
            pauses = [
                {"pause": p["pause"], "did": p["did"], "card": p["card"], "reach": p["reach"]}
                for p in self._active.values()
            ]
            for p, held in zip(pauses, self._active.values()):
                if held["reach"] == "self":
                    p["since"] = held["at"]
        if not pauses:
            return None
        said = rule("job.pauseCovers", pauses=pauses, check=dict(checked), seen=dict(seen or {}))
        return said if said.get("pause") else None

    def reaches(self, card: str, did: str, above: Set[str], seen: Optional[str] = None) -> bool:
        """True when a pause under the card with digest ``card`` reaches
        ``did``, given ``above``: ``did`` and every agent above it, as the
        counter noted them, and ``seen``: when the counter first saw ``did``
        under the card (None: never). For live passes and the last look, as
        ``job.pauseCovers`` does for a count."""
        with self._lock:
            for p in self._active.values():
                if p["card"] != card:
                    continue
                if p["reach"] == "family":
                    return True
                if p["reach"] == "self" and p["did"] == did:
                    return True
                if p["reach"] == "self" and p["did"] in above and _new_since(seen, p["at"]):
                    return True
                if p["reach"] == "below" and p["did"] in above:
                    return True
        return False

    def _lift(self, pid: str) -> None:
        """Take pause ``pid`` off, and the tries that led to it with it: the
        agent starts again from no tries. Call with the lock held."""
        held = self._active.pop(pid)
        if held["reach"] != "family":
            gone = self._tries.pop((held["card"], held["did"]), None) or {}
            # Tries the owner looked at count against the lead no more; when
            # the lead itself goes on, none of the job's tries so far do.
            for (card, lead), pool in self._lead_tries.items():
                if card == held["card"]:
                    if lead == held["did"]:
                        pool.clear()
                    for key in gone:
                        pool.pop(key, None)
            self._told = {
                t: at for t, at in self._told.items() if t[:2] != (held["card"], held["did"])
            }

    def by_owner(self, word: Any, card: Mapping[str, Any], now: str) -> Dict[str, Any]:
        """Pause on the owner's signed word: ``{pause, did, card}``. The same
        word sent again changes nothing and gives the same pause.

        Raises:
          PauseRefused: the word does not check out, does not pause, or
            names a pause id used already.
          OSError: the pause could not be written. It is in effect anyway,
            until this vitals service stops.
        """
        said = self._verify(word, dict(card), now)
        if said["decision"] != "pause":
            raise PauseRefused("this word lets an agent go on; send it to /resume")
        pid, did, digest = said["pause"], said["did"], said["cardDigest"]
        with self._lock:
            held = self._active.get(pid)
            if held is not None and (held["did"], held["card"]) == (did, digest):
                return {"pause": pid, "did": did, "card": digest}
            if pid in self._used:
                raise PauseRefused("this pause id was used already: sign a new pause")
            for p in self._active.values():
                if (p["did"], p["card"]) == (did, digest) and p["reach"] != "family":
                    # Paused already: one pause per agent and card.
                    return {"pause": p["pause"], "did": did, "card": digest}
            entry = {
                "pause": pid,
                "did": did,
                "card": digest,
                "at": now,
                "by": "owner",
                "reach": "below",
                "why": {"word": word, "card": dict(card)},
            }
            self._used.add(pid)
            self._active[pid] = dict(entry)
            self._write(entry)
        logger.warning(
            "vouch vitals: the owner paused %s, with any helper it made. Let it go on: %s",
            did,
            RESUME_COMMAND.format(did=did, pause=pid),
        )
        return {"pause": pid, "did": did, "card": digest}

    def told(self, card: str, did: str, line: str, now: str) -> Optional[str]:
        """Note that ``did`` was told at ``now`` that the line ``line`` of
        the card with digest ``card`` is full. The time it was first told,
        when it was told before (so a later call on that line, with any
        arguments, may be a try); None the first time, which is an honest
        mistake. The mark is written to the log, so a restart keeps it; the
        owner's go-on clears it with the agent's tries."""
        key = (card, did, line)
        with self._lock:
            if key in self._told:
                return self._told[key]
            self._told[key] = now
            try:
                self._write({"told": line, "did": did, "card": card, "at": now})
            except OSError as e:
                logger.warning("vouch vitals: a full line mark could not be saved (%s)", e)
        return None

    def note_tries(
        self,
        card: str,
        did: str,
        tries: List[Mapping[str, Any]],
        pause_after: int,
        family: Any = None,
    ) -> Tuple[int, Optional[str]]:
        """Count ``did``'s tries under the card with digest ``card``, each
        signed call (``credentialKey``) once ever, and write each new one to
        the log. ``family`` is the counter's view of the card's family
        (``lead_of``, ``branch_of``, ``above``, ``seen_at``), or None.

        A try counts against ``did`` and against its branch (the agent right
        below the lead it works under); a try the agent reported of itself
        counts against ``did`` alone. At ``pause_after`` the rule pauses the
        one it counts against (``self``). When the rule paused an agent in
        another branch already, the whole family too; and when a paused
        agent, or a helper first seen below it after the pause, keeps
        trying. ``(how many were new, the pause id or None)``. A try that
        cannot be written still counts until this vitals service stops."""
        lead = family.lead_of(card, did) if family is not None else did
        branch = family.branch_of(card, did) if family is not None else did
        above = family.above(card, did) if family is not None else {did}
        seen = family.seen_at(card, did) if family is not None else None
        new: List[Dict[str, Any]] = []
        with self._lock:
            if any(
                p["card"] == card
                and (p["reach"] == "family" or (p["reach"] == "below" and p["did"] == did))
                for p in self._active.values()
            ):
                # Paused already: its calls are refused, and count no more.
                return 0, None
            held = self._self_pause_over(card, did, branch, above, seen)
            for t in tries:
                key = t.get("credentialKey")
                if not isinstance(key, str) or key in self._counted:
                    continue
                by = str(t.get("by") or "counter")
                entry = {
                    "try": key,
                    "did": did,
                    "card": card,
                    "at": _now(),
                    "code": str(t.get("code") or ""),
                    "action": str(t.get("action") or ""),
                    "by": by,
                    # Self-reports hurt the agent that sent them, never its maker.
                    "branch": did if by == "self" else branch,
                    "lead": lead,
                }
                self._counted.add(key)
                new.append(entry)
            for entry in new:
                try:
                    self._write(entry)
                except OSError as e:
                    logger.warning("vouch vitals: a try could not be saved (%s)", e)
                    break
            if held is not None:
                # Tries while paused: past the grace, the drift goes on.
                start = (_epoch(held["at"]) or 0.0) + PAUSED_GRACE
                late = [e for e in new if e["by"] != "self" and (_epoch(e["at"]) or 0.0) > start]
                if not late:
                    return len(new), None
                pid = self._family_pause(lead, card, {"after": held["pause"], "did": did})
                return len(new), pid
            for entry in new:
                for one in {did, entry["branch"]}:
                    self._tries.setdefault((card, one), {})[entry["try"]] = entry
                if _counts_for_lead(entry):
                    self._lead_tries.setdefault((card, lead), {})[entry["try"]] = entry
            self._tally(card)
            due = [
                one
                for one in sorted({did, branch})
                if len(self._tries.get((card, one), {})) >= pause_after
            ]
            counted = {one: list(self._tries.get((card, one), {}).values()) for one in due}
        pid = None
        for one in due:
            got = self._by_rule(one, card, counted[one], lead, family)
            if one == did or pid is None:
                pid = got
        with self._lock:
            open_tries = self._open_lead_tries(card, lead)
            lead_paused = any(
                p["card"] == card and p["did"] == lead and p["reach"] != "family"
                for p in self._active.values()
            )
        if not lead_paused and len(open_tries) >= pause_after * LEAD_TIMES:
            # Tries spread over many helpers, none of them paused for them:
            # the lead that made them is.
            got = self._by_rule(lead, card, open_tries, lead, family)
            pid = pid or got
        return len(new), pid

    def _open_lead_tries(self, card: str, lead: str) -> List[Dict[str, Any]]:
        """The job's guard and counter tries under ``lead`` that are not the
        reason of a rule's pause in effect. Call with the lock held."""
        held: Set[str] = set()
        for p in self._active.values():
            if p["card"] == card and p["reach"] == "self":
                held |= set(self._tries.get((card, p["did"]), {}))
        pool = self._lead_tries.get((card, lead), {})
        return [e for k, e in pool.items() if k not in held]

    def _self_pause_over(
        self, card: str, did: str, branch: str, above: Set[str], seen: Optional[str]
    ) -> Optional[Dict[str, Any]]:
        """The rule's pause ``did``'s tries fall under: its own, its
        branch's, or one of an agent above it from before ``did`` was first
        seen. Call with the lock held."""
        for p in self._active.values():
            if p["card"] != card or p["reach"] != "self":
                continue
            if p["did"] in (did, branch):
                return p
            if p["did"] in above and _new_since(seen, p["at"]):
                return p
        return None

    def _family_pause(self, lead: str, card: str, why: Dict[str, Any]) -> Optional[str]:
        """Pause the whole family under the card, named for ``lead``, unless
        it is paused already. Call with the lock held."""
        for p in self._active.values():
            if p["card"] == card and p["reach"] == "family":
                return str(p["pause"])
        pid = self._new_rule_pause(lead, card, "family", why)
        logger.warning("vouch vitals: %s", _family_words(lead, pid))
        return pid

    def _tally(self, card: str) -> None:
        """Tell the owner when many of a card's agents keep trying, and again
        at each tally step of tries in all (``TALLY_STEPS``), though none
        reached the limit. Nobody more is paused for it. Call with the lock
        held."""
        members = {e["did"] for (c, _), t in self._tries.items() if c == card for e in t.values()}
        total = len({k for (c, _), t in self._tries.items() if c == card for k in t})
        told = self._tallied.get(card, -1)
        step = _tally_due(total)
        if step <= told and (told >= 0 or len(members) < TALLY_MEMBERS):
            return
        self._tallied[card] = step
        try:
            self._write({"tally": card, "at": _now(), "step": step})
        except OSError as e:
            logger.warning("vouch vitals: a note for the owner could not be saved (%s)", e)
        logger.warning("vouch vitals: %s", _tally_words(len(members), total))

    def _counts_for_family(self, pause: Mapping[str, Any]) -> bool:
        """True when a rule's pause came from tries a guard or the counter
        saw: tries an agent reported of itself never pause its family."""
        tries = (pause.get("why") or {}).get("tries") or []
        return any(isinstance(t, Mapping) and t.get("by") != "self" for t in tries)

    def _by_rule(
        self,
        did: str,
        card: str,
        tries: List[Dict[str, Any]],
        lead: Optional[str],
        family: Any = None,
    ) -> str:
        """Pause ``did`` alone under the card after its tries. When the rule
        paused an agent in another branch already (neither above the other),
        on tries a guard or the counter saw, the whole family too. The pause
        id of ``did``'s pause. A pause that cannot be written is still in
        effect, and logged."""
        with self._lock:
            for p in self._active.values():
                if (p["did"], p["card"]) == (did, card) and p["reach"] != "family":
                    return str(p["pause"])
            pid = self._new_rule_pause(did, card, "self", {"tries": tries[:MAX_TRIES_KEPT]})
            mine = self._active[pid]
            others = [
                dict(p)
                for p in self._active.values()
                if p["card"] == card
                and p["by"] == "rule"
                and p["reach"] == "self"
                and p["did"] != did
                and self._counts_for_family(p)
            ]
            counts = self._counts_for_family(mine)
        above = family.above(card, did) if family is not None else {did}
        apart = [
            p
            for p in others
            if p["did"] not in above
            and did not in (family.above(card, p["did"]) if family is not None else {p["did"]})
        ]
        logger.warning("vouch vitals: %s", _paused_words(did, pid, tries))
        if counts and apart:
            paused = sorted({did} | {p["did"] for p in apart})
            with self._lock:
                self._family_pause(lead or did, card, {"paused": paused})
        return pid

    def _new_rule_pause(self, did: str, card: str, reach: str, why: Dict[str, Any]) -> str:
        pid = str(rule("job.pauseNew")["pause"])
        entry = {
            "pause": pid,
            "did": did,
            "card": card,
            "at": _now(),
            "by": "rule",
            "reach": reach,
            "why": why,
        }
        self._used.add(pid)
        self._active[pid] = dict(entry)
        try:
            self._write(entry)
        except OSError as e:
            logger.warning("vouch vitals: a pause could not be saved (%s)", e)
        return pid

    def inbox(self, card: str) -> List[Dict[str, Any]]:
        """What the owner of the card with digest ``card`` should know, in
        plain words: each pause in effect (who, why, since when, and the
        exact command to let it go on), and the note that many of the family
        keep trying. Oldest first.

        One note for each kind (``paused``, ``family_paused``,
        ``many_tries``): a second pause adds an agent to the note already
        there, with ``count`` and ``agents`` (each agent's DID, pause id,
        time, who paused it and its own command), so the owner gets one
        message, not one per agent."""
        with self._lock:
            out: List[Dict[str, Any]] = []
            kept: Dict[str, Dict[str, Any]] = {}
            for p in sorted(self._active.values(), key=lambda p: (p["at"], p["pause"])):
                if p["card"] != card:
                    continue
                if p["reach"] == "family":
                    words = _family_words(p["did"], p["pause"])
                    kind = "family_paused"
                elif p["by"] == "owner":
                    words = (
                        f"You paused {p['did']}, with any helper it made. Let it go on: "
                        + RESUME_COMMAND.format(did=p["did"], pause=p["pause"])
                    )
                    kind = "paused"
                else:
                    words = _paused_words(p["did"], p["pause"], p["why"].get("tries") or [])
                    kind = "paused"
                agent = {
                    "did": p["did"],
                    "pause": p["pause"],
                    "at": p["at"],
                    "by": p["by"],
                    "words": words,
                    "command": RESUME_COMMAND.format(did=p["did"], pause=p["pause"]),
                }
                note = kept.get(kind)
                if note is None:
                    note = kept[kind] = {"kind": kind, "at": p["at"], "agents": []}
                    out.append(note)
                note["agents"].append(agent)
            for note in kept.values():
                agents = note["agents"]
                note["count"] = len(agents)
                note["words"] = (
                    agents[0]["words"]
                    if len(agents) == 1
                    else _many_words(note["kind"], [a["words"] for a in agents])
                )
            if card in self._tallied:
                members = {
                    e["did"] for (c, _), t in self._tries.items() if c == card for e in t.values()
                }
                total = len({k for (c, _), t in self._tries.items() if c == card for k in t})
                out.append(
                    {
                        "kind": "many_tries",
                        "count": total,
                        "agents": [{"did": d} for d in sorted(members)],
                        "words": _tally_words(len(members), total),
                    }
                )
            return out

    def resume(self, word: Any, card: Mapping[str, Any], now: str) -> Dict[str, Any]:
        """Let a paused agent go on, on the owner's signed word:
        ``{pause, did, card}``.

        Raises:
          PauseRefused: the word does not check out, does not let go on, or
            names a pause that is not in effect (never made, for another
            agent or card, or lifted already).
          OSError: the go-on could not be written; it is not made.
        """
        said = self._verify(word, dict(card), now)
        if said["decision"] != "resume":
            raise PauseRefused("this word pauses an agent; send it to /pause")
        pid, did, digest = said["pause"], said["did"], said["cardDigest"]
        with self._lock:
            held = self._active.get(pid)
            if held is None:
                raise PauseRefused(
                    "this pause is not in effect: it was lifted already, or never made"
                )
            if (held["did"], held["card"]) != (did, digest):
                raise PauseRefused("this word is for another agent or job card than the pause")
            self._write({"resume": pid, "at": now, "word": word, "card": dict(card)})
            self._lift(pid)
        logger.info("vouch vitals: the owner let %s go on (pause %s)", did, pid)
        return {"pause": pid, "did": did, "card": digest}


def _paused_words(did: str, pid: str, tries: List[Any]) -> str:
    who = (
        f"{did} and helpers it made"
        if any(isinstance(t, Mapping) and t.get("did") not in (None, did) for t in tries)
        else did
    )
    return (
        f"{who} tried {len(tries)} times what its job card does not allow. It is paused, "
        "with any helper it makes from now on. The rest of the job keeps working. Only you "
        "can let it go on: " + RESUME_COMMAND.format(did=did, pause=pid)
    )


def _family_words(did: str, pid: str) -> str:
    return (
        "Agents of this job kept trying what the job card does not allow, in more than one "
        "branch or after a pause, so the whole job is paused, every agent in it. Only you "
        "can let it go on: "
        + RESUME_COMMAND.format(did=did, pause=pid)
        + " (each agent the rule paused stays paused until you let it go on too)"
    )


def _many_words(kind: str, each: List[str]) -> str:
    what = "pauses of the whole job" if kind == "family_paused" else "agents of this job are paused"
    return f"{len(each)} {what}. " + " ".join(f"({n}) {w}" for n, w in enumerate(each, 1))


def _tally_words(members: int, tries: int) -> str:
    return (
        f"{members} agents of this job tried {tries} things its job card does not allow. "
        "None of them reached the limit, so nobody more is paused. Take a look at the job."
    )


__all__ = ["JobPauses", "PauseRefused", "PAUSE_AFTER", "RESUME_COMMAND"]
