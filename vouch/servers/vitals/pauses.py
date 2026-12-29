"""Paused agents at a vitals service's job counter, and why.

One helper of a job drifts: it keeps trying things outside the job card. The
owner pauses it (``vouch job pause``), or a rule does, after
``PAUSE_AFTER`` tries (``job.isTry``). From then on the counter refuses the
calls of that agent, and of every helper it made, as ``job_paused``, and the
vitals service gives them no live pass. The rest of the family keeps
working.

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
from typing import Any, Dict, List, Mapping, Optional, Set

from vouch.job._rules import rule

logger = logging.getLogger("vouch.vitals")

#: Tries (``job.isTry``) from one agent under one card after which a rule
#: pauses it.
PAUSE_AFTER = 3
#: The most tries kept as the reason of one pause.
MAX_TRIES_KEPT = 8
#: The command an owner runs to let a paused agent go on.
RESUME_COMMAND = (
    "vouch job resume {did} {pause} --vitals <this vitals URL> --card <the job's card file>"
)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PauseRefused(ValueError):
    """The owner's word does not pause or let go on: why, in plain words."""


class JobPauses:
    """The paused agents of one job counter: pause id -> ``{pause, did, card,
    by, why}``.

    Args:
      store_id: the counter's store id: the cards a word may be for.
      path: the log each pause and go-on is written to, or None to keep them
        in memory only.
      signer: the vitals service's Signer (Ed25519), which signs the log.
        Needed with a file.
      anchor_folder: the job counter's store folder, which keeps a second
        signed copy of the log's head.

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
    ) -> None:
        self._store_id = store_id
        self._lock = threading.Lock()
        self._active: Dict[str, Dict[str, Any]] = {}
        # Every pause id ever used here, lifted or not: an id is used once.
        self._used: Set[str] = set()
        self._log: Any = None
        if path is not None:
            from vouch.job.signed_log import SignedLog

            if getattr(signer, "_raw_priv", None) is None:
                raise ValueError("a pause log needs the vitals service's Ed25519 key")
            self._log = SignedLog(path, signer, anchor_folder, name="job-pauses")
            for n, entry in enumerate(self._log.entries, 1):
                self._apply(path, n, entry)

    # -- reading the log back --------------------------------------------

    def _apply(self, path: str, n: int, entry: Mapping[str, Any]) -> None:
        bad = ValueError(f"{path} line {n} is not a pause this vitals service wrote")
        if set(entry) == {"pause", "did", "card", "at", "by", "why"}:
            pid, did, card = entry["pause"], entry["did"], entry["card"]
            if not all(isinstance(x, str) for x in (pid, did, card)) or pid in self._used:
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
            elif entry["by"] != "rule":
                raise bad
            self._used.add(pid)
            self._active[pid] = {
                "pause": pid,
                "did": did,
                "card": card,
                "by": entry["by"],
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
            del self._active[pid]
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

    def covering(self, checked: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        """The pause that covers a call, from what ``job.check`` said of it
        (its card and its signed chain), or None."""
        with self._lock:
            pauses = [
                {"pause": p["pause"], "did": p["did"], "card": p["card"]}
                for p in self._active.values()
            ]
        if not pauses:
            return None
        said = rule("job.pauseCovers", pauses=pauses, check=dict(checked))
        return said if said.get("pause") else None

    def paused_dids(self, card: str) -> Set[str]:
        """The agents paused under the card with digest ``card``."""
        with self._lock:
            return {p["did"] for p in self._active.values() if p["card"] == card}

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
                if (p["did"], p["card"]) == (did, digest):
                    # Paused already: one pause per agent and card.
                    return {"pause": p["pause"], "did": did, "card": digest}
            entry = {
                "pause": pid,
                "did": did,
                "card": digest,
                "at": now,
                "by": "owner",
                "why": {"word": word, "card": dict(card)},
            }
            self._used.add(pid)
            self._active[pid] = dict(entry)
            self._write(entry)
        logger.warning("vouch vitals: the owner paused %s under job card %s", did, digest)
        return {"pause": pid, "did": did, "card": digest}

    def by_rule(self, did: str, card: str, tries: List[Dict[str, Any]]) -> str:
        """Pause ``did`` under the card with digest ``card`` after its tries,
        and say so in plain words. The pause id; the one in effect already
        when the agent is paused. A pause that cannot be written is still in
        effect, and logged."""
        with self._lock:
            for p in self._active.values():
                if (p["did"], p["card"]) == (did, card):
                    return str(p["pause"])
            pid = str(rule("job.pauseNew")["pause"])
            entry = {
                "pause": pid,
                "did": did,
                "card": card,
                "at": _now(),
                "by": "rule",
                "why": {"tries": tries[:MAX_TRIES_KEPT]},
            }
            self._used.add(pid)
            self._active[pid] = dict(entry)
            try:
                self._write(entry)
            except OSError as e:
                logger.warning("vouch vitals: a pause could not be saved (%s)", e)
        logger.warning(
            "vouch vitals: %s tried %d times what its job card does not allow. It is paused, "
            "with any helper it made. The rest of the job keeps working. Only the owner can "
            "let it go on: %s",
            did,
            len(tries),
            RESUME_COMMAND.format(did=did, pause=pid),
        )
        return pid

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
            del self._active[pid]
        logger.info("vouch vitals: the owner let %s go on (pause %s)", did, pid)
        return {"pause": pid, "did": did, "card": digest}


__all__ = ["JobPauses", "PauseRefused", "PAUSE_AFTER", "RESUME_COMMAND"]
