"""The job counter: where a card's limited lines are counted for the whole
family of agents.

Two stores are provided. Both run the core's decision (``job.takeStep``), so
they decide exactly as every other language does.

- :class:`FileJobStore` keeps the counts in one folder, by default
  ``~/.vouch/jobs/<store id>/``. Every guard on the computer shares it,
  whatever language it is written in. ``vouch job`` makes it.
- :class:`MemoryJobStore` keeps them in this process, for tests and for a
  single server.

A store answers ``take`` for a limited or ask-first call and ``free`` for a
free call. Each answer goes to ``job.answer``, which turns it into the
guard's decision and its words. A store that cannot answer says
"unavailable", and the call is refused: nothing is ever spent on a guess.
"""

from __future__ import annotations

import os
import threading
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from vouch.job._rules import jobs_folder, new_ids, now_text, rule

#: The file in a job's store folder that holds its signed card.
CARD_FILE = "card.json"


class JobStore:
    """What a guard needs from a job counter. ``store_id`` is the id a card's
    ``countedAt.store`` names."""

    store_id: str

    def take(
        self,
        checked: Mapping[str, Any],
        arguments: Mapping[str, Any],
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Take the counts one limited or ask-first call needs, in one locked
        step, at ``now`` (a protocol time; default: the clock):
        ``{answer, full?, request?}``. An owner's approval counts only when
        it checks out at that time."""
        raise NotImplementedError

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        """For a free call: ``{answer: "allowed" | "stopped"}``."""
        raise NotImplementedError

    def stop(
        self,
        stop: Optional[Mapping[str, Any]] = None,
        card: Optional[Mapping[str, Any]] = None,
        now: Optional[str] = None,
    ) -> None:
        """Stop every card counted here, free lines too.

        With ``stop``, the owner's signed stop file (``vouch revoke`` writes
        one), the store stops that one card, when the file checks out against
        ``card`` at ``now`` and the card is counted here. This is how a stop
        reaches a device that counts on its own. A stop someone signed for a
        card of their own stops only that card."""
        raise NotImplementedError

    def read(self) -> Dict[str, Any]:
        """The counts, the requests and the family."""
        raise NotImplementedError

    def approve(
        self,
        n: int,
        approval: Mapping[str, Any],
        card: Mapping[str, Any],
        now: Optional[str] = None,
    ) -> None:
        """Keep the owner's approval of request ``n``, once the core has
        checked it is the card owner's yes to that very call."""
        raise NotImplementedError


class FileJobStore(JobStore):
    """The counter in one folder on this computer.

    Args:
      store_id: the store's id (``st_...``), as the card's ``countedAt.store``.
      folder: the store's folder. Default ``$VOUCH_DIR/jobs/<store_id>``.
      create: make the store. Without it, a store that is not there refuses
        every job call.
    """

    def __init__(self, store_id: str, folder: Optional[str] = None, *, create: bool = False):
        self.store_id = store_id
        self.folder = os.path.abspath(folder or os.path.join(jobs_folder(), store_id))
        if create:
            os.makedirs(os.path.dirname(self.folder), mode=0o700, exist_ok=True)
            rule("job.storeOpen", folder=self.folder, storeId=store_id, create=True)

    def take(
        self,
        checked: Mapping[str, Any],
        arguments: Mapping[str, Any],
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        from vouch.guard._resource import json_ready

        try:
            return rule(
                "job.storeTake",
                folder=self.folder,
                check=dict(checked),
                arguments=json_ready(dict(arguments)),
                now=now or now_text(),
            )
        except ValueError as e:
            return {"answer": "unavailable", "why": str(e)}

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        try:
            return rule("job.storeFree", folder=self.folder, check=dict(checked))
        except ValueError as e:
            return {"answer": "unavailable", "why": str(e)}

    def stop(
        self,
        stop: Optional[Mapping[str, Any]] = None,
        card: Optional[Mapping[str, Any]] = None,
        now: Optional[str] = None,
    ) -> None:
        if stop is None:
            rule("job.storeStop", folder=self.folder, storeId=self.store_id)
            return
        rule(
            "job.storeStop",
            folder=self.folder,
            storeId=self.store_id,
            stop=dict(stop),
            card=dict(card or {}),
            now=now or now_text(),
        )

    def keep_card(self, card: Mapping[str, Any]) -> str:
        """Keep the signed card beside its counts, for ``vouch job`` to show
        and for ``vouch job approve``. Returns its path."""
        import json

        path = os.path.join(self.folder, CARD_FILE)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(card, f, indent=2)
        return path

    def read(self) -> Dict[str, Any]:
        return rule("job.storeRead", folder=self.folder, storeId=self.store_id)

    def approve(
        self,
        n: int,
        approval: Mapping[str, Any],
        card: Mapping[str, Any],
        now: Optional[str] = None,
    ) -> None:
        rule(
            "job.storeApprove",
            folder=self.folder,
            storeId=self.store_id,
            n=n,
            approval=dict(approval),
            card=dict(card),
            now=now or now_text(),
        )


class MemoryJobStore(JobStore):
    """The counter in this process: one lock around the core's decision.

    Every decision is the core's (``job.takeStep``): this class only keeps
    what the core says to keep, so it counts, files requests and checks
    approvals exactly as the file store and every other language do.

    A device that counts on its own (a store the card lists in
    ``countedAt.alone``) counts only its share of each line here, and gives a
    request an id worked out from the request itself, so the owner's yes can
    travel to it as a file.

    A store in memory forgets everything when the process ends: its counts,
    its stops and the yeses it used. So each one has its own ``boot`` text,
    and it goes into the id of every request filed at a device on its own: a
    yes signed for a request before a restart names an id that no longer
    exists, and is no yes. Apply the owner's stop files again when the
    process starts. A ``FileJobStore`` keeps its state, and needs none of it.

    Args:
      store_id: the id the card counts at (``countedAt.store``, or one of
        ``countedAt.alone``). Default: a new one.
      boot: this start's own text. Default: a new random one. Give ``""``
        only when what this store holds is kept across restarts some other
        way.
    """

    def __init__(self, store_id: Optional[str] = None, boot: Optional[str] = None):
        self.store_id = store_id or new_ids()["storeId"]
        self.boot = new_ids()["cardId"] if boot is None else boot
        self._lock = threading.Lock()
        self._lines: Dict[str, Dict[str, Any]] = {}
        self._creds: Set[str] = set()
        self._requests: List[Dict[str, Any]] = []
        self._calls: Dict[str, int] = {}
        self._approvals: Dict[str, Dict[str, Any]] = {}
        self._used: Set[str] = set()
        self._members: Dict[str, Dict[str, Any]] = {}
        self._stopped = False
        self._stopped_cards: Set[str] = set()

    def _stopped_for(self, checked: Mapping[str, Any]) -> bool:
        """True when calls under the card of ``checked`` may not run here."""
        return self._stopped or checked.get("cardDigest") in self._stopped_cards

    def _open(self, key: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """The open request kept under a request key, and its approval."""
        n = self._calls.get(key)
        if n is None:
            return None, None
        request = self._requests[n - 1]
        if request["requestId"] in self._used:
            return None, None
        return request, self._approvals.get(request["requestId"])

    def _record_members(self, checked: Mapping[str, Any]) -> None:
        for member in checked.get("family") or []:
            did = member.get("did")
            if isinstance(did, str):
                self._members.setdefault(did, dict(member))

    def take(
        self,
        checked: Mapping[str, Any],
        arguments: Mapping[str, Any],
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        from vouch.guard._resource import json_ready

        if _counting_store(checked) != self.store_id:
            return {"answer": "wrong_store"}
        key = str(checked.get("requestKey"))
        with self._lock:
            stored: Dict[str, Any] = {}
            for take in checked.get("takes") or []:
                line = self._lines.get(take["keyHex"], {"n": 0, "total": 0, "values": set()})
                entry: Dict[str, Any] = {"n": line["n"], "total": line["total"]}
                if take.get("valueDigest") is not None:
                    entry["valueSeen"] = take["valueDigest"] in line["values"]
                stored[take["keyHex"]] = entry
            request, approval = self._open(key)
            step = rule(
                "job.takeStep",
                check=dict(checked),
                arguments=json_ready(dict(arguments)),
                stored=stored,
                credentialSeen=checked.get("credentialKey") in self._creds,
                request=request,
                approval=approval,
                stopped=self._stopped_for(checked),
                now=now or now_text(),
            )
            out: Dict[str, Any] = {"answer": step["answer"]}
            if "full" in step:
                out["full"] = step["full"]
            if step["answer"] == "allowed":
                used = step.get("useApproval")
                if used is not None:
                    self._used.add(used)
                    self._calls.pop(key, None)
                    out["usedApproval"] = used
                for write in step["writes"]:
                    line = self._lines.setdefault(
                        write["keyHex"], {"n": 0, "total": 0, "values": set()}
                    )
                    line["n"], line["total"] = write["n"], write["total"]
                    if write.get("value") is not None:
                        line["values"].add(write["value"])
                self._creds.add(str(checked.get("credentialKey")))
            elif "newRequest" in step:
                n = len(self._requests) + 1
                made = step["newRequest"]
                if made.get("store") is not None:
                    # At a device on its own the id comes from the request.
                    request_id = rule(
                        "job.requestId",
                        cardDigest=made["cardDigest"],
                        store=made["store"],
                        requestKey=key,
                        n=n,
                        boot=self.boot,
                    )["requestId"]
                else:
                    request_id = new_ids()["cardId"]
                self._requests.append({**made, "n": n, "requestId": request_id})
                self._calls[key] = n
                out["request"] = n
            elif "request" in step:
                out["request"] = step["request"]
            self._record_members(checked)
            return out

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        if _counting_store(checked) != self.store_id:
            return {"answer": "wrong_store"}
        with self._lock:
            if self._stopped_for(checked):
                return {"answer": "stopped"}
            self._record_members(checked)
            return {"answer": "allowed"}

    def stop(
        self,
        stop: Optional[Mapping[str, Any]] = None,
        card: Optional[Mapping[str, Any]] = None,
        now: Optional[str] = None,
    ) -> None:
        if stop is not None:
            # A signed stop ends the card it was signed for, and no other.
            digest = rule(
                "job.stopVerify",
                stop=dict(stop),
                card=dict(card or {}),
                storeId=self.store_id,
                now=now or now_text(),
            )["cardDigest"]
            with self._lock:
                self._stopped_cards.add(digest)
            return
        with self._lock:
            self._stopped = True

    def read(self) -> Dict[str, Any]:
        with self._lock:
            requests = []
            for r in self._requests:
                copy = dict(r)
                copy["approved"] = r["requestId"] in self._approvals
                copy["used"] = r["requestId"] in self._used
                requests.append(copy)
            out: Dict[str, Any] = {
                "storeId": self.store_id,
                "stopped": self._stopped,
                "lines": [
                    {"keyHex": k, "n": v["n"], "total": v["total"], "values": len(v["values"])}
                    for k, v in sorted(self._lines.items())
                ],
                "requests": requests,
                "members": [self._members[d] for d in sorted(self._members)],
            }
            if self._stopped_cards:
                out["stoppedCards"] = sorted(self._stopped_cards)
            return out

    def approve(
        self,
        n: int,
        approval: Mapping[str, Any],
        card: Mapping[str, Any],
        now: Optional[str] = None,
    ) -> None:
        when = now or now_text()
        with self._lock:
            if not 1 <= n <= len(self._requests):
                raise ValueError(f"there is no request {n}")
            request = self._requests[n - 1]
            if self._stopped_for(request):
                raise ValueError("this job was stopped, so nothing can be approved")
            rule(
                "approval.verify",
                approval=dict(approval),
                card=dict(card),
                request=request,
                now=when,
            )
            rid = request["requestId"]
            if rid in self._used:
                raise ValueError(f"request {n} was approved and used already")
            kept = self._approvals.get(rid)
            if kept is not None:
                try:
                    rule(
                        "approval.verify", approval=kept, card=dict(card), request=request, now=when
                    )
                except ValueError:
                    pass  # it ran out: the new yes takes its place
                else:
                    raise ValueError(f"request {n} is approved already")
            self._approvals[rid] = dict(approval)


def _counting_store(checked: Mapping[str, Any]) -> Any:
    """The store a check is counted at: a device's own store when it counts
    on its own, else the card's hub."""
    return checked.get("countStore") or checked.get("cardStore")


__all__ = ["CARD_FILE", "FileJobStore", "JobStore", "MemoryJobStore"]
