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
from typing import Any, Dict, List, Mapping, Optional, Set

from vouch.job._rules import jobs_folder, new_ids, now_text, rule


class JobStore:
    """What a guard needs from a job counter. ``store_id`` is the id a card's
    ``countedAt.store`` names."""

    store_id: str

    def take(self, checked: Mapping[str, Any], arguments: Mapping[str, Any]) -> Dict[str, Any]:
        """Take the counts one limited or ask-first call needs, in one locked
        step: ``{answer, full?, request?}``."""
        raise NotImplementedError

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        """For a free call: ``{answer: "allowed" | "stopped"}``."""
        raise NotImplementedError

    def stop(self) -> None:
        """Stop every card counted here, free lines too."""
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

    def take(self, checked: Mapping[str, Any], arguments: Mapping[str, Any]) -> Dict[str, Any]:
        from vouch.guard._resource import json_ready

        try:
            return rule(
                "job.storeTake",
                folder=self.folder,
                check=dict(checked),
                arguments=json_ready(dict(arguments)),
            )
        except ValueError as e:
            return {"answer": "unavailable", "why": str(e)}

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        try:
            return rule("job.storeFree", folder=self.folder, check=dict(checked))
        except ValueError as e:
            return {"answer": "unavailable", "why": str(e)}

    def stop(self) -> None:
        rule("job.storeStop", folder=self.folder, storeId=self.store_id)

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

    Args:
      store_id: the id a card's ``countedAt.store`` names. Default: a new one.
    """

    def __init__(self, store_id: Optional[str] = None):
        self.store_id = store_id or new_ids()["storeId"]
        self._lock = threading.Lock()
        self._lines: Dict[str, Dict[str, Any]] = {}
        self._creds: Set[str] = set()
        self._requests: List[Dict[str, Any]] = []
        self._calls: Dict[str, int] = {}
        self._approvals: Dict[str, Dict[str, Any]] = {}
        self._used: Set[str] = set()
        self._members: Dict[str, Dict[str, Any]] = {}
        self._stopped = False

    def _open_request(self, call: str) -> Optional[Dict[str, Any]]:
        n = self._calls.get(call)
        if n is None:
            return None
        request = self._requests[n - 1]
        return None if request["requestId"] in self._used else request

    def _record_members(self, checked: Mapping[str, Any]) -> None:
        family = list(checked.get("family") or [])
        caller = checked.get("caller")
        if caller and not any(m.get("did") == caller for m in family):
            parent = family[-1].get("did") if family else None
            family.append({"did": caller, "parent": parent})
        for member in family:
            did = member.get("did")
            if isinstance(did, str):
                self._members.setdefault(did, dict(member))

    def take(self, checked: Mapping[str, Any], arguments: Mapping[str, Any]) -> Dict[str, Any]:
        if checked.get("cardStore") != self.store_id:
            return {"answer": "wrong_store"}
        takes = list(checked.get("takes") or [])
        call = str(checked.get("callDigest"))
        with self._lock:
            stored: Dict[str, Any] = {}
            for take in takes:
                line = self._lines.get(take["keyHex"], {"n": 0, "total": 0, "values": set()})
                entry: Dict[str, Any] = {"n": line["n"], "total": line["total"]}
                if take.get("valueDigest") is not None:
                    entry["valueSeen"] = take["valueDigest"] in line["values"]
                stored[take["keyHex"]] = entry
            open_request = self._open_request(call)
            approval = None
            if open_request is not None and open_request["requestId"] in self._approvals:
                approval = {"requestId": open_request["requestId"]}
            step = rule(
                "job.takeStep",
                takes=takes,
                stored=stored,
                credentialSeen=checked.get("credentialKey") in self._creds,
                approval=approval,
                stopped=self._stopped,
            )
            out: Dict[str, Any] = {"answer": step["answer"]}
            if "full" in step:
                out["full"] = step["full"]
            if step["answer"] == "allowed":
                used = step.get("useApproval")
                if used is not None:
                    self._used.add(used)
                    self._calls.pop(call, None)
                    out["usedApproval"] = used
                for write in step["writes"]:
                    line = self._lines.setdefault(
                        write["keyHex"], {"n": 0, "total": 0, "values": set()}
                    )
                    line["n"], line["total"] = write["n"], write["total"]
                    if write.get("value") is not None:
                        line["values"].add(write["value"])
                self._creds.add(str(checked.get("credentialKey")))
            elif step.get("fileRequest"):
                out["request"] = self._file_request(checked, arguments, step)
            self._record_members(checked)
            return out

    def _file_request(
        self, checked: Mapping[str, Any], arguments: Mapping[str, Any], step: Mapping[str, Any]
    ) -> int:
        call = str(checked.get("callDigest"))
        found = self._open_request(call)
        if found is not None:
            return int(found["n"])
        n = len(self._requests) + 1
        line = (step.get("full") or {}).get("lineId") or (checked.get("takes") or [{}])[0].get(
            "lineId"
        )
        self._requests.append(
            {
                "n": n,
                "requestId": new_ids()["cardId"],
                "kind": "ask" if step["answer"] == "need_approval" else "full",
                "lineId": line,
                "callDigest": call,
                "cardDigest": checked.get("cardDigest"),
                "cardId": checked.get("cardId"),
                "action": checked.get("action"),
                "target": checked.get("target"),
                "arguments": dict(arguments),
                "caller": checked.get("caller"),
                "title": checked.get("title"),
            }
        )
        self._calls[call] = n
        return n

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        if checked.get("cardStore") != self.store_id:
            return {"answer": "wrong_store"}
        with self._lock:
            if self._stopped:
                return {"answer": "stopped"}
            self._record_members(checked)
            return {"answer": "allowed"}

    def stop(self) -> None:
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
            return {
                "storeId": self.store_id,
                "stopped": self._stopped,
                "lines": [
                    {"keyHex": k, "n": v["n"], "total": v["total"], "values": len(v["values"])}
                    for k, v in sorted(self._lines.items())
                ],
                "requests": requests,
                "members": [self._members[d] for d in sorted(self._members)],
            }

    def approve(
        self,
        n: int,
        approval: Mapping[str, Any],
        card: Mapping[str, Any],
        now: Optional[str] = None,
    ) -> None:
        with self._lock:
            if not 1 <= n <= len(self._requests):
                raise ValueError(f"there is no request {n}")
            if self._stopped:
                raise ValueError("this job was stopped, so nothing can be approved")
            request = self._requests[n - 1]
            rule(
                "approval.verify",
                approval=dict(approval),
                card=dict(card),
                request=request,
                now=now or now_text(),
            )
            rid = request["requestId"]
            if rid in self._used:
                raise ValueError(f"request {n} was approved and used already")
            if rid in self._approvals:
                raise ValueError(f"request {n} is approved already")
            self._approvals[rid] = dict(approval)


def store_for(store_id: str) -> FileJobStore:
    """The file store this computer keeps for ``store_id``."""
    return FileJobStore(store_id)


__all__ = ["FileJobStore", "JobStore", "MemoryJobStore", "store_for"]
