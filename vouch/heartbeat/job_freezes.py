"""Agents a vitals service gives no job pass any more, and why.

A vitals service stops giving job passes to an agent when it sees two
holders of the agent's key: two sessions that follow one session, or a
session that beats on after the session that followed it showed its last
secret. The freeze keeps what showed it (the signed heartbeats). With a
file, each freeze is written there at once, so it outlives a restart, and
only the owner's signed word lifts it (``unfreeze``). A file with a line this
module did not write stops the vitals service from starting: a freeze that
cannot be read is never taken as no freeze.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional

logger = logging.getLogger("vouch.vitals")

#: The most agents kept frozen at once. Past it a new freeze is still kept in
#: memory, and the file says so.
MAX_FROZEN = 100_000
#: The largest proof kept with one freeze, in bytes of its JSON.
MAX_PROOF_BYTES = 64 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class JobFreezes:
    """The frozen agents of one vitals service: did -> what froze it.

    Args:
      path: the file each freeze and unfreeze is written to, or None to keep
        them in memory only.

    Raises:
      ValueError: the file holds a line this module did not write.
    """

    def __init__(self, path: Optional[str] = None) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._frozen: Dict[str, Any] = {}
        if path is not None:
            self._load(path)

    def _load(self, path: str) -> None:
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            return
        for n, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                held = json.loads(line)
            except ValueError:
                raise ValueError(f"{path} line {n} is not a job pass freeze") from None
            if not isinstance(held, dict) or not isinstance(held.get("did"), str):
                raise ValueError(f"{path} line {n} is not a job pass freeze")
            if set(held) == {"did", "at", "proof"} and isinstance(held["proof"], dict):
                self._frozen[held["did"]] = held["proof"]
            elif set(held) == {"did", "at", "unfrozenBy"} and isinstance(held["unfrozenBy"], str):
                self._frozen.pop(held["did"], None)
            else:
                raise ValueError(f"{path} line {n} is not a job pass freeze")

    def _write(self, line: Dict[str, Any]) -> None:
        if self._path is None:
            return
        text = json.dumps(line, sort_keys=True, separators=(",", ":")) + "\n"
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, text.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def __contains__(self, did: object) -> bool:
        with self._lock:
            return did in self._frozen

    def proof(self, did: str) -> Optional[Any]:
        """What froze ``did``, or None when it is not frozen."""
        with self._lock:
            return self._frozen.get(did)

    def add(self, did: str, proof: Dict[str, Any]) -> None:
        """Freeze ``did``, keeping ``proof``. A freeze that cannot be written
        is still kept in memory, and logged."""
        if len(json.dumps(proof)) > MAX_PROOF_BYTES:
            proof = {"kind": proof.get("kind"), "cut": True}
        with self._lock:
            if did in self._frozen:
                return
            self._frozen[did] = proof
            if len(self._frozen) > MAX_FROZEN:
                logger.warning("vouch vitals: more than %d agents are frozen", MAX_FROZEN)
            try:
                self._write({"did": did, "at": _now(), "proof": proof})
            except OSError as e:
                logger.warning("vouch vitals: a job pass freeze could not be saved (%s)", e)
        logger.warning(
            "vouch vitals: %s gets no job pass from now on: two holders of its key were seen "
            "(%s). Only the owner's signed word lifts it.",
            did,
            proof.get("kind"),
        )

    def unfreeze(self, did: str, by: str) -> bool:
        """Lift the freeze of ``did``: the owner's word, checked by the
        caller, whose credential id is ``by``. True when it was frozen.

        Raises:
          OSError: the unfreeze could not be written; it is not made.
        """
        with self._lock:
            if did not in self._frozen:
                return False
            self._write({"did": did, "at": _now(), "unfrozenBy": by})
            del self._frozen[did]
        logger.info("vouch vitals: the owner lifted the job pass freeze of %s", did)
        return True


__all__ = ["JobFreezes"]
