"""An append-only log a vitals service signs, for what must outlive a restart.

Each line is one JSON entry with ``n`` (1, 2, 3...), ``prev`` (the digest of
the line before, "" for the first) and ``sig``: the vitals service's Ed25519
signature over the line without ``sig``. The head, ``{n, last}`` (the count
and the digest of the last line), is signed and kept twice: in a file next
to the log, and in the job counter's store folder
(``<store folder>/anchors/<name>.json``).

At start the log is read again, and each of these stops the start: a line
changed, added or taken out, a log or head that is gone or emptied, a head
that does not match the log, and an anchor that does not match the head. So
an older log and head put back together is caught by the anchor, and the
counter's folder must be rolled back too. Someone who may roll back every
file of the vitals service at once can still do that, as they can with its
counts.

Used for the agents the vitals service gives no job pass
(``vouch.heartbeat.job_freezes``) and for each job's family at the counter.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from typing import Any, Dict, List, Optional

#: The members the log adds to each entry.
LOG_MEMBERS = ("n", "prev", "sig")


def _canon(value: Any) -> bytes:
    from vouch.crypto import jcs

    return jcs.canonicalize(value)


def digest(value: Any) -> str:
    """SHA-256 hex over the JCS of ``value``."""
    return hashlib.sha256(_canon(value)).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("not a signature")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _write_whole(path: str, text: str) -> None:
    temp = path + ".new"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, path)


class SignedLog:
    """One signed, chained log (see the module).

    Args:
      path: the log file. Its head is ``path + ".head"``.
      signer: the vitals service's Signer with an Ed25519 key.
      anchor_folder: the job counter's store folder, for the second copy of
        the head; None keeps the head next to the log only.
      name: the anchor's name in that folder (letters, digits, ``-``, ``_``).

    Raises:
      ValueError: the log, its head or its anchor is not as this vitals
        service wrote it.
    """

    def __init__(
        self,
        path: str,
        signer: Any,
        anchor_folder: Optional[str] = None,
        name: str = "log",
    ) -> None:
        key = getattr(signer, "_raw_priv", None)
        if key is None:
            raise ValueError("a signed log needs the vitals service's Ed25519 key")
        if not name or not all(c.isalnum() or c in "-_" for c in name):
            raise ValueError("a signed log's name is letters, digits, - and _")
        self._key = key
        self._path = path
        self._head_path = path + ".head"
        self._anchor_path = (
            None
            if anchor_folder is None
            else os.path.join(anchor_folder, "anchors", name + ".json")
        )
        self._lock = threading.Lock()
        self._n = 0
        self._last = ""
        self.entries: List[Dict[str, Any]] = []
        self._load()

    # -- signing -----------------------------------------------------------

    def _sign(self, body: Dict[str, Any]) -> str:
        return _b64(self._key.sign(_canon(body)))

    def _ours(self, body: Dict[str, Any], sig: Any) -> bool:
        from cryptography.exceptions import InvalidSignature

        try:
            self._key.public_key().verify(_unb64(sig), _canon(body))
        except (InvalidSignature, ValueError, TypeError):
            return False
        return True

    # -- reading -----------------------------------------------------------

    def _read_head(self, path: Optional[str], what: str) -> Optional[Dict[str, Any]]:
        if path is None:
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                held = json.loads(f.read())
        except FileNotFoundError:
            return None
        except ValueError:
            raise ValueError(f"{path} is not a {what} this vitals service wrote") from None
        if not isinstance(held, dict) or set(held) != {"n", "last", "sig"}:
            raise ValueError(f"{path} is not a {what} this vitals service wrote")
        body = {"n": held["n"], "last": held["last"]}
        if not self._ours(body, held["sig"]):
            raise ValueError(f"{path} is not a {what} this vitals service wrote")
        return body

    def _load(self) -> None:
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                lines: Optional[List[str]] = [x for x in f.read().splitlines() if x.strip()]
        except FileNotFoundError:
            lines = None
        head = self._read_head(self._head_path, "head")
        anchor = self._read_head(self._anchor_path, "anchor")
        if lines is None and head is None and anchor is None:
            return
        if head is None:
            raise ValueError(f"{self._path} has no head next to it, so it cannot be trusted")
        if self._anchor_path is not None and anchor != head:
            raise ValueError(
                f"{self._path} and its head are not the ones the job counter's folder names: "
                "they were put back, or the folder was"
            )
        if not lines and head.get("n"):
            raise ValueError(f"{self._path} is gone or empty, but its head names {head['n']} lines")
        for n, line in enumerate(lines or [], 1):
            self.entries.append(self._read_line(n, line))
        if (head.get("n"), head.get("last")) != (self._n, self._last):
            raise ValueError(f"{self._path} does not end where its head says it does")

    def _read_line(self, n: int, line: str) -> Dict[str, Any]:
        bad = ValueError(f"{self._path} line {n} is not one this vitals service wrote")
        try:
            held = json.loads(line)
        except ValueError:
            raise bad from None
        if not isinstance(held, dict) or "sig" not in held:
            raise bad
        sig = held.pop("sig")
        if held.get("n") != n or held.get("prev") != self._last or not self._ours(held, sig):
            raise bad
        self._n = n
        self._last = digest(dict(held, sig=sig))
        return {k: v for k, v in held.items() if k not in LOG_MEMBERS}

    # -- writing -----------------------------------------------------------

    def append(self, entry: Dict[str, Any]) -> None:
        """Write one entry: the line, then the head, then the anchor, each
        on disk before the next.

        Raises:
          OSError: it could not be written. A start after a write cut short
            refuses until the operator looks.
        """
        if any(k in entry for k in LOG_MEMBERS):
            raise ValueError("an entry may not hold n, prev or sig")
        with self._lock:
            body = dict(entry, n=self._n + 1, prev=self._last)
            line = dict(body, sig=self._sign(body))
            text = json.dumps(line, sort_keys=True, separators=(",", ":")) + "\n"
            fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, text.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            self._n, self._last = body["n"], digest(line)
            head = {"n": self._n, "last": self._last}
            head_text = json.dumps(dict(head, sig=self._sign(head)))
            _write_whole(self._head_path, head_text)
            if self._anchor_path is not None:
                os.makedirs(os.path.dirname(self._anchor_path), mode=0o700, exist_ok=True)
                _write_whole(self._anchor_path, head_text)
            self.entries.append(dict(entry))


__all__ = ["SignedLog", "digest"]
