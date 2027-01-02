"""An append-only log a vitals service signs, for what must outlive a restart.

Each line is one JSON entry with ``n`` (1, 2, 3...), ``prev`` (the digest of
the line before, "" for the first) and ``sig``: the vitals service's Ed25519
signature over the line without ``sig``. The head, ``{n, last}`` (the count
and the digest of the last line), is signed and kept twice: in a file next
to the log, and in the job counter's store folder
(``<store folder>/anchors/<name>.json``). The head carries two signatures,
Ed25519 (``sig``) and ML-DSA (``mldsaSig``). Each line holds the digest of the
line before and the head holds the last one, so both cover every line.

At start the log is read again, and each of these stops the start: a line
changed, added or taken out, a log or head that is gone or emptied, a head
that does not match the log, and an anchor that does not match the head. A
last line cut short (no line end), from a write that stopped half way, is
cut off: its head was never written, so nothing it said was ever used. So
an older log and head put back together is caught by the anchor, and the
counter's folder must be rolled back too. Someone who may roll back every
file of the vitals service at once can still do that, as they can with its
counts.

Used for the agents the vitals service gives no job pass
(``vouch.heartbeat.job_freezes``), the paused agents
(``vouch.servers.vitals.pauses``), each job's family at the counter, and each
card's family record for its owner's view (``vouch.servers.vitals.family``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from vouch._durable import fsync_dir as _fsync_dir
from vouch._durable import make_folders as _make_folders
from vouch.crypto.record_proofs import check_rule

#: The members the log adds to each entry.
LOG_MEMBERS = ("n", "prev", "sig")
#: How to read a log with one signature, and how to go on with one key.
READ_ONE = "require_post_quantum=False (vouch vitals --no-require-post-quantum-logs)"
SIGN_WITH_ONE = "For a vitals service: vouch vitals --no-post-quantum-logs"


def _canon(value: Any) -> bytes:
    from vouch.crypto import jcs

    return jcs.canonicalize(value)


def digest(value: Any) -> str:
    """SHA-256 hex over the JCS of ``value``."""
    return hashlib.sha256(_canon(value)).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


#: A head with no ML-DSA signature (``mldsaSig`` absent, not null).
_NONE = object()


def _unb64(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("not a signature")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _write_whole(path: str, text: str, durable: bool = True) -> None:
    temp = path + ".new"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
        if durable:
            os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, path)
    if durable:
        _fsync_dir(os.path.dirname(path))


class OneSignatureError(ValueError):
    """The log's head has one signature, and the reader asks for two."""


class SignedLog:
    """One signed, chained log (see the module).

    Args:
      path: the log file. Its head is ``path + ".head"``.
      signer: the vitals service's Signer, with its Ed25519 and ML-DSA keys.
      anchor_folder: the job counter's store folder, for the second copy of
        the head. Required: a head kept only next to the log can be put back
        with it.
      name: the anchor's name in that folder (letters, digits, ``-``, ``_``).
      each: called with each entry as it is read at start, in order; then
        the entries are not kept in ``entries``, for a log too long to hold.
      durable: write each part to disk (fsync) before the next. False is
        for a record only people read: after a power cut it may not start,
        so its reader must set it aside and start again.
      post_quantum: sign the head with both keys. False signs, and reads, with
        the Ed25519 key alone.
      require_post_quantum: the head must carry both signatures. False takes a
        head with one, for a log made with an older version, and signs it again with
        both, so it is needed once.

    Raises:
      OneSignatureError: the head has one signature. It says how to read it.
      ValueError: the log, its head or its anchor is not as this vitals
        service wrote it.
    """

    def __init__(
        self,
        path: str,
        signer: Any,
        anchor_folder: str,
        name: str = "log",
        each: Optional[Callable[[Dict[str, Any]], None]] = None,
        durable: bool = True,
        *,
        post_quantum: bool = True,
        require_post_quantum: bool = True,
    ) -> None:
        both = check_rule(post_quantum, "post_quantum")
        self._require_both = check_rule(require_post_quantum) and both
        key = getattr(signer, "_raw_priv", None)
        if key is None:
            raise ValueError("a signed log needs the vitals service's Ed25519 key")
        if not isinstance(anchor_folder, str) or not anchor_folder:
            raise ValueError("a signed log needs the job counter's folder for its anchor")
        if not name or not all(c.isalnum() or c in "-_" for c in name):
            raise ValueError("a signed log's name is letters, digits, - and _")
        self._mldsa: Optional[Tuple[bytes, bytes]] = None
        if both:
            try:
                signer._ensure_mldsa_keypair()
            except ValueError as e:
                raise ValueError(f"{e} {SIGN_WITH_ONE}") from None
            self._mldsa = (signer._mldsa_public, signer._mldsa_secret)
        # The service's own ML-DSA key, when it holds one: a second signature
        # that is there is checked with it, even when one is enough.
        own = self._mldsa[0] if self._mldsa is not None else getattr(signer, "_mldsa_public", None)
        self._mldsa_public: Optional[bytes] = own
        self._key = key
        self._path = path
        self._head_path = path + ".head"
        self._anchor_path = os.path.join(anchor_folder, "anchors", name + ".json")
        self._lock = threading.Lock()
        self._n = 0
        self._last = ""
        self._keep = each is None
        self._durable = durable
        self.entries: List[Dict[str, Any]] = []
        self._sign_again = False
        self._load(each)
        if self._sign_again:
            self._write_head()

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

    def _check_second(self, path: str, body: Dict[str, Any], sig: Any) -> bool:
        """Whether the head's ML-DSA signature is this service's own. With one
        signature enough, a head may have none, but one that is there must
        hold under the service's ML-DSA key when it has one.

        Raises:
          OneSignatureError: there is none, and both are asked for.
        """
        from vouch import _core

        if not self._require_both:
            self._sign_again = True
            if sig is _NONE or self._mldsa_public is None:
                return True
        elif sig is _NONE:
            raise OneSignatureError(
                f"{path} has one signature and needs two. Logs made with an older version have one. "
                f"To read it, use: {READ_ONE}"
            )
        assert self._mldsa_public is not None
        try:
            raw = _unb64(sig)
        except (ValueError, TypeError):
            return False
        return _core.mldsa_verify_proof(self._mldsa_public, _canon(body), raw)

    def _write_head(self) -> None:
        """The head and its copy, signed for the last line."""
        from vouch import _core

        head = {"n": self._n, "last": self._last}
        signed = dict(head, sig=self._sign(head))
        if self._mldsa is not None:
            signed["mldsaSig"] = _b64(_core.mldsa_sign_proof(self._mldsa[1], _canon(head)))
        text = json.dumps(signed)
        _write_whole(self._head_path, text, self._durable)
        _make_folders(os.path.dirname(self._anchor_path), self._durable)
        _write_whole(self._anchor_path, text, self._durable)

    # -- reading -----------------------------------------------------------

    def _read_head(self, path: str, what: str) -> Optional[Dict[str, Any]]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                held = json.loads(f.read())
        except FileNotFoundError:
            return None
        except ValueError:
            raise ValueError(f"{path} is not a {what} this vitals service wrote") from None
        if not isinstance(held, dict) or set(held) - {"mldsaSig"} != {"n", "last", "sig"}:
            raise ValueError(f"{path} is not a {what} this vitals service wrote")
        body = {"n": held["n"], "last": held["last"]}
        if not self._ours(body, held["sig"]) or not self._check_second(
            path, body, held.get("mldsaSig", _NONE)
        ):
            raise ValueError(f"{path} is not a {what} this vitals service wrote")
        return body

    def _load(self, each: Optional[Callable[[Dict[str, Any]], None]]) -> None:
        torn = 0
        try:
            with open(self._path, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            lines: Optional[List[str]] = None
        else:
            if raw and not raw.endswith(b"\n"):
                # A write cut short: the line never ended, so its head was
                # never written. It is cut off once the rest checks out.
                torn = len(raw) - (raw.rfind(b"\n") + 1)
                raw = raw[: len(raw) - torn]
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError(f"{self._path} is not a log this vitals service wrote") from None
            lines = [x for x in text.splitlines() if x.strip()]
        head = self._read_head(self._head_path, "head")
        anchor = self._read_head(self._anchor_path, "anchor")
        if lines is None and head is None and anchor is None:
            return
        if head is None:
            raise ValueError(f"{self._path} has no head next to it, so it cannot be trusted")
        if anchor != head:
            raise ValueError(
                f"{self._path} and its head are not the ones the job counter's folder names: "
                "they were put back, or the folder was"
            )
        if not lines and head.get("n"):
            raise ValueError(f"{self._path} is gone or empty, but its head names {head['n']} lines")
        for n, line in enumerate(lines or [], 1):
            entry = self._read_line(n, line)
            if each is not None:
                each(entry)
            else:
                self.entries.append(entry)
        if (head.get("n"), head.get("last")) != (self._n, self._last):
            raise ValueError(f"{self._path} does not end where its head says it does")
        if torn:
            os.truncate(self._path, os.path.getsize(self._path) - torn)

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
            made = not os.path.exists(self._path)
            fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, text.encode("utf-8"))
                if self._durable:
                    os.fsync(fd)
            finally:
                os.close(fd)
            if made and self._durable:
                # The log's own name, on disk before the head names its line.
                _fsync_dir(os.path.dirname(self._path))
            self._n, self._last = body["n"], digest(line)
            self._write_head()
            if self._keep:
                self.entries.append(dict(entry))

    @property
    def count(self) -> int:
        """How many lines the log holds."""
        return self._n

    def paths(self) -> List[str]:
        """The log, its head and its anchor, as files."""
        return [self._path, self._head_path, self._anchor_path]


__all__ = ["OneSignatureError", "SignedLog", "digest"]
