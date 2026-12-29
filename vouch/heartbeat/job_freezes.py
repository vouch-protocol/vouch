"""Agents a vitals service gives no job pass any more, and why.

A vitals service stops giving job passes to an agent when it sees two
holders of the agent's key: two sessions with session keys live at once,
two sessions that follow one session, or a session that beats on after it
handed over or ended. The freeze keeps what showed it (the signed
heartbeats).

With a file, each freeze is written there at once, so it outlives a
restart. Each line is signed by the vitals service and names the digest of
the line before it, and a head file next to it names the last line. So a
line that was changed, taken out or added by hand, an emptied or deleted
file, or a head that does not match, stops the vitals service from
starting: a freeze that cannot be read is never taken as no freeze. Only the
owner's signed word lifts a freeze, and the line that lifts it keeps that
word, checked again at each start.

Someone who may delete every file of the vitals service (the file and its
head together) can still forget its freezes, as they can forget its counts.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Set

logger = logging.getLogger("vouch.vitals")

#: The most agents kept frozen at once. Past it a new freeze is still kept,
#: and logged.
MAX_FROZEN = 100_000
#: The largest proof kept with one freeze, in bytes of its JSON.
MAX_PROOF_BYTES = 64 * 1024
#: The action of the owner's signed word that lifts a job pass freeze. Its
#: resource is ``agents/<did>/<proof digest>``: one word lifts one freeze.
UNFREEZE_ACTION = "unfreeze_job_passes"
#: The command an owner runs to lift a freeze.
UNFREEZE_COMMAND = (
    "vouch job unfreeze {did} --vitals <this vitals URL> --card <the job's card file>"
)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canon(value: Any) -> bytes:
    from vouch.crypto import jcs

    return jcs.canonicalize(value)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canon(value)).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("not a signature")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def proof_digest(proof: Any) -> str:
    """The digest an owner's unfreeze word names: SHA-256 hex over the JCS of
    the freeze proof."""
    return _digest(proof)


class JobFreezes:
    """The frozen agents of one vitals service: did -> what froze it.

    Args:
      path: the file each freeze and unfreeze is written to, or None to keep
        them in memory only. Its head is ``path + ".head"``.
      signer: the vitals service's Signer (Ed25519), which signs each line.
        Needed with a file.
      owner_key: ``did -> Ed25519PublicKey`` for owners that are not
        did:key, to check each unfreeze word again at start.

    Raises:
      ValueError: the file, or its head, is not as this vitals service wrote
        it.
    """

    def __init__(
        self,
        path: Optional[str] = None,
        signer: Any = None,
        owner_key: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self._path = path
        self._head_path = None if path is None else path + ".head"
        self._lock = threading.Lock()
        self._frozen: Dict[str, Any] = {}
        self._used_words: Set[str] = set()
        self._n = 0
        self._last = ""
        self._owner_key = owner_key
        self._key = None
        if path is not None:
            raw = getattr(signer, "_raw_priv", None)
            if raw is None:
                raise ValueError("a job pass freeze file needs the vitals service's Ed25519 key")
            self._key = raw
            self._load(path)

    # -- the file ---------------------------------------------------------

    def _sign(self, body: Dict[str, Any]) -> str:
        assert self._key is not None
        return _b64(self._key.sign(_canon(body)))

    def _signed_by_us(self, body: Dict[str, Any], sig: Any) -> bool:
        from cryptography.exceptions import InvalidSignature

        assert self._key is not None
        try:
            self._key.public_key().verify(_unb64(sig), _canon(body))
        except (InvalidSignature, ValueError, TypeError):
            return False
        return True

    def _load(self, path: str) -> None:
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = [line for line in f.read().splitlines() if line.strip()]
        except FileNotFoundError:
            lines = None
        head = self._read_head()
        if lines is None and head is None:
            return
        if head is None:
            raise ValueError(f"{path} has no head file next to it, so it cannot be trusted")
        if not lines and head.get("n"):
            raise ValueError(f"{path} is gone or empty, but its head names {head['n']} lines")
        for n, line in enumerate(lines or [], 1):
            self._apply(path, n, line)
        if (head.get("n"), head.get("last")) != (self._n, self._last):
            raise ValueError(f"{path} does not end where its head says it does")

    def _read_head(self) -> Optional[Dict[str, Any]]:
        assert self._head_path is not None
        try:
            with open(self._head_path, "r", encoding="utf-8") as f:
                held = json.loads(f.read())
        except FileNotFoundError:
            return None
        except ValueError:
            raise ValueError(f"{self._head_path} is not a head this vitals service wrote") from None
        if not isinstance(held, dict) or set(held) != {"n", "last", "sig"}:
            raise ValueError(f"{self._head_path} is not a head this vitals service wrote")
        body = {"n": held["n"], "last": held["last"]}
        if not self._signed_by_us(body, held["sig"]):
            raise ValueError(f"{self._head_path} is not a head this vitals service wrote")
        return body

    def _apply(self, path: str, n: int, line: str) -> None:
        bad = ValueError(f"{path} line {n} is not a job pass freeze this vitals service wrote")
        try:
            held = json.loads(line)
        except ValueError:
            raise bad from None
        if not isinstance(held, dict) or "sig" not in held:
            raise bad
        sig = held.pop("sig")
        if held.get("n") != n or held.get("prev") != self._last:
            raise bad
        if not self._signed_by_us(held, sig) or not isinstance(held.get("did"), str):
            raise bad
        did = held["did"]
        if set(held) == {"n", "prev", "did", "at", "proof"} and isinstance(held["proof"], dict):
            self._frozen[did] = held["proof"]
        elif set(held) == {"n", "prev", "did", "at", "word", "card"}:
            proof = self._frozen.get(did)
            if proof is None or not self._word_lifts(held["word"], did, proof):
                raise bad
            self._used_words.add(str(held["word"].get("id")))
            del self._frozen[did]
        else:
            raise bad
        self._n = n
        self._last = _digest(dict(held, sig=sig))

    def _word_lifts(self, word: Any, did: str, proof: Any) -> bool:
        """Whether ``word`` is a credential signed by its issuer for lifting
        this very freeze (the time is not checked again: it was checked when
        it came)."""
        from vouch.crypto.data_integrity import verify_proof

        if not isinstance(word, dict):
            return False
        subject = word.get("credentialSubject") or {}
        intent = subject.get("intent") if isinstance(subject, dict) else None
        if not isinstance(intent, dict):
            return False
        if intent.get("action") != UNFREEZE_ACTION or intent.get("resource") != (
            f"agents/{did}/{proof_digest(proof)}"
        ):
            return False
        issuer = word.get("issuer")
        issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
        key = _public_key_of(issuer, self._owner_key)
        try:
            return key is not None and verify_proof(word, key)
        except ValueError:
            return False

    def _write(self, body: Dict[str, Any]) -> None:
        if self._path is None:
            return
        body = dict(body, n=self._n + 1, prev=self._last)
        line = dict(body, sig=self._sign(body))
        text = json.dumps(line, sort_keys=True, separators=(",", ":")) + "\n"
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, text.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        self._n, self._last = body["n"], _digest(line)
        head = {"n": self._n, "last": self._last}
        assert self._head_path is not None
        temp = self._head_path + ".new"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(dict(head, sig=self._sign(head))).encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, self._head_path)

    # -- use --------------------------------------------------------------

    def __contains__(self, did: object) -> bool:
        with self._lock:
            return did in self._frozen

    def proof(self, did: str) -> Optional[Any]:
        """What froze ``did``, or None when it is not frozen."""
        with self._lock:
            return self._frozen.get(did)

    def word_used(self, word_id: Any) -> bool:
        """Whether an unfreeze word with this id lifted a freeze already."""
        with self._lock:
            return str(word_id) in self._used_words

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
            "(%s). If the agent crashed and came back while its old session still looked "
            "live, this is that. Only the owner's signed word lifts it: %s",
            did,
            proof.get("kind"),
            UNFREEZE_COMMAND.format(did=did),
        )

    def unfreeze(self, did: str, word: Dict[str, Any], card: str) -> bool:
        """Lift the freeze of ``did`` on ``word``, the owner's signed word
        for it, checked by the caller, under the card with digest ``card``.
        True when it was frozen.

        Raises:
          OSError: the unfreeze could not be written; it is not made.
        """
        with self._lock:
            if did not in self._frozen:
                return False
            self._write({"did": did, "at": _now(), "word": word, "card": card})
            del self._frozen[did]
            self._used_words.add(str(word.get("id")))
        logger.info("vouch vitals: the owner lifted the job pass freeze of %s", did)
        return True


def _public_key_of(did: Any, resolver: Optional[Callable[[str], Any]]) -> Any:
    if not isinstance(did, str):
        return None
    if did.startswith("did:key:"):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        from vouch.crypto.multikey import decode

        try:
            algorithm, raw = decode(did[len("did:key:") :].split("#")[0])
        except (ValueError, TypeError):
            return None
        return Ed25519PublicKey.from_public_bytes(raw) if algorithm.lower() == "ed25519" else None
    try:
        return resolver(did) if resolver is not None else None
    except Exception:  # noqa: BLE001 - a key that cannot be found checks nothing
        return None


__all__ = ["JobFreezes", "UNFREEZE_ACTION", "proof_digest"]
