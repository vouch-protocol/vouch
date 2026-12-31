"""Agents a vitals service gives no job pass any more, and why.

A vitals service stops giving job passes to an agent when it sees two
holders of the agent's key: two sessions with session keys live at once,
two sessions that follow one session, or a session that beats on after it
handed over or ended. The freeze keeps what showed it (the signed
heartbeats).

With a file, each freeze is written at once to a signed, chained log
(``vouch.job.signed_log``) whose head is also kept in the job counter's
folder, so it outlives a restart, and a log that was changed, cut, deleted
or put back from before stops the vitals service from starting: a freeze
that cannot be read is never taken as no freeze. Only the owner's signed
word lifts a freeze, and the line that lifts it keeps that word, checked
again at each start.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Set

from vouch.exceptions import VouchError
from vouch.job.signed_log import SignedLog, digest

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


class FreezeChanged(VouchError):
    """The freeze is not the one the owner's word was checked against: it
    was lifted and a new one came in meanwhile. The word lifts only the
    freeze it names, so the new one stays."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _digest(value: Any) -> str:
    return digest(value)


def proof_digest(proof: Any) -> str:
    """The digest an owner's unfreeze word names: SHA-256 hex over the JCS of
    the freeze proof."""
    return _digest(proof)


class JobFreezes:
    """The frozen agents of one vitals service: did -> what froze it.

    Args:
      path: the log each freeze and unfreeze is written to
        (``vouch.job.signed_log``), or None to keep them in memory only.
      signer: the vitals service's Signer (Ed25519), which signs the log.
        Needed with a file.
      owner_key: ``did -> Ed25519PublicKey`` for owners that are not
        did:key, to check each unfreeze word again at start.
      anchor_folder: the job counter's store folder, which keeps a second
        signed copy of the log's head. Needed with a file.

    Raises:
      ValueError: the log, its head or its anchor is not as this vitals
        service wrote it, or an unfreeze in it does not check out.
    """

    def __init__(
        self,
        path: Optional[str] = None,
        signer: Any = None,
        owner_key: Optional[Callable[[str], Any]] = None,
        anchor_folder: Optional[str] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._frozen: Dict[str, Any] = {}
        self._used_words: Set[str] = set()
        self._owner_key = owner_key
        self._log: Optional[SignedLog] = None
        if path is not None:
            if getattr(signer, "_raw_priv", None) is None:
                raise ValueError("a job pass freeze file needs the vitals service's Ed25519 key")
            if not anchor_folder:
                raise ValueError("a job pass freeze file needs the job counter's folder")
            self._log = SignedLog(path, signer, anchor_folder, name="job-freezes")
            for n, entry in enumerate(self._log.entries, 1):
                self._apply(path, n, entry)

    def _apply(self, path: str, n: int, held: Dict[str, Any]) -> None:
        bad = ValueError(f"{path} line {n} is not a job pass freeze this vitals service wrote")
        did = held.get("did")
        if not isinstance(did, str):
            raise bad
        if set(held) == {"did", "at", "proof"} and isinstance(held["proof"], dict):
            self._frozen[did] = held["proof"]
        elif set(held) == {"did", "at", "word", "card"}:
            proof = self._frozen.get(did)
            if proof is None or not self._word_lifts(held["word"], did, proof):
                raise bad
            self._used_words.add(str(held["word"].get("id")))
            del self._frozen[did]
        else:
            raise bad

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
        if self._log is not None:
            self._log.append(body)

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

    def unfreeze(self, did: str, word: Dict[str, Any], card: str, proof: str) -> bool:
        """Lift the freeze of ``did`` on ``word``, the owner's signed word
        for it, checked by the caller, under the card with digest ``card``.
        ``proof`` is the digest of the freeze the word was checked against
        (``proof_digest``): only that freeze is lifted. True when it was
        frozen.

        Raises:
          FreezeChanged: ``did`` is frozen by another proof now, or the word
            lifted a freeze already; nothing is lifted.
          OSError: the unfreeze could not be written; it is not made.
        """
        with self._lock:
            if did not in self._frozen:
                return False
            # Checked again here, under the lock: between the caller's check
            # and now, another word may have lifted the freeze and a new one
            # come in. This word names the old one only.
            if proof_digest(self._frozen[did]) != proof or str(word.get("id")) in self._used_words:
                raise FreezeChanged(f"the job pass freeze of {did} changed; nothing was lifted")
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


__all__ = ["FreezeChanged", "JobFreezes", "UNFREEZE_ACTION", "proof_digest"]
