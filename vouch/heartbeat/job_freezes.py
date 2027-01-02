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
again at each start with the owner's pinned keys, else with the ones its DID
says it has. A word that no longer checks out, such as after the owner
changed its key, lifts nothing: the freeze stays, and the log says so.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Set

from vouch.exceptions import VouchError
from vouch.job._owner_proofs import issuer_of, proofs_hold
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
    " [--vitals-did DID=KEY]"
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
      signer: the vitals service's Signer, which signs the log with both keys.
        Needed with a file.
      owner_key: ``did -> Ed25519PublicKey`` for owners that are not
        did:key and not pinned, to check each unfreeze word again at start.
      anchor_folder: the job counter's store folder, which keeps a second
        signed copy of the log's head. Needed with a file.
      owner_keys: the owners' pinned keys, as the job counter takes them:
        ``{did: {"ed25519": "z...", "mldsa": "u..."}}``. A pinned ML-DSA key
        always needs its proof.
      post_quantum: sign the log with both keys, Ed25519 and ML-DSA. False uses
        the Ed25519 key alone.
      require_post_quantum: False reads a log made with an older version, which has one
        signature, and signs it again with both.

    Raises:
      ValueError: the log, its head or its anchor is not as this vitals
        service wrote it.
    """

    def __init__(
        self,
        path: Optional[str] = None,
        signer: Any = None,
        owner_key: Optional[Callable[[str], Any]] = None,
        anchor_folder: Optional[str] = None,
        owner_keys: Optional[Mapping[str, Mapping[str, str]]] = None,
        *,
        post_quantum: bool = True,
        require_post_quantum: bool = True,
    ) -> None:
        # `_lock` guards what is in memory and is never held across a disk
        # write or a signature, so a check of the list never waits on a slow
        # disk. `_write_lock` puts the lines on disk one at a time, in the
        # order `_queue` got them, which is the order memory changed in.
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._queue: List[Dict[str, Any]] = []
        # Freeze lines queued or being written, not yet on disk.
        self._unwritten = 0
        self._frozen: Dict[str, Any] = {}
        # Agents whose unfreeze line is being written: did -> the proof of a
        # freeze that came in meanwhile, or None. That freeze holds once the
        # line is on disk, and its own line goes right after it.
        self._lifting: Dict[str, Optional[Any]] = {}
        # Agents whose freeze line could not be written. An unfreeze writes it
        # first, so the log never lifts a freeze it does not hold.
        self._unsaved: Set[str] = set()
        self._used_words: Set[str] = set()
        self._owner_key = owner_key
        self._owner_keys = dict(owner_keys or {})
        # The last freeze of each agent, lifted or not: what a word may name.
        self._last: Dict[str, Any] = {}
        self._log: Optional[SignedLog] = None
        if path is not None:
            if getattr(signer, "_raw_priv", None) is None:
                raise ValueError("a job pass freeze file needs the vitals service's Ed25519 key")
            if not anchor_folder:
                raise ValueError("a job pass freeze file needs the job counter's folder")
            self._log = SignedLog(
                path,
                signer,
                anchor_folder,
                name="job-freezes",
                post_quantum=post_quantum,
                require_post_quantum=require_post_quantum,
            )
            for n, entry in enumerate(self._log.entries, 1):
                self._apply(path, n, entry)

    def _apply(self, path: str, n: int, held: Dict[str, Any]) -> None:
        bad = ValueError(f"{path} line {n} is not a job pass freeze this vitals service wrote")
        did = held.get("did")
        if not isinstance(did, str):
            raise bad
        if set(held) == {"did", "at", "proof"} and isinstance(held["proof"], dict):
            self._frozen[did] = self._last[did] = held["proof"]
        elif set(held) == {"did", "at", "word", "card"}:
            word = held["word"]
            if not isinstance(word, dict):
                raise bad
            self._used_words.add(str(word.get("id")))
            if did not in self._last or not _word_names(word, did, self._last[did]):
                # Only this service writes the log, and each line is signed:
                # this comes from a freeze whose line could not be written
                # (an older version). It lifts nothing; what is frozen stays.
                logger.warning(
                    "vouch vitals: %s line %d lifts a job pass freeze of %s that the log does "
                    "not hold, so it lifts nothing.%s",
                    path,
                    n,
                    did,
                    (
                        " The agent stays frozen. To lift it, the owner runs: "
                        + UNFREEZE_COMMAND.format(did=did)
                    )
                    if did in self._frozen
                    else "",
                )
                return
            if self._word_holds(word):
                self._frozen.pop(did, None)
            elif did in self._frozen:
                logger.warning(
                    "vouch vitals: %s stays frozen. The word of %s that lifted the freeze does "
                    "not check out with the keys known now (%s line %d). If the owner has a new "
                    "key, pin it (--mldsa-key DID=KEY) and have the owner lift the freeze "
                    "again: %s",
                    did,
                    issuer_of(word),
                    path,
                    n,
                    UNFREEZE_COMMAND.format(did=did),
                )
        else:
            raise bad

    def _word_holds(self, word: Dict[str, Any]) -> bool:
        """Whether the owner's word still checks out, with the owner's pinned
        keys, else with the ones its DID says it has. A word with two proofs,
        or from an owner pinned with an ML-DSA key, needs both. The time is not
        checked again: it was checked when the word came."""
        owner = issuer_of(word)
        if owner is None:
            return False
        pin = self._owner_keys.get(owner)
        both = isinstance(word.get("proof"), list) or bool((pin or {}).get("mldsa"))
        return proofs_hold(word, owner, pin, both, self._owner_key)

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

    def add(self, did: str, proof: Dict[str, Any], *, write: bool = True) -> str:
        """Freeze ``did``, keeping ``proof``. A freeze that cannot be written
        is still kept in memory, and logged. With ``write=False`` the freeze
        holds at once and its line waits for :meth:`flush`: a caller that holds
        a lock of its own writes it after letting go.

        A freeze that comes while the owner's word lifting the last one is
        being written waits for that line, then holds, and its own line goes
        on disk after it. When the lift cannot be saved, it holds in place of
        the old freeze: the new evidence is never lost.

        Returns:
          The ``proof_digest`` of the freeze that holds for ``did`` now, which
          is the one already there when ``did`` was frozen.
        """
        if len(json.dumps(proof)) > MAX_PROOF_BYTES:
            proof = {"kind": proof.get("kind"), "cut": True}
        with self._lock:
            if did in self._lifting:
                if self._lifting[did] is None:
                    self._lifting[did] = proof
                    if self._log is not None:
                        # Counted now, so a flush waits for its line, which
                        # goes on disk right after the unfreeze line.
                        self._unwritten += 1
                    self._warn_frozen(did, proof)
                return proof_digest(self._lifting[did])
            if did in self._frozen:
                return proof_digest(self._frozen[did])
            self._frozen[did] = self._last[did] = proof
            if len(self._frozen) > MAX_FROZEN:
                logger.warning("vouch vitals: more than %d agents are frozen", MAX_FROZEN)
            if self._log is not None:
                self._queue.append({"did": did, "at": _now(), "proof": proof})
                self._unwritten += 1
        self._warn_frozen(did, proof)
        if write:
            self.flush()
        return proof_digest(proof)

    @staticmethod
    def _warn_frozen(did: str, proof: Dict[str, Any]) -> None:
        logger.warning(
            "vouch vitals: %s gets no job pass from now on: two holders of its key were seen "
            "(%s). If the agent crashed and came back while its old session still looked "
            "live, this is that. Only the owner's signed word lifts it: %s",
            did,
            proof.get("kind"),
            UNFREEZE_COMMAND.format(did=did),
        )

    def flush(self) -> None:
        """Put the freezes made so far on disk, in order, before returning. A
        freeze that cannot be written stays in memory, and is logged. With no
        freeze waiting, or being written, it returns at once: it waits on an
        unfreeze line only when a freeze waits to go on disk after it."""
        with self._lock:
            if not self._unwritten:
                return
        with self._write_lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        """`flush`, with `_write_lock` held."""
        while True:
            with self._lock:
                if not self._queue:
                    return
                body = self._queue.pop(0)
            try:
                self._write(body)
                with self._lock:
                    self._unsaved.discard(body["did"])
            except OSError as e:
                with self._lock:
                    self._unsaved.add(body["did"])
                logger.warning("vouch vitals: a job pass freeze could not be saved (%s)", e)
            finally:
                with self._lock:
                    self._unwritten -= 1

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
        # One writer at a time: the freezes waiting go on disk first, then this
        # line, and no other line comes between the check and the write. The
        # list itself stays open to checks while the line is written.
        with self._write_lock:
            self._flush_locked()
            with self._lock:
                if did not in self._frozen:
                    return False
                # Checked again here: between the caller's check and now,
                # another word may have lifted the freeze and a new one come
                # in. This word names the old one only.
                if (
                    proof_digest(self._frozen[did]) != proof
                    or str(word.get("id")) in self._used_words
                ):
                    raise FreezeChanged(f"the job pass freeze of {did} changed; nothing was lifted")
                held = self._frozen[did]
                unsaved = did in self._unsaved
            if unsaved:
                # Its freeze line failed before: written now, ahead of the
                # line that lifts it, or nothing is lifted (OSError).
                self._write({"did": did, "at": _now(), "proof": held})
                with self._lock:
                    self._unsaved.discard(did)
            with self._lock:
                self._lifting[did] = None
            try:
                self._write({"did": did, "at": _now(), "word": word, "card": card})
            except BaseException:
                # Nothing lifted. A freeze that came meanwhile is the newer
                # evidence: it holds in place of the old one, and its line
                # goes on disk after the old one's.
                if self._take_waiting(did):
                    self._flush_locked()
                raise
            with self._lock:
                self._used_words.add(str(word.get("id")))
                waiting = self._lifting.get(did) is not None
                if not waiting:
                    del self._lifting[did]
                    del self._frozen[did]
            if waiting:
                # The freeze that came during the write holds now, and its
                # line goes on disk after the unfreeze line.
                self._take_waiting(did)
                self._flush_locked()
        logger.info("vouch vitals: the owner lifted the job pass freeze of %s", did)
        return True

    def _take_waiting(self, did: str) -> bool:
        """End the lift of ``did``. A freeze that came during it holds from
        now on and its line is queued (counted already, in :meth:`add`).
        True when there was one."""
        with self._lock:
            waiting = self._lifting.pop(did, None)
            if waiting is None:
                return False
            self._frozen[did] = self._last[did] = waiting
            if self._log is not None:
                self._queue.append({"did": did, "at": _now(), "proof": waiting})
            return True

    def current(self, did: str) -> Optional[str]:
        """The ``proof_digest`` of the freeze of ``did`` that holds now, or
        that holds once the unfreeze line being written is on disk. None when
        there is none."""
        with self._lock:
            kept = self._lifting.get(did) or self._frozen.get(did)
            return None if kept is None else proof_digest(kept)


def _word_names(word: Any, did: str, proof: Any) -> bool:
    """Whether ``word`` is for lifting this very freeze."""
    subject = word.get("credentialSubject") if isinstance(word, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    return (
        isinstance(intent, dict)
        and intent.get("action") == UNFREEZE_ACTION
        and intent.get("resource") == f"agents/{did}/{proof_digest(proof)}"
    )


__all__ = ["FreezeChanged", "JobFreezes", "UNFREEZE_ACTION", "proof_digest"]
