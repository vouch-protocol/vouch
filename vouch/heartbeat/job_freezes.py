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
from typing import Any, Callable, Dict, Mapping, Optional, Set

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
        self._lock = threading.Lock()
        self._frozen: Dict[str, Any] = {}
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
            if did not in self._last or not _word_names(word, did, self._last[did]):
                raise bad
            self._used_words.add(str(word.get("id")))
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

    def add(self, did: str, proof: Dict[str, Any]) -> None:
        """Freeze ``did``, keeping ``proof``. A freeze that cannot be written
        is still kept in memory, and logged."""
        if len(json.dumps(proof)) > MAX_PROOF_BYTES:
            proof = {"kind": proof.get("kind"), "cut": True}
        with self._lock:
            if did in self._frozen:
                return
            self._frozen[did] = self._last[did] = proof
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
