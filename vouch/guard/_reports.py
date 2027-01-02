"""A guard's reports of tries, sent to the vitals service a job card counts at.

When a job card names this guard in ``watchedBy`` (the guard's own DID, from
``Guard(identity=...)``), every call it refuses as outside the card
(``job.isTry``) is reported to the card's vitals service, with the signed
call, its arguments, its job pass and its session proof. The vitals service
checks each one again and may pause that agent. The report goes on a thread
of its own: it never holds up or changes the guard's answer. A report that
cannot be sent is logged and sent again with the next try.
"""

from __future__ import annotations

import logging
import queue
import threading
from collections import OrderedDict
from datetime import datetime
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

logger = logging.getLogger("vouch.guard")

#: The most tries one report carries (the core's limit).
MAX_TRIES = 8
#: The most agents whose unsent tries are kept at once.
MAX_KEPT = 1000
#: The most reports waiting to be sent.
MAX_WAITING = 1000


class TryReporter:
    """Reports one guard's tries. ``identity`` is the guard's own
    ``AgentIdentity`` or ``Signer`` (did:key, Ed25519). ``clock`` gives the
    time each report is dated with: the guard's own clock, so a report and
    the guard's answer read the same time. Reports are signed with both of
    the identity's keys; ``post_quantum=False`` signs with the Ed25519 key alone,
    for a vitals service on an older version."""

    def __init__(
        self,
        identity: Any,
        store: Any,
        clock: Optional[Callable[[], datetime]] = None,
        post_quantum: bool = True,
        store_for: Optional[Callable[[Mapping[str, Any]], Any]] = None,
    ) -> None:
        from vouch.crypto.record_proofs import check_signer

        signer = getattr(identity, "_signer", identity)
        key = getattr(signer, "_raw_priv", None)
        did = signer.get_did() if callable(getattr(signer, "get_did", None)) else None
        if key is None or not isinstance(did, str) or not did.startswith("did:key:"):
            raise ValueError("a guard's identity is a did:key with an Ed25519 key")
        check_signer(signer, post_quantum)
        self.post_quantum = post_quantum
        self.did = did
        # The key is read again for each report: no copy of the seed is kept.
        self._signer = signer
        # The store for one card: with the vitals service's key the card names.
        self._store_for = store_for if store_for is not None else lambda card: store
        self._clock = clock
        self._lock = threading.Lock()
        # (card digest, agent) -> credential digest -> the try, not yet sent.
        self._unsent: "OrderedDict[Tuple[str, str], OrderedDict[str, Dict[str, Any]]]" = (
            OrderedDict()
        )
        self._sent: "OrderedDict[str, None]" = OrderedDict()
        self._waiting: "queue.Queue[Tuple[Dict[str, Any], str, str]]" = queue.Queue(MAX_WAITING)
        self._worker: Optional[threading.Thread] = None

    def note(self, credential: Mapping[str, Any], call: Any, code: Optional[str]) -> None:
        """Note one refused call; report it when it is a try under a card
        that names this guard. Never raises."""
        try:
            self._note(credential, call, code)
        except Exception as e:  # noqa: BLE001 - a report never changes the answer
            logger.warning("Vouch Protocol: a try could not be noted for its report (%s)", e)

    def _note(self, credential: Mapping[str, Any], call: Any, code: Optional[str]) -> None:
        from vouch.job._rules import rule

        # The core decides what goes in a report, as at every guard.
        asked: Dict[str, Any] = {
            "guard": self.did,
            "code": code or "",
            "credential": dict(credential),
            "arguments": dict(getattr(call, "arguments", None) or {}),
        }
        for name, value in (
            ("livePass", getattr(call, "live_pass", None)),
            ("sessionProof", getattr(call, "session_proof", None)),
        ):
            if isinstance(value, Mapping):
                asked[name] = dict(value)
            elif name == "sessionProof" and isinstance(value, list):
                asked[name] = value
        said = rule("job.reportNote", **asked)["try"]
        if said is None:
            return
        card, digest, member = said["card"], said["job"], said["member"]
        mark, attempt = said["mark"], said["attempt"]
        key = (digest, member)
        with self._lock:
            if mark in self._sent:
                return
            tries = self._unsent.setdefault(key, OrderedDict())
            self._unsent.move_to_end(key)
            tries[mark] = attempt
            while len(tries) > MAX_TRIES:
                tries.popitem(last=False)
            while len(self._unsent) > MAX_KEPT:
                self._unsent.popitem(last=False)
        try:
            self._waiting.put_nowait((dict(card), digest, member))
        except queue.Full:
            logger.warning("Vouch Protocol: too many reports waiting; this one goes with the next")
            return
        self._start()

    def _start(self) -> None:
        with self._lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(
                    target=self._run, name="vouch-try-reports", daemon=True
                )
                self._worker.start()

    def _run(self) -> None:
        while True:
            try:
                card, digest, member = self._waiting.get(timeout=5)
            except queue.Empty:
                return
            try:
                self._send(card, digest, member)
            finally:
                self._waiting.task_done()

    def _send(self, card: Dict[str, Any], digest: str, member: str) -> None:
        from vouch.job._rules import now_text, rule, signer_members

        with self._lock:
            tries = self._unsent.get((digest, member))
            batch: List[Tuple[str, Dict[str, Any]]] = list(tries.items()) if tries else []
        if not batch:
            return
        try:
            report = rule(
                "job.reportBuild",
                kind="guard",
                by=self.did,
                seed=self._signer._raw_priv.private_bytes_raw().hex(),
                postQuantum=self.post_quantum,
                **(signer_members(self._signer) if self.post_quantum else {}),
                job=digest,
                member=member,
                tries=[t for _, t in batch],
                now=now_text(self._clock() if self._clock is not None else None),
            )["report"]
            self._store_for(card).report(report, card)
        except Exception as e:  # noqa: BLE001 - kept, and sent with the next try
            logger.warning(
                "Vouch Protocol: a report of %d tries by %s could not be sent (%s); it goes "
                "with the next try",
                len(batch),
                member,
                e,
            )
            return
        with self._lock:
            tries = self._unsent.get((digest, member))
            for mark, _ in batch:
                if tries is not None:
                    tries.pop(mark, None)
                self._sent[mark] = None
            while len(self._sent) > MAX_KEPT * MAX_TRIES:
                self._sent.popitem(last=False)
            if tries is not None and not tries:
                self._unsent.pop((digest, member), None)

    def wait(self, seconds: float = 5.0) -> None:
        """Wait until the reports waiting now are sent (or given up), for
        tests and a clean stop."""
        import time

        deadline = time.monotonic() + seconds
        while self._waiting.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.01)
