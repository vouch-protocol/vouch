"""Ending a worker's authority at once, with Vouch Protocol authority epochs.

A task grant ends at its ``validUntil``, or when its calls are used up. To
end the worker's authority sooner (its task completed, or the owner
cancelled it), the governor publishes a new AuthorityState for the worker
with a higher ``authorityEpoch`` (:func:`end_worker_authority`). A tier
that checks the epoch then refuses a live pass minted under an older
epoch, so the worker's next call on that tier is refused although its grant
has not ended. The tool learns the epochs from the states the governor
publishes, through :class:`AuthorityEpochs`, its guard's authority source.

Wiring it:

- Once a guard has an authority source, every tier applies an authority
  rule: the one the policy writes, or the tier's default. The defaults
  check the epoch on ``sensitive`` and ``critical``, and on ``critical``
  also ask for a live M-of-N co-sign at every call, which this source does
  not supply. :func:`~vouch.profiles.governor.tool_policy` writes the rule
  in full for every tier: the epoch on ``sensitive`` and ``critical``, and
  no live co-sign.
- On those tiers a worker whose epoch the tool has never seen is refused
  (``authority_epoch_unknown``). So at setup the governor signs an epoch 0
  state for each worker (:func:`vouch.status.authority.sign_authority_state`)
  and publishes it to every tool and to the heartbeat vitals service
  (``push_authority_state``), which records it in the live passes it mints for
  that worker.

Why no live co-sign: the epoch reaches each tool when the governor
publishes it, so a cancel takes effect as fast as that push. A live co-sign
would read the authority at every call, at the cost of a quorum of
authority signers answering each one. A deployment that needs that can
wrap this source and set ``requireLiveCosign`` on its critical tier.

An epoch belongs to the worker, not to a task. Raising it ends all of that
worker's live tasks: it is the cancel lever, while a task grant's ``rate``
is the per-task limit. The tiers check the epoch a live pass was
minted under, so on their own they act only on tiers that check the epoch
(``routine`` does not), and only until the worker holds a live pass minted
under the new epoch; from then on its grants that are still live would work
again. To end those grants for good, issue each with the worker's epoch
(``compile_task(..., worker_epoch=...)``) and give the tool's
:class:`~vouch.profiles.governor.TaskGrantGuard` the same source
(``epochs=``, the default on a guard with an authority source): it then
refuses a grant issued under an older epoch, on every tier, whatever live pass
the worker holds. It also refuses a grant ahead of the epoch it knows, so
the governor publishes a new state to every tool before issuing grants
under it; :class:`IssuingEpochs` keeps that order, and stores each epoch
before it is published.
The states are built and verified by :mod:`vouch.status.authority`.
"""

from __future__ import annotations

import itertools
import logging
import threading
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from vouch import _forksafe, limit_store
from vouch.exceptions import VouchError
from vouch.status.authority import MAX_AUTHORITY_EPOCH, AuthorityEpochs, sign_authority_state

logger = logging.getLogger(__name__)


def end_worker_authority(
    governor_signer: Any,
    worker_did: str,
    *,
    after_epoch: int,
    valid_seconds: int = 300,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """The worker's next AuthorityState, at epoch ``after_epoch + 1``,
    signed by the governor. Publish it to every tool's
    :class:`AuthorityEpochs`; a live pass the worker holds from an earlier epoch
    is then refused on every tier that checks the epoch. ``post_quantum=False``
    signs the state with the Ed25519 key alone.

    Raises:
      ValueError: ``after_epoch`` is not a whole number of zero or more, or
        ``worker_did`` is empty.
    """
    if isinstance(after_epoch, bool) or not isinstance(after_epoch, int) or after_epoch < 0:
        raise ValueError("after_epoch must be a whole number of zero or more")
    if not isinstance(worker_did, str) or not worker_did:
        raise ValueError("worker_did is required")
    return sign_authority_state(
        governor_signer,
        after_epoch + 1,
        subject_did=worker_did,
        valid_seconds=valid_seconds,
        post_quantum=post_quantum,
    )


class EpochNotConfirmed(VouchError):
    """The tools, or the heartbeat vitals service, did not say that they hold the
    worker's new epoch, so the worker's older grants may still work at a
    tool."""


_CATCH_UP = 1_000_000
"""How far ahead of the governor's own record a tool's answer may be and still
move it, so a tool that answers a wild number does not use up the epochs."""

_RETURN_THEM = (
    "publish did not return the epoch each tool holds. Return what every "
    "AuthorityEpochs answered: [tool.publish(state) for tool in tools]"
)

_VITALS_HAS_IT = "authority_state_stale"
"""What the heartbeat vitals service answers when it already holds this state, or a
later one for the same worker."""


def publish_to(tools: Iterable[Any], vitals: Any = None) -> Callable[[Dict[str, Any]], List[Any]]:
    """The ``publish`` function of an :class:`IssuingEpochs`, for tools and a
    heartbeat vitals service that this program can call.

    It gives the state to every tool first (``tool.publish(state)``, as
    :class:`AuthorityEpochs` has it) and returns the epoch each one answered, in
    the order of ``tools``. Then it gives the state to the vitals service
    (``vitals.push_authority_state(state)``). A vitals service that already holds
    this state, or a later one, counts as having it.

    When a tool or the vitals service did not take the state, all the others still
    get it, and then the first failure is raised. So a cancel reaches every
    tool that can be reached.

    For tools on other computers, pass objects with the same ``publish``
    method, or write your own function in this order: every tool first, then
    the vitals service, and return what the tools answered.

    Example::

        issuing = IssuingEpochs(governor, publish_to(every_tool, vitals))

    Raises:
      ValueError: ``tools`` is empty.
    """
    every_tool = list(tools)
    if not every_tool:
        raise ValueError("publish_to needs at least one tool")

    def publish(state: Dict[str, Any]) -> List[Any]:
        held: List[Any] = []
        failure: Optional[Exception] = None
        for tool in every_tool:
            try:
                held.append(tool.publish(state))
            except Exception as e:  # noqa: BLE001 - the others still get it; raised below
                failure = failure or e
        if vitals is not None:
            try:
                kept, reason = vitals.push_authority_state(state)
                if not kept and reason != _VITALS_HAS_IT:
                    raise EpochNotConfirmed(
                        f"the heartbeat vitals service did not keep the state: {reason}"
                    )
            except Exception as e:  # noqa: BLE001 - raised below
                failure = failure or e
        if failure is not None:
            raise failure
        return held

    return publish


class _UnknownWorker(ValueError):
    """A cancel for a worker that was never started."""


#: Each worker whose cancel this program could not store, by record key (the
#: governor's DID and the worker), with the number of that cancel. Such a
#: worker has no issuing epoch in this program until a cancel gets through,
#: whatever store object the governor uses. A worker belongs to one governor
#: key and one store, so the key alone names its record.
_CANCEL_NOT_STORED: Dict[str, int] = {}
_cancel_numbers = itertools.count(1)
_cancel_lock = threading.Lock()


@_forksafe.on_fork
def _after_fork() -> None:
    global _cancel_lock
    _cancel_lock = threading.Lock()


def _next_number() -> int:
    with _cancel_lock:
        return next(_cancel_numbers)


class IssuingEpochs:
    """The governor's side of each worker's epoch: the epoch it may issue
    task grants under, published before it is used.

    ``publish(state)`` delivers a signed AuthorityState to every tool (its
    :class:`AuthorityEpochs`) and to the heartbeat vitals service, and
    :func:`publish_to` makes one. It asks every tool first and returns what
    each tool's :class:`AuthorityEpochs` answered: one epoch, or a list with one
    for each tool. It raises when a tool did not take the state. A worker's
    epoch becomes its issuing epoch only after that. While a new epoch is on
    its way, or after storing or publishing it failed, the worker has none, and
    :meth:`epoch` raises. So the governor issues no grant that a tool would
    refuse as ahead (an epoch it does not know yet) or that would outlive a
    cancel (the old epoch). After a failure, :meth:`cancel` again signs and
    publishes the next epoch.

    :meth:`cancel` returns only when every tool answered that it holds the new
    epoch, or a later one from another cancel at the same moment. Otherwise it
    raises :class:`EpochNotConfirmed`.

    Each epoch is stored before it is published, so a governor that restarts
    carries on from it. For that, give it a ``store`` that outlives the process,
    such as :class:`vouch.limit_store.FileLimitStore`. When the tools turn out
    to be ahead of the store, because it was lost, :meth:`start` goes on one
    epoch after theirs and logs a warning with both numbers. That ends the
    worker's earlier tasks. So does the first :meth:`cancel` of a governor
    object, before it has heard the tools: it sends again the epoch they hold,
    reads their answers, and goes past the highest. After a store
    is put back from an older copy, start the governor again and it needs no
    other step. One that is running refuses a file that went back.

    A worker belongs to one governor: one key and one store. A tool answers
    with the highest epoch any governor it trusts gave the worker, so a second
    governor with another key would move the first one's worker. Every governor
    that signs with one key needs the same store. Governors made in one program
    with one key share each worker's epoch, also when no ``store`` is given, so
    the ``publish`` of each has to reach every tool. To keep one apart, in a
    test for example, give it ``store=MemoryLimitStore()`` (from
    ``vouch.limit_store``).

    The default store is for one process. Where several processes run the
    governor, give each the same file. A memory store that was copied when the
    process forked still works: each cancel then publishes twice, so that it
    ends up above every epoch the other copies gave out.

    Example::

        issuing = IssuingEpochs(governor, publish_to(every_tool, vitals),
                                store=FileLimitStore("/var/lib/governor/epochs.json"))
        issuing.start(worker_did)                     # epoch 0, once published
        plan = compile_task(..., worker_epoch=issuing.epoch(worker_did))
        issuing.cancel(worker_did)                    # epoch 1, once published

    Args:
      store: where each worker's epoch is kept
        (:class:`vouch.limit_store.LimitStore`). Default: one memory store for
        the whole process.
      post_quantum: False signs each state with the Ed25519 key alone. With
        both, every tool needs the governor's ML-DSA key.

    Raises:
      ValueError: ``publish`` is not callable, or ``valid_seconds`` is not a
        whole number above zero.
      TypeError: ``store`` is not a limit store.
    """

    def __init__(
        self,
        governor_signer: Any,
        publish: Callable[[Dict[str, Any]], Any],
        *,
        valid_seconds: int = 300,
        store: Optional[limit_store.LimitStore] = None,
        post_quantum: bool = True,
    ) -> None:
        if not callable(publish):
            raise ValueError("publish delivers a state to every tool and raises on a failure")
        if isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int):
            raise ValueError("valid_seconds must be a whole number above zero")
        if valid_seconds <= 0:
            raise ValueError("valid_seconds must be a whole number above zero")
        self._governor = governor_signer
        self._post_quantum = post_quantum
        self._publish = publish
        self._valid_seconds = valid_seconds
        self._store = limit_store._store_or_default(store)
        self._started: Set[str] = set()
        #: For each worker, the highest epoch the tools answered this object.
        self._seen: Dict[str, int] = {}
        self._warned = False

    def start(self, worker_did: str) -> int:
        """Sign and publish the worker's epoch, and return the epoch to issue
        under once it is published: 0 for a new worker, and the stored epoch
        for a worker this governor had before it restarted. When a cancel from
        another governor object got through meanwhile, that newer epoch. An epoch that grants are issued under stays in
        use while it is published again.

        A cancel that was stored but not confirmed before the restart is
        finished here: the worker ends up on an epoch that is new to every
        tool. So is a cancel that this program could not store: ``start``
        then cancels again and returns the new epoch.

        Raises:
          ValueError: ``worker_did`` is empty or already started.
          EpochNotConfirmed: a cancel for this worker, from another governor
            object, is on its way. Call ``start`` again.
          vouch.limit_store.LimitStoreError: the store did not answer.
          Exception: whatever ``publish`` raised. Call ``start`` again. A worker
            that had no issuing epoch before still has none.
        """
        if not isinstance(worker_did, str) or not worker_did:
            raise ValueError("worker_did is required")
        if worker_did in self._started:
            raise ValueError("this worker was already started; raise its epoch with cancel")
        unsure = self._cancel_unsure(worker_did)
        if unsure:
            # A cancel for this worker did not get stored. Finish it first, so
            # the epoch it was meant to end is never published as open again.
            try:
                self.cancel(worker_did)
                return self._started_at(worker_did)
            except _UnknownWorker:
                pass  # the store holds no epoch for this worker, so none is open
        number = _next_number()
        epoch, known, _ = self._store_next(worker_did, cancelling=False)
        self._deliver(worker_did, epoch, known, cancelling=False)
        if unsure:
            self._cancel_through(worker_did, number)
        return self._started_at(worker_did)

    def _started_at(self, worker_did: str) -> int:
        """The epoch to issue under now that a start is published. A cancel
        from another governor object may have moved the worker on meanwhile,
        so it is read again from the store.

        Raises:
          EpochNotConfirmed: a cancel for this worker is on its way. Call
            ``start`` again, or ask :meth:`epoch` once that cancel is through.
        """
        try:
            epoch = self.epoch(worker_did)
        except ValueError:
            raise EpochNotConfirmed(
                "a cancel for this worker is on its way. Ask epoch() once it is through"
            ) from None
        self._started.add(worker_did)
        return epoch

    def cancel(self, worker_did: str) -> int:
        """End the worker's tasks: store and sign its next epoch, stop issuing
        under any epoch until that state is published, then issue under it.
        Returns the new epoch once every tool has it.

        Raises:
          ValueError: the worker was never started.
          EpochNotConfirmed: ``publish`` did not return the new epoch for every
            tool. The worker then has no issuing epoch until a later
            :meth:`cancel` succeeds.
          vouch.limit_store.LimitStoreError: the store did not answer. The
            worker then has no issuing epoch in this program, with any store
            object, until a later :meth:`cancel` or :meth:`start` gets
            through.
          Exception: whatever ``publish`` raised; the worker then has no
            issuing epoch until a later :meth:`cancel` succeeds.
        """
        number = _next_number()
        try:
            epoch, known, ask = self._store_next(worker_did, cancelling=True)
        except _UnknownWorker:
            raise
        except BaseException:
            # The store may still say the old epoch is open. Issue nothing for
            # this worker until a cancel gets through.
            with _cancel_lock:
                _CANCEL_NOT_STORED[self._key(worker_did)] = next(_cancel_numbers)
            raise
        if known and ask:
            epoch = self._past_the_tools(worker_did, epoch)
        epoch = self._deliver(worker_did, epoch, known, cancelling=True)
        self._cancel_through(worker_did, number)
        return epoch

    def epoch(self, worker_did: str) -> int:
        """The epoch to issue this worker's grants under.

        Raises:
          ValueError: the worker has no issuing epoch: never started, or its
            newest state is not yet published everywhere.
          vouch.limit_store.LimitStoreError: the store did not answer.
        """
        key = self._key(worker_did)
        text = limit_store._read(self._store, key)
        held = None if text is None else _read_epoch(text, key)
        if held is None or not held["open"] or self._cancel_unsure(worker_did):
            raise ValueError(
                "no issuing epoch for this worker: not started, or its newest state "
                "is not yet published to every tool"
            )
        return int(held["epoch"])

    def _cancel_unsure(self, worker_did: str) -> bool:
        """True while a cancel of this worker that this program could not
        store has not been followed by one that got through."""
        with _cancel_lock:
            return self._key(worker_did) in _CANCEL_NOT_STORED

    def _cancel_through(self, worker_did: str, number: int) -> None:
        """Take away the mark of a cancel that failed before ``number`` was
        taken, now that a newer epoch is stored and published. A cancel that
        failed later, while this one was on its way, keeps its mark."""
        mark = self._key(worker_did)
        with _cancel_lock:
            if _CANCEL_NOT_STORED.get(mark, number) < number:
                del _CANCEL_NOT_STORED[mark]

    def _key(self, worker_did: str) -> str:
        return limit_store._key("epoch", {"governor": self._governor.did, "worker": worker_did})

    def _store_next(self, worker_did: str, *, cancelling: bool) -> "Tuple[int, bool, bool]":
        """The epoch to publish next, whether the tools are known to hold a
        lower one, so that an answer of exactly this epoch shows it is new to
        them, and whether to ask the tools first (see
        :meth:`_past_the_tools`).

        A cancel stores the next epoch, closed until it is published. A start
        stores epoch 0 for a new worker. For a worker it has, it publishes the
        stored epoch again and leaves the record as it is, so an epoch that is
        open stays open.
        """
        key = self._key(worker_did)
        # A copy of a memory store does not see what the other copies stored.
        copied = bool(getattr(self._store, "_forked", False))
        with _cancel_lock:
            seen = self._seen.get(worker_did)

        def work(text: Optional[str]) -> Any:
            held = None if text is None else _read_epoch(text, key)
            if held is None:
                if cancelling:
                    raise _UnknownWorker("unknown worker: start it first")
                return _epoch_text(key, None, 0, False, None), None, (0, True, False)
            epoch, told = held["epoch"], held["told"]
            if not cancelling:
                # A closed epoch above 0 comes from a cancel. Unless a tool has
                # answered with a lower epoch since this record began, the
                # tools may hold that number from before, and then their
                # answer alone does not show it is new.
                lower = told is not None and told < epoch
                return None, None, (epoch, held["open"] or lower or epoch == 0, False)
            # This object has not heard the tools yet, or has heard more than
            # the store says: the store may have gone back to an older copy.
            ask = seen is None or max(epoch, told or 0) < seen
            epoch = max(epoch, told or 0, seen or 0) + 1
            known = told is not None and not copied
            return _epoch_text(key, held, epoch, False, told), None, (epoch, known, ask)

        return limit_store._change(self._store, key, work)

    def _heard(self, worker_did: str, epoch: int) -> None:
        """Keep the highest epoch the tools answered this object."""
        with _cancel_lock:
            self._seen[worker_did] = max(self._seen.get(worker_did, 0), epoch)

    def _state(self, worker_did: str, epoch: int) -> Dict[str, Any]:
        return sign_authority_state(
            self._governor,
            epoch,
            subject_did=worker_did,
            valid_seconds=self._valid_seconds,
            post_quantum=self._post_quantum,
        )

    def _past_the_tools(self, worker_did: str, epoch: int) -> int:
        """An epoch above every one the tools hold, from ``epoch`` up.

        The record says what the tools held when it was written. A store put
        back from an older copy says less than they hold now. So a governor
        object that has not heard the tools yet, or has heard more than the
        store says, asks them first: it publishes again the highest epoch they
        said they hold, which changes nothing at a tool, and reads their
        answers. Only this cancel stored ``epoch``, and it has not published
        it yet. So a tool that holds it, or one above every epoch stored, got
        it before the store went back. The cancel then goes one past the
        highest answer.

        Raises:
          EpochNotConfirmed: ``publish`` did not return what each tool holds,
            or a tool holds an epoch far ahead.
        """
        key = self._key(worker_did)
        text = limit_store._read(self._store, key)
        told = None if text is None else _read_epoch(text, key)["told"]
        if told is None:
            return epoch
        state = self._state(worker_did, told)
        answers = _epochs_told(self._publish(state))  # raises: the record stays closed
        if answers is None:
            raise EpochNotConfirmed(f"epoch {told} was sent again, but {_RETURN_THEM}")
        high = max(answers)

        def work(text: Optional[str]) -> Any:
            if text is None:
                raise limit_store.LimitStoreError("the record of this worker's epoch is gone")
            held = _read_epoch(text, key)
            stored = held["epoch"]
            if high - stored > _CATCH_UP:
                raise EpochNotConfirmed(f"a tool holds epoch {high}, far ahead of {stored}")
            if high != epoch and high <= stored:
                return None, None, epoch  # every epoch the tools hold is one stored here
            higher = max(high, stored) + 1
            seen = max(high, held["told"] or 0)
            return _epoch_text(key, held, higher, False, seen), None, higher

        higher = limit_store._change(self._store, key, work)
        self._heard(worker_did, high)
        if higher != epoch:
            logger.warning(
                "a tool holds epoch %d for this worker, which this governor's store did "
                "not give. The cancel goes on at epoch %d, past every epoch the tools hold",
                high,
                higher,
            )
        return higher

    def _deliver(self, worker_did: str, epoch: int, known: bool, *, cancelling: bool) -> int:
        """Publish ``epoch`` and return it once the tools hold it.

        Its answer shows that the epoch is new to the tools only when they were
        ``known`` to hold a lower one before. When that is not known, or a tool
        is ahead, it publishes again, one epoch higher.
        """
        for _ in range(3):
            state = self._state(worker_did, epoch)
            told = _epochs_told(self._publish(state))  # raises: the record stays as it is
            if told is None and cancelling:
                raise EpochNotConfirmed(f"epoch {epoch} was sent, but {_RETURN_THEM}")
            if told is None and not self._warned:
                self._warned = True
                logger.warning("a cancel will not succeed, because %s", _RETURN_THEM)
            higher = self._note(worker_did, epoch, told, known)
            if higher is None:
                return epoch
            if told and max(told) > epoch and not cancelling:
                logger.warning(
                    "a tool holds epoch %d for this worker, and this governor's store says "
                    "%d. The governor goes on at epoch %d, which ends the worker's running "
                    "tasks. A worker belongs to one governor: one key and one store",
                    max(told),
                    epoch,
                    higher,
                )
            epoch, known = higher, True
        raise EpochNotConfirmed("a tool keeps answering with a higher epoch than the one it got")

    def _note(
        self, worker_did: str, epoch: int, told: Optional[List[int]], known: bool
    ) -> Optional[int]:
        """Write down what the tools hold, and open ``epoch`` for issuing. None
        when they hold it, or a later one stored since. Otherwise the next epoch
        to publish, stored.

        Raises:
          EpochNotConfirmed: a tool holds an older epoch, or one far ahead.
        """
        key = self._key(worker_did)
        low, high = (min(told), max(told)) if told else (epoch, epoch)

        def work(text: Optional[str]) -> Any:
            if text is None:
                raise limit_store.LimitStoreError("the record of this worker's epoch is gone")
            held = _read_epoch(text, key)
            stored = held["epoch"]
            if high - stored > _CATCH_UP:
                raise EpochNotConfirmed(f"a tool holds epoch {high}, far ahead of {epoch}")
            seen = max(high, held["told"] or 0) if told else held["told"]
            if low < epoch or (known and high <= stored):
                now_open = held["open"] or (stored == epoch and low >= epoch)
                if (now_open, seen) == (held["open"], held["told"]):
                    return None, None, None  # nothing to write down
                return _epoch_text(key, held, stored, now_open, seen), None, None
            higher = max(stored, high) + 1
            return _epoch_text(key, held, higher, False, seen), None, higher

        higher = limit_store._change(self._store, key, work)
        if told:
            self._heard(worker_did, high)
        if low < epoch:
            raise EpochNotConfirmed(f"a tool holds epoch {low}, not the new epoch {epoch}")
        return higher


def _epoch_text(
    key: str, held: Optional[Dict[str, Any]], epoch: int, is_open: bool, told: Optional[int]
) -> str:
    """The record of one worker: the newest epoch stored, whether grants may be
    issued under it, and the highest one a tool said it holds.

    Raises:
      ValueError: the worker's epochs are used up.
    """
    if epoch > MAX_AUTHORITY_EPOCH:
        raise ValueError("this worker's epochs are used up; give it a new DID")
    count = 1 if held is None else held["n"] + 1
    return limit_store._write_record(key, count, {"epoch": epoch, "open": is_open, "told": told})


def _read_epoch(text: str, key: str) -> Dict[str, Any]:
    """The record as :func:`_epoch_text` wrote it.

    Raises:
      vouch.limit_store.LimitRecordError: it is anything else.
    """
    record = limit_store._read_record(text, key)
    if (
        set(record) != {"epoch", "format", "key", "n", "open", "told"}
        or not limit_store._whole(record["epoch"])
        or record["epoch"] > MAX_AUTHORITY_EPOCH
        or not isinstance(record["open"], bool)
        or not (record["told"] is None or limit_store._whole(record["told"]))
    ):
        raise limit_store.LimitRecordError(
            "the record of this worker's epoch is not one Vouch Protocol wrote"
        )
    return record


def _epochs_told(answer: Any) -> Optional[List[int]]:
    """The epochs a publish returned, one for each tool, or None when it did not
    say.

    Raises:
      EpochNotConfirmed: it returned something to await, so nothing was sent.
    """
    if limit_store._to_await(answer):
        raise EpochNotConfirmed("publish is async, so nothing was sent; give a plain function")
    told = list(answer) if isinstance(answer, (list, tuple)) else [answer]
    if not told or not all(limit_store._whole(epoch) for epoch in told):
        return None
    return told
