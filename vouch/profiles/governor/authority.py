"""Ending a worker's authority at once, with Vouch Protocol authority epochs.

A task grant ends at its ``validUntil``, or when its calls are used up. To
end the worker's authority sooner (its task completed, or the owner
cancelled it), the governor publishes a new AuthorityState for the worker
with a higher ``authorityEpoch`` (:func:`end_worker_authority`). A tier
that checks the epoch then refuses a session voucher minted under an older
epoch, so the worker's next call on that tier is refused although its grant
has not ended. The tool learns the epochs from the states the governor
publishes, through :class:`WorkerEpochs`, its guard's authority source.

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
  and publishes it to every tool and to the heartbeat validator
  (``push_authority_state``), which records it in the vouchers it mints for
  that worker.

Why no live co-sign: the epoch reaches each tool when the governor
publishes it, so a cancel takes effect as fast as that push. A live co-sign
would read the authority at every call, at the cost of a quorum of
authority signers answering each one. A deployment that needs that can
wrap this source and set ``requireLiveCosign`` on its critical tier.

An epoch belongs to the worker, not to a task. Raising it ends all of that
worker's live tasks: it is the cancel lever, while a task grant's ``rate``
is the per-task limit. The tiers check the epoch a session voucher was
minted under, so on their own they act only on tiers that check the epoch
(``routine`` does not), and only until the worker holds a voucher minted
under the new epoch; from then on its grants that are still live would work
again. To end those grants for good, issue each with the worker's epoch
(``compile_task(..., worker_epoch=...)``) and give the tool's
:class:`~vouch.profiles.governor.TaskGrantGuard` the same source
(``epochs=``, the default on a guard with an authority source): it then
refuses a grant issued under an older epoch, on every tier, whatever voucher
the worker holds. It also refuses a grant ahead of the epoch it knows, so
the governor publishes a new state to every tool before issuing grants
under it; :class:`IssuingEpochs` keeps that order.
The states are built and verified by :mod:`vouch.status.authority`.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict

from vouch.status.authority import AuthorityEpochs, sign_authority_state


def end_worker_authority(
    governor_signer: Any, worker_did: str, *, after_epoch: int, valid_seconds: int = 300
) -> Dict[str, Any]:
    """The worker's next AuthorityState, at epoch ``after_epoch + 1``,
    signed by the governor. Publish it to every tool's
    :class:`WorkerEpochs`; a voucher the worker holds from an earlier epoch
    is then refused on every tier that checks the epoch.

    Raises:
      ValueError: ``after_epoch`` is not a whole number of zero or more, or
        ``worker_did`` is empty.
    """
    if isinstance(after_epoch, bool) or not isinstance(after_epoch, int) or after_epoch < 0:
        raise ValueError("after_epoch must be a whole number of zero or more")
    if not isinstance(worker_did, str) or not worker_did:
        raise ValueError("worker_did is required")
    return sign_authority_state(
        governor_signer, after_epoch + 1, subject_did=worker_did, valid_seconds=valid_seconds
    )


class IssuingEpochs:
    """The governor's side of each worker's epoch: the epoch it may issue
    task grants under, published before it is used.

    ``publish(state)`` delivers a signed AuthorityState to every tool (its
    :class:`WorkerEpochs`) and to the heartbeat validator, and raises unless
    all of them took it. A worker's epoch becomes its issuing epoch only
    after ``publish`` returns. While a new state is on its way, or after
    publishing it failed, the worker has none, and :meth:`epoch` raises. So
    the governor issues no grant that a tool would refuse as ahead (an epoch
    it does not know yet) or that would outlive a cancel (the old epoch).
    After a failure, :meth:`cancel` again signs and publishes the next
    epoch.

    Example::

        issuing = IssuingEpochs(governor, publish=send_to_every_tool)
        issuing.start(worker_did)                     # epoch 0, once published
        plan = compile_task(..., worker_epoch=issuing.epoch(worker_did))
        issuing.cancel(worker_did)                    # epoch 1, once published

    Raises:
      ValueError: ``publish`` is not callable, or ``valid_seconds`` is not a
        whole number above zero.
    """

    def __init__(
        self,
        governor_signer: Any,
        publish: Callable[[Dict[str, Any]], Any],
        *,
        valid_seconds: int = 300,
    ) -> None:
        if not callable(publish):
            raise ValueError("publish delivers a state to every tool and raises on a failure")
        if isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int):
            raise ValueError("valid_seconds must be a whole number above zero")
        if valid_seconds <= 0:
            raise ValueError("valid_seconds must be a whole number above zero")
        self._governor = governor_signer
        self._publish = publish
        self._valid_seconds = valid_seconds
        self._signed: Dict[str, int] = {}
        self._issuing: Dict[str, int] = {}
        self._lock = threading.Lock()

    def start(self, worker_did: str) -> int:
        """Sign and publish the worker's epoch 0 state; returns 0 once
        published.

        Raises:
          ValueError: ``worker_did`` is empty or already started.
          Exception: whatever ``publish`` raised; the worker then has no
            issuing epoch until :meth:`cancel` succeeds.
        """
        if not isinstance(worker_did, str) or not worker_did:
            raise ValueError("worker_did is required")
        with self._lock:
            if worker_did in self._signed:
                raise ValueError("this worker was already started; raise its epoch with cancel")
            self._signed[worker_did] = 0
        state = sign_authority_state(
            self._governor, 0, subject_did=worker_did, valid_seconds=self._valid_seconds
        )
        return self._deliver(worker_did, 0, state)

    def cancel(self, worker_did: str) -> int:
        """End the worker's tasks: sign its next epoch, stop issuing under
        any epoch until that state is published, then issue under it.
        Returns the new epoch.

        Raises:
          ValueError: the worker was never started.
          Exception: whatever ``publish`` raised; the worker then has no
            issuing epoch until a later :meth:`cancel` succeeds.
        """
        with self._lock:
            if worker_did not in self._signed:
                raise ValueError("unknown worker: start it first")
            epoch = self._signed[worker_did] + 1
            self._signed[worker_did] = epoch
            self._issuing.pop(worker_did, None)
        state = end_worker_authority(
            self._governor, worker_did, after_epoch=epoch - 1, valid_seconds=self._valid_seconds
        )
        return self._deliver(worker_did, epoch, state)

    def epoch(self, worker_did: str) -> int:
        """The epoch to issue this worker's grants under.

        Raises:
          ValueError: the worker has no issuing epoch: never started, or its
            newest state is not yet published everywhere.
        """
        with self._lock:
            epoch = self._issuing.get(worker_did)
        if epoch is None:
            raise ValueError(
                "no issuing epoch for this worker: not started, or its newest state "
                "is not yet published to every tool"
            )
        return epoch

    def _deliver(self, worker_did: str, epoch: int, state: Dict[str, Any]) -> int:
        self._publish(state)  # raises: the worker stays without an issuing epoch
        with self._lock:
            if self._signed.get(worker_did) == epoch:  # no later epoch was signed meanwhile
                self._issuing[worker_did] = epoch
        return epoch


#: The tool's authority source: the core reference epoch source
#: (:class:`vouch.status.authority.AuthorityEpochs`). It keeps the highest
#: epoch verified for each worker, from the AuthorityStates its trusted
#: authorities (the governor) publish, and each state by digest, so the guard
#: can check the state a session voucher records. Because it answers
#: ``epoch(did)``, a guard given it as its authority source also checks the
#: epoch each grant records, on every tier.
WorkerEpochs = AuthorityEpochs
