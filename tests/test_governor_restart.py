"""A governor that restarts carries on from the epoch it stored, and a cancel
that reports success is one every tool has."""

import json
import logging
import os
import subprocess
import sys
import threading

import pytest

from vouch import Signer, generate_identity
from vouch import limit_store as limit_store_module
from vouch.limit_store import FileLimitStore, LimitStoreError, MemoryLimitStore
from vouch.profiles import governor as gv
from vouch.profiles.governor import authority


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _signer():
    return Signer.from_keypair(generate_identity())


class World:
    """One governor, one worker and two tools."""

    def __init__(self):
        self.governor, self.worker = _signer(), _signer().did
        key = {self.governor.did: self.governor.get_public_key_multikey()}
        self.tools = [gv.AuthorityEpochs(key), gv.AuthorityEpochs(key)]
        self.sent = []

    def publish(self, state):
        self.sent.append(state["credentialSubject"]["authorityEpoch"])
        return [tool.publish(state) for tool in self.tools]

    def held(self):
        return [tool.epoch(self.worker) for tool in self.tools]

    def issuing(self, publish=None, **options):
        return gv.IssuingEpochs(self.governor, publish or self.publish, **options)


@pytest.fixture
def world():
    return World()


def test_a_cancel_after_a_restart_reaches_the_tools(world, tmp_path):
    path = tmp_path / "governor.db"
    issuing = world.issuing(store=FileLimitStore(path))
    assert issuing.start(world.worker) == 0
    assert [issuing.cancel(world.worker) for _ in range(3)] == [1, 2, 3]
    again = world.issuing(store=FileLimitStore(path))  # a restart
    assert again.epoch(world.worker) == 3
    assert again.start(world.worker) == 3 == again.epoch(world.worker)
    assert again.cancel(world.worker) == 4 and world.held() == [4, 4]
    # A cancel right after a restart needs no start first.
    assert world.issuing(store=FileLimitStore(path)).cancel(world.worker) == 5
    assert world.held() == [5, 5]


def test_governors_in_one_process_share_the_epoch_by_default(world):
    first, second = world.issuing(), world.issuing()
    first.start(world.worker)
    assert first.cancel(world.worker) == 1
    assert second.start(world.worker) == 1 and second.cancel(world.worker) == 2
    assert first.epoch(world.worker) == 2 and world.held() == [2, 2]


def test_the_epoch_is_stored_before_it_is_published(world, tmp_path):
    path = tmp_path / "governor.db"
    world.issuing(store=FileLimitStore(path)).start(world.worker)

    class Stopped(BaseException):
        """The process ends here."""

    def stops(state):
        raise Stopped

    with pytest.raises(Stopped):
        world.issuing(stops, store=FileLimitStore(path)).cancel(world.worker)
    again = world.issuing(store=FileLimitStore(path))
    with pytest.raises(ValueError, match="issuing epoch"):
        again.epoch(world.worker)
    # The cancel it was doing is finished, not forgotten.
    assert again.start(world.worker) == 1 and world.held() == [1, 1]


def test_a_store_that_was_lost_goes_on_above_the_tools(world):
    issuing = world.issuing(store=MemoryLimitStore())
    issuing.start(world.worker)
    for _ in range(3):
        issuing.cancel(world.worker)
    again = world.issuing(store=MemoryLimitStore())
    assert again.start(world.worker) == 4 == again.epoch(world.worker)
    assert again.cancel(world.worker) == 5 and world.held() == [5, 5]


def test_an_epoch_the_tools_already_held_ends_nothing(world):
    """The tools hold 3 from before the store was lost. Failed tries bring the
    new store to 3 as well, and that answer must not count as a cancel."""
    before = world.issuing(store=MemoryLimitStore())
    before.start(world.worker)
    for _ in range(3):
        before.cancel(world.worker)
    down = [True]

    def flaky(state):
        if down[0]:
            raise ConnectionError("no tool answered")
        return world.publish(state)

    again = world.issuing(flaky, store=MemoryLimitStore())
    with pytest.raises(ConnectionError):
        again.start(world.worker)
    for _ in range(2):
        with pytest.raises(ConnectionError):
            again.cancel(world.worker)
    down[0] = False
    assert again.cancel(world.worker) == 4 and world.held() == [4, 4]


@pytest.mark.parametrize(
    "answer",
    [None, True, False, "1", 1.0, [], [None], [1, None], [1, True], {"tool": 1}, (1, "1"), -1],
)
def test_a_cancel_with_no_answer_from_the_tools_raises(world, answer):
    issuing = world.issuing()
    issuing.start(world.worker)

    def quiet(state):
        world.publish(state)
        return answer

    issuing._publish = quiet
    with pytest.raises(gv.EpochNotConfirmed, match="tool.publish"):
        issuing.cancel(world.worker)
    with pytest.raises(ValueError, match="issuing epoch"):
        issuing.epoch(world.worker)
    issuing._publish = world.publish
    assert issuing.cancel(world.worker) == 2 == issuing.epoch(world.worker)


@pytest.mark.parametrize("answer", [0, 3, [0, 1], [1, 0], [1, 3], [3, 3], 2**53, 10**40])
def test_a_cancel_the_tools_did_not_take_raises(world, answer):
    issuing = world.issuing(lambda state: 0)
    issuing.start(world.worker)
    issuing._publish = lambda state: answer
    with pytest.raises(gv.EpochNotConfirmed):
        issuing.cancel(world.worker)
    with pytest.raises(ValueError, match="issuing epoch"):
        issuing.epoch(world.worker)


def test_a_tool_that_always_answers_higher_is_given_up_on(world):
    sent = []

    def higher(state):
        sent.append(state["credentialSubject"]["authorityEpoch"])
        return sent[-1] + 1

    issuing = world.issuing(higher)
    with pytest.raises(gv.EpochNotConfirmed):
        issuing.start(world.worker)
    with pytest.raises(gv.EpochNotConfirmed):
        issuing.cancel(world.worker)
    assert len(sent) == 6 and sent == sorted(set(sent))


def test_a_wild_answer_does_not_use_up_the_epochs(world):
    issuing = world.issuing()
    issuing.start(world.worker)
    issuing._publish = lambda state: [*world.publish(state), 2**53 - 1]
    for _ in range(3):
        with pytest.raises(gv.EpochNotConfirmed, match="far ahead"):
            issuing.cancel(world.worker)
    assert world.held() == [3, 3]  # the honest tools have each cancel
    issuing._publish = world.publish
    assert issuing.cancel(world.worker) == 4


def test_a_publish_that_is_async_raises_at_the_start(world):
    async def publish(state):
        return 0

    with pytest.raises(gv.EpochNotConfirmed, match="async"):
        world.issuing(publish).start(world.worker)


def test_a_start_without_an_answer_works_and_warns_once(world, caplog):
    issuing = world.issuing(lambda state: None)
    with caplog.at_level(logging.WARNING, logger=authority.__name__):
        assert issuing.start(world.worker) == 0 == issuing.epoch(world.worker)
        issuing.start(_signer().did)
    assert len(caplog.records) == 1 and "tool.publish(state)" in caplog.text


def test_a_store_that_does_not_answer_publishes_nothing(world):
    class Away(MemoryLimitStore):
        away = True

        def read(self, key):
            if self.away:
                raise ConnectionError("away")
            return super().read(key)

    store = Away()
    issuing = world.issuing(store=store)
    for call in (issuing.start, issuing.cancel, issuing.epoch):
        with pytest.raises(LimitStoreError):
            call(world.worker)
    assert world.sent == []
    store.away = False
    assert issuing.start(world.worker) == 0 and issuing.cancel(world.worker) == 1
    with pytest.raises(TypeError, match="read"):
        world.issuing(store="governor.db")


def test_a_cancel_the_store_could_not_write_stops_the_old_epoch(world):
    class Full(MemoryLimitStore):
        full = False

        def swap(self, *args):
            if self.full:
                raise OSError("disk full")
            return super().swap(*args)

    store = Full()
    issuing, other = world.issuing(store=store), world.issuing(store=store)
    issuing.start(world.worker)
    store.full = True
    with pytest.raises(LimitStoreError):
        issuing.cancel(world.worker)
    assert world.sent == [0] and world.held() == [0, 0]
    # The store still says epoch 0 is open, but nothing is issued under it, by
    # this governor or by another one in the program with the same store.
    for each in (issuing, other):
        with pytest.raises(ValueError, match="issuing epoch"):
            each.epoch(world.worker)
    # A cancel that was never started leaves nothing behind.
    stranger = _signer().did
    with pytest.raises(ValueError, match="start it first"):
        issuing.cancel(stranger)
    store.full = False
    issuing.start(stranger)
    assert issuing.epoch(stranger) == 0
    # The next cancel that gets through opens the new epoch.
    assert issuing.cancel(world.worker) == 1
    assert issuing.epoch(world.worker) == 1 == other.epoch(world.worker)
    assert world.held() == [1, 1]
    # Another store with the same worker is not touched.
    store.full = True
    with pytest.raises(LimitStoreError):
        issuing.cancel(world.worker)
    apart = world.issuing(store=MemoryLimitStore())
    assert apart.start(world.worker) == apart.epoch(world.worker) == 2


def test_a_start_after_a_cancel_the_store_could_not_write_cancels_again(world):
    class Full(MemoryLimitStore):
        full = False

        def swap(self, *args):
            if self.full:
                raise OSError("disk full")
            return super().swap(*args)

    store = Full()
    issuing = world.issuing(store=store)
    issuing.start(world.worker)
    store.full = True
    with pytest.raises(LimitStoreError):
        issuing.cancel(world.worker)
    # While the store still fails, a start gives no epoch either.
    later = world.issuing(store=store)
    with pytest.raises(LimitStoreError):
        later.start(world.worker)
    with pytest.raises(ValueError, match="issuing epoch"):
        later.epoch(world.worker)
    # Once it works, a start finishes the cancel and never gives epoch 0.
    store.full = False
    assert later.start(world.worker) == 1 == later.epoch(world.worker)
    assert world.held() == [1, 1] and issuing.epoch(world.worker) == 1


def test_a_cancel_the_store_could_not_write_holds_for_every_store_on_the_file(world, tmp_path):
    path = tmp_path / "governor.db"

    class Flaky(FileLimitStore):
        broken = False

        def swap(self, *args):
            if self.broken:
                raise OSError("database is locked")
            return super().swap(*args)

    flaky = Flaky(path)
    first = world.issuing(store=flaky)
    assert first.start(world.worker) == 0
    flaky.broken = True
    with pytest.raises(LimitStoreError):
        first.cancel(world.worker)
    # Another store object on the same file, even through a link (on Windows
    # making a link needs a right most users do not have).
    stores = [FileLimitStore(path)]
    link = tmp_path / "link.db"
    try:
        link.symlink_to(path)
        stores.append(FileLimitStore(link))
    except OSError:
        assert os.name == "nt"
    for store in stores:
        with pytest.raises(ValueError, match="issuing epoch"):
            world.issuing(store=store).epoch(world.worker)
    # A start there cancels again and gives the new epoch.
    second = world.issuing(store=FileLimitStore(path))
    assert second.start(world.worker) == 1 and world.held() == [1, 1]
    assert first.epoch(world.worker) == 1
    # A store on another file is not touched.
    flaky.broken = True
    with pytest.raises(LimitStoreError):
        first.cancel(world.worker)
    apart = world.issuing(store=FileLimitStore(tmp_path / "apart.db"))
    assert apart.start(world.worker) == apart.epoch(world.worker) == 2


class Wrapped(limit_store_module.LimitStore):
    """A store of a user's own, around another store."""

    def __init__(self, inner, *, identity=None):
        self.inner, self.broken = inner, False
        if identity is not None:
            self._identity = identity

    def read(self, key):
        return self.inner.read(key)

    def swap(self, *args):
        if self.broken:
            raise RuntimeError("the database is away")
        return self.inner.swap(*args)


def test_a_cancel_the_store_could_not_write_holds_for_every_store_object(world, tmp_path):
    path = tmp_path / "governor.db"
    shared = MemoryLimitStore()
    for first_store, second_store in (
        (Wrapped(FileLimitStore(path)), Wrapped(FileLimitStore(path))),
        (Wrapped(shared), Wrapped(shared)),
    ):
        worker = _signer().did
        first = world.issuing(store=first_store)
        first.start(worker)
        first_store.broken = True
        with pytest.raises(LimitStoreError):
            first.cancel(worker)
        second = world.issuing(store=second_store)
        with pytest.raises(ValueError, match="issuing epoch"):
            second.epoch(worker)
        # A start through the other object cancels again.
        assert second.start(worker) == 1 == first.epoch(worker)


def test_a_store_with_any_identity_of_its_own_works(world):
    store = Wrapped(MemoryLimitStore(), identity={"service": "redis", "db": 0})
    issuing = world.issuing(store=store)
    assert issuing.start(world.worker) == 0
    store.broken = True
    with pytest.raises(LimitStoreError, match="RuntimeError"):
        issuing.cancel(world.worker)
    store.broken = False
    assert issuing.cancel(world.worker) == 1 == issuing.epoch(world.worker)


def test_a_start_returns_the_epoch_a_cancel_moved_it_to_meanwhile(world):
    store = MemoryLimitStore()
    first = world.issuing(store=store)
    first.start(world.worker)
    assert first.cancel(world.worker) == 1
    other = world.issuing(store=store)

    def cancel_on_the_way(state):
        answer = world.publish(state)
        if not world.sent.count(2):
            other.cancel(world.worker)
        return answer

    third = world.issuing(cancel_on_the_way, store=store)
    assert third.start(world.worker) == 2 == third.epoch(world.worker)
    assert world.held() == [2, 2]


def test_a_start_while_a_cancel_is_on_its_way_gives_no_epoch(world):
    store = MemoryLimitStore()
    first = world.issuing(store=store)
    first.start(world.worker)
    late = []

    def stored_not_sent(state):
        if not late:
            late.append(state)
            # Another governor object stores its cancel, and is still sending it.
            other = world.issuing(lambda state: (_ for _ in ()).throw(ConnectionError()))
            other._store = store
            with pytest.raises(ConnectionError):
                other.cancel(world.worker)
        return world.publish(state)

    second = world.issuing(stored_not_sent, store=store)
    with pytest.raises(gv.EpochNotConfirmed, match="on its way"):
        second.start(world.worker)
    # Called again, the start finishes that cancel.
    second._publish = world.publish
    assert second.start(world.worker) == 1 == second.epoch(world.worker)
    assert world.held() == [1, 1]


def test_a_cancel_that_gets_through_keeps_the_mark_of_a_later_one_that_failed(world, monkeypatch):
    store = MemoryLimitStore()
    issuing = world.issuing(store=store)
    issuing.start(world.worker)
    mark = issuing._key(world.worker)
    real = issuing._store_next

    def slow(worker, *, cancelling):
        # A cancel that began after this one fails while this one is stored.
        answer = real(worker, cancelling=cancelling)
        authority._CANCEL_NOT_STORED[mark] = next(authority._cancel_numbers)
        return answer

    monkeypatch.setattr(issuing, "_store_next", slow)
    assert issuing.cancel(world.worker) == 1
    with pytest.raises(ValueError, match="issuing epoch"):
        issuing.epoch(world.worker)
    monkeypatch.setattr(issuing, "_store_next", real)
    assert issuing.cancel(world.worker) == 2 == issuing.epoch(world.worker)


@pytest.mark.parametrize(
    "change",
    [
        {"epoch": -1},
        {"epoch": 1.0},
        {"epoch": True},
        {"epoch": 2**53},
        {"open": 1},
        {"open": None},
        {"told": -1},
        {"told": "0"},
        {"key": "vouch-limit:epoch:00"},
        {"format": 2},
        {"more": 1},
    ],
)
def test_a_changed_record_is_an_error_and_never_epoch_zero(world, change):
    store = MemoryLimitStore()
    issuing = world.issuing(store=store)
    issuing.start(world.worker)
    ((key, (text, _)),) = store._records.items()
    changed = json.dumps({**json.loads(text), **change}, sort_keys=True, separators=(",", ":"))
    store._records[key] = (changed, None)
    again = world.issuing(store=store)
    for call in (again.start, again.cancel, again.epoch):
        with pytest.raises(LimitStoreError):
            call(world.worker)
    assert world.sent == [0]


def test_two_governor_keys_and_two_workers_keep_their_own_epochs(world):
    store = MemoryLimitStore()
    other = World()
    first, second = world.issuing(store=store), other.issuing(store=store)
    first.start(world.worker)
    first.cancel(world.worker)
    assert second.start(world.worker) == 0 and first.start(other.worker) == 0
    assert first.epoch(world.worker) == 1


def test_cancels_at_the_same_moment_each_raise_the_epoch(world):
    governors = [world.issuing() for _ in range(20)]
    governors[0].start(world.worker)
    epochs, failures = [], []

    def cancel(issuing):
        try:
            epochs.append(issuing.cancel(world.worker))
        except Exception as e:  # noqa: BLE001 - the test shows it
            failures.append(e)

    threads = [threading.Thread(target=cancel, args=(g,)) for g in governors]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not failures and sorted(epochs) == list(range(1, 21))
    assert world.held() == [20, 20] and governors[0].epoch(world.worker) == 20


def test_the_last_epoch_is_refused_before_it_is_published(world, monkeypatch):
    issuing = world.issuing()
    issuing.start(world.worker)
    monkeypatch.setattr(authority, "MAX_AUTHORITY_EPOCH", 1)
    assert issuing.cancel(world.worker) == 1
    with pytest.raises(ValueError, match="used up"):
        issuing.cancel(world.worker)
    assert world.sent == [0, 1]


# ---------------------------------------------------------------------------
# A start publishes again and takes nothing away
# ---------------------------------------------------------------------------


def _down(state):
    raise ConnectionError("no tool answered")


def test_a_start_that_fails_leaves_the_epoch_in_use_and_can_be_tried_again(world, tmp_path):
    path = tmp_path / "governor.db"
    running = world.issuing(store=FileLimitStore(path))
    running.start(world.worker)
    assert running.cancel(world.worker) == 1
    restarted = world.issuing(_down, store=FileLimitStore(path))
    with pytest.raises(ConnectionError):
        restarted.start(world.worker)
    # Nothing was taken from the governor that was issuing.
    assert running.epoch(world.worker) == 1 == restarted.epoch(world.worker)
    restarted._publish = world.publish
    assert restarted.start(world.worker) == 1 and world.held() == [1, 1]
    with pytest.raises(ValueError, match="already"):
        restarted.start(world.worker)


def test_a_first_start_that_fails_can_be_tried_again(world):
    issuing = world.issuing(_down)
    with pytest.raises(ConnectionError):
        issuing.start(world.worker)
    with pytest.raises(ValueError, match="issuing epoch"):
        issuing.epoch(world.worker)
    issuing._publish = world.publish
    assert issuing.start(world.worker) == 0 == issuing.epoch(world.worker)


def test_a_start_writes_nothing_when_nothing_changed(world):
    store = MemoryLimitStore()
    world.issuing(store=store).start(world.worker)
    before = dict(store._records)
    assert world.issuing(store=store).start(world.worker) == 0
    assert store._records == before


def test_a_start_after_failed_cancels_on_a_new_store_ends_the_earlier_tasks(world, tmp_path):
    """The tools hold 1 and grants are live under 1. The store is lost, and the
    cancels that fail bring the new record up to 1. A start must not take the
    tools' answer of 1 as the cancel done."""
    before = world.issuing(store=MemoryLimitStore())
    before.start(world.worker)
    assert before.cancel(world.worker) == 1
    path = tmp_path / "governor.db"
    down = world.issuing(_down, store=FileLimitStore(path))
    for call in (down.start, down.cancel):
        with pytest.raises(ConnectionError):
            call(world.worker)
    again = world.issuing(store=FileLimitStore(path))
    assert again.start(world.worker) == 2 == again.epoch(world.worker)
    assert world.held() == [2, 2]


def test_a_cancel_that_failed_inside_a_start_is_not_taken_as_done(world):
    """A cancel fails while a start on a new store is still publishing. The
    tools answer the start with 1, the number they held all along."""
    before = world.issuing(store=MemoryLimitStore())
    before.start(world.worker)
    assert before.cancel(world.worker) == 1
    store = MemoryLimitStore()
    other = world.issuing(_down, store=store)

    def with_a_cancel_inside(state):
        with pytest.raises(ConnectionError):
            other.cancel(world.worker)
        return world.publish(state)

    # The start gives no epoch while that cancel is not through.
    with pytest.raises(gv.EpochNotConfirmed, match="on its way"):
        world.issuing(with_a_cancel_inside, store=store).start(world.worker)
    with pytest.raises(ValueError, match="issuing epoch"):
        other.epoch(world.worker)
    again = world.issuing(store=store)
    assert again.start(world.worker) == 2 and world.held() == [2, 2]


def test_a_cancel_that_was_stored_is_finished_once_by_a_start(world):
    """The tools were known to hold 0, so their answer of 1 is new to them."""
    store = MemoryLimitStore()
    world.issuing(store=store).start(world.worker)
    with pytest.raises(ConnectionError):
        world.issuing(_down, store=store).cancel(world.worker)
    assert world.issuing(store=store).start(world.worker) == 1 and world.sent == [0, 1]


def test_a_tool_ahead_of_the_store_is_logged_with_both_numbers(world, caplog):
    first = world.issuing(store=MemoryLimitStore())
    first.start(world.worker)
    for _ in range(2):
        first.cancel(world.worker)
    again = world.issuing(store=MemoryLimitStore())
    with caplog.at_level(logging.WARNING, logger=authority.__name__):
        assert again.start(world.worker) == 3
    (record,) = caplog.records
    assert record.args == (2, 0, 3) and "one governor" in record.getMessage()
    caplog.clear()
    # A cancel that finds a tool ahead goes above it too. It has nothing to say:
    # a cancel is meant to end the tasks.
    world.publish(authority.end_worker_authority(world.governor, world.worker, after_epoch=4))
    with caplog.at_level(logging.WARNING, logger=authority.__name__):
        assert again.cancel(world.worker) == 6 and world.held() == [6, 6]
    assert not caplog.records


def test_a_second_governor_key_on_one_worker_is_logged(world, caplog):
    """A tool answers with the highest epoch any governor it trusts gave the
    worker, so a second key moves the first one's worker. The log says so."""
    second = _signer()
    keys = {g.did: g.get_public_key_multikey() for g in (world.governor, second)}
    world.tools = [gv.AuthorityEpochs(keys), gv.AuthorityEpochs(keys)]
    store = MemoryLimitStore()
    first = world.issuing(store=store)
    first.start(world.worker)
    assert first.cancel(world.worker) == 1
    with caplog.at_level(logging.WARNING, logger=authority.__name__):
        assert gv.IssuingEpochs(second, world.publish, store=store).start(world.worker) == 2
    assert [record.args for record in caplog.records] == [(1, 0, 2)]


# ---------------------------------------------------------------------------
# A memory store that a fork copied
# ---------------------------------------------------------------------------


def _copy(store):
    """What a fork leaves: the same records in another store, both marked."""
    twin = MemoryLimitStore()
    twin._records = dict(store._records)
    store._forks = twin._forks = -1  # made before a fork
    assert store._forked and twin._forked and not MemoryLimitStore()._forked
    return twin


def test_a_cancel_on_a_copied_store_ends_what_the_other_copy_issued(world):
    store = MemoryLimitStore()
    world.issuing(store=store).start(world.worker)
    one, two = world.issuing(store=store), world.issuing(store=_copy(store))
    # It publishes twice, so it ends up above whatever the tools held.
    assert one.cancel(world.worker) == 2 and world.sent == [0, 1, 2]
    under = one.epoch(world.worker)
    # The other copy still says 0. Its cancel must end the grants under 2.
    assert two.cancel(world.worker) > under
    assert world.held() == [3, 3] and two.epoch(world.worker) == 3
    assert one.cancel(world.worker) == 4 and world.held() == [4, 4]


def test_cancels_on_copied_stores_each_end_every_earlier_grant(world):
    store = MemoryLimitStore()
    world.issuing(store=store).start(world.worker)
    copies = [world.issuing(store=s) for s in (store, _copy(store), _copy(store))]
    issued = []
    for turn in range(12):
        issuing = copies[turn % 3]
        earlier = list(issued)
        epoch = issuing.cancel(world.worker)
        assert all(tool > grant for tool in world.held() for grant in earlier)
        assert world.held() == [epoch, epoch]
        issued.append(issuing.epoch(world.worker))


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_a_fork_marks_the_memory_store_in_both_processes():
    code = (
        "import logging, os, sys\n"
        "logging.basicConfig(stream=sys.stdout, format='%(message)s')\n"
        "from vouch import limit_store as ls\n"
        "store = ls._default_limit_store()\n"
        "store.swap('k', None, 'a', None)\n"
        "print('before', store._forked, flush=True)\n"
        "pid = os.fork()\n"
        "who = 'child' if pid == 0 else 'parent'\n"
        "if pid: os.waitpid(pid, 0)\n"
        "store.swap('k', 'a', 'b', None); store.swap('k', 'b', 'c', None)\n"
        "print(who, store._forked, flush=True)\n"
    )
    done = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", code], cwd=ROOT, capture_output=True, timeout=60
    )
    lines = done.stdout.decode().splitlines()
    assert lines[0] == "before False" and "child True" in lines and "parent True" in lines, done
    # Each process says once that it now keeps its own copy.
    assert sum("FileLimitStore" in line for line in lines) == 2


# ---------------------------------------------------------------------------
# publish_to: every tool first, then the vitals service
# ---------------------------------------------------------------------------


class Validated(World):
    """A world whose publish is ``gv.publish_to``, with a real vitals service."""

    def __init__(self):
        super().__init__()
        from vouch.heartbeat.vitals import HeartbeatVitals

        self.vitals = HeartbeatVitals(
            vitals_did=_signer().did,
            trusted_authorities={self.governor.did: self.governor.get_public_key_multikey()},
        )
        self.publish = gv.publish_to(self.tools, self.vitals)

    def vitals_epoch(self):
        return self.vitals.lineage.authority_record(self.governor.did, self.worker)["epoch"]


@pytest.fixture
def validated():
    return Validated()


def test_the_guide_uses_publish_to():
    with open(os.path.join(ROOT, "docs", "integrations", "tool-governor.md")) as guide:
        assert "gv.publish_to(every_tool, vitals)" in guide.read()


def test_a_lost_store_goes_on_above_the_tools_with_a_vitals(validated):
    issuing = validated.issuing(store=MemoryLimitStore())
    issuing.start(validated.worker)
    for _ in range(5):
        issuing.cancel(validated.worker)
    again = validated.issuing(store=MemoryLimitStore())  # the store is gone
    assert again.start(validated.worker) == 6 == again.epoch(validated.worker)
    assert again.cancel(validated.worker) == 7
    assert validated.held() == [7, 7] and validated.vitals_epoch() == 7


def test_a_restart_in_the_same_second_starts_with_a_vitals(validated, tmp_path):
    path = tmp_path / "governor.db"
    first = validated.issuing(store=FileLimitStore(path))
    assert first.start(validated.worker) == 0 and first.cancel(validated.worker) == 1
    # The vitals service holds this epoch from the same second and says so.
    for _ in range(3):
        again = validated.issuing(store=FileLimitStore(path))
        assert again.start(validated.worker) == 1 == again.epoch(validated.worker)
    assert validated.vitals_epoch() == 1 and validated.held() == [1, 1]


def test_cancels_at_the_same_moment_all_get_through_with_a_vitals(validated):
    governors = [validated.issuing() for _ in range(12)]
    governors[0].start(validated.worker)
    epochs, failures = [], []

    def cancel(issuing):
        try:
            epochs.append(issuing.cancel(validated.worker))
        except Exception as e:  # noqa: BLE001 - the test shows it
            failures.append(e)

    threads = [threading.Thread(target=cancel, args=(g,)) for g in governors]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not failures and sorted(epochs) == list(range(1, 13))
    assert validated.held() == [12, 12] and validated.vitals_epoch() == 12


def test_publish_to_reaches_every_other_tool_when_one_fails(validated):
    class Away:
        def publish(self, state):
            raise ConnectionError("this tool is away")

    publish = gv.publish_to([Away(), *validated.tools, Away()], validated.vitals)
    issuing = validated.issuing()
    issuing.start(validated.worker)
    issuing._publish = publish
    with pytest.raises(ConnectionError, match="away"):
        issuing.cancel(validated.worker)
    # The cancel is not done, and it still reached every tool that answers.
    assert validated.held() == [1, 1] and validated.vitals_epoch() == 1
    with pytest.raises(ValueError, match="issuing epoch"):
        issuing.epoch(validated.worker)
    issuing._publish = validated.publish
    assert issuing.cancel(validated.worker) == 2


def test_publish_to_raises_when_the_vitals_does_not_keep_the_state(world):
    from vouch.heartbeat.vitals import HeartbeatVitals

    stranger = _signer()
    vitals = HeartbeatVitals(
        vitals_did=_signer().did,
        trusted_authorities={stranger.did: stranger.get_public_key_multikey()},
    )
    issuing = world.issuing(gv.publish_to(world.tools, vitals))
    with pytest.raises(gv.EpochNotConfirmed, match="vitals"):
        issuing.start(world.worker)
    with pytest.raises(ValueError, match="issuing epoch"):
        issuing.epoch(world.worker)

    class Broken:
        def push_authority_state(self, state):
            raise ConnectionError("the vitals service is away")

    with pytest.raises(ConnectionError, match="vitals"):
        world.issuing(gv.publish_to(world.tools, Broken())).cancel(world.worker)
    assert world.held() == [1, 1]  # the tools still got each state


def test_publish_to_answers_for_each_tool_and_needs_one(world):
    publish = gv.publish_to(iter(world.tools))
    assert world.issuing(publish).start(world.worker) == 0
    assert publish(authority.end_worker_authority(world.governor, world.worker, after_epoch=4)) == [
        5,
        5,
    ]
    with pytest.raises(ValueError, match="one tool"):
        gv.publish_to([])
    forged = authority.end_worker_authority(_signer(), world.worker, after_epoch=8)
    with pytest.raises(ValueError, match="trusted authority"):
        publish(forged)
    assert world.held() == [5, 5]


# ---------------------------------------------------------------------------
# A store put back from an older copy
# ---------------------------------------------------------------------------


def test_a_cancel_after_the_store_was_put_back_ends_every_epoch_the_tools_hold(
    world, tmp_path, caplog
):
    path = tmp_path / "governor.db"
    issuing = world.issuing(store=FileLimitStore(path))
    issuing.start(world.worker)
    assert [issuing.cancel(world.worker) for _ in range(2)] == [1, 2]
    copy = path.read_bytes()
    assert issuing.cancel(world.worker) == 3  # grants are issued under 3
    right = path.read_bytes()
    path.write_bytes(copy)  # the store goes back to epoch 2, in place
    # A running program keeps to the counts it saw, and says so.
    with pytest.raises(LimitStoreError, match="went back"):
        issuing.cancel(world.worker)
    assert world.held() == [3, 3]
    path.write_bytes(right)
    # A program that starts with the older copy has seen nothing else. Another
    # name for the file stands for that program here.
    old = tmp_path / "started-again.db"
    old.touch(mode=0o600)
    old.write_bytes(copy)
    again = world.issuing(store=FileLimitStore(old, create=False))
    with caplog.at_level(logging.WARNING, logger=authority.__name__):
        assert again.cancel(world.worker) == 4
    assert world.held() == [4, 4] and again.epoch(world.worker) == 4
    assert "a tool holds epoch 3" in caplog.text


def test_a_cancel_after_a_memory_store_went_back_goes_past_what_the_tools_hold(world):
    store = MemoryLimitStore()
    issuing = world.issuing(store=store)
    issuing.start(world.worker)
    issuing.cancel(world.worker)
    copy = dict(store._records), dict(store._written)
    issuing.cancel(world.worker)
    store._records, store._written = dict(copy[0]), dict(copy[1])
    assert issuing.cancel(world.worker) == 3 and world.held() == [3, 3]
    store._records, store._written = dict(copy[0]), dict(copy[1])
    assert world.issuing(store=store).cancel(world.worker) == 4 and world.held() == [4, 4]


def test_a_first_cancel_asks_the_tools_and_a_failed_ask_leaves_no_epoch(world, tmp_path):
    path = tmp_path / "governor.db"
    issuing = world.issuing(store=FileLimitStore(path))
    issuing.start(world.worker)
    issuing.cancel(world.worker)
    world.sent.clear()
    # A new object sends again the epoch the tools hold, then the next one.
    assert world.issuing(store=FileLimitStore(path)).cancel(world.worker) == 2
    assert world.sent == [1, 2]
    # When that first ask fails, nothing is issued until a cancel gets through.
    for answer in (_down, lambda state: None, lambda state: ["one"]):
        fresh = world.issuing(answer, store=FileLimitStore(path))
        with pytest.raises((ConnectionError, gv.EpochNotConfirmed)):
            fresh.cancel(world.worker)
        with pytest.raises(ValueError, match="issuing epoch"):
            issuing.epoch(world.worker)
    assert world.issuing(store=FileLimitStore(path)).cancel(world.worker) == 6
    assert world.held() == [6, 6] and issuing.epoch(world.worker) == 6


def test_a_first_cancel_refuses_a_tool_far_ahead(world):
    store = MemoryLimitStore()
    world.issuing(store=store).start(world.worker)
    world.issuing(store=store).cancel(world.worker)

    def far(state):
        world.publish(state)
        return [authority._CATCH_UP + 50, 1]

    with pytest.raises(gv.EpochNotConfirmed, match="far ahead"):
        world.issuing(far, store=store).cancel(world.worker)
    with pytest.raises(ValueError, match="issuing epoch"):
        world.issuing(store=store).epoch(world.worker)
    assert world.issuing(store=store).cancel(world.worker) == 3
