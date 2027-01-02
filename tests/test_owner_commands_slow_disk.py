"""The owner's commands on a machine whose disk is slow.

The vitals service writes an owner's change (an unfreeze, a stop, a yes) to
disk before it answers. On a busy machine that can take seconds. The owner's
commands wait as long as a store may (``MOST_TIMEOUT``), and when the wait
runs out anyway they say plainly that the change may have been made, with
the exact command to check.
"""

from __future__ import annotations

import argparse
import http.client
import os
import socket
import time
import urllib.error
from typing import Any

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")
pytest.importorskip("httpx", reason="httpx not installed")

from test_job_pass_vitals import Job, _freeze_the_lead, _freezes_file  # noqa: E402
from test_vitals_count import serving  # noqa: E402
from vouch.cli import _job  # noqa: E402
from vouch.job import sign_stop  # noqa: E402
from vouch.job import vitals as vitals_client  # noqa: E402
from vouch.job.vitals import NotConfirmed, VitalsJobStore  # noqa: E402

#: How long each disk flush takes here. An unfreeze is five flushes, so it
#: is answered after about 3 seconds: past the 2 second default.
FLUSH = 0.6


REAL_FSYNC = os.fsync

#: The vitals service here signs with Ed25519 alone (tests/_classical.py), so
#: the owner's commands run with the opt-out, and each command they print
#: must carry it too.
ONE_KEY = " --no-require-post-quantum"


@pytest.fixture()
def job(tmp_path: Any, monkeypatch: Any) -> Any:
    """A job counted at a vitals service served here, as in test_job_pass_vitals."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    made = Job()
    with serving(made.app) as url:
        made.url = url
        try:
            yield made
        finally:
            made.stop_all()


def _slow_disk(monkeypatch: Any) -> None:
    real = REAL_FSYNC

    def slow(fd: int) -> None:
        time.sleep(FLUSH)
        real(fd)

    monkeypatch.setattr(os, "fsync", slow)


def _lifted(world: Any) -> bool:
    """Whether the vitals service lifted the freeze, once its disk is done."""
    for _ in range(100):
        if not world.coordinator.job_frozen(world.lead.did):
            return True
        time.sleep(0.1)
    return False


def test_the_owners_store_waits_for_a_slow_disk(job: Any, tmp_path: Any, monkeypatch: Any) -> None:
    _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    _slow_disk(monkeypatch)
    store = _job._vitals_store(job.url, job.card, None, "vouch job unfreeze", both=False)
    assert store.timeout == vitals_client.MOST_TIMEOUT
    assert store.unfreeze(job.owner, job.card, job.lead.did) is True


def test_no_answer_in_time_says_the_change_may_have_been_made(
    job: Any, tmp_path: Any, monkeypatch: Any
) -> None:
    _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    _slow_disk(monkeypatch)
    store = VitalsJobStore.of(job.url, job.card, timeout=1)
    with pytest.raises(NotConfirmed, match="no answer within 1 seconds, so the change may have"):
        store.unfreeze(job.owner, job.card, job.lead.did)
    # And it was: the words are true.
    assert _lifted(job)


def test_the_unfreeze_command_gives_the_command_to_check(
    job: Any, tmp_path: Any, monkeypatch: Any
) -> None:
    _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    _slow_disk(monkeypatch)
    monkeypatch.setattr(vitals_client, "MOST_TIMEOUT", 1.0)
    monkeypatch.setattr(_job, "_card_file", lambda path: job.card)
    monkeypatch.setattr(_job, "_owner", lambda *a: (job.owner, None))
    monkeypatch.setattr(_job, "_forget", lambda owner: None)
    did = job.lead.did
    args = argparse.Namespace(
        did=did,
        vitals=job.url,
        card="card.json",
        vitals_did=None,
        unlocked_owner_key=True,
        require_post_quantum=False,
    )
    with pytest.raises(SystemExit) as said:
        _job.cmd_job_unfreeze(args)
    words = str(said.value)
    assert "The unfreeze is NOT confirmed" in words
    assert "the change may have been made there" in words
    check = (
        f"Check again with: vouch job unfreeze {did} --vitals {job.url} --card card.json{ONE_KEY}"
    )
    assert words.endswith(check)
    assert _lifted(job)
    # The check: run again, it says the agent is not frozen any more.
    monkeypatch.setattr(os, "fsync", REAL_FSYNC)
    monkeypatch.setattr(vitals_client, "MOST_TIMEOUT", 30.0)
    assert _job.cmd_job_unfreeze(args) == 0


def _pauses_file(job: Any, tmp_path: Any) -> Any:
    """The vitals service keeps pauses on disk, as a real one does."""
    from vouch.servers.vitals.pauses import JobPauses

    folder = tmp_path / "pauses.store"
    folder.mkdir()
    kept = JobPauses(
        job.counter.store_id,
        str(tmp_path / "pauses.jsonl"),
        job.vitals._signer,
        anchor_folder=str(folder),
    )
    job.counter.pauses = kept
    job.counter._store.pauses = kept
    return kept


def test_a_pause_with_no_answer_in_time_can_still_be_lifted(
    job: Any, tmp_path: Any, monkeypatch: Any, capsys: Any
) -> None:
    """The pause id is said before the pause is sent. When no answer comes,
    the check is a read that lists the pause, and the go-on command names
    that same id, so the owner never makes a second pause while checking."""
    kept = _pauses_file(job, tmp_path)
    _slow_disk(monkeypatch)
    monkeypatch.setattr(vitals_client, "MOST_TIMEOUT", 1.0)
    monkeypatch.setattr(_job, "_card_file", lambda path: job.card)
    monkeypatch.setattr(_job, "_owner", lambda *a: (job.owner, None))
    monkeypatch.setattr(_job, "_forget", lambda owner: None)
    did, pinned = job.lead.did, job.vitals.did
    args = argparse.Namespace(
        did=did,
        vitals=job.url,
        card="card.json",
        vitals_did=pinned,
        unlocked_owner_key=True,
        require_post_quantum=False,
    )
    with pytest.raises(SystemExit) as said:
        _job.cmd_job_pause(args)
    (pause,) = capsys.readouterr().out.split("as pause ")[1].split(".")[:1]
    words = str(said.value)
    assert "The pause is NOT confirmed" in words
    assert "the change may have been made there" in words
    inbox = f"vouch job inbox --vitals {job.url} --card card.json --vitals-did {pinned}{ONE_KEY}"
    assert f"Check again with: {inbox}\n" in words
    resume = (
        f"vouch job resume {did} {pause} --vitals {job.url} --card card.json --vitals-did {pinned}"
        + ONE_KEY
    )
    assert words.endswith(f"If it is paused, to let it go on: {resume}")
    # It was kept, under the id said first, and only once.
    for _ in range(100):
        if kept.active():
            break
        time.sleep(0.1)
    assert [(p["did"], p["pause"]) for p in kept.active()] == [(did, pause)]
    # The check reads and changes nothing; the go-on with that id lifts it.
    monkeypatch.setattr(os, "fsync", REAL_FSYNC)
    monkeypatch.setattr(vitals_client, "MOST_TIMEOUT", 30.0)
    assert _job.cmd_job_inbox(argparse.Namespace(**vars(args))) == 0
    assert pause in capsys.readouterr().out
    assert [p["pause"] for p in kept.active()] == [pause]
    _job.cmd_job_resume(argparse.Namespace(**vars(args), pause=pause))
    assert kept.active() == []


def test_a_go_on_with_no_answer_in_time_says_to_read_the_inbox(
    job: Any, tmp_path: Any, monkeypatch: Any
) -> None:
    from vouch.job import sign_pause

    kept = _pauses_file(job, tmp_path)
    pause = VitalsJobStore.of(job.url, job.card).pause(
        sign_pause(job.owner, job.card, job.lead.did), job.card
    )
    _slow_disk(monkeypatch)
    monkeypatch.setattr(vitals_client, "MOST_TIMEOUT", 1.0)
    monkeypatch.setattr(_job, "_card_file", lambda path: job.card)
    monkeypatch.setattr(_job, "_owner", lambda *a: (job.owner, None))
    monkeypatch.setattr(_job, "_forget", lambda owner: None)
    args = argparse.Namespace(
        did=job.lead.did,
        pause=pause,
        vitals=job.url,
        card="card.json",
        vitals_did=job.vitals.did,
        unlocked_owner_key=True,
        require_post_quantum=False,
    )
    with pytest.raises(SystemExit) as said:
        _job.cmd_job_resume(args)
    inbox = (
        f"vouch job inbox --vitals {job.url} --card card.json --vitals-did {job.vitals.did}"
        + ONE_KEY
    )
    assert str(said.value).endswith(f"Check again with: {inbox}")
    for _ in range(100):
        if not kept.active():
            break
        time.sleep(0.1)
    assert kept.active() == []


def _cut(error: BaseException) -> Any:
    def open_(*args: Any, **kwargs: Any) -> Any:
        raise error

    return open_


@pytest.mark.parametrize(
    "error",
    [
        ConnectionResetError(104, "Connection reset by peer"),
        BrokenPipeError(32, "Broken pipe"),
        http.client.RemoteDisconnected("Remote end closed connection without response"),
        urllib.error.URLError(ConnectionResetError(104, "Connection reset by peer")),
        urllib.error.URLError(TimeoutError("timed out")),
    ],
    ids=["reset", "broken pipe", "closed", "reset in a URLError", "run out"],
)
def test_a_cut_after_sending_may_have_made_the_change(job: Any, error: Any) -> None:
    """Once the request may have gone out, the owner is told the change may
    have been made, whatever cut the answer off."""
    store = VitalsJobStore.of(job.url, job.card)
    store._opener.open = _cut(error)
    with pytest.raises(NotConfirmed, match="so the change may have been made there"):
        store.stop(sign_stop(job.owner, job.card), job.card)


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")),
        urllib.error.URLError(socket.gaierror(-2, "Name or service not known")),
        ConnectionRefusedError(111, "Connection refused"),
    ],
    ids=["refused", "no such name", "refused, bare"],
)
def test_only_a_refused_connection_or_an_unknown_name_could_not_be_reached(
    job: Any, error: Any
) -> None:
    store = VitalsJobStore.of(job.url, job.card)
    store._opener.open = _cut(error)
    with pytest.raises(ValueError, match="could not be reached") as said:
        store.stop(sign_stop(job.owner, job.card), job.card)
    assert not isinstance(said.value, NotConfirmed)


def test_a_pause_that_is_kept_prints_the_go_on_with_the_pinned_did(
    job: Any, tmp_path: Any, monkeypatch: Any, capsys: Any
) -> None:
    """The go-on command printed after a pause is the one to run: with the
    vitals service's DID when the pause was given it, and without when not."""
    kept = _pauses_file(job, tmp_path)
    monkeypatch.setattr(_job, "_card_file", lambda path: job.card)
    monkeypatch.setattr(_job, "_owner", lambda *a: (job.owner, None))
    monkeypatch.setattr(_job, "_forget", lambda owner: None)
    did, pinned = job.lead.did, job.vitals.did
    for given in (pinned, None):
        args = argparse.Namespace(
            did=did,
            vitals=job.url,
            card="card.json",
            vitals_did=given,
            unlocked_owner_key=True,
            require_post_quantum=False,
        )
        assert _job.cmd_job_pause(args) == 0
        (pause,) = [p["pause"] for p in kept.active()]
        resume = f"vouch job resume {did} {pause} --vitals {job.url} --card card.json" + (
            f" --vitals-did {given}" if given else ""
        )
        resume += ONE_KEY
        assert capsys.readouterr().out.rstrip("\n").endswith(f"To let it go on: {resume}")
        _job.cmd_job_resume(argparse.Namespace(**vars(args), pause=pause))
        assert kept.active() == []


def test_the_check_commands_carry_the_vitals_options_they_were_run_with() -> None:
    """With both signatures (the default), the inbox check names the vitals
    service as it was given, with its ML-DSA key; with the opt-out, it says
    the opt-out too, so the check reads the answer the same way."""
    both = argparse.Namespace(vitals="http://v", card="card.json", vitals_did="did:key:z6Mk=uKEY")
    assert _job._inbox_check(both) == (
        "vouch job inbox --vitals http://v --card card.json --vitals-did did:key:z6Mk=uKEY"
    )
    one = argparse.Namespace(**vars(both), require_post_quantum=False)
    assert _job._inbox_check(one) == _job._inbox_check(both) + ONE_KEY
