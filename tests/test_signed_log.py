"""The signed, chained log a vitals service keeps what must outlive a
restart in: job pass freezes and each job's family."""

from __future__ import annotations

import json
import os
import shutil
from typing import Any

import pytest

from vouch import AgentIdentity
from vouch.job.signed_log import SignedLog


@pytest.fixture()
def where(tmp_path: Any) -> Any:
    store = tmp_path / "store"
    store.mkdir()
    return {
        "log": str(tmp_path / "x.jsonl"),
        "store": str(store),
        "signer": AgentIdentity(persist=False)._signer,
    }


def _log(where: Any) -> SignedLog:
    return SignedLog(where["log"], where["signer"], where["store"], name="x")


def test_entries_come_back_after_a_restart(where: Any) -> None:
    log = _log(where)
    log.append({"a": 1})
    log.append({"a": 2})
    assert _log(where).entries == [{"a": 1}, {"a": 2}]


def test_an_older_log_and_head_put_back_together_stop_the_start(where: Any) -> None:
    log = _log(where)
    log.append({"a": 1})
    older = {p: open(p).read() for p in (where["log"], where["log"] + ".head")}
    log.append({"a": 2})
    for path, text in older.items():
        open(path, "w").write(text)
    with pytest.raises(ValueError, match="put back"):
        _log(where)


@pytest.mark.parametrize("gone", ["both", "log", "head", "anchor"])
def test_a_missing_part_stops_the_start(where: Any, gone: str) -> None:
    _log(where).append({"a": 1})
    anchor = os.path.join(where["store"], "anchors", "x.json")
    paths = {
        "both": [where["log"], where["log"] + ".head"],
        "log": [where["log"]],
        "head": [where["log"] + ".head"],
        "anchor": [anchor],
    }[gone]
    for path in paths:
        os.remove(path)
    with pytest.raises(ValueError):
        _log(where)


def test_a_line_changed_added_or_taken_out_stops_the_start(where: Any) -> None:
    log = _log(where)
    log.append({"a": 1})
    log.append({"a": 2})
    lines = open(where["log"]).read().splitlines()
    saved = where["log"] + ".saved"
    shutil.copy(where["log"], saved)
    changed = json.loads(lines[0])
    changed["a"] = 9
    for text in (
        "\n".join([json.dumps(changed), lines[1]]) + "\n",
        "\n".join(lines + [lines[1]]) + "\n",
        lines[1] + "\n",
    ):
        open(where["log"], "w").write(text)
        with pytest.raises(ValueError):
            _log(where)


def test_another_vitals_key_cannot_read_it(where: Any) -> None:
    _log(where).append({"a": 1})
    with pytest.raises(ValueError):
        SignedLog(where["log"], AgentIdentity(persist=False)._signer, where["store"], name="x")


def test_an_entry_may_not_hold_the_logs_own_members(where: Any) -> None:
    with pytest.raises(ValueError):
        _log(where).append({"sig": "x"})


def test_a_log_without_the_counters_folder_is_refused(where: Any) -> None:
    from vouch.heartbeat.job_freezes import JobFreezes

    with pytest.raises(TypeError):
        SignedLog(where["log"], where["signer"])  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        SignedLog(where["log"], where["signer"], "", name="x")
    with pytest.raises(ValueError):
        JobFreezes(where["log"], signer=where["signer"])
