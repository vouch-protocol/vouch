"""The signed, chained log a vitals service keeps what must outlive a
restart in: job pass freezes and each job's family."""

from __future__ import annotations

import json
import os
import shutil
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from vouch import AgentIdentity, Signer
from vouch.job.signed_log import OneSignatureError, SignedLog


pytestmark = pytest.mark.post_quantum_default


@pytest.fixture()
def where(tmp_path: Any) -> Any:
    store = tmp_path / "store"
    store.mkdir()
    return {
        "log": str(tmp_path / "x.jsonl"),
        "store": str(store),
        "signer": AgentIdentity(persist=False)._signer,
    }


def _log(where: Any, **rule: Any) -> SignedLog:
    return SignedLog(where["log"], where["signer"], where["store"], name="x", **rule)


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


def test_each_part_is_on_disk_before_the_next_is_written(where: Any, monkeypatch: Any) -> None:
    """A write the power cut half way leaves a log the next start reads or
    refuses, never one that quietly lost a line: the line is flushed before
    the head names it, and the head before its copy in the counter's
    folder. Each new name is flushed in its folder too, or a power cut can
    take a whole new file away, and the first freeze with it."""
    log = _log(where)
    folder = os.path.dirname(where["log"])
    anchors = os.path.join(where["store"], "anchors")
    names = {
        where["log"]: "line",
        where["log"] + ".head": "head",
        os.path.join(anchors, "x.json"): "anchor",
        folder: "log folder",
        where["store"]: "store folder",
        anchors: "anchors folder",
    }
    opened: Dict[int, str] = {}
    steps: List[str] = []
    real = SimpleNamespace(
        open=os.open, write=os.write, fsync=os.fsync, replace=os.replace, mkdir=os.mkdir
    )

    def name(path: str) -> str:
        path = os.path.abspath(path)
        if path.endswith(".new"):
            path = path[: -len(".new")]
        return names.get(path, path)

    def open_(path: Any, *a: Any, **k: Any) -> int:
        fd = real.open(path, *a, **k)
        opened[fd] = str(path)
        return fd

    def write(fd: int, data: bytes) -> int:
        if fd in opened:
            steps.append("write " + name(opened[fd]))
        return real.write(fd, data)

    def fsync(fd: int) -> None:
        real.fsync(fd)
        steps.append("flush " + name(opened.get(fd, "?")))

    def replace(src: Any, dst: Any) -> None:
        real.replace(src, dst)
        steps.append("put " + name(str(dst)))

    def mkdir(path: Any, *a: Any, **k: Any) -> None:
        real.mkdir(path, *a, **k)
        steps.append("make " + name(str(path)))

    for what, fake in (
        ("open", open_),
        ("write", write),
        ("fsync", fsync),
        ("replace", replace),
        ("mkdir", mkdir),
    ):
        monkeypatch.setattr(os, what, fake)
    log.append({"a": 1})
    assert steps == [
        "write line",
        "flush line",
        "flush log folder",
        "write head",
        "flush head",
        "put head",
        "flush log folder",
        "make anchors folder",
        "flush store folder",
        "write anchor",
        "flush anchor",
        "put anchor",
        "flush anchors folder",
    ]
    steps.clear()
    log.append({"a": 2})
    assert steps == [
        "write line",
        "flush line",
        "write head",
        "flush head",
        "put head",
        "flush log folder",
        "write anchor",
        "flush anchor",
        "put anchor",
        "flush anchors folder",
    ]


def _heads(where: Any) -> List[str]:
    return [where["log"] + ".head", os.path.join(where["store"], "anchors", "x.json")]


def _edit_heads(where: Any, change: Any) -> None:
    for path in _heads(where):
        head = json.loads(open(path).read())
        change(head)
        open(path, "w").write(json.dumps(head))


def test_the_head_is_signed_twice_and_covers_every_line(where: Any) -> None:
    log = _log(where)
    log.append({"a": 1})
    log.append({"a": 2})
    for path in _heads(where):
        assert set(json.loads(open(path).read())) == {"n", "last", "sig", "mldsaSig"}
    # Someone with the Ed25519 key alone rewrites the last line and the heads.
    forger = SimpleNamespace(_raw_priv=where["signer"]._raw_priv)
    good = {p: open(p).read() for p in _heads(where)}
    for path in [where["log"], *good]:
        os.remove(path)
    forged = SignedLog(where["log"], forger, where["store"], name="x", post_quantum=False)
    forged.append({"a": 1})
    forged.append({"a": 9})
    with pytest.raises(OneSignatureError):
        _log(where)
    _edit_heads(where, lambda h: h.update(mldsaSig=json.loads(good[_heads(where)[0]])["mldsaSig"]))
    with pytest.raises(ValueError, match="not a head"):
        _log(where)


@pytest.mark.parametrize("bad", ["", "AAAA", None, 5, "é"])
def test_a_second_signature_that_is_none_stops_the_start(where: Any, bad: Any) -> None:
    _log(where).append({"a": 1})
    _edit_heads(where, lambda h: h.update(mldsaSig=bad))
    with pytest.raises(ValueError):
        _log(where)


def test_a_log_from_5_0_0_is_read_once_and_signed_again(where: Any) -> None:
    _log(where, post_quantum=False).append({"a": 1})
    line = "require_post_quantum=False (vouch vitals --no-require-post-quantum-logs)"
    with pytest.raises(OneSignatureError) as said:
        _log(where)
    assert line in str(said.value)
    assert _log(where, require_post_quantum=False).entries == [{"a": 1}]
    assert _log(where).entries == [{"a": 1}]
    # And back: an older version reads heads with one signature only.
    _log(where, post_quantum=False)
    for path in _heads(where):
        assert set(json.loads(open(path).read())) == {"n", "last", "sig"}


def test_a_service_with_no_ml_dsa_key_is_told_what_to_do(where: Any) -> None:
    where["signer"] = Signer(private_key=where["signer"]._key.export_private(), did="did:web:v.org")
    with pytest.raises(ValueError) as said:
        _log(where)
    for part in ("vouch init --add-post-quantum-key", "vouch vitals --no-post-quantum-logs"):
        assert part in str(said.value)
    _log(where, post_quantum=False).append({"a": 1})
    assert _log(where, post_quantum=False).entries == [{"a": 1}]
    with pytest.raises(ValueError, match="post_quantum is True or False"):
        _log(where, post_quantum=None)


def test_the_counter_and_each_family_record_follow_the_rule(tmp_path: Any) -> None:
    from vouch.heartbeat.job_freezes import JobFreezes
    from vouch.job import FileJobStore, MemoryJobStore
    from vouch.servers.vitals.count import VitalsCounter
    from vouch.servers.vitals.family import FamilyWatch

    vitals = AgentIdentity(persist=False)._signer
    folder = str(tmp_path / "jobs")
    store_id = MemoryJobStore().store_id
    FileJobStore(store_id, folder, create=True)
    card = AgentIdentity(persist=False).job_card(
        "Look up 2",
        to=AgentIdentity(persist=False).did,
        tools=[{"name": "look_up", "arguments": ["id"]}],
        target="shop",
        approve=lambda screen, body: True,
        store=FileJobStore(store_id, folder),
    )

    def start(**rule: bool) -> Any:
        logs = {f"{k}_logs": v for k, v in rule.items()}
        counter = VitalsCounter(
            FileJobStore(store_id, folder),
            signer=vitals,
            owners=[card["issuer"]],
            families_file=folder + ".families",
            pauses_file=folder + ".pauses",
            **logs,
        )
        JobFreezes(folder + ".freezes", vitals, None, folder, **counter.log_rule)
        return FamilyWatch(counter, folder=str(tmp_path / "family"), anchor_folder=folder)

    watch = start(post_quantum=False)
    watch._family(watch._digest_of(card), card)
    records = [n for n in os.listdir(tmp_path / "family") if n.endswith(".jsonl")]
    assert len(records) == 1
    with pytest.raises(OneSignatureError):
        start()
    assert not [n for n in os.listdir(tmp_path / "family") if n.endswith(".refused")]
    assert len(start(require_post_quantum=False)._cards) == 1
    assert len(start()._cards) == 1


@pytest.mark.parametrize("bad", ["", "AAAA", None, 5, "other key"])
def test_one_signature_enough_still_checks_a_second_one_that_is_there(where: Any, bad: Any) -> None:
    """With --no-require-post-quantum-logs a head may have no ML-DSA
    signature, but one that is there must be the service's own."""
    _log(where).append({"a": 1})
    if bad == "other key":
        other = {
            "log": where["log"] + ".other",
            "store": where["store"] + "-other",
            "signer": AgentIdentity(persist=False)._signer,
        }
        os.mkdir(other["store"])
        _log(other).append({"a": 1})
        bad = json.loads(open(other["log"] + ".head").read())["mldsaSig"]
    _edit_heads(where, lambda h: h.update(mldsaSig=bad))
    with pytest.raises(ValueError, match="not a head"):
        _log(where, require_post_quantum=False)
    # Taken off, it is a head from an older version: read, and signed again.
    _edit_heads(where, lambda h: h.pop("mldsaSig"))
    assert _log(where, require_post_quantum=False).entries == [{"a": 1}]
    assert _log(where).entries == [{"a": 1}]
