"""The heartbeat lineage files survive a power cut: each new name is flushed
in its folder, after what it names is flushed.

A lineage journal holds the freezes a vitals service made; an agent's own
lineage file holds its session chain. Each is written, flushed, and then its
folder flushed, so a power cut never takes a whole new file away.
"""

from __future__ import annotations

import os
from types import SimpleNamespace
from typing import Any, Dict, List

from vouch.heartbeat.lineage import AgentLineageStore, LineageRegistry


def _recorded(monkeypatch: Any, names: Dict[str, str]) -> List[str]:
    """Each write, flush, rename and new folder, in order, named by
    ``names`` (a path ending in .tmp is named as the path it becomes)."""
    opened: Dict[int, str] = {}
    steps: List[str] = []
    real = SimpleNamespace(
        open=os.open, write=os.write, fsync=os.fsync, replace=os.replace, mkdir=os.mkdir
    )

    def name(path: str) -> str:
        path = os.path.abspath(path)
        if path.endswith(".tmp"):
            path = path[: -len(".tmp")]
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
    return steps


def test_a_new_journal_is_flushed_in_its_folder(tmp_path: Any, monkeypatch: Any) -> None:
    journal = str(tmp_path / "lineage.jsonl")
    registry = LineageRegistry(path=journal, background_compaction=False)
    steps = _recorded(monkeypatch, {journal: "journal", str(tmp_path): "folder"})
    registry._write([{"op": "auth_drop", "key": "k1"}])
    assert steps == ["write journal", "flush journal", "flush folder"]
    # The name is there now: a later line needs no folder flush.
    steps.clear()
    registry._write([{"op": "auth_drop", "key": "k2"}])
    assert steps == ["write journal", "flush journal"]


def test_an_agents_lineage_file_and_its_folders_are_flushed(
    tmp_path: Any, monkeypatch: Any
) -> None:
    from vouch import AgentIdentity

    did = AgentIdentity(persist=False).did
    top, middle, folder = tmp_path, tmp_path / "a", tmp_path / "a" / "lineage"
    names = {str(top): "top", str(middle): "a", str(folder): "lineage"}
    steps = _recorded(monkeypatch, names)
    store = AgentLineageStore(did, str(folder), create=True)
    names[store.path] = "file"
    steps.clear()
    store._save()
    assert steps == ["write file", "flush file", "put file", "flush lineage"]


def test_each_new_lineage_folder_is_flushed_in_the_one_above(
    tmp_path: Any, monkeypatch: Any
) -> None:
    from vouch import AgentIdentity

    did = AgentIdentity(persist=False).did
    top, middle, folder = tmp_path, tmp_path / "a", tmp_path / "a" / "lineage"
    names = {str(top): "top", str(middle): "a", str(folder): "lineage"}
    steps = _recorded(monkeypatch, names)
    AgentLineageStore(did, str(folder), create=True)
    assert steps[:4] == ["make a", "flush top", "make lineage", "flush a"]
    assert steps[-2:] == ["put " + steps[-2].split(" ", 1)[1], "flush lineage"]


def test_a_new_vitals_data_folder_is_flushed_in_the_one_above(
    tmp_path: Any, monkeypatch: Any
) -> None:
    import pytest

    pytest.importorskip("fastapi", reason="fastapi not installed")
    from vouch.servers.vitals import server

    top, folder = tmp_path, tmp_path / "vitals" / "data"
    steps = _recorded(
        monkeypatch, {str(top): "top", str(top / "vitals"): "vitals", str(folder): "data"}
    )
    server._revocation_registry(str(folder))
    assert steps[:4] == ["make vitals", "flush top", "make data", "flush vitals"]
