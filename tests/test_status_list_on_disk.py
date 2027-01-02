"""A saved status list survives a power cut: its folders, the list and the
name it is saved under are each flushed to disk, in that order."""

from __future__ import annotations

import os
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from vouch.status.list import FilesystemStatusListStore, StatusList


def _recorded(monkeypatch: Any, names: Dict[str, str]) -> List[str]:
    """Each flush, rename and new folder, in order, named by ``names``."""
    opened: Dict[int, str] = {}
    steps: List[str] = []
    real = SimpleNamespace(open=os.open, fsync=os.fsync, replace=os.replace, mkdir=os.mkdir)

    def name(path: str) -> str:
        path = os.path.abspath(path)
        if path.endswith(".json.tmp"):
            return "temp"
        return names.get(path, path)

    def open_(path: Any, *a: Any, **k: Any) -> int:
        fd = real.open(path, *a, **k)
        opened[fd] = str(path)
        return fd

    def fsync(fd: int) -> None:
        real.fsync(fd)
        steps.append("flush " + name(opened.get(fd, "?")))

    def replace(src: Any, dst: Any) -> None:
        real.replace(src, dst)
        steps.append("put " + name(str(dst)))

    def mkdir(path: Any, *a: Any, **k: Any) -> None:
        real.mkdir(path, *a, **k)
        steps.append("make " + name(str(path)))

    for what, fake in (("open", open_), ("fsync", fsync), ("replace", replace), ("mkdir", mkdir)):
        monkeypatch.setattr(os, what, fake)
    return steps


def test_a_saved_list_and_its_new_folders_are_flushed_in_order(
    tmp_path: Any, monkeypatch: Any
) -> None:
    folder = tmp_path / "a" / "status"
    path = str(folder / "list.json")
    names = {str(tmp_path): "top", str(tmp_path / "a"): "a", str(folder): "status", path: "list"}
    store = FilesystemStatusListStore(path)
    steps = _recorded(monkeypatch, names)
    store.save(StatusList(status_list_id="https://issuer.example/status/3"))
    assert steps == [
        "make a",
        "flush top",
        "make status",
        "flush a",
        "flush temp",
        "put list",
        "flush status",
    ]
    # Saved again: the folders are there, and only the list is flushed.
    steps.clear()
    store.save(StatusList(status_list_id="https://issuer.example/status/3"))
    assert steps == ["flush temp", "put list", "flush status"]


@pytest.mark.skipif(os.name == "nt", reason="a folder is not opened on Windows")
def test_a_folder_that_cannot_be_flushed_fails_the_save(tmp_path: Any, monkeypatch: Any) -> None:
    """A name that is not known to be on disk is not a save."""
    from vouch import _durable

    path = str(tmp_path / "list.json")
    real = os.open

    def no_folder(p: Any, flags: int, *a: Any, **k: Any) -> int:
        if os.path.isdir(p):
            raise PermissionError(13, "Permission denied", p)
        return real(p, flags, *a, **k)

    monkeypatch.setattr(_durable.os, "open", no_folder)
    with pytest.raises(PermissionError):
        FilesystemStatusListStore(path).save(StatusList(status_list_id="https://i.example/s/1"))
