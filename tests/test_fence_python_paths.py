"""The folders a Python agent needs inside the fence, found with no flag.

``vouch job`` opens them for reading and running, never for writing. Only
the ``bin``, ``lib`` and ``include`` folders of a real Python install, or of
a virtual environment made from one, are opened. A folder that holds the key
store, your home folder itself, ``/`` or anything in ``/etc`` is never
opened.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Tuple

import pytest

from vouch.tools import fence


def _install(base: Path, version: str = "3.12") -> Path:
    """A Python install at ``base``: ``bin/pythonX.Y`` and
    ``lib/pythonX.Y/os.py``. The interpreter file is never run here."""
    (base / "bin").mkdir(parents=True, exist_ok=True)
    (base / "lib" / f"python{version}").mkdir(parents=True, exist_ok=True)
    (base / "lib" / f"python{version}" / "os.py").write_text("", "utf-8")
    (base / "include").mkdir(exist_ok=True)
    (base / "share").mkdir(exist_ok=True)
    python = base / "bin" / f"python{version}"
    if not python.exists():
        python.write_text("", "utf-8")
        python.chmod(0o755)
    return python


def _venv(root: Path, base: Path, home_line: str = "", version: str = "3.12") -> Path:
    """A virtual environment made from the Python install at ``base``."""
    real = _install(base, version)
    (root / "bin").mkdir(parents=True)
    (root / "lib" / f"python{version}" / "site-packages").mkdir(parents=True)
    home = home_line or str(base / "bin")
    (root / "pyvenv.cfg").write_text(f"home = {home}\nversion = {version}.1\n", "utf-8")
    python = root / "bin" / "python"
    python.symlink_to(real)
    return python


def _real(*parts: Path) -> Tuple[str, ...]:
    return tuple(os.path.realpath(p) for p in parts)


def _none_in(found: Tuple[str, ...], folder: Path) -> bool:
    real = os.path.realpath(folder)
    return all(not fence._overlaps(p, real) for p in found)


def _paths(python: Path, tmp_path: Path) -> Tuple[str, ...]:
    work = tmp_path / "w"
    return fence._python_paths([str(python)], str(work), writable=[str(work)])


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("VOUCH_DIR", raising=False)
    return home


def test_a_venv_python_gets_the_parts_of_its_environment_and_its_base(tmp_path, home):
    env, base = tmp_path / "envs" / "agent", tmp_path / "pythons" / "3.12"
    python = _venv(env, base)
    found = fence._python_paths([str(python), "agent.py"], str(tmp_path))
    for part in _real(env / "bin", env / "lib", env / "pyvenv.cfg", base / "bin", base / "lib"):
        assert part in found
    assert os.path.realpath(base / "include") in found
    # Never the whole folder, nor what else it holds.
    assert os.path.realpath(env) not in found
    assert os.path.realpath(base) not in found
    assert _none_in(found, base / "share")


def test_a_plain_python_install_gets_its_bin_lib_and_include(tmp_path, home):
    base = tmp_path / "opt" / "py"
    found = fence._python_paths([str(_install(base))], str(tmp_path))
    assert set(_real(base / "bin", base / "lib", base / "include")) <= set(found)
    assert _none_in(found, base / "share")


def test_a_program_that_is_not_python_gets_nothing(tmp_path, home):
    tool = tmp_path / "bin" / "node"
    tool.parent.mkdir()
    tool.write_text("#!/bin/sh\n", "utf-8")
    tool.chmod(0o755)
    assert fence._python_paths([str(tool), "agent.js"], str(tmp_path)) == ()
    assert fence._python_paths([], str(tmp_path)) == ()
    assert fence._python_paths(["no-such-program-here"], str(tmp_path)) == ()


def test_a_name_that_only_looks_like_python_gets_nothing(tmp_path, home):
    tool = tmp_path / "bin" / "python-evil"
    tool.parent.mkdir()
    tool.write_text("#!/bin/sh\n", "utf-8")
    tool.chmod(0o755)
    assert fence._python_paths([str(tool)], str(tmp_path)) == ()


def test_the_home_folder_and_the_key_store_are_never_opened(tmp_path, home, monkeypatch):
    # A venv made right in the home folder, from a Python whose lib folder
    # holds the key store: neither is opened, as the agent could read your key.
    base = tmp_path / "py"
    vouch_dir = base / "lib" / ".vouch"
    vouch_dir.mkdir(parents=True)
    monkeypatch.setenv("VOUCH_DIR", str(vouch_dir))
    found = fence._python_paths([str(_venv(home, base))], str(tmp_path))
    assert os.path.realpath(home) not in found
    assert _none_in(found, vouch_dir)
    assert os.sep not in found


def test_a_venv_above_the_home_folder_is_never_opened(tmp_path, home):
    # A pyvenv.cfg one level up would open the home folder and everything in it.
    found = fence._python_paths([str(_venv(tmp_path, tmp_path / "base"))], str(tmp_path))
    assert all(not fence._is_within(os.path.realpath(home), p) for p in found)
    assert os.path.realpath(tmp_path / "lib") not in found


def test_a_broken_pyvenv_cfg_opens_nothing_of_the_environment(tmp_path, home):
    python = _venv(tmp_path / "env", tmp_path / "base")
    (tmp_path / "env" / "pyvenv.cfg").write_bytes(b"\xff\xfe home")
    found = fence._python_paths([str(python)], str(tmp_path))
    assert all(not fence._is_within(p, os.path.realpath(tmp_path / "env")) for p in found)


def test_a_venv_the_agent_can_change_widens_nothing(tmp_path, home):
    """An agent in an earlier run could rewrite a venv in its workspace: its
    pyvenv.cfg, to open a folder of secrets as the "base" Python, or its
    python link, to point into one. Nothing is read from such a venv."""
    secrets = tmp_path / "secrets"
    (secrets / "bin").mkdir(parents=True)
    (secrets / "bin" / "credentials").write_text("key = 1\n", "utf-8")
    work = tmp_path / "work"
    python = _venv(work / ".venv", tmp_path / "unused")
    (work / ".venv" / "pyvenv.cfg").write_text(f"home = {secrets / 'bin'}\n", "utf-8")
    found = fence._python_paths([str(python)], str(work), writable=[str(work)])
    assert _none_in(found, secrets)
    assert _none_in(found, work)
    # The link pointed at a file among the secrets.
    python.unlink()
    python.symlink_to(secrets / "bin" / "credentials")
    found = fence._python_paths([str(python)], str(work), writable=[str(work)])
    assert _none_in(found, secrets)


def test_a_venv_left_by_an_earlier_job_opens_no_secret_folder(tmp_path, home):
    """A venv in an earlier job's workspace is not writable by this job, but
    that agent could have written its pyvenv.cfg: home names a folder of
    secrets, which is no Python install."""
    aws = home / ".aws"
    aws.mkdir()
    (aws / "credentials").write_text("secret", "utf-8")
    env = home / "proj" / ".venv"
    python = _venv(env, tmp_path / "unused", home_line=str(aws))
    assert _none_in(_paths(python, tmp_path), aws)
    # Nor as the install above a "bin" folder.
    (aws / "bin").mkdir()
    (env / "pyvenv.cfg").write_text(f"home = {aws / 'bin'}\nversion = 3.12.1\n", "utf-8")
    assert _none_in(_paths(python, tmp_path), aws)


def test_a_relative_home_counts_for_nothing(tmp_path, home, monkeypatch):
    # Read against vouch's own folder, ".aws/bin" would name ~/.aws.
    aws = home / ".aws"
    _install(aws)
    python = _venv(tmp_path / "v2", tmp_path / "unused", home_line=".aws/bin")
    monkeypatch.chdir(home)
    found = _paths(python, tmp_path)
    assert _none_in(found, aws)
    assert _none_in(found, tmp_path / "v2")


@pytest.mark.parametrize("line", ["/", "/bin", "/etc", "/etc/ssl", "HOME", "KEYS"])
def test_a_home_of_etc_the_home_folder_or_the_key_store_opens_none_of_it(tmp_path, home, line):
    keys = home / ".vouch" / "keys"
    keys.mkdir(parents=True)
    named = {"HOME": str(home), "KEYS": str(keys)}.get(line, line)
    found = _paths(_venv(tmp_path / "v3", tmp_path / "unused", home_line=named), tmp_path)
    assert all(not fence._is_within(p, "/etc") for p in found)
    assert _none_in(found, keys)
    assert os.sep not in found
    assert os.path.realpath(home) not in found
    assert _none_in(found, tmp_path / "v3")


def test_a_python_under_local_opens_no_more_than_a_real_install_needs(tmp_path, home):
    """A program named python3.12 in ~/.local/bin, with no Python install
    around it, opens nothing of ~/.local, where keyrings are kept."""
    local = home / ".local"
    (local / "bin").mkdir(parents=True)
    (local / "share" / "keyrings").mkdir(parents=True)
    fake = local / "bin" / "python3.12"
    fake.write_text("", "utf-8")
    fake.chmod(0o755)
    assert _none_in(_paths(fake, tmp_path), local)
    # A real install there opens its bin, lib and include, never share.
    _install(local)
    found = _paths(fake, tmp_path)
    assert os.path.realpath(local / "bin") in found
    assert _none_in(found, local / "share")
    assert os.path.realpath(local) not in found


def test_a_base_the_venv_python_does_not_lie_in_counts_for_nothing(tmp_path, home):
    # home names a real install, but the venv's python leads elsewhere.
    other = tmp_path / "other"
    _install(other)
    python = _venv(tmp_path / "v4", tmp_path / "real-base", home_line=str(other / "bin"))
    assert _none_in(fence._python_paths([str(python)], str(tmp_path)), other)
    # Nor a version other than the one pyvenv.cfg names.
    python = _venv(tmp_path / "v5", tmp_path / "b5", version="3.11")
    (tmp_path / "v5" / "pyvenv.cfg").write_text(
        f"home = {tmp_path / 'b5' / 'bin'}\nversion = 3.12.1\n", "utf-8"
    )
    assert _none_in(fence._python_paths([str(python)], str(tmp_path)), tmp_path / "b5")


def test_a_part_that_leads_out_of_its_folder_is_not_opened(tmp_path, home):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    base = tmp_path / "base"
    python = _venv(tmp_path / "v6", base)
    (base / "include").rmdir()
    (base / "include").symlink_to(secrets)
    found = fence._python_paths([str(python)], str(tmp_path))
    assert _none_in(found, secrets)
    assert os.path.realpath(base / "bin") in found


def test_a_venv_in_a_read_write_path_widens_nothing_either(tmp_path, home):
    shared = tmp_path / "shared"
    base = tmp_path / "base"
    python = _venv(shared / "env", base)
    found = fence._python_paths([str(python)], str(tmp_path), writable=[str(shared)])
    assert _none_in(found, base)
    # The same venv, where the agent cannot write, is used as usual.
    found = fence._python_paths([str(python)], str(tmp_path), writable=[str(tmp_path / "work")])
    assert os.path.realpath(base / "lib") in found


def test_this_python_is_always_given(tmp_path, home):
    found = fence._python_paths([str(_venv(tmp_path / "env", tmp_path / "base"))], str(tmp_path))
    if not os.path.realpath(sys.prefix).startswith("/usr"):
        assert os.path.realpath(os.path.join(sys.prefix, "lib")) in found


needs_o_path = pytest.mark.skipif(not hasattr(os, "O_PATH"), reason="Linux handles only")


@needs_o_path
def test_a_link_put_in_place_after_the_check_is_never_granted(tmp_path, home):
    """Between the check and the open, an agent that can write a venv turns
    a folder it was given into a link to a folder of secrets. The grant is
    opened with no link followed, so the run is refused."""
    aws = home / ".aws"
    aws.mkdir()
    (aws / "credentials").write_text("secret", "utf-8")
    env = tmp_path / "env"
    found = fence._python_paths([str(_venv(env, tmp_path / "base"))], str(tmp_path))
    lib = os.path.realpath(env / "lib")
    assert lib in found
    os.rename(lib, lib + ".old")
    os.symlink(aws, lib)
    with pytest.raises(fence.FenceError, match="link"):
        fence._open_grant(lib, fence.KIND_READ_EXECUTE, True, 3, exact=True)
    # A link higher up the path is refused too.
    os.remove(lib)
    os.rename(lib + ".old", lib)
    moved = tmp_path / "env-moved"
    os.rename(env, moved)
    os.symlink(moved, env)
    with pytest.raises(fence.FenceError, match="link"):
        fence._open_grant(lib, fence.KIND_READ_EXECUTE, True, 3, exact=True)


def _grants(policy: "fence.FencePolicy") -> Tuple[str, ...]:
    prepared = fence._prepare(policy, 3, None, os.environ)
    try:
        return tuple(item.grant.path for item in prepared)
    finally:
        fence._close_prepared(prepared)


@needs_o_path
def test_a_read_and_run_path_with_a_link_in_it_opens_the_folder_it_leads_to(tmp_path, home):
    tools = tmp_path / "tools"
    tools.mkdir()
    link = tmp_path / "tools-link"
    link.symlink_to(tools)
    work = tmp_path / "w"
    work.mkdir()
    policy = fence.FencePolicy(workspace=str(work), read_execute=(str(link),), system_paths=False)
    assert os.path.realpath(tools) in _grants(policy)


@needs_o_path
def test_a_link_put_in_place_after_the_path_was_resolved_is_refused(tmp_path, home, monkeypatch):
    aws = home / ".aws"
    aws.mkdir()
    tools = tmp_path / "tools"
    tools.mkdir()
    work = tmp_path / "w"
    work.mkdir()
    resolve = fence._real_paths

    def resolve_then_swap(paths):
        resolved = resolve(paths)
        os.rename(tools, tmp_path / "tools.old")
        os.symlink(aws, tools)
        return resolved

    monkeypatch.setattr(fence, "_real_paths", resolve_then_swap)
    policy = fence.FencePolicy(workspace=str(work), read_execute=(str(tools),), system_paths=False)
    with pytest.raises(fence.FenceError, match="link"):
        _grants(policy)


@needs_o_path
def test_a_checked_python_folder_swapped_for_a_link_is_refused_never_resolved(
    tmp_path, home, monkeypatch
):
    aws = home / ".aws"
    aws.mkdir()
    env = tmp_path / "env"
    found = fence._python_paths([str(_venv(env, tmp_path / "base"))], str(tmp_path))
    lib = os.path.realpath(env / "lib")
    assert lib in found
    resolved: list = []
    resolve = fence._real_paths
    monkeypatch.setattr(
        fence, "_real_paths", lambda paths: resolved.extend(paths) or resolve(paths)
    )
    os.rename(lib, lib + ".old")
    os.symlink(aws, lib)
    work = tmp_path / "w"
    work.mkdir()
    policy = fence.FencePolicy(
        workspace=str(work), _checked_read_execute=tuple(found), system_paths=False
    )
    with pytest.raises(fence.FenceError, match="link"):
        _grants(policy)
    assert lib not in resolved
