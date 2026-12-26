"""Every test runs with a home folder of its own (``tests/conftest.py``), so
nothing a test saves can reach the real ``~/.vouch``."""

import os
import subprocess
import sys
from pathlib import Path

import _own_home


def test_each_place_that_finds_home_finds_the_tests_own():
    from vouch import keys

    home = os.environ["USERPROFILE" if os.name == "nt" else "HOME"]
    assert home != _own_home.FIRST_HOME
    assert os.path.expanduser("~/.vouch") == os.path.join(home, ".vouch")
    assert Path.home() == Path(home)
    if _own_home.pwd is not None:
        assert _own_home.pwd.getpwuid(os.getuid()).pw_dir == home
    assert keys.KEYS_DIR == os.path.join(home, ".vouch", "keys")
    assert keys.KeyManager().key_dir == keys.KEYS_DIR
    for name in _own_home.PERSONAL_SETTINGS:
        assert name not in os.environ


def test_a_program_a_test_starts_saves_under_the_tests_home():
    home = os.environ["USERPROFILE" if os.name == "nt" else "HOME"]
    done = subprocess.run(
        [sys.executable, "-c", "from vouch.keys import KEYS_DIR; print(KEYS_DIR)"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.strip() == os.path.join(home, ".vouch", "keys")


def test_the_session_check_sees_a_new_vouch_folder(tmp_path):
    before = _own_home.folder_listing(str(tmp_path / ".vouch"))
    (tmp_path / ".vouch" / "keys").mkdir(parents=True)
    (tmp_path / ".vouch" / "keys" / "a.json").write_text("{}")
    after = _own_home.folder_listing(str(tmp_path / ".vouch"))
    assert before == {} and set(after) == {
        str(tmp_path / ".vouch" / "keys"),
        str(tmp_path / ".vouch" / "keys" / "a.json"),
    }


def test_a_run_that_writes_the_real_vouch_folder_fails(tmp_path):
    first = tmp_path / "first-home"
    first.mkdir()
    (tmp_path / "test_writes.py").write_text(
        "import os, _own_home\n"
        "def test_writes():\n"
        "    folder = os.path.join(_own_home.FIRST_HOME, '.vouch')\n"
        "    os.makedirs(folder)\n"
        "    open(os.path.join(folder, 'x'), 'w').close()\n"
    )
    tests = os.path.dirname(os.path.abspath(__file__))
    env = {**os.environ, "HOME": str(first)}
    env["PYTHONPATH"] = os.pathsep.join([tests] + sys.path)
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "conftest"]
        + ["--rootdir", str(tmp_path), str(tmp_path / "test_writes.py")],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )
    assert done.returncode == 1, done.stdout + done.stderr
    assert "1 passed" in done.stdout
    assert "A test wrote to the real home folder's .vouch" in done.stderr


def test_a_run_that_writes_a_preset_vouch_dir_fails(tmp_path):
    first = tmp_path / "first-home"
    first.mkdir()
    named = tmp_path / "named"
    named.mkdir()
    (tmp_path / "test_writes.py").write_text(
        f"def test_writes():\n    open({str(named / 'x')!r}, 'w').close()\n"
    )
    tests = os.path.dirname(os.path.abspath(__file__))
    env = {**os.environ, "HOME": str(first), "VOUCH_DIR": str(named)}
    env["PYTHONPATH"] = os.pathsep.join([tests] + sys.path)
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "conftest"]
        + ["--rootdir", str(tmp_path), str(tmp_path / "test_writes.py")],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )
    assert done.returncode == 1, done.stdout + done.stderr
    assert str(named / "x") in done.stderr
