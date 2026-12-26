"""Every test runs with a home folder of its own (``tests/conftest.py``), so
nothing a test saves can reach the real ``~/.vouch``."""

import os
import pwd
import subprocess
import sys
from pathlib import Path

import conftest


def test_each_place_that_finds_home_finds_the_tests_own():
    from vouch import keys

    home = os.environ["HOME"]
    assert home != conftest._FIRST_HOME
    assert os.path.expanduser("~/.vouch") == os.path.join(home, ".vouch")
    assert Path.home() == Path(home)
    assert pwd.getpwuid(os.getuid()).pw_dir == home
    assert keys.KEYS_DIR == os.path.join(home, ".vouch", "keys")
    assert keys.KeyManager().key_dir == keys.KEYS_DIR
    for name in conftest._PERSONAL_SETTINGS:
        assert name not in os.environ


def test_a_program_a_test_starts_saves_under_the_tests_home():
    home = os.environ["HOME"]
    done = subprocess.run(
        [sys.executable, "-c", "from vouch.keys import KEYS_DIR; print(KEYS_DIR)"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.strip() == os.path.join(home, ".vouch", "keys")


def test_the_session_check_sees_a_new_vouch_folder(tmp_path):
    before = conftest._vouch_folder_listing(str(tmp_path))
    (tmp_path / ".vouch" / "keys").mkdir(parents=True)
    (tmp_path / ".vouch" / "keys" / "a.json").write_text("{}")
    after = conftest._vouch_folder_listing(str(tmp_path))
    assert before == {} and set(after) == {
        str(tmp_path / ".vouch" / "keys"),
        str(tmp_path / ".vouch" / "keys" / "a.json"),
    }


def test_a_run_that_writes_the_real_vouch_folder_fails(tmp_path):
    first = tmp_path / "first-home"
    first.mkdir()
    (tmp_path / "test_writes.py").write_text(
        "import os, conftest\n"
        "def test_writes():\n"
        "    folder = os.path.join(conftest._FIRST_HOME, '.vouch')\n"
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
