"""Every test runs with a home folder of its own, so nothing a test saves can
reach the real ``~/.vouch``. ``tests/conftest.py`` calls this; it is a module
of its own so tests can import it by a name no other conftest shares."""

import os
import sys
from pathlib import Path
from typing import Dict, List

import pytest

try:
    import pwd
except ImportError:  # Windows
    pwd = None  # type: ignore[assignment]

#: The settings that would point a test at a real identity, key or policy.
PERSONAL_SETTINGS = (
    "VOUCH_DIR",
    "VOUCH_KEY",
    "VOUCH_DID",
    "VOUCH_KEY_PASSPHRASE",
    "VOUCH_POLICY",
    "VOUCH_GRANT",
)

#: The home folder the run started with, read before any test changes it.
FIRST_HOME = os.environ.get("HOME") or os.path.expanduser("~")

#: The folder VOUCH_DIR named when the run started, if it named one.
FIRST_VOUCH_DIR = (os.environ.get("VOUCH_DIR") or "").strip()

#: Build tools' own folders under the home folder.
TOOL_CACHES = (
    ("CARGO_HOME", ".cargo"),
    ("RUSTUP_HOME", ".rustup"),
    ("GOPATH", "go"),
    ("GOCACHE", os.path.join(".cache", "go-build")),
    ("npm_config_cache", ".npm"),
)


def folder_listing(top: str) -> Dict[str, tuple]:
    """Every file and folder under ``top``, with its size and time."""
    found = {}
    for root, folders, files in os.walk(top):
        for name in folders + files:
            path = os.path.join(root, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            found[path] = (st.st_size, st.st_mtime_ns)
    return found


def real_vouch_folders() -> List[str]:
    """The real ``~/.vouch``, and the folder VOUCH_DIR named when the run
    started, if it named one."""
    folders = [os.path.join(FIRST_HOME, ".vouch")]
    if FIRST_VOUCH_DIR:
        folders.append(os.path.abspath(os.path.expanduser(FIRST_VOUCH_DIR)))
    return folders


def note_real_folders(config) -> None:
    """Note the real Vouch Protocol folders before any test runs (in the
    process that runs the session, not in each worker)."""
    if not hasattr(config, "workerinput"):
        config._vouch_real_folders = {top: folder_listing(top) for top in real_vouch_folders()}


def check_real_folders(session) -> None:
    """Fail the run if a test wrote to a real Vouch Protocol folder."""
    noted = getattr(session.config, "_vouch_real_folders", None)
    if noted is None:
        return
    changed: List[str] = []
    for top, before in noted.items():
        after = folder_listing(top)
        changed += sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
    if changed:
        sys.stderr.write(
            "\nA test wrote to the real home folder's .vouch or to VOUCH_DIR, which every "
            "test must leave alone:\n" + "\n".join("  " + p for p in changed[:20]) + "\n"
        )
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


#: The stand-in OS vault tools (test-vectors/fake-vault).
FAKE_VAULT = Path(__file__).resolve().parents[1] / "test-vectors" / "fake-vault"


def give_fake_vault(home: str, monkeypatch) -> str:
    """Give the test a vault of its own, so a saved identity's lock never
    reaches the real Keychain, Credential Manager or Secret Service. On Linux
    and macOS that is the stand-in ``secret-tool`` (it keeps its secrets in a
    folder next to itself, inside this home), on PATH and named by
    VOUCH_VAULT. Programs a test starts inherit it. On Windows it is DPAPI,
    which keeps nothing outside the identity file. Returns the folder of the
    stand-in tools ("" on Windows)."""
    if os.name == "nt":
        monkeypatch.setenv("VOUCH_VAULT", "dpapi")
        return ""
    import shutil

    tools = os.path.join(home, ".fake-vault")
    os.makedirs(tools, exist_ok=True)
    for name in ("secret-tool", "systemd-creds"):
        shutil.copy(FAKE_VAULT / name, os.path.join(tools, name))
        os.chmod(os.path.join(tools, name), 0o755)
    monkeypatch.setenv("PATH", tools + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("VOUCH_VAULT", "secret-service")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent-test-bus")
    return tools


def give_own_home(home: str, monkeypatch) -> str:
    """Make ``home`` the test's home folder everywhere the code looks for
    one: HOME, USERPROFILE, HOMEDRIVE and HOMEPATH, the XDG folders, the
    account entry (where there is one), ``~``, ``Path.home()``, and the
    folders read once at import. Programs a test starts inherit it. The
    settings that would point at a real identity are unset."""
    # Build tools keep their caches where they were, so a test that runs cargo,
    # go or npm needs no download. Only Vouch Protocol's own files move.
    for name, folder in TOOL_CACHES:
        where = os.path.join(FIRST_HOME, folder)
        if name not in os.environ and os.path.isdir(where):
            monkeypatch.setenv(name, where)
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    if os.name == "nt":
        drive, rest = os.path.splitdrive(home)
        monkeypatch.setenv("HOMEDRIVE", drive)
        monkeypatch.setenv("HOMEPATH", rest)
    give_fake_vault(home, monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", os.path.join(home, ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", os.path.join(home, ".local", "share"))
    for name in PERSONAL_SETTINGS:
        monkeypatch.delenv(name, raising=False)

    def current_home() -> str:
        # A test may move HOME again; it then counts, as it would for real.
        named = "USERPROFILE" if os.name == "nt" else "HOME"
        return os.environ.get(named) or home

    if pwd is not None:
        real_getpwuid, real_getpwnam = pwd.getpwuid, pwd.getpwnam

        def with_own_home(entry):
            if entry.pw_uid != os.getuid():
                return entry
            fields = list(entry)
            # The account entry stays put when a test moves HOME, as it does for real.
            fields[5] = home
            return pwd.struct_passwd(fields)

        monkeypatch.setattr(pwd, "getpwuid", lambda uid: with_own_home(real_getpwuid(uid)))
        monkeypatch.setattr(pwd, "getpwnam", lambda name: with_own_home(real_getpwnam(name)))

    real_expanduser = os.path.expanduser

    def expanduser(path):
        text = os.fspath(path)
        tilde = "~" if isinstance(text, str) else b"~"
        seps = (
            (tilde + "/", tilde + "\\") if isinstance(text, str) else (tilde + b"/", tilde + b"\\")
        )
        if text == tilde or text[:2] in seps:
            given = current_home() if isinstance(text, str) else os.fsencode(current_home())
            return given + text[1:]
        return real_expanduser(path)

    monkeypatch.setattr(os.path, "expanduser", expanduser)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: cls(current_home())))

    # Folders read once at import, while the run's own HOME was set.
    from vouch import keys

    vouch_dir = os.path.join(home, ".vouch")
    monkeypatch.setattr(keys, "VOUCH_DIR", vouch_dir)
    monkeypatch.setattr(keys, "KEYS_DIR", os.path.join(vouch_dir, "keys"))
    monkeypatch.setattr(
        keys.KeyManager.__init__, "__defaults__", (os.path.join(vouch_dir, "keys"),)
    )
    onboard = sys.modules.get("vouch.tools.onboard")
    if onboard is not None:
        monkeypatch.setattr(onboard, "STATE_PATH", Path(vouch_dir) / "onboarding.json")
    cli = sys.modules.get("vouch.cli")
    if cli is not None and hasattr(cli, "SSH_KEY_PATH"):
        monkeypatch.setattr(cli, "SSH_KEY_PATH", Path(home) / ".ssh" / "vouch_signing.pub")
        monkeypatch.setattr(cli, "PRIVATE_KEY_PATH", Path(home) / ".ssh" / "vouch_signing")
    return home
