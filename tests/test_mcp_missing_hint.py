"""Without the MCP package, the last line of the error is the command that fixes it."""

import subprocess
import sys
import textwrap

import pytest

# A finder placed first on sys.meta_path that makes ``mcp`` look not installed,
# or (BROKEN) installed but failing to import.
_HIDE = textwrap.dedent(
    """
    import sys

    class Hide:
        def find_spec(self, name, path=None, target=None):
            if name == "mcp" or name.startswith("mcp."):
                if MODE == "missing":
                    raise ModuleNotFoundError(f"No module named {name!r}", name=name)
                if name != "mcp":
                    raise ImportError("a broken dependency", name=name)
            return None

    sys.meta_path.insert(0, Hide())
    import MODULE
    """
)


def _run(module: str, mode: str) -> str:
    code = _HIDE.replace("MODULE", module).replace("MODE", repr(mode))
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert done.returncode == 1, done.stderr
    return done.stderr


@pytest.mark.parametrize(
    "module, extra",
    [("vouch.guard.mcp", "mcp"), ("vouch.servers.mcp_signer", "mcp-signer")],
)
def test_missing_mcp_ends_with_the_install_command(module: str, extra: str) -> None:
    stderr = _run(module, "missing")
    last = stderr.strip().splitlines()[-1]
    assert last.startswith("ModuleNotFoundError: ")
    if sys.version_info >= (3, 10):
        assert last.endswith(f'Install it with: pip install "vouch-protocol[{extra}]"')
    else:
        assert last.endswith(
            f"which needs Python 3.10 or newer; this is Python 3.{sys.version_info[1]}."
        )
    # One short traceback: the errors that led here are left out.
    assert stderr.count("Traceback") == 1
    assert "During handling" not in stderr
    assert "direct cause" not in stderr


def test_missing_mcp_is_still_an_import_error() -> None:
    from vouch._extras import missing

    error = missing("mcp", "x", "surely_not_installed_pkg", ImportError("no"))
    assert isinstance(error, ModuleNotFoundError)
    assert error.name == "surely_not_installed_pkg"


def test_old_python_is_told_which_python_it_needs(monkeypatch: pytest.MonkeyPatch) -> None:
    from vouch import _extras

    monkeypatch.setattr(_extras.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(sys, "version_info", (3, 9, 0))
    message = str(_extras.missing("mcp", "x", "mcp", ImportError("no")))
    assert message == (
        "x needs the mcp package, which needs Python 3.10 or newer; this is Python 3.9."
    )


@pytest.mark.parametrize(
    "module, extra",
    [("vouch.guard.mcp", "mcp"), ("vouch.servers.mcp_signer", "mcp-signer")],
)
def test_broken_mcp_keeps_the_real_error(module: str, extra: str) -> None:
    pytest.importorskip("mcp")
    stderr = _run(module, "broken")
    last = stderr.strip().splitlines()[-1]
    assert "could not import mcp" in last
    assert last.endswith(f'pip install -U "vouch-protocol[{extra}]"')
    # The error that actually stopped the import is shown above it.
    assert "a broken dependency" in stderr
    assert "direct cause" in stderr


@pytest.mark.parametrize(
    "module, name",
    [("vouch.guard.mcp", "guard_server"), ("vouch.servers.mcp_signer", "main")],
)
def test_installed_mcp_imports_without_a_hint(module: str, name: str) -> None:
    pytest.importorskip("mcp")
    code = f"from {module} import {name}"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert "install" not in done.stderr
