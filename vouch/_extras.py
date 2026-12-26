"""Check that an extra's third-party packages are installed.

A subpackage whose extra is missing raises ImportError with the exact
``pip install "vouch-protocol[<extra>]"`` line, so the fix is in the message.
"""

import importlib
import importlib.util
import sys

# The oldest Python each package installs on. Below it, ``pip install`` cannot
# work, so the message says which Python is needed instead.
_MIN_PYTHON = {"mcp": (3, 10)}


def install_line(extra: str) -> str:
    """The one command that installs ``extra``."""
    return f'pip install "vouch-protocol[{extra}]"'


def require(extra: str, what: str, *modules: str) -> None:
    """Import each of ``modules``; when one is missing raise ImportError
    naming ``what`` and the install line for ``extra``.

    Raises:
      ImportError: a module of the extra is not installed.
    """
    for name in modules:
        try:
            importlib.import_module(name)
        except ImportError as exc:
            raise ImportError(
                f"{what} needs {name}: {install_line(extra)} (import error: {exc})",
                name=exc.name or name,
            ) from exc


def missing(extra: str, what: str, package: str, exc: ImportError) -> ImportError:
    """The error to raise when ``package``, part of ``extra``, did not import.

    When the package is not installed at all, the message ends with the one
    command that installs it, and the "No module named" errors that led here
    are left out, so the last line a person sees is the fix. On a Python too old
    for the package, it names the Python needed instead. When the package
    is installed and still fails to import, that error stays attached: it is
    the one to read.

    Raise what comes back inside the ``except`` block that caught ``exc``.
    """
    try:
        installed = importlib.util.find_spec(package) is not None
    except (ImportError, ValueError):
        installed = False
    if not installed:
        oldest = _MIN_PYTHON.get(package)
        if oldest and sys.version_info[:2] < oldest:
            message = (
                f"{what} needs the {package} package, which needs Python "
                f"{oldest[0]}.{oldest[1]} or newer; this is Python "
                f"{sys.version_info[0]}.{sys.version_info[1]}."
            )
        else:
            message = (
                f"{what} needs the {package} package, which is not installed. "
                f"Install it with: {install_line(extra)}"
            )
        error: ImportError = ModuleNotFoundError(message, name=package)
        error.__suppress_context__ = True
        return error
    error = ImportError(
        f"{what} could not import {package}: {exc}. "
        f'To install a version that works: pip install -U "vouch-protocol[{extra}]"',
        name=exc.name or package,
    )
    error.__cause__ = exc
    return error
