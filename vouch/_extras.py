"""Check that an extra's third-party packages are installed.

A subpackage whose extra is missing raises ImportError with the exact
``pip install "vouch-protocol[<extra>]"`` line, so the fix is in the message.
"""

import importlib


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
