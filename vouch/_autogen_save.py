"""AutoGen never saves a tool whose function is signed.

AutoGen saves a ``FunctionTool`` as the source code of its function, and loads
it by running that code. That brings the function back without its signing,
and the signer holds a private key, so it cannot go in the saved tool either.
So the ``dump_component`` of ``FunctionTool`` refuses a tool whose function is
signed. It covers every subclass and mixin, whatever ``_to_config`` they use,
unless a class writes a ``dump_component`` of its own.

:func:`guard` puts that in place. :func:`vouch.autosign.mark_signed` calls it
each time it makes a signing wrapper, and each signed call calls it too, so
it works without importing ``vouch.integrations.autogen``. An import hook also
puts it in each time AutoGen's ``FunctionTool`` module is loaded, a reload
included. Another import hook ahead of ours can keep ours from seeing that
load: then the refusal goes in at the next signing or signed call.

This module imports nothing of AutoGen's, and nothing that imports it.
"""

import functools
import importlib.abc
import importlib.machinery
import sys
import threading
from types import ModuleType
from typing import Any, Optional, Sequence

from vouch._wrapped import is_signed

#: The module that makes AutoGen's ``FunctionTool``.
MODULE = "autogen_core.tools._function_tool"
_DONE = "__vouch_not_saved__"
_LOCK = threading.RLock()
_hooked = False


def _refusal(name: Any) -> Exception:
    from vouch.autosign import SigningRefusedError

    return SigningRefusedError(
        f"{name} is signed by Vouch Protocol, and AutoGen would load it back unsigned, so it "
        "is not saved. Save the tool before you sign it, and sign it again after you load it"
    )


def refuse_saving_signed(tool_class: type) -> None:
    """Make ``tool_class`` (AutoGen's ``FunctionTool``) and its subclasses
    refuse to save a tool whose function is signed. Doing it again changes
    nothing."""
    if getattr(getattr(tool_class, "dump_component", None), _DONE, False):
        return
    with _LOCK:
        dump = getattr(tool_class, "dump_component", None)
        if dump is None or getattr(dump, _DONE, False):
            return

        @functools.wraps(dump)
        def dump_component(self: Any, *args: Any, **kwargs: Any) -> Any:
            if is_signed(getattr(self, "_func", None)):
                raise _refusal(getattr(self, "name", None) or type(self).__name__)
            return dump(self, *args, **kwargs)

        setattr(dump_component, _DONE, True)
        tool_class.dump_component = dump_component  # type: ignore[attr-defined]


def _refuse_in(module: ModuleType) -> None:
    found = getattr(module, "FunctionTool", None)
    if isinstance(found, type):
        refuse_saving_signed(found)


class _Loader(importlib.abc.Loader):
    """AutoGen's own loader for :data:`MODULE`, which then puts the refusal in."""

    def __init__(self, loader: Any) -> None:
        self._loader = loader

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> Optional[ModuleType]:
        return self._loader.create_module(spec)

    def exec_module(self, module: ModuleType) -> None:
        self._loader.exec_module(module)
        _refuse_in(module)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._loader, name)


class _Finder(importlib.abc.MetaPathFinder):
    """Finds :data:`MODULE` the way Python would, and hands it :class:`_Loader`."""

    def find_spec(
        self, fullname: str, path: Optional[Sequence[str]], target: Any = None
    ) -> Optional[importlib.machinery.ModuleSpec]:
        if fullname != MODULE:
            return None
        for finder in sys.meta_path:
            find = getattr(finder, "find_spec", None)
            if finder is self or find is None:
                continue
            spec = find(fullname, path, target)
            if spec is not None:
                if spec.loader is not None and hasattr(spec.loader, "exec_module"):
                    spec.loader = _Loader(spec.loader)
                return spec
        return None


def guard() -> None:
    """Have the refusal put in each time AutoGen's ``FunctionTool`` module
    is loaded, and put it in now when it is loaded already. Cheap after the
    first call: a look in ``sys.modules`` and at one attribute."""
    global _hooked
    if not _hooked:
        with _LOCK:
            if not _hooked:
                sys.meta_path.insert(0, _Finder())
                _hooked = True
    module = sys.modules.get(MODULE)
    if module is not None:
        _refuse_in(module)
