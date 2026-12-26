"""Locks, pools and counters that must be remade in a forked child.

A fork copies the memory of one thread only. A lock another thread held stays
locked forever in the child, and the worker threads of a pool are gone while
the pool still counts them. Objects that own such state call :func:`track`
and define ``_after_fork()``; modules register a function with
:func:`on_fork`. Nothing runs in the parent.
"""

import os
import weakref
from typing import Any, Callable, Dict, List, Tuple

_hooks: List[Callable[[], None]] = []
_live: Dict[int, "weakref.ref[Any]"] = {}
_forks = 0


def process_mark() -> Tuple[int, int]:
    """A mark of this process: its id, and how many forks led to it. A forked
    child has another mark than its parent, even when their ids are equal
    (two process id namespaces, or an id used again)."""
    return os.getpid(), _forks


def on_fork(hook: Callable[[], None]) -> Callable[[], None]:
    """Run ``hook`` in every child this process forks."""
    _hooks.append(hook)
    return hook


def track(obj: Any) -> None:
    """Call ``obj._after_fork()`` in every child, for as long as ``obj`` lives."""
    key = id(obj)

    def gone(ref: "weakref.ref[Any]") -> None:
        if _live.get(key) is ref:
            del _live[key]

    _live[key] = weakref.ref(obj, gone)


def _in_child() -> None:
    global _forks
    _forks += 1
    for hook in list(_hooks):
        hook()
    for ref in list(_live.values()):
        obj = ref()
        if obj is not None:
            obj._after_fork()


if hasattr(os, "register_at_fork"):  # not on Windows
    os.register_at_fork(after_in_child=_in_child)
