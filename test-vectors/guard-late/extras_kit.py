"""
What the generators of the guard's extra vectors share: guard-late, agent-card,
other-calls, tool-listing, did-registry, telemetry-span and spiffe/bindings.json.

``guard`` is the generator in ``../guard-decision``, with its keys, clock,
credentials and policies.
"""

import importlib.util
import json
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator
from unittest import mock

VECTORS = Path(__file__).resolve().parents[1]


def _load(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("guard_vector_generator", path)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


guard = _load(VECTORS / "guard-decision" / "generate.py")


@contextmanager
def put(ask: Callable[[Any, Any], Any], make: Any = guard.guard_for) -> Iterator[None]:
    """Inside of this, ``guard`` lets ``ask(guard, host)`` put the question to
    the guard that ``make(case, host)`` made, and takes the decision it gives."""

    def asked(given: Dict[str, Any], host: Any) -> Any:
        made = make(given, host)
        return SimpleNamespace(check=lambda credential, call: ask(made, host))

    with mock.patch.object(guard, "guard_for", asked):
        yield


def bare(case: Dict[str, Any]) -> Dict[str, Any]:
    """``case`` as ``guard`` takes it, when :func:`put` does the asking."""
    call = {"action": "-", "resource": "-"}
    return {"credential": None, "can": [], "answers": {}, "store": "first", **case, "call": call}


def decide(
    case: Dict[str, Any], ask: Callable[[Any, Any], Any], make: Any = guard.guard_for
) -> Dict[str, Any]:
    """What ``../guard-decision`` writes for a case (``expect``, ``replay`` and
    ``asked``), when ``ask`` puts the question: see :func:`put`."""
    with put(ask, make):
        return guard.decide(bare(case))


def soon(case: Dict[str, Any], **wanted: Any) -> Dict[str, Any]:
    """``case`` with the answer every SDK is to give, written by hand, and
    ``notYet`` as long as Python gives another one. When Python gives it, this
    is the case as Python made it: run the generator again."""
    if all(case[name] == value for name, value in wanted.items()):
        return case
    return {**case, **wanted, "notYet": ["python"]}


def refused_soon(case: Dict[str, Any], reason: str, detail: str, **more: Any) -> Dict[str, Any]:
    """:func:`soon`, for a case that is to be refused. Only what is known of the
    decision is in ``expect`` until Python gives it."""
    if not case["expect"]["allowed"] and case["expect"]["reason"] == reason:
        return case
    refusal = {"allowed": False, "reason": reason, "detail": detail}
    return {**case, "expect": refusal, "replay": None, **more, "notYet": ["python"]}


def write(path: Path, content: Dict[str, Any]) -> None:
    """Write a vector file, or with ``--check`` say whether it is as it should
    be. Letters that are not ASCII are escaped, so that nothing hides."""
    text = json.dumps(content, indent=1) + "\n"
    if "--check" not in sys.argv:
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != text:
        raise SystemExit(f"{path} is out of date: run this script without --check")
    else:
        print(f"{path}: up to date")
