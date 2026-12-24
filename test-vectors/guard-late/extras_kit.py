"""
What the generators of the guard's extra vectors share: guard-late, agent-card,
other-calls, tool-listing, did-registry, telemetry-span and spiffe/bindings.json.

``guard`` is the generator in ``../guard-decision``, with its keys, clock,
credentials and policies.
"""

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict

VECTORS = Path(__file__).resolve().parents[1]


def _load(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("guard_vector_generator", path)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


guard = _load(VECTORS / "guard-decision" / "generate.py")


def stricter(case: Dict[str, Any], **wanted: Any) -> Dict[str, Any]:
    """``case`` with the answer every SDK is to give, written by hand. While
    Python gives another one, ``notYet`` says so. It goes away by itself when
    Python gives this answer and the generator runs again."""
    if all(case[name] == value for name, value in wanted.items()):
        return case
    return {**case, **wanted, "notYet": ["python"]}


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
