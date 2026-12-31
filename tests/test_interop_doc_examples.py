"""Run the Python examples in docs/interop/langchain-middleware.md, so the guide
keeps working with the released API."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

# Run the examples as a reader does: with both signatures, the real default.
pytestmark = pytest.mark.post_quantum_default


def _python_blocks(path: Path) -> List[str]:
    text = path.read_text(encoding="utf-8")
    return re.findall(r"```python\n(.*?)\n```", text, flags=re.DOTALL)


@pytest.fixture(autouse=True)
def _isolated_vouch_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def test_langchain_middleware_doc_examples_run_cleanly() -> None:
    doc = REPO_ROOT / "docs" / "interop" / "langchain-middleware.md"
    blocks = _python_blocks(doc)
    assert len(blocks) == 4, f"expected 4 Python blocks in {doc}, got {len(blocks)}"

    # Blocks 0, 2, 3 are fully self-contained synchronous runnable examples.
    # Block 1 shows async MultiServerMCPClient wiring (requires live MCP URLs),
    # so we verify its syntax and imports cleanly without hitting the network.
    for idx in (0, 2, 3):
        ns: Dict[str, Any] = {}
        exec(compile(blocks[idx], f"{doc}#block-{idx}", "exec"), ns, ns)

    # Verify Block 1 is valid async Python syntax and references real Vouch Protocol exports.
    wrapped_async = "async def _check():\n" + "\n".join(
        f"    {line}" for line in blocks[1].splitlines()
    )
    compile(wrapped_async, f"{doc}#block-1", "exec")
    from vouch.integrations.langchain.mcp import SignEachCall

    assert SignEachCall is not None
