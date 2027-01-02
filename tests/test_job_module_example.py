"""The example in the ``vouch.job`` module's docstring runs as written, with
the real post-quantum defaults, and the owner's pin is what lets its call in."""

from __future__ import annotations

import contextlib
import io
import re
import textwrap
from pathlib import Path
from typing import Any, Dict

import pytest

import vouch.job

# Run the example as a reader does: with both signatures, the real default.
pytestmark = pytest.mark.post_quantum_default


@pytest.fixture(autouse=True)
def _isolated_vouch_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    monkeypatch.chdir(tmp_path)


def _example() -> str:
    doc = vouch.job.__doc__ or ""
    found = re.search(r"Example::\n\n(.*)", doc, flags=re.DOTALL)
    assert found, "the module docstring has no Example:: block"
    return textwrap.dedent(found.group(1))


def _run(source: str) -> Dict[str, Any]:
    ns: Dict[str, Any] = {}
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(source, "vouch/job/__init__.py (example)", "exec"), ns, ns)
    ns["printed"] = out.getvalue()
    return ns


def test_the_module_example_runs_and_its_call_is_allowed() -> None:
    ns = _run(_example())
    assert ns["printed"] == "True\n"
    # The store counted the call.
    assert [line["n"] for line in ns["store"].read()["lines"]] == [1]


def test_without_the_owner_pin_the_example_call_is_refused_with_the_fix() -> None:
    source = _example().replace(".trust_key(owner)", "")
    assert ".trust_key(" not in source
    ns = _run(source)
    assert ns["printed"] == "False\n"
    decision = ns["guard"].check_call(
        ns["agent"].sign_call("crm_lookup", parent_credential=ns["card"], customer_id="C2")
    )
    assert not decision.allowed
    owner = ns["owner"].did
    # The owner's log note names the exact policy line and the command that
    # prints the key to put in it.
    assert decision.note is not None
    assert f'Pin its ML-DSA key in trust.keys: "{owner}": ' in decision.note
    assert "vouch whoami --mldsa-key" in decision.note
    # The caller is told none of it.
    assert "whoami" not in decision.refusal_text("crm_lookup")
