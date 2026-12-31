"""
The 5-minute quickstart runs as the README, the help guide and the knowledge
base show it, and so does examples/quickstart_5min.py.

It runs the way a new user does: ``vouch init`` first, then the example, in
a temporary home folder, so no real identity is read or written. The
computer has no OS vault in the test (``VOUCH_VAULT=none``), so ``vouch
init`` saves the try-out identity with ``--no-passphrase``.

Each check is one line the quickstart promises: two signatures, a valid
check, a job card from one prompt, three lookups let through, and the 4th
lookup and the delete refused. The Python steps on each page are read out of
the page and run as written, and the four knowledge copies say the same.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

import pytest

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "examples" / "quickstart_5min.py"
REFERENCE = REPO / "claude-skill" / "skills" / "vouch-protocol" / "reference" / "quickstart.md"
WEBSITE_AGENT = REPO / "website-agent" / "backend" / "knowledge" / "quickstart.md"
BUNDLES = [
    REPO / "openai-gpt" / "knowledge" / "vouch-knowledge.md",
    REPO / "gemini-gem" / "knowledge" / "vouch-knowledge.md",
]
README = REPO / "README.md"
HELP = REPO / "website" / "src" / "app" / "help" / "help-data.ts"
#: The first and last line of the quickstart on every page.
FIRST = "In 5 minutes you go from nothing to a working result."
LAST = "Next: write the card's limits yourself"


def _env(home: Path) -> Dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE")
    }
    env["HOME"] = str(home)
    env["VOUCH_DIR"] = str(home / ".vouch")
    env["VOUCH_VAULT"] = "none"
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO)] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else [])
    )
    return env


def _run(args, home: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args],
        env=_env(home),
        cwd=str(home),
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=120,
    )


@pytest.fixture
def home(tmp_path: Path) -> Path:
    folder = tmp_path / "home"
    folder.mkdir()
    return folder


def test_the_quickstart_runs_after_vouch_init(home: Path) -> None:
    init = _run(["-m", "vouch.cli", "init", "--no-passphrase"], home)
    assert init.returncode == 0, init.stdout + init.stderr
    assert "NEW AGENT IDENTITY GENERATED" in init.stdout
    did = next(
        line.split(": ", 1)[1] for line in init.stdout.splitlines() if line.startswith("DID: ")
    )

    result = _run([str(EXAMPLE)], home)
    assert result.returncode == 0, result.stdout + result.stderr
    lines = result.stdout.splitlines()

    assert f"Me: {did}" in lines
    assert "Signatures: eddsa-jcs-2022, mldsa44-jcs-2024" in lines
    assert "Valid: True | signed by me: True" in lines
    # The card drafted from the prompt: 3 lookups, and the delete asks first.
    assert '"Look up 3 customers"' in lines
    assert any("look_up_customer 3 different customers" in line for line in lines)
    assert lines[lines.index("ASK ME FIRST") + 1].split() == [
        "delete",
        "customer",
        "delete_customer",
    ]
    assert "Everything else is refused." in lines
    for number in (1, 2, 3):
        assert f"Look up customer {number}: ALLOWED" in lines
    assert any(
        line.startswith("Look up customer 4: REFUSED: This kind of action has used up its number")
        for line in lines
    )
    assert any(
        line.startswith(
            "Delete customer 1: REFUSED: The job card says this action needs the owner's yes"
        )
        for line in lines
    )
    assert sum("ALLOWED" in line for line in lines) == 3


def test_the_quickstart_says_what_to_do_with_no_identity(home: Path) -> None:
    result = _run([str(EXAMPLE)], home)
    assert result.returncode != 0
    assert "vouch init" in result.stderr


def test_vouch_init_with_no_vault_says_to_add_no_passphrase(home: Path) -> None:
    init = _run(["-m", "vouch.cli", "init"], home)
    assert init.returncode != 0
    assert "vouch init --no-passphrase" in init.stdout + init.stderr
    assert not list(home.glob(".vouch/keys/*.json"))


def _section(text: str) -> str:
    """The quickstart's text on one page, from its first line to its last."""
    start = text.index(FIRST)
    return text[start : text.index(LAST, start)]


def _help_text() -> str:
    """The Help page's markdown, with the template-literal escapes undone."""
    return HELP.read_text(encoding="utf-8").replace("\\`", "`").replace("\\${", "${")


def _pages() -> Dict[str, str]:
    pages = {"reference": REFERENCE, "README": README, "help": HELP}
    missing = [name for name, path in pages.items() if not path.exists()]
    if missing:
        pytest.skip(f"not part of this checkout: {missing}")
    return {
        "reference": REFERENCE.read_text(encoding="utf-8"),
        "README": README.read_text(encoding="utf-8"),
        "help": _help_text(),
    }


def _python_blocks(text: str) -> List[str]:
    return re.findall(r"```python\n(.*?)```", _section(text), re.S)


@pytest.mark.parametrize("page", ["reference", "README", "help"])
def test_the_python_steps_on_each_page_run_as_written(page: str, home: Path) -> None:
    code = "\n".join(_python_blocks(_pages()[page]))
    assert "me.job_card(" in code and "guard.check_call(" in code
    init = _run(["-m", "vouch.cli", "init", "--no-passphrase"], home)
    assert init.returncode == 0, init.stdout + init.stderr
    script = home / "steps.py"
    script.write_text(code, encoding="utf-8")
    result = _run([str(script)], home)
    assert result.returncode == 0, result.stdout + result.stderr
    shown = _section(_pages()[page])
    for line in result.stdout.splitlines():
        if line.startswith("For:  "):
            continue  # the helper's DID is new on every run
        assert line in shown, f"{page} does not show the line {line!r}"


def test_the_four_knowledge_copies_say_the_same() -> None:
    for path in [WEBSITE_AGENT, *BUNDLES]:
        if not path.exists():
            pytest.skip(f"{path.name} is not part of this checkout")
    assert REFERENCE.read_bytes() == WEBSITE_AGENT.read_bytes()
    assert BUNDLES[0].read_bytes() == BUNDLES[1].read_bytes()
    reference = _section(REFERENCE.read_text(encoding="utf-8"))
    bundle = _section(BUNDLES[0].read_text(encoding="utf-8"))
    # The bundle puts each heading one level deeper.
    assert bundle == re.sub(r"(?m)^(#+ )", r"#\1", reference)
