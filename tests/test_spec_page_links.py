"""Every specification URL on the website domains must have a page behind it.

The report header and the docs link to https://vouch-protocol.com/specs/...
(the .com domain redirects to the same path on .org). A link with no page
behind it is a 404 for the people who click it, so each one is checked here
against the Next.js pages under website/src/app and the files under
website/public.
"""

import re
import subprocess
from pathlib import Path
from typing import Dict, List, Set

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "website" / "src" / "app"
PUBLIC = REPO / "website" / "public"

URL_RE = re.compile(r"https://vouch-protocol\.(?:com|org)(/specs(?:[/A-Za-z0-9._-]*))")

# Dated report URLs written into files that must not change. This one sits in
# a Swift test resource that checks a refusal message, so it is left as is.
# That dated version has no page of its own.
ALLOWED_WITHOUT_PAGE: Set[str] = {"/specs/CG-REPORT/2026-04-26"}


def _tracked_text_files() -> List[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True
    ).stdout.decode("utf-8", "replace")
    files = []
    for name in out.split("\0"):
        if not name or name.startswith("test-vectors/"):
            continue
        path = REPO / name
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:8192]:
            continue
        files.append(path)
    return files


def _has_page(url_path: str) -> bool:
    clean = url_path.rstrip("/.,;:)")
    rel = clean.strip("/")
    if (APP / rel / "page.tsx").is_file():
        return True
    return (PUBLIC / rel).is_file() or (PUBLIC / rel / "index.html").is_file()


def _spec_urls() -> Dict[str, List[str]]:
    found: Dict[str, List[str]] = {}
    for path in _tracked_text_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in URL_RE.finditer(text):
            found.setdefault(match.group(1).rstrip("/.,;:)"), []).append(
                str(path.relative_to(REPO))
            )
    return found


def test_every_spec_url_has_a_page() -> None:
    missing = {
        url: sorted(set(files))
        for url, files in _spec_urls().items()
        if url not in ALLOWED_WITHOUT_PAGE and not _has_page(url)
    }
    assert not missing, f"spec URLs with no page on the website: {missing}"


def test_core_spec_pages_exist() -> None:
    for rel in (
        "specs",
        "specs/SPEC",
        "specs/CG-REPORT",
        "specs/CG-REPORT/2026-12-04",
        "specs/cg-report-executive-summary",
    ):
        assert (APP / rel / "page.tsx").is_file(), rel


DATED_COMMIT = "843fcaab5aa8b0b755186acc43c0cec7a188f21b"


def test_dated_header_matches_the_published_commit() -> None:
    import json

    import pytest

    shown = subprocess.run(
        ["git", "show", f"{DATED_COMMIT}:docs/specs/w3c-cg-report.md"],
        cwd=REPO,
        capture_output=True,
    )
    if shown.returncode != 0:
        pytest.skip("the 4 December 2026 commit is not available in this checkout")
    head = shown.stdout.decode("utf-8")[:4000]
    fixed = json.loads((APP / "specs" / "dated-header.json").read_text(encoding="utf-8"))

    def labelled(name: str) -> str:
        match = re.search(rf"\*\*{name}:\*\*[ \t]*\n?[ \t]*(.+)", head)
        assert match, name
        return match.group(1).strip()

    title = re.search(r"^#\s+(.+)$", head, re.M)
    status = re.search(r"^\*\*(Community Group Report,[^*]+)\*\*$", head, re.M)
    assert title and status
    assert fixed == {
        "title": title.group(1).strip(),
        "status": status.group(1).strip(),
        "revision": labelled("Specification revision"),
        "editor": labelled("Editor"),
        "authors": labelled("Authors"),
    }
