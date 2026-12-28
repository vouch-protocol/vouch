"""Every specification URL on the website domains must have a page behind it.

The report header and the docs link to https://vouch-protocol.com/specs/...
(the .com domain redirects to the same path on .org). A link with no page
behind it is a 404 for the people who click it, so each one is checked here
against the Next.js pages under website/src/app and the files under
website/public.
"""

import datetime
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Set

import pytest

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "website" / "src" / "app"
PUBLIC = REPO / "website" / "public"

REPORT = "docs/specs/w3c-cg-report.md"
VERSIONS = json.loads((APP / "specs" / "dated-versions.json").read_text(encoding="utf-8"))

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
    # The dated versions share one page, made once for each entry of the list.
    folder, _, last = rel.rpartition("/")
    if folder == "specs/CG-REPORT" and last in {v["date"] for v in VERSIONS}:
        return (APP / folder / "[date]" / "page.tsx").is_file()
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


def test_the_site_links_to_the_specification_pages() -> None:
    site = REPO / "website" / "src"
    for rel in ("components/Footer.tsx", "app/support/page.tsx"):
        assert "label: 'Specification', href: '/specs/'" in (site / rel).read_text("utf-8"), rel
    assert "](/specs/)" in (site / "app/faq/faq-data.ts").read_text("utf-8")


def test_core_spec_pages_exist() -> None:
    for rel in (
        "specs",
        "specs/SPEC",
        "specs/CG-REPORT",
        "specs/CG-REPORT/[date]",
        "specs/cg-report-executive-summary",
    ):
        assert (APP / rel / "page.tsx").is_file(), rel


def _labelled(head: str, name: str) -> str:
    match = re.search(rf"\*\*{name}:\*\*[ \t]*\n?[ \t]*(.+)", head)
    assert match, name
    return match.group(1).strip()


def _header(text: str) -> Dict[str, str]:
    head = text[:4000]
    title = re.search(r"^#\s+(.+)$", head, re.M)
    status = re.search(r"^\*\*(Community Group Report,[^*]+)\*\*$", head, re.M)
    assert title and status
    return {
        "title": title.group(1).strip(),
        "status": status.group(1).strip(),
        "revision": _labelled(head, "Specification revision"),
        "editor": _labelled(head, "Editor"),
    }


def _in_words(date: str) -> str:
    day = datetime.date.fromisoformat(date)
    return f"{day.day} {day.strftime('%B')} {day.year}"


def test_every_dated_version_has_a_page_and_a_date_in_order() -> None:
    dates = [v["date"] for v in VERSIONS]
    assert dates == sorted(set(dates), reverse=True)
    for date in dates:
        assert _in_words(date) and _has_page(f"/specs/CG-REPORT/{date}/")
    # One page serves them all: a folder of its own for a date would win over it.
    pages = {p.parent.name for p in (APP / "specs" / "CG-REPORT").glob("*/page.tsx")}
    assert pages == {"[date]"}
    page = (APP / "specs" / "CG-REPORT" / "[date]" / "page.tsx").read_text(encoding="utf-8")
    assert "export const dynamicParams = false;" in page
    assert "return loadDatedVersions().map(({ date }) => ({ date }));" in page


def test_the_report_is_the_newest_dated_version() -> None:
    text = (REPO / REPORT).read_text(encoding="utf-8")
    newest, previous = VERSIONS[0], VERSIONS[1]
    base = "https://vouch-protocol.com/specs/CG-REPORT/"
    assert _labelled(text, "This version") == f"{base}{newest['date']}/"
    assert _labelled(text, "Latest published version") == base
    assert _labelled(text, "Previous version") == f"{base}{previous['date']}/"
    assert _header(text)["status"] == f"Community Group Report, {_in_words(newest['date'])}"
    assert newest.get("header") in (None, _header(text))
    assert f"## Appendix D: Changes Since {_in_words(previous['date'])}\n" in text
    summary = (REPO / "docs/specs/cg-report-executive-summary.md").read_text(encoding="utf-8")
    assert f"W3C CG Report, {_in_words(newest['date'])} (" in summary
    assert f"{base}{newest['date']}/" in summary


def _sha256(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def _frozen_text_problem(newest: Dict[str, object], text: str) -> Optional[str]:
    """What to do when the report is no longer the text of its own date.

    With a commit, the page of that date opens the text of that commit, so the
    report here is free to change: it is the text of the next date."""
    found = _sha256(text)
    if "commit" in newest or newest.get("sha256") == found:
        return None
    return (
        f"{REPORT} is not the text dated-versions.json holds for {newest['date']}. "
        "When that version is on the website, add its commit and its header to its entry: its "
        "page then opens that commit, and the new text is for the next date. "
        f"When it is not there yet, set its sha256 to {found}"
    )


def test_the_text_of_the_newest_dated_version_does_not_change() -> None:
    text = (REPO / REPORT).read_text(encoding="utf-8")
    assert _frozen_text_problem(VERSIONS[0], text) is None


def test_one_changed_word_under_the_same_date_is_found() -> None:
    text = (REPO / REPORT).read_text(encoding="utf-8")
    changed = text.replace("An agent MUST build it", "An agent MAY build it")
    assert changed != text
    entry = {"date": "2026-12-24", "sha256": _sha256(text)}
    assert _frozen_text_problem(entry, text.replace("\n", "\r\n")) is None
    assert "add its commit and its header" in str(_frozen_text_problem(entry, changed))
    assert _frozen_text_problem({"date": "2026-12-24"}, text) is not None
    # Once the version is tied to its commit, the report may be edited again.
    published = dict(entry, commit="0" * 40, header=_header(text))
    assert _frozen_text_problem(published, changed) is None


@pytest.mark.parametrize(
    "version",
    [v for v in VERSIONS if v is not VERSIONS[0] or "commit" in v],
    ids=lambda v: v["date"],
)
def test_a_fixed_version_opens_the_commit_that_published_it(version) -> None:
    assert re.fullmatch(r"[0-9a-f]{40}", version["commit"])
    assert re.fullmatch(r"[0-9a-f]{64}", version["sha256"])
    shown = subprocess.run(
        ["git", "show", f"{version['commit']}:{REPORT}"], cwd=REPO, capture_output=True
    )
    if shown.returncode != 0:
        # In CI the workflow fetches every such commit, so a missing one is a
        # failure there, never a skip.
        assert not os.environ.get("CI"), f"the commit of {version['date']} was not fetched"
        pytest.skip(f"the commit of {version['date']} is not available in this checkout")
    text = shown.stdout.decode("utf-8")
    assert version["sha256"] == _sha256(text)
    assert version["header"] == _header(text)
    assert version["header"]["status"] == f"Community Group Report, {_in_words(version['date'])}"
    assert f"/specs/CG-REPORT/{version['date']}/" in _labelled(text, "This version")


def test_a_change_to_the_report_or_its_pages_alone_runs_these_tests() -> None:
    text = (REPO / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
    lists = re.findall(r"^    paths:\n((?:      - .+\n)+)", text, re.M)
    assert len(lists) == 1  # pushes to main; every pull request runs the workflow
    for block in lists:
        paths = [line.strip(" -'") for line in block.splitlines()]
        # The last pattern that fits a file decides, so these come after the exclusions.
        assert paths.index("docs/specs/**") > paths.index("!docs/**")
        assert paths.index("website/src/app/specs/**") > paths.index("!website/**")
    # On a pull request the "changes" job decides, and a spec page change alone
    # still builds the core and runs the tests.
    assert "pages='^(docs/specs/|website/src/app/(help|onboard|reference/_data|specs)/)'" in text
    assert "needs.changes.outputs.pages == 'true'" in text
    # The commits the dated pages point at are fetched, so the check above
    # runs in CI and is never skipped there.
    assert "website/src/app/specs/dated-versions.json" in text
    assert 'git fetch --no-tags --depth=1 origin "$commit"' in text
