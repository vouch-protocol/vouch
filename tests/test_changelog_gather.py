"""scripts/changelog/gather.py: one changelog file per change, folded into
CHANGELOG.md at release time."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "scripts" / "changelog" / "gather.py"
_SPEC = importlib.util.spec_from_file_location("changelog_gather_under_test", _PATH)
gather = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = gather
_SPEC.loader.exec_module(gather)

CHANGELOG = """# Changelog

Intro.

## [Unreleased]

### Upgrading

- **Rename the folder.** Move it.
  - Sub-step.

### Added

- **A new command.** It prints.

### Fixed

- **First fix.**

### Fixed

- **Second fix.**

## [4.4.1] - 2026-12-24

### Added

- **Old.**
"""


def _project(tmp_path, files):
    (tmp_path / "CHANGELOG.md").write_text(CHANGELOG)
    folder = tmp_path / "changelog.d"
    folder.mkdir()
    (folder / "README.md").write_text("# Guide\n")
    for name, text in files.items():
        (folder / name).write_text(text)
    return tmp_path


def test_entries_fold_into_their_sections_and_the_files_are_deleted(tmp_path):
    root = _project(
        tmp_path,
        {
            "b-fix.md": "Fixed\n- **Third fix.** Wraps\n  onto two lines.\n",
            "a-added.md": "Added\n\n**Plain text becomes a bullet.**\nSecond line.\n\n",
            "c-sec.md": "Security-relevant behaviour\n- **A key is never sent.**\n",
            "d-up.md": "Upgrading\n- **Check your policy.**\n",
        },
    )
    folded = gather.gather("4.5.0", "2027-01-05", root)
    assert sorted(p.name for p in folded) == ["a-added.md", "b-fix.md", "c-sec.md", "d-up.md"]
    assert [p.name for p in (root / "changelog.d").iterdir()] == ["README.md"]
    assert (
        (root / "CHANGELOG.md").read_text()
        == """# Changelog

Intro.

## [Unreleased]

## [4.5.0] - 2027-01-05

### Upgrading

- **Rename the folder.** Move it.
  - Sub-step.
- **Check your policy.**

### Added

- **A new command.** It prints.
- **Plain text becomes a bullet.**
  Second line.

### Security-relevant behaviour

- **A key is never sent.**

### Fixed

- **First fix.**

### Fixed

- **Second fix.**
- **Third fix.** Wraps
  onto two lines.

## [4.4.1] - 2026-12-24

### Added

- **Old.**
"""
    )


def test_a_new_section_goes_in_the_usual_order(tmp_path):
    text = "## [Unreleased]\n\n### Fixed\n\n- **A fix.**\n"
    out = gather.fold(text, [("Added", ["- **New.**"]), ("Removed", ["- **Gone.**"])], "1.0.0", "d")
    assert out == (
        "## [Unreleased]\n\n## [1.0.0] - d\n\n### Added\n\n- **New.**\n\n"
        "### Removed\n\n- **Gone.**\n\n### Fixed\n\n- **A fix.**\n"
    )


def test_nothing_to_release_is_refused(tmp_path):
    with pytest.raises(gather.FragmentError, match="nothing to release"):
        gather.fold("## [Unreleased]\n\n## [1.0.0] - d\n", [], "1.1.0", "d")


@pytest.mark.parametrize(
    "text, reason",
    [
        ("Security\n- **x**\n", "the first line names the section"),
        ("Fixed\n\n\n", "write the bullet"),
        ("", "the first line names the section"),
        ("Fixed\n### Fixed\n- **x**\n", "holds a heading"),
    ],
)
def test_a_badly_formed_file_is_refused_and_nothing_changes(tmp_path, text, reason):
    root = _project(tmp_path, {"good.md": "Fixed\n- **ok**\n", "bad.md": text})
    assert any(reason in p for p in gather.check_fragments(root))
    with pytest.raises(gather.FragmentError, match=reason):
        gather.gather("4.5.0", "2027-01-05", root)
    assert (root / "CHANGELOG.md").read_text() == CHANGELOG
    assert (root / "changelog.d" / "good.md").exists()


def test_a_file_that_is_not_markdown_is_refused(tmp_path):
    root = _project(tmp_path, {"entry.txt": "Fixed\n- **x**\n"})
    assert gather.check_fragments(root) == ["changelog.d/entry.txt: an entry file ends in .md"]


def _git(root, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def test_an_edit_to_unreleased_fails_the_pull_request_check(tmp_path):
    root = _project(tmp_path, {})
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "base")
    # A new entry file and an edit to an older release are fine.
    (root / "changelog.d" / "mine.md").write_text("Fixed\n- **Mine.**\n")
    (root / "CHANGELOG.md").write_text(CHANGELOG.replace("- **Old.**", "- **Old, reworded.**"))
    assert gather.check_unreleased("HEAD", root) == []
    # A bullet added under Unreleased is not.
    (root / "CHANGELOG.md").write_text(
        CHANGELOG.replace("- **Second fix.**", "- **Second fix.**\n- **Mine.**")
    )
    problems = gather.check_unreleased("HEAD", root)
    assert problems[0] == "This pull request edits the Unreleased part of CHANGELOG.md."
    assert "+- **Mine.**" in problems
