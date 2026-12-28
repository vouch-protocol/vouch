"""Every skill file can be read by every assistant that takes the Agent Skills
format (Claude Code, Codex, Gemini CLI): https://agentskills.io/specification"""

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SKILLS = sorted(
    path
    for folder in ("claude-skill", "gemini-extension")
    for path in (REPO / folder).rglob("SKILL.md")
)


def _head(path):
    """The fields at the top of the file: one line each, plain text."""
    text = path.read_text(encoding="utf-8")
    top = re.match(r"---\n(.*?)\n---\n", text, re.S)
    assert top, f"{path} has no fields at the top"
    fields = {}
    for line in top.group(1).splitlines():
        name, found, value = line.partition(": ")
        assert found and re.fullmatch(r"[a-z-]+", name), line
        fields[name] = value
    return fields


def test_the_skills_are_found():
    assert len(SKILLS) >= 4


@pytest.mark.parametrize("path", SKILLS, ids=lambda p: p.parent.name)
def test_the_name_and_the_description_fit_the_format(path):
    fields = _head(path)
    assert fields["name"] == path.parent.name
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", fields["name"]) and len(fields["name"]) <= 64
    assert 0 < len(fields["description"]) <= 1024
    # Plain YAML text: these two would end or cut it.
    assert ": " not in fields["description"] and " #" not in fields["description"]


@pytest.mark.parametrize("path", SKILLS, ids=lambda p: p.parent.name)
def test_every_reference_file_it_names_is_there(path):
    for name in set(re.findall(r"`(reference/[a-z0-9-]+\.md)`", path.read_text(encoding="utf-8"))):
        assert (path.parent / name).is_file(), name
