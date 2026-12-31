"""The feature list check notices what it is there to notice.

scripts/reference/check_features.py keeps sdks/features.json and the code of
all eight languages in step. Each test changes one thing, in memory only, and
expects a message that says what is wrong and what to do.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts" / "reference"

if not SCRIPTS.exists():  # an installed copy of the tests, without the repository
    pytest.skip("scripts/reference is not part of this checkout", allow_module_level=True)

sys.path.insert(0, str(SCRIPTS))

import _common  # noqa: E402
import check_features as check  # noqa: E402
import public_names as names  # noqa: E402

FOUND = names.public_names()
UNIFFI = names.uniffi_names()
LISTED = json.loads(check.LIST.read_text(encoding="utf-8"))


@pytest.fixture
def listed():
    return copy.deepcopy(LISTED)


@pytest.fixture
def add_to(monkeypatch):
    """Have the check read a source file with a line added after some text in it."""
    real = Path.read_text

    def add(file, after, line):
        def read_text(self, *args, **kwargs):
            text = real(self, *args, **kwargs)
            if self != REPO / file:
                return text
            assert after in text, f"{file} has no {after!r}"
            return text.replace(after, after + line, 1)

        monkeypatch.setattr(Path, "read_text", read_text)

    return add


def found_now(listed, language):
    """The problems, with one language read again."""
    now = {**FOUND, language: names.read(language)}
    return check.problems(listed, now, names.uniffi_names())


def problems(listed, on_main=None):
    return check.problems(listed, FOUND, UNIFFI, on_main)


def row(listed, name):
    return next(r for r in listed["features"] if r["id"] == name)


# A cell whose name is still to come, in any language, for the tests that change
# such a cell. When every language has every feature there is none, and those
# tests have nothing to change.
_STILL_TO_COME = next(
    (
        (r["id"], lang)
        for r in LISTED["features"]
        for lang in check.LANGUAGES
        if isinstance(r["names"].get(lang), dict) and "missing" in r["names"][lang]
    ),
    None,
)
needs_a_cell_to_come = pytest.mark.skipif(
    _STILL_TO_COME is None, reason="every language has every feature"
)
MISSING_ROW, MISSING_LANG = _STILL_TO_COME or ("", "go")
MISSING_LABEL = check.LANGUAGES[MISSING_LANG]


def only(found, *words):
    """There is one problem, and its message has all these words."""
    assert len(found) == 1, found
    for word in words:
        assert word in found[0], found[0]


# ---------------------------------------------------------------------------
# The list as it is
# ---------------------------------------------------------------------------


def test_the_list_and_the_code_agree():
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "check_features.py")],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_made_files_read_each_folder_once(monkeypatch):
    """However many names the list has. A folder read again for each name
    made the check take longer with every feature."""
    real, read = check.source_files, []

    def source_files(folder, ending, *more):
        read.append((folder, ending))
        return real(folder, ending, *more)

    monkeypatch.setattr(check, "source_files", source_files)
    assert check.made_tests(LISTED, FOUND)
    assert read and len(read) == len(set(read)), read


def test_the_file_is_as_the_script_writes_it():
    assert check.LIST.read_text(encoding="utf-8") == check.render(LISTED)


def test_the_words_follow_the_house_style():
    said = [r["what"] for r in LISTED["features"]] + LISTED["about"]
    said += [*LISTED["onlyInC"].values(), *LISTED["onlyInUniffi"].values()]
    cells = [cell for r in LISTED["features"] for cell in r["names"].values()]
    said += [cell["cannot"] for cell in cells if isinstance(cell, dict) and "cannot" in cell]
    assert [p for text in said for p in _common.style_problems(text)] == []


# ---------------------------------------------------------------------------
# A new public name
# ---------------------------------------------------------------------------

NEW = [
    ("Python", "vouch/signer.py", "", "def guard_twice():\n    pass\n", "guard_twice"),
    (
        "Python",
        "vouch/agent.py",
        "class AgentIdentity:\n",
        "    def twice(self): ...\n",
        "AgentIdentity.twice",
    ),
    ("TypeScript", "packages/sdk-ts/src/index.ts", "", "export function twice() {}\n", "twice"),
    (
        "TypeScript",
        "packages/sdk-ts/src/index.ts",
        "",
        "export { verify as guardTwice } from './robotics/pq';\n",
        "guardTwice",
    ),
    (
        "TypeScript",
        "packages/vouch-mcp-ts/src/index.ts",
        "",
        "export const twice = 1;\n",
        "mcp-guard:twice",
    ),
    (
        "Go",
        "go-sidecar/signer/guard.go",
        "",
        "func (g *Guard) Twice() {}\n",
        "signer.Guard.Twice",
    ),
    ("Go", "go-sidecar/robotics/lease.go", "", "func GuardTwice() {}\n", "robotics.GuardTwice"),
    (
        "Rust",
        "core/vouch-core/src/robotics.rs",
        "",
        "pub fn guard_twice() {}\n",
        "robotics::guard_twice",
    ),
    (
        "C++",
        "sdks/cpp/include/vouch.hpp",
        "namespace vouch {\n",
        "inline bool guard_twice(int a) {\n",
        "vouch::guard_twice",
    ),
    (
        ".NET",
        "sdks/dotnet/VouchCore/VouchFleet.cs",
        "{\n",
        "    public static (bool, string) Twice(int a) => (true, a);\n",
        "VouchFleet.Twice",
    ),
    (
        "Java",
        "sdks/jvm/src/main/java/com/vouchprotocol/core/Vouch.java",
        "public final class Vouch {\n",
        "    public static <T> T twice(T a) {\n",
        "Vouch.twice",
    ),
    (
        "Swift",
        "sdks/swift/Sources/VouchCore/Vouch.swift",
        "public enum Vouch {\n",
        "    public static func twice<T>(_ a: [String: T], with b: () -> T) -> T {\n",
        "Vouch.twice(_:with:)",
    ),
]


@pytest.mark.parametrize(
    "language, file, after, line, name", NEW, ids=[f"{n[0]} {n[4]}" for n in NEW]
)
def test_a_new_name_in_any_language_is_noticed(add_to, listed, language, file, after, line, name):
    add_to(file, after, line)
    code = next(c for c, said in check.LANGUAGES.items() if said == language)
    only(found_now(listed, code), f"New in {language}", name, "under", "all eight languages")


def test_every_language_is_tried_above():
    assert {n[0] for n in NEW} == set(check.LANGUAGES.values())


def test_a_listed_name_covers_the_same_name_in_another_language(add_to, listed):
    add_to("vouch/signer.py", "", "def fleet_twice(): ...\n")
    row(listed, "fleet")["also"].append("vouch.signer.fleet_twice")
    assert found_now(listed, "python") == []
    add_to("go-sidecar/signer/fleet.go", "", "func FleetTwice() {}\n")
    row(listed, "fleet")["also"][-1] = "fleet_twice"
    assert found_now(listed, "go") == []


def test_a_typescript_type_is_not_a_name_to_call(add_to, listed):
    line = "export { verify, type Twice, type Twice as Thrice } from './verifier';\n"
    add_to("packages/sdk-ts/src/index.ts", "", line)
    assert found_now(listed, "typescript") == []


def test_a_pattern_never_covers_a_guard_policy_rules_or_replay_name():
    for language, full in (
        ("python", "vouch.profiles.robotics.handshake.TrustPolicy"),
        ("rust", "robotics::RequestReplay"),
        ("go", "robotics.TrustPolicy.IsTrusted"),
        ("c", "vouch_reasoning_rules"),
    ):
        assert FOUND[language][full].path == ""
    assert FOUND["c"]["vouch_robotics_sign_pq"].path == "vouch_robotics_sign_pq"


def test_a_name_that_is_gone_is_noticed(listed):
    row(listed, "guard")["names"]["go"] = "signer.Guard.CheckTwice"
    row(listed, "fleet")["also"].append("guard_twice")
    row(listed, "sign.amount")["names"]["java"] = {"missing": "planned", "today": "Vouch.twice"}
    found = problems(listed)
    assert any('"guard" gives Go the name "signer.Guard.CheckTwice"' in p for p in found)
    assert any('gives Java the name "Vouch.twice"' in p for p in found)
    assert any('"guard_twice" is in an "also" list' in p for p in found)


@pytest.mark.parametrize("pattern", ["*", "vouch.*", "vouch::*", "vouch_*", "**"])
def test_a_pattern_that_covers_everything_is_refused(listed, pattern):
    row(listed, "fleet")["also"].append(pattern)
    only(problems(listed), f'"{pattern}" covers everything')


def test_a_pattern_covers_the_methods_of_one_type_in_every_language(add_to, listed):
    row(listed, "fleet")["also"].append("Twice.*")
    for language, file, after, line in (
        (
            "cpp",
            "sdks/cpp/include/vouch.hpp",
            "namespace vouch {\n",
            "struct Twice {\n  int a();\n};\n",
        ),
        (
            "java",
            "sdks/jvm/src/main/java/com/vouchprotocol/core/VouchFleet.java",
            "package com.vouchprotocol.core;\n",
            "public record Twice(int b) {\n    public int a() {\n",
        ),
    ):
        add_to(file, after, line)
        listed["features"][0]["also"] = [*LISTED["features"][0]["also"], "Twice"]
        assert found_now(listed, language) == []


def test_a_file_git_ignores_is_never_read():
    folder = REPO / "vouch" / "__pycache__"
    folder.mkdir(exist_ok=True)
    file = folder / "guard_twice.py"
    file.write_text("def guard_twice(): ...\n", encoding="utf-8")
    try:
        assert file not in [path for path, _ in names.source_files("vouch", ".py")]
    finally:
        file.unlink()


# ---------------------------------------------------------------------------
# What a row says
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("language", check.LANGUAGES)
def test_a_row_must_say_something_about_every_language(listed, language):
    listed["features"].append({"id": "new", "what": "Something new.", "names": {}})
    row(listed, "new")["names"] = {
        other: {"cannot": "This is a real reason, for this test."}
        for other in check.LANGUAGES
        if other != language
    }
    said = check.LANGUAGES[language]
    only(problems(listed), f'"new" says nothing about {said}', "missing", "cannot")


@pytest.mark.parametrize(
    "reason", ["", "   ", "too short", None, "It is a thin wrapper over the core."]
)
def test_a_reason_must_be_a_real_one(listed, reason):
    row(listed, "replay.redis")["names"]["cpp"] = {"cannot": reason}
    only(problems(listed), '"replay.redis" for C++ gives', "reason")


@needs_a_cell_to_come
@pytest.mark.parametrize("word", ["", "planned for March", "wave 3", None])
def test_missing_takes_two_words_and_no_date(listed, word):
    row(listed, MISSING_ROW)["names"][MISSING_LANG] = {"missing": word}
    only(problems(listed), f'"planned" or "being built" for {MISSING_LABEL}', "no date")


@pytest.mark.parametrize("cell", [{"name": None}, {"name": ""}, {}, [], "", {"today": "guard"}])
def test_an_empty_answer_is_no_answer(listed, cell):
    row(listed, "replay.redis")["names"]["cpp"] = cell
    assert len(problems(listed)) == 1


@needs_a_cell_to_come
def test_a_cell_says_one_thing(listed):
    row(listed, MISSING_ROW)["names"][MISSING_LANG] = {
        "missing": "planned",
        "cannot": "A real reason, for now.",
    }
    only(problems(listed), f"must give {MISSING_LABEL} one thing")


def test_ids_are_unique_and_every_row_says_what_it_is(listed):
    row(listed, "fetch")["what"] = " "
    row(listed, "fleet")["id"] = "guard"
    found = problems(listed)
    assert any("the id of two features" in p for p in found)
    assert any('has no "what"' in p for p in found)


# ---------------------------------------------------------------------------
# The C interface and UniFFI
# ---------------------------------------------------------------------------


def test_a_c_function_that_uniffi_does_not_have_is_noticed(add_to, listed):
    add_to("core/uniffi/src/c_api.rs", "", 'pub extern "C" fn vouch_robotics_twice() {}\n')
    only(
        found_now(listed, "c"),
        '"robotics_twice" is in c_api.rs and not in vouch_core.udl',
        "onlyInC",
    )


def test_a_uniffi_function_that_c_does_not_have_is_noticed(add_to, listed):
    add_to("core/uniffi/src/vouch_core.udl", "namespace vouch_core {\n", "    string twice();\n")
    only(found_now(listed, "c"), '"twice" is in vouch_core.udl and not in c_api.rs', "onlyInUniffi")


def test_an_exception_needs_a_reason_and_goes_when_it_is_over(listed):
    listed["onlyInC"]["string_free"] = ""
    only(problems(listed), '"string_free" under "onlyInC" gives no real reason')
    listed["onlyInC"]["string_free"] = LISTED["onlyInC"]["string_free"]
    listed["onlyInC"]["canonicalize"] = "UniFFI has it, so this is not true."
    only(problems(listed), '"canonicalize" does not belong', "--write")
    check.tidy(listed, FOUND, UNIFFI)
    assert problems(listed) == []


# ---------------------------------------------------------------------------
# The number that only goes down
# ---------------------------------------------------------------------------


def test_one_more_missing_is_noticed(listed):
    row(listed, "fetch")["names"]["typescript"] = {"missing": "planned", "today": "safeFetchJson"}
    allowed = LISTED["mayBeMissing"]
    only(problems(listed), f'{allowed + 1} entries say "missing"', f"allows {allowed}")
    check.tidy(listed, FOUND, UNIFFI)
    assert listed["mayBeMissing"] == allowed, "--write must not raise the number"


def test_raising_the_number_is_noticed(listed):
    row(listed, "fetch")["names"]["typescript"] = {"missing": "planned", "today": "safeFetchJson"}
    listed["mayBeMissing"] += 1
    assert problems(listed) == []
    before = LISTED["mayBeMissing"]
    only(problems(listed, on_main=before), f"went up from {before} to {before + 1}")


def test_the_number_on_main_is_read_from_git(tmp_path, monkeypatch):
    def git(*words):
        command = ["git", "-c", "user.name=a", "-c", "user.email=a@example.org", *words]
        subprocess.run(command, cwd=tmp_path, check=True, capture_output=True)

    git("init")
    monkeypatch.setattr(check, "REPO", tmp_path)
    assert check.missing_on_main() is None
    (tmp_path / "sdks").mkdir()
    (tmp_path / "sdks" / "features.json").write_text('{"mayBeMissing": 5}', encoding="utf-8")
    git("add", ".")
    git("commit", "--no-gpg-sign", "-m", "the list")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    assert check.missing_on_main() == 5


@needs_a_cell_to_come
def test_one_less_missing_lowers_the_number(listed):
    row(listed, MISSING_ROW)["names"][MISSING_LANG] = {
        "cannot": "This is a real reason, for this test."
    }
    only(problems(listed), "--write")
    check.tidy(listed, FOUND, UNIFFI)
    assert listed["mayBeMissing"] == LISTED["mayBeMissing"] - 1
    assert problems(listed, on_main=LISTED["mayBeMissing"]) == []


def test_a_name_that_was_waited_for_is_filled_in(add_to, listed):
    # The name Swift has for it today, if it has one, is what it uses until then.
    today = row(listed, "policy.call_resource")["names"]["swift"]
    until_then = today if isinstance(today, str) else "Vouch.reasoningRules(_:)"
    waiting = {"missing": "being built", "as": "Vouch.twice", "today": until_then}
    row(listed, "policy.call_resource")["names"]["swift"] = waiting
    if isinstance(today, str):
        # The cell was filled, so waiting for it is one more missing entry.
        listed["mayBeMissing"] += 1
    assert problems(listed) == []
    add_to(
        "sdks/swift/Sources/VouchCore/Vouch.swift",
        "public enum Vouch {\n",
        "    public static func twice(_ a: Int) -> Int {\n",
    )
    only(
        found_now(listed, "swift"),
        'waits for "Vouch.twice" in Swift, and it is there now',
        "--write",
    )
    check.tidy(listed, {**FOUND, "swift": names.read("swift")}, UNIFFI)
    assert row(listed, "policy.call_resource")["names"]["swift"] == "Vouch.twice(_:)"
    # The name used until then stays findable, under "also".
    assert row(listed, "policy.call_resource")["also"][-1] == (
        "Guard.callResource" if isinstance(today, str) else "reasoningRules"
    )
    assert found_now(listed, "swift") == []


# ---------------------------------------------------------------------------
# Running it
# ---------------------------------------------------------------------------


def test_the_script_fails_and_says_what_to_do(add_to, capsys, monkeypatch):
    monkeypatch.setattr(check, "missing_on_main", lambda: None)
    add_to("vouch/signer.py", "", "def guard_twice(): ...\n")
    assert check.main([]) == 1
    said = capsys.readouterr().out
    assert "vouch.signer.guard_twice" in said and "add a row" in said


def test_a_made_file_that_is_out_of_date_is_noticed(add_to, capsys, monkeypatch):
    monkeypatch.setattr(check, "missing_on_main", lambda: LISTED["mayBeMissing"])
    add_to("sdks/cpp/test/test_feature_names.cpp", "", "// changed\n")
    assert check.main([]) == 1
    assert "test_feature_names.cpp is not up to date" in capsys.readouterr().out
