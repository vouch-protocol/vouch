"""Every security claim in CHANGELOG.md and the specification has a test."""

import json

import check_claims


def test_every_security_claim_has_a_test():
    problems = check_claims.check()
    assert not problems, "\n".join(problems)


def test_the_extraction_finds_the_claims_it_should():
    texts = [c["text"] for c in check_claims.all_claims()]
    assert any("composite" in t for t in texts)
    assert any("delegation_chain_required" in t for t in texts)
    # A refusal with a plural subject ("verifiers refuse") is a claim too.
    assert any("verifiers refuse the composite identifier" in t for t in texts)
    assert len(texts) > 100


def test_a_rule_wrapped_over_several_lines_is_one_claim():
    lines = [
        "A seal made before the last boundary is rejected with",
        "the reason `intent_seal_stale`; a seal with no time is rejected with",
        "`intent_seal_missing`. Nothing else.",
    ]
    ((kind, block),) = check_claims.blocks(lines)
    found = check_claims.block_sentences(block)
    assert found[0] == (
        1,
        "A seal made before the last boundary is rejected with the reason "
        "`intent_seal_stale`; a seal with no time is rejected with `intent_seal_missing`.",
    )
    assert found[1] == (3, "Nothing else.")


def test_a_table_row_is_one_claim_with_every_cell():
    lines = [
        "| Field | Status | Notes |",
        "|---|---|---|",
        "| `intent.target` | REQUIRED | The target. A grant may leave it out. |",
    ]
    rows = [b for kind, b in check_claims.blocks(lines) if kind == "row"]
    assert rows[-1] == [(3, "`intent.target` | REQUIRED | The target. A grant may leave it out.")]


def test_code_is_left_out_and_list_items_are_their_own_blocks():
    lines = ["```", "MUST be ignored", "```", "- one item", "  wrapped on", "- another"]
    texts = [" ".join(t for _, t in b) for _, b in check_claims.blocks(lines)]
    assert texts == ["one item wrapped on", "another"]


def test_test_references_name_a_real_declaration(tmp_path):
    (tmp_path / "a_test.py").write_text(
        "class TestOne:\n    def test_inside(self):\n        pass\n\n\ndef test_outside():\n    pass\n"
    )
    (tmp_path / "b.test.ts").write_text(
        "// it('only in a comment')\n"
        "describe('group', () => {\n"
        "  it('a real test', () => {});\n"
        '  it.fails("it\'s waiting", () => {});\n'
        "  test.each([1])('case %s', () => {});\n"
        "});\n"
    )
    (tmp_path / "c.rs").write_text(
        "#[cfg(test)]\nmod tests {\n    #[test]\n    fn refuses_it() {}\n    fn helper() {}\n}\n"
    )

    def exists(ref):
        return check_claims.test_exists(ref, root=tmp_path)

    assert exists("a_test.py::TestOne::test_inside")
    assert exists("a_test.py::test_outside")
    assert not exists("a_test.py::test_inside")
    assert not exists("a_test.py::TestOne::test_outside")
    assert exists("b.test.ts::a real test")
    assert exists("b.test.ts::it's waiting")
    assert exists("b.test.ts::case %s")
    assert not exists("b.test.ts::only in a comment")
    assert not exists("b.test.ts::group")
    assert not exists("b.test.ts::a real")
    assert exists("c.rs::refuses_it")
    assert not exists("c.rs::helper")


def test_sdk_test_references_name_a_real_test(tmp_path):
    (tmp_path / "A.cs").write_text(
        "public class A\n{\n    [Fact]\n    public void Refuses()\n    {\n    }\n\n"
        "    public void Helper()\n    {\n    }\n}\n"
    )
    (tmp_path / "A.java").write_text(
        "class A {\n    @Test\n    void refuses() {\n    }\n\n    void helper() {\n    }\n}\n"
    )
    (tmp_path / "A.swift").write_text(
        "final class A: XCTestCase {\n    func testRefuses() {\n    }\n\n"
        "    func helper() {\n    }\n}\n"
    )
    (tmp_path / "a.cpp").write_text(
        'int main() {\n  check(!agent.verify(c),\n        "a replay is refused");\n'
        '  // "only in a comment"\n  return 0;\n}\n'
    )

    def exists(ref):
        return check_claims.test_exists(ref, root=tmp_path)

    assert exists("A.cs::Refuses")
    assert not exists("A.cs::Helper")
    assert exists("A.java::refuses")
    assert not exists("A.java::helper")
    assert exists("A.swift::testRefuses")
    assert not exists("A.swift::helper")
    assert exists("a.cpp::a replay is refused")
    assert not exists("a.cpp::only in a comment")
    assert not exists("a.cpp::a replay")
    assert not exists("missing.cs::Refuses")


def test_java_dotnet_and_cpp_references_name_a_real_test(tmp_path):
    (tmp_path / "ATest.java").write_text(
        "class ATest {\n"
        "    // @Test void inAComment() {}\n"
        "    private static void helper() {}\n"
        "    @Test\n"
        "    void refusesIt() throws Exception {}\n"
        '    @ParameterizedTest\n    @ValueSource(strings = {"a"})\n'
        "    void refusesEach(String s) {}\n"
        "}\n"
    )
    (tmp_path / "ATests.cs").write_text(
        "public class ATests {\n"
        "    private static void Helper() {}\n"
        "    [Fact]\n    public void RefusesIt() {}\n"
        '    [Theory]\n    [InlineData("a")]\n    public void RefusesEach(string s) {}\n'
        "}\n"
    )
    (tmp_path / "a_test.cpp").write_text(
        "static void check(bool cond, const char* name) {}\n"
        "int main() {\n"
        '  // check(false, "only in a comment");\n'
        '  check(f("x)"), "refuses it");\n'
        "  check(g(')'),\n        \"wrapped over two lines\");\n"
        '  std::puts("not a check");\n'
        "}\n"
    )

    def exists(ref):
        return check_claims.test_exists(ref, root=tmp_path)

    assert exists("ATest.java::refusesIt")
    assert exists("ATest.java::refusesEach")
    assert not exists("ATest.java::helper")
    assert not exists("ATest.java::inAComment")
    assert exists("ATests.cs::RefusesIt")
    assert exists("ATests.cs::RefusesEach")
    assert not exists("ATests.cs::Helper")
    assert exists("a_test.cpp::refuses it")
    assert exists("a_test.cpp::wrapped over two lines")
    assert not exists("a_test.cpp::only in a comment")
    assert not exists("a_test.cpp::not a check")
    assert not exists("a_test.cpp::x)")


def _small_project(tmp_path, entries):
    """A CHANGELOG with two claims, an empty spec, one test and an index."""
    (tmp_path / "docs" / "specs").mkdir(parents=True)
    (tmp_path / "docs" / "specs" / "w3c-cg-report.md").write_text("# Spec\n")
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n"
        "- A stale key is refused.\n- A reused nonce is rejected.\n"
    )
    (tmp_path / "a_test.py").write_text("def test_it():\n    pass\n")
    index = tmp_path / "claims.json"
    index.write_text(json.dumps({"description": "", "claims": entries}))
    return index


def _entry(id_, text, **extra):
    return dict(
        {"id": id_, "source": "CHANGELOG.md", "text": text, "tests": ["a_test.py::test_it"]},
        **extra,
    )


def test_a_claim_is_found_by_its_text_with_no_line_number(tmp_path):
    index = _small_project(
        tmp_path,
        [
            _entry("a-nonce", "A reused nonce is rejected."),
            _entry("b-key", "A stale key is refused."),
        ],
    )
    assert check_claims.check(index_path=index, root=tmp_path) == []


def test_a_missing_or_reworded_claim_is_still_an_error_and_names_its_line(tmp_path):
    index = _small_project(
        tmp_path,
        [
            _entry("a-nonce", "A reused nonce is refused."),
            _entry("b-key", "A stale key is refused."),
        ],
    )
    problems = check_claims.check(index_path=index, root=tmp_path)
    assert any(
        p.startswith("CHANGELOG.md:8: claim has no entry") and "nonce is rejected" in p
        for p in problems
    )
    assert any(p.startswith("a-nonce: the claim is no longer in CHANGELOG.md") for p in problems)


def test_a_missing_test_names_the_claims_line(tmp_path):
    index = _small_project(
        tmp_path,
        [
            _entry("a-nonce", "A reused nonce is rejected.", tests=["a_test.py::test_gone"]),
            _entry("b-key", "A stale key is refused.", tests=[]),
        ],
    )
    problems = check_claims.check(index_path=index, root=tmp_path)
    assert "a-nonce (CHANGELOG.md:8): test not found: a_test.py::test_gone" in problems
    assert "b-key (CHANGELOG.md:7): names no test" in problems


def test_a_stored_line_number_or_an_unsorted_index_is_refused_and_write_fixes_both(tmp_path):
    index = _small_project(
        tmp_path,
        [
            _entry("b-key", "A stale key is refused.", line=7),
            _entry("a-nonce", "A reused nonce is rejected."),
        ],
    )
    problems = check_claims.check(index_path=index, root=tmp_path)
    assert any(p.startswith("b-key: holds a line number") for p in problems)
    assert any("not in order of text" in p for p in problems)
    assert check_claims.check(write=True, index_path=index, root=tmp_path) == []
    entries = json.loads(index.read_text())["claims"]
    assert [e["id"] for e in entries] == ["a-nonce", "b-key"]
    assert all("line" not in e for e in entries)
    assert check_claims.check(index_path=index, root=tmp_path) == []


def test_a_changelog_d_entry_is_read_like_changelog_md_and_needs_an_entry(tmp_path):
    entries = [
        _entry("a-nonce", "A reused nonce is rejected."),
        _entry("b-key", "A stale key is refused."),
    ]
    index = _small_project(tmp_path, entries)
    (tmp_path / "changelog.d").mkdir()
    (tmp_path / "changelog.d" / "README.md").write_text("# Guide\n\n- This is never refused.\n")
    (tmp_path / "changelog.d" / "old-token.md").write_text(
        "Fixed\n**An old token is refused.** It\nwraps onto a second line.\n"
    )
    (tmp_path / "changelog.d" / "notes.md").write_text("Added\n- A new command prints the key.\n")
    problems = check_claims.check(index_path=index, root=tmp_path)
    assert problems == [
        "changelog.d/old-token.md:2: claim has no entry in claims.json: "
        "**An old token is refused.** It wraps onto a second line."
    ]
    # The source is CHANGELOG.md, the same as after the release folds it in.
    entries.append(_entry("c-token", "**An old token is refused.** It wraps onto a second line."))
    index.write_text(json.dumps({"description": "", "claims": entries}))
    check_claims.check(write=True, index_path=index, root=tmp_path)
    assert check_claims.check(index_path=index, root=tmp_path) == []
    entries[-1]["tests"] = ["a_test.py::test_gone"]
    index.write_text(json.dumps({"description": "", "claims": entries}))
    check_claims.check(write=True, index_path=index, root=tmp_path)
    assert check_claims.check(index_path=index, root=tmp_path) == [
        "c-token (changelog.d/old-token.md:2): test not found: a_test.py::test_gone"
    ]


def test_a_changelog_d_file_with_no_known_section_is_a_problem(tmp_path):
    index = _small_project(
        tmp_path,
        [
            _entry("a-nonce", "A reused nonce is rejected."),
            _entry("b-key", "A stale key is refused."),
        ],
    )
    (tmp_path / "changelog.d").mkdir()
    (tmp_path / "changelog.d" / "x.md").write_text("Security\n- A key is never sent.\n")
    problems = check_claims.check(index_path=index, root=tmp_path)
    assert len(problems) == 1 and problems[0].startswith("changelog.d/x.md: the first line")
