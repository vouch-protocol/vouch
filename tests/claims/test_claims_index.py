"""Every security claim in CHANGELOG.md and the specification has a test."""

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
