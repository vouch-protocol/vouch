"""Every security claim in CHANGELOG.md and the specification has a test."""

import check_claims


def test_every_security_claim_has_a_test():
    problems = check_claims.check()
    assert not problems, "\n".join(problems)


def test_the_extraction_finds_the_claims_it_should():
    texts = [c["text"] for c in check_claims.all_claims()]
    assert any("composite" in t for t in texts)
    assert any("delegation_chain_required" in t for t in texts)
    assert len(texts) > 100
