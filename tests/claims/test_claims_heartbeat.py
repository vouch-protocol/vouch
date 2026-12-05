"""
Security claims about session vouchers, trust, authority state, lineage and
delegation attenuation, each checked with the same input in Python, the Rust
core, TypeScript and Go (see tests/xlang).
"""

from claims_support import assert_accepted, assert_refused, assert_same, outcomes


def test_a_voucher_needs_m_distinct_validators(xresults):
    assert_accepted(xresults, "voucher.single_valid")
    assert_accepted(xresults, "voucher.quorum_met")
    assert_refused(xresults, "voucher.quorum_not_met", "voucher_quorum_not_met:1<2")
    # Two proofs by one validator's key count once.
    assert_refused(xresults, "voucher.one_key_counts_once", "voucher_quorum_not_met:1<2")
    assert_refused(xresults, "voucher.unsigned_by_named", "voucher_signature_invalid")
    assert_refused(xresults, "voucher.expired", "voucher_expired")


def test_voucher_copies_that_differ_are_refused(xresults):
    assert_refused(xresults, "voucher.copies_differ", "voucher_copies_differ")


def test_options_of_the_wrong_type_are_errors_never_defaults(xresults):
    got = outcomes(xresults, "voucher.threshold_as_text")
    for impl, o in got.items():
        assert "error" in o, (impl, o)
    for cid in (
        "session.threshold_required",
        "session.quorum_required",
        "session.threshold_wrong_type",
    ):
        got = assert_same(xresults, cid)
        for impl, o in got.items():
            assert "error" in o, (cid, impl, o)
    got = assert_same(xresults, "session.ok")
    assert next(iter(got.values())) == {"refusal": None}


def test_a_trust_value_that_is_not_finite_is_refused(xresults):
    got = assert_same(xresults, "trust.decay", keys=("trust", "passed"))
    for cid in ("trust.threshold_NaN", "trust.threshold_Infinity"):
        for impl, o in outcomes(xresults, cid).items():
            assert "error" in o, (cid, impl, o)
    assert got


def test_a_required_voucher_that_is_missing_is_refused(xresults):
    got = assert_same(xresults, "session.voucher_missing")
    assert next(iter(got.values()))["refusal"]["note"] == "voucher_missing"


def test_a_lone_authority_epoch_counts_as_no_epoch(xresults):
    for cid in ("authority.lone_epoch", "authority.none"):
        got = assert_same(xresults, cid)
        assert next(iter(got.values())) == {"authority": None}


def test_authority_state_only_from_a_trusted_authority(xresults):
    assert_accepted(xresults, "astate.valid")
    assert_refused(xresults, "astate.signed_by_other_authority")
    assert_refused(xresults, "astate.other_authority_method")
    assert_refused(xresults, "astate.digest_not_carried", "authority_state_digest_mismatch")
    assert_refused(xresults, "astate.none", "authority_state_missing")
    assert_refused(xresults, "astate.untrusted_authority", "authority_issuer_untrusted")


def test_text_with_a_key_named_twice_is_refused(xresults):
    for cid in ("dupkeys.0", "dupkeys.1", "dupkeys.2"):
        got = assert_same(xresults, cid)
        assert "error" in next(iter(got.values()))
    assert_same(xresults, "dupkeys.clean")


def test_equivocation_proofs_read_the_same_everywhere(xresults, xcases):
    ids = [c for c in xresults if c.startswith("equivocation.")]
    assert len(ids) >= 9
    proven = 0
    for cid in ids:
        got = assert_same(xresults, cid, keys=("valid", "reason"))
        want = xcases[cid]["input"]["expect"]
        assert {k: next(iter(got.values()))[k] for k in want} == want, cid
        if next(iter(got.values()))["valid"]:
            proven += 1
    assert proven >= 1


def test_delegation_never_widens_a_grant(xresults, xcases):
    ids = [c for c in xresults if c.startswith("attenuation.")]
    assert len(ids) > 100
    for cid in ids:
        got = assert_same(xresults, cid, keys=("valid", "code", "dimension"))
        want = xcases[cid]["input"]["expect"]
        assert {k: next(iter(got.values())).get(k) for k in want} == want, cid
    for cid in (
        "attenuation.action_superset_rejected",
        "attenuation.resource_widening_rejected",
        "attenuation.target_widening_rejected",
        "attenuation.time_widening_rejected",
        "attenuation.rate_widening_rejected",
    ):
        got = outcomes(xresults, cid)
        for o in got.values():
            assert o["valid"] is False and o["code"] == "scope_exceeds_parent", (cid, o)


def test_a_negative_rate_limit_is_refused(xresults):
    got = outcomes(xresults, "attenuation.rate_negative_limit_rejected")
    for o in got.values():
        assert o["valid"] is False and o["dimension"] == "rate", o
