"""
Security claims about signing, each checked with the same input in Python,
the Rust core's issuance, TypeScript and Go (see tests/xlang).
"""

import pytest

import xlang
from claims_support import AGENT, assert_refused, outcomes


@pytest.fixture(scope="module")
def cross_verified(xresults):
    """Each language's freshly signed credential, verified by every language."""
    signed = outcomes(xresults, "sign.basic")
    cases = []
    for impl, o in signed.items():
        cred = o["credential"]
        cases.append(
            {
                "id": f"crossverify.{impl}",
                "op": "decision",
                "input": {
                    "credential": cred,
                    "now": cred["validFrom"],
                    "requirePostQuantum": False,
                },
            }
        )
    return signed, xlang.run_all(cases)


def test_credentials_use_eddsa_jcs_2022_and_multikey(cross_verified):
    signed, _ = cross_verified
    for impl, o in signed.items():
        assert o["refused"] is False, (impl, o)
        cred = o["credential"]
        proof = cred["proof"]
        assert proof["type"] == "DataIntegrityProof", impl
        assert proof["cryptosuite"] == "eddsa-jcs-2022", impl
        assert proof["proofPurpose"] == "assertionMethod", impl
        assert proof["verificationMethod"].split("#")[0] == AGENT.did, impl
        assert cred["type"] == ["VerifiableCredential", "VouchCredential"], impl
        assert cred["credentialSubject"]["vouchVersion"] == "1.0", impl


def test_a_credential_signed_in_one_language_verifies_in_every_other(cross_verified):
    _, results = cross_verified
    for cid, by_impl in results.items():
        for impl, o in by_impl.items():
            assert o.get("valid") is True, (cid, impl, o)


def test_signing_refuses_a_lifetime_of_zero_or_less(xresults):
    for cid in ("sign.lifetime_negative", "sign.lifetime_fraction"):
        assert_refused(xresults, cid)
    got = outcomes(xresults, "sign.lifetime_zero")
    for impl, o in got.items():
        if impl.startswith("go_"):
            continue  # Go reads zero as the default (next test)
        assert o["refused"] is True, (impl, o)


def test_go_reads_a_zero_lifetime_as_the_default(xresults):
    got = outcomes(xresults, "sign.lifetime_zero")
    if not any(k.startswith("go_") for k in got):
        pytest.skip("Go does not run here")
    cred = got["go_api"]["credential"]
    from vouch import timefmt

    span = timefmt.parse_protocol_time(cred["validUntil"]) - timefmt.parse_protocol_time(
        cred["validFrom"]
    )
    assert span.total_seconds() == 300


def test_a_valid_from_without_a_time_zone_is_refused(xresults):
    got = outcomes(xresults, "sign.valid_from_naive")
    assert set(got) >= {"py", "rust"}
    for impl, o in got.items():
        assert o["refused"] is True, (impl, o)


def test_a_did_key_of_another_key_is_refused_at_signing(xresults):
    assert_refused(xresults, "sign.did_key_other_key")


def test_a_value_with_no_json_form_is_refused(xresults):
    got = outcomes(xresults, "sign.nan_in_intent")
    for impl, o in got.items():
        assert o["refused"] is True, (impl, o)
