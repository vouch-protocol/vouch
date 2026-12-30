"""Edges where the SDK must answer as the reference does now that the rules
run on the Rust core: values with no JSON form, wrong types, deep nesting,
lone surrogates and key forms."""

import base64
import json
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import timefmt
from vouch.crypto import data_integrity, data_integrity_hybrid, multikey
from vouch.did import webvh
from vouch.did.web import DIDDocument
from vouch.heartbeat import intent
from vouch.identity.root_of_trust import (
    ACTION_ISSUE_AGENT_IDENTITY,
    build_agent_identity_credential,
    build_recognized_issuer,
    build_root_of_trust,
    generate_did_key_identity,
    verify_identity_chain,
)
from vouch.signer import Signer
from vouch.verifier import _coerce_ed25519_public_key


def _signer():
    return Signer.from_keypair(generate_did_key_identity())


@pytest.fixture
def chain():
    root, issuer, agent = _signer(), _signer(), _signer()
    recognition = build_recognized_issuer(
        root, issuer_did=issuer.did, recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY]
    )
    identity = build_agent_identity_credential(
        issuer, subject_did=agent.did, attributes={"owner": "Acme"}
    )
    return {"root": root, "recognition": recognition, "identity": identity}


# --- the required action is compared as given --------------------------------


@pytest.mark.parametrize("required", [None, ["issueAgentIdentity"], 5, ""])
def test_a_required_action_that_is_not_one_of_the_issuers_matches_none(chain, required):
    result = verify_identity_chain(
        chain["identity"],
        chain["recognition"],
        trusted_root=chain["root"].did,
        required_action=required,
        replay_store=False,
    )
    assert not result.ok
    assert result.reason == "issuer_not_recognized_for_action"


@pytest.mark.parametrize("pin", [5, ["did:key:z6Mk"]])
def test_a_trusted_root_that_is_not_text_pins_no_issuer(chain, pin):
    result = verify_identity_chain(
        chain["identity"], chain["recognition"], trusted_root=pin, replay_store=False
    )
    assert result.reason == "recognized_issuer_not_from_root"


# --- a credential with no canonical form has a malformed proof ---------------

_NO_JSON_FORM = {
    "nan": float("nan"),
    "infinity": float("inf"),
    "huge": 10**400,
    "surrogate": "\ud800",
    "deep600": json.loads("[" * 600 + "]" * 600),
}


@pytest.mark.parametrize("name", sorted(_NO_JSON_FORM))
@pytest.mark.parametrize("slot", ["identity", "recognition"])
def test_a_credential_with_no_canonical_form_is_malformed_not_raised(chain, name, slot):
    creds = {"identity": dict(chain["identity"]), "recognition": dict(chain["recognition"])}
    creds[slot]["x"] = _NO_JSON_FORM[name]
    result = verify_identity_chain(
        creds["identity"],
        creds["recognition"],
        trusted_root=chain["root"].did,
        replay_store=False,
    )
    prefix = "identity_" if slot == "identity" else "recognized_issuer_"
    assert result.reason == prefix + "proof_malformed"


def test_a_credential_nested_130_levels_is_judged_by_its_proof(chain):
    identity = dict(chain["identity"], x=json.loads("[" * 130 + "]" * 130))
    result = verify_identity_chain(
        identity, chain["recognition"], trusted_root=chain["root"].did, replay_store=False
    )
    assert result.reason == "identity_proof_invalid"


# --- builder inputs -------------------------------------------------------------


def test_builders_refuse_wrong_types_and_lifetimes_past_year_9999():
    root = _signer()
    with pytest.raises(ValueError, match="scope must be a list"):
        build_root_of_trust(root, name="r", scope="robot")
    with pytest.raises(ValueError, match="recognized_actions must be a list"):
        build_recognized_issuer(root, issuer_did="did:web:x.example", recognized_actions="a")
    with pytest.raises(ValueError, match="greater than zero"):
        build_root_of_trust(root, name="r", valid_seconds=None)
    with pytest.raises(ValueError, match="past 9999-12-31T23:59:59Z"):
        build_root_of_trust(
            root,
            name="r",
            valid_seconds=10**9,
            valid_from=datetime(9990, 1, 1, tzinfo=timezone.utc),
        )


# --- protocol times and DIDs with lone surrogates --------------------------------


def test_a_lone_surrogate_is_not_a_protocol_time():
    for value in ("2026-01-01T00:00:00Z\ud800", "\udc00"):
        with pytest.raises(timefmt.ProtocolTimeError, match="not a protocol time"):
            timefmt.parse_protocol_time_ns(value)
        with pytest.raises(timefmt.ProtocolTimeError, match="not a protocol time"):
            timefmt.window_state("2026-01-01T00:00:00Z", value, None)
    assert timefmt.is_protocol_time("\ud800") is False


def test_a_clock_skew_far_out_of_range_has_the_reference_text():
    with pytest.raises(timefmt.ProtocolTimeError, match="between 0 and 120 seconds"):
        timefmt.check_clock_skew(10**400)


def test_a_did_webvh_with_a_lone_surrogate_is_refused_not_raised():
    with pytest.raises(webvh.DIDWebVHError, match="SCID"):
        webvh.parse_did_webvh("did:webvh:\ud800:example.com")


# --- keys and documents ---------------------------------------------------------


def _raw(key) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def test_a_jwk_is_read_by_its_kty_crv_and_x_only():
    raw = _raw(Ed25519PrivateKey.generate().public_key())
    x = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    text = '{"kty":"OKP","crv":"Ed25519","x":"%s","n":NaN}' % x
    assert _raw(_coerce_ed25519_public_key(text)) == raw
    # x is base64url only: the standard alphabet, white space and
    # JSON-in-a-string are refused.
    std = "+/" + x[2:]
    assert _coerce_ed25519_public_key({"kty": "OKP", "crv": "Ed25519", "x": std}) is None
    assert _coerce_ed25519_public_key({"kty": "OKP", "crv": "Ed25519", "x": x + "\n"}) is None
    assert _coerce_ed25519_public_key(json.dumps(json.dumps({"kty": "OKP"}))) is None


def test_a_document_key_with_no_key_id_follows_the_strict_rules():
    did = "did:web:example.com"
    raw = _raw(Ed25519PrivateKey.generate().public_key())
    doc = DIDDocument.from_json(
        {
            "id": did,
            "verificationMethod": [
                # A JsonWebKey2020 cannot carry a Multikey: skipped.
                {
                    "id": did + "#key-0",
                    "type": "JsonWebKey2020",
                    "controller": did,
                    "publicKeyMultibase": multikey.encode_ed25519_public(raw),
                },
                # A small-order key: skipped.
                {
                    "id": did + "#key-9",
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": multikey.encode_ed25519_public(bytes(32)),
                },
            ],
        }
    )
    assert doc.get_ed25519_public_key() is None


def test_document_key_checks_run_in_the_reference_order():
    did = "did:web:example.com"
    doc = DIDDocument.from_json({"id": did, "verificationMethod": []})
    with pytest.raises(ValueError, match="id is not the DID"):
        doc.assertion_key("did:web:other.example", 5, "Ed25519")
    with pytest.raises(ValueError, match="not a key of this DID"):
        doc.assertion_key(did, 5, "Ed25519")
    assert doc.publishes_mldsa44_assertion_key(5) is False


# --- proofs over deep documents, suites of odd credentials ------------------------


def test_a_document_nested_300_levels_signs_and_verifies():
    key = Ed25519PrivateKey.generate()
    doc = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "a": json.loads("[" * 300 + "]" * 300),
    }
    proof = data_integrity.build_proof(doc, key, "did:example:1#key-1")
    signed = dict(doc, proof=proof)
    assert data_integrity.verify_proof(signed, key.public_key())


@pytest.mark.parametrize("extra", [float("nan"), 10**400, json.loads("[" * 200 + "]" * 200)])
def test_proof_suites_reads_the_proof_alone(extra):
    key = Ed25519PrivateKey.generate()
    doc = {"@context": ["https://www.w3.org/ns/credentials/v2"]}
    signed = dict(doc, proof=data_integrity.build_proof(doc, key, "did:example:1#key-1"), x=extra)
    assert data_integrity_hybrid.proof_suites(signed) == ["eddsa-jcs-2022"]


def test_a_null_proof_context_is_refused_as_naming_no_context():
    key = Ed25519PrivateKey.generate()
    doc = {"a": 1}
    proof = data_integrity.build_proof(doc, key, "did:example:1#key-1")
    assert "@context" not in proof
    signed = dict(doc, proof=dict(proof, **{"@context": None}))
    with pytest.raises(ValueError, match="the proof's @context is not the document's @context"):
        data_integrity.verify_proof(signed, key.public_key())


def test_a_lone_surrogate_in_base58_is_quoted_as_written():
    with pytest.raises(ValueError, match=r"Invalid base58 character: '\\ud800'"):
        multikey._b58decode("\ud8001")
    with pytest.raises(UnicodeEncodeError):
        data_integrity.content_digest({"a": "\ud800"})


# --- seals ------------------------------------------------------------------------


def _with_receipt(receipt) -> dict:
    return {
        "credentialSubject": {
            "justification": {"sealedAt": "2026-08-02T10:00:10Z", "escrowReceipt": receipt}
        }
    }


def test_a_receipt_without_deposited_at_gives_no_seal_time():
    assert intent.seal_timestamp(_with_receipt({})) is None
    assert intent.seal_timestamp(_with_receipt({"credentialSubject": {"depositedAt": 5}})) is None
    assert intent.seal_timestamp(_with_receipt(None)) == "2026-08-02T10:00:10Z"
    odd = _with_receipt({"credentialSubject": {"depositedAt": "2026-08-02T10:00:09Z"}})
    odd["x"] = float("nan")
    assert intent.seal_timestamp(odd) == "2026-08-02T10:00:09Z"


@pytest.mark.parametrize(
    "max_age, reason",
    [
        (1.5, "intent_seal_expired:sealed_at=2026-08-02T10:00:10Z,max_age=1.5s"),
        (-1, "intent_seal_expired:sealed_at=2026-08-02T10:00:10Z,max_age=-1s"),
        (True, "intent_seal_expired:sealed_at=2026-08-02T10:00:10Z,max_age=Trues"),
        (10**30, None),
        (2**64, None),
        (10**400, None),
        (
            -(10**30),
            "intent_seal_expired:sealed_at=2026-08-02T10:00:10Z,max_age=-9223372036854775808s",
        ),
    ],
)
def test_a_seal_age_limit_may_be_any_number(max_age, reason):
    requirement = intent.FreshnessRequirement(True, max_age)
    got = intent.check_seal_freshness(
        "2026-08-02T10:00:10Z", "2026-08-02T10:00:20Z", "2026-08-02T10:00:00Z", requirement
    )
    assert got == reason
