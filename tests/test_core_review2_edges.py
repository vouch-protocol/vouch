"""More edges where the SDK must answer as the reference does now that the
rules run on the Rust core: a signed credential is never checked through a
changed copy, a root or option with no JSON form, nesting at exactly the
limit, protocol-time bounds, lone surrogates in DIDs, live co-sign age
limits, base58 size and small thread stacks."""

import copy
import json
import math
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch import Signer, generate_identity, timefmt
from vouch.crypto import data_integrity, multikey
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
from vouch.profiles import reasoning
from vouch.status import authority

# --- a reasoned action with signed nulls ----------------------------------------

_PULSE = datetime(2026, 8, 2, 10, 0, 0, tzinfo=timezone.utc)
_NOW = _PULSE + timedelta(seconds=20)


def _identity(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


@pytest.fixture(scope="module")
def reasoned():
    # Both proofs on the action and on its receipt. A module fixture, so the
    # post-quantum choice is written out.
    agent_kp = generate_identity(domain="agent.example.com", post_quantum=True)
    escrow_kp = generate_identity(domain="escrow.example.com", post_quantum=True)
    agent, escrow_signer = Signer.from_keypair(agent_kp), Signer.from_keypair(escrow_kp)
    escrow = reasoning.LocalEscrow(escrow_signer, post_quantum=True)
    action = {
        "action": "transfer_funds",
        "target": "account:9911",
        "resource": "/v1/xfer",
        "limit": None,
        "memo": None,
        "tags": [None],
    }
    justification = reasoning.build_justification(
        action,
        [
            reasoning.evidence_anchor(
                "user asked", ref="msg:1", evidence={"t": 1, "n": None}, anchor_type="user_message"
            )
        ],
        commitment_level=intent.TIER_HIGH,
    )
    receipt = escrow.deposit(
        agent_did=agent.get_did(),
        committed_digest=reasoning.justification_digest(justification),
        deposited_at=_PULSE + timedelta(seconds=10),
    )
    credential = reasoning.sign_reasoned_action(
        agent,
        intent=action,
        justification=justification,
        escrow_receipt=receipt,
        valid_from=_NOW,
        sealed_at=_PULSE + timedelta(seconds=10),
        post_quantum=True,
    )
    escrow_keys = {
        "escrow_public_key": escrow_kp.public_key_jwk,
        "escrow_mldsa_public_key": escrow_signer.public_key_mldsa_multikey(),
    }
    agent_keys = {
        "public_key": agent_kp.public_key_jwk,
        "mldsa_public_key": agent.public_key_mldsa_multikey(),
    }
    return credential, {**agent_keys, **escrow_keys}, escrow_keys


def _swap(credential, path, key, value):
    changed = copy.deepcopy(credential)
    node = changed
    for part in path:
        node = node[part]
    node[key] = value
    return changed


_INTENT = ["credentialSubject", "intent"]
_JUSTIFICATION = ["credentialSubject", "justification"]
_RECEIPT = _JUSTIFICATION + ["escrowReceipt"]

# Each swaps a signed null (or adds a member) for a value with no JSON form.
_SWAPS = {
    "limit infinity": (_INTENT, "limit", float("inf")),
    "limit NaN": (_INTENT, "limit", float("nan")),
    "limit 10^30": (_INTENT, "limit", 10**30),
    "limit 2^64": (_INTENT, "limit", 2**64),
    "memo lone surrogate": (_INTENT, "memo", "pay \ud800 everyone"),
    "tags infinity": (_INTENT, "tags", [float("inf")]),
    "intent surrogate key": (_INTENT, "\ud800amount", 1000000),
    "top surrogate key": ([], "\ud800", {"anything": 1}),
    "justification surrogate key": (_JUSTIFICATION, "\ud800", 1),
    "proof surrogate key": (["proof", 0], "\ud800", 1),
    "ml-dsa proof surrogate key": (["proof", 1], "\ud800", 1),
    "receipt surrogate key": (_RECEIPT, "\ud800", 1),
    "receipt subject surrogate key": (_RECEIPT + ["credentialSubject"], "\ud800", "x"),
}


def test_a_reasoned_action_with_signed_nulls_verifies_as_signed(reasoned):
    credential, keys, _ = reasoned
    assert reasoning.check_reasoned_action(credential, now=_NOW, **keys) is None


@pytest.mark.parametrize("name", sorted(_SWAPS))
def test_a_value_with_no_json_form_never_passes_for_a_signed_null(reasoned, name):
    credential, keys, _ = reasoned
    changed = _swap(credential, *_SWAPS[name])
    assert reasoning.check_reasoned_action(changed, now=_NOW, **keys) == "invalid_proof"


@pytest.mark.parametrize("name", ["receipt surrogate key", "receipt subject surrogate key"])
def test_a_receipt_with_no_json_form_never_passes_the_recheck(reasoned, name):
    credential, _, escrow_keys = reasoned
    changed = _swap(credential, *_SWAPS[name])
    for consumed in (None, set()):
        assert (
            intent.verify_intent_freshness(
                changed,
                intent.TIER_HIGH,
                "2026-08-02T10:00:00Z",
                now=_NOW,
                consumed_receipts=consumed,
                **escrow_keys,
            )
            == "escrow_receipt_invalid"
        )


# --- root of trust ---------------------------------------------------------------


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
    return root, recognition, identity


def _nest(levels):
    value = 1
    for _ in range(levels):
        value = [value]
    return value


@pytest.mark.parametrize(
    "root_credential",
    [float("nan"), float("inf"), 10**400, "\ud800", b"root", {1}, object(), 1j],
    ids=["nan", "inf", "huge", "surrogate", "bytes", "set", "object", "complex"],
)
def test_a_root_credential_with_no_json_form_is_checked_not_skipped(chain, root_credential):
    root, recognition, identity = chain
    result = verify_identity_chain(
        identity, recognition, trusted_root=root.did, root_credential=root_credential
    )
    assert result.reason == "root_not_a_credential"


def test_a_credential_nested_at_the_limit_is_judged_by_its_proof(chain):
    root, recognition, identity = chain
    root_credential = build_root_of_trust(root, name="Root")
    deep = _nest(499)  # 500 levels with the credential around it
    for slot, reason in (
        ("identity", "identity_proof_invalid"),
        ("recognized", "recognized_issuer_proof_invalid"),
        ("root", "root_proof_invalid"),
    ):
        args = {"identity": identity, "recognized": recognition, "root": root_credential}
        args[slot] = dict(args[slot], extra=deep)
        result = verify_identity_chain(
            args["identity"],
            args["recognized"],
            trusted_root=root.did,
            root_credential=args["root"],
        )
        assert result.reason == reason, slot


@pytest.mark.parametrize(
    "required",
    [
        float("nan"),
        10**400,
        b"issueAgentIdentity",
        {"issueAgentIdentity"},
        object(),
        "\ud800",
        _nest(600),
    ],
    ids=["nan", "huge", "bytes", "set", "object", "surrogate", "deep"],
)
def test_a_required_action_with_no_json_form_matches_no_action(chain, required):
    root, recognition, identity = chain
    result = verify_identity_chain(
        identity, recognition, trusted_root=root.did, required_action=required
    )
    assert result.reason == "issuer_not_recognized_for_action"


def test_a_trusted_root_with_a_lone_surrogate_pins_no_issuer(chain):
    _, recognition, identity = chain
    result = verify_identity_chain(identity, recognition, trusted_root="did:key:\ud800")
    assert result.reason == "recognized_issuer_not_from_root"


# --- proofs at the nesting limit, and on a small thread stack ------------------


def _key():
    return Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def _signed(document):
    key = _key()
    proof = data_integrity.build_proof(
        document, key, "did:key:x#key-1", created=datetime(2026, 1, 1, tzinfo=timezone.utc)
    )
    return dict(document, proof=proof), key.public_key()


def test_a_document_nested_500_levels_signs_and_one_more_is_refused():
    signed, public = _signed({"x": _nest(499)})
    assert data_integrity.verify_proof(signed, public)
    with pytest.raises(ValueError, match="nested too deeply"):
        _signed({"x": _nest(500)})


def test_a_deep_document_signs_on_a_thread_with_a_small_stack():
    results = []

    def run():
        signed, public = _signed({"x": _nest(499)})
        results.append(data_integrity.verify_proof(signed, public))

    previous = threading.stack_size(256 * 1024)
    try:
        worker = threading.Thread(target=run)
        worker.start()
        worker.join()
    finally:
        threading.stack_size(previous)
    assert results == [True]


# --- protocol-time bounds with no JSON form ---------------------------------------


@pytest.mark.parametrize(
    "bound, kind",
    [
        ([float("nan")], "list"),
        ({"a": "\ud800"}, "dict"),
        (_nest(600), "list"),
        (float("inf"), "float"),
        (10**400, "int"),
        ({5: 1}, "dict"),
    ],
)
def test_a_window_bound_with_no_json_form_is_not_a_protocol_time(bound, kind):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for args in ((now, bound, None), (now, None, bound), (bound, None, None)):
        with pytest.raises(
            timefmt.ProtocolTimeError, match=f"a protocol time is a string, not {kind}"
        ):
            timefmt.window_state(*args, 0)


# --- lone surrogates in DID documents ---------------------------------------------

_MK = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
_DID = "did:web:x.example"


def _document(did, method=None, controller=None):
    method = method or did + "#key-1"
    raw = {
        "id": did,
        "verificationMethod": [
            {
                "id": method,
                "type": "Multikey",
                "controller": controller or did,
                "publicKeyMultibase": _MK,
            }
        ],
        "assertionMethod": [method],
    }
    return DIDDocument(
        id=did, verification_methods=[], authentication=[], assertion_method=[], raw=raw
    )


@pytest.mark.parametrize(
    "in_document, asked",
    [("�", "\ud800"), ("\ud800", "�"), ("\udc00", "\ud800")],
    ids=["replacement-vs-surrogate", "surrogate-vs-replacement", "two-surrogates"],
)
def test_different_lone_surrogates_never_name_the_same_did(in_document, asked):
    document = _document(_DID + in_document)
    with pytest.raises(ValueError, match="the DID document's id is not the DID"):
        document.assertion_key(_DID + asked, _DID + asked + "#key-1", "Ed25519")
    # A document the core can read lists no key for the other DID; one it
    # cannot read (a lone surrogate in its id) requires the proofs.
    readable = in_document == "\ufffd"
    assert document.publishes_mldsa_assertion_key(_DID + asked) is not readable


def test_a_lone_surrogate_did_still_matches_itself():
    document = _document(_DID + "\ud800")
    assert document.assertion_key(_DID + "\ud800", _DID + "\ud800#key-1", "Ed25519")
    with pytest.raises(ValueError, match="not in the DID document"):
        _document(_DID, _DID + "#k�").assertion_key(_DID, _DID + "#k\ud800", "Ed25519")
    with pytest.raises(ValueError, match="not controlled by the DID"):
        _document(_DID + "�", controller=_DID + "\ud800").assertion_key(
            _DID + "�", _DID + "�#key-1", "Ed25519"
        )


# --- live co-sign age limits ---------------------------------------------------------

_T0 = datetime(2026, 8, 2, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def cosign():
    key = _key()
    made = authority.build_live_authority_cosign(
        authority_did="did:web:a.example", authority_epoch=3, sign=key.sign, nonce="n1", created=_T0
    )
    return made, key.public_key()


@pytest.mark.parametrize(
    "max_age, seconds, reason",
    [
        (2.5, 2.4, "live co-sign fresh and valid"),
        (2.5, -2.4, "live co-sign fresh and valid"),
        (5.0, 2, "live co-sign fresh and valid"),
        (2.5, 2.6, "cosign_stale:age=2s>2.5s"),
        (1.5, 2, "cosign_stale:age=2s>1.5s"),
        (2.5, -2.6, "cosign_future_dated"),
        (1, 2, "cosign_stale:age=2s>1s"),
        (10**30, 2, "live co-sign fresh and valid"),
    ],
)
def test_a_cosign_age_limit_may_be_a_float(cosign, max_age, seconds, reason):
    made, public = cosign
    result = authority.verify_live_authority_cosign(
        made,
        public,
        expected_nonce="n1",
        max_age_seconds=max_age,
        now=_T0 + timedelta(seconds=seconds),
    )
    assert result.reason == reason


@pytest.mark.parametrize(
    "max_age, error",
    [
        (True, TypeError),
        (None, TypeError),
        ("5", TypeError),
        (math.inf, ValueError),
        (math.nan, ValueError),
    ],
)
def test_a_cosign_age_limit_that_is_not_a_finite_number_is_a_caller_error(cosign, max_age, error):
    made, public = cosign
    with pytest.raises(error):
        authority.verify_live_authority_cosign(
            made, public, expected_nonce="n1", max_age_seconds=max_age, now=_T0
        )


@pytest.mark.parametrize("nonce", [math.nan, "\ud800"], ids=["nan", "surrogate"])
def test_a_cosign_nonce_with_no_json_form_matches_no_other(cosign, nonce):
    made, public = cosign
    result = authority.verify_live_authority_cosign(made, public, expected_nonce=nonce, now=_T0)
    assert result.reason == "cosign_nonce_mismatch"
    result = authority.verify_live_authority_cosign(
        dict(made, nonce=nonce), public, expected_nonce="n1", now=_T0
    )
    assert result.reason == "cosign_nonce_mismatch"


def test_a_cosign_nonce_that_is_not_text_is_judged_by_its_signature(cosign):
    made, public = cosign
    for nonce in (None, 5, ["n1"]):
        result = authority.verify_live_authority_cosign(
            dict(made, nonce=nonce), public, expected_nonce=nonce, now=_T0
        )
        assert result.reason == "cosign_signature_invalid", nonce


# --- base58 size ------------------------------------------------------------------------


def test_base58_encoding_is_capped_above_any_key_or_signature():
    assert multikey._b58encode(bytes(range(256)) * 32)  # 8,192 bytes
    with pytest.raises(ValueError, match="base58 input too long: 8193 bytes > 8192"):
        multikey._b58encode(bytes(8193))


def test_the_round_trip_of_json_text_is_unchanged():
    # json_text still writes what it always wrote.
    from vouch import _corecall

    assert _corecall.json_text({"b": [1, 2.5, None], "a": "x"}) == json.dumps(
        {"b": [1, 2.5, None], "a": "x"}, separators=(",", ":")
    )


# --- a receipt is found only where the reference finds it ------------------------


def _proxied(credential, mutate):
    import types

    changed = copy.deepcopy(credential)
    mutate(changed["credentialSubject"]["justification"]["escrowReceipt"])
    changed["credentialSubject"] = types.MappingProxyType(changed["credentialSubject"])
    return changed


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: None,
        lambda r: r.__setitem__("\ud800", 1),
        lambda r: r["credentialSubject"].__setitem__("\ud800x", "y"),
        lambda r: r.__setitem__("extra", float("nan")),
    ],
    ids=["as-signed", "surrogate-key", "subject-surrogate-key", "nan-member"],
)
def test_a_subject_that_is_not_a_dict_carries_no_seal(reasoned, mutate):
    credential, _, escrow_keys = reasoned
    changed = _proxied(credential, mutate)
    for consumed in (None, set()):
        assert (
            intent.verify_intent_freshness(
                changed,
                intent.TIER_HIGH,
                "2026-08-02T10:00:00Z",
                now=_NOW,
                consumed_receipts=consumed,
                **escrow_keys,
            )
            == f"intent_seal_missing:tier={intent.TIER_HIGH}"
        )


def test_a_receipt_not_found_in_the_credential_as_given_is_never_verified(reasoned):
    import types

    credential, _, _ = reasoned
    changed = copy.deepcopy(credential)
    changed["credentialSubject"]["intent"]["limit"] = float("nan")
    subject = changed["credentialSubject"]
    subject["justification"] = types.MappingProxyType(subject["justification"])
    request = intent._readable_request({"fn": "recheckIntentFreshness", "credential": changed})
    assert request["receiptUnreadable"] is True


# --- a DID document the core cannot read requires the post-quantum proofs -------


@pytest.mark.parametrize(
    "change",
    [
        lambda d: (
            d["verificationMethod"][0].__setitem__("id", d["id"] + "#key-2\ud800"),
            d.__setitem__("assertionMethod", [d["id"] + "#key-2\ud800"]),
        ),
        lambda d: d["verificationMethod"][0].__setitem__("label", "\ud800"),
        lambda d: d.__setitem__("x", float("nan")),
        lambda d: d["assertionMethod"].append("\ud800"),
    ],
    ids=["method-id", "method-member", "document-nan", "assertion-entry"],
)
def test_an_unreadable_document_requires_the_post_quantum_proofs(change):
    did = "did:web:example.com"
    document = {
        "id": did,
        "verificationMethod": [
            {
                "id": did + "#key-2",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey.encode_mldsa_public(b"\x07" * 1312),
            }
        ],
        "assertionMethod": [did + "#key-2"],
    }
    assert DIDDocument.from_json(document).publishes_mldsa_assertion_key(did) is True
    change(document)
    parsed = DIDDocument.from_json(document)
    assert parsed.publishes_mldsa_assertion_key(did) is True
    assert parsed.publishes_slhdsa128_assertion_key(did) is True
