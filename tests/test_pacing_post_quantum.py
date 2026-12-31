"""Pacing records with one signature and with two, and how each is checked.

These run with the real defaults. The shared vectors for all the rules are in
test-vectors/pacing/post_quantum.json.
"""

import copy
import inspect
import logging

import pytest

import vouch.profiles.pacing as pacing
from vouch import Signer, generate_identity
from vouch.accountability import transparency
from vouch.profiles.pacing import _common, custody, ordering, oversight, redline
from vouch.profiles.pacing._common import (
    PacingError,
    attach_proof,
    base_credential,
    verify_credential,
)

pytestmark = pytest.mark.post_quantum_default

ONE = "post_quantum_required"
NO_KEY = "mldsa_key_missing"
ARTIFACT = "u" + "A" * 43


def _party(name):
    pair = generate_identity(f"{name}.example.com")
    signer = Signer.from_keypair(pair)
    return signer, pair.public_key_jwk, {pair.did: signer.public_key_mldsa_multikey()}


@pytest.fixture
def lab():
    return _party("lab")


@pytest.fixture(autouse=True)
def _nothing_noted(monkeypatch):
    """No earlier test has used up a line of the log."""
    monkeypatch.setattr(_common, "_NOTED", type(_common._NOTED)())


def _policy(signer, **options):
    line = redline.Threshold("cyber", "score", redline.OP_AT_LEAST, 0.5, "halt")
    commitment = redline.commit_policy([line])
    policy = redline.publish_policy(signer, commitment, **options)
    return redline.open_threshold(commitment, "cyber"), policy


def _authorization(signer, reviewer, keys, mldsa):
    receipt = oversight.oversight_receipt(
        reviewer,
        work_class="human-review",
        measure=8,
        period="2026-12",
        artifact_digests=[ARTIFACT],
        nonce="n-1",
        post_quantum=True,
    )
    book = oversight.NonceLedger()
    found = oversight.accumulate(
        [receipt],
        step_artifacts=[ARTIFACT],
        period="2026-12",
        public_keys=keys,
        ledger=book,
        mldsa_keys=mldsa,
    )
    return oversight.authorize_step(
        signer,
        step_id="step-1",
        compute_measure=32,
        accumulation=found,
        ratio=0.25,
        ledger=book,
        post_quantum=True,
    )


@pytest.fixture
def allowed(lab):
    signer, key, mldsa = lab
    reviewer, reviewer_key, reviewer_mldsa = _party("alice")
    keys = {reviewer.get_did(): reviewer_key}
    return _authorization(signer, reviewer, keys, reviewer_mldsa), key, mldsa


def test_a_record_has_one_proof_unless_asked_for_two(lab):
    _, policy = _policy(lab[0])
    assert policy["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    _, policy = _policy(lab[0], post_quantum=True)
    suites = [proof["cryptosuite"] for proof in policy["proof"]]
    assert suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


def test_both_proofs_are_checked(lab):
    signer, key, mldsa = lab
    opened, policy = _policy(signer, post_quantum=True)
    assert redline.verify_open(opened, policy, key, mldsa_keys=mldsa) == []

    ed25519, ml_dsa = policy["proof"]
    alone = {**policy, "proof": ed25519}
    assert redline.verify_open(opened, alone, key, mldsa_keys=mldsa) == [ONE]
    other = {**policy, "proof": [ed25519]}
    assert redline.verify_open(opened, other, key, mldsa_keys=mldsa) != []
    second = {**policy, "proof": ml_dsa}
    assert redline.verify_open(opened, second, key, mldsa_keys=mldsa) != []

    for index in (0, 1):
        bent = copy.deepcopy(policy)
        text = bent["proof"][index]["proofValue"]
        bent["proof"][index]["proofValue"] = text[:9] + ("B" if text[9] != "B" else "C") + text[10:]
        assert redline.verify_open(opened, bent, key, mldsa_keys=mldsa) == ["invalid_proof"]

    stranger = {signer.get_did(): next(iter(_party("else")[2].values()))}
    assert redline.verify_open(opened, policy, key, mldsa_keys=stranger) == ["invalid_proof"]


def test_two_proofs_need_the_ml_dsa_key(lab, caplog):
    signer, key, mldsa = lab
    opened, policy = _policy(signer, post_quantum=True)
    with caplog.at_level(logging.WARNING, logger=_common.__name__):
        assert redline.verify_open(opened, policy, key) == [NO_KEY]
        assert redline.verify_open(opened, policy, key) == [NO_KEY]
    line = _common.NOTE_MLDSA_KEY_MISSING.format(did=signer.get_did())
    assert caplog.messages == [line, line]
    assert signer.get_did() in line and "ML-DSA key" in line

    said = redline.verify_open(opened, policy, key, require_post_quantum=True)
    assert said == [NO_KEY]
    assert redline.verify_open(opened, policy, key, require_post_quantum=False) == []
    someone_else = _party("else")[2]
    assert redline.verify_open(opened, policy, key, mldsa_keys=someone_else) == [NO_KEY]


def test_one_proof_is_checked_when_no_ml_dsa_key_is_given(lab, caplog):
    signer, key, mldsa = lab
    opened, policy = _policy(signer)
    check = redline.verify_open
    with caplog.at_level(logging.WARNING, logger=_common.__name__):
        assert check(opened, policy, key, require_post_quantum=False) == []
        assert caplog.messages == []
        assert check(opened, policy, key) == []
        assert check(opened, policy, key) == []
    assert caplog.messages == [_common.NOTE_ONE_SIGNATURE.format(did=signer.get_did())]

    assert check(opened, policy, key, mldsa_keys=mldsa) == [ONE]
    assert check(opened, policy, key, mldsa_keys=mldsa, require_post_quantum=False) == [ONE]
    assert check(opened, policy, key, require_post_quantum=True) == [ONE]
    assert check(opened, policy, key, mldsa_keys=_party("else")[2]) == [NO_KEY]


def test_the_log_remembers_a_limited_number_of_signers(monkeypatch, caplog):
    monkeypatch.setattr(_common, "_NOTED_LIMIT", 2)
    with caplog.at_level(logging.WARNING, logger=_common.__name__):
        for name in ("a", "b", "a", "c", "a"):
            _common._note_one_signature(f"did:web:{name}.example")
        _common._note_one_signature("did:web:bad\nname")
    said = [message.split(" from ")[1].split(" was ")[0] for message in caplog.messages]
    assert said[:4] == [f"did:web:{name}.example" for name in ("a", "b", "c", "a")]
    assert "not shown" in said[4]
    assert len(_common._NOTED) == 2


def test_a_signer_without_an_ml_dsa_key_signs_once(lab):
    pair = generate_identity("old.example.com")
    signer = Signer(private_key=pair.private_key_jwk, did=pair.did)
    with pytest.raises(Exception, match="post-quantum"):
        _policy(signer, post_quantum=True)
    _policy(signer)


def test_a_mandate_with_two_proofs_says_which_key_it_needs(lab):
    signer, key, mldsa = lab
    mandate = custody.compute_mandate(
        signer, operator_did="did:web:op.example", period="2026-12", envelope=5, post_quantum=True
    )
    with pytest.raises(PacingError, match="mldsa_key_missing .give the ML-DSA key"):
        custody.AdmissionController(mandate, key, "did:web:p.example")
    custody.AdmissionController(mandate, key, "did:web:p.example", mldsa_keys=mldsa)


def test_the_helpers_of_5_0_0_take_the_same_arguments(lab):
    signer, key, _ = lab
    record = base_credential(signer, "VouchExampleCredential", {"id": "a"})
    assert record["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    assert verify_credential(record, key, "VouchExampleCredential") is True
    assert verify_credential({**record, "id": "b"}, key, "VouchExampleCredential") is False
    assert verify_credential(record, key, "VouchOtherCredential") is False
    both = attach_proof(
        {k: v for k, v in record.items() if k != "proof"}, signer, post_quantum=True
    )
    assert verify_credential(both, key, "VouchExampleCredential") is False


def _head(signer, log, both):
    head = transparency.sign_tree_head(signer, log, log_id="log-1")
    if both:
        bare = {k: v for k, v in head.items() if k != "proof"}
        head = attach_proof(bare, signer, post_quantum=True)
    return head


@pytest.mark.parametrize(
    "both, given, required, taken",
    [
        (True, True, None, True),
        (True, True, True, True),
        (True, False, None, False),
        (True, False, False, True),
        (False, True, None, False),
        (False, True, False, False),
        (False, False, None, True),
        (False, False, True, False),
    ],
)
def test_the_heads_of_a_trusted_log(lab, both, given, required, taken):
    signer, key, mldsa = lab
    entry = {"id": "a"}
    log = transparency.TransparencyLog([ordering._leaf(entry)])
    head = _head(signer, log, both)
    trusted = ordering.TrustedLog(
        public_key=key,
        log_id="log-1",
        head=head,
        mldsa_public_key=mldsa[signer.get_did()] if given else None,
        require_post_quantum=required,
    )
    evidence = ordering.log_evidence(log, 0, head)
    assert (trusted.head_failure() is None) is taken
    assert bool(ordering.proven_positions(entry, evidence, trusted)) is taken


def test_a_trusted_log_needs_its_own_ml_dsa_key(lab):
    signer, key, _ = lab
    log = transparency.TransparencyLog([ordering._leaf({"id": "a"})])
    other = next(iter(_party("else")[2].values()))
    trusted = ordering.TrustedLog(key, "log-1", _head(signer, log, True), other)
    assert trusted.head_failure() == ordering.REASON_TRUSTED_HEAD_MISSING
    for bad in ({"mldsa_public_key": "uAAAA"}, {"require_post_quantum": "no"}):
        with pytest.raises(PacingError):
            ordering.TrustedLog(key, "log-1", None, **bad)


def test_an_authorization_is_for_one_step(allowed):
    record, key, mldsa = allowed
    check = oversight.verify_authorization
    assert check(record, key, mldsa_keys=mldsa) == []
    assert check(record, key, mldsa_keys=mldsa, expected_step="step-1") == []
    assert check(record, key, mldsa_keys=mldsa, expected_step="step-2") == ["wrong_step"]


@pytest.mark.parametrize("figure", ["computeMeasure", "oversightMeasure", "requiredRatio"])
def test_an_authorization_states_every_figure(lab, allowed, figure):
    signer, key, mldsa = lab
    record = copy.deepcopy({k: v for k, v in allowed[0].items() if k != "proof"})
    del record["credentialSubject"][figure]
    signed = attach_proof(record, signer, post_quantum=True)
    assert oversight.verify_authorization(signed, key, mldsa_keys=mldsa) == [
        "oversight_ratio_not_met"
    ]


def test_an_authorization_meets_its_own_floors(lab, allowed):
    signer, key, mldsa = lab
    record = copy.deepcopy({k: v for k, v in allowed[0].items() if k != "proof"})
    record["credentialSubject"]["classFloors"] = {"adversarial-evaluation": 1}
    signed = attach_proof(record, signer, post_quantum=True)
    said = oversight.verify_authorization(signed, key, mldsa_keys=mldsa)
    assert said == ["class_floor_not_met"]


def test_every_function_has_the_defaults_of_5_0_0():
    checked = 0
    for name in pacing.__all__:
        found = getattr(pacing, name)
        if not callable(found):
            continue
        try:
            options = inspect.signature(found).parameters
        except (TypeError, ValueError):
            continue
        if "mldsa_keys" in options:
            assert options["mldsa_keys"].default is None, name
            assert options["require_post_quantum"].default is None, name
            checked += 1
        if "post_quantum" in options:
            assert options["post_quantum"].default is False, name
    assert checked >= 20
