"""A signed record is accepted only when its signature was checked.

A log's tree head and an outcome commitment name the party that signed them.
With no key, a did:key party is checked with the key in its DID. For any other
party nothing can check the signature, so the answer is a refusal that says to
pass the key (``log_public_key_required``, ``committer_public_key_required``),
never a yes. ``test-vectors/record-keys`` pins the same answers for every
language that checks these records.
"""

import copy
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vouch import Signer, generate_identity
from vouch.accountability import history
from vouch.accountability import outcomes as oc
from vouch.accountability import transparency as tl
from vouch.crypto import data_integrity

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "test-vectors" / "record-keys"
VECTOR = json.loads((FOLDER / "vector.json").read_text(encoding="utf-8"))
AT = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
TERMS = {"method": "market", "resolutionCriteria": "price at expiry"}
YES = (None, [])


def identity(domain=None):
    keys = generate_identity(domain=domain) if domain else generate_identity()
    return keys, Signer(private_key=keys.private_key_jwk, did=keys.did)


def key_of(name):
    return None if name is None else VECTOR["keys"][name]["multikey"]


# ---------------------------------------------------------------------------
# The shared vector
# ---------------------------------------------------------------------------


def test_the_vector_is_what_the_generator_writes():
    done = subprocess.run(
        [sys.executable, str(FOLDER / "generate.py"), "--check"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("case", VECTOR["inclusion"], ids=lambda c: c["name"])
def test_inclusion_cases(case):
    got = tl.check_inclusion(
        case["entry"],
        case["index"],
        case["treeHead"],
        case["proof"],
        log_public_key=key_of(case["key"]),
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", VECTOR["consistency"], ids=lambda c: c["name"])
def test_consistency_cases(case):
    got = tl.check_consistency(
        case["oldTreeHead"],
        case["newTreeHead"],
        case["proof"],
        log_public_key=key_of(case["key"]),
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", VECTOR["attestation"], ids=lambda c: c["name"])
def test_attestation_cases(case):
    ok, subject, reasons = oc.verify_attestation_reasons(
        case["attestation"],
        key_of(case["settlerKey"]),
        commitment=case["commitment"],
        committer_public_key=key_of(case["key"]),
    )
    assert reasons == case["expected"]
    assert ok is (reasons == []) and (subject is not None) is ok


def test_the_vector_never_says_yes_without_a_checked_signature():
    """Read from the file alone, without the library: a party that is not a
    did:key, and no key given, is never a yes."""
    keyed = {name: entry["did"].startswith("did:key:") for name, entry in VECTOR["keys"].items()}
    seen = 0
    for group in ("inclusion", "consistency", "attestation"):
        for case in VECTOR[group]:
            party = case["name"].split("_", 1)[0]
            if case["key"] is None and not keyed[party]:
                seen += 1
                assert case["expected"] not in YES, case["name"]
            if case["name"] == f"{party}_no_key" and keyed[party]:
                assert case["expected"] in YES, case["name"]  # a did:key holds its key
            if case["key"] is not None and case["key"] != party:
                assert case["expected"] not in YES, case["name"]  # a wrong key
            if "changed" in case["name"] or "unsigned" in case["name"]:
                assert case["expected"] not in YES, case["name"]  # tampered
    assert seen >= 10
    reasons = {c["expected"] for g in ("inclusion", "consistency") for c in VECTOR[g]}
    assert tl.REASON_LOG_KEY_REQUIRED in reasons
    assert [oc.REASON_COMMITTER_KEY_REQUIRED] in [c["expected"] for c in VECTOR["attestation"]]


# ---------------------------------------------------------------------------
# Tree heads
# ---------------------------------------------------------------------------


def _log(signer, log_id="log"):
    log = tl.TransparencyLog()
    for i in range(5):
        log.append({"i": i})
        if i == 2:
            old = tl.sign_tree_head(signer, log, log_id=log_id)
    return log, old, tl.sign_tree_head(signer, log, log_id=log_id)


def test_a_did_web_log_with_no_key_is_refused_and_says_to_pass_the_key():
    keys, signer = identity("log.example.com")
    log, old, new = _log(signer)
    proof, steps = log.inclusion_proof(1), log.consistency_proof(3)
    assert tl.check_inclusion({"i": 1}, 1, new, proof) == "log_public_key_required"
    assert tl.check_consistency(old, new, steps) == "log_public_key_required"
    # With the key, the same receipt holds.
    key = keys.public_key_jwk
    assert tl.check_inclusion({"i": 1}, 1, new, proof, log_public_key=key) is None
    assert tl.check_consistency(old, new, steps, log_public_key=key) is None


def test_a_forged_did_web_head_is_never_a_yes():
    """Anybody can sign a head that names a did:web log with their own key.
    With no key it is refused; with the log's key it is invalid."""
    log_keys, _ = identity("log.example.com")
    forger_keys = generate_identity()
    pretender = Signer(private_key=forger_keys.private_key_jwk, did=log_keys.did)
    log, old, new = _log(pretender)
    proof, steps = log.inclusion_proof(1), log.consistency_proof(3)
    assert tl.check_inclusion({"i": 1}, 1, new, proof) == tl.REASON_LOG_KEY_REQUIRED
    assert tl.check_consistency(old, new, steps) == tl.REASON_LOG_KEY_REQUIRED
    real = log_keys.public_key_jwk
    assert tl.check_inclusion({"i": 1}, 1, new, proof, log_public_key=real) == tl.REASON_INVALID_STH
    assert tl.check_consistency(old, new, steps, log_public_key=real) == tl.REASON_INVALID_STH


def test_with_no_key_a_failure_that_needs_no_key_is_named_first():
    _, signer = identity("log.example.com")
    log, old, new = _log(signer)
    proof, steps = log.inclusion_proof(1), log.consistency_proof(3)
    assert tl.check_inclusion({"i": 2}, 1, new, proof) == tl.REASON_INCLUSION_FAILED
    assert tl.check_inclusion({"i": 1}, 1, new, "x") == tl.REASON_INCLUSION_FAILED
    assert tl.check_consistency(new, old, steps) == tl.REASON_TREE_SHRANK
    assert tl.check_consistency(old, new, steps[:-1]) == tl.REASON_CONSISTENCY_FAILED
    other = tl.sign_tree_head(signer, log, log_id="another")
    assert tl.check_consistency(old, other, steps) == tl.REASON_STH_MISMATCH
    for broken in (
        {k: v for k, v in new.items() if k != "proof"},
        dict(new, proof=dict(new["proof"], cryptosuite="other-2022")),
        dict(new, proof=dict(new["proof"], proofValue="z")),
        dict(new, issuer="did:web:big.example"),
        dict(new, proof=dict(new["proof"], created=5)),
        dict(new, proof={k: v for k, v in new["proof"].items() if k != "created"}),
    ):
        assert tl.check_inclusion({"i": 1}, 1, broken, proof) == tl.REASON_INVALID_STH
        assert tl.check_consistency(old, broken, steps) == tl.REASON_INVALID_STH


def test_a_did_key_log_with_no_key_still_works():
    _, signer = identity()
    log, old, new = _log(signer)
    proof, steps = log.inclusion_proof(1), log.consistency_proof(3)
    assert tl.check_inclusion({"i": 1}, 1, new, proof) is None
    assert tl.check_consistency(old, new, steps) is None
    edited = copy.deepcopy(new)
    edited["credentialSubject"]["logId"] = "elsewhere"
    assert tl.check_inclusion({"i": 1}, 1, edited, proof) == tl.REASON_INVALID_STH
    assert tl.check_consistency(edited, edited, []) == tl.REASON_INVALID_STH


def test_a_wrong_key_is_refused_for_both_kinds_of_log():
    stranger = generate_identity().public_key_jwk
    for domain in ("log.example.com", None):
        _, signer = identity(domain)
        log, old, new = _log(signer)
        proof, steps = log.inclusion_proof(1), log.consistency_proof(3)
        got = tl.check_inclusion({"i": 1}, 1, new, proof, log_public_key=stranger)
        assert got == tl.REASON_INVALID_STH
        got = tl.check_consistency(old, new, steps, log_public_key=stranger)
        assert got == tl.REASON_INVALID_STH


def test_history_shows_a_did_web_log_receipt_with_no_key_as_unverifiable(tmp_path):
    keys, signer = identity("log.example.com")
    _, agent = identity()
    log = tl.TransparencyLog()
    entry = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": agent.did,
        "validFrom": "2026-12-01T09:00:00Z",
        "credentialSubject": {"id": agent.did, "intent": {"action": "pay"}},
    }
    entry["proof"] = data_integrity.build_proof(
        entry, agent._raw_priv, agent.verification_method_id()
    )
    log.append(entry)
    head = tl.sign_tree_head(signer, log, log_id="log")
    path = tmp_path / "receipts.jsonl"
    path.write_text(
        json.dumps({"entry": entry, "index": 0, "proof": log.inclusion_proof(0), "sth": head})
        + "\n",
        encoding="utf-8",
    )
    records = history.build_history(agent.did, transparency=[str(path)])
    assert [(r.status, r.reason) for r in records] == [(history.UNVERIFIABLE, "no_log_key")]
    # A receipt whose entry is not in the tree is a failure, key or no key.
    path.write_text(
        json.dumps({"entry": entry, "index": 0, "proof": ["u" + "A" * 43], "sth": head}) + "\n",
        encoding="utf-8",
    )
    records = history.build_history(agent.did, transparency=[str(path)])
    assert [(r.status, r.reason) for r in records] == [(history.FAILED, "inclusion_failed")]


# ---------------------------------------------------------------------------
# Commitments
# ---------------------------------------------------------------------------


def _settled(committer):
    _, settler = identity()
    commitment, secret = oc.commit_outcome(
        committer, claim={"a": 1}, settlement=TERMS, valid_from=AT
    )
    attestation = oc.attest_outcome(
        settler, commitment=commitment, outcome={"result": "up"}, secret=secret
    )
    return commitment, attestation, settler


def _reasons(attestation, settler, commitment, **more):
    return oc.verify_attestation_reasons(
        attestation, settler.get_public_key_multikey(), commitment=commitment, **more
    )[2]


def test_a_did_web_commitment_with_no_key_is_refused_and_says_to_pass_the_key():
    keys, committer = identity("forecaster.example.com")
    commitment, attestation, settler = _settled(committer)
    assert _reasons(attestation, settler, commitment) == ["committer_public_key_required"]
    ok, subject = oc.verify_attestation(
        attestation, settler.get_public_key_multikey(), commitment=commitment
    )
    assert (ok, subject) == (False, None)
    given = {"committer_public_key": keys.public_key_jwk}
    assert _reasons(attestation, settler, commitment, **given) == []


def test_a_forged_did_web_commitment_is_never_a_yes():
    real, _ = identity("forecaster.example.com")
    forger = generate_identity()
    pretender = Signer(private_key=forger.private_key_jwk, did=real.did)
    commitment, attestation, settler = _settled(pretender)
    assert _reasons(attestation, settler, commitment) == ["committer_public_key_required"]
    got = _reasons(attestation, settler, commitment, committer_public_key=real.public_key_jwk)
    assert got == ["commitment_invalid:proof_invalid"]


def test_a_tampered_commitment_is_refused_with_or_without_a_key():
    for domain in ("forecaster.example.com", None):
        keys, committer = identity(domain)
        commitment, attestation, settler = _settled(committer)
        changed = copy.deepcopy(commitment)
        changed["credentialSubject"]["settlement"]["method"] = "coin toss"
        given = {"committer_public_key": keys.public_key_jwk}
        assert _reasons(attestation, settler, changed, **given) == [
            "commitment_invalid:proof_invalid"
        ]
        assert _reasons(attestation, settler, changed) not in YES
        stranger = generate_identity().public_key_jwk
        assert _reasons(attestation, settler, commitment, committer_public_key=stranger) == [
            "commitment_invalid:proof_invalid"
        ]


def test_with_no_key_a_commitment_failure_that_needs_no_key_is_named_first():
    _, committer = identity("forecaster.example.com")
    commitment, attestation, settler = _settled(committer)
    other = copy.deepcopy(commitment)
    other["credentialSubject"]["id"] = "did:web:other.example"
    assert _reasons(attestation, settler, other) == ["subject_mismatch"]
    unsigned = {k: v for k, v in commitment.items() if k != "proof"}
    assert _reasons(attestation, settler, unsigned) == ["commitment_invalid:proof_malformed"]
    not_one = dict(commitment, type=["VerifiableCredential"])
    assert _reasons(attestation, settler, not_one) == ["commitment_invalid:not_a_commitment"]


def test_a_did_key_commitment_with_no_key_still_works():
    _, committer = identity()
    commitment, attestation, settler = _settled(committer)
    assert _reasons(attestation, settler, commitment) == []
    changed = copy.deepcopy(commitment)
    changed["credentialSubject"]["settlement"]["method"] = "coin toss"
    assert _reasons(attestation, settler, changed) == ["commitment_invalid:proof_invalid"]
