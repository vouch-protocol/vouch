"""Job passes and session proofs: a call under a card counted at a vitals
service needs that card's job pass and a proof by the session key it names.

The rules are the core's; these tests play the shared vectors through the
core call, the Python freshness step, the job rule wrappers and the guard.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

from vouch import Guard
from vouch._corecall import call
from vouch.guard import SESSION_PROOF_HEADER, SESSION_PROOF_META_KEY, Call
from vouch.guard._freshness import _session_refusal
from vouch.job import MemoryJobStore
from vouch.job._rules import (
    pass_context,
    rule,
    session_key,
    session_proof,
    session_proof_problem,
)
from vouch.policy import Rules

VECTORS = Path(__file__).resolve().parent.parent / "test-vectors" / "job"
PASS = json.loads((VECTORS / "job-pass.json").read_text(encoding="utf-8"))
PROOF = json.loads((VECTORS / "session-proof.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 28, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))


def _reasons() -> Dict[str, str]:
    return {r["code"]: r["reason"] for r in rule("job.reasons")["reasons"]}


def _case(what: str) -> Dict[str, Any]:
    return next(c for c in PASS["cases"] if c["what"] == what)


@pytest.mark.parametrize("case", PASS["cases"], ids=lambda c: c["what"])
def test_the_core_gives_each_vector_its_code(case: Dict[str, Any]) -> None:
    answer = call("guard_session_refusal", case["request"])
    found = answer["refusal"]
    assert (None if found is None else found["code"]) == case["code"]


@pytest.mark.parametrize("case", PASS["cases"], ids=lambda c: c["what"])
def test_the_python_freshness_step_passes_the_job_on(case: Dict[str, Any]) -> None:
    request = case["request"]

    class Tier:
        require_session = request["requireSession"]
        trust_threshold = request["trustThreshold"]

    refusal = _session_refusal(
        tier=Tier(),
        live_pass=request["livePass"],
        issuer=request["issuer"],
        issuer_key=None,
        vitals_keys=request.get("vitals") or {},
        require_post_quantum=request.get("requirePostQuantum", True),
        quorum=request["quorum"],
        revoked_list=None,
        now=NOW,
        clock_skew=120,
        job=request["job"],
        session_proof=request["sessionProof"],
        call_credential=request["call"],
    )
    if case["code"] is None:
        assert refusal is None
    else:
        assert refusal is not None and refusal[0] == _reasons()[case["code"]]


def _mldsa_pair() -> Tuple[bytes, bytes]:
    return base64.b64decode(PROOF["mldsaPublicKey"]), base64.b64decode(PROOF["mldsaSecretKey"])


def test_the_session_proof_is_made_byte_for_byte() -> None:
    seed = bytes.fromhex(PROOF["sessionSeed"])
    one = session_proof(PROOF["call"], seed, PROOF["created"], post_quantum=False)
    assert one == PROOF["oneSignature"]
    both = session_proof(
        PROOF["call"], seed, PROOF["created"], mldsa_keypair=_mldsa_pair(), post_quantum=True
    )
    # The Ed25519 proof is always the same; an ML-DSA one differs each time.
    assert both[0] == PROOF["sessionProof"][0]
    assert both[1]["verificationMethod"] == PROOF["sessionProof"][1]["verificationMethod"]
    assert session_key(seed) == PROOF["sessionKey"]
    with pytest.raises(ValueError):
        session_proof(PROOF["call"], seed[:31], PROOF["created"], post_quantum=False)


@pytest.mark.post_quantum_default
def test_a_session_proof_needs_its_ml_dsa_key() -> None:
    seed = bytes.fromhex(PROOF["sessionSeed"])
    with pytest.raises(ValueError, match="post_quantum=False|postQuantum"):
        session_proof(PROOF["call"], seed, PROOF["created"])


@pytest.mark.parametrize("check", PROOF["checks"], ids=lambda c: c["what"])
def test_each_session_proof_check(check: Dict[str, Any]) -> None:
    problem = session_proof_problem(
        check["sessionProof"],
        check["call"],
        PROOF["sessionKey"],
        check["now"],
        session_mldsa_key=check.get("sessionMldsaKey", PROOF["sessionMldsaKey"]),
        require_post_quantum=check.get("requirePostQuantum", True),
    )
    assert (problem is None) == check["ok"], problem


def test_the_pass_context_names_the_cards_vitals() -> None:
    case = _case("the call has its job pass and a session proof")
    context = pass_context(case["request"]["call"])
    assert context is not None
    assert context["vitals"] == case["request"]["job"]["vitals"]
    assert context["cardDigest"] == case["request"]["job"]["cardDigest"]


def test_the_meta_key_and_the_header() -> None:
    assert SESSION_PROOF_META_KEY == "com.vouch-protocol/session-proof"
    assert SESSION_PROOF_HEADER == "Vouch-Session-Proof"


def _guard_check(request: Dict[str, Any], **changes: Any) -> Any:
    credential = request["call"]
    owner = credential["credentialSubject"]["delegationChain"][0]["parentCredential"]["issuer"]
    owner = owner if isinstance(owner, str) else owner["id"]
    rules = Rules(target="acme-dev", roots=[owner]).allow("run_tests", resource="job:*/*")
    guard = Guard(rules, job_store=MemoryJobStore(), clock=lambda: NOW)
    values = {"live_pass": request["livePass"], "session_proof": request["sessionProof"]}
    values.update(changes)
    return guard.check(
        credential,
        Call(
            action="run_tests",
            resource=credential["credentialSubject"]["intent"]["resource"],
            arguments={},
            **values,
        ),
    )


def test_the_guard_wants_the_job_pass_and_the_session_proof() -> None:
    request = _case("the call has its job pass and a session proof")["request"]
    # With both, the session step passes, and the job step goes on to the
    # counter: here a memory store, not the card's vitals.
    assert _guard_check(request).code == "job_wrong_store"
    assert _guard_check(request, session_proof=None).code == "job_session_proof_missing"
    assert _guard_check(request, live_pass=None).code == "job_pass_missing"
    other = _case("a pass from another vitals service")["request"]["livePass"]
    assert _guard_check(request, live_pass=other).code == "job_pass_wrong_vitals"
    thief = _case("a session proof by another key")["request"]["sessionProof"]
    assert _guard_check(request, session_proof=thief).code == "job_session_proof_invalid"
