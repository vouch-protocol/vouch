"""Python against the shared delegation-chain vectors (the interop contract)."""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime
from pathlib import Path

import pytest

from vouch._help import code_for
from vouch.verifier import Verifier, verify_delegation_chain

ROOT = Path(__file__).resolve().parent.parent
VECTOR = ROOT / "test-vectors" / "delegation-chain" / "vector.json"
CASES = json.loads(VECTOR.read_text(encoding="utf-8"))["cases"]


def _at(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def test_vector_file_matches_generator():
    spec = importlib.util.spec_from_file_location(
        "gen_delegation_chain_vectors", ROOT / "scripts" / "gen_delegation_chain_vectors.py"
    )
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert gen.render() == VECTOR.read_text(encoding="utf-8")


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_chain_verdict(case):
    got = verify_delegation_chain(
        case["credential"], now=_at(case["now"]), trusted_roots=case["trustedRoots"]
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_full_verify_agrees(case):
    cred = case["credential"]
    issuer = cred["issuer"]
    leaf_key = issuer.split("did:key:", 1)[1]
    # The vector credentials last 24 hours, past the 12-hour replay window:
    # this checks chain logic, so replay protection is off.
    outcome = Verifier.verify(
        cred,
        public_key=leaf_key,
        now=_at(case["now"]),
        trusted_roots=case["trustedRoots"],
        replay_store=False,
    )
    assert outcome.valid is (case["expected"] is None)
    # In two cases the credential's own fields are refused before its chain is.
    own_fault = {
        "expired_grant": "the credential expired",
        "null_action_on_leaf": "intent.action is missing",
    }.get(case["name"])
    assert own_fault in (None, outcome.reason)
    assert outcome.code == code_for(own_fault or case["expected"])


PQ_VECTOR = ROOT / "test-vectors" / "delegation-chain" / "grant-proofs-pq.json"
PQ_CASES = json.loads(PQ_VECTOR.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", PQ_CASES, ids=[c["name"] for c in PQ_CASES])
def test_post_quantum_grant_verdict(case):
    pytest.importorskip("pqcrypto")
    got = verify_delegation_chain(
        case["credential"],
        now=_at(case["now"]),
        trusted_roots=case["trustedRoots"],
        mldsa44_key_resolver=case["mldsa44Keys"].get,
        require_post_quantum=case["requirePostQuantum"],
    )
    assert got == case["expected"]
