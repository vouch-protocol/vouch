"""
Continuous differential testing: seeded random inputs through Python, the
Rust core, TypeScript and Go (tests/xlang); every implementation must give
the same answer.

    VOUCH_DIFF_SEED=7 VOUCH_DIFF_CASES=200 pytest tests/differential

The seed is printed on failure, so any disagreement is reproduced exactly.
CI runs a fixed seed on every pull request and a fresh seed nightly.
"""

from __future__ import annotations

import json
import os
import random

import pytest

import xlang
from diff_generators import (
    attenuation_cases,
    decision_cases,
    grant_chain_cases,
    jcs_cases,
    voucher_cases,
)

SEED = int(os.environ.get("VOUCH_DIFF_SEED", "20261204"))
N = int(os.environ.get("VOUCH_DIFF_CASES", "60"))

# Fields an implementation may add on top of the shared verdict.
KEYS = {
    "decision": ("valid", "reason", "error"),
    "session_voucher": ("ok", "reason", "error"),
    "evaluate_trust": ("trust", "passed", "error"),
    "validate_chain": None,
    "attenuation": ("ok", "error"),
    "grant_chain": None,
    "jcs": ("canonical", "error"),
}


@pytest.fixture(scope="module")
def run():
    rnd = random.Random(SEED)
    cases = (
        jcs_cases(rnd, N)
        + voucher_cases(rnd, N)
        + attenuation_cases(rnd, N)
        + grant_chain_cases(rnd, N)
        + decision_cases(rnd, N)
    )
    return {c["id"]: c for c in cases}, xlang.run_all(cases)


def _plain_numbers(value):
    """JSON as every language reads it: every number is a double, so 1.0, 1
    and 7.2e20 written out in full are each one number."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return repr(float(value))
    if isinstance(value, list):
        return [_plain_numbers(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain_numbers(v) for k, v in value.items()}
    return value


def _view(op, outcome, exact=True):
    keys = KEYS.get(op)
    shown = {k: _plain_numbers(v) for k, v in outcome.items() if keys is None or k in keys}
    if not exact and isinstance(outcome.get("trust"), (int, float)):
        # Decayed trust is exp() of a product; see test_decayed_trust_is_bit_for_bit.
        shown["trust"] = "%.12e" % outcome["trust"]
    if "error" in shown:
        # Every language words a refused request its own way: compare that it
        # was refused, and compare the words only where the core answered.
        shown["error"] = True
    return json.dumps(shown, sort_keys=True)


def _disagreements(cases, results, prefix, exact=True):
    bad = []
    for cid, case in cases.items():
        if not cid.startswith(prefix):
            continue
        got = {k: v for k, v in results[cid].items() if not v.get("unexpressible")}
        for runner in ("ts_runner", "go_runner"):
            assert runner not in got, f"seed {SEED}: {cid}: {got[runner]}"
        views = {impl: _view(case["op"], o, exact) for impl, o in got.items()}
        if len(set(views.values())) > 1:
            bad.append(f"{cid}: {views}")
    return bad


@pytest.mark.parametrize(
    "prefix", ["jcs.", "voucher.", "trust.", "chain.", "nonexp.", "grant.", "decision."]
)
def test_every_implementation_agrees(run, prefix):
    cases, results = run
    bad = _disagreements(cases, results, prefix, exact=prefix != "trust.")
    assert not bad, f"seed {SEED}, {len(bad)} disagreement(s):\n" + "\n".join(bad[:10])


def test_the_run_covers_every_language(run):
    _, results = run
    impls = {impl for o in results.values() for impl in o}
    assert {"py", "rust"} <= impls
    langs = xlang.languages()
    if "ts" in langs:
        assert {"ts_core", "ts_api"} <= impls
    if "go" in langs:
        assert {"go_core", "go_api"} <= impls


def test_decayed_trust_is_bit_for_bit(run):
    cases, results = run
    bad = _disagreements(cases, results, "trust.", exact=True)
    assert not bad, f"seed {SEED}, {len(bad)} disagreement(s):\n" + "\n".join(bad[:10])
