"""Python against the shared delegation-chain size guard
(test-vectors/delegation-chain/size-guard.json).

An encoded chain larger than 1 MiB is refused before any signature is
checked; there is no fixed depth limit. The wired verifiers (the reason-code
function, Verifier.verify and the AsyncVerifier) answer the same way.
"""

from __future__ import annotations

import asyncio
import copy
import json
from datetime import datetime
from pathlib import Path

import pytest

from vouch.async_verifier import AsyncVerifier
from vouch.verifier import REASON_BUDGET, Verifier, verify_delegation_chain

ROOT = Path(__file__).resolve().parent.parent
GUARD = json.loads((ROOT / "test-vectors" / "delegation-chain" / "size-guard.json").read_text())
BASE = {
    c["name"]: c
    for c in json.loads((ROOT / "test-vectors" / "delegation-chain" / "vector.json").read_text())[
        "cases"
    ]
}


def _at(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def _inflated(case):
    base = BASE[case["baseCase"]]
    credential = copy.deepcopy(base["credential"])
    target = credential
    path = case["inflate"]["path"]
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = case["inflate"]["char"] * case["inflate"]["count"]
    return base, credential


def test_the_guard_is_one_mib():
    assert GUARD["maxChainBytes"] == 1024 * 1024


@pytest.mark.parametrize("case", GUARD["cases"], ids=[c["name"] for c in GUARD["cases"]])
def test_chain_size_guard(case):
    base, credential = _inflated(case)
    got = verify_delegation_chain(
        credential, now=_at(base["now"]), trusted_roots=base["trustedRoots"]
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", GUARD["cases"], ids=[c["name"] for c in GUARD["cases"]])
def test_the_full_verifiers_agree(case):
    base, credential = _inflated(case)
    leaf_key = credential["issuer"].split("did:key:", 1)[1]
    outcome = Verifier.verify(
        credential,
        public_key=leaf_key,
        now=_at(base["now"]),
        trusted_roots=base["trustedRoots"],
        replay_store=False,  # chain logic, not replay
    )
    assert outcome[0] is False
    if case["expected"] == REASON_BUDGET:
        assert outcome.reason == REASON_BUDGET

    async def run():
        verifier = AsyncVerifier(allow_did_resolution=False)
        return await verifier.verify(
            credential,
            public_key=leaf_key,
            now=_at(base["now"]),
            trusted_roots=base["trustedRoots"],
        )

    async_outcome = asyncio.run(run())
    assert async_outcome[0] is False
    if case["expected"] == REASON_BUDGET:
        assert async_outcome.reason == REASON_BUDGET


def test_a_long_chain_is_not_refused_for_its_length():
    case = BASE["long_valid_chain_six_links"]
    assert len(case["credential"]["credentialSubject"]["delegationChain"]) == 6
    assert (
        verify_delegation_chain(
            case["credential"], now=_at(case["now"]), trusted_roots=case["trustedRoots"]
        )
        is None
    )
    # A budget the caller sets still applies.
    assert (
        verify_delegation_chain(
            case["credential"],
            now=_at(case["now"]),
            trusted_roots=case["trustedRoots"],
            max_depth=5,
        )
        == REASON_BUDGET
    )


def test_a_deeply_nested_chain_is_malformed_not_a_crash():
    case = BASE["valid_two_hop"]
    credential = copy.deepcopy(case["credential"])
    deep = {}
    cursor = deep
    for _ in range(3000):
        cursor["x"] = {}
        cursor = cursor["x"]
    credential["credentialSubject"]["delegationChain"][0]["parentCredential"]["deep"] = deep
    got = verify_delegation_chain(
        credential, now=_at(case["now"]), trusted_roots=case["trustedRoots"]
    )
    assert got == "malformed_delegation"
    leaf_key = credential["issuer"].split("did:key:", 1)[1]
    assert Verifier.verify(
        credential, public_key=leaf_key, now=_at(case["now"]), trusted_roots=case["trustedRoots"]
    ) == (False, None)


def test_a_self_loop_of_five_thousand_links_is_refused_cleanly():
    case = BASE["valid_two_hop"]
    credential = copy.deepcopy(case["credential"])
    link = credential["credentialSubject"]["delegationChain"][0]
    credential["credentialSubject"]["delegationChain"] = [link] * 5000
    got = verify_delegation_chain(
        credential, now=_at(case["now"]), trusted_roots=case["trustedRoots"]
    )
    assert got == REASON_BUDGET
