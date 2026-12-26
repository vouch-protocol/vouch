"""Python against the shared flat delegation-chain vectors
(test-vectors/delegation-chain/flat.json), the contract the other languages
port against."""

from __future__ import annotations

import asyncio
import importlib.util
import json
from datetime import datetime
from pathlib import Path

import pytest

from vouch import grant_digest
from vouch._help import code_for
from vouch.delegation.attenuation import encoded_size
from vouch.identity.fleet import verify_delegated_chain
from vouch.delegation.grants import presented_chain_problem
from vouch.verifier import Verifier, verify_delegation_chain

ROOT = Path(__file__).resolve().parent.parent
FOLDER = ROOT / "test-vectors" / "delegation-chain"
FLAT = json.loads((FOLDER / "flat.json").read_text(encoding="utf-8"))


def _gen():
    spec = importlib.util.spec_from_file_location(
        "gen_delegation_chain_vectors", ROOT / "scripts" / "gen_delegation_chain_vectors.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = _gen()


def _at(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def _ids(section):
    return [c["name"] for c in FLAT[section]]


def test_flat_file_matches_generator():
    assert GEN.render_flat() == (FOLDER / "flat.json").read_text(encoding="utf-8")


def test_size_guard_file_matches_generator():
    assert GEN.render_size_guard() == (FOLDER / "size-guard.json").read_text(encoding="utf-8")


def test_layout():
    assert set(FLAT) == {
        "description",
        "spec",
        "version",
        "generator",
        "digests",
        "cases",
        "generated",
        "fleet",
    }
    # Long chains are described generatively; the concrete cases stay small.
    assert len((FOLDER / "flat.json").read_bytes()) < 450 * 1024


@pytest.mark.parametrize("case", FLAT["digests"], ids=_ids("digests"))
def test_digest(case):
    assert grant_digest(case["grant"]) == case["digest"]


@pytest.mark.parametrize("case", FLAT["cases"], ids=_ids("cases"))
def test_chain_verdict(case):
    got = verify_delegation_chain(
        case["credential"], now=_at(case["now"]), trusted_roots=case["trustedRoots"]
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", FLAT["cases"], ids=_ids("cases"))
def test_full_verifiers_agree(case):
    cred = case["credential"]
    leaf_key = cred["issuer"].split("did:key:", 1)[1]
    roots = case["trustedRoots"]
    subject = cred.get("credentialSubject") or {}
    # A sub-grant names its parent by digest and carries no chain: with roots
    # named, from a non-root, the full verifiers refuse it for having no
    # chain (the grant chain is checked apart). With its issuer trusted it
    # verifies on its own.
    if (
        case["expected"] is None
        and isinstance(subject.get("parentGrantDigest"), str)
        and not subject.get("delegationChain")
        and cred["issuer"] not in (roots or [])
    ):
        refused = Verifier.verify(
            cred, public_key=leaf_key, now=_at(case["now"]), trusted_roots=roots, replay_store=False
        )
        assert refused.reason == "delegation_chain_required"
        roots = [cred["issuer"]]
    outcome = Verifier.verify(
        cred,
        public_key=leaf_key,
        now=_at(case["now"]),
        trusted_roots=roots,
        replay_store=False,
    )
    assert outcome.valid is (case["expected"] is None), outcome.reason

    async def run():
        return await Verifier.averify(
            cred,
            public_key=leaf_key,
            now=_at(case["now"]),
            trusted_roots=roots,
            allow_did_resolution=False,
            replay_store=False,
        )

    async_outcome = asyncio.run(run())
    assert async_outcome.valid is outcome.valid
    assert async_outcome.code == outcome.code == code_for(case["expected"])
    if case["expected"] in ("delegation_parent_mismatch", "malformed_delegation"):
        assert outcome.reason == async_outcome.reason == case["expected"]


@pytest.mark.parametrize(
    "n", [int(c["name"].split("_")[1]) for c in FLAT["cases"] if c["name"].startswith("flat_")]
)
def test_concrete_flat_cases_are_the_generator_construction(n):
    case = next(c for c in FLAT["cases"] if c["name"] in (f"flat_{n}_link", f"flat_{n}_links"))
    assert GEN._generated("flat", n) == case["credential"]


@pytest.mark.parametrize("case", FLAT["generated"], ids=_ids("generated"))
def test_generated(case):
    leaf = GEN._generated(case["form"], case["links"])
    links = leaf["credentialSubject"]["delegationChain"]
    assert len(links) == case["links"]
    assert encoded_size(links) == case["expectedChainBytes"]
    assert grant_digest(leaf) == case["expectedCredentialDigest"]
    got = verify_delegation_chain(leaf, now=_at(case["now"]), trusted_roots=case["trustedRoots"])
    assert got == case["expected"]


@pytest.mark.parametrize("case", FLAT["fleet"], ids=_ids("fleet"))
def test_fleet(case):
    creds = case["credentials"]
    expected = None if case["expected"] is None else (case["index"], case["expected"])
    assert presented_chain_problem(creds) == expected
    result = verify_delegated_chain(creds, trusted_roots=case["trustedRoots"], replay_store=False)
    assert result.ok is (expected is None), result.reason
    if expected is not None:
        assert result.reason == f"credential {case['index']}: {case['expected']}"
    assert result.code == code_for(case["expected"])
