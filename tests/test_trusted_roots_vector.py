"""Python against the shared trusted-roots vector (root shorthand and matching)."""

import importlib.util
import json
from pathlib import Path

import pytest

from vouch.trusted_roots import TrustedRootError, normalize_root
from vouch.verifier import _normalize_trusted_roots

ROOT = Path(__file__).resolve().parent.parent
VECTOR = ROOT / "test-vectors" / "trusted-roots" / "vector.json"
DATA = json.loads(VECTOR.read_text(encoding="utf-8"))


@pytest.mark.parametrize("entry", DATA["roots"], ids=[repr(r["input"]) for r in DATA["roots"]])
def test_root_spelling(entry):
    if entry["normalized"] is None:
        with pytest.raises(TrustedRootError):
            normalize_root(entry["input"])
    else:
        assert normalize_root(entry["input"]) == entry["normalized"]


def test_trusted_pairs_match_the_matrix():
    pairs = set()
    for i, entry in enumerate(DATA["roots"]):
        try:
            _, dids = _normalize_trusted_roots([entry["input"]])
        except (TrustedRootError, ValueError, TypeError):
            continue
        for j, issuer in enumerate(DATA["issuers"]):
            if issuer in dids:
                pairs.add((i, j))
    assert pairs == {tuple(p) for p in DATA["trusted"]}


def test_vector_file_matches_generator():
    spec = importlib.util.spec_from_file_location(
        "gen_trusted_roots", ROOT / "test-vectors" / "trusted-roots" / "generate.py"
    )
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert gen.render() == VECTOR.read_text(encoding="utf-8")
