"""
Cross-implementation interop tests for JCS canonicalization.

Reads the shared test vectors at test-vectors/jcs/vectors.json and asserts
that the Python implementation produces byte-identical output for each one.
The TypeScript suite has a parallel test (typescript/tests/jcs-interop.test.ts)
that reads the same vectors. Together they verify Python and TypeScript
produce identical canonical bytes, which is required for cross-language
signature verification.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vouch.crypto import jcs


VECTOR_PATH = Path(__file__).resolve().parent.parent / "test-vectors" / "jcs" / "vectors.json"


def _load_vectors():
    with open(VECTOR_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data["vectors"]


@pytest.mark.parametrize("vec", _load_vectors(), ids=lambda v: v["name"])
def test_jcs_interop_vector(vec):
    """Each vector's input MUST canonicalize to the documented output."""
    canonical_bytes = jcs.canonicalize(vec["input"])
    canonical_text = canonical_bytes.decode("utf-8")
    assert canonical_text == vec["canonical"], (
        f"\n  Input:    {json.dumps(vec['input'])}\n"
        f"  Expected: {vec['canonical']}\n"
        f"  Got:      {canonical_text}"
    )


def test_integers_beyond_64_bits_are_written_as_the_nearest_double():
    from vouch.crypto.jcs import canonicalize

    assert canonicalize({"n": 2**64 - 1}) == b'{"n":18446744073709551615}'
    assert canonicalize({"n": -(2**63)}) == b'{"n":-9223372036854775808}'
    assert canonicalize({"n": 2**64 + 1}) == b'{"n":18446744073709552000}'
    assert canonicalize({"n": 10**21 - 1}) == b'{"n":1e+21}'


def test_an_integer_too_large_for_a_double_is_refused():
    import pytest

    from vouch.crypto.jcs import canonicalize

    with pytest.raises(ValueError):
        canonicalize({"n": 10**400})


def test_a_float_subclass_with_its_own_repr_is_written_by_its_value():
    from vouch.crypto.jcs import canonicalize

    class Wrapped(float):
        def __repr__(self) -> str:
            return f"Wrapped({float.__repr__(self)})"

    assert canonicalize({"n": Wrapped(3.0), "m": Wrapped(1e-7)}) == b'{"m":1e-7,"n":3}'
