"""
Property tests (Hypothesis) for the parts every other check stands on:

* JCS (RFC 8785): the canonical form reads back as the same value, is the
  same for any key order, does not change when canonicalized again, and is
  the same bytes through the Python API and the Rust core;
* verifying never raises anything but its documented exceptions, whatever
  the credential holds;
* any change to a signed credential is refused;
* the Rust core's PyO3 boundary answers any text with a result or CoreError.

The number of examples comes from the Hypothesis profile:
``VOUCH_HYPOTHESIS_PROFILE=ci`` (default, quick) or ``nightly`` (long).
"""

from __future__ import annotations

import copy
import json
import math
import os
from datetime import datetime, timezone

import pytest

hypothesis = pytest.importorskip("hypothesis")

from hypothesis import HealthCheck, assume, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

settings.register_profile(
    "ci", max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)
settings.register_profile(
    "nightly", max_examples=3000, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)
settings.load_profile(os.environ.get("VOUCH_HYPOTHESIS_PROFILE", "ci"))

SAFE_INT = 2**53 - 1
NOW = datetime(2026, 5, 1, 12, 0, 0, tzinfo=timezone.utc)

json_leaf = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-SAFE_INT, max_value=SAFE_INT),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=24),
)
json_values = st.recursive(
    json_leaf,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(
            st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=8),
            children,
            max_size=5,
        ),
    ),
    max_leaves=25,
)


def _same(a, b) -> bool:
    """JSON equality as RFC 8785 reads numbers (IEEE 754 doubles): 1 and 1.0
    are equal, and so are an integer and the double it reads as."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return float(a) == float(b) or (math.isnan(a) and math.isnan(b))
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    return a == b


# ---------------------------------------------------------------------------
# JCS
# ---------------------------------------------------------------------------


@given(json_values)
def test_jcs_round_trip(value):
    from vouch.crypto import jcs

    canonical = jcs.canonicalize(value)
    assert _same(json.loads(canonical), value)


@given(json_values)
def test_jcs_is_idempotent(value):
    from vouch.crypto import jcs

    canonical = jcs.canonicalize(value)
    assert jcs.canonicalize(json.loads(canonical)) == canonical


@given(
    st.dictionaries(
        st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=6),
        json_values,
        max_size=6,
    ),
    st.randoms(),
)
def test_jcs_ignores_key_order(value, rnd):
    from vouch.crypto import jcs

    items = list(value.items())
    rnd.shuffle(items)
    assert jcs.canonicalize(dict(items)) == jcs.canonicalize(value)


@given(json_values)
def test_jcs_python_and_rust_core_agree(value):
    from vouch import _core
    from vouch.crypto import jcs

    text = json.dumps(value, ensure_ascii=False)
    assert _core.canonicalize(text).encode("utf-8") == jcs.canonicalize(value)


@given(st.floats(allow_nan=False, allow_infinity=False))
def test_jcs_numbers_read_back_exactly(x):
    from vouch.crypto import jcs

    # Read as a double, as RFC 8785 numbers are.
    assert float(json.loads(jcs.canonicalize(x))) == x


# ---------------------------------------------------------------------------
# Verifying: no surprises, and tampering is refused
# ---------------------------------------------------------------------------


def _good_credential():
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from xlang import builders as b

    return b.issue(b.Party(1)), b.NOW


GOOD, GOOD_NOW = None, None


def _good():
    global GOOD, GOOD_NOW
    if GOOD is None:
        GOOD, GOOD_NOW = _good_credential()
    return copy.deepcopy(GOOD)


def _verify(credential):
    from vouch.verifier import Verifier

    return Verifier.verify(
        credential,
        now=NOW,
        allow_did_resolution=False,
        check_status=False,
        replay_store=False,
    )


def _paths(value, prefix=()):
    yield prefix
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _paths(v, prefix + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _paths(v, prefix + (i,))


def _set(value, path, new):
    target = value
    for p in path[:-1]:
        target = target[p]
    target[path[-1]] = new


@given(json_values)
def test_verify_never_raises_on_any_json(value):
    outcome = _verify(value)
    assert outcome.valid is False
    assert isinstance(outcome.reason, str) and outcome.reason


@given(st.data())
def test_verify_never_raises_on_a_mutated_credential(data):
    cred = _good()
    paths = [p for p in _paths(cred) if p]
    path = data.draw(st.sampled_from(paths))
    _set(cred, path, data.draw(json_values))
    outcome = _verify(cred)
    assert isinstance(outcome.valid, bool)
    if not outcome.valid:
        assert isinstance(outcome.reason, str) and outcome.reason


@given(st.data())
def test_any_change_to_a_signed_credential_is_refused(data):
    from vouch.crypto import jcs

    original = _good()
    cred = copy.deepcopy(original)
    paths = [p for p in _paths(cred) if p]
    path = data.draw(st.sampled_from(paths))
    _set(cred, path, data.draw(json_values))
    # A change JCS cannot see (1 for 1.0) is no change at all.
    assume(jcs.canonicalize(cred) != jcs.canonicalize(original))
    outcome = _verify(cred)
    assert outcome.valid is False, (path, cred)


@given(st.text(min_size=1, max_size=12), json_values)
def test_an_added_member_is_refused(key, value):
    cred = _good()
    assume(key not in cred["credentialSubject"])
    cred["credentialSubject"][key] = value
    assert _verify(cred).valid is False


# ---------------------------------------------------------------------------
# The PyO3 boundary
# ---------------------------------------------------------------------------

ENTRIES = [
    "verify_decision",
    "verify_inputs_needed",
    "replay_identity",
    "check_structure_only",
    "grant_chain_rules",
    "attenuation_rules",
    "lineage_rules",
    "verify_session_voucher",
    "evaluate_trust",
    "guard_session_refusal",
    "guard_authority_refusal",
    "authority_state_rules",
    "normalize_trusted_root",
    "voucher_authority",
    "check_attached_authority_state",
]

texts = st.one_of(
    st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=200),
    json_values.map(lambda v: json.dumps(v, ensure_ascii=False)),
)


@given(st.sampled_from(ENTRIES), texts)
def test_core_entry_points_answer_or_raise_core_error(name, text):
    from vouch import _core

    try:
        answer = _core.call(name, text)
    except _core.CoreError:
        return
    json.loads(answer)


@given(texts)
def test_core_text_functions_answer_or_raise_core_error(text):
    from vouch import _core

    try:
        _core.canonicalize(text)
    except _core.CoreError:
        pass
    try:
        _core.check_json_no_duplicates(text)
    except _core.CoreError:
        pass
    # Infallible: a malformed request is a verdict.
    json.loads(_core.validate_delegation_chain(text))


@given(st.text(max_size=40))
def test_lone_surrogates_never_crash_the_boundary(text):
    from vouch import _core

    try:
        _core.canonicalize(text + "\ud800")
    except (_core.CoreError, UnicodeEncodeError):
        pass
