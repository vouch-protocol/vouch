"""Python and the core read number text in pacing records the same way.

Python's int() and float() take digits from any script ("١٠", "１０"), and the
set changes between Python versions. The core takes ASCII digits only. The
pacing readers in Python now refuse what the core refuses, so two machines
never decide differently on one record.

For one reader of each rule, this puts every character that Python reads as a
digit, a number or white space, and every ASCII character, into a figure
(alone, before a digit and after one) and checks that Python and the core give
the same answer.
"""

import importlib
import json
import sys
from pathlib import Path

import pytest

from vouch import _core
from vouch.profiles.pacing._common import strict_float, strict_int

VECTORS = Path(__file__).resolve().parent.parent / "test-vectors" / "pacing"
GENERATORS = (
    "gen_disclosure",
    "gen_dissent",
    "gen_fuse",
    "gen_prereg",
    "gen_recursion",
    "gen_redline",
)


def _load_generators():
    """The vector generators, loaded without leaving their folder on the path."""
    sys.path.insert(0, str(VECTORS))
    try:
        return [importlib.import_module(name) for name in GENERATORS]
    finally:
        sys.path.remove(str(VECTORS))
        for name in ("generate", *GENERATORS):
            sys.modules.pop(name, None)


gen_disclosure, gen_dissent, gen_fuse, gen_prereg, gen_recursion, gen_redline = _load_generators()

POINTS = sorted(
    {cp for cp in range(0x80)}
    | {
        cp
        for cp in range(0x110000)
        if not 0xD800 <= cp <= 0xDFFF
        and (chr(cp).isdecimal() or chr(cp).isnumeric() or chr(cp).isspace())
    }
)


def _texts():
    for cp in POINTS:
        c = chr(cp)
        yield from (c, "5" + c, c + "5")


def _last(module):
    entry = module.CASES.pop()
    return entry["request"], "error" not in entry, entry.get("answer")


def fuse_base(text):
    gen_fuse.steps("x", 1, parameters={"baseSteps": text})
    return _last(gen_fuse)


def fuse_increment(text):
    gen_fuse.steps("x", text)
    return _last(gen_fuse)


def recursion_bound(text):
    r = gen_recursion
    chain = [r.authorship(r.AGENT, r.A), r.review(r.PERSON, r.A)]
    r.step("x", chain, [r.A], text)
    return _last(r)


def disclosure_size(text):
    d = gen_disclosure
    d.case(
        "x",
        {"fn": "pacing.disclosure.isClosed", "descriptor": d.ROUND, "logSize": text},
        lambda: {"closed": d.d.is_closed(d.ROUND, text)},
    )
    return _last(d)


def disclosure_reference(text):
    d = gen_disclosure
    args = {"participants": [d.BOB.did, d.ALICE.did], "schema": {"unit": "score"}}
    request = {
        "fn": "pacing.disclosure.openRound",
        "convenor": d.CONVENOR.did,
        "roundId": "round-1",
        "validFrom": d.WHEN,
        "id": d.ID,
        **args,
        "closingIndex": 10,
        "revealIndex": 20,
        "predicate": "maximum",
        "mode": "ordinal-difference",
        "referenceValue": text,
    }

    def run():
        return d.bare(
            d.d.open_round(
                d.CONVENOR,
                round_id="round-1",
                closing_index=10,
                reveal_index=20,
                predicate="maximum",
                mode="ordinal-difference",
                reference_value=text,
                **args,
            )
        )

    d.case("x", request, run)
    return _last(d)


def prereg_minimum(text):
    p = gen_prereg
    record = {"credentialSubject": {"challengeWindow": {"opensAt": p.WHEN, "minSeconds": text}}}
    p.case(
        "x",
        {"fn": "pacing.prereg.windowClosesAt", "registration": record},
        lambda: {"closesAt": p.time_text(p.p.window_closes_at(record))},
    )
    return _last(p)


def dissent_threshold(text):
    gen_dissent.concern_case(
        "x", subjectDescriptor="model-x eval", statement="changed", corroborationThreshold=text
    )
    return _last(gen_dissent)


def redline_measured(text):
    r = gen_redline
    item = r.threshold("a")
    r.case(
        "x",
        {"fn": "pacing.redline.crossed", "threshold": item, "measured": text},
        lambda: {"crossed": r.r.Threshold(**item).crossed(text)},
    )
    return _last(r)


READERS = [
    fuse_base,
    fuse_increment,
    recursion_bound,
    disclosure_size,
    disclosure_reference,
    prereg_minimum,
    dissent_threshold,
    redline_measured,
]


def _core_answer(request):
    try:
        return True, json.loads(_core.call_secret("limits_rules", json.dumps(request)))
    except _core.CoreError:
        return False, None


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__)
def test_python_and_the_core_agree_on_every_digit_and_space(reader):
    assert reader("5")[1], "the reader must take plain ASCII text"
    differ = []
    for text in _texts():
        request, python_ok, python_answer = reader(text)
        core_ok, core_answer = _core_answer(request)
        if python_ok != core_ok or (python_ok and python_answer != core_answer):
            differ.append((text, python_ok, core_ok))
    assert not differ, differ[:10]


@pytest.mark.parametrize(
    "text", ["\u0660.\u0665", "\uff11\uff10", "\U0001d7d3", "1\u0665", "+\uff11_\u0665"]
)
def test_other_scripts_digits_are_refused(text):
    with pytest.raises(ValueError):
        strict_int(text)
    with pytest.raises(ValueError):
        strict_float(text)


@pytest.mark.parametrize(
    "text, number",
    [(" 1_000 ", 1000), ("+7", 7), ("-0", 0), ("\u3000 42\u2003", 42), ("007", 7)],
)
def test_ascii_whole_numbers_read_as_before(text, number):
    assert strict_int(text) == number


@pytest.mark.parametrize("text", ["5.0", "1__0", "_1", "1_", "\x1c5", "5\x1f", "", "+", "1 2"])
def test_whole_number_text_the_core_refuses(text):
    with pytest.raises(ValueError):
        strict_int(text)


@pytest.mark.parametrize(
    "text, number",
    [("1_0.5e1_0", 1.05e11), (".5", 0.5), ("5.", 5.0), ("-INF", float("-inf")), ("1e+5", 1e5)],
)
def test_ascii_numbers_read_as_before(text, number):
    assert strict_float(text) == number


@pytest.mark.parametrize("text", ["1_.5", "1._5", "e5", ".", "1e", "0x10", "5\x1c", "in f"])
def test_number_text_the_core_refuses(text):
    with pytest.raises(ValueError):
        strict_float(text)


def test_values_that_are_not_text_read_as_int_and_float_do():
    assert strict_int(True) == 1 and strict_int(5.7) == 5
    assert strict_float(True) == 1.0 and strict_float(3) == 3.0
    with pytest.raises(TypeError):
        strict_int(None)
    with pytest.raises(TypeError):
        strict_float([1])
