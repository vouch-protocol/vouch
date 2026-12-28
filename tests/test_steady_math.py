"""
The exact exp, log and pow give the nearest double to the true value, so
every machine and every language decides a threshold the same way.
"""

import json
import math
import random
import struct
from decimal import Context, Decimal
from pathlib import Path

import pytest

from vouch import _steady_math as sm
from vouch.heartbeat import trust
from vouch.profiles.pacing import pace
from vouch.profiles.robotics import freshness

EDGE_VECTOR = Path(__file__).resolve().parent.parent / "test-vectors/robotics/edge_vector.json"

# 200 digits: far more than the 80 the module uses, so a wrong last bit shows.
_WIDE = Context(prec=200, Emax=999_999, Emin=-999_999, traps=[])


def bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


# The Rust core's own checks (steady_math.rs): (x, y, the bits of x ** y),
# from Python's decimal at 80 digits. The first one Windows' C library gets
# six steps wrong on a new thread.
POW_CASES = [
    (3.6263032905330346, -13.635209342237196, 0x3E5943651C7D62AF),
    (0.5, 0.3, 0x3FE9FDF8BCCE533E),
    (1.0001, 10000.0, 0x4005BEC34AABBFD3),
    (7.25, -3.5, 0x3F4FEF5C1E6EECC8),
    (123456.789, 2.5, 0x42937B8DB67E5334),
    (0.001, 51.5, 0x1FDB22AFD2CCDC26),
    (2.5, -800.0, 0x0000000000015F89),
]


@pytest.mark.parametrize("x,y,want", POW_CASES)
def test_pow_matches_the_rust_core(x, y, want):
    assert bits(sm.pow(x, y)) == want


def test_exp_log_pow_are_the_nearest_double():
    rng = random.Random(5)
    for _ in range(400):
        x = rng.uniform(-745.0, 709.0)
        assert sm.exp(x) == float(_WIDE.exp(Decimal(x)))
        y = math.ldexp(rng.uniform(0.5, 1.0), rng.randint(-1000, 1000))
        assert sm.log(y) == float(_WIDE.ln(Decimal(y)))
        base, power = rng.uniform(0.0, 4.0), rng.uniform(-30.0, 30.0)
        assert sm.pow(base, power) == float(_WIDE.power(Decimal(base), Decimal(power)))


def test_special_cases_follow_math():
    assert sm.exp(0.0) == 1.0
    assert sm.exp(-1000.0) == 0.0
    assert sm.exp(float("-inf")) == 0.0
    assert math.isnan(sm.exp(float("nan")))
    with pytest.raises(OverflowError):
        sm.exp(710.0)
    assert sm.log(1.0) == 0.0
    assert sm.log(float("inf")) == float("inf")
    with pytest.raises(ValueError):
        sm.log(0.0)
    with pytest.raises(ValueError):
        sm.log(-1.0)
    assert sm.pow(0.5, 0.0) == 1.0
    assert sm.pow(1.0, float("nan")) == 1.0
    assert sm.pow(0.5, float("inf")) == 0.0
    assert sm.pow(0.5, 1e300) == 0.0
    assert sm.pow(0.0, 2.0) == 0.0
    assert sm.pow(-2.0, 3.0) == -8.0
    assert sm.pow(-2.0, 2.0) == 4.0
    with pytest.raises(OverflowError):
        sm.pow(10.0, 400.0)
    with pytest.raises(ValueError):
        sm.pow(-2.0, 0.5)


def test_whole_powers_of_a_half_are_exact():
    for e in range(0, 60):
        assert freshness.decay_weight(elapsed_epochs=e, half_life_epochs=1.0) == math.ldexp(1.0, -e)


def test_edge_vector_decay_cases_match_to_the_last_bit():
    doc = json.loads(EDGE_VECTOR.read_text(encoding="utf-8"))
    exact = [c for c in doc["cases"] if c.get("exact")]
    assert len(exact) >= 20
    for case in exact:
        p = case["params"]
        if case["fn"] == "decay_weight":
            got = freshness.decay_weight(
                elapsed_epochs=p["elapsedEpochs"],
                half_life_epochs=p["halfLifeEpochs"],
                form=p.get("form", "exponential"),
            )
            assert bits(got) == bits(case["expect"]), case["name"]
        elif case["fn"] == "decay_permits":
            tier = p.get("tier", "critical")
            override = p.get("thresholdOverride")
            got = freshness.decay_permits(
                elapsed_epochs=p["elapsedEpochs"],
                half_life_epochs=p["halfLifeEpochs"],
                tier=tier,
                form=p.get("form", "exponential"),
                thresholds=None if override is None else {tier: override},
            )
            assert got is case["expect"], case["name"]
        else:
            pytest.fail(f"no exact rule for {case['fn']}")


def test_a_weight_on_the_threshold_is_permitted():
    # 0.5 ** (1 / 6.578813478960582) is 0.9 to the last bit.
    assert freshness.decay_weight(elapsed_epochs=1, half_life_epochs=6.578813478960582) == 0.9
    assert freshness.decay_permits(
        elapsed_epochs=1, half_life_epochs=6.578813478960582, tier="critical"
    )
    assert not freshness.decay_permits(
        elapsed_epochs=1, half_life_epochs=6.578813478960575, tier="critical"
    )


def test_half_lives_use_the_exact_log():
    assert trust.half_life_seconds(0.25) == sm.log(2.0) / 0.25
    assert pace.half_life_seconds(0.25) == sm.log(2.0) / 0.25
