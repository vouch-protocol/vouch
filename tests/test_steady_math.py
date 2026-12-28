"""
The exact exp, log, pow, sin, cos, acos, sinh and cosh give the nearest
double to the true value, so every machine and every language decides a
threshold the same way.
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
from vouch.profiles.robotics import freshness, localization, orbital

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
        elif case["fn"] == "within_beam":
            got = localization.within_beam(p["pointing"], p["peerDirection"], p["beamwidthRad"])
            assert got is case["expect"], case["name"]
        elif case["fn"] == "propagate_two_body":
            # Worked out in Python itself, not in the core.
            r, v = orbital.propagate_two_body(p["r0"], p["v0"], p["dt"])
            want = case["expect"]
            assert [bits(x) for x in r] == [bits(x) for x in want["position"]], case["name"]
            assert [bits(x) for x in v] == [bits(x) for x in want["velocity"]], case["name"]
        elif case["fn"] == "reachable_two_body":
            got = orbital.reachable_two_body(
                prior_position=p["priorPosition"],
                prior_velocity=p["priorVelocity"],
                claimed_position=p["claimedPosition"],
                elapsed_seconds=p["elapsedSeconds"],
                max_delta_v_mps=p["maxDeltaVMps"],
                tolerance_m=p["toleranceM"],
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


# --- sin, cos, acos, sinh, cosh -------------------------------------------

# The Rust core's own checks (steady_math.rs, TRIG_DECIMAL).
TRIG_CASES = [
    ("sin", 6381956970095103 * 2.0**797, 0x3FF0000000000000),
    ("cos", 6381956970095103 * 2.0**797, 0xBC214AE72E6BA22F),
    ("cos", math.pi / 2, 0x3C91A62633145C07),
    ("sin", math.pi, 0x3CA1A62633145C07),
    ("sin", 1e22, 0xBFEB453AB76BF397),
    ("cos", 1.7976931348623157e308, 0xBFEFFFE62ECFAB75),
    ("acos", 0.9999999999999999, 0x3E50000000000000),
    ("acos", -0.9999999999999999, 0x400921FB52442D18),
    ("acos", -0.5000000000000001, 0x4000C152382D7366),
    ("sinh", 2.0, 0x400D03CF63B6E19F),
    ("sinh", 710.475860073943, 0x7FEFFFFFFFFFDD3B),
    ("cosh", 710.4, 0x7FEDA98A7371610B),
    ("sinh", 0.9999999999999999, 0x3FF2CD9FC44EB982),
]


@pytest.mark.parametrize("fn,x,want", TRIG_CASES)
def test_trig_matches_the_rust_core(fn, x, want):
    assert bits(getattr(sm, fn)(x)) == want


_MASK = (1 << 64) - 1


class _Lcg:
    """The Rust tests' small random source, step for step."""

    def __init__(self, seed: int) -> None:
        self.state = seed

    def next(self) -> int:
        self.state = (self.state * 6364136223846793005 + 1442695040888963407) & _MASK
        return self.state ^ (self.state >> 29)

    def between(self, lo: float, hi: float) -> float:
        u = float(self.next() >> 11) / float(1 << 53)
        return lo + (hi - lo) * u


def _f32(x: float) -> float:
    return struct.unpack("<f", struct.pack("<f", x))[0]


def test_trig_fold_matches_the_rust_core():
    """The same 2,000 rounds as `trig_same_bits_as_python` in steady_math.rs,
    folded the same way: one step off anywhere changes the number."""
    fold = 0xCBF29CE484222325

    def add(v: float) -> None:
        nonlocal fold
        for byte in struct.pack("<d", v):
            fold = ((fold ^ byte) * 0x100000001B3) & _MASK

    def or_infinity(f, x):  # the core gives infinity where Python raises
        try:
            return f(x)
        except OverflowError:
            return math.copysign(math.inf, x) if f is sm.sinh else math.inf

    rng = _Lcg(17)
    for _ in range(2000):
        x = rng.between(-10.0, 10.0)
        add(sm.sin(x))
        add(sm.cos(x))
        m = rng.between(0.5, 1.0)
        k = rng.next() % 1084 - 60
        big = math.ldexp(m, k)
        add(sm.sin(big))
        add(sm.cos(big))
        add(sm.acos(rng.between(-1.0, 1.0)))
        h = rng.between(-712.0, 712.0)
        add(or_infinity(sm.sinh, h))
        add(or_infinity(sm.cosh, h))
        s = rng.between(-2.0, 2.0)
        add(sm.sinh(s))
        add(sm.cosh(s))
        f = _f32(rng.between(-1000.0, 1000.0))
        add(sm.sin_f32(f))
        add(sm.cos_f32(f))
        base, power = _f32(rng.between(0.0, 100.0)), _f32(rng.between(-20.0, 20.0))
        add(sm.pow_f32(base, power))
    assert fold == 0x6F664E9FD8607A6A


def test_trig_has_digits_to_spare(monkeypatch):
    """Twice the digits gives the same doubles, so 100 are enough."""
    rng = random.Random(9)
    xs = [rng.uniform(-20, 20) for _ in range(60)]
    xs += [math.ldexp(rng.uniform(0.5, 1), rng.randint(-60, 1023)) for _ in range(60)]
    cs = [rng.uniform(-1, 1) for _ in range(60)]
    hs = [rng.uniform(-700, 700) for _ in range(60)] + [rng.uniform(-1, 1) for _ in range(60)]

    def run():
        return (
            [sm.sin(x) for x in xs],
            [sm.cos(x) for x in xs],
            [sm.acos(c) for c in cs],
            [sm.sinh(h) for h in hs],
            [sm.cosh(h) for h in hs],
        )

    first = run()
    monkeypatch.setattr(sm, "_SERIES", Context(prec=200, Emax=999_999, Emin=-999_999, traps=[]))
    assert run() == first


def test_trig_close_to_math():
    rng = random.Random(4)
    for _ in range(500):
        x = rng.uniform(-100, 100)
        assert abs(sm.sin(x) - math.sin(x)) <= 2 * math.ulp(math.sin(x))
        assert abs(sm.cos(x) - math.cos(x)) <= 2 * math.ulp(math.cos(x))
        c = rng.uniform(-1, 1)
        assert abs(sm.acos(c) - math.acos(c)) <= 2 * math.ulp(math.acos(c))
        h = rng.uniform(-700, 700)
        assert abs(sm.sinh(h) - math.sinh(h)) <= 2 * math.ulp(math.sinh(h))
        assert abs(sm.cosh(h) - math.cosh(h)) <= 2 * math.ulp(math.cosh(h))


def test_trig_special_cases_follow_math():
    assert sm.sin(0.0) == 0.0 and math.copysign(1.0, sm.sin(-0.0)) == -1.0
    assert sm.cos(0.0) == 1.0
    assert sm.sin(1e-300) == 1e-300
    assert math.isnan(sm.sin(float("nan")))
    with pytest.raises(ValueError):
        sm.sin(float("inf"))
    with pytest.raises(ValueError):
        sm.cos(float("-inf"))
    assert sm.acos(1.0) == 0.0
    assert sm.acos(-1.0) == math.pi
    assert sm.acos(0.0) == math.pi / 2
    with pytest.raises(ValueError):
        sm.acos(1.0000000000000002)
    assert sm.sinh(0.0) == 0.0 and math.copysign(1.0, sm.sinh(-0.0)) == -1.0
    assert sm.cosh(0.0) == 1.0
    assert sm.sinh(float("-inf")) == float("-inf")
    assert sm.cosh(float("-inf")) == float("inf")
    with pytest.raises(OverflowError):
        sm.sinh(800.0)
    with pytest.raises(OverflowError):
        sm.cosh(-710.5)
    assert sm.pow_f32(2.0, 128.0) == math.inf
    assert sm.pow_f32(2.0, -149.0) == math.ldexp(1.0, -149)
    assert sm.pow_f32(2.0, -151.0) == 0.0
    assert sm.pow_f32(-2.0, 3.0) == -8.0
    assert math.isnan(sm.pow_f32(-2.0, 0.5))
    assert sm.pow_f32(0.0, -1.0) == math.inf
    with pytest.raises(ValueError):
        sm.sin_f32(0.1)  # not a 32-bit float


def test_f32_answers_round_once():
    # 10 to the power -2.4 as a 32-bit float, the way the sound mark uses it.
    assert struct.pack("<f", sm.pow_f32(10.0, _f32(-2.4))) == struct.pack("<I", 0x3B8273A5)
    assert struct.pack("<f", sm.sin_f32(1000.0)) == struct.pack("<I", 0x3F53AE61)


def test_orbit_has_the_same_bits_on_every_run():
    r0, v0 = [7000e3, 0.0, 0.0], [0.0, 7546.05, 0.0]
    first = orbital.propagate_two_body(r0, v0, 1e6)
    assert orbital.propagate_two_body(r0, v0, 1e6) == first


def test_answers_ignore_the_callers_decimal_context():
    # A program may set decimal's precision to anything; the answers must
    # not move with it.
    import decimal

    calls = [
        lambda: sm.sin(1.0),
        lambda: sm.cos(1e22),
        lambda: sm.acos(0.3),
        lambda: sm.acos(-0.9),
        lambda: sm.sinh(0.5),
        lambda: sm.cosh(3.0),
        lambda: sm.sin_f32(1000.0),
        lambda: sm.pow_f32(10.0, -2.25),
        lambda: sm.exp(0.1),
        lambda: sm.log(7.0),
        lambda: sm.pow(7.25, -3.5),
    ]
    before = [bits(f()) for f in calls]
    with decimal.localcontext() as ctx:
        for prec in (3, 6, 28, 200):
            ctx.prec = prec
            assert [bits(f()) for f in calls] == before, prec


def _even_square(m: int) -> float:
    """m * m rounded to a double, ties to even, by hand."""
    half, last = divmod(m * m, 2)
    if last and half % 2:
        half += 1
    return float(half * 2)


def test_powers_exactly_halfway_go_to_even():
    # Odd 27-bit squares from 2^53 up are exactly halfway between two
    # doubles; the system's pow and the Rust core give the even one.
    assert sm.pow(94906267.0, 2.0) == _even_square(94906267)
    assert sm.pow(-94906267.0, 2.0) == _even_square(94906267)
    assert sm.pow(262143.0**2, 1.5) == float(262143**3)
    assert sm.pow(3.0 * 2.0**-215, 5.0) == 122 * 2.0**-1074
    assert sm.pow_f32(4097.0, 2.0) == 16785408.0
    rng = random.Random(23)
    for _ in range(2000):
        m = rng.randrange(94906267, 2**27) | 1
        assert sm.pow(float(m), 2.0) == _even_square(m), m
        assert sm.pow(m / 1024.0, 2.0) == _even_square(m) / 2**20, m
    assert sm.pow(0.25, -1.5) == 8.0
    assert sm.pow(81.0, 0.25) == 3.0
    assert sm.pow(1.0 / 81.0, 0.75) == 1.0 / 27.0
    assert sm.pow(0.5, 1e300) == 0.0
    with pytest.raises(OverflowError):
        sm.pow(4.0, 1e300)
