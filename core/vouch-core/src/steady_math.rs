//! `exp`, `ln` and `pow` with plus, minus, times and divide only, so every
//! language gets the same bits.
//!
//! Every system's maths library may differ in the last digit of `exp` or
//! `pow`. A fading rate or a score that is worked out again somewhere else
//! must give the same answer, so these functions call no maths library.
//!
//! Each value is worked out with about 32 digits, as a pair of doubles: the
//! second holds what the first could not. The pair is rounded to one double
//! only at the end. Checked against Python's `decimal` at 80 digits on
//! 239,882 cases, every answer was the nearest double to the true value. A
//! value that is a double, such as 4 to the power 1.5, comes out exactly (8).
//! Python's `vouch/_steady_math.py` works out the same values with `decimal`
//! at 80 digits, so a value that decides something (a fading trust weight
//! against a threshold) is compared bit for bit in the test vectors. There
//! is no `std` here: the `no_std` build gives the same bits.
//!
//! Plus, minus, times and divide on doubles give the same bits on every
//! processor (IEEE 754 asks for it, and Rust never joins a times and a plus
//! into one step on its own). `round`, `trunc`, `floor`, `%` and `abs` are
//! exact too.

use crate::float::{floor, trunc};

/// Round to the nearest whole number, halves away from zero, as `f64::round`
/// (which is not in `core`). `x - trunc(x)` is exact.
fn round_half_away(x: f64) -> f64 {
    let t = trunc(x);
    let rest = x - t;
    if rest >= 0.5 {
        t + 1.0
    } else if rest <= -0.5 {
        t - 1.0
    } else {
        t
    }
}

/// A number kept as two doubles: `hi + lo`, with `hi` the nearest double to
/// the sum.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Pair {
    hi: f64,
    lo: f64,
}

impl Pair {
    const fn of(x: f64) -> Self {
        Pair { hi: x, lo: 0.0 }
    }

    fn neg(self) -> Self {
        Pair {
            hi: -self.hi,
            lo: -self.lo,
        }
    }

    /// The nearest double.
    fn value(self) -> f64 {
        self.hi + self.lo
    }
}

/// ln 2 to about 33 digits: the nearest double, and the rest.
// The digits stay as written, so the source shows both halves in full.
#[allow(clippy::excessive_precision, clippy::approx_constant)]
const LN2: Pair = Pair {
    hi: core::f64::consts::LN_2,
    lo: 2.319_046_813_846_299_6e-17,
};

/// `a + b` and the exact error of that sum.
fn two_sum(a: f64, b: f64) -> Pair {
    let s = a + b;
    let bb = s - a;
    let e = (a - (s - bb)) + (b - bb);
    Pair { hi: s, lo: e }
}

/// `a + b` and its exact error, when `|a|` is at least `|b|`.
fn quick_two_sum(a: f64, b: f64) -> Pair {
    let s = a + b;
    let e = b - (s - a);
    Pair { hi: s, lo: e }
}

/// A double cut into two halves of 26 bits each, so their products are exact.
fn split(a: f64) -> (f64, f64) {
    const SPLITTER: f64 = 134_217_729.0; // 2^27 + 1
    let t = SPLITTER * a;
    let hi = t - (t - a);
    (hi, a - hi)
}

/// `a * b` and the exact error of that product.
fn two_prod(a: f64, b: f64) -> Pair {
    let p = a * b;
    let (ah, al) = split(a);
    let (bh, bl) = split(b);
    let e = ((ah * bh - p) + ah * bl + al * bh) + al * bl;
    Pair { hi: p, lo: e }
}

fn add(a: Pair, b: Pair) -> Pair {
    let s = two_sum(a.hi, b.hi);
    let t = two_sum(a.lo, b.lo);
    let s = quick_two_sum(s.hi, s.lo + t.hi);
    quick_two_sum(s.hi, s.lo + t.lo)
}

fn add_f(a: Pair, b: f64) -> Pair {
    let s = two_sum(a.hi, b);
    quick_two_sum(s.hi, s.lo + a.lo)
}

fn sub(a: Pair, b: Pair) -> Pair {
    add(a, b.neg())
}

fn mul(a: Pair, b: Pair) -> Pair {
    let p = two_prod(a.hi, b.hi);
    quick_two_sum(p.hi, p.lo + (a.hi * b.lo + a.lo * b.hi))
}

fn mul_f(a: Pair, b: f64) -> Pair {
    let p = two_prod(a.hi, b);
    quick_two_sum(p.hi, p.lo + a.lo * b)
}

fn div(a: Pair, b: Pair) -> Pair {
    let q1 = a.hi / b.hi;
    let r = sub(a, mul_f(b, q1));
    let q2 = r.hi / b.hi;
    let r = sub(r, mul_f(b, q2));
    let q3 = r.hi / b.hi;
    add_f(quick_two_sum(q1, q2), q3)
}

fn div_f(a: Pair, b: f64) -> Pair {
    let q1 = a.hi / b;
    let p = two_prod(q1, b);
    let s = two_sum(a.hi, -p.hi);
    let e = s.lo - p.lo + a.lo;
    let q2 = (s.hi + e) / b;
    quick_two_sum(q1, q2)
}

/// Times a power of two. Exact while nothing gets too small.
fn scale(a: Pair, power_of_two: f64) -> Pair {
    Pair {
        hi: a.hi * power_of_two,
        lo: a.lo * power_of_two,
    }
}

/// 2 to the power `n`, for `n` from -1022 to 1023.
fn pow2(n: i32) -> f64 {
    f64::from_bits(((n + 1023) as u64) << 52)
}

/// `x` times 2 to the power `n`, in steps that each stay in range.
fn times_pow2(x: f64, n: i32) -> f64 {
    if n > 1023 {
        x * pow2(1023) * pow2(n - 1023)
    } else if n < -1022 {
        x * pow2(-1022) * pow2(n + 1022)
    } else {
        x * pow2(n)
    }
}

/// e to the power `a`, as a pair `y` and a whole number `k`, for `y * 2^k`.
/// `a.hi` must be from about -746 to 710.
fn exp_parts(a: Pair) -> (Pair, i32) {
    // a = k ln2 + r, with r from -0.35 to 0.35.
    let k = round_half_away(a.hi / LN2.hi);
    let r = sub(a, mul_f(LN2, k));
    // e^r = (e^(r/1024))^1024. With s = r/1024 the series below is short.
    let s = scale(r, 1.0 / 1024.0);
    // e^s - 1 = s (1 + s/2 (1 + s/3 (1 + ... ))). Ten terms leave less than
    // 1e-40 out.
    let mut t = Pair::of(1.0);
    for n in (2..=11).rev() {
        t = add_f(div_f(mul(s, t), f64::from(n)), 1.0);
    }
    let mut m = mul(s, t);
    // Square ten times, keeping e^x - 1 so nothing is lost near zero:
    // (1 + m)^2 - 1 = m (m + 2).
    for _ in 0..10 {
        m = mul(m, add_f(m, 2.0));
    }
    (add_f(m, 1.0), k as i32)
}

/// The nearest double to `y * 2^k`, where `y` is from about 0.7 to 1.5.
/// Results below the smallest normal double are rounded once, on their own
/// grid, so they are as exact as the rest.
fn round_scaled(y: Pair, k: i32) -> f64 {
    if k > -1022 {
        // The rounding of y.hi + y.lo is y.hi, and a power of two moves it
        // without a second rounding (or overflows to infinity, as it should).
        return times_pow2(y.value(), k);
    }
    // Here the answer is a whole number of 2^-1074, the smallest step.
    let t = k + 1074;
    if t < -2 {
        return 0.0;
    }
    let q = scale(y, pow2(t));
    let whole = floor(q.hi);
    let part = q.hi - whole; // exact: q.hi is below 2^53
    let up = if part > 0.5 {
        true
    } else if part < 0.5 {
        false
    } else if q.lo != 0.0 {
        q.lo > 0.0
    } else {
        whole % 2.0 != 0.0 // a tie goes to the even one
    };
    let n = if up { whole + 1.0 } else { whole };
    n * pow2(-1022) * pow2(-52)
}

/// The natural log of `x`, as a pair. `x` must be above zero and finite.
fn ln_pair(x: f64) -> Pair {
    // x = m 2^e, with m from about 0.707 to 1.414.
    let (x, mut e) = if x < f64::MIN_POSITIVE {
        (x * pow2(54), -54)
    } else {
        (x, 0)
    };
    let bits = x.to_bits();
    e += ((bits >> 52) & 0x7ff) as i32 - 1023;
    let mut m = f64::from_bits((bits & ((1u64 << 52) - 1)) | (1023u64 << 52));
    if m > core::f64::consts::SQRT_2 {
        m *= 0.5;
        e += 1;
    }
    // ln m = 2 atanh(s) = 2 (s + s^3/3 + s^5/5 + ...), s = (m - 1)/(m + 1).
    // |s| is at most 0.172, so 23 terms leave less than 1e-35 out.
    let s = div(Pair::of(m - 1.0), add_f(Pair::of(m), 1.0));
    let z = mul(s, s);
    let mut t = div_f(Pair::of(1.0), 45.0);
    for i in (0..22).rev() {
        t = add(div_f(Pair::of(1.0), f64::from(2 * i + 1)), mul(z, t));
    }
    let ln_m = scale(mul(s, t), 2.0);
    add(mul_f(LN2, f64::from(e)), ln_m)
}

/// `x` to the power `y`, for `x` above zero, finite and not 1, and `y` finite
/// and not 0.
fn pow_positive(x: f64, y: f64) -> f64 {
    let l = ln_pair(x);
    let guess = l.hi * y;
    if guess > 710.0 {
        return f64::INFINITY;
    }
    if guess < -746.0 {
        return 0.0;
    }
    let (v, k) = exp_parts(mul_f(l, y));
    round_scaled(v, k)
}

/// e to the power `x`, as C's `exp`: infinity when the answer is too large,
/// 0 when it is too small.
pub(crate) fn exp(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    // e^709.79 is above the largest double; e^-745.2 is below half the
    // smallest one, so it rounds to 0.
    if x > 709.79 {
        return f64::INFINITY;
    }
    if x < -745.2 {
        return 0.0;
    }
    let (y, k) = exp_parts(Pair::of(x));
    round_scaled(y, k)
}

/// The natural log of `x`, as C's `log`: not a number below 0, minus
/// infinity at 0.
pub(crate) fn ln(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return x;
    }
    ln_pair(x).value()
}

/// Whether `y` is a whole number and odd. `y` must be finite.
fn is_odd_whole(y: f64) -> bool {
    y == trunc(y) && y % 2.0 != 0.0
}

/// `x` to the power `y`, as C's `pow`, with the special cases of C99.
pub(crate) fn pow(x: f64, y: f64) -> f64 {
    if y == 0.0 || x == 1.0 {
        return 1.0;
    }
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if y.is_infinite() {
        let a = x.abs();
        if a == 1.0 {
            return 1.0;
        }
        return if (y > 0.0) == (a > 1.0) {
            f64::INFINITY
        } else {
            0.0
        };
    }
    let odd = is_odd_whole(y);
    if x.is_infinite() {
        return match (x > 0.0, y > 0.0, odd) {
            (true, true, _) => f64::INFINITY,
            (true, false, _) => 0.0,
            (false, true, true) => f64::NEG_INFINITY,
            (false, true, false) => f64::INFINITY,
            (false, false, true) => -0.0,
            (false, false, false) => 0.0,
        };
    }
    if x == 0.0 {
        return match (y > 0.0, odd) {
            (true, true) => x,
            (true, false) => 0.0,
            (false, true) => 1.0 / x,
            (false, false) => f64::INFINITY,
        };
    }
    let mut negate = false;
    let mut base = x;
    if x < 0.0 {
        if y != trunc(y) {
            return f64::NAN;
        }
        base = -x;
        negate = odd;
    }
    if base == 1.0 {
        return if negate { -1.0 } else { 1.0 };
    }
    let r = pow_positive(base, y);
    if negate {
        -r
    } else {
        r
    }
}

/// Python's `x ** y` for two floats. `None` where Python raises: 0 to a
/// negative power, or an answer too large for a double. Also `None` for a
/// negative number to a power that is not whole, where Python gives a
/// complex number.
#[allow(dead_code)] // for fuse.rs and the reputation score
pub(crate) fn py_pow(x: f64, y: f64) -> Option<f64> {
    if y == 0.0 {
        return Some(1.0);
    }
    if x.is_nan() {
        return Some(x);
    }
    if x == 0.0 && y < 0.0 {
        return None;
    }
    if x.is_finite() && x < 0.0 && y.is_finite() && y != trunc(y) {
        return None;
    }
    let r = pow(x, y);
    if r.is_infinite() && x.is_finite() && y.is_finite() {
        return None;
    }
    Some(r)
}

/// Python's `math.exp(x)`. `None` where Python raises (the answer is too
/// large for a double).
#[allow(dead_code)] // for fuse.rs and the reputation score
pub(crate) fn py_exp(x: f64) -> Option<f64> {
    let r = exp(x);
    if r.is_infinite() && x.is_finite() {
        return None;
    }
    Some(r)
}

/// Python's `math.log(x)` for a float. `None` where Python raises (0 or
/// below).
#[allow(dead_code)] // for fuse.rs and the reputation score
pub(crate) fn py_log(x: f64) -> Option<f64> {
    if x.is_nan() {
        return Some(x);
    }
    if x <= 0.0 {
        return None;
    }
    Some(ln(x))
}

/// `num / den` rounded once to the nearest double, ties to even, as
/// Python's `int / int`. `den` must be above zero and below 2^64. Used for
/// a time span in seconds from whole microseconds, as Python's
/// `timedelta.total_seconds()`.
pub(crate) fn ratio(num: i128, den: i128) -> f64 {
    assert!(den > 0 && den < 1 << 64, "the divisor is out of range");
    if num == 0 {
        return 0.0;
    }
    let a = num.unsigned_abs();
    let b = den as u128;
    let bits = |v: u128| 128 - v.leading_zeros() as i32;
    // Shift so the whole quotient has at least 55 bits: 53 to keep, one to
    // round on, and one more. The remainder is a sticky bit.
    let shift = (55 + bits(b) - bits(a)).max(0);
    let (q, r) = if shift > 0 {
        // a is below 2^(bits(b) + 55 - shift), so the shift fits in 128 bits.
        let wide = a << shift;
        (wide / b, wide % b)
    } else {
        (a / b, a % b)
    };
    let mut drop = bits(q) - 53;
    let mut keep = q >> drop;
    let rest = q & ((1u128 << drop) - 1);
    let half = 1u128 << (drop - 1);
    if rest > half || (rest == half && (r != 0 || keep & 1 == 1)) {
        keep += 1;
        if keep == 1u128 << 53 {
            keep >>= 1;
            drop += 1;
        }
    }
    let value = times_pow2(keep as f64, drop - shift);
    if num < 0 {
        -value
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The distance between two doubles, in steps of the last digit.
    #[cfg(not(windows))]
    fn ulps(a: f64, b: f64) -> u64 {
        if a == b {
            return 0;
        }
        let key = |x: f64| {
            let bits = x.to_bits() as i64;
            if bits < 0 {
                i64::MIN - bits
            } else {
                bits
            }
        };
        (key(a) as i128 - key(b) as i128).unsigned_abs() as u64
    }

    /// A small fixed random source, so every run tries the same numbers.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 ^ (self.0 >> 29)
        }
        /// A double from `lo` to `hi`.
        fn between(&mut self, lo: f64, hi: f64) -> f64 {
            let u = (self.next() >> 11) as f64 / (1u64 << 53) as f64;
            lo + (hi - lo) * u
        }
    }

    #[test]
    fn exact_values_come_out_exactly() {
        assert_eq!(exp(0.0), 1.0);
        assert_eq!(exp(-0.0), 1.0);
        assert_eq!(exp(1.0), core::f64::consts::E);
        assert_eq!(ln(1.0), 0.0);
        assert_eq!(ln(2.0), core::f64::consts::LN_2);
        assert_eq!(ln(core::f64::consts::E), 1.0);
        assert_eq!(pow(4.0, 1.5), 8.0);
        assert_eq!(pow(2.0, 10.0), 1024.0);
        assert_eq!(pow(10.0, 2.0), 100.0);
        assert_eq!(pow(10.0, 15.0), 1e15);
        assert_eq!(pow(0.5, 2.0), 0.25);
        assert_eq!(pow(9.0, 0.5), 3.0);
        assert_eq!(pow(2.0, -1074.0), f64::from_bits(1));
        assert_eq!(pow(2.0, -1075.0), 0.0);
        assert_eq!(pow(2.0, 1023.0), pow2(1023));
        assert_eq!(pow(2.0, 1024.0), f64::INFINITY);
        assert_eq!(pow(-2.0, 3.0), -8.0);
        assert!(pow(-8.0, 1.0 / 3.0).is_nan());
        assert_eq!(pow(0.25, -0.5), 2.0);
        assert_eq!(pow(1e-5, 1.0), 1e-5);
        assert_eq!(pow(1.0 + f64::EPSILON, 2.0), 1.0 + 2.0 * f64::EPSILON);
    }

    #[test]
    fn edges_follow_c_and_python() {
        // The largest x with a finite e^x, and the smallest with e^x above 0.
        assert_eq!(exp(709.782712893384).to_bits(), 0x7fef_ffff_ffff_ff2a);
        assert_eq!(exp(709.782_712_893_384_1), f64::INFINITY);
        assert_eq!(exp(-745.133_219_101_941_1), f64::from_bits(1));
        assert_eq!(exp(-745.133_219_101_941_2), 0.0);
        assert_eq!(exp(f64::NEG_INFINITY), 0.0);
        assert!(exp(f64::NAN).is_nan());
        assert_eq!(ln(0.0), f64::NEG_INFINITY);
        assert!(ln(-1.0).is_nan());
        assert_eq!(ln(f64::INFINITY), f64::INFINITY);
        assert_eq!(ln(f64::from_bits(1)).to_bits(), 0xc087_4385_446d_71c3);
        assert_eq!(ln(f64::MAX).to_bits(), 0x4086_2e42_fefa_39ef);
        assert_eq!(py_pow(0.0, -1.0), None);
        assert_eq!(py_pow(-8.0, 0.5), None);
        assert_eq!(py_pow(10.0, 400.0), None);
        assert_eq!(py_pow(10.0, -400.0), Some(0.0));
        assert_eq!(py_pow(0.0, 0.0), Some(1.0));
        assert_eq!(py_pow(-1.0, 1e300), Some(1.0));
        assert_eq!(py_pow(-1.0, 3.0), Some(-1.0));
        assert_eq!(py_exp(710.0), None);
        assert_eq!(py_exp(-1000.0), Some(0.0));
        assert_eq!(py_log(0.0), None);
        assert_eq!(py_log(-0.0), None);
        assert_eq!(py_log(-2.0), None);
        assert_eq!(pow(0.0, -1.0), f64::INFINITY);
        assert_eq!(pow(-0.0, -1.0), f64::NEG_INFINITY);
        assert_eq!(pow(-0.0, 3.0).to_bits(), (-0.0f64).to_bits());
        assert_eq!(pow(f64::NEG_INFINITY, 3.0), f64::NEG_INFINITY);
        assert_eq!(pow(0.5, f64::INFINITY), 0.0);
        assert_eq!(pow(2.0, f64::NEG_INFINITY), 0.0);
        assert_eq!(pow(-1.0, f64::INFINITY), 1.0);
    }

    /// Answers worked out with 80 digits in Python's `decimal` and rounded
    /// once to a double: (x, the bits of e^x).
    const EXP_80_DIGITS: &[(f64, u64)] = &[
        (-0.5, 0x3fe3_68b2_fc6f_960a),
        (0.1, 0x3ff1_aec7_b35a_00d4),
        (-1e-9, 0x3fef_ffff_ff76_8fa1),
        (-123.456, 0x34cd_a9fb_9e4e_e720),
        (-708.5, 0x000e_6cf6_d088_97ac),
        (-740.0, 0x0000_0000_0000_0055),
        (5.0, 0x4062_8d38_9970_338f),
        (300.25, 0x5b01_fda3_eaeb_3d0e),
    ];

    #[test]
    fn exp_matches_eighty_digits() {
        for &(x, bits) in EXP_80_DIGITS {
            assert_eq!(exp(x).to_bits(), bits, "exp({x})");
        }
    }

    /// Answers worked out with 80 digits in Python's `decimal` and rounded
    /// once to a double: (x, y, the bits of x to the power y). The first is
    /// one Windows' C library gets six steps wrong on a new thread.
    const POW_80_DIGITS: &[(f64, f64, u64)] = &[
        (
            3.6263032905330346,
            -13.635209342237196,
            0x3e59_4365_1c7d_62af,
        ),
        (0.5, 0.3, 0x3fe9_fdf8_bcce_533e),
        (1.0001, 10000.0, 0x4005_bec3_4aab_bfd3),
        (7.25, -3.5, 0x3f4f_ef5c_1e6e_ecc8),
        (123456.789, 2.5, 0x4293_7b8d_b67e_5334),
        (0.001, 51.5, 0x1fdb_22af_d2cc_dc26),
        (2.5, -800.0, 0x0000_0000_0001_5f89),
    ];

    #[test]
    fn pow_matches_eighty_digits() {
        for &(x, y, bits) in POW_80_DIGITS {
            assert_eq!(pow(x, y).to_bits(), bits, "pow({x}, {y})");
        }
    }

    /// The same bits on every machine: 80,000 answers folded into one
    /// number (FNV-1a of their bits). The number is the fold of the answers
    /// Python's `decimal` gives at 80 digits, each rounded once to a double,
    /// for the same inputs. One answer one step off changes it.
    #[test]
    fn same_bits_on_every_machine() {
        let mut fold: u64 = 0xcbf2_9ce4_8422_2325;
        let mut add = |v: f64| {
            for byte in v.to_bits().to_le_bytes() {
                fold = (fold ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
            }
        };
        let mut rng = Lcg(13);
        for _ in 0..20_000 {
            add(exp(rng.between(-745.0, 709.0)));
            let m = rng.between(0.5, 1.0);
            let k = (rng.next() % 2000) as i32 - 1000;
            add(ln(times_pow2(m, k)));
            let (base, power) = (rng.between(0.0, 4.0), rng.between(-30.0, 30.0));
            add(pow(base, power));
            let (base, power) = (rng.between(0.0, 1e6), rng.between(-60.0, 60.0));
            add(pow(base, power));
        }
        assert_eq!(fold, 0x9250_e602_75ba_2720);
    }

    /// Against the system library: within one step, and the same bits
    /// nearly always. Both aim for the nearest double; the system library is
    /// now and then one step off. Not on Windows: its C library's `pow` can
    /// be several steps off, and even gives another answer on a new thread
    /// than on the first one, so there is nothing steady to compare with.
    /// The two tests above cover Windows.
    #[cfg(not(windows))]
    #[test]
    fn close_to_the_system_library() {
        let mut rng = Lcg(7);
        let mut same = 0;
        let total = 20_000;
        for _ in 0..total {
            let x = rng.between(-745.0, 709.0);
            let ours = exp(x);
            assert!(ulps(ours, x.exp()) <= 1, "exp({x}) {ours} {}", x.exp());
            same += usize::from(ours == x.exp());

            let y = rng.between(-40.0, 40.0).exp();
            assert!(ulps(ln(y), y.ln()) <= 1, "ln({y})");
            same += usize::from(ln(y) == y.ln());

            let base = rng.between(0.0, 4.0);
            let power = rng.between(-30.0, 30.0);
            let p = pow(base, power);
            assert!(ulps(p, base.powf(power)) <= 1, "pow({base}, {power})");
            same += usize::from(p == base.powf(power));
        }
        assert!(same * 1000 >= total * 3 * 998, "{same} of {}", total * 3);
    }

    #[test]
    fn exp_of_ln_comes_back() {
        // ln(x) is rounded once, and exp makes that small error larger by
        // the size of ln(x). So the way back is close, within that.
        let mut rng = Lcg(11);
        for _ in 0..5_000 {
            let x = rng.between(-690.0, 690.0).exp();
            let back = exp(ln(x));
            let allowed = (ln(x).abs() + 2.0) * f64::EPSILON;
            assert!(((back - x) / x).abs() <= allowed, "{x} {back}");
        }
    }

    #[test]
    fn ratio_rounds_once() {
        assert_eq!(ratio(1, 3), 1.0 / 3.0);
        assert_eq!(ratio(-1, 3), -1.0 / 3.0);
        assert_eq!(ratio(3_000_000, 1_000_000), 3.0);
        assert_eq!(ratio(1, 1_000_000), 1e-6);
        // Above 2^53 a plain conversion would round twice.
        assert_eq!(ratio(9_007_199_254_740_993, 1), 9_007_199_254_740_992.0);
        assert_eq!(ratio(9_007_199_254_740_995, 1), 9_007_199_254_740_996.0);
        assert_eq!(ratio(18_014_398_509_481_985, 2), 9_007_199_254_740_992.0);
        assert_eq!(ratio(18_014_398_509_481_987, 2), 9_007_199_254_740_994.0);
        let mut rng = Lcg(3);
        for _ in 0..10_000 {
            let n = (rng.next() >> 20) as i128 - (1 << 43);
            assert_eq!(ratio(n, 1_000_000), n as f64 / 1e6, "{n}");
        }
    }

    /// A long run against a file of answers made with Python's `decimal`,
    /// when `VOUCH_STEADY_CASES` names one: lines of `fn x y bits` in hex,
    /// with `y` 0 for `exp` and `ln`.
    #[test]
    fn matches_a_file_of_decimal_answers() {
        let Ok(path) = std::env::var("VOUCH_STEADY_CASES") else {
            return;
        };
        let text = std::fs::read_to_string(path).expect("read the cases");
        let mut wrong = Vec::new();
        let mut count = 0;
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 4 {
                continue;
            }
            let hex = |s: &str| u64::from_str_radix(s, 16).unwrap();
            let x = f64::from_bits(hex(parts[1]));
            let y = f64::from_bits(hex(parts[2]));
            let got = match parts[0] {
                "exp" => exp(x),
                "ln" => ln(x),
                "pow" => pow(x, y),
                other => panic!("unknown {other}"),
            };
            count += 1;
            if got.to_bits() != hex(parts[3]) {
                wrong.push(format!("{line} got {:016x}", got.to_bits()));
            }
        }
        assert!(count > 0);
        assert!(
            wrong.is_empty(),
            "{} of {count} differ: {:?}",
            wrong.len(),
            &wrong[..wrong.len().min(20)]
        );
    }
}
