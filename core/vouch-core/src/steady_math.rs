//! `exp`, `ln`, `pow`, `sin`, `cos`, `acos`, `sinh` and `cosh` with plus,
//! minus, times and divide only, so every language gets the same bits.
//!
//! Every system's maths library may differ in the last digit of `exp`,
//! `pow` or `sin`. A fading rate, a score, a predicted orbit position or a
//! beam angle that is worked out again somewhere else must give the same
//! answer, so these functions call no maths library.
//!
//! Each value is worked out with about 32 digits, as a pair of doubles: the
//! second holds what the first could not. The pair is rounded to one double
//! only at the end. That is nearly always the nearest double to the true
//! value. When the true value is almost exactly halfway between two doubles,
//! 32 digits cannot tell which side it is on, and the answer can be the
//! double next to the nearest one: one step off, never more in any check so
//! far. Known cases are `pow(0.9999999999999999, -1)`, `pow(f64::MAX, 0.5)`,
//! `exp(2^-53)` and `cosh(2.5809568279517847e-08)`. What matters here is
//! that the answer is the same on every machine, and it is. Where a
//! function below says "the nearest double", read it with this in mind.
//!
//! A value that is a double, such as 4 to the power 1.5, comes out exactly
//! (8), and a power exactly halfway between two doubles (94906267 squared)
//! goes to the even one, as C's `pow` does.
//!
//! Python's `vouch/_steady_math.py` works out the same values with `decimal`
//! at 80 digits, so it gives the nearest double also in the rare cases above
//! and is one step away from this file there. In checks against it,
//! 239,882 random cases of `exp`, `ln` and `pow`, and 1,920,000 of `sin`,
//! `cos`, `acos`, `sinh`, `cosh` and the `f32` versions the sound mark uses,
//! had the same bits. The values that decide something (a fading trust
//! weight against a threshold) are compared bit for bit in the test vectors.
//! There is no `std` here: the `no_std` build gives the same bits.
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

/// `x` (above zero and finite) as an odd whole number times 2 to a power.
fn odd_and_power(x: f64) -> (u64, i32) {
    let bits = x.to_bits();
    let field = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (m, e) = if field == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), field - 1075)
    };
    let zeros = m.trailing_zeros();
    (m >> zeros, e + zeros as i32)
}

/// The whole square root of `n` (below 2^53), when `n` is a perfect square.
fn exact_sqrt(n: u64) -> Option<u64> {
    let r = crate::float::sqrt(n as f64) as u64;
    (r.saturating_sub(1)..=r + 1).find(|&c| c.checked_mul(c) == Some(n))
}

/// `x` to the power `y` as an odd whole number times 2 to a power, when the
/// answer is exactly that and the whole number is below 2^64. `x` above
/// zero and finite, `y` finite and not 0.
///
/// A power can land exactly halfway between two doubles (94906267 squared
/// is one), and then only the exact value says which way to round: ties go
/// to the even one. Every such answer is caught here. With `x = m 2^e` (`m`
/// odd) and `y = n / 2^k` (`n` odd), `x^y` is a whole number times a power
/// of two only when `m` is a perfect `2^k`-th power, `r^(2^k)`, and then it
/// is `r^n 2^(e y)`. A negative `y` is exact only for `m = 1`.
fn exact_pow(x: f64, y: f64) -> Option<(u64, i32)> {
    let (m, e) = odd_and_power(x);
    // y = n * 2^p, n odd.
    let (ny, py) = odd_and_power(y.abs());
    if y < 0.0 && m != 1 {
        return None;
    }
    // Take the 2^k-th root of m, k = -p, when y is not whole.
    let mut r = m;
    let mut shift_e = i64::from(e);
    if py < 0 {
        let k = -py;
        if k > 6 && r != 1 {
            return None; // 3^(2^6) is far above 2^53
        }
        for _ in 0..k.min(64) {
            if r != 1 {
                r = exact_sqrt(r)?;
            }
            if shift_e % 2 != 0 {
                return None; // 2 to a power that is not whole
            }
            shift_e /= 2;
        }
    } else if py > 64 {
        // y is a whole number of 2^65 or more: far outside a double's range
        // for any x but 1.
        return None;
    }
    // The power: r^(n * 2^max(p, 0)), and 2^(shift_e * n * 2^max(p, 0)).
    let whole = if py > 0 {
        u128::from(ny) << py
    } else {
        u128::from(ny)
    };
    let mut odd: u128 = 1;
    if r != 1 {
        if whole > 64 {
            return None; // at least 3^65, above 2^64
        }
        for _ in 0..whole {
            odd *= u128::from(r);
            if odd >> 64 != 0 {
                return None;
            }
        }
    }
    // Far outside a double's range the guesses in `pow` already decide.
    let power = (shift_e as i128).checked_mul(whole as i128)?;
    let power = if y < 0.0 { -power } else { power };
    if !(-1300..=1300).contains(&power) {
        return None;
    }
    Some((odd as u64, power as i32))
}

/// `m 2^e` rounded once to a float with `precision` bits whose smallest
/// normal power is `min_power` (53 and -1022 for a double, 24 and -126 for
/// an `f32`), ties to even, below the normal range on its own grid. The
/// answer is `keep 2^power`, with `keep` that float's whole number.
fn round_exact(m: u64, e: i32, precision: i32, min_power: i32) -> (u64, i32) {
    let bits = 64 - m.leading_zeros() as i32;
    let top = e + bits - 1;
    // Fewer bits below the normal range.
    let keep_bits = precision - (min_power - top).max(0);
    let drop = bits - keep_bits;
    if drop <= 0 {
        return (m, e);
    }
    if drop > 65 {
        return (0, e); // below half the smallest step
    }
    let wide = u128::from(m);
    let mut keep = wide >> drop;
    let rest = wide & ((1u128 << drop) - 1);
    let half = 1u128 << (drop - 1);
    if rest > half || (rest == half && keep & 1 == 1) {
        keep += 1;
    }
    (keep as u64, e + drop)
}

/// The nearest double to `m 2^e`.
fn exact_to_f64(m: u64, e: i32) -> f64 {
    let (keep, power) = round_exact(m, e, 53, -1022);
    // keep is below 2^54 and fits the grid, so only overflow can change it.
    times_pow2(keep as f64, power)
}

/// `x` to the power `y`, for `x` above zero, finite and not 1, and `y` finite
/// and not 0.
fn pow_positive(x: f64, y: f64) -> f64 {
    if let Some((m, e)) = exact_pow(x, y) {
        return exact_to_f64(m, e);
    }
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

// ---------------------------------------------------------------------------
// sin, cos, acos, sinh and cosh, the same way: about 32 digits as a pair of
// doubles, rounded once at the end.
// ---------------------------------------------------------------------------

/// pi to about 33 digits: the nearest double, and the rest.
const PI: Pair = Pair {
    hi: core::f64::consts::PI,
    lo: 1.224_646_799_147_353_2e-16,
};

/// pi / 2 to about 33 digits.
const HALF_PI: Pair = Pair {
    hi: core::f64::consts::FRAC_PI_2,
    lo: 6.123_233_995_736_766e-17,
};

/// The first 1,344 bits of 2 / pi, after the point. A double is below
/// 2^1024, and finding where it sits on the circle reads at most 1,226 of
/// them.
const TWO_OVER_PI: [u64; 21] = [
    0xa2f9_836e_4e44_1529,
    0xfc27_57d1_f534_ddc0,
    0xdb62_9599_3c43_9041,
    0xfe51_63ab_debb_c561,
    0xb724_6e3a_424d_d2e0,
    0x0649_2eea_09d1_921c,
    0xfe1d_eb1c_b129_a73e,
    0xe882_35f5_2ebb_4484,
    0xe99c_7026_b45f_7e41,
    0x3991_d639_8353_39f4,
    0x9c84_5f8b_bdf9_283b,
    0x1ff8_97ff_de05_980f,
    0xef2f_118b_5a0a_6d1f,
    0x6d36_7ecf_27cb_09b7,
    0x4f46_3f66_9e5f_ea2d,
    0x7527_bac7_ebe5_f17b,
    0x3d07_39f7_8a52_92ea,
    0x6bfb_5fb1_1f8d_5d08,
    0x5603_3046_fc7b_6bab,
    0xf0cf_bc20_9af4_361d,
    0xa9e3_9161_5ee6_1b08,
];

/// 64 bits of 2 / pi from bit `p` after the point (`p` 0 is the bit worth
/// 1/2). Bits before the point, at a negative `p`, are 0.
fn two_over_pi_bits(p: i32) -> u64 {
    let word = |i: i32| -> u64 {
        if (0..TWO_OVER_PI.len() as i32).contains(&i) {
            TWO_OVER_PI[i as usize]
        } else {
            0
        }
    };
    let (w, s) = (p.div_euclid(64), p.rem_euclid(64) as u32);
    if s == 0 {
        word(w)
    } else {
        (word(w) << s) | (word(w + 1) >> (64 - s))
    }
}

/// 64 bits of a 320-bit number (five words, lowest first) from bit `lo` up.
fn bits_at(n: &[u64; 5], lo: i32) -> u64 {
    let word = |i: i32| -> u64 {
        if (0..5).contains(&i) {
            n[i as usize]
        } else {
            0
        }
    };
    let (w, s) = (lo.div_euclid(64), lo.rem_euclid(64) as u32);
    if s == 0 {
        word(w)
    } else {
        (word(w) >> s) | (word(w + 1) << (64 - s))
    }
}

/// Where `x` sits on the circle: `x = (4j + q) pi/2 + r` for a whole `j`,
/// with `q` from 0 to 3 and `r` from -pi/4 to pi/4. `x` must be finite and
/// above pi/4.
///
/// `x` is a whole number `m` times 2^`e`. Times 2/pi, only the bits of 2/pi
/// from about bit `e` on can reach below 4, so those 256 bits are multiplied
/// by `m` in whole numbers, with nothing rounded. What is left out is below
/// 2^-200 of a quarter turn, while the closest a double comes to a multiple
/// of pi/2 is about 2^-62 (x = 6381956970095103 * 2^797), so `r` keeps all
/// its digits.
fn reduce(x: f64) -> (u32, Pair) {
    let bits = x.to_bits();
    let field = ((bits >> 52) & 0x7ff) as i32;
    let m = (bits & ((1u64 << 52) - 1)) | (1u64 << 52); // x above pi/4 is normal
    let e = field - 1075;
    // Window: 256 bits of 2/pi from bit e - 2, as four words, lowest first.
    let p0 = e - 2;
    let w = [
        two_over_pi_bits(p0 + 192),
        two_over_pi_bits(p0 + 128),
        two_over_pi_bits(p0 + 64),
        two_over_pi_bits(p0),
    ];
    // m * window, exactly.
    let mut prod = [0u64; 5];
    let mut carry: u128 = 0;
    for (out, word) in prod.iter_mut().zip(w) {
        let t = u128::from(m) * u128::from(word) + carry;
        *out = t as u64;
        carry = t >> 64;
    }
    prod[4] = carry as u64;
    // x * 2/pi = prod / 2^254, plus a multiple of 4. Bits 254 and 255 are
    // the quarter; the 254 below them are the fraction.
    let mut q = ((prod[3] >> 62) & 3) as u32;
    let mut frac = prod;
    frac[3] &= (1u64 << 62) - 1;
    frac[4] = 0;
    let mut negative = false;
    if frac[3] >> 61 != 0 {
        // The fraction is at least 1/2: count it from the next quarter, as
        // 2^254 minus itself.
        q = (q + 1) & 3;
        negative = true;
        let mut borrow = 0u64;
        for word in frac.iter_mut().take(4) {
            let (v, b1) = 0u64.overflowing_sub(*word);
            let (v, b2) = v.overflowing_sub(borrow);
            *word = v;
            borrow = u64::from(b1 || b2);
        }
        frac[3] &= (1u64 << 62) - 1;
    }
    // The top bit of the fraction, then three runs of 53 bits from there,
    // added as doubles: about 159 bits, more than a pair holds.
    let top = (0..4)
        .rev()
        .find(|&i| frac[i] != 0)
        .map(|i| i as i32 * 64 + 63 - frac[i].leading_zeros() as i32);
    let Some(top) = top else {
        return (q, Pair::of(0.0)); // a multiple of pi/2: no double is one
    };
    let mut f = Pair::of(0.0);
    for run in 0..3 {
        let lo = top - 52 - 53 * run;
        let chunk = bits_at(&frac, lo) & ((1u64 << 53) - 1);
        f = add_f(f, times_pow2(chunk as f64, lo - 254));
    }
    let r = mul(f, HALF_PI);
    (q, if negative { r.neg() } else { r })
}

/// sin r for r from -pi/4 to pi/4: r (1 - r^2/(2*3) (1 - r^2/(4*5) (...))).
/// Sixteen terms leave less than 1e-40 out.
fn sin_series(r: Pair) -> Pair {
    let z = mul(r, r);
    let mut t = Pair::of(1.0);
    for n in (1..=16).rev() {
        let d = f64::from((2 * n) * (2 * n + 1));
        t = add_f(div_f(mul(z, t), d).neg(), 1.0);
    }
    mul(r, t)
}

/// cos r for r from -pi/4 to pi/4: 1 - r^2/(1*2) (1 - r^2/(3*4) (...)).
fn cos_series(r: Pair) -> Pair {
    let z = mul(r, r);
    let mut t = Pair::of(1.0);
    for n in (1..=16).rev() {
        let d = f64::from((2 * n - 1) * (2 * n));
        t = add_f(div_f(mul(z, t), d).neg(), 1.0);
    }
    t
}

/// sin `x` (`sine` true) or cos `x`, as a pair. `x` must be finite.
fn sin_cos_pair(x: f64, sine: bool) -> Pair {
    let a = x.abs();
    let (q, r) = if a <= core::f64::consts::FRAC_PI_4 {
        (0, Pair::of(a))
    } else {
        reduce(a)
    };
    // sin(q pi/2 + r) and cos(q pi/2 + r), by quarter.
    let (v, flip) = match (sine, q) {
        (true, 0) => (sin_series(r), false),
        (true, 1) => (cos_series(r), false),
        (true, 2) => (sin_series(r), true),
        (true, _) => (cos_series(r), true),
        (false, 0) => (cos_series(r), false),
        (false, 1) => (sin_series(r), true),
        (false, 2) => (cos_series(r), true),
        (false, _) => (sin_series(r), false),
    };
    // sin is odd, cos is even.
    let flip = flip != (sine && x.is_sign_negative());
    if flip {
        v.neg()
    } else {
        v
    }
}

/// sin `x`, the nearest double. Not a number for infinity, as C's `sin`.
pub(crate) fn sin(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }
    sin_cos_pair(x, true).value()
}

/// cos `x`, the nearest double. Not a number for infinity, as C's `cos`.
pub(crate) fn cos(x: f64) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }
    sin_cos_pair(x, false).value()
}

/// The square root of a double, as a pair. `v` must be 0 or above.
fn sqrt_pair(v: f64) -> Pair {
    let s = crate::float::sqrt(v);
    if s == 0.0 {
        return Pair::of(s);
    }
    // v - s^2 exactly, then one Newton step.
    let p = two_prod(s, s);
    let rest = (v - p.hi) - p.lo;
    quick_two_sum(s, rest / (2.0 * s))
}

/// asin `s` for `s` from -1/2 to 1/2: the sum of
/// (2n)! / (4^n (n!)^2 (2n + 1)) s^(2n+1). Sixty terms leave less than
/// 1e-37 out.
fn asin_series(s: Pair) -> Pair {
    let z = mul(s, s);
    let mut term = s;
    let mut total = s;
    for n in 1..=60 {
        let odd = f64::from(2 * n - 1);
        term = div_f(
            mul_f(mul(term, z), odd * odd),
            f64::from((2 * n) * (2 * n + 1)),
        );
        total = add(total, term);
    }
    total
}

/// acos `x`, the nearest double, from 0 to pi. Not a number outside -1 to
/// 1, as C's `acos`.
pub(crate) fn acos(x: f64) -> f64 {
    if x.is_nan() || !(-1.0..=1.0).contains(&x) {
        return f64::NAN;
    }
    let v = if x.abs() <= 0.5 {
        sub(HALF_PI, asin_series(Pair::of(x)))
    } else if x > 0.0 {
        // acos x = 2 asin(sqrt((1 - x)/2)); 1 - x is exact from 1/2 up.
        scale(asin_series(sqrt_pair((1.0 - x) * 0.5)), 2.0)
    } else {
        // acos x = pi - 2 asin(sqrt((1 + x)/2)).
        sub(PI, scale(asin_series(sqrt_pair((1.0 + x) * 0.5)), 2.0))
    };
    v.value()
}

/// sinh `x` from its series, for `x` from -1 to 1:
/// x (1 + x^2/(2*3) (1 + x^2/(4*5) (...))). Eighteen terms leave less than
/// 1e-40 out.
fn sinh_series(x: f64) -> Pair {
    let r = Pair::of(x);
    let z = mul(r, r);
    let mut t = Pair::of(1.0);
    for n in (1..=18).rev() {
        let d = f64::from((2 * n) * (2 * n + 1));
        t = add_f(div_f(mul(z, t), d), 1.0);
    }
    mul(r, t)
}

/// (e^a + e^-a)/2 (`plus`) or (e^a - e^-a)/2, for `a` from 0 to 711, as the
/// nearest double.
fn half_sum_of_exps(a: f64, plus: bool) -> f64 {
    // e^a = y 2^k, so the answer is (y + or - (1/y) 2^(-2k)) 2^(k - 1).
    let (y, k) = exp_parts(Pair::of(a));
    let mut v = y;
    // Past k = 60 the second part is below 2^-120 of the first.
    if k <= 60 {
        let back = scale(div(Pair::of(1.0), y), pow2(-2 * k));
        v = if plus { add(y, back) } else { sub(y, back) };
    }
    round_scaled(v, k - 1)
}

/// sinh `x`, the nearest double: infinity past the largest double.
pub(crate) fn sinh(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x; // not a number, plus or minus infinity, and plus or minus 0
    }
    let a = x.abs();
    let v = if a < 1.0 {
        sinh_series(a).value()
    } else if a > 711.0 {
        f64::INFINITY
    } else {
        half_sum_of_exps(a, false)
    };
    if x < 0.0 {
        -v
    } else {
        v
    }
}

/// cosh `x`, the nearest double: infinity past the largest double.
pub(crate) fn cosh(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    let a = x.abs();
    if a > 711.0 {
        return f64::INFINITY;
    }
    half_sum_of_exps(a, true)
}

/// The nearest `f32` to `p.hi + p.lo`. `p.hi` is the nearest double to the
/// sum, so only a `p.hi` exactly halfway between two `f32`s needs `p.lo`.
fn round_f32(p: Pair) -> f32 {
    let f = p.hi as f32;
    let back = f64::from(f);
    if back == p.hi || p.lo == 0.0 || !f.is_finite() {
        return f;
    }
    let up = p.hi > back;
    // The next f32 on the far side of p.hi.
    let g = if f == 0.0 {
        let tiny = f32::from_bits(1);
        if up {
            tiny
        } else {
            -tiny
        }
    } else if up == (f > 0.0) {
        f32::from_bits(f.to_bits() + 1)
    } else {
        f32::from_bits(f.to_bits() - 1)
    };
    if (back + f64::from(g)) * 0.5 != p.hi {
        return f;
    }
    // p.hi is exactly halfway: the true value is past it when p.lo points
    // the same way.
    if (p.lo > 0.0) == up {
        g
    } else {
        f
    }
}

/// sin `x` for an `f32`, the nearest `f32`.
pub(crate) fn sin_f32(x: f32) -> f32 {
    if !x.is_finite() {
        return f32::NAN;
    }
    round_f32(sin_cos_pair(f64::from(x), true))
}

/// cos `x` for an `f32`, the nearest `f32`.
pub(crate) fn cos_f32(x: f32) -> f32 {
    if !x.is_finite() {
        return f32::NAN;
    }
    round_f32(sin_cos_pair(f64::from(x), false))
}

/// `x` to the power `y` for `f32`s, the nearest `f32`, with the special
/// cases of C99's `powf`.
pub(crate) fn pow_f32(x: f32, y: f32) -> f32 {
    let (xd, yd) = (f64::from(x), f64::from(y));
    if !(x > 0.0 && x.is_finite() && x != 1.0 && y.is_finite() && y != 0.0) {
        // A negative base to a whole power: the size, then the sign.
        if x < 0.0 && x.is_finite() && y.is_finite() && yd == trunc(yd) && y != 0.0 {
            let magnitude = pow_f32(-x, y);
            return if is_odd_whole(yd) {
                -magnitude
            } else {
                magnitude
            };
        }
        // The rest are special cases with exact answers: 1, 0, infinity or
        // not a number.
        return pow(xd, yd) as f32;
    }
    if let Some((m, e)) = exact_pow(xd, yd) {
        let (keep, power) = round_exact(m, e, 24, -126);
        // Exact as a double; an f32 overflows to infinity, as it should.
        return times_pow2(keep as f64, power) as f32;
    }
    let l = ln_pair(xd);
    let guess = l.hi * yd;
    // e^89 is above the largest f32; e^-104 is below half the smallest.
    if guess > 89.0 {
        return f32::INFINITY;
    }
    if guess < -104.0 {
        return 0.0;
    }
    let (v, k) = exp_parts(mul_f(l, yd));
    round_f32(scale(v, pow2(k)))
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

    #[test]
    fn trig_special_values() {
        assert_eq!(sin(0.0).to_bits(), 0);
        assert_eq!(sin(-0.0).to_bits(), (-0.0f64).to_bits());
        assert_eq!(cos(0.0), 1.0);
        assert_eq!(cos(-0.0), 1.0);
        assert!(sin(f64::INFINITY).is_nan());
        assert!(cos(f64::NEG_INFINITY).is_nan());
        assert!(sin(f64::NAN).is_nan());
        assert_eq!(sin(1e-300), 1e-300);
        assert_eq!(sin(f64::from_bits(1)), f64::from_bits(1));
        assert_eq!(sin(-1e-300), -1e-300);
        assert_eq!(acos(1.0), 0.0);
        assert_eq!(acos(-1.0), core::f64::consts::PI);
        assert_eq!(acos(0.0), core::f64::consts::FRAC_PI_2);
        assert!(acos(1.000_000_000_000_000_2).is_nan());
        assert!(acos(-1.5).is_nan());
        assert!(acos(f64::NAN).is_nan());
        assert_eq!(sinh(0.0).to_bits(), 0);
        assert_eq!(sinh(-0.0).to_bits(), (-0.0f64).to_bits());
        assert_eq!(sinh(1e-300), 1e-300);
        assert_eq!(sinh(800.0), f64::INFINITY);
        assert_eq!(sinh(-800.0), f64::NEG_INFINITY);
        assert_eq!(sinh(f64::NEG_INFINITY), f64::NEG_INFINITY);
        assert_eq!(cosh(0.0), 1.0);
        assert_eq!(cosh(-800.0), f64::INFINITY);
        assert_eq!(cosh(f64::NEG_INFINITY), f64::INFINITY);
        assert!(cosh(f64::NAN).is_nan());
        // Just past the largest double, and just below it.
        assert_eq!(sinh(710.475_860_073_944), f64::INFINITY);
        assert!(cosh(710.475_860_073_943).is_finite());
        assert!(sin_f32(f32::INFINITY).is_nan());
        assert_eq!(pow_f32(2.0, 128.0), f32::INFINITY);
        assert_eq!(pow_f32(2.0, -149.0), f32::from_bits(1));
        assert_eq!(pow_f32(2.0, -151.0), 0.0);
        assert_eq!(pow_f32(-2.0, 3.0), -8.0);
        assert_eq!(pow_f32(4.0, 0.5), 2.0);
        assert!(pow_f32(-2.0, 0.5).is_nan());
        assert_eq!(pow_f32(0.0, -1.0), f32::INFINITY);
    }

    /// Answers worked out in Python's `decimal` with 100 digits or more and
    /// rounded once to a double: (function, x, the bits of the answer).
    /// Some are where a system library is a step off: cos of the double
    /// closest to a multiple of pi/2, sinh 2, cosh 710.4.
    #[allow(clippy::type_complexity)]
    const TRIG_DECIMAL: &[(fn(f64) -> f64, f64, u64)] = &[
        (sin, 5.319_372_648_326_541e255, 0x3ff0_0000_0000_0000),
        (cos, 5.319_372_648_326_541e255, 0xbc21_4ae7_2e6b_a22f),
        (cos, core::f64::consts::FRAC_PI_2, 0x3c91_a626_3314_5c07),
        (sin, core::f64::consts::PI, 0x3ca1_a626_3314_5c07),
        (sin, 1e22, 0xbfeb_453a_b76b_f397),
        (cos, f64::MAX, 0xbfef_ffe6_2ecf_ab75),
        (sin, core::f64::consts::FRAC_PI_4, 0x3fe6_a09e_667f_3bcc),
        (cos, 0.785_398_163_397_448_4, 0x3fe6_a09e_667f_3bcc),
        (acos, 0.999_999_999_999_999_9, 0x3e50_0000_0000_0000),
        (acos, -0.999_999_999_999_999_9, 0x4009_21fb_5244_2d18),
        (acos, 0.5, 0x3ff0_c152_382d_7366),
        (acos, -0.500_000_000_000_000_1, 0x4000_c152_382d_7366),
        (acos, 1e-300, 0x3ff9_21fb_5444_2d18),
        (sinh, 2.0, 0x400d_03cf_63b6_e19f),
        (sinh, 710.475_860_073_943, 0x7fef_ffff_ffff_dd3b),
        (cosh, 710.4, 0x7fed_a98a_7371_610b),
        (cosh, 1e-8, 0x3ff0_0000_0000_0000),
        (sinh, 0.999_999_999_999_999_9, 0x3ff2_cd9f_c44e_b982),
    ];

    #[test]
    fn trig_matches_python_decimal() {
        assert_eq!(
            5.319_372_648_326_541e255,
            times_pow2(6_381_956_970_095_103.0, 797)
        );
        for (i, &(f, x, bits)) in TRIG_DECIMAL.iter().enumerate() {
            assert_eq!(f(x).to_bits(), bits, "case {i}: x = {x}");
        }
        assert_eq!(sin_f32(1000.0).to_bits(), 0x3f53_ae61);
        assert_eq!(cos_f32(core::f32::consts::FRAC_PI_2).to_bits(), 0xb33b_bd2e);
        assert_eq!(pow_f32(10.0, -0.5).to_bits(), 0x3ea1_e89b);
        assert_eq!(pow_f32(10.0, -2.4).to_bits(), 0x3b82_73a5);
        assert_eq!(pow_f32(10.0, -2.25).to_bits(), 0x3bb8_449c);
        assert_eq!(pow_f32(10.0, -2.1).to_bits(), 0x3c02_248c);
    }

    /// Powers that land exactly halfway between two doubles (or two `f32`s)
    /// round to the even one, as C's `pow` and Python do.
    #[test]
    fn exact_halfway_powers_go_to_even() {
        // 94906267^2 = 2^53 + 71132411... is odd with 54 bits: halfway.
        assert_eq!(pow(94_906_267.0, 2.0).to_bits(), 0x4340_0000_07c8_4bec);
        assert_eq!(pow(-94_906_267.0, 2.0).to_bits(), 0x4340_0000_07c8_4bec);
        // (262143^2)^1.5 = 262143^3, also halfway.
        assert_eq!(pow(68_718_952_449.0, 1.5).to_bits(), 0x434f_ffe8_0006_0000);
        // 3^5 2^-1075 is halfway between two of the smallest steps.
        assert_eq!(pow(3.0 * pow2(-215), 5.0), 122.0 * pow2(-1022) * pow2(-52));
        assert_eq!(pow_f32(4097.0, 2.0), 16_785_408.0);
        assert_eq!(pow_f32(-4097.0, 2.0), 16_785_408.0);
        // Every odd 27-bit square from 2^53 up is halfway: a long run of them.
        let mut rng = Lcg(23);
        for _ in 0..5_000 {
            let m = (rng.next() % (134_217_728 - 94_906_266) + 94_906_266) | 1;
            let square = u128::from(m) * u128::from(m);
            // Ties to even, by hand: drop the last bit, round to even.
            let (half, last) = (square >> 1, square & 1);
            let want = if last == 1 && half & 1 == 1 {
                half + 1
            } else {
                half
            };
            let want = want as f64 * 2.0;
            assert_eq!(pow(m as f64, 2.0), want, "{m}^2");
            assert_eq!(
                pow(m as f64 / 1024.0, 2.0),
                want / 1_048_576.0,
                "({m}/1024)^2"
            );
        }
        // Exact powers that are doubles stay exact.
        assert_eq!(pow(0.25, -1.5), 8.0);
        assert_eq!(pow(81.0, 0.25), 3.0);
        assert_eq!(pow(1.0 / 81.0, 0.75), 1.0 / 27.0);
        assert_eq!(pow(4.0, 1e300), f64::INFINITY);
        assert_eq!(pow(0.5, 1e300), 0.0);
    }

    /// 2,000 rounds of sin, cos, acos, sinh, cosh and the `f32` ones, folded
    /// into one number. `tests/test_steady_math.py` folds the same inputs
    /// through `vouch/_steady_math.py` and gets the same number, so Python
    /// and the core agree to the last bit.
    #[test]
    fn trig_same_bits_as_python() {
        let mut fold: u64 = 0xcbf2_9ce4_8422_2325;
        let mut add = |v: f64| {
            for byte in v.to_bits().to_le_bytes() {
                fold = (fold ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
            }
        };
        let mut rng = Lcg(17);
        for _ in 0..2_000 {
            let x = rng.between(-10.0, 10.0);
            add(sin(x));
            add(cos(x));
            let m = rng.between(0.5, 1.0);
            let k = (rng.next() % 1084) as i32 - 60;
            let big = times_pow2(m, k);
            add(sin(big));
            add(cos(big));
            add(acos(rng.between(-1.0, 1.0)));
            let h = rng.between(-712.0, 712.0);
            add(sinh(h));
            add(cosh(h));
            let s = rng.between(-2.0, 2.0);
            add(sinh(s));
            add(cosh(s));
            let f = rng.between(-1000.0, 1000.0) as f32;
            add(f64::from(sin_f32(f)));
            add(f64::from(cos_f32(f)));
            let (b, p) = (
                rng.between(0.0, 100.0) as f32,
                rng.between(-20.0, 20.0) as f32,
            );
            add(f64::from(pow_f32(b, p)));
        }
        assert_eq!(fold, 0x6f66_4e9f_d860_7a6a);
    }

    /// Against the system library: within one step. Not on Windows, for the
    /// reason given above.
    #[cfg(not(windows))]
    #[test]
    fn trig_close_to_the_system_library() {
        let mut rng = Lcg(19);
        for _ in 0..20_000 {
            let x = rng.between(-100.0, 100.0);
            assert!(ulps(sin(x), x.sin()) <= 1, "sin({x})");
            assert!(ulps(cos(x), x.cos()) <= 1, "cos({x})");
            let c = rng.between(-1.0, 1.0);
            assert!(ulps(acos(c), c.acos()) <= 1, "acos({c})");
            let h = rng.between(-700.0, 700.0);
            assert!(ulps(sinh(h), h.sinh()) <= 2, "sinh({h})");
            assert!(ulps(cosh(h), h.cosh()) <= 2, "cosh({h})");
        }
    }

    /// A long run against a file of answers made with Python's `decimal`,
    /// when `VOUCH_STEADY_CASES` names one: lines of `fn x y bits` in hex,
    /// with `y` 0 for the functions of one number. `sinf`, `cosf` and `powf`
    /// take and give `f32`s, written as the doubles they equal.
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
                "sin" => sin(x),
                "cos" => cos(x),
                "acos" => acos(x),
                "sinh" => sinh(x),
                "cosh" => cosh(x),
                "sinf" => f64::from(sin_f32(x as f32)),
                "cosf" => f64::from(cos_f32(x as f32)),
                "powf" => f64::from(pow_f32(x as f32, y as f32)),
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
