//! Native instants (design 3.8, "Typed wrappers", and section 9's
//! `instantText`; round 16 F16-4).
//!
//! A typed wrapper never does time arithmetic on a native instant, never
//! rounds or floors it, and never writes time text itself. It reads the
//! instant's exact stored value and sends that value, its unit and its epoch
//! here. The core computes the exact instant, floors it once to the
//! nanosecond toward the past, never rounds, and writes it in UTC with `Z`.
//! Flooring keeps every comparison with a whole-second bound exact; rounding
//! can move an instant onto a bound (a C++ `double` count of minutes that
//! `std::chrono::floor` turns into the window's first second).
//!
//! The value is an exact integer count, or the bits of an IEEE 754 binary64
//! or binary32 count. A float is read from its bits as the exact number it
//! is, `m * 2^e`, so nothing here uses floating-point arithmetic. The instant
//! is `value * num / den + epochSeconds` seconds, computed in 256-bit
//! integers and floored once. Every product an instant in range needs fits
//! in 256 bits, and a product that does not fit is far outside the range, so
//! the answer is always exact or `time_invalid`, never rounded.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Map, Value};

use super::instant::{format_target_time, MAX_NS, MIN_NS, NS};
use super::{join, read_int, type_name, TimeError, TimeResult};

/// The earliest `epochSeconds`, 0001-01-01T00:00:00Z.
pub const MIN_EPOCH_SECONDS: i64 = -62_135_596_800;
/// The latest `epochSeconds`, 9999-12-31T23:59:59Z.
pub const MAX_EPOCH_SECONDS: i64 = 253_402_300_799;

/// The members of an `instantText` request.
const MEMBERS: [&str; 5] = ["binary32", "binary64", "count", "epochSeconds", "unit"];
/// The three value members, exactly one of which a request gives.
const VALUE_MEMBERS: [&str; 3] = ["count", "binary64", "binary32"];

/// A native instant's stored value, exactly as the wrapper reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeValue {
    /// An exact integer count of units (`count`).
    Count(i128),
    /// The bits of an IEEE 754 binary64 count of units (`binary64`).
    Binary64(u64),
    /// The bits of an IEEE 754 binary32 count of units (`binary32`).
    Binary32(u32),
}

impl NativeValue {
    /// The request member that carries this kind of value.
    pub fn member(&self) -> &'static str {
        match self {
            NativeValue::Count(_) => "count",
            NativeValue::Binary64(_) => "binary64",
            NativeValue::Binary32(_) => "binary32",
        }
    }

    fn shown(&self) -> String {
        match self {
            NativeValue::Count(c) => format!("count {c}"),
            NativeValue::Binary64(b) => format!("binary64 {b:016x}"),
            NativeValue::Binary32(b) => format!("binary32 {b:08x}"),
        }
    }
}

/// A native instant: its value, its unit as a numerator and a denominator in
/// seconds (each from 1 to 2^63 - 1), and its epoch in seconds since
/// 1970-01-01T00:00:00Z. A C++ `sys_time<duration<double, ratio<60>>>` is a
/// `Binary64` value with unit `(60, 1)` and epoch 0; a .NET `DateTimeOffset`
/// is a `Count` of ticks with unit `(1, 10_000_000)` and epoch
/// `-62_135_596_800`; a Swift `Date` is a `Binary64` with unit `(1, 1)` and
/// epoch `978_307_200`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeInstant {
    pub value: NativeValue,
    pub unit: (i64, i64),
    pub epoch_seconds: i64,
}

/// `instantText` (section 9): read the request, compute the instant, and
/// write it as a target time in UTC with `Z` and a fraction with no trailing
/// zeros. The JSON entry answers `{"ok": <this text>}`. The record's API
/// entry is [`crate::engagement::record::instant_text`], which carries this
/// refusal unchanged.
pub fn instant_text(request: &Value) -> TimeResult<String> {
    crate::nesting::deep_guard!(Err(super::too_deep("")); request);
    native_instant_text(&parse_native_instant(request)?)
}

/// Read an `instantText` request: exactly one of `count` (a decimal integer
/// string, an optional `-`, no leading zero), `binary64` (16 lowercase hex
/// digits) or `binary32` (8 lowercase hex digits); `unit`, a list of two
/// integers from 1 to 2^63 - 1; and `epochSeconds`, an integer from
/// [`MIN_EPOCH_SECONDS`] to [`MAX_EPOCH_SECONDS`], 0 when left out.
///
/// Refusals, in this order: a request that is not an object (`wrong_type`
/// at `""`); a member not in that list (`unknown_member`, the first in byte
/// order); none of the three value members (`wrong_type` at `""`), or more
/// than one (`wrong_type` at the first of them in the order `count`,
/// `binary64`, `binary32`); a malformed value, `unit` or `epochSeconds`
/// (`wrong_type` at its path); no `unit` (`missing_member` at `/unit`). A
/// well-formed `count` too large for 128 bits is `time_invalid`: it names an
/// instant far outside the range whatever the unit, since a unit is at least
/// 2^-63 seconds.
pub fn parse_native_instant(request: &Value) -> TimeResult<NativeInstant> {
    crate::nesting::deep_guard!(Err(super::too_deep("")); request);
    let Value::Object(m) = request else {
        return Err(TimeError::new(
            "wrong_type",
            "",
            format!(
                "an instantText request is an object, not {}",
                type_name(request)
            ),
        ));
    };
    first_unknown(m)?;
    let present: Vec<&str> = VALUE_MEMBERS
        .iter()
        .copied()
        .filter(|k| m.contains_key(*k))
        .collect();
    let member = match present.as_slice() {
        [one] => *one,
        [] => {
            return Err(TimeError::new(
                "wrong_type",
                "",
                "give exactly one of count, binary64 or binary32: the native instant's exact \
                 stored value",
            ))
        }
        [first, second, ..] => {
            return Err(TimeError::new(
                "wrong_type",
                &join("", first),
                format!(
                    "give exactly one of count, binary64 or binary32, not both {first} and \
                     {second}"
                ),
            ))
        }
    };
    let raw = &m[member];
    let path = join("", member);
    // The value's shape first; a count's size is judged after the other
    // members, so a malformed unit is reported before an instant out of
    // range.
    let shape = match member {
        "count" => Shape::Count(count_digits(raw, &path)?),
        "binary64" => Shape::Bits64(hex_bits(raw, 16, &path)?),
        _ => Shape::Bits32(hex_bits(raw, 8, &path)? as u32),
    };
    let unit = read_unit(m.get("unit"))?;
    let epoch_seconds = match m.get("epochSeconds") {
        None => 0,
        Some(v) => read_int(
            v,
            MIN_EPOCH_SECONDS,
            MAX_EPOCH_SECONDS,
            "/epochSeconds",
            "wrong_type",
        )?,
    };
    let value = match shape {
        Shape::Count(digits) => NativeValue::Count(count_value(digits, &path)?),
        Shape::Bits64(b) => NativeValue::Binary64(b),
        Shape::Bits32(b) => NativeValue::Binary32(b),
    };
    Ok(NativeInstant {
        value,
        unit,
        epoch_seconds,
    })
}

/// The exact instant, floored to the nanosecond toward the past, in
/// nanoseconds since 1970-01-01T00:00:00Z. `time_invalid` at the value's
/// path for NaN, an infinity, or an instant outside 0001-01-01T00:00:00Z to
/// 9999-12-31T23:59:59.999999999Z; `wrong_type` for a unit member below 1 or
/// an epoch outside its range.
pub fn native_instant_ns(n: &NativeInstant) -> TimeResult<i128> {
    let (num, den) = n.unit;
    for (i, part) in [num, den].into_iter().enumerate() {
        if part < 1 {
            return Err(TimeError::new(
                "wrong_type",
                &format!("/unit/{i}"),
                format!("must be a whole number from 1 to {}, got {part}", i64::MAX),
            ));
        }
    }
    if !(MIN_EPOCH_SECONDS..=MAX_EPOCH_SECONDS).contains(&n.epoch_seconds) {
        return Err(TimeError::new(
            "wrong_type",
            "/epochSeconds",
            format!(
                "must be a whole number from {MIN_EPOCH_SECONDS} to {MAX_EPOCH_SECONDS}, got {}",
                n.epoch_seconds
            ),
        ));
    }
    let path = join("", n.value.member());
    let (negative, magnitude, exp2) = match n.value {
        NativeValue::Count(c) => (c < 0, c.unsigned_abs(), 0),
        NativeValue::Binary64(b) => {
            decode(u128::from(b), 52, 11).map_err(|what| no_instant(&n.value, what, &path))?
        }
        NativeValue::Binary32(b) => {
            decode(u128::from(b), 23, 8).map_err(|what| no_instant(&n.value, what, &path))?
        }
    };
    // Both unit members are at least 1, so they fit a u64.
    let relative = floor_ns(
        negative,
        U256::from_u128(magnitude),
        exp2,
        num as u64,
        den as u64,
    );
    let ns = relative.map(|r| r + i128::from(n.epoch_seconds) * NS);
    match ns {
        Some(ns) if (MIN_NS..=MAX_NS).contains(&ns) => Ok(ns),
        _ => Err(TimeError::new(
            "time_invalid",
            &path,
            format!(
                "{} at unit {num}/{den} s from epoch second {} is outside \
                 0001-01-01T00:00:00Z to 9999-12-31T23:59:59.999999999Z",
                n.value.shown(),
                n.epoch_seconds
            ),
        )),
    }
}

/// [`native_instant_ns`], written as a target time in UTC with `Z`.
pub fn native_instant_text(n: &NativeInstant) -> TimeResult<String> {
    native_instant_ns(n).map(format_target_time)
}

fn no_instant(value: &NativeValue, what: &str, path: &str) -> TimeError {
    TimeError::new(
        "time_invalid",
        path,
        format!("{} is {what}, which names no instant", value.shown()),
    )
}

/// An IEEE 754 binary value of `fraction` fraction bits and `exponent`
/// exponent bits, read exactly as `(negative, m, e)` with value
/// `(-1)^negative * m * 2^e`. NaN and the infinities name no instant.
fn decode(bits: u128, fraction: u32, exponent: u32) -> Result<(bool, u128, i32), &'static str> {
    let negative = (bits >> (fraction + exponent)) & 1 == 1;
    let max = (1u32 << exponent) - 1;
    let e = ((bits >> fraction) as u32) & max;
    let f = bits & ((1u128 << fraction) - 1);
    let bias = (max >> 1) as i32 + fraction as i32;
    match e {
        e if e == max && f == 0 => Err("an infinity"),
        e if e == max => Err("not a number (NaN)"),
        // Subnormal: no hidden bit, the smallest exponent.
        0 => Ok((negative, f, 1 - bias)),
        _ => Ok((negative, f | 1u128 << fraction, e as i32 - bias)),
    }
}

/// The most nanoseconds, either way, a relative instant may hold before it
/// is called out of range: far past every instant the grammar reads (about
/// 2^68), and far inside `i128`.
const LIMIT: i128 = 1 << 100;

/// `floor((-1)^negative * magnitude * 2^exp2 * num / den * 10^9)`, the
/// nanoseconds of the exact value, or `None` when it is at least 2^100 in
/// size. `num` and `den` are from 1 to 2^63 - 1.
///
/// The numerator `magnitude * num * 10^9 * 2^max(exp2, 0)` is computed
/// exactly in 256 bits. When it does not fit, the quotient is at least
/// 2^256 / 2^63 nanoseconds, far out of range, so `None` is the right answer.
/// For `exp2 < 0` the magnitude is a float's significand, below 2^53, so the
/// product is below 2^146 and always fits. The quotient is then
/// `floor(floor(N / den) / 2^-exp2)`, which is `floor(N / (den * 2^-exp2))`
/// exactly, and it is exact only when both steps leave nothing over; a
/// negative value that is not exact moves one nanosecond further into the
/// past.
fn floor_ns(negative: bool, magnitude: U256, exp2: i32, num: u64, den: u64) -> Option<i128> {
    let mut a = magnitude.mul(num)?.mul(NS as u64)?;
    if exp2 > 0 {
        a = a.shl(exp2.unsigned_abs())?;
    }
    let (q, rem) = a.div_rem(den);
    let (q, lost) = if exp2 < 0 {
        q.shr(exp2.unsigned_abs())
    } else {
        (q, false)
    };
    let q = i128::try_from(q.to_u128()?).ok().filter(|&q| q < LIMIT)?;
    let inexact = rem != 0 || lost;
    Some(if negative {
        -q - i128::from(inexact)
    } else {
        q
    })
}

/// An unsigned 256-bit integer, four 64-bit limbs, least significant first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    fn from_u128(x: u128) -> U256 {
        U256([x as u64, (x >> 64) as u64, 0, 0])
    }

    fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    /// The number of significant bits.
    fn bits(self) -> u32 {
        (0..4)
            .rev()
            .find(|&i| self.0[i] != 0)
            .map_or(0, |i| 64 * i as u32 + 64 - self.0[i].leading_zeros())
    }

    /// `self * k`, or `None` past 256 bits.
    fn mul(self, k: u64) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (o, &limb) in out.iter_mut().zip(&self.0) {
            let p = u128::from(limb) * u128::from(k) + carry;
            *o = p as u64;
            carry = p >> 64;
        }
        (carry == 0).then_some(U256(out))
    }

    /// `self * 2^n`, or `None` past 256 bits.
    fn shl(self, n: u32) -> Option<U256> {
        if self.is_zero() {
            return Some(self);
        }
        if u64::from(self.bits()) + u64::from(n) > 256 {
            return None;
        }
        let (limbs, bits) = ((n / 64) as usize, n % 64);
        let mut out = [0u64; 4];
        for (i, o) in out.iter_mut().enumerate().skip(limbs) {
            let src = i - limbs;
            *o = self.0[src] << bits;
            if bits > 0 && src > 0 {
                *o |= self.0[src - 1] >> (64 - bits);
            }
        }
        Some(U256(out))
    }

    /// `floor(self / d)` and the remainder, for `d > 0`.
    fn div_rem(self, d: u64) -> (U256, u64) {
        let d = u128::from(d);
        let mut out = [0u64; 4];
        let mut rem = 0u128;
        for i in (0..4).rev() {
            let cur = (rem << 64) | u128::from(self.0[i]);
            out[i] = (cur / d) as u64;
            rem = cur % d;
        }
        (U256(out), rem as u64)
    }

    /// `floor(self / 2^n)`, and whether a bit shifted out was set.
    fn shr(self, n: u32) -> (U256, bool) {
        if n >= 256 {
            return (U256([0; 4]), !self.is_zero());
        }
        let (limbs, bits) = ((n / 64) as usize, n % 64);
        let mut lost = self.0[..limbs].iter().any(|&l| l != 0);
        if bits > 0 {
            lost |= self.0[limbs] & ((1u64 << bits) - 1) != 0;
        }
        let mut out = [0u64; 4];
        for (i, o) in out.iter_mut().enumerate().take(4 - limbs) {
            let src = i + limbs;
            *o = self.0[src] >> bits;
            if bits > 0 && src + 1 < 4 {
                *o |= self.0[src + 1] << (64 - bits);
            }
        }
        (U256(out), lost)
    }

    fn to_u128(self) -> Option<u128> {
        (self.0[2] == 0 && self.0[3] == 0)
            .then(|| u128::from(self.0[0]) | (u128::from(self.0[1]) << 64))
    }
}

fn first_unknown(m: &Map<String, Value>) -> TimeResult<()> {
    let mut extra: Vec<&String> = m
        .keys()
        .filter(|k| !MEMBERS.contains(&k.as_str()))
        .collect();
    extra.sort();
    if let Some(k) = extra.first() {
        return Err(TimeError::new(
            "unknown_member",
            &join("", k),
            "an instantText request has only count, binary64 or binary32, unit and epochSeconds",
        ));
    }
    Ok(())
}

/// A value member, read for its shape.
enum Shape<'a> {
    Count(&'a str),
    Bits64(u64),
    Bits32(u32),
}

/// A count's text: an optional `-`, then `0` or digits with no leading zero.
fn count_digits<'a>(raw: &'a Value, path: &str) -> TimeResult<&'a str> {
    let bad = |what: String| {
        TimeError::new(
            "wrong_type",
            path,
            format!(
                "count is the exact integer count as a string of decimal digits, with an \
                 optional - and no leading zero, such as \"1809327600999\"; {what}"
            ),
        )
    };
    let Value::String(s) = raw else {
        return Err(bad(format!("got {}", type_name(raw))));
    };
    let digits = s.strip_prefix('-').unwrap_or(s);
    let well_formed = !digits.is_empty()
        && digits.bytes().all(|c| c.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    if !well_formed {
        let shown: String = s.chars().take(64).collect();
        return Err(bad(format!("got {shown:?}")));
    }
    Ok(s)
}

/// The count of a well-formed count text, or `time_invalid` when it does not
/// fit 128 bits (an instant far outside the range at any unit).
fn count_value(s: &str, path: &str) -> TimeResult<i128> {
    let (negative, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s),
    };
    let mut v: i128 = 0;
    for c in digits.bytes() {
        let d = i128::from(c - b'0');
        let next = v.checked_mul(10).and_then(|x| {
            if negative {
                x.checked_sub(d)
            } else {
                x.checked_add(d)
            }
        });
        match next {
            Some(x) => v = x,
            None => {
                return Err(TimeError::new(
                    "time_invalid",
                    path,
                    format!(
                        "count has {} digits, which names an instant far outside \
                         0001-01-01T00:00:00Z to 9999-12-31T23:59:59.999999999Z at any unit",
                        digits.len()
                    ),
                ))
            }
        }
    }
    Ok(v)
}

/// A float's bits: exactly `len` lowercase hex digits.
fn hex_bits(raw: &Value, len: usize, path: &str) -> TimeResult<u64> {
    let member = &path[1..];
    let bad = |got: String| {
        TimeError::new(
            "wrong_type",
            path,
            format!(
                "{member} is the value's {} bits as {len} lowercase hex digits, such as \"{}\"; \
                 got {got}",
                len * 4,
                if len == 16 {
                    "417cc22c40444444"
                } else {
                    "4ed7b071"
                }
            ),
        )
    };
    let Value::String(s) = raw else {
        return Err(bad(type_name(raw).to_string()));
    };
    let ok = s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    if !ok {
        let shown: String = s.chars().take(64).collect();
        return Err(bad(format!("{shown:?}")));
    }
    u64::from_str_radix(s, 16).map_err(|_| bad(format!("{s:?}")))
}

/// `unit`: a list of two integers from 1 to 2^63 - 1.
fn read_unit(raw: Option<&Value>) -> TimeResult<(i64, i64)> {
    let Some(raw) = raw else {
        return Err(TimeError::new(
            "missing_member",
            "/unit",
            "give the unit as [numerator, denominator] in seconds, such as [1, 1000] for \
             milliseconds or [60, 1] for minutes",
        ));
    };
    match raw {
        Value::Array(l) if l.len() == 2 => Ok((
            read_int(&l[0], 1, i64::MAX, "/unit/0", "wrong_type")?,
            read_int(&l[1], 1, i64::MAX, "/unit/1", "wrong_type")?,
        )),
        _ => Err(TimeError::new(
            "wrong_type",
            "/unit",
            format!(
                "unit is a list of two whole numbers, the numerator and denominator of the \
                 unit in seconds, such as [1, 1000] for milliseconds; got {}",
                match raw {
                    Value::Array(l) => format!("a list of {}", l.len()),
                    _ => type_name(raw).to_string(),
                }
            ),
        )),
    }
}
