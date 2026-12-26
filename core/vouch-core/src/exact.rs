//! Exact decimal amounts. Money is added here as whole numbers of a power of
//! ten, never as a float.
//!
//! A value is a whole number and an exponent, as Python's `Decimal` holds it:
//! "40.50" is 4050 times 10^-2. Keeping the exponent keeps the places a total
//! was given in, so a total written here is the same text Python writes.
//!
//! An amount is above zero and below 10^30, with at most 64 digits and at most
//! 30 decimal places once trailing zeros are dropped. A running total is added
//! with 80 digits, as Python's budget tally is: a sum that needs more digits is
//! out of range, unless the digits past the 80th are zeros. Those are dropped,
//! as Python drops them.

#[allow(unused_imports)]
use crate::prelude::*;

use core::cmp::Ordering;
use serde_json::Value;

/// Nine decimal digits in each group of [`Whole`].
const GROUP: u64 = 1_000_000_000;
const GROUP_DIGITS: usize = 9;

/// The most digits a running total keeps (Python's tally context).
const TALLY_DIGITS: usize = 80;
/// The most digits an amount may carry.
const AMOUNT_DIGITS: usize = 64;
/// The most decimal places an amount may carry, trailing zeros left out.
const AMOUNT_PLACES: i64 = 30;
/// An amount must be below 10 to this power.
const AMOUNT_BELOW_POWER: i64 = 30;
/// The longest amount text, once the spaces around it are trimmed.
const AMOUNT_TEXT_CHARS: usize = 64;
/// The longest total text a record may hold.
const TOTAL_TEXT_CHARS: usize = 100;
/// 2^64. A JSON number at or above it is read as a float, so it is not exact.
const TWO_TO_64: f64 = 18_446_744_073_709_551_616.0;

/// A whole number of zero or more, in groups of nine digits, the lowest group
/// first. Zero has no groups.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Whole(Vec<u32>);

impl Whole {
    fn zero() -> Self {
        Whole(Vec::new())
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    /// From ASCII digits, the most significant first. Leading zeros are fine.
    fn from_digits(digits: &[u8]) -> Self {
        let mut groups = Vec::with_capacity(digits.len() / GROUP_DIGITS + 1);
        let mut end = digits.len();
        while end > 0 {
            let start = end.saturating_sub(GROUP_DIGITS);
            let mut group = 0u32;
            for &d in &digits[start..end] {
                group = group * 10 + u32::from(d - b'0');
            }
            groups.push(group);
            end = start;
        }
        let mut whole = Whole(groups);
        whole.trim();
        whole
    }

    fn from_u64(mut value: u64) -> Self {
        let mut groups = Vec::new();
        while value > 0 {
            groups.push((value % GROUP) as u32);
            value /= GROUP;
        }
        Whole(groups)
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// How many digits it has. Zero has one.
    fn digit_count(&self) -> usize {
        match self.0.last() {
            None => 1,
            Some(&top) => {
                let mut top_digits = 1;
                let mut t = top / 10;
                while t > 0 {
                    top_digits += 1;
                    t /= 10;
                }
                (self.0.len() - 1) * GROUP_DIGITS + top_digits
            }
        }
    }

    /// How many zeros it ends with. Zero ends with none.
    fn trailing_zeros(&self) -> usize {
        let mut zeros = 0;
        for &group in &self.0 {
            if group == 0 {
                zeros += GROUP_DIGITS;
                continue;
            }
            let mut g = group;
            while g % 10 == 0 {
                zeros += 1;
                g /= 10;
            }
            return zeros;
        }
        0
    }

    /// This number times 10^k.
    fn times_pow10(&self, k: usize) -> Self {
        if self.is_zero() {
            return Whole::zero();
        }
        let mut factor = 1u64;
        for _ in 0..k % GROUP_DIGITS {
            factor *= 10;
        }
        let mut groups = vec![0u32; k / GROUP_DIGITS];
        let mut carry = 0u64;
        for &g in &self.0 {
            let v = u64::from(g) * factor + carry;
            groups.push((v % GROUP) as u32);
            carry = v / GROUP;
        }
        if carry > 0 {
            groups.push(carry as u32);
        }
        let mut whole = Whole(groups);
        whole.trim();
        whole
    }

    /// This number divided by 10^k, the remainder dropped.
    fn div_pow10(&self, k: usize) -> Self {
        let skip = k / GROUP_DIGITS;
        if skip >= self.0.len() {
            return Whole::zero();
        }
        let mut divisor = 1u64;
        for _ in 0..k % GROUP_DIGITS {
            divisor *= 10;
        }
        let mut groups = self.0[skip..].to_vec();
        let mut rest = 0u64;
        for g in groups.iter_mut().rev() {
            let v = rest * GROUP + u64::from(*g);
            *g = (v / divisor) as u32;
            rest = v % divisor;
        }
        let mut whole = Whole(groups);
        whole.trim();
        whole
    }

    fn plus(&self, other: &Self) -> Self {
        let len = self.0.len().max(other.0.len());
        let mut groups = Vec::with_capacity(len + 1);
        let mut carry = 0u64;
        for i in 0..len {
            let a = u64::from(self.0.get(i).copied().unwrap_or(0));
            let b = u64::from(other.0.get(i).copied().unwrap_or(0));
            let v = a + b + carry;
            groups.push((v % GROUP) as u32);
            carry = v / GROUP;
        }
        if carry > 0 {
            groups.push(carry as u32);
        }
        Whole(groups)
    }

    fn compare(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }

    fn digits(&self) -> String {
        let Some((top, rest)) = self.0.split_last() else {
            return "0".into();
        };
        let mut out = top.to_string();
        for g in rest.iter().rev() {
            out.push_str(&format!("{g:09}"));
        }
        out
    }
}

/// An exact decimal of zero or more: `coefficient` times 10^`exponent`.
#[derive(Clone, Debug)]
pub(crate) struct Exact {
    coefficient: Whole,
    exponent: i64,
}

/// Why an amount was refused, in Python's words (they follow the amount's
/// name: "daily is out of range").
pub(crate) type Refusal = &'static str;

const NOT_A_NUMBER: Refusal = "is not a number";
const NOT_A_NUMBER_TYPE: Refusal = "must be a number";
const A_BOOL: Refusal = "must be a number, not a bool";
const NOT_FINITE: Refusal = "must be finite";
const NOT_ABOVE_ZERO: Refusal = "must be above zero";
const OUT_OF_RANGE: Refusal = "is out of range";

impl Exact {
    /// Zero, as a fresh total starts.
    pub(crate) fn zero() -> Self {
        Exact {
            coefficient: Whole::zero(),
            exponent: 0,
        }
    }

    /// An amount as a caller or a signed record gives it, read the way
    /// Python's budgets read it.
    ///
    /// Text holds the digits 0 to 9 and at most one point, such as "40.25".
    /// Spaces, tabs and line ends around it are trimmed. A whole number is
    /// exact. A number with a point or an exponent is a float to Python, so it
    /// is read through Python's `repr` of it: 0.1 is one tenth, and 100.0
    /// keeps its one place. Then the amount must be above zero and below
    /// 10^30, with at most 64 digits and 30 decimal places.
    pub(crate) fn amount(value: &Value) -> core::result::Result<Self, Refusal> {
        let parsed = match value {
            Value::Bool(_) => return Err(A_BOOL),
            Value::String(text) => {
                let text = text.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
                if text.len() > AMOUNT_TEXT_CHARS {
                    return Err(NOT_A_NUMBER);
                }
                parse_decimal(text, false, true).ok_or(NOT_A_NUMBER)?
            }
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    Exact {
                        coefficient: Whole::from_u64(u),
                        exponent: 0,
                    }
                } else if n.as_i64().is_some() {
                    // A whole number below zero.
                    return Err(NOT_ABOVE_ZERO);
                } else {
                    let f = n.as_f64().ok_or(NOT_A_NUMBER)?;
                    if !f.is_finite() {
                        return Err(NOT_FINITE);
                    }
                    if f <= 0.0 {
                        return Err(NOT_ABOVE_ZERO);
                    }
                    // A whole number this large reaches here already rounded,
                    // so it cannot be read exactly. As text it can.
                    if f >= TWO_TO_64 {
                        return Err(OUT_OF_RANGE);
                    }
                    let text = crate::grant_chain::py_repr_float(f);
                    parse_decimal(&text, true, true).ok_or(NOT_A_NUMBER)?
                }
            }
            _ => return Err(NOT_A_NUMBER_TYPE),
        };
        parsed.checked_amount()
    }

    /// A total as a record holds it: digits, then a point with digits after
    /// it or nothing, at most 100 characters. None for anything else.
    pub(crate) fn total(text: &str) -> Option<Self> {
        if text.len() > TOTAL_TEXT_CHARS {
            return None;
        }
        parse_decimal(text, false, false)
    }

    fn checked_amount(self) -> core::result::Result<Self, Refusal> {
        if self.coefficient.is_zero() {
            return Err(NOT_ABOVE_ZERO);
        }
        let digits = self.coefficient.digit_count();
        // The value is below 10^30 exactly when digits + exponent <= 30.
        if digits as i64 + self.exponent > AMOUNT_BELOW_POWER || digits > AMOUNT_DIGITS {
            return Err(OUT_OF_RANGE);
        }
        if self.places() > AMOUNT_PLACES {
            return Err(OUT_OF_RANGE);
        }
        Ok(self)
    }

    /// The decimal places it needs once trailing zeros are dropped.
    fn places(&self) -> i64 {
        if self.coefficient.is_zero() {
            return 0;
        }
        let zeros = self.coefficient.trailing_zeros() as i64;
        (-(self.exponent + zeros)).max(0)
    }

    /// The sum, kept exact in 80 digits as Python's tally is. None when the
    /// sum cannot be exact there.
    pub(crate) fn add(&self, other: &Self) -> Option<Self> {
        let exponent = self.exponent.min(other.exponent);
        let a = self
            .coefficient
            .times_pow10(usize::try_from(self.exponent - exponent).ok()?);
        let b = other
            .coefficient
            .times_pow10(usize::try_from(other.exponent - exponent).ok()?);
        let mut sum = Exact {
            coefficient: a.plus(&b),
            exponent,
        };
        let digits = sum.coefficient.digit_count();
        if digits > TALLY_DIGITS {
            // Rounded to 80 digits: exact only when what is dropped is zeros.
            let extra = digits - TALLY_DIGITS;
            if sum.coefficient.trailing_zeros() < extra {
                return None;
            }
            sum.coefficient = sum.coefficient.div_pow10(extra);
            sum.exponent += extra as i64;
        }
        Some(sum)
    }

    /// Compare by value.
    pub(crate) fn compare(&self, other: &Self) -> Ordering {
        match (self.coefficient.is_zero(), other.coefficient.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // Where the top digit sits decides first, so no large power of ten is
        // made for two numbers far apart.
        let top_a = self.coefficient.digit_count() as i64 + self.exponent;
        let top_b = other.coefficient.digit_count() as i64 + other.exponent;
        if top_a != top_b {
            return top_a.cmp(&top_b);
        }
        let exponent = self.exponent.min(other.exponent);
        let a = self
            .coefficient
            .times_pow10((self.exponent - exponent) as usize);
        let b = other
            .coefficient
            .times_pow10((other.exponent - exponent) as usize);
        a.compare(&b)
    }

    /// True when this is more than `other`.
    pub(crate) fn above(&self, other: &Self) -> bool {
        self.compare(other) == Ordering::Greater
    }

    /// Written out with no exponent and its places kept, as Python's
    /// `format(d, "f")` writes it: "40.50", "100", "0.001".
    pub(crate) fn plain(&self) -> String {
        let digits = self.coefficient.digits();
        if self.exponent >= 0 {
            if self.coefficient.is_zero() {
                return "0".into();
            }
            return format!("{digits}{}", "0".repeat(self.exponent as usize));
        }
        let places = (-self.exponent) as usize;
        if digits.len() > places {
            let (whole, fraction) = digits.split_at(digits.len() - places);
            format!("{whole}.{fraction}")
        } else {
            format!("0.{}{digits}", "0".repeat(places - digits.len()))
        }
    }
}

/// Read a decimal: digits with at most one point, and an exponent (`e-07`,
/// `e+16`) only when `exponent` allows it. With `loose_point`, a point may
/// have no digits on one side (`5.`, `.5`). ASCII only. None for anything
/// else.
fn parse_decimal(text: &str, exponent: bool, loose_point: bool) -> Option<Exact> {
    let bytes = text.as_bytes();
    let (body, power) = match bytes.iter().position(|&b| b == b'e' || b == b'E') {
        Some(at) if exponent => {
            let tail = &bytes[at + 1..];
            let (negative, digits) = match tail.first() {
                Some(b'-') => (true, &tail[1..]),
                Some(b'+') => (false, &tail[1..]),
                _ => (false, tail),
            };
            if digits.is_empty() || digits.len() > 6 || !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let mut power = 0i64;
            for &d in digits {
                power = power * 10 + i64::from(d - b'0');
            }
            (&bytes[..at], if negative { -power } else { power })
        }
        Some(_) => return None,
        None => (bytes, 0),
    };
    let (whole, fraction, has_point) = match body.iter().position(|&b| b == b'.') {
        Some(at) => (&body[..at], &body[at + 1..], true),
        None => (body, &body[body.len()..], false),
    };
    if !whole.iter().all(u8::is_ascii_digit) || !fraction.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    if !loose_point && has_point && (whole.is_empty() || fraction.is_empty()) {
        return None;
    }
    let mut digits = Vec::with_capacity(whole.len() + fraction.len());
    digits.extend_from_slice(whole);
    digits.extend_from_slice(fraction);
    Some(Exact {
        coefficient: Whole::from_digits(&digits),
        exponent: power - fraction.len() as i64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn text(s: &str) -> core::result::Result<String, Refusal> {
        Exact::amount(&json!(s)).map(|d| d.plain())
    }

    #[test]
    fn text_amounts_are_digits_and_one_point() {
        assert_eq!(text("40").unwrap(), "40");
        assert_eq!(text("40.50").unwrap(), "40.50");
        assert_eq!(text(" 5.\n").unwrap(), "5");
        assert_eq!(text(".5").unwrap(), "0.5");
        assert_eq!(text("007.10").unwrap(), "7.10");
        for bad in [
            "",
            ".",
            "1_0",
            "1e3",
            "+1",
            "-1",
            "1.2.3",
            "\u{ff11}\u{ff10}",
            "1 0",
            "0x10",
            "NaN",
            "inf",
            "\u{a0}1",
        ] {
            assert_eq!(text(bad), Err(NOT_A_NUMBER), "{bad:?}");
        }
        assert_eq!(text("0"), Err(NOT_ABOVE_ZERO));
        assert_eq!(text("0.000"), Err(NOT_ABOVE_ZERO));
        assert_eq!(text(&"9".repeat(31)), Err(OUT_OF_RANGE));
        assert_eq!(text(&"9".repeat(30)).unwrap(), "9".repeat(30));
        assert_eq!(text(&format!("1{}", "0".repeat(30))), Err(OUT_OF_RANGE));
        assert_eq!(text(&format!("0.{}1", "0".repeat(30))), Err(OUT_OF_RANGE));
        assert_eq!(
            text(&format!("0.{}1", "0".repeat(29))).unwrap(),
            format!("0.{}1", "0".repeat(29))
        );
        // Trailing zeros do not count as places.
        let long = format!("0.{}1{}", "0".repeat(28), "0".repeat(30));
        assert_eq!(text(&long).unwrap(), long);
        assert_eq!(text(&"1".repeat(65)), Err(NOT_A_NUMBER));
    }

    #[test]
    fn numbers_are_read_as_python_reads_them() {
        assert_eq!(Exact::amount(&json!(100)).unwrap().plain(), "100");
        assert_eq!(Exact::amount(&json!(100.0)).unwrap().plain(), "100.0");
        assert_eq!(Exact::amount(&json!(0.1)).unwrap().plain(), "0.1");
        assert_eq!(
            Exact::amount(&json!(1e16)).unwrap().plain(),
            "10000000000000000"
        );
        assert_eq!(Exact::amount(&json!(1.5e-7)).unwrap().plain(), "0.00000015");
        assert_eq!(Exact::amount(&json!(-1)).unwrap_err(), NOT_ABOVE_ZERO);
        assert_eq!(Exact::amount(&json!(0)).unwrap_err(), NOT_ABOVE_ZERO);
        assert_eq!(Exact::amount(&json!(0.0)).unwrap_err(), NOT_ABOVE_ZERO);
        assert_eq!(Exact::amount(&json!(-0.5)).unwrap_err(), NOT_ABOVE_ZERO);
        assert_eq!(Exact::amount(&json!(true)).unwrap_err(), A_BOOL);
        assert_eq!(Exact::amount(&json!(null)).unwrap_err(), NOT_A_NUMBER_TYPE);
        assert_eq!(Exact::amount(&json!([1])).unwrap_err(), NOT_A_NUMBER_TYPE);
        assert_eq!(Exact::amount(&json!(1e30)).unwrap_err(), OUT_OF_RANGE);
        assert_eq!(Exact::amount(&json!(1e-31)).unwrap_err(), OUT_OF_RANGE);
        // Every whole number in 64 bits is exact. Past that, JSON gives a
        // float, already rounded, so it is refused. As text it is exact.
        assert_eq!(
            Exact::amount(&json!(u64::MAX)).unwrap().plain(),
            "18446744073709551615"
        );
        let past: Value = serde_json::from_str("18446744073709551621").unwrap();
        assert_eq!(Exact::amount(&past).unwrap_err(), OUT_OF_RANGE);
        assert_eq!(
            Exact::amount(&json!(1e19)).unwrap().plain(),
            "10000000000000000000"
        );
        assert_eq!(
            Exact::amount(&json!("18446744073709551621"))
                .unwrap()
                .plain(),
            "18446744073709551621"
        );
    }

    #[test]
    fn sums_keep_places_and_stay_exact() {
        let a = Exact::amount(&json!("40.50")).unwrap();
        let b = Exact::amount(&json!("1")).unwrap();
        assert_eq!(a.add(&b).unwrap().plain(), "41.50");
        assert_eq!(Exact::zero().add(&b).unwrap().plain(), "1");
        let tenth = Exact::amount(&json!(0.1)).unwrap();
        let fifth = Exact::amount(&json!(0.2)).unwrap();
        assert_eq!(tenth.add(&fifth).unwrap().plain(), "0.3");
        assert_eq!(
            tenth
                .add(&fifth)
                .unwrap()
                .compare(&Exact::amount(&json!("0.3")).unwrap()),
            Ordering::Equal
        );
    }

    #[test]
    fn a_sum_past_80_digits_drops_zeros_or_is_refused() {
        let big = Exact::total(&format!("1{}", "0".repeat(60))).unwrap();
        let tiny = Exact::amount(&json!(format!("0.{}1", "0".repeat(28)))).unwrap();
        // 61 digits before the point and 29 after: 90 digits, not exact.
        assert!(big.add(&tiny).is_none());
        let one = Exact::amount(&json!("1")).unwrap();
        let sum = big.add(&one).unwrap();
        assert_eq!(sum.plain(), format!("1{}1", "0".repeat(59)));
        // 61 + 40 = 101 digits. The 21 dropped are zeros: exact, 19 places kept.
        let long = Exact::amount(&json!(format!("1.{}", "0".repeat(40)))).unwrap();
        let sum = big.add(&long).unwrap();
        assert_eq!(
            sum.plain(),
            format!("1{}1.{}", "0".repeat(59), "0".repeat(19))
        );
    }

    #[test]
    fn totals_are_strict() {
        assert_eq!(Exact::total("0").unwrap().plain(), "0");
        assert_eq!(Exact::total("0040.50").unwrap().plain(), "40.50");
        for bad in ["", "5.", ".5", "1e3", "-1", "+1", " 1", "1,0", "."] {
            assert!(Exact::total(bad).is_none(), "{bad:?}");
        }
        assert!(Exact::total(&"9".repeat(100)).is_some());
        assert!(Exact::total(&"9".repeat(101)).is_none());
    }

    #[test]
    fn compare_by_value() {
        let x = |s: &str| Exact::total(s).unwrap();
        assert_eq!(x("1.0").compare(&x("1")), Ordering::Equal);
        assert_eq!(x("0.99").compare(&x("1")), Ordering::Less);
        assert_eq!(x("100").compare(&x("99.999")), Ordering::Greater);
        assert_eq!(x("0").compare(&x("0.000")), Ordering::Equal);
        let limit = Exact::amount(&json!(1e18)).unwrap();
        assert_eq!(
            x(&format!("1{}", "0".repeat(18))).compare(&limit),
            Ordering::Equal
        );
        let limit = Exact::amount(&json!(format!("1{}", "0".repeat(21)))).unwrap();
        assert_eq!(
            x(&format!("1{}", "0".repeat(21))).compare(&limit),
            Ordering::Equal
        );
    }
}
