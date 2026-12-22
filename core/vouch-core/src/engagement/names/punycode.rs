//! Punycode (RFC 3492), the encoding behind IDNA A-labels, written here so the
//! core needs no extra crate. Every step is the RFC's own, with its overflow
//! checks. Inputs are one label's text after `xn--`; the encoder writes lower
//! case digits.

#[allow(unused_imports)]
use crate::prelude::*;

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 0x80;
const DELIMITER: u8 = b'-';

/// RFC 3492 section 6.1.
fn adapt(delta: u32, numpoints: u32, first_time: bool) -> u32 {
    let mut delta = if first_time { delta / DAMP } else { delta / 2 };
    delta += delta / numpoints;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

/// The value of one digit: `a` to `z` (either case) are 0 to 25, `0` to `9`
/// are 26 to 35.
fn digit_value(c: u8) -> Option<u32> {
    match c {
        b'a'..=b'z' => Some(u32::from(c - b'a')),
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 26),
        _ => None,
    }
}

/// The lower-case character for a digit value below 36.
fn digit_char(d: u32) -> char {
    if d < 26 {
        char::from(b'a' + d as u8)
    } else {
        char::from(b'0' + (d - 26) as u8)
    }
}

fn threshold(k: u32, bias: u32) -> u32 {
    if k <= bias {
        TMIN
    } else if k >= bias + TMAX {
        TMAX
    } else {
        k - bias
    }
}

/// Decode Punycode text (RFC 3492 section 6.2). None on any failure: a
/// non-ASCII input, a character with no digit value, an overflow, a code
/// point above U+10FFFF or a surrogate.
///
/// The code points before the last delimiter are copied as they are, with
/// their case. When the input starts with its only delimiter, nothing is
/// copied and the delimiter is read as a digit, which fails, as the RFC says.
pub fn decode(input: &str) -> Option<Vec<char>> {
    let bytes = input.as_bytes();
    if !input.is_ascii() {
        return None;
    }
    let (basic, extended) = match bytes.iter().rposition(|b| *b == DELIMITER) {
        Some(p) if p > 0 => (&bytes[..p], &bytes[p + 1..]),
        _ => (&bytes[..0], bytes),
    };
    let mut output: Vec<char> = basic.iter().map(|b| char::from(*b)).collect();
    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut pos = 0;
    while pos < extended.len() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            let digit = digit_value(*extended.get(pos)?)?;
            pos += 1;
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = threshold(k, bias);
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k = k.checked_add(BASE)?;
        }
        let len = u32::try_from(output.len()).ok()?.checked_add(1)?;
        bias = adapt(i - old_i, len, old_i == 0);
        n = n.checked_add(i / len)?;
        i %= len;
        // n starts at 0x80 and never falls, so it is never a basic code point.
        let c = char::from_u32(n)?;
        output.insert(i as usize, c);
        i += 1;
    }
    Some(output)
}

/// Encode code points as Punycode (RFC 3492 section 6.3), with lower-case
/// digits. Basic code points are copied with their case, then a delimiter
/// when there was at least one. None on overflow.
pub fn encode(input: &[char]) -> Option<String> {
    let mut output = String::new();
    for c in input {
        if c.is_ascii() {
            output.push(*c);
        }
    }
    let b = output.len();
    let mut h = b;
    if b > 0 {
        output.push(char::from(DELIMITER));
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let total = input.len();
    while h < total {
        let m = input.iter().map(|c| *c as u32).filter(|c| *c >= n).min()?;
        let steps = u32::try_from(h).ok()?.checked_add(1)?;
        delta = delta.checked_add((m - n).checked_mul(steps)?)?;
        n = m;
        for c in input {
            let c = *c as u32;
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = threshold(k, bias);
                    if q < t {
                        break;
                    }
                    output.push(digit_char(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(digit_char(q));
                bias = adapt(delta, u32::try_from(h).ok()? + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    // RFC 3492 section 7.1, sample strings (A), (B), (L) and (S), and two
    // ordinary labels. The expected texts are the RFC's, lowered.
    #[test]
    fn rfc_3492_samples() {
        let cases: &[(&[u32], &str)] = &[
            (
                &[
                    0x0644, 0x064A, 0x0647, 0x0645, 0x0627, 0x0628, 0x062A, 0x0643, 0x0644, 0x0645,
                    0x0648, 0x0634, 0x0639, 0x0631, 0x0628, 0x064A, 0x061F,
                ],
                "egbpdaj6bu4bxfgehfvwxn",
            ),
            (
                &[
                    0x4ED6, 0x4EEC, 0x4E3A, 0x4EC0, 0x4E48, 0x4E0D, 0x8BF4, 0x4E2D, 0x6587,
                ],
                "ihqwcrb4cv8a8dqg056pqjye",
            ),
            (
                &[
                    0x0033, 0x5E74, 0x0042, 0x7D44, 0x91D1, 0x516B, 0x5148, 0x751F,
                ],
                "3B-ww4c5e180e575a65lsy2b",
            ),
            (
                &[
                    0x002D, 0x003E, 0x0020, 0x0024, 0x0031, 0x002E, 0x0030, 0x0030, 0x0020, 0x003C,
                    0x002D,
                ],
                "-> $1.00 <--",
            ),
        ];
        for (points, text) in cases {
            let input: Vec<char> = points.iter().map(|p| char::from_u32(*p).unwrap()).collect();
            let encoded = encode(&input).unwrap();
            assert_eq!(encoded, *text, "encode {points:x?}");
            assert_eq!(decode(text).unwrap(), input, "decode {text}");
        }
        assert_eq!(encode(&chars("bücher")).unwrap(), "bcher-kva");
        assert_eq!(decode("bcher-kva").unwrap(), chars("bücher"));
        assert_eq!(encode(&chars("faß")).unwrap(), "fa-hia");
        assert_eq!(decode("fa-hia").unwrap(), chars("faß"));
    }

    #[test]
    fn decode_keeps_basic_case_and_reads_digits_in_either_case() {
        assert_eq!(decode("Bcher-kva").unwrap(), chars("Bücher"));
        assert_eq!(decode("bcher-KVA").unwrap(), chars("bücher"));
        assert_eq!(encode(&chars("Bücher")).unwrap(), "Bcher-kva");
    }

    #[test]
    fn decode_refuses_malformed_input() {
        // A lone or leading delimiter is read as a digit.
        assert_eq!(decode("-"), None);
        assert_eq!(decode("-abc"), None);
        // A digit sequence that never ends.
        assert_eq!(decode("zz"), None);
        // Characters with no digit value, and non-ASCII input.
        assert_eq!(decode("ab_c"), None);
        assert_eq!(decode("é"), None);
        // An integer overflow.
        assert_eq!(decode("99999999999999999999"), None);
        // The largest code point still round-trips; anything past it fails
        // (searched in the next test).
        let top = encode(&[char::MAX]).unwrap();
        assert_eq!(decode(&top).unwrap(), vec![char::MAX]);
        // Basic code points only: the text before the delimiter.
        assert_eq!(decode("abc-").unwrap(), chars("abc"));
        assert_eq!(decode("").unwrap(), Vec::<char>::new());
    }

    #[test]
    fn decode_refuses_surrogates_and_values_past_unicode() {
        // Search the two-digit inputs for ones that decode past U+10FFFF or
        // into the surrogates: each must fail, and none may panic.
        let digits: Vec<char> = ('a'..='z').chain('0'..='9').collect();
        for a in &digits {
            for b in &digits {
                for c in &digits {
                    let text: String = [*a, *b, *c].iter().collect();
                    if let Some(out) = decode(&text) {
                        assert!(out.iter().all(|ch| (*ch as u32) >= 0x80));
                        // Whatever decodes encodes, and decodes again the same.
                        let back = encode(&out).unwrap();
                        assert_eq!(decode(&back).unwrap(), out);
                    }
                }
            }
        }
    }
}
