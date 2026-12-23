//! Grant times, target times and written offsets (design 3.3.12 and 3.8).
//!
//! Every time goes through the core's one grammar,
//! [`crate::time::parse_protocol_time_ns`], first. On top of it:
//!
//! - a grant time is whole seconds, and in a validated grant it is written
//!   with `Z` and no fraction (`2026-04-18T09:00:00Z`); a builder reads an
//!   all-zero fraction (`.000`) as the whole second;
//! - every written offset is at most 14:00 either way (SE-004), and `-00:00`,
//!   which RFC 3339 reserves for "offset unknown", is refused;
//! - a target time may carry a fraction of a second.

#[allow(unused_imports)]
use crate::prelude::*;

use super::{TimeError, TimeResult};
use crate::time::parse_protocol_time_ns;

/// The largest offset a time may be written with, in seconds (14:00).
pub const MAX_OFFSET_SECONDS: i32 = 14 * 3600;

pub(crate) const NS: i128 = 1_000_000_000;
/// 0001-01-01T00:00:00Z, the first instant the grammar reads, in nanoseconds.
pub(crate) const MIN_NS: i128 = -62_135_596_800 * NS;
/// 9999-12-31T23:59:59.999999999Z, the last instant the grammar reads.
pub(crate) const MAX_NS: i128 = 253_402_300_799 * NS + 999_999_999;

/// A grant time as a builder read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantTimeInput {
    /// The instant, in whole seconds since 1970-01-01T00:00:00Z.
    pub seconds: i64,
    /// The offset it was written with, in seconds east of UTC (0 for `Z`).
    /// For a local time a builder read without an offset (round 6 V21), the
    /// zone's offset at that instant.
    pub offset_seconds: i32,
    /// True when it was written in the canonical form: `Z`, whole seconds.
    pub canonical: bool,
}

/// What follows the seconds of a time the grammar accepted.
struct Suffix {
    fraction: bool,
    /// The fraction is written and every digit of it is `0` (`.000`).
    zero_fraction: bool,
    /// `None` for `Z`; else the signed offset in seconds.
    offset: Option<i32>,
    minus_zero: bool,
}

/// Read the fraction and offset of a time [`parse_protocol_time_ns`]
/// accepted, so its shape is known: 19 bytes of date and time, an optional
/// fraction of 1 to 9 digits, then `Z` or `+HH:MM` / `-HH:MM`.
fn suffix(s: &str) -> Suffix {
    let b = s.as_bytes();
    let fraction = b.get(19) == Some(&b'.');
    let tail = if b.last() == Some(&b'Z') { 1 } else { 6 };
    let zero_fraction = fraction && b[20..b.len() - tail].iter().all(|&c| c == b'0');
    if tail == 1 {
        return Suffix {
            fraction,
            zero_fraction,
            offset: None,
            minus_zero: false,
        };
    }
    let o = &b[b.len() - 6..];
    let d = |c: u8| i32::from(c - b'0');
    let mag = (d(o[1]) * 10 + d(o[2])) * 3600 + (d(o[4]) * 10 + d(o[5])) * 60;
    let negative = o[0] == b'-';
    Suffix {
        fraction,
        zero_fraction,
        offset: Some(if negative { -mag } else { mag }),
        minus_zero: negative && mag == 0,
    }
}

fn shown(s: &str) -> String {
    let t: String = s.chars().take(64).collect();
    format!("{t:?}")
}

fn invalid(s: &str, path: &str) -> TimeError {
    TimeError::new(
        "time_invalid",
        path,
        format!(
            "{} is not a time: write a date, T, a time with seconds, and Z or an offset, such as 2026-04-18T09:00:00Z or 2026-04-18T09:00:00-04:00",
            shown(s)
        ),
    )
}

/// Check the offset of a time the grammar accepted: at most 14:00, never
/// `-00:00`.
fn check_offset(s: &str, sfx: &Suffix, path: &str) -> TimeResult<()> {
    if let Some(off) = sfx.offset {
        if off.abs() > MAX_OFFSET_SECONDS {
            return Err(TimeError::new(
                "time_offset_out_of_range",
                path,
                format!(
                    "{} has offset {}; offsets reach at most 14:00 either way",
                    shown(s),
                    format_offset(off)
                ),
            ));
        }
    }
    if sfx.minus_zero {
        return Err(TimeError::new(
            "time_offset_unknown",
            path,
            format!(
                "{} is written with -00:00, which means the offset is unknown; write Z for UTC or the real offset",
                shown(s)
            ),
        ));
    }
    Ok(())
}

/// Read a grant time as a builder does (design 3.3.12, "Builder input"): the
/// core's grammar (`time_invalid`), no non-zero fraction of a second
/// (`time_fraction_not_allowed`), an offset of at most 14:00
/// (`time_offset_out_of_range`) and never `-00:00` (`time_offset_unknown`).
/// The zone check of window and pause bounds is [`super::build_window`]'s.
///
/// Round 14 F14-9 (conformance L1): a fraction whose 1 to 9 digits are all
/// zero (`.000`, as JavaScript's `toISOString` writes, or `.0000000`, as
/// .NET's round-trip format writes) names the whole second. Every time this
/// reader accepts carries `Z` or an offset, so it is read as that second and
/// returned as non-canonical: the builder writes it with `Z` and reports
/// `converted_to_utc`, and [`parse_grant_time`] refuses it as
/// `not_canonical`. A local time written without an offset never reaches
/// here with a fraction: the grammar refuses it and the local-form reader
/// takes only `YYYY-MM-DDTHH:MM:SS`, so `2027-02-01T03:30:00.000` stays
/// `time_invalid`.
pub fn parse_grant_time_input(s: &str, path: &str) -> TimeResult<GrantTimeInput> {
    let ns = parse_protocol_time_ns(s).map_err(|_| invalid(s, path))?;
    let sfx = suffix(s);
    if sfx.fraction && !sfx.zero_fraction {
        return Err(TimeError::new(
            "time_fraction_not_allowed",
            path,
            format!(
                "{} has a fraction of a second; grant times are whole seconds",
                shown(s)
            ),
        ));
    }
    check_offset(s, &sfx, path)?;
    // No fraction, or one of zeros only, so the instant is a whole number of
    // seconds; the grammar's range keeps it well inside i64.
    let seconds = (ns / NS) as i64;
    Ok(GrantTimeInput {
        seconds,
        offset_seconds: sfx.offset.unwrap_or(0),
        canonical: sfx.offset.is_none() && !sfx.fraction,
    })
}

/// Read a grant time as the validator does: the builder's rules, then the
/// canonical form, `Z` and whole seconds (`not_canonical`). Returns whole
/// seconds since the Unix epoch. For window and pause bounds use
/// [`super::validate_window`], which also checks a written offset against
/// the zone.
pub fn parse_grant_time(s: &str, path: &str) -> TimeResult<i64> {
    let t = parse_grant_time_input(s, path)?;
    if !t.canonical {
        return Err(not_canonical_time(s, t.seconds, path));
    }
    Ok(t.seconds)
}

pub(crate) fn not_canonical_time(s: &str, seconds: i64, path: &str) -> TimeError {
    TimeError::new(
        "not_canonical",
        path,
        format!(
            "{} must be written in UTC with Z: {}",
            shown(s),
            format_grant_time(seconds)
        ),
    )
}

/// Read a target's `time` or `runStartedAt` (design 3.8): the core's grammar,
/// a fraction allowed, an offset of at most 14:00 and never `-00:00`.
/// Returns exact nanoseconds since the Unix epoch.
pub fn parse_target_time(s: &str, path: &str) -> TimeResult<i128> {
    let ns = parse_protocol_time_ns(s).map_err(|_| invalid(s, path))?;
    check_offset(s, &suffix(s), path)?;
    Ok(ns)
}

/// Write whole seconds since the Unix epoch as a grant time,
/// `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_grant_time(seconds: i64) -> String {
    crate::time::epoch_seconds_to_iso(seconds)
}

/// Write an instant in nanoseconds since the Unix epoch as a target time in
/// UTC: `YYYY-MM-DDTHH:MM:SSZ`, with a fraction of a second only when the
/// instant has one, written without trailing zeros
/// (`2027-10-31T01:00:00.5Z`). The inverse of [`parse_target_time`] for
/// instants written with `Z`, for every instant the grammar reads (year 0001
/// to 9999). The edges of an opening (round 8 X5) are written this way, so a
/// fraction appears only when a run start had one.
pub fn format_target_time(ns: i128) -> String {
    let seconds = ns.div_euclid(NS);
    let fraction = ns.rem_euclid(NS);
    let whole = format_grant_time(seconds as i64);
    if fraction == 0 {
        return whole;
    }
    let digits = format!("{fraction:09}");
    format!(
        "{}.{}Z",
        &whole[..whole.len() - 1],
        digits.trim_end_matches('0')
    )
}

/// Write an offset in seconds as `+HH:MM` or `-HH:MM` (zero is `+00:00`).
/// Seconds past the minute, which no accepted zone has, are dropped toward
/// zero; callers check whole minutes first.
pub fn format_offset(seconds: i32) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let m = seconds.unsigned_abs() / 60;
    format!("{sign}{:02}:{:02}", m / 60, m % 60)
}

/// Read a written offset, as in `window.offsets`: exactly `+HH:MM` or
/// `-HH:MM` (`time_invalid`), at most 14:00 (`time_offset_out_of_range`),
/// never `-00:00` (`time_offset_unknown`). Returns seconds east of UTC.
pub fn parse_offset(s: &str, path: &str) -> TimeResult<i32> {
    let b = s.as_bytes();
    let digit = |i: usize| {
        b.get(i)
            .filter(|c| c.is_ascii_digit())
            .map(|c| i32::from(c - b'0'))
    };
    let well_formed = b.len() == 6 && (b[0] == b'+' || b[0] == b'-') && b[3] == b':';
    let (Some(h1), Some(h2), Some(m1), Some(m2)) = (digit(1), digit(2), digit(4), digit(5)) else {
        return Err(bad_offset(s, path));
    };
    if !well_formed || m1 > 5 {
        return Err(bad_offset(s, path));
    }
    let mag = (h1 * 10 + h2) * 3600 + (m1 * 10 + m2) * 60;
    if mag > MAX_OFFSET_SECONDS {
        return Err(TimeError::new(
            "time_offset_out_of_range",
            path,
            format!("offset {} is beyond 14:00", shown(s)),
        ));
    }
    if b[0] == b'-' && mag == 0 {
        return Err(TimeError::new(
            "time_offset_unknown",
            path,
            "-00:00 means the offset is unknown; a zero offset is written +00:00",
        ));
    }
    Ok(if b[0] == b'-' { -mag } else { mag })
}

fn bad_offset(s: &str, path: &str) -> TimeError {
    TimeError::new(
        "time_invalid",
        path,
        format!("{} is not an offset: write +HH:MM or -HH:MM", shown(s)),
    )
}

/// Read `validFrom` and `validUntil` as a builder does when no zone is known:
/// grant times with any offset up to 14:00 and no zone check, `validFrom`
/// first (`validity_inverted`, at `validUntil`). An empty validity is
/// inverted. A local time written without an offset is `time_invalid` here;
/// the grant builder reads it in the window's zone with
/// [`super::parse_validity_in_zone`] (round 9 R9-8).
pub fn parse_validity_input(
    valid_from: &str,
    valid_until: &str,
    from_path: &str,
    until_path: &str,
) -> TimeResult<(GrantTimeInput, GrantTimeInput)> {
    let from = parse_grant_time_input(valid_from, from_path)?;
    let until = parse_grant_time_input(valid_until, until_path)?;
    if from.seconds >= until.seconds {
        return Err(inverted_validity(from.seconds, until.seconds, until_path));
    }
    Ok((from, until))
}

/// Read `validFrom` and `validUntil` as the validator does: each canonical,
/// `validFrom` first. Returns whole seconds.
pub fn parse_validity(
    valid_from: &str,
    valid_until: &str,
    from_path: &str,
    until_path: &str,
) -> TimeResult<(i64, i64)> {
    let from = parse_grant_time(valid_from, from_path)?;
    let until = parse_grant_time(valid_until, until_path)?;
    if from >= until {
        return Err(inverted_validity(from, until, until_path));
    }
    Ok((from, until))
}

pub(super) fn inverted_validity(from: i64, until: i64, path: &str) -> TimeError {
    TimeError::new(
        "validity_inverted",
        path,
        format!(
            "validUntil ({}) must be after validFrom ({})",
            format_grant_time(until),
            format_grant_time(from)
        ),
    )
}
