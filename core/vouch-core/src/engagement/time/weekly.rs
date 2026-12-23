//! Weekly hours (design 3.3.14).
//!
//! Local time in the window's zone, as minutes of the week from Monday
//! 00:00 (0) to the end of Sunday (10080). An arc includes its `from` and
//! excludes its `until`. The canonical form is the union of every arc as
//! maximal arcs sorted by `from`, split at Monday 00:00, the week's end
//! written `sun 24:00`. The whole week means no limit, so `weekly` is left
//! out.
//!
//! A builder reads `weekly` as a list whose items are each an arc
//! (`{"from": "mon 09:00", "until": "mon 17:00"}`) or a shorthand object
//! (`{"days": [...], "start": "22:00", "end": "06:00"}`), and takes the union
//! of all of them (design 3.3.14, round 5 Z7). The value itself is always a
//! list: a bare shorthand object is `wrong_type`.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Map, Value};

use super::{join, join_index, type_name, TimeError, TimeResult};

/// Minutes in a week.
pub const MINUTES_PER_WEEK: u32 = 7 * 1440;
/// The most arcs `window.weekly` may hold after merging (design 3.9). The
/// cap counts the canonical form: a request's raw list, and a shorthand's
/// `days`, are bounded only by the 1 MiB text limit (round 8 X13).
pub const MAX_WEEKLY_ENTRIES: usize = 1024;

const WORDS: usize = (MINUTES_PER_WEEK as usize).div_ceil(64);
const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const SHORTHAND_MEMBERS: [&str; 3] = ["days", "start", "end"];

/// A set of minutes of the week, never empty and never the whole week.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weekly {
    bits: [u64; WORDS],
    /// The canonical arcs, `[from, until)` in minutes of the week.
    arcs: Vec<(u32, u32)>,
}

/// Weekly hours as a builder read them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeeklyInput {
    /// The hours, or `None` when they cover the whole week (no limit, so
    /// `weekly` is left out).
    pub weekly: Option<Weekly>,
    /// True when the canonical form differs from what was written (arcs
    /// merged or split, shorthand expanded, the whole week dropped); list
    /// order alone is no change.
    pub changed: bool,
}

struct Bits([u64; WORDS]);

impl Bits {
    /// Mark `[from, until)`, `until` at most the end of the week, a whole
    /// 64-bit word at a time, so a long arc costs at most `WORDS` steps and
    /// a megabyte of long arcs stays cheap (round 8 X13).
    fn set_range(&mut self, from: u32, until: u32) {
        let mut m = from;
        while m < until {
            let bit = m % 64;
            let n = (until - m).min(64 - bit);
            let mask = if n == 64 {
                u64::MAX
            } else {
                ((1u64 << n) - 1) << bit
            };
            self.0[(m / 64) as usize] |= mask;
            m += n;
        }
    }

    fn count(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }

    /// Mark `[from, until)`, where `until` may pass the end of the week and
    /// wrap to Monday.
    fn set_wrapping(&mut self, from: u32, until: u32) {
        if until <= MINUTES_PER_WEEK {
            self.set_range(from, until);
        } else {
            self.set_range(from, MINUTES_PER_WEEK);
            self.set_range(0, until - MINUTES_PER_WEEK);
        }
    }
}

fn has(bits: &[u64; WORDS], m: u32) -> bool {
    bits[(m / 64) as usize] & (1u64 << (m % 64)) != 0
}

impl Weekly {
    fn from_bits(bits: [u64; WORDS]) -> Weekly {
        let mut arcs = Vec::new();
        let mut m = 0u32;
        while m < MINUTES_PER_WEEK {
            if has(&bits, m) {
                let from = m;
                while m < MINUTES_PER_WEEK && has(&bits, m) {
                    m += 1;
                }
                arcs.push((from, m));
            } else {
                m += 1;
            }
        }
        Weekly { bits, arcs }
    }

    /// True when the minute of the week (0 is Monday 00:00) is inside.
    pub fn contains_minute(&self, minute: u32) -> bool {
        minute < MINUTES_PER_WEEK && has(&self.bits, minute)
    }

    /// True when `count` consecutive minutes of the week starting at `first`
    /// (wrapping from Sunday into Monday) are all inside. The split at
    /// Monday 00:00 is no gap.
    pub fn contains_run(&self, first: u32, count: u64) -> bool {
        if count >= u64::from(MINUTES_PER_WEEK) {
            return false; // never the whole week
        }
        let first = first % MINUTES_PER_WEEK;
        (0..count as u32).all(|i| has(&self.bits, (first + i) % MINUTES_PER_WEEK))
    }

    /// The run of inside minutes that holds `minute` (0 is Monday 00:00), as
    /// `[start, end)` in minutes from this week's Monday 00:00, or `None`
    /// when the minute is outside. A run across Monday 00:00 is one run, so
    /// `start` is negative when it began the week before and `end` passes the
    /// week's end when it runs into the next: the canonical split is no edge
    /// (round 8 X5). The set never covers the whole week, so a run is always
    /// shorter than a week.
    pub(crate) fn run_around(&self, minute: u32) -> Option<(i64, i64)> {
        let i = self.arcs.partition_point(|&(from, _)| from <= minute);
        let &(from, until) = self.arcs.get(i.checked_sub(1)?)?;
        if minute >= until {
            return None;
        }
        let week = i64::from(MINUTES_PER_WEEK);
        let (first, last) = (self.arcs[0], self.arcs[self.arcs.len() - 1]);
        let wraps = first.0 == 0 && last.1 == MINUTES_PER_WEEK;
        let start = if wraps && from == 0 {
            i64::from(last.0) - week
        } else {
            i64::from(from)
        };
        let end = if wraps && until == MINUTES_PER_WEEK {
            week + i64::from(first.1)
        } else {
            i64::from(until)
        };
        Some((start, end))
    }

    /// The canonical arcs, `[from, until)` in minutes of the week.
    pub fn arcs(&self) -> &[(u32, u32)] {
        &self.arcs
    }

    /// How many minutes of the week are inside.
    pub fn minutes(&self) -> u32 {
        self.bits.iter().map(|w| w.count_ones()).sum()
    }

    /// True when every minute of `self` is in `other` (`None` is the whole
    /// week).
    pub fn is_subset_of(&self, other: Option<&Weekly>) -> bool {
        match other {
            None => true,
            Some(o) => self
                .bits
                .iter()
                .zip(o.bits.iter())
                .all(|(a, b)| a & !b == 0),
        }
    }

    /// The canonical `window.weekly` value.
    pub fn to_json(&self) -> Value {
        Value::Array(
            self.arcs
                .iter()
                .map(|&(from, until)| {
                    let mut m = Map::new();
                    m.insert("from".into(), Value::String(format_minute(from)));
                    m.insert("until".into(), Value::String(format_minute(until)));
                    Value::Object(m)
                })
                .collect(),
        )
    }
}

/// A set of UTC minutes of the week, numbered as [`minute_of_week`] numbers
/// a UTC minute count: the hours several grants share while each grant's
/// offset stays fixed (round 17 F17-2). Starts as the whole week.
#[derive(Clone, Debug)]
pub(crate) struct UtcWeek([u64; WORDS]);

impl UtcWeek {
    pub(crate) fn whole() -> UtcWeek {
        let mut b = Bits([0; WORDS]);
        b.set_range(0, MINUTES_PER_WEEK);
        UtcWeek(b.0)
    }

    /// Keep only the UTC minutes that `weekly` holds when read with a fixed
    /// offset of `offset_minutes`: UTC minute `u` is local minute `u +
    /// offset` of the week.
    pub(crate) fn keep(&mut self, weekly: &Weekly, offset_minutes: i64) {
        let week = i64::from(MINUTES_PER_WEEK);
        let mut b = Bits([0; WORDS]);
        for &(from, until) in &weekly.arcs {
            let first = (i64::from(from) - offset_minutes).rem_euclid(week) as u32;
            b.set_wrapping(first, first + (until - from));
        }
        for (a, x) in self.0.iter_mut().zip(b.0) {
            *a &= x;
        }
    }

    /// True when any of `count` consecutive minutes of the week starting at
    /// `first` (wrapping from Sunday into Monday) is in the set.
    pub(crate) fn meets_run(&self, first: u32, count: u64) -> bool {
        let week = u64::from(MINUTES_PER_WEEK);
        if count >= week {
            return self.0.iter().any(|&w| w != 0);
        }
        let first = first % MINUTES_PER_WEEK;
        let end = u64::from(first) + count;
        if end <= week {
            self.meets_range(first, end as u32)
        } else {
            self.meets_range(first, MINUTES_PER_WEEK) || self.meets_range(0, (end - week) as u32)
        }
    }

    /// True when any minute of `[from, until)` is in the set, a whole 64-bit
    /// word at a time.
    fn meets_range(&self, from: u32, until: u32) -> bool {
        let mut m = from;
        while m < until {
            let bit = m % 64;
            let n = (until - m).min(64 - bit);
            let mask = if n == 64 {
                u64::MAX
            } else {
                ((1u64 << n) - 1) << bit
            };
            if self.0[(m / 64) as usize] & mask != 0 {
                return true;
            }
            m += n;
        }
        false
    }
}

/// Write a minute of the week as `mon 09:00`; the week's end is `sun 24:00`.
pub(crate) fn format_minute(m: u32) -> String {
    if m >= MINUTES_PER_WEEK {
        return String::from("sun 24:00");
    }
    let day = DAYS[(m / 1440) as usize];
    let r = m % 1440;
    format!("{day} {:02}:{:02}", r / 60, r % 60)
}

/// The minute of the week (Monday 00:00 is 0) of a count of local minutes
/// since 1970-01-01T00:00 local time, which was a Thursday.
pub(crate) fn minute_of_week(local_minutes: i64) -> u32 {
    (local_minutes + 3 * 1440).rem_euclid(i64::from(MINUTES_PER_WEEK)) as u32
}

/// `HH:MM`, 00:00 to 23:59, or 24:00 when allowed.
fn read_hhmm(s: &str, allow_24: bool) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() != 5
        || b[2] != b':'
        || !b
            .iter()
            .enumerate()
            .all(|(i, c)| i == 2 || c.is_ascii_digit())
    {
        return None;
    }
    let h = u32::from(b[0] - b'0') * 10 + u32::from(b[1] - b'0');
    let m = u32::from(b[3] - b'0') * 10 + u32::from(b[4] - b'0');
    if m > 59 {
        return None;
    }
    if h < 24 || (allow_24 && h == 24 && m == 0) {
        Some(h * 60 + m)
    } else {
        None
    }
}

fn read_day(s: &str) -> Option<u32> {
    DAYS.iter().position(|d| *d == s).map(|i| i as u32)
}

/// `mon 09:00` to a minute of the week. An `until` may be `sun 24:00`.
fn read_day_time(s: &str, until: bool) -> Option<u32> {
    let (day, time) = s.split_once(' ')?;
    let d = read_day(day)?;
    let t = read_hhmm(time, until && d == 6)?;
    Some(d * 1440 + t)
}

fn invalid(path: &str, detail: impl Into<String>) -> TimeError {
    TimeError::new("weekly_invalid", path, detail)
}

/// An absent member of an arc or a shorthand object (round 9 R9-4).
fn missing(path: &str, detail: impl Into<String>) -> TimeError {
    TimeError::new("missing_member", path, detail)
}

fn text<'a>(m: &'a Map<String, Value>, key: &str, entry: &str, what: &str) -> TimeResult<&'a str> {
    let p = join(entry, key);
    match m.get(key) {
        None => Err(missing(&p, format!("{what} needs {key}"))),
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(v) => Err(TimeError::new(
            "wrong_type",
            &p,
            format!("{key} is a string, not {}", type_name(v)),
        )),
    }
}

fn unknown_member(
    m: &Map<String, Value>,
    allowed: &[&str],
    entry: &str,
    what: &str,
) -> TimeResult<()> {
    let mut extra: Vec<&String> = m
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .collect();
    extra.sort();
    if let Some(k) = extra.first() {
        return Err(TimeError::new(
            "unknown_member",
            &join(entry, k),
            format!("{what} has only {}", allowed.join(" and ")),
        ));
    }
    Ok(())
}

/// Mark one item of the list: a shorthand object when it holds `days`,
/// `start` or `end`, else an arc, `{from, until}`. An arc runs forward when
/// `until` is later, wraps past the end of the week when `until` is earlier
/// on another day, and is `weekly_ambiguous_arc` when `until` is earlier on
/// the same day.
fn mark_arc(entry: &Value, path: &str, bits: &mut Bits) -> TimeResult<()> {
    let Value::Object(m) = entry else {
        return Err(TimeError::new(
            "wrong_type",
            path,
            format!(
                "an item of weekly is an arc or a shorthand object, not {}",
                type_name(entry)
            ),
        ));
    };
    if SHORTHAND_MEMBERS.iter().any(|k| m.contains_key(*k)) {
        return mark_shorthand(m, path, bits);
    }
    unknown_member(m, &["from", "until"], path, "a weekly arc")?;
    let from_text = text(m, "from", path, "a weekly arc")?;
    let from = read_day_time(from_text, false).ok_or_else(|| {
        invalid(
            &join(path, "from"),
            format!("{from_text:?} is not a day and time such as mon 09:00"),
        )
    })?;
    let until_text = text(m, "until", path, "a weekly arc")?;
    let until = read_day_time(until_text, true).ok_or_else(|| {
        invalid(
            &join(path, "until"),
            format!(
                "{until_text:?} is not a day and time such as fri 17:00 (sun 24:00 ends the week)"
            ),
        )
    })?;
    if from == until {
        return Err(TimeError::new(
            "weekly_empty_arc",
            &join(path, "until"),
            "from equals until, so the arc covers no time",
        ));
    }
    if until > from {
        bits.set_range(from, until);
        return Ok(());
    }
    // `until` is earlier. On the same day (`fri 22:00` to `fri 06:00`) it
    // almost always means the next morning, so it is refused; on another day
    // the arc wraps past the end of the week.
    if from / 1440 == until / 1440 {
        return Err(TimeError::new(
            "weekly_ambiguous_arc",
            &join(path, "until"),
            format!(
                "{from_text} to {until_text} names one day with until first; for the next morning write the next day, such as {} {}",
                DAYS[((from / 1440 + 1) % 7) as usize],
                &until_text[4..]
            ),
        ));
    }
    bits.set_range(from, MINUTES_PER_WEEK);
    bits.set_range(0, until);
    Ok(())
}

/// Mark the shorthand `{days, start, end}`: for each day, `start` to `end`,
/// the next day when `end` is earlier. An `end` of `24:00` is the end of
/// that day (round 9 R9-7); a `start` of `24:00` is `weekly_invalid`. Empty
/// `days` is `weekly_empty`; `start` equal to `end` is `weekly_empty_arc`.
/// Repeated days add nothing. An absent member is `missing_member`.
fn mark_shorthand(m: &Map<String, Value>, path: &str, bits: &mut Bits) -> TimeResult<()> {
    unknown_member(m, &SHORTHAND_MEMBERS, path, "the weekly shorthand")?;
    let days_path = join(path, "days");
    let days = match m.get("days") {
        None => return Err(missing(&days_path, "the weekly shorthand needs days")),
        Some(Value::Array(days)) => days,
        Some(v) => {
            return Err(TimeError::new(
                "wrong_type",
                &days_path,
                format!("days is a list, not {}", type_name(v)),
            ))
        }
    };
    if days.is_empty() {
        return Err(TimeError::new(
            "weekly_empty",
            &days_path,
            "days is empty, so the shorthand covers no time; a missing weekly means the whole week",
        ));
    }
    let mut list = Vec::with_capacity(days.len());
    for (i, d) in days.iter().enumerate() {
        let dp = join_index(&days_path, i);
        let Value::String(s) = d else {
            return Err(TimeError::new(
                "wrong_type",
                &dp,
                format!("a day is a string, not {}", type_name(d)),
            ));
        };
        list.push(read_day(s).ok_or_else(|| {
            invalid(
                &dp,
                format!("{s:?} is not a day: write mon, tue, wed, thu, fri, sat or sun"),
            )
        })?);
    }
    let start_text = text(m, "start", path, "the weekly shorthand")?;
    let start = read_hhmm(start_text, false).ok_or_else(|| {
        invalid(
            &join(path, "start"),
            format!("{start_text:?} is not a time from 00:00 to 23:59"),
        )
    })?;
    let end_text = text(m, "end", path, "the weekly shorthand")?;
    let end = read_hhmm(end_text, true).ok_or_else(|| {
        invalid(
            &join(path, "end"),
            format!("{end_text:?} is not a time from 00:00 to 24:00 (24:00 ends the day)"),
        )
    })?;
    if start == end {
        return Err(TimeError::new(
            "weekly_empty_arc",
            &join(path, "end"),
            "start equals end, so the shorthand covers no time",
        ));
    }
    for d in list {
        let from = d * 1440 + start;
        let until = if end > start {
            d * 1440 + end
        } else {
            (d + 1) * 1440 + end
        };
        bits.set_wrapping(from, until);
    }
    Ok(())
}

/// Read `window.weekly` as a builder does: a non-empty list (`weekly_empty`)
/// of items in any order, each an arc or a shorthand object, taken as their
/// union. Returns the canonical hours, or `None` for the whole week. The
/// canonical form holds at most [`MAX_WEEKLY_ENTRIES`] arcs, else
/// `list_too_long` at `path` (round 8 X13: the cap counts arcs after merging,
/// never the items written).
pub fn parse_weekly_input(value: &Value, path: &str) -> TimeResult<WeeklyInput> {
    crate::nesting::deep_guard!(Err(super::too_deep(path)); value);
    let mut bits = Bits([0; WORDS]);
    let written: Vec<String> = match value {
        Value::Array(list) => {
            if list.is_empty() {
                return Err(TimeError::new(
                    "weekly_empty",
                    path,
                    "weekly is empty; leave it out for the whole week",
                ));
            }
            for (i, entry) in list.iter().enumerate() {
                mark_arc(entry, &join_index(path, i), &mut bits)?;
            }
            list.iter()
                .map(crate::jcs::canonicalize_to_string)
                .collect()
        }
        other => {
            return Err(TimeError::new(
                "wrong_type",
                path,
                format!(
                    "weekly is a list of arcs and shorthand objects, not {}{}",
                    type_name(other),
                    if other.is_object() {
                        "; put the shorthand object inside a list"
                    } else {
                        ""
                    }
                ),
            ))
        }
    };
    let count = bits.count();
    if count == 0 {
        return Err(TimeError::new(
            "weekly_empty",
            path,
            "weekly covers no time",
        ));
    }
    if count == MINUTES_PER_WEEK {
        return Ok(WeeklyInput {
            weekly: None,
            changed: true,
        });
    }
    let weekly = Weekly::from_bits(bits.0);
    if weekly.arcs.len() > MAX_WEEKLY_ENTRIES {
        return Err(TimeError::new(
            "list_too_long",
            path,
            format!(
                "weekly holds at most {MAX_WEEKLY_ENTRIES} arcs after merging; this gives {}",
                weekly.arcs.len()
            ),
        ));
    }
    let mut written = written;
    let mut canonical: Vec<String> = match weekly.to_json() {
        Value::Array(a) => a.iter().map(crate::jcs::canonicalize_to_string).collect(),
        _ => Vec::new(),
    };
    written.sort();
    canonical.sort();
    Ok(WeeklyInput {
        changed: written != canonical,
        weekly: Some(weekly),
    })
}

/// Read `window.weekly` as the validator does: the builder's rules, then the
/// canonical form (`not_canonical`), a list of arcs that never covers the
/// whole week.
pub fn parse_weekly(value: &Value, path: &str) -> TimeResult<Weekly> {
    crate::nesting::deep_guard!(Err(super::too_deep(path)); value);
    let read = parse_weekly_input(value, path)?;
    let Some(weekly) = read.weekly else {
        return Err(TimeError::new(
            "not_canonical",
            path,
            "weekly covers the whole week, which means no limit; a grant leaves it out",
        ));
    };
    if weekly.to_json() != *value {
        return Err(TimeError::new(
            "not_canonical",
            path,
            format!(
                "a grant writes weekly as its merged arcs, sorted: {}",
                crate::jcs::canonicalize_to_string(&weekly.to_json())
            ),
        ));
    }
    Ok(weekly)
}
