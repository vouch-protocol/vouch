//! The window object: zone, bounds, offset schedule, weekly hours, pauses and
//! run limits (design 3.2, 3.3.12 to 3.3.15, 3.4).

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Map, Value};

use super::instant::{
    format_grant_time, format_offset, inverted_validity, not_canonical_time, parse_grant_time,
    parse_grant_time_input, GrantTimeInput, MAX_NS, MIN_NS, NS,
};
use super::weekly::{parse_weekly, parse_weekly_input, Weekly};
use super::zone::{
    check_schedule, parse_schedule, parse_zone, parse_zone_input, LocalTimeMapping, Schedule, Zone,
    ZoneInput,
};
use super::{join, join_index, read_int, type_name, TimeError, TimeResult};

/// The most pauses `window.pauses` may hold after merging (design 3.9). A
/// builder counts the merged list, so a request's raw list is bounded only by
/// the 1 MiB text limit; the validator reads a canonical list and counts it
/// as written (round 8 X13).
pub const MAX_PAUSES: usize = 1024;
/// The largest `maxRunMinutes`, 2^53 - 1.
const MAX_SAFE: i64 = (1 << 53) - 1;

/// A request may carry `offsets` (a signed root given back, round 8 X12): the
/// builder drops it unread and writes its own.
const REQUEST_MEMBERS: [&str; 8] = [
    "timeZone",
    "start",
    "end",
    "offsets",
    "weekly",
    "pauses",
    "maxRunMinutes",
    "minClockSkewSeconds",
];
const GRANT_MEMBERS: [&str; 8] = [
    "timeZone",
    "start",
    "end",
    "offsets",
    "weekly",
    "pauses",
    "maxRunMinutes",
    "minClockSkewSeconds",
];

/// One pause, `[start, end)` in whole seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pause {
    pub start: i64,
    pub end: i64,
}

/// A window's time rules, read from a grant the validator accepted.
#[derive(Clone, Debug)]
pub struct WindowRules {
    pub zone: Zone,
    /// `[start, end)`, whole seconds.
    pub start: i64,
    pub end: i64,
    /// The recorded offset schedule (empty for `UTC`).
    pub schedule: Schedule,
    /// `None` is the whole week.
    pub weekly: Option<Weekly>,
    /// Sorted, merged: no two overlap or touch.
    pub pauses: Vec<Pause>,
    pub max_run_minutes: Option<i64>,
    pub min_clock_skew_seconds: Option<i64>,
}

/// One grant's time members: its validity and its window.
#[derive(Clone, Debug)]
pub struct GrantTimes {
    /// `[valid_from, valid_until)`, whole seconds.
    pub valid_from: i64,
    pub valid_until: i64,
    pub window: WindowRules,
}

/// One entry of the report's `rewrites` (design 3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rewrite {
    pub kind: &'static str,
    /// Request pointers, sorted.
    pub input_paths: Vec<String>,
    /// Grant pointers, sorted; empty for a drop.
    pub grant_paths: Vec<String>,
    /// `converted_to_utc` only: the local reading and the UTC text.
    pub local: Option<String>,
    pub utc: Option<String>,
    /// `zone_renamed` only.
    pub from: Option<String>,
    pub to: Option<String>,
}

impl Rewrite {
    fn new(
        kind: &'static str,
        mut input_paths: Vec<String>,
        mut grant_paths: Vec<String>,
    ) -> Rewrite {
        input_paths.sort();
        grant_paths.sort();
        Rewrite {
            kind,
            input_paths,
            grant_paths,
            local: None,
            utc: None,
            from: None,
            to: None,
        }
    }

    /// The report's JSON form.
    pub fn to_json(&self) -> Value {
        let list = |v: &[String]| Value::Array(v.iter().cloned().map(Value::String).collect());
        let mut m = Map::new();
        m.insert("kind".into(), Value::String(self.kind.into()));
        m.insert("inputPaths".into(), list(&self.input_paths));
        m.insert("grantPaths".into(), list(&self.grant_paths));
        for (k, v) in [
            ("local", &self.local),
            ("utc", &self.utc),
            ("from", &self.from),
            ("to", &self.to),
        ] {
            if let Some(v) = v {
                m.insert(k.into(), Value::String(v.clone()));
            }
        }
        Value::Object(m)
    }
}

/// One entry of the report's `localTimes`, which [`build_window`] sorts by
/// path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalTime {
    pub path: String,
    pub local: String,
}

/// What [`build_window`] returns: the canonical `window` value, its rules,
/// and its part of the report.
#[derive(Clone, Debug)]
pub struct BuiltWindow {
    pub value: Value,
    pub rules: WindowRules,
    /// Sorted by their JCS bytes.
    pub rewrites: Vec<Rewrite>,
    pub local_times: Vec<LocalTime>,
    /// Grant pointers the builder filled (`window/offsets`).
    pub builder_filled: Vec<String>,
}

/// How [`build_window`] reads its input.
#[derive(Clone, Copy, Debug)]
pub struct WindowBuild<'a> {
    /// The request's top-level `timesAreUtc` (round 5 Z7): a bound written
    /// with a zero offset is UTC even where the zone's offset is not zero.
    pub times_are_utc: bool,
    /// Where the window sits in the request (`/window`).
    pub input_base: &'a str,
    /// Where it sits in the grant (`/credentialSubject/engagement/window`).
    pub grant_base: &'a str,
    /// Window members a sub-grant builder copied from the parent rather than
    /// from the request (round 5 Z8). A member the request supplies with the
    /// parent's value (`start`, `end`, or the whole `pauses` list) counts as
    /// copied too (round 8 X19); the sub-grant builder decides that and
    /// lists it here. Their bounds are read as the canonical grant times they
    /// already are: the builder-input offset rules apply only to bounds the
    /// request supplies. Copied pauses are cut to the child's window, and
    /// pauses wholly outside it are dropped. Cut and dropped pauses are part
    /// of the filled `pauses` member, so they get no rewrite.
    pub copied: &'a [&'a str],
    /// Grant pointers of `validFrom` and `validUntil` (`/validFrom`,
    /// `/validUntil`). When given, their local readings join `localTimes`
    /// (design 3.3.12).
    pub validity_paths: Option<[&'a str; 2]>,
}

fn shown(s: &str) -> String {
    let t: String = s.chars().take(64).collect();
    format!("{t:?}")
}

/// Read a window or pause bound as a builder does (design 3.3.12): a grant
/// time whose non-zero offset equals the zone's offset at that instant, and
/// whose zero offset (`Z` or `+00:00`) is refused the same way where the
/// zone's offset is not zero, unless `times_are_utc`
/// (`time_offset_mismatch`). `validFrom`, `validUntil` and
/// `delegationMatrix.effectiveFrom` take no zone check on an explicit
/// offset, and share only the local-time rule below: they are read with
/// [`parse_grant_time_in_zone`] (round 8 X10, round 9 R9-8).
///
/// A local time written without an offset (`2027-05-03T08:00:00`) is read in
/// the window's zone (round 6 V21). When it names exactly one instant, that
/// instant is returned as a non-canonical input, so the builder writes it in
/// UTC and reports `converted_to_utc`. A repeated or skipped local time is
/// `time_invalid`, and the detail gives both offsets or says it does not
/// exist. With `times_are_utc`, a local time is accepted only where the
/// zone's offset is zero, since the request says its times are UTC and the
/// text could be either; elsewhere it is `time_invalid`. The validator never
/// reads this form ([`parse_zoned_bound`]).
pub fn parse_zoned_bound_input(
    s: &str,
    zone: &Zone,
    times_are_utc: bool,
    path: &str,
) -> TimeResult<GrantTimeInput> {
    let t = match parse_grant_time_input(s, path) {
        Ok(t) => t,
        Err(e) => {
            return match (e.code, zone.map_local_time(s)) {
                (
                    "time_invalid",
                    Some(LocalTimeMapping::Unique {
                        seconds,
                        offset_seconds,
                    }),
                ) => local_bound(s, seconds, offset_seconds, zone, times_are_utc, path, e),
                _ => Err(with_hint(e, s, zone)),
            }
        }
    };
    let at = zone.offset_at(t.seconds, path)?;
    if t.offset_seconds != 0 && t.offset_seconds != at {
        return Err(mismatch(s, t.offset_seconds, at, zone, path));
    }
    if t.offset_seconds == 0 && at != 0 && !times_are_utc {
        return Err(TimeError::new(
            "time_offset_mismatch",
            path,
            format!(
                "{} is written in UTC, but {} is at {} then, so it may be local time written with Z; write the local time with {}, or set timesAreUtc to true if it really is UTC",
                shown(s),
                zone.name(),
                format_offset(at),
                format_offset(at)
            ),
        ));
    }
    Ok(t)
}

/// A local time without an offset that names one instant in the zone
/// (round 6 V21): the instant must be a grant time the zone data covers,
/// at a supported offset, and with `times_are_utc` the offset must be zero.
fn local_bound(
    s: &str,
    seconds: i64,
    offset_seconds: i32,
    zone: &Zone,
    times_are_utc: bool,
    path: &str,
    grammar: TimeError,
) -> TimeResult<GrantTimeInput> {
    let range = (MIN_NS / NS) as i64..=(MAX_NS / NS) as i64;
    if !range.contains(&seconds) {
        return Err(with_hint(grammar, s, zone));
    }
    let at = zone.offset_at(seconds, path)?;
    if at != offset_seconds {
        return Err(with_hint(grammar, s, zone));
    }
    if times_are_utc && at != 0 {
        return Err(TimeError::new(
            "time_invalid",
            path,
            format!(
                "{} has no offset, and timesAreUtc is set, so it could be UTC without its Z or local time in {} ({}{}); write Z or the offset",
                shown(s),
                zone.name(),
                s,
                format_offset(at)
            ),
        ));
    }
    Ok(GrantTimeInput {
        seconds,
        offset_seconds,
        canonical: false,
    })
}

/// Read a window or pause bound as the validator does: a non-zero offset
/// must still match the zone (`time_offset_mismatch`), and then the time
/// must be canonical (`not_canonical`). A grant's times are UTC, so `Z`
/// needs no zone check.
pub fn parse_zoned_bound(s: &str, zone: &Zone, path: &str) -> TimeResult<i64> {
    let t = parse_grant_time_input(s, path)?;
    if t.offset_seconds != 0 {
        let at = zone.offset_at(t.seconds, path)?;
        if t.offset_seconds != at {
            return Err(mismatch(s, t.offset_seconds, at, zone, path));
        }
    }
    if !t.canonical {
        return Err(not_canonical_time(s, t.seconds, path));
    }
    Ok(t.seconds)
}

/// True when `s` is a local time written without an offset,
/// `YYYY-MM-DDTHH:MM:SS` (round 6 V21): the one form a builder reads in the
/// window's zone. Any other text is read by the grammar alone.
pub fn is_local_time_text(s: &str) -> bool {
    Zone::utc().map_local_time(s).is_some()
}

/// Read `validFrom`, `validUntil` or `delegationMatrix.effectiveFrom` as a
/// builder does, once the window's zone is known (design 3.3.12, round 8
/// X10, round 9 R9-8).
///
/// Text with `Z` or an offset is a grant time with any offset up to 14:00
/// and no zone check ([`parse_grant_time_input`]). A local time written
/// without an offset ([`is_local_time_text`]) is read in the window's zone
/// under the window bounds' one-instant rule ([`parse_zoned_bound_input`]):
/// one instant is returned as a non-canonical input, so the builder writes it
/// in UTC and reports `converted_to_utc`; a time the zone repeats or skips is
/// `time_invalid`, with both offsets or the skip in the detail; with
/// `times_are_utc`, it is accepted only where the zone's offset is zero.
pub fn parse_grant_time_in_zone(
    s: &str,
    zone: &Zone,
    times_are_utc: bool,
    path: &str,
) -> TimeResult<GrantTimeInput> {
    if is_local_time_text(s) {
        parse_zoned_bound_input(s, zone, times_are_utc, path)
    } else {
        parse_grant_time_input(s, path)
    }
}

/// Read `validFrom` and `validUntil` as a builder does, once the window's
/// zone is known (round 9 R9-8): each with [`parse_grant_time_in_zone`],
/// `validFrom` first, then `validity_inverted` at `until_path`. Without a
/// zone, [`super::parse_validity_input`] reads the same text and refuses a
/// local time (`time_invalid`).
pub fn parse_validity_in_zone(
    valid_from: &str,
    valid_until: &str,
    zone: &Zone,
    times_are_utc: bool,
    from_path: &str,
    until_path: &str,
) -> TimeResult<(GrantTimeInput, GrantTimeInput)> {
    let from = parse_grant_time_in_zone(valid_from, zone, times_are_utc, from_path)?;
    let until = parse_grant_time_in_zone(valid_until, zone, times_are_utc, until_path)?;
    if from.seconds >= until.seconds {
        return Err(inverted_validity(from.seconds, until.seconds, until_path));
    }
    Ok((from, until))
}

/// Read a request window's zone as [`build_window`] reads it first: the
/// window is an object, every member is one a request may give, and
/// `timeZone` is an accepted name. So its refusals are the ones
/// `build_window` would give first. The grant builder calls it to read a
/// local `validFrom` or `validUntil` in the zone before the window's own
/// bounds (round 9 R9-8).
pub fn read_window_zone(window: &Value, input_base: &str) -> TimeResult<ZoneInput> {
    crate::nesting::deep_guard!(Err(super::too_deep(input_base)); window);
    let Value::Object(obj) = window else {
        return Err(TimeError::new(
            "wrong_type",
            input_base,
            format!("window is an object, not {}", type_name(window)),
        ));
    };
    first_unknown(
        obj,
        &REQUEST_MEMBERS,
        input_base,
        "not a window member a request may give",
    )?;
    let zone_text = string_member(
        obj,
        "timeZone",
        input_base,
        "missing_time_zone",
        "a time zone",
    )?;
    parse_zone_input(zone_text, &join(input_base, "timeZone"))
}

fn mismatch(s: &str, written: i32, at: i32, zone: &Zone, path: &str) -> TimeError {
    TimeError::new(
        "time_offset_mismatch",
        path,
        format!(
            "{} is written with {}, but {} is at {} at that instant",
            shown(s),
            format_offset(written),
            zone.name(),
            format_offset(at)
        ),
    )
}

fn with_hint(mut e: TimeError, s: &str, zone: &Zone) -> TimeError {
    if e.code == "time_invalid" {
        if let Some(hint) = zone.local_time_hint(s) {
            e.detail = format!("{} is not a grant time: {hint}", shown(s));
        }
    }
    e
}

fn string_member<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    base: &str,
    missing: &'static str,
    what: &str,
) -> TimeResult<&'a str> {
    let p = join(base, key);
    match obj.get(key) {
        None => Err(TimeError::new(
            missing,
            &p,
            format!("the window needs {what}"),
        )),
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(v) => Err(TimeError::new(
            "wrong_type",
            &p,
            format!("{key} is a string, not {}", type_name(v)),
        )),
    }
}

fn first_unknown(
    obj: &Map<String, Value>,
    allowed: &[&str],
    base: &str,
    detail: &str,
) -> TimeResult<()> {
    let mut extra: Vec<&String> = obj
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .collect();
    extra.sort();
    if let Some(k) = extra.first() {
        return Err(TimeError::new("unknown_member", &join(base, k), detail));
    }
    Ok(())
}

fn check_order(start: i64, end: i64, end_path: &str) -> TimeResult<()> {
    if start >= end {
        return Err(TimeError::new(
            "window_inverted",
            end_path,
            format!(
                "the window's end ({}) must be after its start ({})",
                format_grant_time(end),
                format_grant_time(start)
            ),
        ));
    }
    Ok(())
}

fn check_inside_validity(
    start: i64,
    end: i64,
    valid_from: i64,
    valid_until: i64,
    start_path: &str,
    end_path: &str,
) -> TimeResult<()> {
    if start < valid_from {
        return Err(TimeError::new(
            "window_outside_validity",
            start_path,
            format!(
                "the window starts at {}, before validFrom ({})",
                format_grant_time(start),
                format_grant_time(valid_from)
            ),
        ));
    }
    if end > valid_until {
        return Err(TimeError::new(
            "window_outside_validity",
            end_path,
            format!(
                "the window ends at {}, after validUntil ({})",
                format_grant_time(end),
                format_grant_time(valid_until)
            ),
        ));
    }
    Ok(())
}

fn pause_entry<'a>(item: &'a Value, path: &str) -> TimeResult<(&'a str, &'a str)> {
    let Value::Object(m) = item else {
        return Err(TimeError::new(
            "wrong_type",
            path,
            format!("a pause is an object, not {}", type_name(item)),
        ));
    };
    first_unknown(m, &["start", "end"], path, "a pause has only start and end")?;
    let read = |key: &str| -> TimeResult<&'a str> {
        let p = join(path, key);
        match m.get(key) {
            // Round 9 R9-4: an absent member of an object in a list.
            None => Err(TimeError::new(
                "missing_member",
                &p,
                format!("a pause needs both start and end; {key} is missing"),
            )),
            Some(Value::String(s)) => Ok(s.as_str()),
            Some(v) => Err(TimeError::new(
                "wrong_type",
                &p,
                format!("{key} is a string, not {}", type_name(v)),
            )),
        }
    };
    Ok((read("start")?, read("end")?))
}

/// `pause_inverted`, then `pause_outside_window` for a pause that shares no
/// instant with the window `[start, end)` (round 10 R10-11). A pause that
/// ends at or before the window's start is refused at its `start`, one that
/// starts at or after the window's end at its `end`. A wrong year or month
/// lands here. A pause partly outside the window passes this check: a
/// builder cuts it ([`cut_pause`]), and the validator refuses it as
/// `not_canonical` ([`check_pause_inside`]).
fn check_pause(p: Pause, start: i64, end: i64, path: &str) -> TimeResult<()> {
    if p.start >= p.end {
        return Err(TimeError::new(
            "pause_inverted",
            &join(path, "end"),
            format!(
                "the pause's end ({}) must be after its start ({})",
                format_grant_time(p.end),
                format_grant_time(p.start)
            ),
        ));
    }
    if p.end <= start {
        return Err(TimeError::new(
            "pause_outside_window",
            &join(path, "start"),
            format!(
                "the pause, {} to {}, lies wholly before the window, which starts at {}",
                format_grant_time(p.start),
                format_grant_time(p.end),
                format_grant_time(start)
            ),
        ));
    }
    if p.start >= end {
        return Err(TimeError::new(
            "pause_outside_window",
            &join(path, "end"),
            format!(
                "the pause, {} to {}, lies wholly after the window, which ends at {}",
                format_grant_time(p.start),
                format_grant_time(p.end),
                format_grant_time(end)
            ),
        ));
    }
    Ok(())
}

/// A pause that overlaps the window, cut to `[start, end)` (round 10
/// R10-11). The cut only removes time when testing is closed anyway, so a
/// pause never widens testing. Returns the cut pause and whether its start
/// and its end were cut.
fn cut_pause(p: Pause, start: i64, end: i64) -> (Pause, bool, bool) {
    let cut = Pause {
        start: p.start.max(start),
        end: p.end.min(end),
    };
    (cut, cut.start != p.start, cut.end != p.end)
}

/// The validator's rule for a pause that overlaps the window: it lies
/// wholly inside, or it is `not_canonical`, because a builder cuts it to
/// the window (round 10 R10-11).
fn check_pause_inside(p: Pause, start: i64, end: i64, path: &str) -> TimeResult<()> {
    let (_, start_cut, end_cut) = cut_pause(p, start, end);
    if start_cut || end_cut {
        let (key, edge) = if start_cut {
            ("start", "starts before the window")
        } else {
            ("end", "ends after the window")
        };
        return Err(TimeError::new(
            "not_canonical",
            &join(path, key),
            format!(
                "the pause {edge} ({} to {}); a builder cuts a pause to the window",
                format_grant_time(start),
                format_grant_time(end)
            ),
        ));
    }
    Ok(())
}

fn pauses_list<'a>(v: &'a Value, path: &str) -> TimeResult<&'a Vec<Value>> {
    let Value::Array(list) = v else {
        return Err(TimeError::new(
            "wrong_type",
            path,
            format!("pauses is a list, not {}", type_name(v)),
        ));
    };
    Ok(list)
}

/// At most [`MAX_PAUSES`] pauses: the builder passes the merged count, the
/// validator the canonical list's length.
fn check_pause_count(count: usize, path: &str) -> TimeResult<()> {
    if count > MAX_PAUSES {
        return Err(TimeError::new(
            "list_too_long",
            path,
            format!("pauses holds at most {MAX_PAUSES} pauses after merging; this gives {count}"),
        ));
    }
    Ok(())
}

fn run_limits(obj: &Map<String, Value>, base: &str) -> TimeResult<(Option<i64>, Option<i64>)> {
    let max_run = obj
        .get("maxRunMinutes")
        .map(|v| read_int(v, 1, MAX_SAFE, &join(base, "maxRunMinutes"), "wrong_type"))
        .transpose()?;
    let min_skew = obj
        .get("minClockSkewSeconds")
        .map(|v| {
            read_int(
                v,
                1,
                crate::time::MAX_CLOCK_SKEW_SECONDS,
                &join(base, "minClockSkewSeconds"),
                "clock_skew_invalid",
            )
        })
        .transpose()?;
    Ok((max_run, min_skew))
}

/// Sort pauses and merge those that overlap or touch. Returns the merged
/// list and, for each input pause, the index of the merged pause it went
/// into.
fn merge_pauses(pauses: &[Pause]) -> (Vec<Pause>, Vec<usize>) {
    let mut order: Vec<usize> = (0..pauses.len()).collect();
    order.sort_by_key(|&i| (pauses[i].start, pauses[i].end));
    let mut merged: Vec<Pause> = Vec::new();
    let mut into = vec![0usize; pauses.len()];
    for i in order {
        let p = pauses[i];
        match merged.last_mut() {
            Some(last) if p.start <= last.end => last.end = last.end.max(p.end),
            _ => merged.push(p),
        }
        into[i] = merged.len() - 1;
    }
    (merged, into)
}

fn window_json(rules: &WindowRules) -> Value {
    let mut m = Map::new();
    m.insert("timeZone".into(), Value::String(rules.zone.name().into()));
    m.insert(
        "start".into(),
        Value::String(format_grant_time(rules.start)),
    );
    m.insert("end".into(), Value::String(format_grant_time(rules.end)));
    if !rules.zone.is_utc() {
        m.insert("offsets".into(), rules.schedule.to_json());
    }
    if let Some(w) = &rules.weekly {
        m.insert("weekly".into(), w.to_json());
    }
    if !rules.pauses.is_empty() {
        let list = rules
            .pauses
            .iter()
            .map(|p| {
                let mut o = Map::new();
                o.insert("start".into(), Value::String(format_grant_time(p.start)));
                o.insert("end".into(), Value::String(format_grant_time(p.end)));
                Value::Object(o)
            })
            .collect();
        m.insert("pauses".into(), Value::Array(list));
    }
    if let Some(v) = rules.max_run_minutes {
        m.insert("maxRunMinutes".into(), Value::from(v));
    }
    if let Some(v) = rules.min_clock_skew_seconds {
        m.insert("minClockSkewSeconds".into(), Value::from(v));
    }
    Value::Object(m)
}

/// Build the canonical `window` from a request's loose form (design 3.3.12
/// to 3.3.15). `valid_from` and `valid_until` are the grant's validity,
/// already read. Checks, in order, the first failure naming the code:
/// unknown members, the zone, `start`, `end` (each with the zone check),
/// `window_inverted`, `window_outside_validity`, the offset schedule,
/// `weekly` (at most [`super::MAX_WEEKLY_ENTRIES`] arcs after merging),
/// `pauses` (each bound with the zone check, then `pause_inverted` and
/// `pause_outside_window`, then at most [`MAX_PAUSES`] after merging),
/// `maxRunMinutes` and `minClockSkewSeconds`.
///
/// Round 10 R10-11: `pause_outside_window` is for a pause wholly outside the
/// window. A request pause partly outside it is cut to `[start, end)` and
/// reported `cut_to_window`, from the cut bounds of the request's pause to
/// the same bounds of the grant's pause it went into. A copied pause keeps
/// its own rule: cut, or dropped when wholly outside, with no rewrite.
///
/// A request's `window.offsets` (round 8 X12), whatever its value, is
/// dropped unread and reported `dropped_redundant` with empty `grantPaths`;
/// the builder writes the schedule it computes and lists it in
/// `builderFilled`.
pub fn build_window(
    window: &Value,
    valid_from: i64,
    valid_until: i64,
    opts: &WindowBuild<'_>,
) -> TimeResult<BuiltWindow> {
    let ib = opts.input_base;
    let gb = opts.grant_base;
    let copied = |k: &str| opts.copied.contains(&k);
    // The object, its members and the zone, in the order read_window_zone
    // checks them.
    let zi = read_window_zone(window, ib)?;
    let Value::Object(obj) = window else {
        return Err(TimeError::new(
            "wrong_type",
            ib,
            format!("window is an object, not {}", type_name(window)),
        ));
    };
    let mut rewrites: Vec<Rewrite> = Vec::new();
    if obj.contains_key("offsets") {
        rewrites.push(Rewrite::new(
            "dropped_redundant",
            vec![join(ib, "offsets")],
            Vec::new(),
        ));
    }
    let zone = zi.zone;
    if zi.renamed {
        let mut r = Rewrite::new(
            "zone_renamed",
            vec![join(ib, "timeZone")],
            vec![join(gb, "timeZone")],
        );
        r.from = Some(zi.written);
        r.to = Some(zone.name().into());
        rewrites.push(r);
    }

    let mut bound = |key: &'static str, missing: &'static str, what: &str| -> TimeResult<i64> {
        let text = string_member(obj, key, ib, missing, what)?;
        let p = join(ib, key);
        if copied(key) {
            return parse_grant_time(text, &p);
        }
        let t = parse_zoned_bound_input(text, &zone, opts.times_are_utc, &p)?;
        if !t.canonical {
            let mut r = Rewrite::new("converted_to_utc", vec![p], vec![join(gb, key)]);
            r.local = zone.local_reading(t.seconds);
            r.utc = Some(format_grant_time(t.seconds));
            rewrites.push(r);
        }
        Ok(t.seconds)
    };
    let start = bound("start", "missing_window_start", "a start")?;
    let end = bound("end", "missing_window_end", "an end")?;
    check_order(start, end, &join(ib, "end"))?;
    check_inside_validity(
        start,
        end,
        valid_from,
        valid_until,
        &join(ib, "start"),
        &join(ib, "end"),
    )?;

    let schedule = zone.schedule(start, end, &join(gb, "offsets"))?;

    let weekly = match obj.get("weekly") {
        None => None,
        Some(v) => {
            let p = join(ib, "weekly");
            let read = parse_weekly_input(v, &p)?;
            if read.changed {
                let grant_paths = match (&read.weekly, v) {
                    (None, _) => Vec::new(),
                    (Some(w), _) => (0..w.arcs().len())
                        .map(|i| join_index(&join(gb, "weekly"), i))
                        .collect(),
                };
                let input_paths = match v {
                    Value::Array(list) => (0..list.len()).map(|i| join_index(&p, i)).collect(),
                    _ => vec![p.clone()],
                };
                let kind = if read.weekly.is_none() {
                    "dropped_redundant"
                } else {
                    "merged"
                };
                rewrites.push(Rewrite::new(kind, input_paths, grant_paths));
            }
            read.weekly
        }
    };

    let mut pauses: Vec<Pause> = Vec::new();
    let mut pause_inputs: Vec<(String, GrantTimeInput, GrantTimeInput)> = Vec::new();
    // For each pause, whether a builder cut its start and its end to the
    // window (round 10 R10-11; copied pauses are cut without a rewrite).
    let mut pause_cuts: Vec<(bool, bool)> = Vec::new();
    if let Some(v) = obj.get("pauses") {
        let p = join(ib, "pauses");
        let list = pauses_list(v, &p)?;
        if list.is_empty() {
            rewrites.push(Rewrite::new("dropped_empty", vec![p.clone()], Vec::new()));
        }
        for (i, item) in list.iter().enumerate() {
            let ip = join_index(&p, i);
            let (s_text, e_text) = pause_entry(item, &ip)?;
            let (s, e) = if copied("pauses") {
                let s = parse_grant_time(s_text, &join(&ip, "start"))?;
                let e = parse_grant_time(e_text, &join(&ip, "end"))?;
                let whole = |x: i64| GrantTimeInput {
                    seconds: x,
                    offset_seconds: 0,
                    canonical: true,
                };
                if s >= e {
                    check_pause(Pause { start: s, end: e }, start, end, &ip)?;
                }
                // A copied pause is cut to the child's window.
                let cut = Pause {
                    start: s.max(start),
                    end: e.min(end),
                };
                if cut.start >= cut.end {
                    continue;
                }
                (whole(cut.start), whole(cut.end))
            } else {
                let s = parse_zoned_bound_input(
                    s_text,
                    &zone,
                    opts.times_are_utc,
                    &join(&ip, "start"),
                )?;
                let e =
                    parse_zoned_bound_input(e_text, &zone, opts.times_are_utc, &join(&ip, "end"))?;
                (s, e)
            };
            let pause = Pause {
                start: s.seconds,
                end: e.seconds,
            };
            check_pause(pause, start, end, &ip)?;
            // Round 10 R10-11: a request pause partly outside the window is
            // cut to it. A copied pause is already inside.
            let (pause, start_cut, end_cut) = cut_pause(pause, start, end);
            pauses.push(pause);
            pause_inputs.push((ip, s, e));
            pause_cuts.push((start_cut, end_cut));
        }
    }
    let (merged, into) = merge_pauses(&pauses);
    check_pause_count(merged.len(), &join(ib, "pauses"))?;
    let gp = join(gb, "pauses");
    let mut sources: Vec<Vec<String>> = vec![Vec::new(); merged.len()];
    for (i, &k) in into.iter().enumerate() {
        sources[k].push(pause_inputs[i].0.clone());
    }
    for (k, from) in sources.into_iter().enumerate() {
        if from.len() > 1 {
            rewrites.push(Rewrite::new("merged", from, vec![join_index(&gp, k)]));
        }
    }
    // Round 10 R10-11: each cut pause, from the bounds the builder cut to
    // the same bounds of the pause it went into. A cut start becomes the
    // window's start, the earliest a pause can start, so the merged pause
    // starts there too; the same holds for a cut end.
    for (i, &(start_cut, end_cut)) in pause_cuts.iter().enumerate() {
        let ip = &pause_inputs[i].0;
        let target = join_index(&gp, into[i]);
        let keys: Vec<&str> = [("start", start_cut), ("end", end_cut)]
            .iter()
            .filter(|(_, cut)| *cut)
            .map(|(k, _)| *k)
            .collect();
        if !keys.is_empty() {
            rewrites.push(Rewrite::new(
                "cut_to_window",
                keys.iter().map(|k| join(ip, k)).collect(),
                keys.iter().map(|k| join(&target, k)).collect(),
            ));
        }
    }
    for (i, (ip, s, e)) in pause_inputs.iter().enumerate() {
        let k = into[i];
        for (key, t, kept) in [
            ("start", s, merged[k].start == s.seconds),
            ("end", e, merged[k].end == e.seconds),
        ] {
            if !t.canonical {
                let grant_path = if kept {
                    join(&join_index(&gp, k), key)
                } else {
                    join_index(&gp, k)
                };
                let mut r = Rewrite::new("converted_to_utc", vec![join(ip, key)], vec![grant_path]);
                r.local = zone.local_reading(t.seconds);
                r.utc = Some(format_grant_time(t.seconds));
                rewrites.push(r);
            }
        }
    }

    let (max_run_minutes, min_clock_skew_seconds) = run_limits(obj, ib)?;

    let rules = WindowRules {
        zone,
        start,
        end,
        schedule,
        weekly,
        pauses: merged,
        max_run_minutes,
        min_clock_skew_seconds,
    };
    let mut local_times = Vec::new();
    let mut add_local = |path: String, s: i64| {
        if let Some(local) = rules.zone.local_reading(s) {
            local_times.push(LocalTime { path, local });
        }
    };
    if let Some([from_path, until_path]) = opts.validity_paths {
        add_local(from_path.into(), valid_from);
        add_local(until_path.into(), valid_until);
    }
    add_local(join(gb, "start"), rules.start);
    add_local(join(gb, "end"), rules.end);
    for (k, p) in rules.pauses.iter().enumerate() {
        add_local(join(&join_index(&gp, k), "start"), p.start);
        add_local(join(&join_index(&gp, k), "end"), p.end);
    }
    local_times.sort_by(|a, b| a.path.cmp(&b.path));
    rewrites.sort_by_key(|r| crate::jcs::canonicalize_to_string(&r.to_json()));
    let builder_filled = if rules.zone.is_utc() {
        Vec::new()
    } else {
        vec![join(gb, "offsets")]
    };
    Ok(BuiltWindow {
        value: window_json(&rules),
        rules,
        rewrites,
        local_times,
        builder_filled,
    })
}

/// Validate a grant's `window` and read its rules (design 3.2, 3.3.12 to
/// 3.3.15). The same parsers as [`build_window`], and every value must be
/// canonical (`not_canonical`). The recorded schedule is recomputed with this
/// core's zone data ([`check_schedule`]); `recorded_release` is the grant's
/// `dataVersions.timeZone`. A pause wholly outside the window is
/// `pause_outside_window`; one partly outside it is `not_canonical`, because a
/// builder cuts it (round 10 R10-11).
pub fn validate_window(
    window: &Value,
    valid_from: i64,
    valid_until: i64,
    recorded_release: Option<&str>,
    base: &str,
) -> TimeResult<WindowRules> {
    crate::nesting::deep_guard!(Err(super::too_deep(base)); window);
    let Value::Object(obj) = window else {
        return Err(TimeError::new(
            "wrong_type",
            base,
            format!("window is an object, not {}", type_name(window)),
        ));
    };
    first_unknown(obj, &GRANT_MEMBERS, base, "not a member of window")?;

    let zone_text = string_member(obj, "timeZone", base, "missing_time_zone", "a time zone")?;
    let zone = parse_zone(zone_text, &join(base, "timeZone"), recorded_release)?;
    let bound = |key: &str, missing: &'static str, what: &str| -> TimeResult<i64> {
        let text = string_member(obj, key, base, missing, what)?;
        parse_zoned_bound(text, &zone, &join(base, key))
    };
    let start = bound("start", "missing_window_start", "a start")?;
    let end = bound("end", "missing_window_end", "an end")?;
    check_order(start, end, &join(base, "end"))?;
    check_inside_validity(
        start,
        end,
        valid_from,
        valid_until,
        &join(base, "start"),
        &join(base, "end"),
    )?;

    let op = join(base, "offsets");
    let schedule = match (zone.is_utc(), obj.get("offsets")) {
        (true, None) => Schedule::default(),
        (true, Some(_)) => {
            return Err(TimeError::new(
                "not_canonical",
                &op,
                "a UTC window has no offset schedule",
            ))
        }
        (false, None) => {
            return Err(TimeError::new(
                "missing_window_offsets",
                &op,
                "a window in a zone other than UTC records its offset schedule",
            ))
        }
        (false, Some(v)) => {
            let recorded = parse_schedule(v, &op)?;
            check_schedule(&recorded, &zone, start, end, recorded_release, &op)?;
            recorded
        }
    };

    let weekly = obj
        .get("weekly")
        .map(|v| parse_weekly(v, &join(base, "weekly")))
        .transpose()?;

    let mut pauses: Vec<Pause> = Vec::new();
    if let Some(v) = obj.get("pauses") {
        let p = join(base, "pauses");
        let list = pauses_list(v, &p)?;
        check_pause_count(list.len(), &p)?;
        if list.is_empty() {
            return Err(TimeError::new(
                "not_canonical",
                &p,
                "an empty pauses list is left out",
            ));
        }
        for (i, item) in list.iter().enumerate() {
            let ip = join_index(&p, i);
            let (s_text, e_text) = pause_entry(item, &ip)?;
            let pause = Pause {
                start: parse_zoned_bound(s_text, &zone, &join(&ip, "start"))?,
                end: parse_zoned_bound(e_text, &zone, &join(&ip, "end"))?,
            };
            check_pause(pause, start, end, &ip)?;
            check_pause_inside(pause, start, end, &ip)?;
            if let Some(prev) = pauses.last() {
                if pause.start <= prev.end {
                    return Err(TimeError::new(
                        "not_canonical",
                        &ip,
                        "pauses are sorted by start, and pauses that overlap or touch are merged",
                    ));
                }
            }
            pauses.push(pause);
        }
    }

    let (max_run_minutes, min_clock_skew_seconds) = run_limits(obj, base)?;
    Ok(WindowRules {
        zone,
        start,
        end,
        schedule,
        weekly,
        pauses,
        max_run_minutes,
        min_clock_skew_seconds,
    })
}
