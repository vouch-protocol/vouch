//! The window's time zone and its offset schedule (design 3.3.12, 3.3.13
//! and 6).
//!
//! The zone data is the IANA time zone database release the pinned
//! `jiff-tzdb` crate bundles, read with `jiff`. Only the builders and the
//! validator read it: names, offset checks, local readings for the report,
//! and the offset schedule. Decisions read local time only through the
//! schedule a grant records, so the hours a client signed never move without
//! a new grant.

#[allow(unused_imports)]
use crate::prelude::*;

use core::cmp::Ordering;

use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::Timestamp;
use serde_json::{Map, Value};

use super::instant::{format_grant_time, format_offset, parse_grant_time, parse_offset, NS};
use super::zone_names::{
    ACCEPTED, ACCEPTED_SHA256, BACKWARD_SHA256, ETCETERA_SHA256, FIXED_OFFSET, LEGACY,
    RENAMED_TO_UTC, ZONE1970_TAB_SHA256, ZONE_RELEASE, ZONE_TAB_SHA256,
};
use super::{join, join_index, type_name, TimeError, TimeResult};

/// The most entries `window.offsets` may hold (design 3.9).
pub const MAX_OFFSETS: usize = 64;

/// The last instant the zone data can be read at, in seconds since the Unix
/// epoch: 9999-12-30T22:00:00Z, the end of `jiff`'s range. A window in a zone
/// other than `UTC` must end by then (`time_invalid`).
pub const ZONE_DATA_MAX_SECONDS: i64 = 253_402_207_200;

/// The IANA time zone database release this core carries (`2026f`). It is
/// the `timeZone` member of `dataVersions`.
pub fn zone_release() -> &'static str {
    ZONE_RELEASE
}

/// Where this core's zone names come from: the release and the SHA-256 of
/// the files the generator read, and of the accepted list it wrote. They are
/// the time zone part of `dataSources` and of the vectors' `versions.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneSources {
    pub release: &'static str,
    pub zone1970_tab_sha256: &'static str,
    pub zone_tab_sha256: &'static str,
    pub backward_sha256: &'static str,
    pub etcetera_sha256: &'static str,
    /// SHA-256 of the accepted names, sorted by bytes, joined with newlines.
    pub accepted_names_sha256: &'static str,
}

/// [`ZoneSources`] for this core.
pub fn zone_sources() -> ZoneSources {
    ZoneSources {
        release: ZONE_RELEASE,
        zone1970_tab_sha256: ZONE1970_TAB_SHA256,
        zone_tab_sha256: ZONE_TAB_SHA256,
        backward_sha256: BACKWARD_SHA256,
        etcetera_sha256: ETCETERA_SHA256,
        accepted_names_sha256: ACCEPTED_SHA256,
    }
}

/// Every accepted zone name, sorted by bytes: `UTC` and every name in the
/// release's `zone1970.tab` or `zone.tab`.
pub fn accepted_zone_names() -> &'static [&'static str] {
    ACCEPTED
}

/// Check a recorded release name, `^[0-9]{4}[a-z]$` (`data_version_invalid`).
pub fn parse_zone_release(s: &str, path: &str) -> TimeResult<()> {
    let b = s.as_bytes();
    let ok = b.len() == 5 && b[..4].iter().all(u8::is_ascii_digit) && b[4].is_ascii_lowercase();
    if !ok {
        let shown: String = s.chars().take(32).collect();
        return Err(TimeError::new(
            "data_version_invalid",
            path,
            format!("{shown:?} is not a time zone database release name such as 2026f"),
        ));
    }
    Ok(())
}

/// Order two release names (both already checked): as text, which orders
/// releases by age.
pub fn compare_releases(a: &str, b: &str) -> Ordering {
    a.as_bytes().cmp(b.as_bytes())
}

/// True when `recorded` is a well-formed release newer than this core's.
fn recorded_is_newer(recorded: Option<&str>) -> bool {
    recorded.is_some_and(|r| {
        parse_zone_release(r, "").is_ok() && compare_releases(r, ZONE_RELEASE) == Ordering::Greater
    })
}

/// An accepted time zone, ready to read offsets from.
#[derive(Clone, Debug)]
pub struct Zone {
    name: &'static str,
    /// `None` for `UTC`.
    tz: Option<TimeZone>,
}

/// A zone name as a builder read it.
#[derive(Clone, Debug)]
pub struct ZoneInput {
    pub zone: Zone,
    /// The name as the request wrote it.
    pub written: String,
    /// True when the builder rewrote it (another capitalization, or
    /// `Etc/UTC` and `Etc/GMT` written `UTC`): the report's `zone_renamed`.
    pub renamed: bool,
}

/// How a local time written without an offset maps to instants in a zone
/// ([`Zone::map_local_time`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalTimeMapping {
    /// Exactly one instant: whole seconds since the Unix epoch, and the
    /// zone's offset then.
    Unique { seconds: i64, offset_seconds: i32 },
    /// The local time happens twice, because the clocks go back: the offset
    /// of the first time and of the second.
    Repeated { first: i32, second: i32 },
    /// The local time never happens, because the clocks skip it.
    Skipped,
}

fn find_exact(s: &str) -> Option<&'static str> {
    ACCEPTED.binary_search(&s).ok().map(|i| ACCEPTED[i])
}

fn find_any_case(list: &'static [&'static str], s: &str) -> Option<&'static str> {
    list.iter().copied().find(|n| n.eq_ignore_ascii_case(s))
}

fn find_legacy(s: &str) -> Option<(&'static str, &'static str)> {
    LEGACY
        .iter()
        .copied()
        .find(|(n, _)| n.eq_ignore_ascii_case(s))
}

fn shown(s: &str) -> String {
    let t: String = s.chars().take(64).collect();
    format!("{t:?}")
}

/// The refusals every reading of a zone name shares: an empty name, a
/// fixed-offset name and a legacy name. `None` when the name is none of them.
fn refuse_known(s: &str, path: &str) -> Option<TimeError> {
    if s.is_empty() {
        return Some(TimeError::new(
            "missing_time_zone",
            path,
            "the window needs a time zone, such as Europe/Berlin or UTC",
        ));
    }
    if let Some(name) = find_any_case(FIXED_OFFSET, s) {
        return Some(TimeError::new(
            "time_zone_fixed_offset",
            path,
            format!(
                "{name} is a fixed offset, and the sign in its name is the reverse of the usual one; name the place whose clocks the client follows, or use UTC"
            ),
        ));
    }
    if let Some((name, target)) = find_legacy(s) {
        let detail = match target {
            "" => format!(
                "{name} is a legacy name for a rule, not a place; name the place whose clocks the client follows, or use UTC"
            ),
            // Round 13 F13-10: GMT and the other UTC names are UTC all year.
            "Etc/UTC" | "Etc/GMT" => format!(
                "{name} is a legacy name; the time zone database links it to {target}; this is UTC all year, so write UTC; for UK local time write Europe/London"
            ),
            _ => format!(
                "{name} is a legacy name; the time zone database links it to {target}; write the name of the place the client means"
            ),
        };
        return Some(TimeError::new("time_zone_legacy_name", path, detail));
    }
    None
}

/// Read a zone name as a builder does (design 3.3.13). Accepted: `UTC` and
/// the release's `zone1970.tab` and `zone.tab` names, in any ASCII
/// capitalization (the builder writes the database's own). `Etc/UTC` and
/// `Etc/GMT` become `UTC`. Refused: an empty name (`missing_time_zone`),
/// `Etc/GMT+N` and `Etc/GMT-N` (`time_zone_fixed_offset`), every other name
/// the database knows (`time_zone_legacy_name`, the detail naming the zone it
/// links to), and anything else (`time_zone_unknown`).
pub fn parse_zone_input(s: &str, path: &str) -> TimeResult<ZoneInput> {
    let name = if let Some(n) = find_exact(s) {
        n
    } else if let Some(n) = find_any_case(ACCEPTED, s) {
        n
    } else if find_any_case(RENAMED_TO_UTC, s).is_some() {
        "UTC"
    } else if let Some(e) = refuse_known(s, path) {
        return Err(e);
    } else {
        return Err(unknown_zone(s, path));
    };
    Ok(ZoneInput {
        zone: Zone::load(name, path)?,
        written: s.to_string(),
        renamed: name != s,
    })
}

/// Read a zone name as the validator does: exactly an accepted name. Another
/// capitalization, or `Etc/UTC` and `Etc/GMT`, is `not_canonical`. An unknown
/// name is `time_zone_data_outdated` when the grant records a newer release
/// than this core's (`recorded_release`), else `time_zone_unknown`.
pub fn parse_zone(s: &str, path: &str, recorded_release: Option<&str>) -> TimeResult<Zone> {
    if let Some(n) = find_exact(s) {
        return Zone::load(n, path);
    }
    let canonical =
        find_any_case(ACCEPTED, s).or_else(|| find_any_case(RENAMED_TO_UTC, s).map(|_| "UTC"));
    if let Some(n) = canonical {
        return Err(TimeError::new(
            "not_canonical",
            path,
            format!("a grant writes this zone as {n}"),
        ));
    }
    if let Some(e) = refuse_known(s, path) {
        return Err(e);
    }
    if recorded_is_newer(recorded_release) {
        return Err(TimeError::new(
            "time_zone_data_outdated",
            path,
            format!(
                "{} is not a zone in release {ZONE_RELEASE}; the grant was built on a newer release, so this core's zone data is out of date",
                shown(s)
            ),
        ));
    }
    Err(unknown_zone(s, path))
}

fn unknown_zone(s: &str, path: &str) -> TimeError {
    // Round 14 F14-19 (conformance L6, design 3.3.13): a name that holds a
    // space, such as India Standard Time, looks like an operating system's
    // own zone name (Windows writes them so), and gets its own advice.
    // Converters from Windows names often give a legacy link (Asia/Calcutta
    // for India Standard Time), so the detail asks for the name zone.tab
    // lists. No table of Windows names is kept.
    //
    // Round 15 canon L8: any Unicode whitespace counts, a no-break space or
    // a tab included. A name that is an accepted zone once trimmed, with its
    // inner whitespace written as `_` (America/New York, " Europe/London"),
    // is a typing slip, not a Windows name, so the detail names the zone.
    let trimmed = s.trim();
    let underscored: String = trimmed
        .chars()
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .collect();
    let meant = if underscored != s {
        find_exact(&underscored)
            .or_else(|| find_any_case(ACCEPTED, &underscored))
            .or_else(|| find_any_case(RENAMED_TO_UTC, &underscored).map(|_| "UTC"))
    } else {
        None
    };
    let detail = if let Some(name) = meant {
        format!(
            "{} is not a time zone in release {ZONE_RELEASE}; a zone name holds no spaces; write {name}",
            shown(s)
        )
    } else if trimmed.chars().any(char::is_whitespace) {
        format!(
            "{} is not a time zone in release {ZONE_RELEASE}; it looks like an operating system's own zone name, such as Windows uses, which is not accepted; write its IANA name as zone.tab lists it, such as Asia/Kolkata for India Standard Time or America/New_York for Eastern Standard Time",
            shown(s)
        )
    } else {
        format!(
            "{} is not a time zone in release {ZONE_RELEASE}; the zone names of an operating system's own settings, such as Eastern Standard Time, are not accepted; write the IANA name, such as America/New_York, Asia/Kolkata or UTC",
            shown(s)
        )
    };
    TimeError::new("time_zone_unknown", path, detail)
}

const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

impl Zone {
    /// The `UTC` zone.
    pub fn utc() -> Zone {
        Zone {
            name: "UTC",
            tz: None,
        }
    }

    fn load(name: &'static str, path: &str) -> TimeResult<Zone> {
        if name == "UTC" {
            return Ok(Zone::utc());
        }
        let unreadable = || {
            TimeError::new(
                "time_zone_unknown",
                path,
                format!("the zone data for {name} cannot be read"),
            )
        };
        let (_, data) = jiff_tzdb::get(name).ok_or_else(unreadable)?;
        let tz = TimeZone::tzif(name, data).map_err(|_| unreadable())?;
        Ok(Zone { name, tz: Some(tz) })
    }

    /// The zone's name, as a grant writes it.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// True for `UTC`, whose offset is always zero and which has no schedule.
    pub fn is_utc(&self) -> bool {
        self.tz.is_none()
    }

    fn timestamp(&self, seconds: i64, path: &str) -> TimeResult<Timestamp> {
        if seconds > ZONE_DATA_MAX_SECONDS {
            return Err(TimeError::new(
                "time_invalid",
                path,
                format!(
                    "{} is past the end of the range the zone data covers ({}); in {} a window must end by then",
                    format_grant_time(seconds),
                    format_grant_time(ZONE_DATA_MAX_SECONDS),
                    self.name
                ),
            ));
        }
        Timestamp::from_second(seconds).map_err(|_| {
            TimeError::new(
                "time_invalid",
                path,
                format!(
                    "{} is outside the range the zone data covers",
                    format_grant_time(seconds)
                ),
            )
        })
    }

    fn check_supported(&self, offset: i32, at: i64, path: &str) -> TimeResult<i32> {
        if offset.abs() > super::MAX_OFFSET_SECONDS || offset % 60 != 0 {
            let mag = offset.unsigned_abs();
            let sign = if offset < 0 { '-' } else { '+' };
            return Err(TimeError::new(
                "time_zone_offset_unsupported",
                path,
                format!(
                    "{} is at offset {sign}{:02}:{:02}:{:02} at {}; offsets must be whole minutes and at most 14:00",
                    self.name,
                    mag / 3600,
                    (mag % 3600) / 60,
                    mag % 60,
                    format_grant_time(at)
                ),
            ));
        }
        Ok(offset)
    }

    /// The zone's offset at an instant, in seconds east of UTC. Refused when
    /// the instant is past the zone data's range (`time_invalid`) or the
    /// offset is not whole minutes or beyond 14:00
    /// (`time_zone_offset_unsupported`).
    pub fn offset_at(&self, seconds: i64, path: &str) -> TimeResult<i32> {
        let Some(tz) = &self.tz else {
            return Ok(0);
        };
        let ts = self.timestamp(seconds, path)?;
        self.check_supported(tz.to_offset(ts).seconds(), seconds, path)
    }

    /// The local reading the report shows (design 3.3.12), such as
    /// `Fri 2026-04-17 22:00:00 -04:00 (EDT, America/New_York)`. The
    /// abbreviation is the zone database's own and may be numeric (`+04`).
    /// `None` when the zone data cannot be read at that instant, or the local
    /// time falls outside 0001-01-01 to 9999-12-31.
    pub fn local_reading(&self, seconds: i64) -> Option<String> {
        let (offset, abbreviation) = match &self.tz {
            None => (0, String::from("UTC")),
            Some(tz) => {
                let ts = self.timestamp(seconds, "").ok()?;
                let info = tz.to_offset_info(ts);
                (info.offset().seconds(), info.abbreviation().to_string())
            }
        };
        let local = seconds.checked_add(i64::from(offset))?;
        let range = (super::instant::MIN_NS / super::instant::NS) as i64
            ..=(super::instant::MAX_NS / super::instant::NS) as i64;
        if !range.contains(&local) {
            return None;
        }
        let iso = format_grant_time(local);
        let weekday = WEEKDAYS[(local.div_euclid(86_400) + 3).rem_euclid(7) as usize];
        let off = if offset % 60 == 0 {
            format_offset(offset)
        } else {
            let mag = offset.unsigned_abs();
            let sign = if offset < 0 { '-' } else { '+' };
            format!(
                "{sign}{:02}:{:02}:{:02}",
                mag / 3600,
                (mag % 3600) / 60,
                mag % 60
            )
        };
        Some(format!(
            "{weekday} {} {} {off} ({abbreviation}, {})",
            &iso[..10],
            &iso[11..19],
            self.name
        ))
    }

    /// How text written as a local time without an offset
    /// (`2027-03-08T09:00:00`, a grant time less its `Z`) maps to instants
    /// in this zone (design 3.3.12, round 6 V21). `None` when the text is
    /// not such a local time. In `UTC` every local time is one instant.
    pub fn map_local_time(&self, s: &str) -> Option<LocalTimeMapping> {
        if s.len() != 19 {
            return None;
        }
        let local_ns = crate::time::parse_protocol_time_ns(&format!("{s}Z")).ok()?;
        let local = i64::try_from(local_ns / NS).ok()?;
        let Some(tz) = &self.tz else {
            return Some(LocalTimeMapping::Unique {
                seconds: local,
                offset_seconds: 0,
            });
        };
        let d = |i: usize, n: usize| s[i..i + n].parse::<i64>().ok();
        let dt = jiff::civil::DateTime::new(
            i16::try_from(d(0, 4)?).ok()?,
            i8::try_from(d(5, 2)?).ok()?,
            i8::try_from(d(8, 2)?).ok()?,
            i8::try_from(d(11, 2)?).ok()?,
            i8::try_from(d(14, 2)?).ok()?,
            i8::try_from(d(17, 2)?).ok()?,
            0,
        )
        .ok()?;
        Some(match tz.to_ambiguous_timestamp(dt).offset() {
            AmbiguousOffset::Unambiguous { offset } => LocalTimeMapping::Unique {
                seconds: local.checked_sub(i64::from(offset.seconds()))?,
                offset_seconds: offset.seconds(),
            },
            AmbiguousOffset::Fold { before, after } => LocalTimeMapping::Repeated {
                first: before.seconds(),
                second: after.seconds(),
            },
            AmbiguousOffset::Gap { .. } => LocalTimeMapping::Skipped,
        })
    }

    /// For a local time written without an offset (`2027-03-08T09:00:00`),
    /// the offset or offsets to add in this zone, for a `time_invalid`
    /// detail (design 3.3.12): one, two for a repeated local time, none for a
    /// skipped one. `None` when the text is not such a local time.
    pub fn local_time_hint(&self, s: &str) -> Option<String> {
        let name = self.name;
        Some(match self.map_local_time(s)? {
            LocalTimeMapping::Unique { .. } if self.tz.is_none() => {
                format!("it has no offset; in UTC write {s}Z")
            }
            LocalTimeMapping::Unique { offset_seconds, .. } => format!(
                "it has no offset; in {name} that local time is {s}{}",
                format_offset(offset_seconds)
            ),
            LocalTimeMapping::Repeated { first, second } => format!(
                "it has no offset, and in {name} that local time happens twice: {s}{} the first time, {s}{} the second",
                format_offset(first),
                format_offset(second)
            ),
            LocalTimeMapping::Skipped => format!(
                "it has no offset, and in {name} that local time does not exist: the clocks skip it"
            ),
        })
    }

    /// The zone's offset schedule over the window `[start, end)` (design
    /// 3.3.12): the offset at `start`, then each instant inside the window
    /// where the offset changes, with the new offset. Empty for `UTC`.
    /// Refused when the window is past the zone data's range
    /// (`time_invalid`), an offset met is not whole minutes or beyond 14:00
    /// (`time_zone_offset_unsupported`), or the schedule would have more
    /// than [`MAX_OFFSETS`] entries (`list_too_long`). `path` is where the
    /// schedule is written (`.../window/offsets`).
    pub fn schedule(&self, start: i64, end: i64, path: &str) -> TimeResult<Schedule> {
        let Some(tz) = &self.tz else {
            return Ok(Schedule::default());
        };
        self.timestamp(end, path)?;
        let first = self.offset_at(start, path)?;
        let mut entries = vec![OffsetChange {
            from: start,
            offset: first,
        }];
        for t in tz.following(self.timestamp(start, path)?) {
            let at = t.timestamp().as_second();
            if at >= end {
                break;
            }
            let offset = t.offset().seconds();
            if offset == entries[entries.len() - 1].offset {
                continue;
            }
            self.check_supported(offset, at, path)?;
            entries.push(OffsetChange { from: at, offset });
            if entries.len() > MAX_OFFSETS {
                return Err(TimeError::new(
                    "list_too_long",
                    path,
                    format!(
                        "{} changes its offset more than {} times in this window; shorten the window",
                        self.name,
                        MAX_OFFSETS - 1
                    ),
                ));
            }
        }
        Ok(Schedule { entries })
    }
}

/// One entry of `window.offsets`: from `from` on, the zone is at `offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OffsetChange {
    /// Whole seconds since the Unix epoch.
    pub from: i64,
    /// Seconds east of UTC, whole minutes, at most 14:00 either way.
    pub offset: i32,
}

/// A window's offset schedule: empty for `UTC`, else the offset at the
/// window's start and each later change inside the window, sorted, no two
/// neighbours alike.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Schedule {
    pub entries: Vec<OffsetChange>,
}

impl Schedule {
    /// The `window.offsets` value.
    pub fn to_json(&self) -> Value {
        Value::Array(
            self.entries
                .iter()
                .map(|e| {
                    let mut m = Map::new();
                    m.insert("from".into(), Value::String(format_grant_time(e.from)));
                    m.insert("offset".into(), Value::String(format_offset(e.offset)));
                    Value::Object(m)
                })
                .collect(),
        )
    }

    /// The offset at an instant (nanoseconds): that of the last entry at or
    /// before it, the first entry's before the window, zero for `UTC`.
    pub fn offset_at_ns(&self, ns: i128) -> i32 {
        let i = self
            .entries
            .partition_point(|e| i128::from(e.from) * NS <= ns);
        match (i, self.entries.first()) {
            (_, None) => 0,
            (0, Some(first)) => first.offset,
            (i, Some(_)) => self.entries[i - 1].offset,
        }
    }
}

/// Read a recorded `window.offsets` value's shape (the validator): a
/// non-empty list (`missing_window_offsets`) of at most [`MAX_OFFSETS`]
/// entries (`list_too_long`), each exactly `{from, offset}` with a canonical
/// grant time and an offset, sorted by `from` with no two neighbours alike
/// (`not_canonical`). [`check_schedule`] then compares it with the zone.
pub fn parse_schedule(value: &Value, path: &str) -> TimeResult<Schedule> {
    crate::nesting::deep_guard!(Err(super::too_deep(path)); value);
    let Value::Array(list) = value else {
        return Err(TimeError::new(
            "wrong_type",
            path,
            format!("window.offsets must be a list, not {}", type_name(value)),
        ));
    };
    if list.is_empty() {
        return Err(TimeError::new(
            "missing_window_offsets",
            path,
            "a window in a zone other than UTC records its offset schedule",
        ));
    }
    if list.len() > MAX_OFFSETS {
        return Err(TimeError::new(
            "list_too_long",
            path,
            format!("window.offsets holds at most {MAX_OFFSETS} entries"),
        ));
    }
    let mut entries: Vec<OffsetChange> = Vec::with_capacity(list.len());
    for (i, item) in list.iter().enumerate() {
        let p = join_index(path, i);
        let Value::Object(m) = item else {
            return Err(TimeError::new(
                "wrong_type",
                &p,
                format!("an offsets entry is an object, not {}", type_name(item)),
            ));
        };
        let mut extra: Vec<&String> = m
            .keys()
            .filter(|k| *k != "from" && *k != "offset")
            .collect();
        extra.sort();
        if let Some(k) = extra.first() {
            return Err(TimeError::new(
                "unknown_member",
                &join(&p, k),
                "an offsets entry has exactly from and offset",
            ));
        }
        let read = |key: &str| -> TimeResult<&str> {
            let kp = join(&p, key);
            match m.get(key) {
                None => Err(TimeError::new(
                    "not_canonical",
                    &kp,
                    format!("an offsets entry has {key}"),
                )),
                Some(Value::String(s)) => Ok(s.as_str()),
                Some(other) => Err(TimeError::new(
                    "wrong_type",
                    &kp,
                    format!("{key} is a string, not {}", type_name(other)),
                )),
            }
        };
        let from_text = read("from")?;
        let offset_text = read("offset")?;
        let from = parse_grant_time(from_text, &join(&p, "from"))?;
        let offset = parse_offset(offset_text, &join(&p, "offset"))?;
        if let Some(prev) = entries.last() {
            if from <= prev.from {
                return Err(TimeError::new(
                    "not_canonical",
                    &join(&p, "from"),
                    "window.offsets is sorted by from, with no repeats",
                ));
            }
            if offset == prev.offset {
                return Err(TimeError::new(
                    "not_canonical",
                    &join(&p, "offset"),
                    "two neighbouring offsets entries never hold the same offset",
                ));
            }
        }
        entries.push(OffsetChange { from, offset });
    }
    Ok(Schedule { entries })
}

/// Check a recorded schedule against the zone, as the validator does
/// (design 3.3.12). Its first entry is the window's start and every entry
/// lies inside the window (`not_canonical`). Then the core recomputes the
/// schedule with its own zone data. When the two differ the grant is
/// refused: `time_zone_data_outdated` when the grant records a newer release
/// than this core's, else `time_zone_rules_changed`. When they agree, the
/// release does not matter.
pub fn check_schedule(
    recorded: &Schedule,
    zone: &Zone,
    start: i64,
    end: i64,
    recorded_release: Option<&str>,
    path: &str,
) -> TimeResult<()> {
    let Some(first) = recorded.entries.first() else {
        return Err(TimeError::new(
            "missing_window_offsets",
            path,
            "a window in a zone other than UTC records its offset schedule",
        ));
    };
    if first.from != start {
        return Err(TimeError::new(
            "not_canonical",
            &join(&join_index(path, 0), "from"),
            format!(
                "the first offsets entry starts at the window's start, {}",
                format_grant_time(start)
            ),
        ));
    }
    if let Some((i, _)) = recorded
        .entries
        .iter()
        .enumerate()
        .find(|(_, e)| e.from >= end)
    {
        return Err(TimeError::new(
            "not_canonical",
            &join(&join_index(path, i), "from"),
            "every offsets entry lies inside the window",
        ));
    }
    let computed = zone.schedule(start, end, path)?;
    if computed == *recorded {
        return Ok(());
    }
    let at = recorded
        .entries
        .iter()
        .zip(computed.entries.iter())
        .position(|(a, b)| a != b)
        .unwrap_or(recorded.entries.len().min(computed.entries.len()));
    let describe = |s: &Schedule| match s.entries.get(at) {
        Some(e) => format!(
            "{} from {}",
            format_offset(e.offset),
            format_grant_time(e.from)
        ),
        None => String::from("no further change"),
    };
    let what = format!(
        "the grant records {} for {}, and release {ZONE_RELEASE} says {}",
        describe(recorded),
        zone.name,
        describe(&computed)
    );
    if recorded_is_newer(recorded_release) {
        return Err(TimeError::new(
            "time_zone_data_outdated",
            path,
            format!("{what}; the grant was built on a newer release, so update this core"),
        ));
    }
    Err(TimeError::new(
        "time_zone_rules_changed",
        path,
        format!("{what}; the zone's rules changed after the grant was built, so the client issues a new grant"),
    ))
}
