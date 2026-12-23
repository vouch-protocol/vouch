//! The time step of a decision (design 3.8 step 3, section 6, and round 5
//! Y4, Y5 and Z10).
//!
//! At one instant, time allows testing only inside `[validFrom,
//! validUntil)`, inside `[window.start, window.end)`, inside the weekly hours
//! when given, and outside every pause. Clock skew is applied inward: a time
//! is allowed only if every instant from `t - skew` to `t + skew` would be.
//! Every interval is half-open, and every comparison is in exact integer
//! nanoseconds.
//!
//! [`opening`] gives the edges of the current opening (round 8 X5): the
//! longest span around an instant in which one grant allows action, its end
//! moved in by the clock skew (round 9 R9-1).
//!
//! Round 17 adds the status edge and the pauses that cut a chain's hours.
//! The status edge `v` (F17-1) is the first instant at which verification
//! would refuse for an old or expired status list; `verifyChain` computes it
//! and the time step takes it as an input: [`check_time_and_status`] denies
//! `status_near_stale` from `v` minus the skew, and [`time_edges`] ends the
//! opening there. [`last_cutting_pause_start`] (F17-2) tells item 14 which
//! pause ends a standing approval, because only the core reads local time.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::Value;

use super::instant::{MAX_NS, MIN_NS, NS};
use super::weekly::{minute_of_week, UtcWeek, Weekly};
use super::window::{GrantTimes, Pause};
use super::zone::Schedule;
use super::{read_int, TimeResult};
use crate::time::MAX_CLOCK_SKEW_SECONDS;

const MINUTE: i128 = 60 * NS;

/// The time step's answer for one grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeVerdict {
    /// The first reason the step denies with, in [`super::DECISION_REASONS`]
    /// order, or `None` when time allows.
    pub reason: Option<&'static str>,
    /// The grant has pauses, `maxRunMinutes` or weekly hours, and the target
    /// gave no `runStartedAt`: the decision lists `runStart` in `unchecked`.
    pub needs_run_start: bool,
}

/// Read a target's `clockSkewSeconds`: absent is 0; else a whole number of
/// seconds from 0 to 120 (`clock_skew_invalid`; a non-integer is
/// `wrong_type`).
pub fn parse_clock_skew(value: Option<&Value>, path: &str) -> TimeResult<i64> {
    match value {
        None => Ok(0),
        Some(v) => read_int(v, 0, MAX_CLOCK_SKEW_SECONDS, path, "clock_skew_invalid"),
    }
}

/// The skew a decision uses: the largest of the target's `clockSkewSeconds`
/// and every grant's `minClockSkewSeconds` in the chain.
pub fn effective_skew_seconds(target: i64, minimums: impl IntoIterator<Item = Option<i64>>) -> i64 {
    minimums.into_iter().flatten().fold(target, i64::max)
}

/// `validAtTime` (design 3.7): `time` lies in `[valid_from, valid_until)`,
/// with no skew. The chain passes its latest `validFrom` and earliest
/// `validUntil`.
pub fn valid_at_time(t_ns: i128, valid_from: i64, valid_until: i64) -> bool {
    i128::from(valid_from) * NS <= t_ns && t_ns < i128::from(valid_until) * NS
}

fn floor_div(a: i128, b: i128) -> i128 {
    a.div_euclid(b)
}

fn in_range(x: i128, from: i64, until: i64) -> bool {
    i128::from(from) * NS <= x && x < i128::from(until) * NS
}

/// The instants the skew scan checks: both ends, every whole UTC minute in
/// between, and every bound in between (validity, window, pause and
/// offset-change instants). Weekly edges fall on whole UTC minutes, because
/// every recorded offset is whole minutes. Between two of these instants no
/// rule can change, so the scan is complete.
fn scan_points(g: &GrantTimes, lo: i128, hi: i128) -> Vec<i128> {
    let mut v = vec![lo, hi];
    let mut m = floor_div(lo, MINUTE) + 1;
    while m * MINUTE <= hi {
        v.push(m * MINUTE);
        m += 1;
    }
    let mut add = |s: i64| {
        let x = i128::from(s) * NS;
        if lo < x && x <= hi {
            v.push(x);
        }
    };
    let w = &g.window;
    for s in [g.valid_from, g.valid_until, w.start, w.end] {
        add(s);
    }
    let first = w.pauses.partition_point(|p| i128::from(p.end) * NS <= lo);
    for p in &w.pauses[first..] {
        if i128::from(p.start) * NS > hi {
            break;
        }
        add(p.start);
        add(p.end);
    }
    for e in &w.schedule.entries {
        add(e.from);
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// The local minute of the week at `x`, read through the recorded schedule.
/// `None` when the local time falls outside the representable range.
fn local_minute(schedule: &Schedule, x: i128) -> Option<u32> {
    let local = x + i128::from(schedule.offset_at_ns(x)) * NS;
    if !(MIN_NS..=MAX_NS).contains(&local) {
        return None;
    }
    Some(minute_of_week(floor_div(local, MINUTE) as i64))
}

fn in_pause(g: &GrantTimes, x: i128) -> bool {
    let p = &g.window.pauses;
    let i = p.partition_point(|q| i128::from(q.end) * NS <= x);
    p.get(i).is_some_and(|q| i128::from(q.start) * NS <= x)
}

/// Whether every instant of `[from, to]` lies inside the weekly hours, local
/// time read through the schedule (round 5 Y5). `None` when a local reading
/// falls outside the representable range.
fn weekly_covers(w: &Weekly, schedule: &Schedule, from: i128, to: i128) -> Option<bool> {
    let mut a = from;
    loop {
        let offset = i128::from(schedule.offset_at_ns(a)) * NS;
        let next = schedule
            .entries
            .iter()
            .map(|e| i128::from(e.from) * NS)
            .find(|&x| x > a && x <= to);
        let last = next.map_or(to, |n| n - 1);
        let (la, lb) = (a + offset, last + offset);
        if la < MIN_NS || lb > MAX_NS {
            return None;
        }
        let first_minute = floor_div(la, MINUTE);
        let count = floor_div(lb, MINUTE) - first_minute + 1;
        if !w.contains_run(minute_of_week(first_minute as i64), count as u64) {
            return Some(false);
        }
        match next {
            Some(n) => a = n,
            None => return Some(true),
        }
    }
}

/// The time step for one grant of the chain (design 3.8 step 3 and section
/// 6). `t_ns` is the target's `time`, `skew_seconds` the effective skew
/// ([`effective_skew_seconds`]), `run_started_at_ns` the target's
/// `runStartedAt`.
///
/// In order, each over every instant of the skew scan (round 5 Z10: when
/// several instants fail, the reason is the first in this list):
/// `time_invalid` (the scan or a local reading leaves the representable
/// range, or the skew is not 0 to 120), `outside_validity`,
/// `outside_window`, `outside_weekly_hours` (read only inside the window),
/// `in_pause`. Then the run, when `runStartedAt` is given:
///
/// - `run_start_invalid`: the run starts after `time`, or before the later
///   of the grant's `validFrom` and `window.start` (round 5 Y4: each grant
///   checks its own bounds, so a run that began before a narrowing grant's
///   window is a new run for it);
/// - `run_spans_pause`: a pause ends after the run started and at or before
///   `t + skew`, or some instant from the run's start to `t + skew` lies
///   outside the weekly hours (round 5 Y5: a weekly closure ends a run like a
///   pause; the canonical split at Monday 00:00 is no closure);
/// - `run_too_long`: `(t + skew) - runStartedAt` is not below
///   `maxRunMinutes`.
pub fn check_time(
    g: &GrantTimes,
    t_ns: i128,
    skew_seconds: i64,
    run_started_at_ns: Option<i128>,
) -> TimeVerdict {
    let w = &g.window;
    let needs_run_start = run_started_at_ns.is_none()
        && (!w.pauses.is_empty() || w.max_run_minutes.is_some() || w.weekly.is_some());
    let deny = |reason: &'static str| TimeVerdict {
        reason: Some(reason),
        needs_run_start,
    };
    if !(0..=MAX_CLOCK_SKEW_SECONDS).contains(&skew_seconds) {
        return deny("time_invalid");
    }
    let skew = i128::from(skew_seconds) * NS;
    let (Some(lo), Some(hi)) = (t_ns.checked_sub(skew), t_ns.checked_add(skew)) else {
        return deny("time_invalid");
    };
    if lo < MIN_NS || hi > MAX_NS {
        return deny("time_invalid");
    }
    let points = scan_points(g, lo, hi);
    if points
        .iter()
        .any(|&x| !in_range(x, g.valid_from, g.valid_until))
    {
        return deny("outside_validity");
    }
    if points.iter().any(|&x| !in_range(x, w.start, w.end)) {
        return deny("outside_window");
    }
    if let Some(weekly) = &w.weekly {
        for &x in &points {
            match local_minute(&w.schedule, x) {
                None => return deny("time_invalid"),
                Some(m) if !weekly.contains_minute(m) => return deny("outside_weekly_hours"),
                Some(_) => {}
            }
        }
    }
    if points.iter().any(|&x| in_pause(g, x)) {
        return deny("in_pause");
    }
    let Some(run) = run_started_at_ns else {
        return TimeVerdict {
            reason: None,
            needs_run_start,
        };
    };
    let earliest = i128::from(g.valid_from.max(w.start)) * NS;
    if run > t_ns || run < earliest {
        return deny("run_start_invalid");
    }
    let first = w.pauses.partition_point(|p| i128::from(p.end) * NS <= run);
    if w.pauses[first..]
        .first()
        .is_some_and(|p| i128::from(p.end) * NS <= hi)
    {
        return deny("run_spans_pause");
    }
    if let Some(weekly) = &w.weekly {
        match weekly_covers(weekly, &w.schedule, run, hi) {
            None => return deny("time_invalid"),
            Some(false) => return deny("run_spans_pause"),
            Some(true) => {}
        }
    }
    if let Some(m) = w.max_run_minutes {
        if hi - run >= i128::from(m) * MINUTE {
            return deny("run_too_long");
        }
    }
    TimeVerdict {
        reason: None,
        needs_run_start,
    }
}

/// The current opening of one grant: `[from, until)` in nanoseconds since
/// the Unix epoch (round 8 X5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening {
    /// The first instant of the opening, included.
    pub from: i128,
    /// The first instant after it, excluded.
    pub until: i128,
}

/// The offset (nanoseconds) the schedule gives at `x`, and the bounds of the
/// stretch of the schedule that holds `x`: the instant its offset took
/// effect and the instant the next one does, `None` past either end.
fn segment(schedule: &Schedule, x: i128) -> (i128, Option<i128>, Option<i128>) {
    let e = &schedule.entries;
    let i = e.partition_point(|c| i128::from(c.from) * NS <= x);
    let offset = i128::from(schedule.offset_at_ns(x)) * NS;
    let from = i.checked_sub(1).map(|k| i128::from(e[k].from) * NS);
    let to = e.get(i).map(|c| i128::from(c.from) * NS);
    (offset, from, to)
}

/// The run of weekly hours that holds `x`, read with one offset (`o`,
/// nanoseconds), as UTC instants `[start, end)`; `None` when `x` is outside
/// the hours or its local time leaves the representable range. The span is
/// cut where the local time would leave that range, because an instant with
/// no local reading is never inside the hours (the time step says
/// `time_invalid` there).
fn weekly_run(w: &Weekly, o: i128, x: i128) -> Option<(i128, i128)> {
    let local = x + o;
    if !(MIN_NS..=MAX_NS).contains(&local) {
        return None;
    }
    let minute = floor_div(local, MINUTE);
    let of_week = minute_of_week(minute as i64);
    let monday = minute - i128::from(of_week);
    let (start, end) = w.run_around(of_week)?;
    let start = (monday + i128::from(start)) * MINUTE - o;
    let end = (monday + i128::from(end)) * MINUTE - o;
    Some((start.max(MIN_NS - o), end.min(MAX_NS + 1 - o)))
}

/// The longest span around `t` inside the weekly hours, read through the
/// recorded schedule, and inside `[lo, hi)`. Walks out from `t` one stretch
/// of the schedule at a time: inside a stretch the offset is fixed, so the
/// run's ends come from the arcs directly. Where a run reaches an offset
/// change, the walk reads on with the next offset. A run across Monday 00:00
/// is one run. `None` when `t` is outside the hours.
fn weekly_span(
    w: &Weekly,
    schedule: &Schedule,
    t: i128,
    lo: i128,
    hi: i128,
) -> Option<(i128, i128)> {
    let mut x = t;
    let from = loop {
        let (o, stretch_from, _) = segment(schedule, x);
        let (start, _) = weekly_run(w, o, x)?;
        match stretch_from {
            Some(change) if start <= change && change > lo => {
                let before = change - 1;
                let (o, _, _) = segment(schedule, before);
                if weekly_run(w, o, before).is_none() {
                    break change;
                }
                x = before;
            }
            _ => break start.max(lo),
        }
    };
    let mut x = t;
    let until = loop {
        let (o, _, stretch_to) = segment(schedule, x);
        let (_, end) = weekly_run(w, o, x)?;
        match stretch_to {
            Some(change) if end >= change && change < hi => {
                let (o, _, _) = segment(schedule, change);
                if weekly_run(w, o, change).is_none() {
                    break change;
                }
                x = change;
            }
            _ => break end.min(hi),
        }
    };
    Some((from, until))
}

/// The edges of the current opening for one grant (round 8 X5, round 9
/// R9-1): the half-open span `[from, until)` that holds `t_ns` in which the
/// grant allows action, or `None` when it does not allow `t_ns`.
///
/// "Allows" is the time step of [`check_time`] with no skew and without the
/// run rules: inside `[validFrom, validUntil)` and `[window.start,
/// window.end)`, inside the weekly hours read through the grant's own
/// recorded offset schedule, and outside every pause. The longest such span
/// that holds `t_ns` is `[a, b)`. The span is a set of instants, never a list
/// of arcs: the canonical split at Monday 00:00 is neither a closure nor an
/// opening, and a repeated local hour gives two openings when the hour
/// between them is outside.
///
/// With `run_started_at_ns`, the opening is `None` unless `a <= runStartedAt
/// <= t_ns` (round 10 R10-8). `[a, b)` holds no bound, pause or weekly
/// closure, so this one condition matches `run_start_invalid`,
/// `run_spans_pause` and a run across a weekly closure exactly: a run that
/// started before the window, after `t_ns`, or before a pause or a closure
/// that `t_ns` lies after has no opening. With a `maxRunMinutes` too, `b` is
/// no later than the run start plus `maxRunMinutes`.
///
/// `skew_seconds` is the effective skew S ([`effective_skew_seconds`]: the
/// largest of the caller's `clockSkewSeconds` and every grant's
/// `minClockSkewSeconds`). `from` is `a`, unchanged by the skew; `until` is
/// `b` minus S seconds. So [`check_time`], with the same skew and run start,
/// refuses at `until`, and a clock off by up to S seconds never tests past an
/// edge. The answer is `None` when the time step without skew and without the
/// run rules refuses `t_ns`, when the run start lies outside `[a, t_ns]`,
/// when `until` is at or before `t_ns` (a run at its limit, or within S
/// seconds of it, has no opening), or when the skew is not 0 to 120.
///
/// A chain's opening is the intersection of its grants' openings, each with
/// the chain's S: the latest `from` and the earliest `until`, and `None` when
/// any grant gives `None`. Every edge is a whole second (a weekly edge a
/// whole UTC minute, since every recorded offset is whole minutes) except an
/// `until` cut at a run start that had a fraction. The function is pure and
/// reads no clock.
pub fn opening(
    g: &GrantTimes,
    t_ns: i128,
    run_started_at_ns: Option<i128>,
    skew_seconds: i64,
) -> Option<Opening> {
    let w = &g.window;
    if !(0..=MAX_CLOCK_SKEW_SECONDS).contains(&skew_seconds)
        || !(MIN_NS..=MAX_NS).contains(&t_ns)
        || !in_range(t_ns, g.valid_from, g.valid_until)
        || !in_range(t_ns, w.start, w.end)
    {
        return None;
    }
    let ns = |s: i64| i128::from(s) * NS;
    let mut from = ns(g.valid_from.max(w.start));
    let mut until = ns(g.valid_until.min(w.end));
    // Pauses are sorted and never touch: the first that ends after `t` is
    // the only one that can hold it, and the one before it ends the last
    // closure before `t`.
    let i = w.pauses.partition_point(|p| ns(p.end) <= t_ns);
    if let Some(&Pause { start, .. }) = w.pauses.get(i) {
        if ns(start) <= t_ns {
            return None;
        }
        until = until.min(ns(start));
    }
    if let Some(&Pause { end, .. }) = i.checked_sub(1).and_then(|k| w.pauses.get(k)) {
        from = from.max(ns(end));
    }
    if let Some(weekly) = &w.weekly {
        (from, until) = weekly_span(weekly, &w.schedule, t_ns, from, until)?;
    }
    // Round 10 R10-8: a run that inScope refuses has no opening.
    if run_started_at_ns.is_some_and(|run| run < from || run > t_ns) {
        return None;
    }
    if let (Some(run), Some(m)) = (run_started_at_ns, w.max_run_minutes) {
        until = until.min(run.saturating_add(i128::from(m) * MINUTE));
    }
    // Round 9 R9-1: the cut falls where the decisions stop, S seconds
    // before the edge; `from` does not move.
    until = until.saturating_sub(i128::from(skew_seconds) * NS);
    (from <= t_ns && t_ns < until).then_some(Opening { from, until })
}

/// The status edge's part of the time step (round 17 F17-1): true when the
/// grant has a status edge `v` and `t + skew` is at or after it, so the
/// decision is `status_near_stale`.
///
/// `status_edge_ns` is the grant's status edge, which `verifyChain` gives:
/// the earliest `v` (design section 6) of the status lists the grant's
/// `credentialStatus` entries name, or `None` when the grant has no
/// `credentialStatus`. Verification passed at `t`, and every edge in `v`
/// (a list's age limit, its `validUntil`, a list proof's `expires`) refuses
/// from one instant on and never before it, so only the later end of the
/// skew scan is checked. A clock up to the skew slow therefore never tests on
/// a list past its age limit.
pub fn status_near_stale(t_ns: i128, skew_seconds: i64, status_edge_ns: Option<i128>) -> bool {
    status_edge_ns.is_some_and(|v| t_ns + i128::from(skew_seconds) * NS >= v)
}

/// The time step for one grant, its status edge included (design 3.8 step
/// 3, round 17 F17-1): [`check_time`], and when that allows,
/// `status_near_stale` when [`status_near_stale`] says so. The reason is last
/// in step 3's list, so it never hides another time reason. It is a step 3
/// reason, so it is no scope violation: the run waits for a fresh list.
pub fn check_time_and_status(
    g: &GrantTimes,
    t_ns: i128,
    skew_seconds: i64,
    run_started_at_ns: Option<i128>,
    status_edge_ns: Option<i128>,
) -> TimeVerdict {
    let verdict = check_time(g, t_ns, skew_seconds, run_started_at_ns);
    if verdict.reason.is_none() && status_near_stale(t_ns, skew_seconds, status_edge_ns) {
        return TimeVerdict {
            reason: Some("status_near_stale"),
            ..verdict
        };
    }
    verdict
}

/// The time part of `timeEdges` for a chain (design section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeEdges {
    /// The chain's current opening, or `None`.
    pub opening: Option<Opening>,
    /// [`last_cutting_pause_start`] at the same time, whole seconds since
    /// the Unix epoch. Given whether `opening` is `None` or not.
    pub last_cutting_pause_start: Option<i64>,
}

/// The time part of `timeEdges` for a chain, root first (design section 6,
/// round 17 F17-1 and F17-2). `status_edge_ns` is the chain's status edge,
/// the earliest of its grants' (see [`status_near_stale`]), or `None` when no
/// grant has `credentialStatus`. `clock_skew_seconds` is the target's own
/// skew (0 when absent); S is the largest of it and every grant's
/// `minClockSkewSeconds`.
///
/// The opening is the intersection of every grant's [`opening`] with S: the
/// latest `from` and the earliest `until`, `None` when any grant gives `None`
/// or the chain is empty. Then `until` is the earlier of that and `v - S`, so
/// `until` is the earlier of `b` and `v`, minus S, and `None` when it is at
/// or before `t_ns`. [`check_time_and_status`], with the same S, run start
/// and status edges, refuses at `until` for some grant. `from` does not move.
pub fn time_edges(
    grants: &[GrantTimes],
    status_edge_ns: Option<i128>,
    t_ns: i128,
    run_started_at_ns: Option<i128>,
    clock_skew_seconds: i64,
) -> TimeEdges {
    let skew = effective_skew_seconds(
        clock_skew_seconds,
        grants.iter().map(|g| g.window.min_clock_skew_seconds),
    );
    let mut chain: Option<Opening> = None;
    for g in grants {
        let Some(o) = opening(g, t_ns, run_started_at_ns, skew) else {
            chain = None;
            break;
        };
        chain = Some(match chain {
            Some(c) => Opening {
                from: c.from.max(o.from),
                until: c.until.min(o.until),
            },
            None => o,
        });
    }
    let opening = chain.and_then(|o| {
        let until = match status_edge_ns {
            Some(v) => o.until.min(v - i128::from(skew) * NS),
            None => o.until,
        };
        (o.from <= t_ns && t_ns < until).then_some(Opening {
            from: o.from,
            until,
        })
    });
    TimeEdges {
        opening,
        last_cutting_pause_start: last_cutting_pause_start(grants, t_ns),
    }
}

/// The latest `start`, at or before `t_ns`, of a pause of any grant of the
/// chain that shares an instant with the chain's hours, or `None` when there
/// is none (round 17 F17-2, design section 6; item 14 reads it, A14-1).
///
/// The chain's hours are the instants inside every grant's validity and
/// window, and inside every grant's weekly hours read through that grant's
/// own recorded schedule, with pauses ignored. With no `weekly`, a grant's
/// hours are its validity and window. So a pause wholly inside a weekly
/// closure, or outside a grant's window, never counts, and a pause that ends
/// exactly where the hours start shares no instant with them. The answer is
/// a grant time (whole seconds) and depends on neither a run start nor the
/// skew. A standing approval given at instant A starts a run at R only when
/// this is `None` or earlier than A at R.
///
/// Between two offset changes of any grant, every grant's offset is fixed,
/// so the chain's weekly hours there are one set of UTC minutes of the week,
/// computed once per stretch. Each pause is then checked a stretch at a
/// time, a word of minutes at a time, so a pause that lasts for years costs
/// no more than its stretches. The function is pure and reads no clock.
pub fn last_cutting_pause_start(grants: &[GrantTimes], t_ns: i128) -> Option<i64> {
    let ns = |s: i64| i128::from(s) * NS;
    let lo = grants
        .iter()
        .map(|g| ns(g.valid_from.max(g.window.start)))
        .max()?;
    let hi = grants
        .iter()
        .map(|g| ns(g.valid_until.min(g.window.end)))
        .min()?;
    if lo >= hi {
        return None;
    }
    let mut pauses: Vec<Pause> = grants
        .iter()
        .flat_map(|g| {
            let p = &g.window.pauses;
            p[..p.partition_point(|q| ns(q.start) <= t_ns)]
                .iter()
                .copied()
        })
        .collect();
    // Latest start first; a pause a sub-grant copied from its parent is
    // checked once.
    pauses.sort_unstable_by(|a, b| b.start.cmp(&a.start).then(b.end.cmp(&a.end)));
    pauses.dedup();
    let mut hours = ChainHours::new(grants);
    pauses
        .into_iter()
        .find(|p| hours.meets(ns(p.start).max(lo), ns(p.end).min(hi)))
        .map(|p| p.start)
}

/// The chain's weekly hours, as UTC minutes of the week per stretch of
/// fixed offsets (round 17 F17-2).
struct ChainHours<'a> {
    /// Each grant with `weekly`, and its recorded schedule.
    weekly: Vec<(&'a Weekly, &'a Schedule)>,
    /// Every offset change instant of those grants, sorted, once each.
    /// Stretch `i` runs from `changes[i - 1]` (or the past) to `changes[i]`
    /// (or the future).
    changes: Vec<i128>,
    /// The hours of each stretch, once computed.
    stretches: Vec<Option<Box<UtcWeek>>>,
}

impl<'a> ChainHours<'a> {
    fn new(grants: &'a [GrantTimes]) -> ChainHours<'a> {
        let weekly: Vec<(&Weekly, &Schedule)> = grants
            .iter()
            .filter_map(|g| g.window.weekly.as_ref().map(|w| (w, &g.window.schedule)))
            .collect();
        let mut changes: Vec<i128> = weekly
            .iter()
            .flat_map(|(_, s)| s.entries.iter().map(|e| i128::from(e.from) * NS))
            .collect();
        changes.sort_unstable();
        changes.dedup();
        let stretches = vec![None; changes.len() + 1];
        ChainHours {
            weekly,
            changes,
            stretches,
        }
    }

    /// True when some instant of `[a, b)` lies inside every grant's weekly
    /// hours. `[a, b)` already lies inside every validity and window.
    fn meets(&mut self, a: i128, b: i128) -> bool {
        if a >= b {
            return false;
        }
        if self.weekly.is_empty() {
            return true;
        }
        let mut x = a;
        while x < b {
            let i = self.changes.partition_point(|&c| c <= x);
            let end = self.changes.get(i).map_or(b, |&c| c.min(b));
            // Inside the stretch every offset is fixed. An instant whose
            // local reading leaves the representable range is never inside
            // the hours.
            let (mut lo, mut hi) = (x, end);
            for (_, s) in &self.weekly {
                let o = i128::from(s.offset_at_ns(x)) * NS;
                lo = lo.max(MIN_NS - o);
                hi = hi.min(MAX_NS + 1 - o);
            }
            if lo < hi {
                let weekly = &self.weekly;
                let set = self.stretches[i].get_or_insert_with(|| {
                    let mut set = UtcWeek::whole();
                    for (w, s) in weekly {
                        set.keep(w, i64::from(s.offset_at_ns(x) / 60));
                    }
                    Box::new(set)
                });
                // Every recorded offset is whole minutes, so an instant is
                // inside exactly when its UTC minute is.
                let first = floor_div(lo, MINUTE);
                let count = floor_div(hi - 1, MINUTE) - first + 1;
                if set.meets_run(minute_of_week(first as i64), count as u64) {
                    return true;
                }
            }
            x = end;
        }
        false
    }
}
