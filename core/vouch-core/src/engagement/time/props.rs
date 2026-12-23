//! Property tests with fixed seeds, so every run tries the same cases:
//!
//! - the canonical form is idempotent (grant times, weekly hours, windows);
//! - the time step agrees with a slow reference that reads every second of
//!   the skew scan and every minute of a run straight from the zone data;
//! - skew only narrows;
//! - the current opening is the longest span around an instant that the time
//!   step and the slow reference allow, and a run start only cuts its end;
//! - a local time without an offset is read as the one instant a slow
//!   reference finds, and refused when it finds none or two.

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{json, Map, Value};

use super::weekly::format_minute;
use super::*;

const NS: i128 = 1_000_000_000;
const ZONES: [&str; 7] = [
    "UTC",
    "America/New_York",
    "Europe/London",
    "Australia/Lord_Howe",
    "Asia/Kathmandu",
    "America/Havana",
    "Pacific/Chatham",
];
/// 2026-02-20T00:00:00Z: windows land across both 2026 changes in each
/// hemisphere.
const BASE: i64 = 1_771_545_600;

fn runner(seed: u8, cases: u32) -> TestRunner {
    let config = Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    };
    TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

fn grant_text(seconds: i64, offset: i32) -> String {
    if offset == 0 {
        return format_grant_time(seconds);
    }
    let local = format_grant_time(seconds + i64::from(offset));
    format!("{}{}", &local[..19], format_offset(offset))
}

/// One random grant: zone, window, validity, weekly arcs, pauses and run
/// limit, as `(zone index, start, length, validity slack before, after,
/// arcs, pauses, max run, min skew)`.
type GrantSeed = (
    usize,
    i64,
    i64,
    i64,
    i64,
    Vec<(u32, u32)>,
    Vec<(i64, i64)>,
    Option<i64>,
    Option<i64>,
);

fn grant_seed() -> impl Strategy<Value = GrantSeed> {
    (
        0..ZONES.len(),
        0i64..300 * 86_400,
        3_600i64..21 * 86_400,
        0i64..10_800,
        0i64..10_800,
        prop::collection::vec((0u32..10_080, 1u32..3_000), 0..4),
        prop::collection::vec((0i64..21 * 86_400, 1i64..20_000), 0..4),
        prop::option::of(1i64..3_000),
        prop::option::of(1i64..120),
    )
}

fn make_grant(seed: &GrantSeed) -> GrantTimes {
    let (zi, off, len, before, after, arcs, pauses, max_run, min_skew) = seed;
    let start = BASE + off;
    let end = start + len;
    let mut w = Map::new();
    w.insert("timeZone".into(), json!(ZONES[*zi]));
    w.insert("start".into(), json!(format_grant_time(start)));
    w.insert("end".into(), json!(format_grant_time(end)));
    if !arcs.is_empty() {
        let list: Vec<Value> = arcs
            .iter()
            .map(|&(from, n)| {
                json!({"from": format_minute(from), "until": format_minute((from + n).min(10_080))})
            })
            .collect();
        w.insert("weekly".into(), Value::Array(list));
    }
    let list: Vec<Value> = pauses
        .iter()
        .filter_map(|&(o, n)| {
            let (a, b) = (start + o % len, (start + o % len + n).min(end));
            (a < b).then(|| json!({"start": format_grant_time(a), "end": format_grant_time(b)}))
        })
        .collect();
    if !list.is_empty() {
        w.insert("pauses".into(), Value::Array(list));
    }
    if let Some(m) = max_run {
        w.insert("maxRunMinutes".into(), json!(m));
    }
    if let Some(s) = min_skew {
        w.insert("minClockSkewSeconds".into(), json!(s));
    }
    let (vf, vu) = (start - before, end + after);
    let opts = WindowBuild {
        times_are_utc: true,
        input_base: "/window",
        grant_base: "/w",
        copied: &[],
        validity_paths: None,
    };
    let b = build_window(&Value::Object(w), vf, vu, &opts).expect("a generated window builds");
    GrantTimes {
        valid_from: vf,
        valid_until: vu,
        window: b.rules,
    }
}

/// The slow reference for the time step: every whole second of the skew
/// scan (every bound is a whole second), the zone read straight from the
/// zone data rather than through the recorded schedule, every pause looked
/// at, and every minute of a run.
fn slow_check(g: &GrantTimes, t: i128, skew: i64, run: Option<i128>) -> Option<&'static str> {
    let w = &g.window;
    if !(0..=120).contains(&skew) {
        return Some("time_invalid");
    }
    let (lo, hi) = (t - i128::from(skew) * NS, t + i128::from(skew) * NS);
    let mut points = vec![lo, hi];
    let mut x = lo.div_euclid(NS) * NS + NS;
    while x < hi {
        points.push(x);
        x += NS;
    }
    let inside = |x: i128, a: i64, b: i64| i128::from(a) * NS <= x && x < i128::from(b) * NS;
    let local_minute = |x: i128| -> u32 {
        let s = i64::try_from(x.div_euclid(NS)).unwrap();
        let off = w.zone.offset_at(s, "").unwrap();
        let local = x.div_euclid(60 * NS) + i128::from(off / 60);
        ((local + 3 * 1440).rem_euclid(10_080)) as u32
    };
    if points
        .iter()
        .any(|&x| !inside(x, g.valid_from, g.valid_until))
    {
        return Some("outside_validity");
    }
    if points.iter().any(|&x| !inside(x, w.start, w.end)) {
        return Some("outside_window");
    }
    if let Some(weekly) = &w.weekly {
        if points
            .iter()
            .any(|&x| !weekly.contains_minute(local_minute(x)))
        {
            return Some("outside_weekly_hours");
        }
    }
    if points
        .iter()
        .any(|&x| w.pauses.iter().any(|p| inside(x, p.start, p.end)))
    {
        return Some("in_pause");
    }
    let run = run?;
    if run > t || run < i128::from(g.valid_from.max(w.start)) * NS {
        return Some("run_start_invalid");
    }
    if w.pauses.iter().any(|p| {
        let e = i128::from(p.end) * NS;
        run < e && e <= hi
    }) {
        return Some("run_spans_pause");
    }
    if let Some(weekly) = &w.weekly {
        // Every whole minute of the run and both ends: offsets in these
        // windows change only on whole minutes.
        let mut xs = vec![run, hi];
        let mut m = run.div_euclid(60 * NS) + 1;
        while m * 60 * NS <= hi {
            xs.push(m * 60 * NS);
            m += 1;
        }
        if xs.iter().any(|&x| !weekly.contains_minute(local_minute(x))) {
            return Some("run_spans_pause");
        }
    }
    if let Some(m) = w.max_run_minutes {
        if hi - run >= i128::from(m) * 60 * NS {
            return Some("run_too_long");
        }
    }
    None
}

/// A target for a grant: an instant from two hours before the window to two
/// hours after, a skew, and a run start up to three days before.
fn target(
    g: &GrantTimes,
    at: u64,
    frac: u32,
    skew: i64,
    run_back: Option<u64>,
) -> (i128, i64, Option<i128>) {
    let w = &g.window;
    let span = (w.end - w.start + 4 * 3_600) as u64;
    let t = i128::from(w.start - 2 * 3_600 + (at % span) as i64) * NS + i128::from(frac);
    let run = run_back.map(|b| t - i128::from(b % (3 * 86_400 * 1_000)) * 1_000_000);
    (t, skew, run)
}

#[test]
fn e7_prop_weekly_hours_match_minute_scan() {
    // The whole time step, weekly hours included, against the slow scan.
    let strategy = (
        grant_seed(),
        prop::collection::vec(
            (
                any::<u64>(),
                0u32..1_000_000_000,
                0i64..=120,
                prop::option::of(any::<u64>()),
            ),
            8,
        ),
    );
    let seen = std::cell::RefCell::new(std::collections::BTreeMap::<&str, u32>::new());
    runner(7, 192)
        .run(&strategy, |(seed, targets)| {
            let g = make_grant(&seed);
            for (at, frac, skew, back) in targets {
                let (t, skew, run) = target(&g, at, frac, skew, back);
                let skew = effective_skew_seconds(skew, [g.window.min_clock_skew_seconds]);
                let fast = check_time(&g, t, skew, run);
                *seen
                    .borrow_mut()
                    .entry(fast.reason.unwrap_or("allow"))
                    .or_insert(0) += 1;
                prop_assert_eq!(
                    fast.reason,
                    slow_check(&g, t, skew, run),
                    "t={} skew={} run={:?}",
                    t,
                    skew,
                    run
                );
                let needs = run.is_none()
                    && (!g.window.pauses.is_empty()
                        || g.window.max_run_minutes.is_some()
                        || g.window.weekly.is_some());
                prop_assert_eq!(fast.needs_run_start, needs);
            }
            Ok(())
        })
        .unwrap();
    // The cases reach every answer but time_invalid, which needs the ends of
    // the representable range (unit tests and vectors cover it), and
    // status_near_stale, which needs a status edge (round 17 F17-1, its own
    // property below).
    let seen = seen.into_inner();
    for r in DECISION_REASONS
        .iter()
        .filter(|r| **r != "time_invalid" && **r != "status_near_stale")
        .chain(["allow"].iter())
    {
        assert!(
            seen.get(r).copied().unwrap_or(0) >= 3,
            "{r} reached too rarely: {seen:?}"
        );
    }
}

#[test]
fn skew_only_narrows() {
    let strategy = (
        grant_seed(),
        any::<u64>(),
        0u32..1_000_000_000,
        0i64..=120,
        0i64..=120,
        prop::option::of(any::<u64>()),
    );
    runner(11, 256)
        .run(&strategy, |(seed, at, frac, a, b, back)| {
            let g = make_grant(&seed);
            let (small, big) = (a.min(b), a.max(b));
            let (t, _, run) = target(&g, at, frac, 0, back);
            if check_time(&g, t, big, run).reason.is_none() {
                prop_assert_eq!(check_time(&g, t, small, run).reason, None);
                // Allowed with skew means allowed, with none, at every
                // instant the skew reaches.
                for x in [t - i128::from(big) * NS, t + i128::from(big) * NS, t] {
                    if !matches!(run, Some(r) if r > x) {
                        prop_assert_eq!(check_time(&g, x, 0, run).reason, None, "x={}", x);
                    }
                }
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn x5_opening_is_the_longest_allowed_span() {
    // Round 8 X5. Some grants get two more arcs, one that ends the week and
    // one that starts it, so their hours run across the Monday split.
    let strategy = (
        grant_seed(),
        any::<bool>(),
        1u32..600,
        1u32..600,
        prop::collection::vec(
            (
                any::<u64>(),
                0u32..1_000_000_000,
                prop::option::of(any::<u64>()),
            ),
            8,
        ),
    );
    let seen = std::cell::RefCell::new(std::collections::BTreeMap::<&str, u32>::new());
    let count = |k: &'static str| *seen.borrow_mut().entry(k).or_insert(0) += 1;
    runner(13, 192)
        .run(&strategy, |(mut seed, wrap, a, b, targets)| {
            if wrap {
                seed.5.push((10_080 - a, a));
                seed.5.push((0, b));
            }
            let g = make_grant(&seed);
            let mut free = g.clone();
            free.window.max_run_minutes = None;
            let allowed = |x: i128| check_time(&g, x, 0, None).reason.is_none();
            for (at, frac, back) in targets {
                let (t, _, run) = target(&g, at, frac, 0, back);
                let o = opening(&g, t, None, 0);
                prop_assert_eq!(o.is_none(), !allowed(t), "t={}", t);
                prop_assert_eq!(o.is_none(), slow_check(&g, t, 0, None).is_some());
                if let Some(o) = o {
                    count("open");
                    prop_assert!(o.from <= t && t < o.until, "t={} {:?}", t, o);
                    prop_assert!(o.from % NS == 0 && o.until % NS == 0, "{:?}", o);
                    // Both ends inside, both neighbours outside, by the time
                    // step and by the slow reference.
                    for x in [o.from, o.until - 1] {
                        prop_assert!(allowed(x), "x={} {:?}", x, o);
                        prop_assert_eq!(slow_check(&g, x, 0, None), None, "x={}", x);
                    }
                    for x in [o.from - 1, o.until] {
                        prop_assert!(!allowed(x), "x={} {:?}", x, o);
                        prop_assert!(slow_check(&g, x, 0, None).is_some(), "x={}", x);
                    }
                    // Every instant between: a run from `from` to the last
                    // instant breaks no rule (the run limit set aside).
                    prop_assert_eq!(
                        check_time(&free, o.until - 1, 0, Some(o.from)).reason,
                        None,
                        "{:?}",
                        o
                    );
                    prop_assert_eq!(opening(&g, o.from, None, 0), Some(o));
                    prop_assert_eq!(opening(&g, o.until - 1, None, 0), Some(o));
                    let changes = &g.window.schedule.entries;
                    if changes.iter().skip(1).any(|c| {
                        let x = i128::from(c.from) * NS;
                        o.from < x && x < o.until
                    }) {
                        count("across_offset_change");
                    }
                    if let Some(w) = &g.window.weekly {
                        let monday = |x: i128| {
                            let off = i128::from(g.window.schedule.offset_at_ns(x)) * NS;
                            (x + off).div_euclid(60 * NS) + 3 * 1440
                        };
                        let (f, u) = (monday(o.from), monday(o.until - 1));
                        if f.div_euclid(10_080) != u.div_euclid(10_080) && w.arcs().len() > 1 {
                            count("across_monday_split");
                        }
                    }
                } else {
                    count("closed");
                }
                if let Some(run) = run {
                    let cut = opening(&g, t, Some(run), 0);
                    // Round 10 R10-8: no opening unless from <= run <= t.
                    let want = match (o, g.window.max_run_minutes) {
                        (Some(o), _) if run < o.from || run > t => {
                            count("run_outside");
                            None
                        }
                        (Some(o), Some(m)) => {
                            let until = o.until.min(run + i128::from(m) * 60 * NS);
                            (t < until).then_some(Opening {
                                from: o.from,
                                until,
                            })
                        }
                        (o, _) => o,
                    };
                    if cut.is_some() && cut != o {
                        count("cut");
                    }
                    prop_assert_eq!(cut, want, "run={}", run);
                    // And so, with no skew, the time step with the same run
                    // start allows t exactly when there is an opening.
                    prop_assert_eq!(
                        cut.is_some(),
                        check_time(&g, t, 0, Some(run)).reason.is_none(),
                        "run={} t={}",
                        run,
                        t
                    );
                }
            }
            Ok(())
        })
        .unwrap();
    let seen = seen.into_inner();
    for k in [
        "open",
        "closed",
        "cut",
        "run_outside",
        "across_offset_change",
        "across_monday_split",
    ] {
        assert!(
            seen.get(k).copied().unwrap_or(0) >= 3,
            "{k} reached too rarely: {seen:?}"
        );
    }
}

#[test]
fn r9_1_skew_moves_only_until() {
    // Round 9 R9-1: with skew S, `from` stays and `until` comes S seconds
    // earlier; null when that leaves `until` at or before the time. The time
    // step with the same skew and run start refuses at `until`, and allows
    // the second before it when that second's skew scan starts at or after
    // `from`.
    let strategy = (
        grant_seed(),
        prop::collection::vec(
            (
                any::<u64>(),
                0u32..1_000_000_000,
                prop::option::of(any::<u64>()),
                0i64..=120,
            ),
            8,
        ),
    );
    let seen = std::cell::RefCell::new(std::collections::BTreeMap::<&str, u32>::new());
    let count = |k: &'static str| *seen.borrow_mut().entry(k).or_insert(0) += 1;
    runner(17, 192)
        .run(&strategy, |(seed, targets)| {
            let g = make_grant(&seed);
            let mut probes = Vec::new();
            for (at, frac, back, skew) in targets {
                let (t, _, run) = target(&g, at, frac, 0, back);
                probes.push((t, run, skew));
                // A second probe within S seconds of the unskewed end, where
                // the skew alone closes the opening.
                if let Some(o) = opening(&g, t, run, 0) {
                    let near = o.until - 1 - i128::from(frac) % (i128::from(skew) * NS + 1);
                    if near >= o.from && run.is_none_or(|r| r <= near) {
                        probes.push((near, run, skew));
                    }
                }
            }
            for (t, run, skew) in probes {
                let unskewed = opening(&g, t, run, 0);
                let got = opening(&g, t, run, skew);
                let want = unskewed.and_then(|o| {
                    let until = o.until - i128::from(skew) * NS;
                    (t < until).then_some(Opening {
                        from: o.from,
                        until,
                    })
                });
                prop_assert_eq!(got, want, "t={} skew={}", t, skew);
                if unskewed.is_some() && got.is_none() {
                    count("closed_by_skew");
                }
                let Some(o) = got else {
                    continue;
                };
                count("open");
                prop_assert!(
                    check_time(&g, o.until, skew, run).reason.is_some(),
                    "until={} skew={} run={:?}",
                    o.until,
                    skew,
                    run
                );
                let last = o.until - NS;
                let run_fits = run.is_none_or(|r| o.from <= r && r <= last);
                if last >= o.from + i128::from(skew) * NS && run_fits {
                    count("second_before_allowed");
                    prop_assert_eq!(
                        check_time(&g, last, skew, run).reason,
                        None,
                        "last={} skew={} run={:?}",
                        last,
                        skew,
                        run
                    );
                }
            }
            Ok(())
        })
        .unwrap();
    let seen = seen.into_inner();
    for k in ["open", "closed_by_skew", "second_before_allowed"] {
        assert!(
            seen.get(k).copied().unwrap_or(0) >= 3,
            "{k} reached too rarely: {seen:?}"
        );
    }
}

#[test]
fn grant_times_are_idempotent() {
    let strategy = (
        -62_135_596_800i64 + 86_400..253_402_300_799 - 86_400,
        -840i32..=840,
    );
    runner(3, 2_048)
        .run(&strategy, |(seconds, minutes)| {
            let offset = minutes * 60;
            let text = grant_text(seconds, offset);
            let t = parse_grant_time_input(&text, "").unwrap();
            prop_assert_eq!(t.seconds, seconds);
            prop_assert_eq!(t.canonical, offset == 0);
            let canonical = format_grant_time(t.seconds);
            prop_assert_eq!(parse_grant_time(&canonical, "").unwrap(), seconds);
            let again = parse_grant_time_input(&canonical, "").unwrap();
            prop_assert!(again.canonical);
            prop_assert_eq!(format_grant_time(again.seconds), canonical);
            // Round 14 F14-9: 1 to 9 zeros after the seconds name the same
            // second, never in canonical form.
            let zeros = "0".repeat(seconds.rem_euclid(9) as usize + 1);
            let padded = format!("{}.{zeros}{}", &text[..19], &text[19..]);
            let z = parse_grant_time_input(&padded, "").unwrap();
            prop_assert_eq!(z.seconds, seconds);
            prop_assert_eq!(z.offset_seconds, offset);
            prop_assert!(!z.canonical);
            prop_assert_eq!(
                parse_grant_time(&padded, "").unwrap_err().code,
                "not_canonical"
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn weekly_canonical_form_is_idempotent() {
    let strategy = prop::collection::vec((0u32..10_080, 1u32..10_080, any::<bool>()), 1..12);
    runner(5, 1_024)
        .run(&strategy, |arcs| {
            // Arcs written forward, or wrapping past the week's end.
            let list: Vec<Value> = arcs
                .iter()
                .filter_map(|&(from, n, wrap)| {
                    let until = if wrap { (from + n) % 10_080 } else { (from + n).min(10_080) };
                    let ambiguous = until < from && until / 1_440 == from / 1_440;
                    (until != from && !ambiguous && (wrap || until != 0)).then(|| {
                        json!({"from": format_minute(from), "until": format_minute(if until == 0 { 10_080 } else { until })})
                    })
                })
                .collect();
            if list.is_empty() {
                return Ok(());
            }
            let first = parse_weekly_input(&Value::Array(list), "/w").unwrap();
            match first.weekly {
                None => prop_assert!(first.changed),
                Some(w) => {
                    let json = w.to_json();
                    let again = parse_weekly_input(&json, "/w").unwrap();
                    prop_assert!(!again.changed);
                    prop_assert_eq!(again.weekly.as_ref(), Some(&w));
                    prop_assert_eq!(parse_weekly(&json, "/w").unwrap(), w);
                }
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn window_canonical_form_is_idempotent() {
    let strategy = (grant_seed(), any::<bool>());
    runner(13, 160)
        .run(&strategy, |(seed, local)| {
            let g = make_grant(&seed);
            let w = &g.window;
            // Write the bounds again, in local time when asked, and the
            // pauses split in two overlapping halves.
            let text = |s: i64| {
                if local {
                    grant_text(s, w.zone.offset_at(s, "").unwrap())
                } else {
                    format_grant_time(s)
                }
            };
            let mut req = Map::new();
            req.insert("timeZone".into(), json!(w.zone.name()));
            req.insert("start".into(), json!(text(w.start)));
            req.insert("end".into(), json!(text(w.end)));
            if let Some(weekly) = &w.weekly {
                req.insert("weekly".into(), weekly.to_json());
            }
            if !w.pauses.is_empty() {
                let mut list = Vec::new();
                for p in &w.pauses {
                    let mid = p.start + (p.end - p.start) / 2;
                    list.push(json!({"start": text(p.start), "end": text((mid + 1).min(p.end))}));
                    list.push(json!({"start": text(mid), "end": text(p.end)}));
                }
                req.insert("pauses".into(), Value::Array(list));
            }
            if let Some(m) = w.max_run_minutes {
                req.insert("maxRunMinutes".into(), json!(m));
            }
            if let Some(m) = w.min_clock_skew_seconds {
                req.insert("minClockSkewSeconds".into(), json!(m));
            }
            let opts = WindowBuild {
                times_are_utc: true,
                input_base: "/window",
                grant_base: "/w",
                copied: &[],
                validity_paths: None,
            };
            let b1 = build_window(&Value::Object(req), g.valid_from, g.valid_until, &opts).unwrap();
            prop_assert_eq!(&b1.rules.pauses, &w.pauses);
            prop_assert_eq!(&b1.rules.schedule, &w.schedule);
            // The canonical window, read back as a request, builds to itself
            // with no rewrite.
            let mut again = b1.value.clone();
            again.as_object_mut().unwrap().remove("offsets");
            let b2 = build_window(&again, g.valid_from, g.valid_until, &opts).unwrap();
            prop_assert_eq!(&b2.value, &b1.value);
            prop_assert!(b2.rewrites.is_empty(), "{:?}", b2.rewrites);
            let rules = validate_window(
                &b1.value,
                g.valid_from,
                g.valid_until,
                Some(zone_release()),
                "/w",
            )
            .unwrap();
            prop_assert_eq!(rules.pauses, b1.rules.pauses);
            Ok(())
        })
        .unwrap();
}

/// Every offset change of a zone between BASE and two years later, as the
/// first second of the new offset, found by an hourly scan and a binary
/// search.
fn changes(zone: &Zone) -> Vec<i64> {
    let at = |t: i64| zone.offset_at(t, "").unwrap();
    let mut out = Vec::new();
    let end = BASE + 2 * 366 * 86_400;
    let mut t = BASE;
    while t < end {
        let next = t + 3_600;
        if at(next) != at(t) {
            let (mut lo, mut hi) = (t, next);
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if at(mid) == at(t) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            out.push(hi);
        }
        t = next;
    }
    out
}

#[test]
fn local_times_read_back_by_a_slow_reference() {
    let zones: Vec<Zone> = ZONES
        .iter()
        .map(|z| parse_zone(z, "/z", None).unwrap())
        .collect();
    let all_changes: Vec<Vec<i64>> = zones.iter().map(changes).collect();
    assert!(all_changes[1].len() >= 4, "New York changes twice a year");
    let strategy = (
        0..ZONES.len(),
        0i64..2 * 366 * 86_400,
        0usize..64,
        -7_200i64..7_200,
        any::<bool>(),
    );
    runner(13, 4_096)
        .run(&strategy, |(zi, dt, ci, delta, near_change)| {
            let zone = &zones[zi];
            let at = |t: i64| zone.offset_at(t, "").unwrap();
            let changes = &all_changes[zi];
            // A wall-clock time, as seconds counted in local time.
            let wall = if near_change && !changes.is_empty() {
                let c = changes[ci % changes.len()];
                c + i64::from(at(c - 1)) + delta
            } else {
                BASE + dt
            };
            let text = &format_grant_time(wall)[..19];
            // The slow reference: every instant that shows this wall time,
            // trying each offset in force within a day of it.
            let mut offsets: Vec<i32> = [-86_400i64, 0, 86_400]
                .iter()
                .map(|d| at(wall + d))
                .collect();
            offsets.sort_unstable();
            offsets.dedup();
            let mut instants: Vec<i64> = offsets
                .iter()
                .map(|o| wall - i64::from(*o))
                .filter(|t| t + i64::from(at(*t)) == wall)
                .collect();
            instants.sort_unstable();
            instants.dedup();
            let got = parse_zoned_bound_input(text, zone, false, "/s");
            let utc = parse_zoned_bound_input(text, zone, true, "/s");
            match instants.as_slice() {
                [t] => {
                    let g = got.unwrap();
                    prop_assert_eq!(g.seconds, *t, "{} in {}", text, ZONES[zi]);
                    prop_assert!(!g.canonical);
                    // The same instant written with its offset builds the same.
                    let with = parse_zoned_bound_input(&grant_text(*t, at(*t)), zone, false, "/s");
                    prop_assert_eq!(with.unwrap().seconds, *t);
                    prop_assert_eq!(utc.is_ok(), at(*t) == 0, "{} in {}", text, ZONES[zi]);
                }
                _ => {
                    prop_assert_eq!(
                        got.unwrap_err().code,
                        "time_invalid",
                        "{} in {}",
                        text,
                        ZONES[zi]
                    );
                    prop_assert_eq!(utc.unwrap_err().code, "time_invalid");
                }
            }
            // The validator never reads a local time.
            prop_assert!(parse_zoned_bound(text, zone, "/s").is_err());
            Ok(())
        })
        .unwrap();
}

/// Round 16 F16-4: `instantText` agrees with a plain `i128` reference over
/// every float whose exact product fits it: a normal binary64 or binary32
/// `m * 2^e`, any sign, `e` from -74 to 20, a unit of up to 2^20 either way,
/// and any epoch. The reference divides once with `div_euclid`, which floors
/// toward the past. Integer counts are checked the same way.
#[test]
fn native_instants_match_an_i128_reference() {
    let reference = |negative: bool, m: i128, e: i32, num: i64, den: i64, epoch: i64| {
        let mut n = m * i128::from(num) * NS;
        let mut d = i128::from(den);
        if e >= 0 {
            n <<= e;
        } else {
            d <<= -e;
        }
        let n = if negative { -n } else { n };
        n.div_euclid(d) + i128::from(epoch) * NS
    };
    let strategy = (
        any::<bool>(),
        any::<bool>(),
        any::<u64>(),
        -74i32..=20,
        1i64..=1 << 20,
        1i64..=1 << 20,
        MIN_EPOCH_SECONDS..=MAX_EPOCH_SECONDS,
    );
    runner(16, 8_192)
        .run(
            &strategy,
            |(wide, negative, raw, e, num, den, epoch)| {
                let (value, m) = if wide {
                    let m = (raw & ((1 << 52) - 1)) | 1 << 52;
                    let bits = (u64::from(negative) << 63)
                        | (((e + 1075) as u64) << 52)
                        | (m & ((1 << 52) - 1));
                    (NativeValue::Binary64(bits), i128::from(m))
                } else {
                    let m = (raw as u32 & ((1 << 23) - 1)) | 1 << 23;
                    let bits = (u32::from(negative) << 31)
                        | (((e + 150) as u32) << 23)
                        | (m & ((1 << 23) - 1));
                    (NativeValue::Binary32(bits), i128::from(m))
                };
                let n = NativeInstant {
                    value,
                    unit: (num, den),
                    epoch_seconds: epoch,
                };
                let want = reference(negative, m, e, num, den, epoch);
                match native_instant_ns(&n) {
                    Ok(ns) => {
                        prop_assert_eq!(ns, want);
                        let text = native_instant_text(&n).unwrap();
                        prop_assert_eq!(parse_target_time(&text, "").unwrap(), ns);
                    }
                    Err(err) => {
                        prop_assert_eq!(err.code, "time_invalid");
                        prop_assert!(!(super::instant::MIN_NS..=super::instant::MAX_NS)
                            .contains(&want));
                    }
                }
                // The same value as an integer count, where it is one.
                if e >= 0 {
                    let count = if negative { -(m << e) } else { m << e };
                    let c = NativeInstant {
                        value: NativeValue::Count(count),
                        ..n
                    };
                    prop_assert_eq!(native_instant_ns(&c).ok(), native_instant_ns(&n).ok());
                }
                Ok(())
            },
        )
        .unwrap();
}

/// Round 17 F17-2: `last_cutting_pause_start` against a slow scan. Chains of
/// one to three grants whose windows overlap; each pause of each grant is
/// looked at, at its start, every whole minute inside it and every bound of
/// the chain inside it (validity, window, pause and offset-change instants),
/// with local time read straight from the zone data. Between two of those
/// instants nothing changes, so the scan is exact.
#[test]
fn r17_last_cutting_pause_start_matches_a_slow_scan() {
    let strategy = (
        prop::collection::vec((grant_seed(), 0i64..2 * 86_400), 1..=3),
        prop::collection::vec(any::<u64>(), 6),
    );
    let (cut, none) = (std::cell::Cell::new(0u32), std::cell::Cell::new(0u32));
    runner(17, 160)
        .run(&strategy, |(seeds, ats)| {
            let first = seeds[0].0 .1;
            let grants: Vec<GrantTimes> = seeds
                .iter()
                .enumerate()
                .map(|(i, (seed, shift))| {
                    let mut seed = seed.clone();
                    if i > 0 {
                        seed.1 = first + shift;
                    }
                    make_grant(&seed)
                })
                .collect();
            let inside =
                |x: i128, a: i64, b: i64| i128::from(a) * NS <= x && x < i128::from(b) * NS;
            let in_hours = |x: i128| {
                grants.iter().all(|g| {
                    let w = &g.window;
                    if !inside(x, g.valid_from, g.valid_until) || !inside(x, w.start, w.end) {
                        return false;
                    }
                    let Some(weekly) = &w.weekly else {
                        return true;
                    };
                    let s = i64::try_from(x.div_euclid(NS)).unwrap();
                    let off = w.zone.offset_at(s, "").unwrap();
                    let local = x.div_euclid(60 * NS) + i128::from(off / 60);
                    weekly.contains_minute(((local + 3 * 1440).rem_euclid(10_080)) as u32)
                })
            };
            let mut bounds: Vec<i64> = Vec::new();
            for g in &grants {
                let w = &g.window;
                bounds.extend([g.valid_from, g.valid_until, w.start, w.end]);
                bounds.extend(w.pauses.iter().flat_map(|p| [p.start, p.end]));
                bounds.extend(w.schedule.entries.iter().map(|e| e.from));
            }
            let mut cutting: Vec<i64> = Vec::new();
            for p in grants.iter().flat_map(|g| g.window.pauses.iter()) {
                let mut points: Vec<i128> = vec![i128::from(p.start) * NS];
                let mut m = (i128::from(p.start) * NS).div_euclid(60 * NS) + 1;
                while m * 60 * NS < i128::from(p.end) * NS {
                    points.push(m * 60 * NS);
                    m += 1;
                }
                points.extend(
                    bounds
                        .iter()
                        .filter(|&&b| p.start < b && b < p.end)
                        .map(|&b| i128::from(b) * NS),
                );
                if points.iter().any(|&x| in_hours(x)) {
                    cutting.push(p.start);
                }
            }
            let lo = grants.iter().map(|g| g.window.start).min().unwrap() - 3_600;
            let hi = grants.iter().map(|g| g.window.end).max().unwrap() + 3_600;
            for at in ats {
                let t = i128::from(lo + (at % (hi - lo) as u64) as i64) * NS
                    + i128::from((at >> 40) as u32 % 1_000_000_000);
                let slow = cutting
                    .iter()
                    .copied()
                    .filter(|&s| i128::from(s) * NS <= t)
                    .max();
                let fast = last_cutting_pause_start(&grants, t);
                prop_assert_eq!(fast, slow, "t={}", t);
                if fast.is_some() {
                    cut.set(cut.get() + 1);
                } else {
                    none.set(none.get() + 1);
                }
                // The time_edges answer carries it, whatever the run start
                // and the skew.
                prop_assert_eq!(
                    time_edges(&grants, None, t, Some(t), 120).last_cutting_pause_start,
                    fast
                );
            }
            Ok(())
        })
        .unwrap();
    let (cut, none) = (cut.get(), none.get());
    assert!(cut >= 50 && none >= 50, "cut {cut}, none {none}");
}

/// Round 17 F17-1: with a status edge v, the opening ends at the earlier of
/// its own end and v minus S, and the time step with the same status edge
/// refuses at that `until` and allows one nanosecond before it wherever the
/// rest of the step allows. `status_near_stale` is given exactly when the
/// rest allows and `t + S` is at or after v.
#[test]
fn r17_status_edge_cuts_where_the_time_step_waits() {
    let strategy = (
        grant_seed(),
        prop::collection::vec(
            (
                any::<u64>(),
                0u32..1_000_000_000,
                0i64..=120,
                prop::option::of(any::<u64>()),
                -400_000_000_000i64..400_000_000_000,
            ),
            8,
        ),
    );
    let (near, cut_by_v) = (std::cell::Cell::new(0u32), std::cell::Cell::new(0u32));
    runner(23, 192)
        .run(&strategy, |(seed, targets)| {
            let g = make_grant(&seed);
            let one = core::slice::from_ref(&g);
            for (at, frac, target_skew, back, v_off) in targets {
                let (t, _, run) = target(&g, at, frac, 0, back);
                let skew = effective_skew_seconds(target_skew, [g.window.min_clock_skew_seconds]);
                let v = t + i128::from(v_off);
                let rest = check_time(&g, t, skew, run);
                let step = check_time_and_status(&g, t, skew, run, Some(v));
                if rest.reason.is_some() {
                    prop_assert_eq!(step, rest);
                } else {
                    let stale = t + i128::from(skew) * NS >= v;
                    prop_assert_eq!(step.reason.is_some(), stale);
                    if stale {
                        prop_assert_eq!(step.reason, Some("status_near_stale"));
                        near.set(near.get() + 1);
                    }
                }
                let plain = opening(&g, t, run, skew);
                let edged = time_edges(one, Some(v), t, run, target_skew).opening;
                let expected = plain.and_then(|o| {
                    let until = o.until.min(v - i128::from(skew) * NS);
                    (t < until).then_some(Opening {
                        from: o.from,
                        until,
                    })
                });
                prop_assert_eq!(edged, expected);
                if let Some(o) = edged {
                    if plain.is_some_and(|p| p.until != o.until) {
                        cut_by_v.set(cut_by_v.get() + 1);
                    }
                    prop_assert!(check_time_and_status(&g, o.until, skew, run, Some(v))
                        .reason
                        .is_some());
                    let before = o.until - 1;
                    if check_time(&g, before, skew, run).reason.is_none() {
                        prop_assert_eq!(
                            check_time_and_status(&g, before, skew, run, Some(v)).reason,
                            None
                        );
                    }
                }
            }
            Ok(())
        })
        .unwrap();
    let (near, cut_by_v) = (near.get(), cut_by_v.get());
    assert!(
        near >= 20 && cut_by_v >= 20,
        "near {near}, cut by v {cut_by_v}"
    );
}
