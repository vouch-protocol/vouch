// A cargo-fuzz target for the engagement grant's whole window: build it from
// a request, validate a grant's window, and run the time step of a decision
// on it, with the chain's edges for that one grant. Any input must give an
// answer or a refusal, never a panic. A local start with no offset (round 6)
// builds to the one instant it names in the window's zone, and is refused
// when the zone repeats or skips it. Seed corpus: fuzz/seed_corpus.py.
//
// Input: {"window", "validFrom", "validUntil", "timesAreUtc", "copied",
// "time", "clockSkewSeconds", "runStartedAt"}.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use vouch_core::engagement::time as t;

const GB: &str = "/credentialSubject/engagement/window";
const NS: i128 = 1_000_000_000;

fn decide(g: &t::GrantTimes, input: &Value) {
    let time = input["time"]
        .as_str()
        .and_then(|s| t::parse_target_time(s, "/time").ok());
    let Some(time) = time else {
        return;
    };
    let Ok(skew) = t::parse_clock_skew(input.get("clockSkewSeconds"), "/s") else {
        return;
    };
    let skew = t::effective_skew_seconds(skew, [g.window.min_clock_skew_seconds]);
    let run = input["runStartedAt"]
        .as_str()
        .and_then(|s| t::parse_target_time(s, "/r").ok());
    let verdict = t::check_time(g, time, skew, run);
    if let Some(r) = verdict.reason {
        assert!(t::DECISION_REASONS.contains(&r));
    } else {
        // Skew only narrows: allowed with skew means allowed without it.
        assert_eq!(t::check_time(g, time, 0, run).reason, None);
        assert!(t::valid_at_time(time, g.valid_from, g.valid_until));
    }
    // Round 17: the chain's edges for this one grant, with a status edge a
    // minute ahead. The time step with the same inputs refuses at until, and
    // the latest cutting pause is one of the grant's, at or before the time.
    let edge = Some(time.saturating_add(60 * NS));
    let target_skew = input
        .get("clockSkewSeconds")
        .and_then(|v| t::parse_clock_skew(Some(v), "/s").ok())
        .unwrap_or(0);
    let edges = t::time_edges(std::slice::from_ref(g), edge, time, run, target_skew);
    if let Some(o) = edges.opening {
        assert!(o.from <= time && time < o.until);
        assert!(t::check_time_and_status(g, o.until, skew, run, edge)
            .reason
            .is_some());
    }
    if let Some(start) = edges.last_cutting_pause_start {
        assert!(i128::from(start) * NS <= time);
        assert!(g.window.pauses.iter().any(|p| p.start == start));
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(input) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let window = input.get("window").unwrap_or(&input);
    let validity = |key: &str| {
        input[key]
            .as_str()
            .and_then(|s| t::parse_grant_time(s, "/v").ok())
    };
    let vf = validity("validFrom").unwrap_or(-62_135_596_800);
    let vu = validity("validUntil").unwrap_or(253_402_300_799);
    if vf >= vu {
        return;
    }
    let copied: Vec<&str> = input["copied"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let opts = t::WindowBuild {
        times_are_utc: input["timesAreUtc"].as_bool().unwrap_or(false),
        input_base: "/window",
        grant_base: GB,
        copied: &copied,
        validity_paths: Some(["/validFrom", "/validUntil"]),
    };
    let built = t::build_window(window, vf, vu, &opts);
    let local_start = window["start"]
        .as_str()
        .filter(|s| s.len() == 19 && !copied.contains(&"start"));
    let zone = window["timeZone"]
        .as_str()
        .and_then(|z| t::parse_zone_input(z, "/z").ok())
        .map(|zi| zi.zone);
    if let (Some(s), Some(zone)) = (local_start, zone) {
        match (zone.map_local_time(s), &built) {
            (Some(t::LocalTimeMapping::Unique { seconds, .. }), Ok(b)) => {
                assert_eq!(b.value["start"], t::format_grant_time(seconds));
            }
            (Some(t::LocalTimeMapping::Unique { .. }), Err(_)) => {}
            (_, Ok(b)) => panic!("a local start that is not one instant built: {}", b.value),
            (_, Err(_)) => {}
        }
    }
    match built {
        Ok(b) => {
            // What a builder writes, the validator accepts as it is.
            let rules = t::validate_window(&b.value, vf, vu, Some(t::zone_release()), "/w")
                .expect("the validator refused a built window");
            assert_eq!(rules.pauses, b.rules.pauses);
            assert_eq!(rules.schedule, b.rules.schedule);
            assert_eq!(rules.weekly, b.rules.weekly);
            for r in &b.rewrites {
                assert!(t::REWRITE_KINDS.contains(&r.kind));
            }
            let g = t::GrantTimes {
                valid_from: vf,
                valid_until: vu,
                window: rules,
            };
            decide(&g, &input);
        }
        Err(e) => assert!(t::REFUSAL_CODES.contains(&e.code), "{}", e.code),
    }
    for release in [None, Some("2025b"), Some("2026f"), Some("2027a")] {
        match t::validate_window(window, vf, vu, release, "/w") {
            Ok(rules) => {
                let g = t::GrantTimes {
                    valid_from: vf,
                    valid_until: vu,
                    window: rules,
                };
                decide(&g, &input);
            }
            Err(e) => assert!(t::REFUSAL_CODES.contains(&e.code), "{}", e.code),
        }
    }
});
