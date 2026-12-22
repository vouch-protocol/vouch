//! The time vectors in `test-vectors/engagement-grant/time/`, written by
//! `scripts/gen_engagement_time_vectors.py` from a second reader of the same
//! zone data. Every expected value there was computed by that reader, never
//! by this code.

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::*;

const GB: &str = "/credentialSubject/engagement/window";

fn load(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/engagement-grant/time/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is not a list"))
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v} is not a string"))
}

fn secs(text: &str) -> i64 {
    parse_grant_time(text, "").unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn expect_err<T: core::fmt::Debug>(what: &str, got: TimeResult<T>, expected: &Value) {
    let e = match got {
        Ok(v) => panic!("{what}: accepted as {v:?}, expected {expected}"),
        Err(e) => e,
    };
    assert_eq!(e.code, s(&expected["code"]), "{what}: {e}");
    if let Some(p) = expected.get("path") {
        assert_eq!(e.path, s(p), "{what}: {e}");
    }
    assert!(!e.detail.is_empty(), "{what}: empty detail");
    assert!(
        !e.detail.contains('\u{2014}'),
        "{what}: the detail holds an em-dash"
    );
}

#[test]
fn versions_match_the_bundled_release() {
    let v = load("versions.json");
    assert_eq!(s(&v["timeZone"]), zone_release());
    assert_eq!(s(&v["timeZone"]), jiff_tzdb::VERSION);
    let src = zone_sources();
    assert_eq!(src.release, zone_release());
    assert_eq!(s(&v["acceptedNamesSha256"]), src.accepted_names_sha256);
    assert_eq!(
        s(&v["sourceSha256"]["zone1970.tab"]),
        src.zone1970_tab_sha256
    );
    assert_eq!(s(&v["sourceSha256"]["zone.tab"]), src.zone_tab_sha256);
    assert_eq!(s(&v["sourceSha256"]["backward"]), src.backward_sha256);
    assert_eq!(s(&v["sourceSha256"]["etcetera"]), src.etcetera_sha256);
    assert_eq!(
        v["acceptedNames"].as_u64(),
        Some(accepted_zone_names().len() as u64)
    );
    // The accepted list's own hash, recomputed from the list this core holds.
    let joined = accepted_zone_names().join("\n");
    let digest: String = Sha256::digest(joined.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, src.accepted_names_sha256);
}

#[test]
fn grant_times() {
    let v = load("grant-times.json");
    for c in list(&v, "builder") {
        let input = s(&c["input"]);
        let exp = &c["expected"];
        let got = parse_grant_time_input(input, "/t");
        if exp.get("code").is_some() {
            expect_err(input, got, exp);
        } else {
            let t = got.unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(format_grant_time(t.seconds), s(&exp["utc"]), "{input}");
            assert_eq!(
                i64::from(t.offset_seconds),
                exp["offsetSeconds"].as_i64().unwrap(),
                "{input}"
            );
            assert_eq!(t.canonical, exp["canonical"].as_bool().unwrap(), "{input}");
        }
    }
    for c in list(&v, "validator") {
        let input = s(&c["input"]);
        let exp = &c["expected"];
        let got = parse_grant_time(input, "/t");
        if exp.get("code").is_some() {
            expect_err(input, got, exp);
        } else {
            assert_eq!(format_grant_time(got.unwrap()), s(&exp["utc"]), "{input}");
        }
    }
    for c in list(&v, "targets") {
        let input = s(&c["input"]);
        let exp = &c["expected"];
        let got = parse_target_time(input, "/t");
        if exp.get("code").is_some() {
            expect_err(input, got, exp);
        } else {
            assert_eq!(got.unwrap().to_string(), s(&exp["ns"]), "{input}");
        }
    }
    for c in list(&v, "offsets") {
        let input = s(&c["input"]);
        let exp = &c["expected"];
        let got = parse_offset(input, "/o");
        if exp.get("code").is_some() {
            expect_err(input, got, exp);
        } else {
            assert_eq!(
                i64::from(got.unwrap()),
                exp["seconds"].as_i64().unwrap(),
                "{input}"
            );
        }
    }
    for c in list(&v, "validity") {
        let (vf, vu) = (s(&c["validFrom"]), s(&c["validUntil"]));
        let exp = &c["expected"];
        // Round 9 R9-8: a local time is read in the window's zone.
        let zone = parse_zone(s(&c["timeZone"]), "/z", None).unwrap();
        let utc = c["timesAreUtc"].as_bool().unwrap();
        let got = parse_validity_in_zone(vf, vu, &zone, utc, "/validFrom", "/validUntil");
        // Without a zone the same text reads the same, unless a bound is a
        // local time, which is then time_invalid.
        let free = parse_validity_input(vf, vu, "/validFrom", "/validUntil");
        if is_local_time_text(vf) || is_local_time_text(vu) {
            assert!(free.is_err(), "{vf} {vu}");
        } else {
            assert_eq!(free, got, "{vf} {vu}");
        }
        if exp.get("code").is_some() {
            expect_err(vf, got, exp);
        } else {
            let (f, u) = got.unwrap();
            assert_eq!(format_grant_time(f.seconds), s(&exp["validFrom"]));
            assert_eq!(format_grant_time(u.seconds), s(&exp["validUntil"]));
            // The bounds a builder writes differently, each a
            // converted_to_utc rewrite (round 8 X19).
            let converted: Vec<&str> = [(f, "/validFrom"), (u, "/validUntil")]
                .iter()
                .filter(|(t, _)| !t.canonical)
                .map(|(_, p)| *p)
                .collect();
            let want: Vec<&str> = list(exp, "converted").iter().map(s).collect();
            assert_eq!(converted, want, "{vf} {vu}");
        }
    }
}

#[test]
fn zone_names() {
    let v = load("zone-names.json");
    for c in list(&v, "builder") {
        let input = s(&c["input"]);
        let exp = &c["expected"];
        let got = parse_zone_input(input, "/z");
        if exp.get("code").is_some() {
            let detail = match &got {
                Err(e) => e.detail.clone(),
                Ok(_) => String::new(),
            };
            expect_err(input, got.map(|z| z.zone.name()), exp);
            if let Some(target) = exp.get("linksTo").and_then(Value::as_str) {
                if !target.is_empty() {
                    assert!(detail.contains(target), "{input}: {detail}");
                }
            }
            assert!(detail.chars().count() < 400, "{input}: detail too long");
        } else {
            let z = got.unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(z.zone.name(), s(&exp["timeZone"]), "{input}");
            assert_eq!(z.renamed, exp["renamed"].as_bool().unwrap(), "{input}");
            assert_eq!(z.written, input);
        }
    }
    for c in list(&v, "validator") {
        let input = s(&c["input"]);
        let exp = &c["expected"];
        let got = parse_zone(input, "/z", c["recordedRelease"].as_str());
        if exp.get("code").is_some() {
            expect_err(input, got.map(|z| z.name()), exp);
        } else {
            assert_eq!(got.unwrap().name(), s(&exp["timeZone"]));
        }
    }
}

#[test]
fn zone_name_lists() {
    let v = load("zone-name-lists.json");
    let accepted: Vec<&str> = list(&v, "accepted").iter().map(s).collect();
    assert_eq!(accepted, accepted_zone_names());
    for name in &accepted {
        let z = parse_zone_input(name, "/z").unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!z.renamed, "{name}");
        assert!(parse_zone(name, "/z", None).is_ok(), "{name}");
    }
    for name in list(&v, "renamedToUtc").iter().map(s) {
        let z = parse_zone_input(name, "/z").unwrap();
        assert_eq!(z.zone.name(), "UTC");
        assert!(z.renamed);
        assert_eq!(
            parse_zone(name, "/z", None).unwrap_err().code,
            "not_canonical"
        );
    }
    for name in list(&v, "fixedOffset").iter().map(s) {
        assert_eq!(
            parse_zone_input(name, "/z").unwrap_err().code,
            "time_zone_fixed_offset",
            "{name}"
        );
    }
    for entry in list(&v, "legacy") {
        let name = s(&entry["name"]);
        let target = s(&entry["linksTo"]);
        let e = parse_zone_input(name, "/z").unwrap_err();
        assert_eq!(e.code, "time_zone_legacy_name", "{name}");
        if !target.is_empty() {
            assert!(e.detail.contains(target), "{name}: {}", e.detail);
        }
        assert_eq!(
            parse_zone(name, "/z", None).unwrap_err().code,
            "time_zone_legacy_name"
        );
    }
}

#[test]
fn weekly() {
    let v = load("weekly.json");
    for c in list(&v, "builder") {
        let exp = &c["expected"];
        let got = parse_weekly_input(&c["input"], "/window/weekly");
        let what = c["input"].to_string();
        if exp.get("code").is_some() {
            expect_err(&what, got.map(|w| w.changed), exp);
        } else {
            let w = got.unwrap_or_else(|e| panic!("{what}: {e}"));
            let json = w.weekly.as_ref().map_or(Value::Null, Weekly::to_json);
            assert_eq!(json, exp["weekly"], "{what}");
            assert_eq!(w.changed, exp["changed"].as_bool().unwrap(), "{what}");
            if let Some(weekly) = &w.weekly {
                // The canonical form reads back unchanged.
                let again = parse_weekly(&json, "/w").unwrap();
                assert_eq!(&again, weekly);
            }
        }
    }
    for c in list(&v, "validator") {
        let exp = &c["expected"];
        let got = parse_weekly(&c["input"], "/window/weekly");
        let what = c["input"].to_string();
        if exp.get("code").is_some() {
            expect_err(&what, got.map(|w| w.minutes()), exp);
        } else {
            assert!(got.is_ok(), "{what}");
        }
    }
}

#[test]
fn windows() {
    let v = load("windows.json");
    for c in list(&v, "builder") {
        let name = s(&c["name"]);
        let exp = &c["expected"];
        let copied: Vec<&str> = list(c, "copied").iter().map(s).collect();
        let vp: Option<[&str; 2]> = c.get("validityPaths").map(|p| [s(&p[0]), s(&p[1])]);
        let opts = WindowBuild {
            times_are_utc: c["timesAreUtc"].as_bool().unwrap(),
            input_base: "/window",
            grant_base: GB,
            copied: &copied,
            validity_paths: vp,
        };
        let got = build_window(
            &c["window"],
            secs(s(&c["validFrom"])),
            secs(s(&c["validUntil"])),
            &opts,
        );
        if exp.get("code").is_some() {
            expect_err(name, got.map(|b| b.value), exp);
            continue;
        }
        let b = got.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(b.value, exp["window"], "{name}");
        let rewrites: Vec<Value> = b.rewrites.iter().map(Rewrite::to_json).collect();
        assert_eq!(Value::Array(rewrites), exp["rewrites"], "{name}");
        let locals: Vec<Value> = b
            .local_times
            .iter()
            .map(|l| serde_json::json!({"path": l.path, "local": l.local}))
            .collect();
        assert_eq!(Value::Array(locals), exp["localTimes"], "{name}");
        let filled: Vec<Value> = b
            .builder_filled
            .iter()
            .cloned()
            .map(Value::String)
            .collect();
        assert_eq!(Value::Array(filled), exp["builderFilled"], "{name}");
        for r in &b.rewrites {
            assert!(REWRITE_KINDS.contains(&r.kind), "{name}: {}", r.kind);
        }
        // What the builder writes, the validator accepts as it is.
        let rules = validate_window(
            &b.value,
            secs(s(&c["validFrom"])),
            secs(s(&c["validUntil"])),
            Some(zone_release()),
            "/w",
        )
        .unwrap_or_else(|e| panic!("{name}: the built window is refused: {e}"));
        assert_eq!(rules.pauses, b.rules.pauses, "{name}");
        assert_eq!(rules.schedule, b.rules.schedule, "{name}");
    }
    for c in list(&v, "validator") {
        let name = s(&c["name"]);
        let exp = &c["expected"];
        let got = validate_window(
            &c["window"],
            secs(s(&c["validFrom"])),
            secs(s(&c["validUntil"])),
            c["recordedRelease"].as_str(),
            "/w",
        );
        if exp.get("code").is_some() {
            expect_err(name, got.map(|r| r.start), exp);
        } else {
            got.unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
    // A window bound read on its own (round 9 R9-15: the rule of window and
    // pause bounds, which effectiveFrom no longer follows).
    let path = "/window/start";
    for c in list(&v, "zonedBounds") {
        let input = s(&c["input"]);
        let exp = &c["expected"];
        let zone = parse_zone(s(&c["timeZone"]), "/z", None).unwrap();
        let got = parse_zoned_bound_input(input, &zone, c["timesAreUtc"].as_bool().unwrap(), path);
        if exp.get("code").is_some() {
            expect_err(input, got, exp);
        } else {
            let b = got.unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(format_grant_time(b.seconds), s(&exp["utc"]), "{input}");
            assert_eq!(
                zone.local_reading(b.seconds).as_deref(),
                exp["local"].as_str()
            );
        }
    }
}

#[test]
fn schedules() {
    let v = load("schedules.json");
    for c in list(&v, "computed") {
        let name = s(&c["name"]);
        let zone = parse_zone(s(&c["timeZone"]), "/z", None).unwrap();
        let (start, end) = (secs(s(&c["start"])), secs(s(&c["end"])));
        let sch = zone
            .schedule(start, end, "/w/offsets")
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let json = if zone.is_utc() {
            Value::Null
        } else {
            sch.to_json()
        };
        assert_eq!(json, c["expected"]["offsets"], "{name}");
        for l in list(&c["expected"], "localStarts") {
            let at = secs(s(&l["from"]));
            assert_eq!(
                zone.local_reading(at).as_deref(),
                l["local"].as_str(),
                "{name}"
            );
        }
    }
    for c in list(&v, "refused") {
        let name = s(&c["name"]);
        let zone = parse_zone(s(&c["timeZone"]), "/z", None).unwrap();
        let got = zone.schedule(secs(s(&c["start"])), secs(s(&c["end"])), "/w/offsets");
        expect_err(name, got, &c["expected"]);
    }
    for c in list(&v, "recorded") {
        let name = s(&c["name"]);
        let exp = &c["expected"];
        let zone = parse_zone(s(&c["timeZone"]), "/z", None).unwrap();
        let (start, end) = (secs(s(&c["start"])), secs(s(&c["end"])));
        let release = c["recordedRelease"].as_str();
        let got = parse_schedule(&c["offsets"], "/w/offsets")
            .and_then(|r| check_schedule(&r, &zone, start, end, release, "/w/offsets"));
        if exp.get("code").is_some() {
            expect_err(name, got, exp);
        } else {
            got.unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
}

#[test]
fn e7_window_and_dst_vectors() {
    let v = load("decisions.json");
    let mut checks = 0;
    for g in list(&v, "groups") {
        let gname = s(&g["name"]);
        let (vf, vu) = (secs(s(&g["validFrom"])), secs(s(&g["validUntil"])));
        let window = validate_window(&g["window"], vf, vu, Some(zone_release()), "/w")
            .unwrap_or_else(|e| panic!("{gname}: {e}"));
        let times = GrantTimes {
            valid_from: vf,
            valid_until: vu,
            window,
        };
        for c in list(g, "checks") {
            let name = format!("{gname}/{}", s(&c["name"]));
            let target = &c["target"];
            let t = parse_target_time(s(&target["time"]), "/time").unwrap();
            let skew = effective_skew_seconds(
                parse_clock_skew(target.get("clockSkewSeconds"), "/clockSkewSeconds").unwrap(),
                [times.window.min_clock_skew_seconds],
            );
            let run = target
                .get("runStartedAt")
                .map(|r| parse_target_time(s(r), "/runStartedAt").unwrap());
            let got = check_time(&times, t, skew, run);
            let exp = &c["expected"];
            assert_eq!(got.reason, exp["reason"].as_str(), "{name}");
            assert_eq!(
                got.needs_run_start,
                exp["needsRunStart"].as_bool().unwrap(),
                "{name}"
            );
            if let Some(r) = got.reason {
                assert!(DECISION_REASONS.contains(&r), "{name}: {r}");
            }
            assert_eq!(
                valid_at_time(t, vf, vu),
                c["validAtTime"].as_bool().unwrap(),
                "{name}"
            );
            let whole = i64::try_from(t.div_euclid(1_000_000_000)).unwrap();
            assert_eq!(
                times.window.zone.local_reading(whole).as_deref(),
                c["local"].as_str(),
                "{name}"
            );
            checks += 1;
        }
    }
    assert!(checks >= 60, "only {checks} decision checks");
}

#[test]
fn openings() {
    // Round 8 X5, and round 9 R9-1 (the skew cut).
    let v = load("openings.json");
    let mut checks = 0;
    for g in list(&v, "groups") {
        let gname = s(&g["name"]);
        let (vf, vu) = (secs(s(&g["validFrom"])), secs(s(&g["validUntil"])));
        let window = validate_window(&g["window"], vf, vu, Some(zone_release()), "/w")
            .unwrap_or_else(|e| panic!("{gname}: {e}"));
        let times = GrantTimes {
            valid_from: vf,
            valid_until: vu,
            window,
        };
        for c in list(g, "checks") {
            let name = format!("{gname}/{}", s(&c["name"]));
            let target = &c["target"];
            let t = parse_target_time(s(&target["time"]), "/time").unwrap();
            let run = target
                .get("runStartedAt")
                .map(|r| parse_target_time(s(r), "/runStartedAt").unwrap());
            // S as a decision takes it: the target's clockSkewSeconds or the
            // window's minClockSkewSeconds, whichever is larger.
            let skew = effective_skew_seconds(
                parse_clock_skew(target.get("clockSkewSeconds"), "/clockSkewSeconds").unwrap(),
                [times.window.min_clock_skew_seconds],
            );
            let got = opening(&times, t, run, skew);
            let json = got.map(|o| {
                serde_json::json!({
                    "from": format_target_time(o.from),
                    "until": format_target_time(o.until),
                })
            });
            assert_eq!(
                json.unwrap_or(Value::Null),
                c["expected"]["opening"],
                "{name}"
            );
            // With no run and no skew, no opening exactly when the time step
            // refuses with no skew.
            assert_eq!(
                opening(&times, t, None, 0).is_none(),
                check_time(&times, t, 0, None).reason.is_some(),
                "{name}"
            );
            if let Some(o) = got {
                // The time step, with the same skew and run start, refuses
                // at until, and allows the second before it when that
                // second's skew scan starts at or after from.
                assert!(
                    check_time(&times, o.until, skew, run).reason.is_some(),
                    "{name}: allowed at until"
                );
                let last = o.until - 1_000_000_000;
                if last >= o.from + i128::from(skew) * 1_000_000_000 {
                    assert_eq!(
                        check_time(&times, last, skew, run).reason,
                        None,
                        "{name}: refused a second before until"
                    );
                }
            }
            let whole = i64::try_from(t.div_euclid(1_000_000_000)).unwrap();
            assert_eq!(
                times.window.zone.local_reading(whole).as_deref(),
                c["local"].as_str(),
                "{name}"
            );
            checks += 1;
        }
    }
    assert!(checks >= 40, "only {checks} opening checks");
}
