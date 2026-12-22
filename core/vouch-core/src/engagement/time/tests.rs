//! Unit tests for the time rules: one or more per rule and per code, with
//! the attacks a hostile request or grant could try.

use serde_json::{json, Value};

use super::*;

const GB: &str = "/credentialSubject/engagement/window";
const NS: i128 = 1_000_000_000;

fn secs(text: &str) -> i64 {
    parse_grant_time(text, "").unwrap()
}

fn ns(text: &str) -> i128 {
    parse_target_time(text, "").unwrap()
}

fn code<T: core::fmt::Debug>(r: TimeResult<T>) -> &'static str {
    r.unwrap_err().code
}

fn opts<'a>(copied: &'a [&'a str]) -> WindowBuild<'a> {
    WindowBuild {
        times_are_utc: false,
        input_base: "/window",
        grant_base: GB,
        copied,
        validity_paths: None,
    }
}

fn build(w: &Value) -> TimeResult<BuiltWindow> {
    build_window(
        w,
        secs("2027-03-01T00:00:00Z"),
        secs("2027-04-01T00:00:00Z"),
        &opts(&[]),
    )
}

fn ny_window() -> Value {
    json!({
        "timeZone": "America/New_York",
        "start": "2027-03-08T09:00:00-05:00",
        "end": "2027-03-19T17:00:00-04:00",
    })
}

/// Round 8 X13: 147 shorthand items, item k one minute at 2k minutes past
/// midnight on every day, so no two arcs touch: 1029 canonical arcs.
fn shorthand_1029_arcs() -> Value {
    Value::Array(
        (0..147)
            .map(|k| {
                let (a, b) = (2 * k, 2 * k + 1);
                json!({
                    "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                    "start": format!("{:02}:{:02}", a / 60, a % 60),
                    "end": format!("{:02}:{:02}", b / 60, b % 60),
                })
            })
            .collect(),
    )
}

// ------------------------------------------------------------ the record

fn design_row(group: &str) -> Vec<String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/engagement/adr/001-engagement-grant.md"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let section = text.split("## 4. Error codes").nth(1).unwrap();
    let section = section.split("\n## 5.").next().unwrap();
    let row = section
        .lines()
        .find(|l| l.starts_with(&format!("| {group} |")))
        .unwrap_or_else(|| panic!("no row {group}"));
    row.split('`')
        .skip(1)
        .step_by(2)
        .map(String::from)
        .collect()
}

#[test]
fn every_code_is_one_section_4_names() {
    let mut named: Vec<String> = Vec::new();
    for g in [
        "Parsing and shape",
        "Envelope",
        "Required fields (E1)",
        "Values",
        "Time",
    ] {
        named.extend(design_row(g));
    }
    for c in REFUSAL_CODES {
        assert!(
            named.iter().any(|n| n == c) || crate::engagement::PENDING_IN_RECORD.contains(c),
            "{c} is not in section 4"
        );
    }
    // Every Time-group code is one this module can return.
    for c in design_row("Time") {
        assert!(REFUSAL_CODES.contains(&c.as_str()), "{c} missing");
    }
    // Decision reasons: section 4's list, or a time code, which its "Target
    // parse (decision reasons)" row names as a reason too (section 6: an
    // instant the scan cannot represent is a deny with time_invalid).
    let reasons = design_row("Decision reasons");
    let time_codes = design_row("Time");
    let target_parse_takes_time_codes = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/engagement/adr/001-engagement-grant.md"
    ))
    .unwrap()
    .lines()
    .any(|l| l.starts_with("| Target parse (decision reasons) |") && l.contains("time codes"));
    assert!(target_parse_takes_time_codes);
    for r in DECISION_REASONS {
        assert!(
            reasons.iter().any(|n| n == r) || time_codes.iter().any(|n| n == r),
            "{r} is not a decision reason"
        );
    }
    for k in REWRITE_KINDS {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/engagement/adr/001-engagement-grant.md"
        ))
        .unwrap();
        assert!(text.contains(&format!("`{k}`")), "{k}");
    }
}

#[test]
fn every_refusal_code_is_reachable() {
    let deep = (0..200).fold(json!(1), |v, _| json!([v]));
    let mut seen: Vec<&'static str> = vec![
        code(parse_weekly_input(&deep, "/w")),
        code(build(
            &json!({"timeZone": "UTC", "start": "x", "end": "y", "z": 1}),
        )),
        code(build(&json!([]))),
        code(parse_grant_time("2027-03-08T09:00:00+01:00", "")),
        code(parse_weekly_input(&shorthand_1029_arcs(), "/w")),
        code(parse_validity_input(
            "2027-03-02T00:00:00Z",
            "2027-03-01T00:00:00Z",
            "/a",
            "/b",
        )),
        code(build(&json!({"start": "2027-03-08T09:00:00Z"}))),
        code(build(
            &json!({"timeZone": "UTC", "end": "2027-03-08T09:00:00Z"}),
        )),
        code(build(
            &json!({"timeZone": "UTC", "start": "2027-03-08T09:00:00Z"}),
        )),
        code(validate_window(
            &json!({"timeZone": "Asia/Kolkata", "start": "2027-03-08T09:00:00Z", "end": "2027-03-09T09:00:00Z"}),
            secs("2027-03-01T00:00:00Z"),
            secs("2027-04-01T00:00:00Z"),
            None,
            "/w",
        )),
        code(parse_clock_skew(Some(&json!(121)), "/s")),
        code(parse_zone_release("2026", "/d")),
        code(parse_grant_time("2027-03-08T09:00:00", "")),
        code(parse_grant_time("2027-03-08T09:00:00+14:30", "")),
        code(parse_grant_time("2027-03-08T09:00:00-00:00", "")),
        code(parse_grant_time("2027-03-08T09:00:00.1Z", "")),
        code(build(
            &json!({"timeZone": "America/New_York", "start": "2027-03-08T09:00:00-04:00", "end": "2027-03-09T09:00:00-05:00"}),
        )),
        code(parse_zone_input("Mars/Olympus_Mons", "/z")),
        code(parse_zone_input("Etc/GMT+5", "/z")),
        code(parse_zone_input("US/Eastern", "/z")),
        code(parse_zone("Mars/Olympus_Mons", "/z", Some("2099z"))),
        code(build(
            &json!({"timeZone": "UTC", "start": "2027-03-09T00:00:00Z", "end": "2027-03-08T00:00:00Z"}),
        )),
        code(build(
            &json!({"timeZone": "UTC", "start": "2027-02-09T00:00:00Z", "end": "2027-03-08T00:00:00Z"}),
        )),
        code(parse_weekly_input(&json!([{"from": "mon"}]), "/w")),
        code(parse_weekly_input(&json!([{"from": "mon 09:00"}]), "/w")),
        code(parse_weekly_input(&json!([]), "/w")),
        code(parse_weekly_input(
            &json!([{"from": "mon 09:00", "until": "mon 09:00"}]),
            "/w",
        )),
        code(parse_weekly_input(
            &json!([{"from": "mon 09:00", "until": "mon 08:00"}]),
            "/w",
        )),
        code(build(
            &json!({"timeZone": "UTC", "start": "2027-03-08T00:00:00Z", "end": "2027-03-09T00:00:00Z",
            "pauses": [{"start": "2027-03-08T02:00:00Z", "end": "2027-03-08T01:00:00Z"}]}),
        )),
        code(build(
            &json!({"timeZone": "UTC", "start": "2027-03-08T00:00:00Z", "end": "2027-03-09T00:00:00Z",
            "pauses": [{"start": "2027-03-08T02:00:00Z", "end": "2027-03-09T01:00:00Z"}]}),
        )),
    ];
    let ny = parse_zone("America/New_York", "/z", None).unwrap();
    seen.push(code(ny.schedule(
        secs("1883-11-01T00:00:00Z"),
        secs("1883-12-01T00:00:00Z"),
        "/o",
    )));
    let start = secs("2027-03-08T14:00:00Z");
    let end = secs("2027-03-19T21:00:00Z");
    let stale = parse_schedule(
        &json!([{"from": "2027-03-08T14:00:00Z", "offset": "-05:00"}]),
        "/o",
    )
    .unwrap();
    seen.push(code(check_schedule(
        &stale,
        &ny,
        start,
        end,
        Some("2026f"),
        "/o",
    )));
    // too_deep comes only from the no_std build's depth guard, which the std
    // build compiles away; nothing here recurses into a value it has not
    // checked first.
    for c in REFUSAL_CODES.iter().filter(|c| **c != "too_deep") {
        assert!(seen.contains(c), "no test reaches {c}");
    }
}

// --------------------------------------------------------- grant times

#[test]
fn grant_time_codes_come_before_not_canonical() {
    // The parser's own code wins over not_canonical in a grant (3.4).
    assert_eq!(
        code(parse_grant_time("2027-03-08T09:00:00.5Z", "")),
        "time_fraction_not_allowed"
    );
    assert_eq!(
        code(parse_grant_time("2027-03-08T09:00:00-00:00", "")),
        "time_offset_unknown"
    );
    assert_eq!(
        code(parse_grant_time("2027-03-08T09:00:00+15:00", "")),
        "time_offset_out_of_range"
    );
    assert_eq!(
        code(parse_grant_time("2027-03-08T09:00:00+00:00", "")),
        "not_canonical"
    );
    assert_eq!(
        code(parse_grant_time("2027-03-08T09:00:00+05:30", "")),
        "not_canonical"
    );
}

#[test]
fn grant_time_input_converts_any_offset_up_to_14() {
    let t = parse_grant_time_input("2027-03-08T09:00:00+14:00", "").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2027-03-07T19:00:00Z");
    assert_eq!(t.offset_seconds, 14 * 3600);
    assert!(!t.canonical);
    let t = parse_grant_time_input("2027-03-08T09:00:00-14:00", "").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2027-03-08T23:00:00Z");
}

#[test]
fn hostile_time_text_never_panics_and_detail_is_bounded() {
    let long = "9".repeat(100_000);
    for s in [
        long.as_str(),
        "\u{0}",
        "２０２７-03-08T09:00:00Z",
        "2027-03-08T09:00:00\u{301}Z",
        "2027-03-08T09:00:00ZZ",
        "-2027-03-08T09:00:00Z",
    ] {
        let e = parse_grant_time_input(s, "/t").unwrap_err();
        assert_eq!(e.code, "time_invalid");
        assert!(e.detail.len() < 400, "{}", e.detail.len());
        assert_eq!(code(parse_target_time(s, "/t")), "time_invalid");
        assert_eq!(code(parse_offset(s, "/o")), "time_invalid");
    }
}

#[test]
fn offsets_are_hh_mm_up_to_14() {
    assert_eq!(parse_offset("+05:45", "").unwrap(), 5 * 3600 + 45 * 60);
    assert_eq!(parse_offset("-14:00", "").unwrap(), -14 * 3600);
    assert_eq!(code(parse_offset("+14:01", "")), "time_offset_out_of_range");
    assert_eq!(code(parse_offset("-00:00", "")), "time_offset_unknown");
    assert_eq!(code(parse_offset("+05:60", "")), "time_invalid");
    assert_eq!(code(parse_offset("+\u{0665}5:00", "")), "time_invalid");
    assert_eq!(format_offset(0), "+00:00");
    assert_eq!(format_offset(-12_600), "-03:30");
}

#[test]
fn target_times_keep_nanoseconds() {
    assert_eq!(
        ns("2027-03-08T09:00:00.000000001Z") - ns("2027-03-08T09:00:00Z"),
        1
    );
    assert_eq!(
        code(parse_target_time("2027-03-08T09:00:00.5-00:00", "")),
        "time_offset_unknown"
    );
}

// ---------------------------------------------------------------- zones

#[test]
fn zone_data_is_the_pinned_release() {
    assert_eq!(zone_release(), jiff_tzdb::VERSION);
    assert_eq!(zone_release(), "2026f");
    assert!(accepted_zone_names().windows(2).all(|w| w[0] < w[1]));
    assert!(accepted_zone_names().contains(&"UTC"));
    for name in accepted_zone_names() {
        parse_zone(name, "/z", None).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn zone_names_builder_and_validator() {
    let z = parse_zone_input("asia/KOLKATA", "/z").unwrap();
    assert_eq!(z.zone.name(), "Asia/Kolkata");
    assert!(z.renamed);
    let z = parse_zone_input("Etc/UTC", "/z").unwrap();
    assert!(z.zone.is_utc() && z.renamed);
    let e = parse_zone_input("Pacific/Samoa", "/z").unwrap_err();
    assert_eq!(e.code, "time_zone_legacy_name");
    assert!(e.detail.contains("Pacific/Pago_Pago"), "{}", e.detail);
    let e = parse_zone_input("Asia/Calcutta", "/z").unwrap_err();
    assert!(e.detail.contains("Asia/Kolkata"), "{}", e.detail);
    assert_eq!(
        code(parse_zone_input("Etc/GMT-14", "/z")),
        "time_zone_fixed_offset"
    );
    assert_eq!(code(parse_zone_input("", "/z")), "missing_time_zone");
    // Two names that share data stay two places.
    let a = parse_zone_input("Europe/Amsterdam", "/z").unwrap();
    let b = parse_zone_input("Europe/Brussels", "/z").unwrap();
    assert_ne!(a.zone.name(), b.zone.name());
    assert!(!a.renamed && !b.renamed);
    // Validator.
    assert_eq!(
        code(parse_zone("asia/kolkata", "/z", None)),
        "not_canonical"
    );
    assert_eq!(code(parse_zone("Etc/GMT", "/z", None)), "not_canonical");
    assert_eq!(
        code(parse_zone("Nowhere/Land", "/z", Some("2026f"))),
        "time_zone_unknown"
    );
    assert_eq!(
        code(parse_zone("Nowhere/Land", "/z", Some("2026g"))),
        "time_zone_data_outdated"
    );
    assert_eq!(
        code(parse_zone("Nowhere/Land", "/z", Some("2026e"))),
        "time_zone_unknown"
    );
    // A huge or odd name is refused with a bounded detail.
    let long = "A/".repeat(50_000);
    let e = parse_zone_input(&long, "/z").unwrap_err();
    assert_eq!(e.code, "time_zone_unknown");
    assert!(e.detail.len() < 400);
    assert_eq!(
        code(parse_zone_input("UTC\u{0}", "/z")),
        "time_zone_unknown"
    );
    assert_eq!(code(parse_zone_input("ＵＴＣ", "/z")), "time_zone_unknown");
}

#[test]
fn releases_compare_as_text() {
    use core::cmp::Ordering;
    assert_eq!(compare_releases("2026f", "2027a"), Ordering::Less);
    assert_eq!(compare_releases("2026f", "2026f"), Ordering::Equal);
    assert_eq!(compare_releases("2026g", "2026f"), Ordering::Greater);
    assert!(parse_zone_release("2026f", "/d").is_ok());
    for bad in ["2026F", "26f", "2026ff", "2026", "", "２０２６f"] {
        assert_eq!(
            code(parse_zone_release(bad, "/d")),
            "data_version_invalid",
            "{bad}"
        );
    }
}

#[test]
fn local_time_without_offset_is_read_in_the_zone() {
    // Round 6 V21: a local time that names one instant is accepted by the
    // builder input and converted; the validator still wants Z.
    let ny = parse_zone("America/New_York", "/z", None).unwrap();
    let t = parse_zoned_bound_input("2027-03-08T09:00:00", &ny, false, "/s").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2027-03-08T14:00:00Z");
    assert_eq!(t.offset_seconds, -5 * 3600);
    assert!(!t.canonical, "the builder reports converted_to_utc");
    assert_eq!(
        code(parse_zoned_bound("2027-03-08T09:00:00", &ny, "/s")),
        "time_invalid"
    );
    assert_eq!(
        code(parse_grant_time("2027-03-08T09:00:00", "/s")),
        "time_invalid"
    );
    // Summer time.
    let t = parse_zoned_bound_input("2027-07-01T09:00:00", &ny, false, "/s").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2027-07-01T13:00:00Z");
    // Repeated: refused, with both offsets.
    let e = parse_zoned_bound_input("2026-11-01T01:30:00", &ny, false, "/s").unwrap_err();
    assert_eq!(e.code, "time_invalid");
    assert!(
        e.detail.contains("-04:00") && e.detail.contains("-05:00"),
        "{}",
        e.detail
    );
    // Skipped: refused, none exists.
    let e = parse_zoned_bound_input("2026-03-08T02:30:00", &ny, false, "/s").unwrap_err();
    assert_eq!(e.code, "time_invalid");
    assert!(e.detail.contains("does not exist"), "{}", e.detail);
    // The edges of a change: the last skipped second and the first after.
    assert_eq!(
        code(parse_zoned_bound_input(
            "2026-03-08T02:59:59",
            &ny,
            false,
            "/s"
        )),
        "time_invalid"
    );
    let t = parse_zoned_bound_input("2026-03-08T03:00:00", &ny, false, "/s").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2026-03-08T07:00:00Z");
    let t = parse_zoned_bound_input("2026-11-01T00:59:59", &ny, false, "/s").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2026-11-01T04:59:59Z");
    assert_eq!(
        code(parse_zoned_bound_input(
            "2026-11-01T01:00:00",
            &ny,
            false,
            "/s"
        )),
        "time_invalid"
    );
    let t = parse_zoned_bound_input("2026-11-01T02:00:00", &ny, false, "/s").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2026-11-01T07:00:00Z");
    // In UTC every local time is one instant.
    let t = parse_zoned_bound_input("2026-03-08T02:30:00", &Zone::utc(), false, "/s").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2026-03-08T02:30:00Z");
    assert!(!t.canonical);
    // With timesAreUtc, a local time could be UTC without its Z: accepted
    // only where the zone is at zero.
    let e = parse_zoned_bound_input("2027-03-08T09:00:00", &ny, true, "/s").unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("time_invalid", "/s"));
    assert!(e.detail.contains("timesAreUtc"), "{}", e.detail);
    let london = parse_zone("Europe/London", "/z", None).unwrap();
    let t = parse_zoned_bound_input("2027-01-04T09:00:00", &london, true, "/s").unwrap();
    assert_eq!(format_grant_time(t.seconds), "2027-01-04T09:00:00Z");
    assert_eq!(
        code(parse_zoned_bound_input(
            "2027-07-05T09:00:00",
            &london,
            true,
            "/s"
        )),
        "time_invalid"
    );
    parse_zoned_bound_input("2027-01-04T09:00:00", &Zone::utc(), true, "/s").unwrap();
    // Other malformed text keeps its own code, and no hint.
    for (text, want) in [
        ("2027-03-08T09:00", "time_invalid"),
        ("2027-03-08T09:00:00.5", "time_invalid"),
        ("2027-03-08t09:00:00", "time_invalid"),
        ("2027-03-08 09:00:00", "time_invalid"),
        ("2027-02-29T09:00:00", "time_invalid"),
        ("2027-03-08T24:00:00", "time_invalid"),
    ] {
        assert_eq!(
            code(parse_zoned_bound_input(text, &ny, false, "/s")),
            want,
            "{text}"
        );
    }
    // A local time whose instant leaves the zone data, or the grant range.
    let tokyo = parse_zone("Asia/Tokyo", "/z", None).unwrap();
    let t = parse_zoned_bound_input("9999-12-31T07:00:00", &tokyo, false, "/s").unwrap();
    assert_eq!(t.seconds, ZONE_DATA_MAX_SECONDS);
    for (zone, text) in [
        (&tokyo, "9999-12-31T07:00:01"),
        (&ny, "9999-12-31T18:00:00"),
        (&ny, "9999-12-31T20:00:00"),
    ] {
        assert_eq!(
            code(parse_zoned_bound_input(text, zone, false, "/s")),
            "time_invalid",
            "{text}"
        );
    }
    // Before 1883 New York's offset is not whole minutes.
    assert_eq!(
        code(parse_zoned_bound_input(
            "1800-01-01T00:00:00",
            &ny,
            false,
            "/s"
        )),
        "time_zone_offset_unsupported"
    );
}

#[test]
fn local_hints_name_the_offsets() {
    let ny = parse_zone("America/New_York", "/z", None).unwrap();
    assert!(ny
        .local_time_hint("2027-03-08T09:00:00")
        .unwrap()
        .contains("2027-03-08T09:00:00-05:00"));
    assert!(Zone::utc()
        .local_time_hint("2026-03-08T02:30:00")
        .unwrap()
        .contains("2026-03-08T02:30:00Z"));
    assert_eq!(ny.local_time_hint("2027-03-08T09:00:00Z"), None);
    assert_eq!(
        ny.map_local_time("2026-11-01T01:30:00"),
        Some(LocalTimeMapping::Repeated {
            first: -4 * 3600,
            second: -5 * 3600
        })
    );
    assert_eq!(
        ny.map_local_time("2026-03-08T02:30:00"),
        Some(LocalTimeMapping::Skipped)
    );
}

#[test]
fn three_spellings_of_one_bound_build_one_window() {
    // E2 holds: local without offset, with its offset, and UTC with
    // timesAreUtc build to the same bytes; each converted one is reported.
    let base = |start: &str| json!({"timeZone": "America/New_York", "start": start, "end": "2027-03-19T17:00:00-04:00"});
    let local = build(&base("2027-03-08T09:00:00")).unwrap();
    let offset = build(&base("2027-03-08T09:00:00-05:00")).unwrap();
    let utc_opts = WindowBuild {
        times_are_utc: true,
        ..opts(&[])
    };
    let utc = build_window(
        &base("2027-03-08T14:00:00Z"),
        secs("2027-03-01T00:00:00Z"),
        secs("2027-04-01T00:00:00Z"),
        &utc_opts,
    )
    .unwrap();
    assert_eq!(local.value, offset.value);
    assert_eq!(local.value, utc.value);
    assert_eq!(local.value["start"], "2027-03-08T14:00:00Z");
    assert_eq!(local.rewrites, offset.rewrites);
    let r = local
        .rewrites
        .iter()
        .find(|r| r.input_paths == ["/window/start"])
        .unwrap();
    assert_eq!(r.kind, "converted_to_utc");
    assert_eq!(r.utc.as_deref(), Some("2027-03-08T14:00:00Z"));
    assert_eq!(
        r.local.as_deref(),
        Some("Mon 2027-03-08 09:00:00 -05:00 (EST, America/New_York)")
    );
    // Pause bounds too.
    let mut w = base("2027-03-08T09:00:00-05:00");
    w["pauses"] = json!([{"start": "2027-03-10T12:00:00", "end": "2027-03-10T13:00:00-05:00"}]);
    let b = build(&w).unwrap();
    assert_eq!(b.value["pauses"][0]["start"], "2027-03-10T17:00:00Z");
    assert!(b
        .rewrites
        .iter()
        .any(|r| r.kind == "converted_to_utc" && r.input_paths == ["/window/pauses/0/start"]));
    // A repeated local bound is still refused at its path.
    w["pauses"] =
        json!([{"start": "2027-03-10T12:00:00-05:00", "end": "2027-03-10T13:00:00-05:00"}]);
    w["end"] = json!("2027-11-07T01:30:00");
    let e = build_window(
        &w,
        secs("2027-03-01T00:00:00Z"),
        secs("2027-12-01T00:00:00Z"),
        &opts(&[]),
    )
    .unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("time_invalid", "/window/end"));
    // Copied bounds stay grant times: a local time there is not read.
    let e = build_window(
        &base("2027-03-08T09:00:00"),
        secs("2027-03-01T00:00:00Z"),
        secs("2027-04-01T00:00:00Z"),
        &opts(&["start"]),
    )
    .unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("time_invalid", "/window/start"));
}

#[test]
fn zoned_bounds() {
    // A window or pause bound (3.3.12). effectiveFrom no longer follows this
    // rule (round 8 X10); see r9_8_time_members_in_the_zone.
    let ny = parse_zone("America/New_York", "/z", None).unwrap();
    let p = "/window/start";
    let ok = parse_zoned_bound_input("2027-07-01T09:00:00-04:00", &ny, false, p).unwrap();
    assert_eq!(format_grant_time(ok.seconds), "2027-07-01T13:00:00Z");
    let e = parse_zoned_bound_input("2027-07-01T09:00:00-05:00", &ny, false, p).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("time_offset_mismatch", p));
    assert_eq!(
        code(parse_zoned_bound_input(
            "2027-07-01T13:00:00Z",
            &ny,
            false,
            p
        )),
        "time_offset_mismatch"
    );
    assert!(parse_zoned_bound_input("2027-07-01T13:00:00Z", &ny, true, p).is_ok());
    assert_eq!(
        code(parse_zoned_bound_input(
            "2027-07-01T13:00:00+00:00",
            &ny,
            false,
            p
        )),
        "time_offset_mismatch"
    );
    // A zero offset is fine where the zone is at zero.
    let london = parse_zone("Europe/London", "/z", None).unwrap();
    assert!(parse_zoned_bound_input("2027-01-04T09:00:00Z", &london, false, p).is_ok());
    // Validator form.
    assert_eq!(
        parse_zoned_bound("2027-07-01T13:00:00Z", &ny, p).unwrap(),
        secs("2027-07-01T13:00:00Z")
    );
    assert_eq!(
        code(parse_zoned_bound("2027-07-01T09:00:00-04:00", &ny, p)),
        "not_canonical"
    );
    assert_eq!(
        code(parse_zoned_bound("2027-07-01T09:00:00-05:00", &ny, p)),
        "time_offset_mismatch"
    );
}

#[test]
fn r9_8_time_members_in_the_zone() {
    // Round 9 R9-8: validFrom, validUntil and effectiveFrom written with no
    // offset are read in the window's zone, one instant only; an explicit
    // offset takes no zone check.
    let ny = parse_zone("America/New_York", "/z", None).unwrap();
    let p = "/authorization/delegationMatrix/effectiveFrom";
    let t = parse_grant_time_in_zone("2027-07-01T09:00:00", &ny, false, p).unwrap();
    assert_eq!(format_grant_time(t.seconds), "2027-07-01T13:00:00Z");
    assert!(!t.canonical);
    assert_eq!(t.offset_seconds, -4 * 3600);
    // An explicit offset the zone does not have then, or Z, is no mismatch.
    for text in ["2027-07-01T09:00:00-05:00", "2027-07-01T13:00:00Z"] {
        assert!(
            parse_grant_time_in_zone(text, &ny, false, p).is_ok(),
            "{text}"
        );
    }
    // Repeated and skipped local times name both offsets, or the skip.
    let e = parse_grant_time_in_zone("2026-11-01T01:30:00", &ny, false, p).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("time_invalid", p));
    assert!(
        e.detail.contains("-04:00") && e.detail.contains("-05:00"),
        "{e}"
    );
    let e = parse_grant_time_in_zone("2026-03-08T02:30:00", &ny, false, p).unwrap_err();
    assert_eq!(e.code, "time_invalid");
    assert!(e.detail.contains("does not exist"), "{e}");
    // timesAreUtc: a local time only where the zone is at zero.
    assert_eq!(
        code(parse_grant_time_in_zone(
            "2027-07-01T09:00:00",
            &ny,
            true,
            p
        )),
        "time_invalid"
    );
    let london = parse_zone("Europe/London", "/z", None).unwrap();
    let t = parse_grant_time_in_zone("2027-01-04T09:00:00", &london, true, p).unwrap();
    assert_eq!(format_grant_time(t.seconds), "2027-01-04T09:00:00Z");
    // A fraction with no offset is not a local time: the grammar refuses it.
    assert!(!is_local_time_text("2027-07-01T09:00:00.5"));
    assert_eq!(
        code(parse_grant_time_in_zone(
            "2027-07-01T09:00:00.5",
            &ny,
            false,
            p
        )),
        "time_invalid"
    );
    // Validity: both bounds, then the order.
    let (f, u) = parse_validity_in_zone(
        "2027-03-22T18:00:00",
        "2027-03-23T18:00:00",
        &london,
        false,
        "/validFrom",
        "/validUntil",
    )
    .unwrap();
    assert_eq!(format_grant_time(f.seconds), "2027-03-22T18:00:00Z");
    assert_eq!(format_grant_time(u.seconds), "2027-03-23T18:00:00Z");
    let e = parse_validity_in_zone(
        "2027-03-23T18:00:00",
        "2027-03-22T18:00:00Z",
        &london,
        false,
        "/validFrom",
        "/validUntil",
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("validity_inverted", "/validUntil")
    );
    // Without a zone the same text is refused.
    assert_eq!(
        code(parse_validity_input(
            "2027-03-22T18:00:00",
            "2027-03-23T18:00:00Z",
            "/validFrom",
            "/validUntil"
        )),
        "time_invalid"
    );
}

#[test]
fn r9_8_window_zone_is_read_first() {
    // read_window_zone gives the refusals build_window gives first, in the
    // same order.
    for (w, code_, path) in [
        (json!([]), "wrong_type", "/window"),
        (
            json!({"timeZone": "UTC", "start": 1, "zone": "x"}),
            "unknown_member",
            "/window/zone",
        ),
        (
            json!({"start": "x"}),
            "missing_time_zone",
            "/window/timeZone",
        ),
        (
            json!({"timeZone": "Mars/Olympus_Mons", "start": 1}),
            "time_zone_unknown",
            "/window/timeZone",
        ),
    ] {
        let e = read_window_zone(&w, "/window").unwrap_err();
        assert_eq!((e.code, e.path.as_str()), (code_, path), "{w}");
        let b = build(&w).unwrap_err();
        assert_eq!((b.code, b.path.as_str()), (code_, path), "{w}");
    }
    let zi = read_window_zone(&json!({"timeZone": "us/eastern"}), "/window");
    assert!(zi.is_err());
    let zi = read_window_zone(&json!({"timeZone": "america/new_york"}), "/window").unwrap();
    assert_eq!(zi.zone.name(), "America/New_York");
    assert!(zi.renamed);
}

#[test]
fn schedule_holds_offset_changes_only() {
    let van = parse_zone("America/Vancouver", "/z", None).unwrap();
    // 2026-11-01: PDT becomes MST, both -07:00: no entry.
    let s = van
        .schedule(
            secs("2026-10-01T00:00:00Z"),
            secs("2027-06-01T00:00:00Z"),
            "/o",
        )
        .unwrap();
    assert_eq!(s.entries.len(), 1);
    assert_eq!(s.entries[0].offset, -7 * 3600);
    // UTC has none.
    assert!(Zone::utc().schedule(0, 1, "/o").unwrap().entries.is_empty());
    // The schedule's lookup takes the last entry at or before.
    let ny = parse_zone("America/New_York", "/z", None).unwrap();
    let s = ny
        .schedule(
            secs("2027-03-08T14:00:00Z"),
            secs("2027-03-19T21:00:00Z"),
            "/o",
        )
        .unwrap();
    assert_eq!(
        s.offset_at_ns(ns("2027-03-14T06:59:59.999999999Z")),
        -5 * 3600
    );
    assert_eq!(s.offset_at_ns(ns("2027-03-14T07:00:00Z")), -4 * 3600);
}

#[test]
fn recorded_schedule_shape() {
    let p = "/o";
    assert_eq!(code(parse_schedule(&json!("x"), p)), "wrong_type");
    assert_eq!(
        code(parse_schedule(&json!([]), p)),
        "missing_window_offsets"
    );
    assert_eq!(code(parse_schedule(&json!([1]), p)), "wrong_type");
    assert_eq!(
        code(parse_schedule(
            &json!([{"from": "2027-03-08T14:00:00Z"}]),
            p
        )),
        "not_canonical"
    );
    assert_eq!(
        code(parse_schedule(&json!([{"from": 1, "offset": "+00:00"}]), p)),
        "wrong_type"
    );
    let e = parse_schedule(
        &json!([{"from": "2027-03-08T14:00:00Z", "offset": "-05:00"}, {"from": "2027-03-08T14:00:00Z", "offset": "-04:00"}]),
        p,
    )
    .unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("not_canonical", "/o/1/from"));
}

// ---------------------------------------------------------------- window

#[test]
fn builder_writes_u1() {
    let mut w = ny_window();
    w["weekly"] =
        json!([{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00"}]);
    let b = build(&w).unwrap();
    assert_eq!(b.value["start"], "2027-03-08T14:00:00Z");
    assert_eq!(b.value["end"], "2027-03-19T21:00:00Z");
    assert_eq!(
        b.value["offsets"],
        json!([
            {"from": "2027-03-08T14:00:00Z", "offset": "-05:00"},
            {"from": "2027-03-14T07:00:00Z", "offset": "-04:00"}
        ])
    );
    assert_eq!(b.value["weekly"].as_array().unwrap().len(), 5);
    assert_eq!(b.builder_filled, vec![format!("{GB}/offsets")]);
    let kinds: Vec<&str> = b.rewrites.iter().map(|r| r.kind).collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == "converted_to_utc").count(),
        2
    );
    assert!(kinds.contains(&"merged"));
    assert_eq!(
        b.local_times[1].local,
        "Mon 2027-03-08 09:00:00 -05:00 (EST, America/New_York)"
    );
}

#[test]
fn window_needs_a_zone_and_bounds() {
    assert_eq!(
        code(build(
            &json!({"start": "2027-03-08T14:00:00Z", "end": "2027-03-09T14:00:00Z"})
        )),
        "missing_time_zone"
    );
    let e = build(
        &json!({"timeZone": "UTC", "start": "2027-03-08T14:00:00Z", "end": "2027-03-08T14:00:00Z"}),
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("window_inverted", "/window/end")
    );
    let mut w = ny_window();
    w["note"] = json!("x");
    let e = build(&w).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("unknown_member", "/window/note")
    );
    let mut w = ny_window();
    w["timeZone"] = json!(5);
    assert_eq!(code(build(&w)), "wrong_type");
    let mut w = ny_window();
    w["start"] = Value::Null;
    assert_eq!(code(build(&w)), "wrong_type");
}

#[test]
fn integers_are_literals_in_range() {
    for (v, want) in [
        ("0", "wrong_type"),
        ("-0", "wrong_type"),
        ("20.0", "wrong_type"),
        ("2e1", "wrong_type"),
        ("true", "wrong_type"),
        ("\"20\"", "wrong_type"),
        ("9007199254740992", "wrong_type"),
    ] {
        let mut w = ny_window();
        w["maxRunMinutes"] = serde_json::from_str(v).unwrap();
        assert_eq!(code(build(&w)), want, "maxRunMinutes {v}");
    }
    let mut w = ny_window();
    w["maxRunMinutes"] = json!(9_007_199_254_740_991_i64);
    assert!(build(&w).is_ok());
    for (v, want) in [
        ("0", "clock_skew_invalid"),
        ("121", "clock_skew_invalid"),
        ("-1", "clock_skew_invalid"),
        ("1.5", "wrong_type"),
        ("-0", "wrong_type"),
    ] {
        let mut w = ny_window();
        w["minClockSkewSeconds"] = serde_json::from_str(v).unwrap();
        assert_eq!(code(build(&w)), want, "minClockSkewSeconds {v}");
    }
    assert_eq!(parse_clock_skew(None, "/s").unwrap(), 0);
    assert_eq!(parse_clock_skew(Some(&json!(0)), "/s").unwrap(), 0);
    assert_eq!(parse_clock_skew(Some(&json!(120)), "/s").unwrap(), 120);
    assert_eq!(
        code(parse_clock_skew(Some(&json!(-1)), "/s")),
        "clock_skew_invalid"
    );
    assert_eq!(
        code(parse_clock_skew(Some(&json!(1.0)), "/s")),
        "wrong_type"
    );
}

#[test]
fn pauses_merge_and_refuse() {
    let mut w =
        json!({"timeZone": "UTC", "start": "2027-03-08T00:00:00Z", "end": "2027-03-09T00:00:00Z"});
    w["pauses"] = json!([
        {"start": "2027-03-08T03:00:00Z", "end": "2027-03-08T04:00:00Z"},
        {"start": "2027-03-08T01:00:00Z", "end": "2027-03-08T02:00:00Z"},
        {"start": "2027-03-08T02:00:00Z", "end": "2027-03-08T02:30:00Z"},
    ]);
    let b = build(&w).unwrap();
    assert_eq!(
        b.rules.pauses,
        vec![
            Pause {
                start: secs("2027-03-08T01:00:00Z"),
                end: secs("2027-03-08T02:30:00Z")
            },
            Pause {
                start: secs("2027-03-08T03:00:00Z"),
                end: secs("2027-03-08T04:00:00Z")
            },
        ]
    );
    let merged = b.rewrites.iter().find(|r| r.kind == "merged").unwrap();
    assert_eq!(
        merged.input_paths,
        vec!["/window/pauses/1", "/window/pauses/2"]
    );
    assert_eq!(merged.grant_paths, vec![format!("{GB}/pauses/0")]);
    // Round 8 X13: the cap counts merged pauses. 1025 identical pauses
    // merge into one and build.
    w["pauses"] = Value::Array(vec![
        json!({"start": "2027-03-08T01:00:00Z", "end": "2027-03-08T02:00:00Z"});
        1025
    ]);
    let b = build(&w).unwrap();
    assert_eq!(b.rules.pauses.len(), 1);
    let merged = b.rewrites.iter().find(|r| r.kind == "merged").unwrap();
    assert_eq!(merged.input_paths.len(), 1025);
    assert_eq!(merged.grant_paths, vec![format!("{GB}/pauses/0")]);
    // 1025 pauses that stay apart are too many, in the builder and the
    // validator alike.
    let apart = |n: i64| -> Value {
        let base = secs("2027-03-08T00:00:00Z");
        Value::Array(
            (0..n)
                .map(|k| {
                    json!({
                        "start": format_grant_time(base + 120 * k),
                        "end": format_grant_time(base + 120 * k + 60),
                    })
                })
                .collect(),
        )
    };
    let mut long =
        json!({"timeZone": "UTC", "start": "2027-03-08T00:00:00Z", "end": "2027-03-10T00:00:00Z"});
    long["pauses"] = apart(1025);
    let e = build(&long).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("list_too_long", "/window/pauses")
    );
    long["pauses"] = apart(1024);
    let built = build(&long).unwrap().value;
    assert_eq!(built["pauses"].as_array().unwrap().len(), 1024);
    let (vf, vu) = (secs("2027-03-01T00:00:00Z"), secs("2027-04-01T00:00:00Z"));
    assert!(validate_window(&built, vf, vu, None, "/w").is_ok());
    long["pauses"] = apart(1025);
    let e = validate_window(&long, vf, vu, None, "/w").unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("list_too_long", "/w/pauses"));
    // A pause entry that is not an object.
    w["pauses"] = json!(["2027-03-08T01:00:00Z"]);
    assert_eq!(code(build(&w)), "wrong_type");
    // Round 9 R9-4: an absent start or end is missing_member.
    w["pauses"] = json!([{"start": "2027-03-08T01:00:00Z"}]);
    let e = build(&w).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("missing_member", "/window/pauses/0/end")
    );
}

#[test]
fn z8_copied_members_skip_the_offset_rules() {
    // A sub-grant copies the parent's Z bounds; the child's zone is not at
    // zero, and the request did not say timesAreUtc.
    let w = json!({
        "timeZone": "America/New_York",
        "start": "2027-03-10T14:00:00Z",
        "end": "2027-03-19T21:00:00Z",
        "pauses": [
            {"start": "2027-03-09T14:00:00Z", "end": "2027-03-10T15:00:00Z"},
            {"start": "2027-03-19T20:00:00Z", "end": "2027-03-19T22:00:00Z"},
        ],
    });
    let copied = ["timeZone", "start", "end", "pauses"];
    let b = build_window(
        &w,
        secs("2027-03-01T00:00:00Z"),
        secs("2027-04-01T00:00:00Z"),
        &opts(&copied),
    )
    .unwrap();
    assert_eq!(
        b.value["pauses"],
        json!([
            {"start": "2027-03-10T14:00:00Z", "end": "2027-03-10T15:00:00Z"},
            {"start": "2027-03-19T20:00:00Z", "end": "2027-03-19T21:00:00Z"},
        ])
    );
    assert!(b.rewrites.is_empty());
    // Without the copy, the same Z bounds are refused.
    assert_eq!(code(build(&w)), "time_offset_mismatch");
    // A copied pause that is inverted is still refused.
    let mut bad = w.clone();
    bad["pauses"] = json!([{"start": "2027-03-12T15:00:00Z", "end": "2027-03-12T14:00:00Z"}]);
    assert_eq!(
        code(build_window(
            &bad,
            secs("2027-03-01T00:00:00Z"),
            secs("2027-04-01T00:00:00Z"),
            &opts(&copied)
        )),
        "pause_inverted"
    );
}

#[test]
fn validator_refuses_what_a_builder_would_rewrite() {
    let vf = secs("2027-03-01T00:00:00Z");
    let vu = secs("2027-04-01T00:00:00Z");
    let mut w = ny_window();
    w["weekly"] = json!([{"from": "mon 09:00", "until": "mon 17:00"}]);
    let built = build(&w).unwrap().value;
    assert!(validate_window(&built, vf, vu, Some("2026f"), "/w").is_ok());
    let mut bad = built.clone();
    bad["weekly"] = json!([{"days": ["mon"], "start": "09:00", "end": "17:00"}]);
    assert_eq!(
        code(validate_window(&bad, vf, vu, None, "/w")),
        "not_canonical"
    );
    let mut bad = built.clone();
    bad["timeZone"] = json!("Etc/UTC");
    assert_eq!(
        code(validate_window(&bad, vf, vu, None, "/w")),
        "not_canonical"
    );
    let mut bad = built.clone();
    bad.as_object_mut().unwrap().remove("offsets");
    assert_eq!(
        code(validate_window(&bad, vf, vu, None, "/w")),
        "missing_window_offsets"
    );
    // A schedule that differs, with no release recorded.
    let mut bad = built;
    bad["offsets"] = json!([{"from": "2027-03-08T14:00:00Z", "offset": "-05:00"}]);
    assert_eq!(
        code(validate_window(&bad, vf, vu, None, "/w")),
        "time_zone_rules_changed"
    );
}

// --------------------------------------------------------------- weekly

#[test]
fn weekly_minutes_and_runs() {
    let w = parse_weekly_input(&json!([{"from": "sun 22:00", "until": "mon 06:00"}]), "/w")
        .unwrap()
        .weekly
        .unwrap();
    assert_eq!(w.arcs(), &[(0, 360), (10080 - 120, 10080)]);
    assert_eq!(w.minutes(), 480);
    assert!(w.contains_minute(0));
    assert!(w.contains_minute(10079));
    assert!(!w.contains_minute(360));
    // A run across Monday 00:00 is one run.
    assert!(w.contains_run(10080 - 60, 120));
    assert!(!w.contains_run(10080 - 60, 421));
    assert!(!w.contains_run(0, 10080));
    assert!(w.contains_run(5, 0));
    let whole =
        parse_weekly_input(&json!([{"from": "mon 00:00", "until": "sun 24:00"}]), "/w").unwrap();
    assert!(whole.weekly.is_none() && whole.changed);
    // Subsets (narrowing).
    let a = parse_weekly(&json!([{"from": "mon 09:00", "until": "mon 17:00"}]), "/w").unwrap();
    let b = parse_weekly(&json!([{"from": "mon 08:00", "until": "mon 18:00"}]), "/w").unwrap();
    assert!(a.is_subset_of(Some(&b)));
    assert!(!b.is_subset_of(Some(&a)));
    assert!(a.is_subset_of(None));
}

#[test]
fn z7_arcs_and_shorthand_mix_in_one_list() {
    // Round 5 Z7, as the record has it: each item is an arc or a shorthand
    // object, and the builder takes the union of all of them.
    let read = parse_weekly_input(
        &json!([
            {"days": ["mon"], "start": "09:00", "end": "17:00"},
            {"from": "mon 16:00", "until": "mon 18:00"},
            {"days": ["sun"], "start": "23:00", "end": "01:00"},
        ]),
        "/window/weekly",
    )
    .unwrap();
    assert!(read.changed);
    assert_eq!(
        read.weekly.unwrap().to_json(),
        json!([
            {"from": "mon 00:00", "until": "mon 01:00"},
            {"from": "mon 09:00", "until": "mon 18:00"},
            {"from": "sun 23:00", "until": "sun 24:00"},
        ])
    );
    // The value is always a list.
    let e = parse_weekly_input(
        &json!({"days": ["mon"], "start": "09:00", "end": "17:00"}),
        "/window/weekly",
    )
    .unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("wrong_type", "/window/weekly"));
    // An item with both forms' members is a shorthand with a stray member.
    let e = parse_weekly_input(
        &json!([{"days": ["mon"], "start": "09:00", "end": "17:00", "until": "mon 18:00"}]),
        "/window/weekly",
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("unknown_member", "/window/weekly/0/until")
    );
    // A grant never holds shorthand.
    assert_eq!(
        code(parse_weekly(
            &json!([{"days": ["mon"], "start": "09:00", "end": "17:00"}]),
            "/w"
        )),
        "not_canonical"
    );
}

#[test]
fn weekly_worst_case_is_fast() {
    // 1024 arcs that each wrap the week.
    let list: Vec<Value> = (0..1024)
        .map(|i| json!({"from": format!("sun {:02}:{:02}", 1 + i / 60 % 22, i % 60), "until": "sat 23:00"}))
        .collect();
    let started = std::time::Instant::now();
    let r = parse_weekly_input(&Value::Array(list), "/w").unwrap();
    assert!(r.weekly.is_some());
    assert!(started.elapsed().as_secs() < 5);
    // Round 8 X13: a raw list is bounded only by the 1 MiB text limit, and
    // each long arc is marked a word at a time. About a megabyte of arcs that
    // each cover all but one minute of the week, and a shorthand whose days
    // fill a megabyte.
    let arc = json!({"from": "mon 00:01", "until": "sun 24:00"});
    let n = (1 << 20) / crate::jcs::canonicalize_to_string(&arc).len();
    let started = std::time::Instant::now();
    let r = parse_weekly_input(&Value::Array(vec![arc; n]), "/w").unwrap();
    assert_eq!(r.weekly.unwrap().minutes(), MINUTES_PER_WEEK - 1);
    let days = Value::Array(vec![json!("sun"); (1 << 20) / 6]);
    let r = parse_weekly_input(
        &json!([{"days": days, "start": "00:01", "end": "00:00"}]),
        "/w",
    )
    .unwrap();
    assert_eq!(r.weekly.unwrap().minutes(), 1439);
    assert!(started.elapsed().as_secs() < 10);
}

#[test]
fn x13_weekly_cap_counts_canonical_arcs() {
    // 147 shorthand items give 1029 arcs that never touch: refused, in the
    // builder and in the validator.
    let e = parse_weekly_input(&shorthand_1029_arcs(), "/window/weekly").unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("list_too_long", "/window/weekly")
    );
    assert!(e.detail.contains("1029"), "{}", e.detail);
    // The same 1029 arcs written canonically, sorted by minute of the week.
    let arcs: Vec<Value> = (0..7u32)
        .flat_map(|d| (0..147u32).map(move |k| d * 1440 + 2 * k))
        .map(|m| json!({"from": super::weekly::format_minute(m), "until": super::weekly::format_minute(m + 1)}))
        .collect();
    let e = parse_weekly(&Value::Array(arcs.clone()), "/w").unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("list_too_long", "/w"));
    // 1024 such arcs are the most a grant holds.
    let read = parse_weekly(&Value::Array(arcs[..1024].to_vec()), "/w").unwrap();
    assert_eq!(read.arcs().len(), 1024);
    // 1025 identical items, and 1025 days, merge and build.
    let same = Value::Array(vec![
        json!({"from": "mon 09:00", "until": "mon 17:00"});
        1025
    ]);
    let read = parse_weekly_input(&same, "/w").unwrap();
    assert!(read.changed);
    assert_eq!(read.weekly.unwrap().arcs(), &[(540, 1020)]);
    let days = Value::Array(vec![json!("tue"); 1025]);
    let read = parse_weekly_input(
        &json!([{"days": days, "start": "09:00", "end": "17:00"}]),
        "/w",
    )
    .unwrap();
    assert_eq!(read.weekly.unwrap().arcs(), &[(1440 + 540, 1440 + 1020)]);
}

#[test]
fn x12_offsets_in_a_request_are_dropped_unread() {
    let plain = build(&ny_window()).unwrap();
    for offsets in [
        json!([]),
        json!([{"from": "2027-03-08T14:00:00Z", "offset": "-05:00"}]),
        json!("anything"),
        json!({"nested": [[[1]]]}),
        Value::Null,
    ] {
        let mut w = ny_window();
        w["offsets"] = offsets.clone();
        let b = build(&w).unwrap_or_else(|e| panic!("{offsets}: {e}"));
        assert_eq!(b.value, plain.value, "{offsets}");
        assert_eq!(b.builder_filled, vec![format!("{GB}/offsets")]);
        let dropped: Vec<&Rewrite> = b
            .rewrites
            .iter()
            .filter(|r| r.kind == "dropped_redundant")
            .collect();
        assert_eq!(dropped.len(), 1, "{offsets}");
        assert_eq!(dropped[0].input_paths, vec!["/window/offsets"]);
        assert!(dropped[0].grant_paths.is_empty());
        assert_eq!(b.rewrites.len(), plain.rewrites.len() + 1);
    }
    // In UTC too: the builder writes no schedule there.
    let w = json!({"timeZone": "UTC", "start": "2027-03-08T00:00:00Z", "end": "2027-03-09T00:00:00Z", "offsets": []});
    let b = build(&w).unwrap();
    assert!(b.value.get("offsets").is_none());
    assert!(b.builder_filled.is_empty());
    assert_eq!(b.rewrites.len(), 1);
    // The validator still refuses a UTC window with a schedule.
    let (vf, vu) = (secs("2027-03-01T00:00:00Z"), secs("2027-04-01T00:00:00Z"));
    assert_eq!(
        code(validate_window(&w, vf, vu, None, "/w")),
        "not_canonical"
    );
}

// ------------------------------------------------------------ decisions

fn utc_grant(window: Value) -> GrantTimes {
    let vf = secs("2027-03-01T00:00:00Z");
    let vu = secs("2027-04-01T00:00:00Z");
    let b = build_window(&window, vf, vu, &opts(&[])).unwrap();
    GrantTimes {
        valid_from: vf,
        valid_until: vu,
        window: b.rules,
    }
}

#[test]
fn valid_at_time_is_half_open_with_no_skew() {
    let vf = secs("2027-03-01T00:00:00Z");
    let vu = secs("2027-04-01T00:00:00Z");
    assert!(valid_at_time(i128::from(vf) * NS, vf, vu));
    assert!(!valid_at_time(i128::from(vf) * NS - 1, vf, vu));
    assert!(valid_at_time(i128::from(vu) * NS - 1, vf, vu));
    assert!(!valid_at_time(i128::from(vu) * NS, vf, vu));
}

#[test]
fn skew_is_inward_and_bounded() {
    let g = utc_grant(
        json!({"timeZone": "UTC", "start": "2027-03-08T00:00:00Z", "end": "2027-03-09T00:00:00Z"}),
    );
    let t = ns("2027-03-08T00:00:10Z");
    assert_eq!(check_time(&g, t, 10, None).reason, None);
    assert_eq!(check_time(&g, t, 11, None).reason, Some("outside_window"));
    assert_eq!(check_time(&g, t, 121, None).reason, Some("time_invalid"));
    assert_eq!(check_time(&g, t, -1, None).reason, Some("time_invalid"));
    assert_eq!(
        check_time(&g, i128::MAX, 0, None).reason,
        Some("time_invalid")
    );
    assert_eq!(
        check_time(&g, i128::MIN, 5, None).reason,
        Some("time_invalid")
    );
    assert_eq!(effective_skew_seconds(5, [Some(30), None, Some(10)]), 30);
    assert_eq!(effective_skew_seconds(60, [Some(30)]), 60);
}

#[test]
fn y4_run_start_bounds_are_each_grants_own() {
    let g = utc_grant(
        json!({"timeZone": "UTC", "start": "2027-03-08T14:00:00Z", "end": "2027-03-09T00:00:00Z"}),
    );
    let t = ns("2027-03-08T15:00:00Z");
    assert_eq!(
        check_time(&g, t, 0, Some(ns("2027-03-08T13:59:59.999999999Z"))).reason,
        Some("run_start_invalid")
    );
    assert_eq!(
        check_time(&g, t, 0, Some(ns("2027-03-08T14:00:00Z"))).reason,
        None
    );
    assert_eq!(
        check_time(&g, t, 0, Some(t + 1)).reason,
        Some("run_start_invalid")
    );
    assert_eq!(
        check_time(&g, t, 0, Some(i128::MIN)).reason,
        Some("run_start_invalid")
    );
}

#[test]
fn y5_weekly_closure_ends_a_run_and_needs_a_run_start() {
    let g = utc_grant(json!({
        "timeZone": "UTC",
        "start": "2027-03-08T00:00:00Z",
        "end": "2027-03-20T00:00:00Z",
        "weekly": [{"days": ["mon", "tue"], "start": "09:00", "end": "17:00"}],
    }));
    let t = ns("2027-03-09T10:00:00Z");
    let v = check_time(&g, t, 0, None);
    assert_eq!(
        v,
        TimeVerdict {
            reason: None,
            needs_run_start: true
        }
    );
    assert_eq!(
        check_time(&g, t, 0, Some(ns("2027-03-08T16:00:00Z"))).reason,
        Some("run_spans_pause")
    );
    assert_eq!(
        check_time(&g, t, 0, Some(ns("2027-03-09T09:00:00Z"))).reason,
        None
    );
    // The run's own start outside the hours (but inside the window) is a closure.
    assert_eq!(
        check_time(&g, t, 0, Some(ns("2027-03-09T08:59:59Z"))).reason,
        Some("run_spans_pause")
    );
}

#[test]
fn reasons_come_in_list_order() {
    // Z10: an instant both in a pause and, with skew, past the window's end
    // is outside_window, the earlier reason.
    let g = utc_grant(json!({
        "timeZone": "UTC",
        "start": "2027-03-08T00:00:00Z",
        "end": "2027-03-09T00:00:00Z",
        "pauses": [{"start": "2027-03-08T23:00:00Z", "end": "2027-03-09T00:00:00Z"}],
        "weekly": [{"from": "mon 00:00", "until": "mon 23:30"}],
    }));
    let t = ns("2027-03-08T23:59:30Z");
    assert_eq!(check_time(&g, t, 60, None).reason, Some("outside_window"));
    assert_eq!(
        check_time(&g, t, 0, None).reason,
        Some("outside_weekly_hours")
    );
    assert_eq!(
        check_time(&g, ns("2027-03-08T23:10:00Z"), 0, None).reason,
        Some("in_pause")
    );
    let g2 = utc_grant(json!({
        "timeZone": "UTC",
        "start": "2027-03-08T00:00:00Z",
        "end": "2027-03-09T00:00:00Z",
        "pauses": [{"start": "2027-03-08T12:00:00Z", "end": "2027-03-08T13:00:00Z"}],
        "maxRunMinutes": 1,
    }));
    let t = ns("2027-03-08T13:00:30Z");
    assert_eq!(
        check_time(&g2, t, 0, Some(ns("2027-03-08T11:00:00Z"))).reason,
        Some("run_spans_pause")
    );
    assert_eq!(
        check_time(&g2, t, 0, Some(ns("2027-03-08T13:00:00Z"))).reason,
        None
    );
    // With 30 s of skew the scan starts at 13:00:00, the pause's excluded end,
    // and the run reaches a full minute.
    assert_eq!(
        check_time(&g2, t, 30, Some(ns("2027-03-08T13:00:00Z"))).reason,
        Some("run_too_long")
    );
    assert_eq!(
        check_time(&g2, t, 31, Some(ns("2027-03-08T13:00:00Z"))).reason,
        Some("in_pause")
    );
}

#[test]
fn errors_display_code_path_and_detail() {
    let e = parse_grant_time("x", "/validFrom").unwrap_err();
    let text = e.to_string();
    assert!(
        text.contains("time_invalid") && text.contains("/validFrom"),
        "{text}"
    );
}

#[test]
fn e7_window_without_zone_refused() {
    // E7: "A window with no time zone is refused", by the builder and the
    // validator alike, whatever else the window holds.
    let w = json!({"start": "2027-03-08T14:00:00Z", "end": "2027-03-19T21:00:00Z"});
    let e = build(&w).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("missing_time_zone", "/window/timeZone")
    );
    let vf = secs("2027-03-01T00:00:00Z");
    let vu = secs("2027-04-01T00:00:00Z");
    let e = validate_window(&w, vf, vu, None, "/w").unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("missing_time_zone", "/w/timeZone")
    );
    for zone in [json!(""), Value::Null] {
        let mut w2 = w.clone();
        w2["timeZone"] = zone;
        assert!(build(&w2).is_err());
        assert!(validate_window(&w2, vf, vu, None, "/w").is_err());
    }
}

// ------------------------------------------------------------- openings

/// A grant from a request window with UTC bounds (`timesAreUtc`), valid from
/// 2027-01-01 to 2028-01-01.
fn grant_utc_bounds(window: Value) -> GrantTimes {
    let vf = secs("2027-01-01T00:00:00Z");
    let vu = secs("2028-01-01T00:00:00Z");
    let o = WindowBuild {
        times_are_utc: true,
        ..opts(&[])
    };
    let b = build_window(&window, vf, vu, &o).unwrap();
    GrantTimes {
        valid_from: vf,
        valid_until: vu,
        window: b.rules,
    }
}

fn open_at(g: &GrantTimes, t: &str, run: Option<&str>) -> Option<(String, String)> {
    opening(g, ns(t), run.map(ns), 0)
        .map(|o| (format_target_time(o.from), format_target_time(o.until)))
}

fn span(from: &str, until: &str) -> Option<(String, String)> {
    Some((from.to_string(), until.to_string()))
}

/// Every answer of `opening` agrees with the time step: `None` exactly when
/// the step refuses `t` with no skew and no run, and otherwise the step
/// allows both ends of the span and refuses the instant on either side.
fn agrees_with_check_time(g: &GrantTimes, t: i128) {
    let allowed = |x: i128| check_time(g, x, 0, None).reason.is_none();
    match opening(g, t, None, 0) {
        None => assert!(!allowed(t), "t={t}"),
        Some(o) => {
            assert!(o.from <= t && t < o.until, "t={t} {o:?}");
            assert!(allowed(o.from) && allowed(o.until - 1), "t={t} {o:?}");
            assert!(!allowed(o.from - 1) && !allowed(o.until), "t={t} {o:?}");
            // The same span from any instant inside it.
            assert_eq!(opening(g, o.from, None, 0), Some(o));
            assert_eq!(opening(g, o.until - 1, None, 0), Some(o));
        }
    }
}

#[test]
fn x5_london_fall_back_gives_two_openings() {
    // Round 8 X5, canon M1: Sun 01:30 to 02:00 in London on 2027-10-31, when
    // 01:00 to 02:00 happens twice. Read through the schedule, 01:00Z to
    // 01:30Z is local 01:00 to 01:29 GMT, outside the arc.
    let g = grant_utc_bounds(json!({
        "timeZone": "Europe/London",
        "start": "2027-10-20T00:00:00Z",
        "end": "2027-11-10T00:00:00Z",
        "weekly": [{"from": "sun 01:30", "until": "sun 02:00"}],
    }));
    let first = span("2027-10-31T00:30:00Z", "2027-10-31T01:00:00Z");
    let second = span("2027-10-31T01:30:00Z", "2027-10-31T02:00:00Z");
    assert_eq!(open_at(&g, "2027-10-31T00:45:00Z", None), first);
    assert_eq!(open_at(&g, "2027-10-31T00:30:00Z", None), first);
    assert_eq!(open_at(&g, "2027-10-31T00:59:59.999999999Z", None), first);
    assert_eq!(open_at(&g, "2027-10-31T01:00:00Z", None), None);
    assert_eq!(open_at(&g, "2027-10-31T01:15:00Z", None), None);
    assert_eq!(open_at(&g, "2027-10-31T01:45:00Z", None), second);
    assert_eq!(open_at(&g, "2027-10-31T01:30:00Z", None), second);
    assert_eq!(open_at(&g, "2027-10-31T02:00:00Z", None), None);
    // A week earlier, in summer time: one opening.
    assert_eq!(
        open_at(&g, "2027-10-24T00:45:00Z", None),
        span("2027-10-24T00:30:00Z", "2027-10-24T01:00:00Z")
    );
    for t in [
        "2027-10-31T00:29:59Z",
        "2027-10-31T00:45:00Z",
        "2027-10-31T01:15:00Z",
        "2027-10-31T01:45:00Z",
    ] {
        agrees_with_check_time(&g, ns(t));
    }
}

#[test]
fn x5_an_opening_runs_on_across_an_offset_change() {
    // The hour London repeats lies wholly inside Sun 01:00 to 02:00, so the
    // two readings make one opening, 00:00Z to 02:00Z.
    let fall = grant_utc_bounds(json!({
        "timeZone": "Europe/London",
        "start": "2027-10-20T00:00:00Z",
        "end": "2027-11-10T00:00:00Z",
        "weekly": [{"from": "sun 01:00", "until": "sun 02:00"}],
    }));
    let whole = span("2027-10-31T00:00:00Z", "2027-10-31T02:00:00Z");
    assert_eq!(open_at(&fall, "2027-10-31T00:10:00Z", None), whole);
    assert_eq!(open_at(&fall, "2027-10-31T01:50:00Z", None), whole);
    // Spring forward on 2027-03-28: local 00:00 to 01:00 GMT, then 02:00 to
    // 03:00 BST, with nothing between, is one opening across the change.
    let spring = grant_utc_bounds(json!({
        "timeZone": "Europe/London",
        "start": "2027-03-20T00:00:00Z",
        "end": "2027-04-10T00:00:00Z",
        "weekly": [
            {"from": "sun 00:00", "until": "sun 01:00"},
            {"from": "sun 02:00", "until": "sun 03:00"},
        ],
    }));
    let whole = span("2027-03-28T00:00:00Z", "2027-03-28T02:00:00Z");
    assert_eq!(open_at(&spring, "2027-03-28T00:30:00Z", None), whole);
    assert_eq!(open_at(&spring, "2027-03-28T01:30:00Z", None), whole);
    for t in ["2027-03-28T00:30:00Z", "2027-03-28T01:30:00Z"] {
        agrees_with_check_time(&spring, ns(t));
    }
    agrees_with_check_time(&fall, ns("2027-10-31T00:10:00Z"));
}

#[test]
fn x5_the_monday_split_is_no_edge() {
    // Sun 22:00 to Mon 02:00 is stored as two arcs split at Monday 00:00;
    // the opening is one span. 2027-03-14 is a Sunday.
    let g = grant_utc_bounds(json!({
        "timeZone": "UTC",
        "start": "2027-03-01T00:00:00Z",
        "end": "2027-04-01T00:00:00Z",
        "weekly": [{"from": "sun 22:00", "until": "mon 02:00"}],
        "maxRunMinutes": 90,
    }));
    assert_eq!(g.window.weekly.as_ref().unwrap().arcs().len(), 2);
    let whole = span("2027-03-14T22:00:00Z", "2027-03-15T02:00:00Z");
    assert_eq!(open_at(&g, "2027-03-14T23:00:00Z", None), whole);
    assert_eq!(open_at(&g, "2027-03-15T00:00:00Z", None), whole);
    assert_eq!(open_at(&g, "2027-03-15T01:00:00Z", None), whole);
    // A run from Sunday 22:00 ends at 23:30 (maxRunMinutes 90); Monday
    // 00:00 is no new opening, so a run started there is no standing run.
    assert_eq!(
        open_at(&g, "2027-03-14T23:00:00Z", Some("2027-03-14T22:00:00Z")),
        span("2027-03-14T22:00:00Z", "2027-03-14T23:30:00Z")
    );
    // At or past the run's limit nothing is open for that run.
    assert_eq!(
        open_at(&g, "2027-03-14T23:30:00Z", Some("2027-03-14T22:00:00Z")),
        None
    );
    // A fraction in the run start is the only way one reaches an edge.
    assert_eq!(
        open_at(&g, "2027-03-14T23:00:00Z", Some("2027-03-14T22:00:00.25Z")),
        span("2027-03-14T22:00:00Z", "2027-03-14T23:30:00.25Z")
    );
    // A grant with no maxRunMinutes ignores the run start.
    let no_limit = grant_utc_bounds(json!({
        "timeZone": "UTC",
        "start": "2027-03-01T00:00:00Z",
        "end": "2027-04-01T00:00:00Z",
        "weekly": [{"from": "sun 22:00", "until": "mon 02:00"}],
    }));
    assert_eq!(
        open_at(
            &no_limit,
            "2027-03-14T23:00:00Z",
            Some("2027-03-14T22:00:00Z")
        ),
        whole
    );
    for t in [
        "2027-03-14T21:59:59Z",
        "2027-03-14T23:00:00Z",
        "2027-03-15T02:00:00Z",
    ] {
        agrees_with_check_time(&g, ns(t));
    }
}

#[test]
fn x5_pauses_and_window_bounds_are_edges() {
    let g = grant_utc_bounds(json!({
        "timeZone": "UTC",
        "start": "2027-03-08T12:00:00Z",
        "end": "2027-03-10T00:00:00Z",
        "pauses": [
            {"start": "2027-03-08T14:00:00Z", "end": "2027-03-08T15:00:00Z"},
            {"start": "2027-03-09T09:00:00Z", "end": "2027-03-09T10:00:00Z"},
        ],
    }));
    // A window that starts mid-day: its start is the first edge.
    assert_eq!(
        open_at(&g, "2027-03-08T13:00:00Z", None),
        span("2027-03-08T12:00:00Z", "2027-03-08T14:00:00Z")
    );
    // A pause's end is the next opening's from.
    assert_eq!(
        open_at(&g, "2027-03-08T15:00:00Z", None),
        span("2027-03-08T15:00:00Z", "2027-03-09T09:00:00Z")
    );
    assert_eq!(open_at(&g, "2027-03-08T14:30:00Z", None), None);
    assert_eq!(
        open_at(&g, "2027-03-09T23:59:59Z", None),
        span("2027-03-09T10:00:00Z", "2027-03-10T00:00:00Z")
    );
    assert_eq!(open_at(&g, "2027-03-10T00:00:00Z", None), None);
    assert_eq!(open_at(&g, "2027-03-08T11:59:59Z", None), None);
    // A window that starts inside an arc: the window's start is from.
    let mid = grant_utc_bounds(json!({
        "timeZone": "UTC",
        "start": "2027-03-15T12:00:00Z",
        "end": "2027-03-20T00:00:00Z",
        "weekly": [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00"}],
    }));
    assert_eq!(
        open_at(&mid, "2027-03-15T13:00:00Z", None),
        span("2027-03-15T12:00:00Z", "2027-03-15T17:00:00Z")
    );
    assert_eq!(
        open_at(&mid, "2027-03-16T13:00:00Z", None),
        span("2027-03-16T09:00:00Z", "2027-03-16T17:00:00Z")
    );
    for t in [
        "2027-03-08T13:00:00Z",
        "2027-03-08T15:00:00Z",
        "2027-03-09T23:59:59Z",
    ] {
        agrees_with_check_time(&g, ns(t));
    }
    // Instants the grammar cannot hold are never open.
    assert_eq!(opening(&g, i128::MAX, None, 0), None);
    assert_eq!(opening(&g, i128::MIN, None, 0), None);
    assert_eq!(
        opening(&g, ns("2027-03-08T13:00:00Z"), Some(i128::MAX), 0).map(|o| o.until),
        Some(ns("2027-03-08T14:00:00Z"))
    );
}

#[test]
fn target_times_format_back() {
    for (text, want) in [
        ("2027-10-31T01:00:00Z", "2027-10-31T01:00:00Z"),
        ("2027-10-31T01:00:00.5Z", "2027-10-31T01:00:00.5Z"),
        (
            "2027-10-31T01:00:00.000000001Z",
            "2027-10-31T01:00:00.000000001Z",
        ),
        ("2027-10-31T01:00:00.120Z", "2027-10-31T01:00:00.12Z"),
        ("2027-10-31T02:00:00.000+01:00", "2027-10-31T01:00:00Z"),
        (
            "1969-12-31T23:59:59.999999999Z",
            "1969-12-31T23:59:59.999999999Z",
        ),
        ("0001-01-01T00:00:00Z", "0001-01-01T00:00:00Z"),
        (
            "9999-12-31T23:59:59.999999999Z",
            "9999-12-31T23:59:59.999999999Z",
        ),
    ] {
        let t = ns(text);
        assert_eq!(format_target_time(t), want, "{text}");
        assert_eq!(ns(want), t, "{text}");
    }
}
