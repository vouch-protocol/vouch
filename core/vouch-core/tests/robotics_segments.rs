//! Segmented verification of long logs and of the fork check: the verdict
//! after the last segment equals the whole-log verdict, wherever the log is
//! split, and a reordered, dropped or tampered segment or state is caught.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::robotics as r;
use vouch_core::robotics_call::{call, call_limited};
use vouch_core::robotics_json::LogLimits;

const NOW: &str = "2026-06-01T00:00:00Z";

/// A small deterministic generator (xorshift64*), so a failure reproduces.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
}

fn safety_log(n: usize, rng: &mut Rng) -> Vec<Value> {
    let mut log = r::SafetyEventLog::new(None);
    for i in 0..n {
        let t = r::EVENT_TYPES[rng.below(6) as usize];
        let s = r::SEVERITIES[rng.below(5) as usize];
        log.append(
            t,
            s,
            Some(&json!({"i": i, "r": rng.below(1000)})),
            None,
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    }
    log.entries().to_vec()
}

fn perception_log(n: usize) -> Vec<Value> {
    let mut log = r::PerceptionLog::new(None);
    for i in 0..n {
        log.record(
            "cam0",
            "camera",
            Some(format!("frame {i}").as_bytes()),
            None,
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    }
    log.entries().to_vec()
}

/// Random damage: none, an edited field, a dropped entry, two swapped
/// entries, a broken link.
fn damage(entries: &mut Vec<Value>, rng: &mut Rng) {
    if entries.is_empty() {
        return;
    }
    let i = rng.below(entries.len() as u64) as usize;
    match rng.below(6) {
        0 | 1 => {}
        2 => entries[i]["timestamp"] = json!("2027-01-01T00:00:00Z"),
        3 => {
            entries.remove(i);
        }
        4 => {
            let j = rng.below(entries.len() as u64) as usize;
            entries.swap(i, j);
        }
        _ => entries[i]["prevHash"] = json!("zbroken"),
    }
}

fn splits(len: usize, rng: &mut Rng) -> Vec<usize> {
    let mut cuts: Vec<usize> = (0..rng.below(5))
        .map(|_| rng.below(len as u64 + 1) as usize)
        .collect();
    cuts.push(0);
    cuts.push(len);
    cuts.sort_unstable();
    cuts
}

/// Run the JSON segment entry point over `entries` cut at `cuts`.
fn segmented_json(entries: &[Value], cuts: &[usize], key: Option<&[u8]>) -> (Value, Value) {
    let mut state = Value::Null;
    let mut last = json!({"ok": true, "reason": null});
    for w in cuts.windows(2) {
        let mut req = json!({"entries": &entries[w[0]..w[1]], "state": state});
        if let Some(k) = key {
            req["stateKey"] = json!(STANDARD.encode(k));
        }
        let out: Value =
            serde_json::from_str(&call("verify_log_segment", &req.to_string(), NOW).unwrap())
                .unwrap();
        state = out["state"].clone();
        last = out;
    }
    (last, state)
}

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn split_logs_give_the_whole_log_verdict() {
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    for round in 0..300 {
        let n = rng.below(40) as usize;
        let mut entries = if round % 2 == 0 {
            safety_log(n, &mut rng)
        } else {
            perception_log(n)
        };
        damage(&mut entries, &mut rng);
        let whole = r::verify_blackbox_chain(&entries, None);

        // Typed, in random segments.
        let cuts = splits(entries.len(), &mut rng);
        let mut progress = r::ChainProgress::start(None);
        for w in cuts.windows(2) {
            r::verify_chain_segment(&mut progress, &entries[w[0]..w[1]], r::MAX_LOG_BYTES);
        }
        let seg = progress.result();
        assert_eq!(
            (seg.ok, &seg.reason),
            (whole.ok, &whole.reason),
            "round {round}"
        );

        // Through the JSON entry point, the state round-tripping as JSON.
        let key = [7u8; 32];
        let k = if round % 3 == 0 { Some(&key[..]) } else { None };
        let (out, state) = segmented_json(&entries, &cuts, k);
        assert_eq!(out["ok"], json!(whole.ok), "round {round}");
        assert_eq!(out["reason"], json!(whole.reason), "round {round}");

        // Against a signed head: the right head, a stale head, a wrong count.
        let head = entries
            .last()
            .and_then(|e| e.get("entryHash").cloned())
            .unwrap_or(json!(r::genesis_prev_hash()));
        for (h, c) in [
            (head.clone(), json!(entries.len())),
            (head.clone(), json!(entries.len() + 1)),
            (json!("zstale"), json!(entries.len())),
            (head.clone(), json!("3")),
        ] {
            let want = r::verify_chain_against_head(&entries, Some(&h), Some(&c), None);
            let mut req = json!({"state": state, "head": h, "count": c});
            if let Some(kk) = k {
                req["stateKey"] = json!(STANDARD.encode(kk));
            }
            let got: Value =
                serde_json::from_str(&call("finish_log_segments", &req.to_string(), NOW).unwrap())
                    .unwrap();
            assert_eq!(got["ok"], json!(want.ok), "round {round}");
            assert_eq!(got["reason"], json!(want.reason), "round {round}");
        }
    }
}

fn verdict(out: &str) -> Value {
    serde_json::from_str(out).unwrap()
}

fn segment(entries: &[Value], state: &Value) -> Value {
    verdict(
        &call(
            "verify_log_segment",
            &json!({"entries": entries, "state": state}).to_string(),
            NOW,
        )
        .unwrap(),
    )
}

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn reordered_dropped_and_broken_segments_fail() {
    let mut rng = Rng(42);
    let entries = safety_log(30, &mut rng);
    let (a, b, c) = (&entries[..10], &entries[10..20], &entries[20..]);

    // In order: ok, and the finish matches the head.
    let s1 = segment(a, &Value::Null);
    let s2 = segment(b, &s1["state"]);
    let s3 = segment(c, &s2["state"]);
    assert_eq!(s3["ok"], json!(true));

    // Reordered: the third segment after the first.
    let bad = segment(c, &s1["state"]);
    assert_eq!(bad["ok"], json!(false));
    assert_eq!(bad["reason"], json!("entry 10 seq mismatch"));

    // Dropped: the middle segment never arrives.
    let dropped = segment(c, &s1["state"]);
    assert_eq!(dropped["ok"], json!(false));

    // Dropped at the end: the chain links, the signed head catches it.
    let head = entries[29]["entryHash"].clone();
    let fin = verdict(
        &call(
            "finish_log_segments",
            &json!({"state": s2["state"], "head": head, "count": 30}).to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(fin["ok"], json!(false));
    assert_eq!(
        fin["reason"],
        json!("log has 20 entries, the signed head says 30")
    );

    // A broken hash link at a segment boundary.
    let mut c2 = c.to_vec();
    c2[0]["prevHash"] = json!("zother");
    let broken = segment(&c2, &s2["state"]);
    assert_eq!(broken["reason"], json!("entry 20 prevHash does not link"));

    // Once failed, later segments keep the first failure.
    let after = segment(c, &broken["state"]);
    assert_eq!(after["reason"], json!("entry 20 prevHash does not link"));

    // A failure in an earlier segment sticks even if the next one is fine.
    let mut b2 = b.to_vec();
    b2[5]["severity"] = json!("critical");
    b2[5]["eventType"] = json!("incident");
    let t1 = segment(&b2, &s1["state"]);
    let t2 = segment(c, &t1["state"]);
    assert_eq!(t2["ok"], json!(false));
    assert_eq!(t2["reason"], t1["reason"]);
}

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn a_tampered_state_is_refused() {
    let mut rng = Rng(7);
    let entries = safety_log(20, &mut rng);
    let s1 = segment(&entries[..10], &Value::Null);

    // Skip ahead: claim entries 0..15 were checked, to drop five entries.
    let mut forged = s1["state"].clone();
    forged["nextSeq"] = json!(15);
    forged["lastHash"] = entries[14]["entryHash"].clone();
    let out = segment(&entries[15..], &forged);
    assert_eq!(out["ok"], json!(false));
    assert_eq!(
        out["reason"],
        json!(vouch_core::robotics_segment::STATE_CHANGED)
    );
    assert_eq!(out["state"], Value::Null);

    // Clearing a recorded failure is refused too.
    let mut bad = entries[..10].to_vec();
    bad[3]["timestamp"] = json!("2030-01-01T00:00:00Z");
    let failed = segment(&bad, &Value::Null);
    let mut cleared = failed["state"].clone();
    cleared["failure"] = Value::Null;
    assert_eq!(segment(&entries[10..], &cleared)["ok"], json!(false));

    // A state made under the host's key is refused without it or under
    // another key, and the unkeyed state is refused under a key.
    let key = STANDARD.encode([9u8; 32]);
    let keyed = verdict(
        &call(
            "verify_log_segment",
            &json!({"entries": &entries[..10], "stateKey": key}).to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(segment(&entries[10..], &keyed["state"])["ok"], json!(false));
    let other = verdict(
        &call(
            "verify_log_segment",
            &json!({"entries": &entries[10..], "state": keyed["state"],
                    "stateKey": STANDARD.encode([8u8; 32])})
            .to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(other["ok"], json!(false));
    let right = verdict(
        &call(
            "verify_log_segment",
            &json!({"entries": &entries[10..], "state": keyed["state"], "stateKey": key})
                .to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(right["ok"], json!(true));

    // A short key is refused outright.
    assert!(call(
        "verify_log_segment",
        &json!({"entries": [], "stateKey": STANDARD.encode([1u8; 16])}).to_string(),
        NOW,
    )
    .is_err());

    // A log state is not a fork state.
    let fork = verdict(
        &call(
            "check_no_fork_segment",
            &json!({"embodiments": [], "state": s1["state"]}).to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(fork["ok"], json!(false));
}

#[test]
#[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
fn a_blackbox_log_finishes_against_its_signed_head() {
    let seed = [3u8; 32];
    let kp = vouch_core::keys::Ed25519KeyPair::from_seed(&seed);
    let did = kp.did_key();
    let key = [5u8; 32];
    let mut log = r::BlackBoxLog::new(&key, None).unwrap();
    for i in 0..25 {
        log.append("tick", &json!({"i": i}), "2026-01-01T00:00:00Z")
            .unwrap();
    }
    let head = r::build_blackbox_head(
        &seed,
        &did,
        log.head(),
        log.count() as u64,
        "2026-01-01T00:00:00Z",
        None,
    )
    .unwrap();
    let entries = log.entries();
    let pubkey = kp.public_key();
    let whole: Value = verdict(
        &call(
            "verify_blackbox_head",
            &json!({"params": {"head": head, "entries": entries}, "robotPub": STANDARD.encode(pubkey), "requirePostQuantum": false})
                .to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(whole["ok"], json!(true));
    for cut in [0usize, 1, 12, 24, 25] {
        let s1 = segment(&entries[..cut], &Value::Null);
        let s2 = segment(&entries[cut..], &s1["state"]);
        let fin = verdict(
            &call(
                "finish_log_segments_head",
                &json!({"state": s2["state"], "head": head, "robotPub": STANDARD.encode(pubkey), "requirePostQuantum": false})
                    .to_string(),
                NOW,
            )
            .unwrap(),
        );
        assert_eq!(fin, json!({"ok": true, "reason": null}), "cut {cut}");
        // Stopping early: the signed head catches the missing tail.
        let short = verdict(
            &call(
                "finish_log_segments_head",
                &json!({"state": s1["state"], "head": head, "robotPub": STANDARD.encode(pubkey), "requirePostQuantum": false})
                    .to_string(),
                NOW,
            )
            .unwrap(),
        );
        if cut < 25 {
            assert_eq!(short["ok"], json!(false), "cut {cut}");
        }
    }
}

// ---- fork check ---------------------------------------------------------------

fn iso(secs: i64) -> String {
    vouch_core::time::epoch_seconds_to_iso(1_767_225_600 + secs)
}

fn embodiment(body: &str, start: i64, end: Option<i64>) -> Value {
    let mut e = json!({"credentialSubject": {"body": body}, "validFrom": iso(start)});
    if let Some(end) = end {
        e["validUntil"] = json!(iso(end));
    }
    e
}

/// A random history in validFrom order: a few bodies, windows that may be
/// open, empty or inverted, and now and then a malformed entry.
fn history(rng: &mut Rng) -> Vec<Value> {
    let n = rng.below(14) as usize;
    let mut starts: Vec<i64> = (0..n).map(|_| rng.below(60) as i64).collect();
    starts.sort_unstable();
    starts
        .into_iter()
        .map(|s| {
            let body = ["a", "b", "c"][rng.below(3) as usize];
            let end = match rng.below(8) {
                0 => None,
                1 => Some(s),
                2 => Some(s - rng.below(5) as i64 - 1),
                _ => Some(s + rng.below(20) as i64 + 1),
            };
            let mut e = embodiment(body, s, end);
            if rng.below(40) == 0 {
                e["validUntil"] = json!("not a time");
            }
            e
        })
        .collect()
}

fn whole_fork(embodiments: &[Value]) -> Value {
    verdict(
        &call(
            "check_no_fork",
            &json!({"params": {"embodiments": embodiments}}).to_string(),
            NOW,
        )
        .unwrap(),
    )
}

fn fork_segments(embodiments: &[Value], cuts: &[usize]) -> Value {
    let mut state = Value::Null;
    let mut last = Value::Null;
    for w in cuts.windows(2) {
        last = verdict(
            &call(
                "check_no_fork_segment",
                &json!({"embodiments": &embodiments[w[0]..w[1]], "state": state}).to_string(),
                NOW,
            )
            .unwrap(),
        );
        state = last["state"].clone();
    }
    last
}

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn split_histories_give_the_whole_fork_verdict() {
    let mut rng = Rng(0xf0f0_1234_5678_9abc);
    let mut forks = 0;
    for round in 0..2000 {
        let h = history(&mut rng);
        let whole = whole_fork(&h);
        let cuts = splits(h.len(), &mut rng);
        let seg = fork_segments(&h, &cuts);
        assert_eq!(seg["ok"], whole["ok"], "round {round}: {h:?}");
        assert_eq!(seg["conflict"], whole["conflict"], "round {round}: {h:?}");
        if seg["conflict"].is_object() {
            forks += 1;
        }
        // The typed check, in one segment, agrees too.
        let mut p = r::ForkProgress::start();
        r::check_no_fork_segment(&mut p, &h);
        assert_eq!(json!(p.result().0), whole["ok"], "round {round}");
    }
    assert!(forks > 200, "the generator should produce forks ({forks})");
}

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn an_unordered_history_is_never_passed_wrongly() {
    let mut rng = Rng(99);
    for _ in 0..1000 {
        let mut h = history(&mut rng);
        if h.len() > 1 {
            let i = rng.below(h.len() as u64) as usize;
            let j = rng.below(h.len() as u64) as usize;
            h.swap(i, j);
        }
        let cuts = splits(h.len(), &mut rng);
        let seg = fork_segments(&h, &cuts);
        if seg["ok"] == json!(true) {
            assert_eq!(whole_fork(&h)["ok"], json!(true));
        }
    }
}

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn fork_vectors_hold_when_their_order_allows() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/robotics/fork_vector.json"
    ))
    .unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let h = case["embodiments"].as_array().unwrap().clone();
        let ordered = h.windows(2).all(|w| {
            let t =
                |v: &Value| vouch_core::time::parse_protocol_time_ns(v.as_str().unwrap_or("")).ok();
            t(&w[0]["validFrom"]) <= t(&w[1]["validFrom"])
        });
        if !ordered {
            continue;
        }
        let seg = fork_segments(&h, &[0, h.len() / 2, h.len()]);
        let want = &case["expected"];
        assert_eq!(seg["ok"], want["ok"], "{}", case["name"]);
        assert_eq!(
            seg["conflict"],
            want.get("conflict").cloned().unwrap_or(Value::Null),
            "{}",
            case["name"]
        );
        checked += 1;
    }
    assert!(checked >= 10);
}

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn fork_across_a_segment_boundary_and_bad_segments() {
    let h = vec![
        embodiment("a", 0, Some(100)),
        embodiment("a", 10, Some(20)),
        embodiment("b", 50, Some(60)),
        embodiment("c", 200, None),
    ];
    // The fork (a against b) straddles the cut after entry 1.
    let seg = fork_segments(&h, &[0, 2, 4]);
    assert_eq!(seg["ok"], json!(false));
    assert_eq!(seg["conflict"], json!({"bodyA": "a", "bodyB": "b"}));
    assert_eq!(seg["conflict"], whole_fork(&h)["conflict"]);

    // An inverted window on another body that sits inside an open window.
    let h2 = vec![embodiment("a", 0, Some(100)), embodiment("b", 50, Some(40))];
    assert_eq!(
        fork_segments(&h2, &[0, 1, 2])["conflict"],
        whole_fork(&h2)["conflict"]
    );

    // A malformed entry after a fork turns the verdict into (false, null),
    // as the whole check does.
    let mut h3 = h.clone();
    h3.push(json!({"credentialSubject": {}, "validFrom": iso(300)}));
    let s3 = fork_segments(&h3, &[0, 3, 5]);
    assert_eq!(
        (s3["ok"].clone(), s3["conflict"].clone()),
        (json!(false), Value::Null)
    );
    let w3 = whole_fork(&h3);
    assert_eq!(w3["ok"], json!(false));
    assert_eq!(w3["conflict"], Value::Null);

    // Segments in the wrong order are refused, not passed.
    let clean = vec![
        embodiment("a", 0, Some(10)),
        embodiment("b", 10, Some(20)),
        embodiment("c", 20, Some(30)),
        embodiment("d", 30, None),
    ];
    let first = fork_segments(&clean[2..], &[0, 2]);
    let out = verdict(
        &call(
            "check_no_fork_segment",
            &json!({"embodiments": &clean[..2], "state": first["state"]}).to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(out["ok"], json!(false));
    assert!(out["reason"].as_str().unwrap().contains("validFrom order"));

    // A dropped segment shows in the count and the digest.
    let all = fork_segments(&clean, &[0, 2, 4]);
    let s1 = fork_segments(&clean[..2], &[0, 2]);
    let skip = verdict(
        &call(
            "check_no_fork_segment",
            &json!({"embodiments": &clean[3..], "state": s1["state"]}).to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(all["state"]["count"], json!(4));
    assert_eq!(skip["state"]["count"], json!(3));
    assert_ne!(all["state"]["digest"], skip["state"]["digest"]);
    // The digest does not depend on where the history was cut.
    assert_eq!(
        all["state"]["digest"],
        fork_segments(&clean, &[0, 1, 4])["state"]["digest"]
    );

    // A tampered fork state (hiding a recorded fork) is refused.
    let mut forged = seg["state"].clone();
    forged["conflict"] = Value::Null;
    let out = verdict(
        &call(
            "check_no_fork_segment",
            &json!({"embodiments": [], "state": forged}).to_string(),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(out["ok"], json!(false));
    assert_eq!(out["state"], Value::Null);
}

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn many_open_windows_on_one_body_are_refused_not_guessed() {
    let h: Vec<Value> = (0..(r::MAX_FORK_WINDOWS as i64 + 2))
        .map(|i| embodiment("a", i, Some(1_000_000 + i)))
        .collect();
    let out = fork_segments(&h, &[0, h.len()]);
    assert_eq!(out["ok"], json!(false));
    assert!(out["reason"]
        .as_str()
        .unwrap()
        .contains("check this history whole"));
}

// ---- host limits --------------------------------------------------------------

#[test]
fn host_limits_are_explicit_and_capped() {
    assert_eq!(LogLimits::DEFAULT.max_bytes, 64 * 1024 * 1024);
    assert_eq!(LogLimits::DEFAULT.max_items, 1_000_000);
    assert!(LogLimits::new(1 << 30, 50_000_000).is_ok());
    let e = LogLimits::new((1 << 30) + 1, 10).unwrap_err().to_string();
    assert!(
        e.contains("maxInputBytes is above the hard ceiling of 1073741824 bytes"),
        "{e}"
    );
    let e = LogLimits::new(1024, 50_000_001).unwrap_err().to_string();
    assert!(
        e.contains("maxItems is above the hard ceiling of 50000000 items"),
        "{e}"
    );
    let e = LogLimits::new_wasm(512 << 20, 10).unwrap_err().to_string();
    assert!(e.contains("WASM memory is at most 4 GiB"), "{e}");
    assert!(LogLimits::new(0, 1).is_err());
    assert!(LogLimits::new(1, 0).is_err());

    // A raised item limit lets a longer list through; the default refuses it.
    let entries: Vec<Value> = vec![json!(0); 1_000_001];
    let req = json!({"entries": entries}).to_string();
    let e = call("verify_safety_log", &req, NOW)
        .unwrap_err()
        .to_string();
    assert!(e.contains("more than 1000000 items"), "{e}");
    let raised = LogLimits::new(64 * 1024 * 1024, 2_000_000).unwrap();
    let out: Value =
        serde_json::from_str(&call_limited("verify_safety_log", &req, NOW, raised).unwrap())
            .unwrap();
    assert_eq!(out["reason"], json!("entry 0 is not an object"));

    // A lowered byte limit refuses a log the default accepts.
    let mut rng = Rng(1);
    let log = safety_log(50, &mut rng);
    let req = json!({"entries": log}).to_string();
    assert!(call("verify_safety_log", &req, NOW).is_ok());
    let small = LogLimits::new(4096, 1_000_000).unwrap();
    assert!(call_limited("verify_safety_log", &req, NOW, small).is_err());
    // Short facades keep their own limit whatever the host passes.
    let big = LogLimits::new(1 << 30, 50_000_000).unwrap();
    let huge = json!({"params": {"x": "a".repeat(2 * 1024 * 1024)}}).to_string();
    assert!(call_limited("parse_hm", &huge, NOW, big).is_err());
}

// ---- the shared vector ----------------------------------------------------------

#[test]
#[cfg_attr(
    not(feature = "std"),
    ignore = "uses the per-process random stateKey (std)"
)]
fn the_shared_segment_vector_holds() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/robotics/segment_vector.json"
    ))
    .unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let log = case["kind"] == json!("log");
        let mut state = Value::Null;
        let segments = case["segments"].as_array().unwrap();
        let drop_key = case["dropKeyBefore"].as_u64().map(|n| n as usize);
        let mut all: Vec<Value> = Vec::new();
        for (k, seg) in segments.iter().enumerate() {
            all.extend(seg.as_array().unwrap().iter().cloned());
            if case["tamper"]["before"].as_u64() == Some(k as u64) && state.is_object() {
                for (f, x) in case["tamper"]["set"].as_object().unwrap() {
                    state[f] = x.clone();
                }
            }
            let mut req = if log {
                json!({"entries": seg})
            } else {
                json!({"embodiments": seg})
            };
            if !state.is_null() {
                req["state"] = state.clone();
            }
            if case["stateKey"].is_string() && drop_key.is_none_or(|d| k < d) {
                req["stateKey"] = case["stateKey"].clone();
            }
            let name_fn = if log {
                "verify_log_segment"
            } else {
                "check_no_fork_segment"
            };
            let out = verdict(&call(name_fn, &req.to_string(), NOW).unwrap());
            let exp = &case["expected"][k];
            assert_eq!(out["ok"], exp["ok"], "{name} segment {k}");
            assert_eq!(out["reason"], exp["reason"], "{name} segment {k}");
            if !log {
                assert_eq!(out["conflict"], exp["conflict"], "{name} segment {k}");
            }
            if exp.get("state").is_some() {
                assert!(out["state"].is_null(), "{name} segment {k}");
            } else {
                for f in if log {
                    ["nextSeq", "lastHash", "check"]
                } else {
                    ["count", "digest", "check"]
                } {
                    assert_eq!(out["state"][f], exp[f], "{name} segment {k} {f}");
                }
            }
            state = out["state"].clone();
        }
        if let Some(fin) = case.get("finish") {
            let mut req = json!({"state": state, "head": fin["head"], "count": fin["count"]});
            if case["stateKey"].is_string() {
                req["stateKey"] = case["stateKey"].clone();
            }
            let out = verdict(&call("finish_log_segments", &req.to_string(), NOW).unwrap());
            assert_eq!(out, fin["expected"], "{name} finish");
        }
        if let Some(whole) = case.get("whole") {
            let w = if log {
                verdict(
                    &call(
                        "verify_safety_log",
                        &json!({"entries": all}).to_string(),
                        NOW,
                    )
                    .unwrap(),
                )
            } else {
                whole_fork(&all)
            };
            assert_eq!(w["ok"], whole["ok"], "{name} whole");
            let last = case["expected"].as_array().unwrap().last().unwrap();
            assert_eq!(last["ok"], whole["ok"], "{name} segmented = whole");
            if log {
                assert_eq!(last["reason"], whole["reason"], "{name}");
            } else {
                assert_eq!(last["conflict"], whole["conflict"], "{name}");
            }
        }
    }
}

#[test]
fn a_resumed_state_at_the_largest_seq_fails_without_overflow() {
    let mut p = r::ChainProgress::start(None);
    p.next_seq = u64::MAX;
    let mut log = r::SafetyEventLog::resume(&p.last_hash, u64::MAX);
    let e = log
        .append("incident", "low", None, None, "2026-01-01T00:00:00Z")
        .unwrap();
    r::verify_chain_segment(&mut p, &[e], r::MAX_LOG_BYTES);
    assert_eq!(
        p.result().reason.as_deref(),
        Some("entry 18446744073709551615 seq mismatch")
    );
    let mut f = r::ForkProgress::start();
    f.count = u64::MAX;
    r::check_no_fork_segment(
        &mut f,
        &[json!({"credentialSubject": {"body": "a"}, "validFrom": NOW})],
    );
    assert_eq!(f.count, u64::MAX);
}
