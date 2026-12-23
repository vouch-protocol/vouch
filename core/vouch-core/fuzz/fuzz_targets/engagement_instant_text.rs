// A cargo-fuzz target for the engagement grant's native instants
// (`instantText`, round 16 F16-4). JSON input is an instantText request;
// any other input of 41 bytes or more is a typed instant (a kind byte, 16
// bytes of value, 8 + 8 of unit, 8 of epoch). Every input must give an
// answer or a refusal with a short detail, never a panic, and an answer
// must parse back to the same instant. Seed corpus: fuzz/seed_corpus.py.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vouch_core::engagement::time as t;

fn short(e: &t::TimeError) {
    assert!(e.detail.len() < 1024, "detail too long: {}", e.detail.len());
    assert!(
        t::REFUSAL_CODES.contains(&e.code),
        "unknown code {}",
        e.code
    );
}

fn check(n: &t::NativeInstant) {
    match t::native_instant_ns(n) {
        Ok(ns) => {
            let text = t::native_instant_text(n).unwrap();
            assert_eq!(t::parse_target_time(&text, "/t").unwrap(), ns, "{text}");
            assert_eq!(t::format_target_time(ns), text);
            // A count in nanoseconds from 1970 is the instant itself.
            if let (t::NativeValue::Count(c), (1, 1_000_000_000), 0) =
                (n.value, n.unit, n.epoch_seconds)
            {
                assert_eq!(ns, c);
            }
        }
        Err(e) => short(&e),
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = serde_json::from_slice::<serde_json::Value>(data) {
        match t::instant_text(&request) {
            Ok(text) => {
                let n = t::parse_native_instant(&request).unwrap();
                assert_eq!(t::native_instant_text(&n).unwrap(), text);
                check(&n);
            }
            Err(e) => short(&e),
        }
        let _ = vouch_core::engagement::record::instant_text(&request);
        return;
    }
    if data.len() < 41 {
        return;
    }
    let word = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
    let value = match data[0] % 3 {
        0 => t::NativeValue::Count(i128::from_le_bytes(data[1..17].try_into().unwrap())),
        1 => t::NativeValue::Binary64(word(1)),
        _ => t::NativeValue::Binary32(word(1) as u32),
    };
    // Half the time, small units and an epoch inside its range, so most
    // values land in range.
    let (unit, epoch_seconds) = if data[0] & 0x80 == 0 {
        let span = (t::MAX_EPOCH_SECONDS - t::MIN_EPOCH_SECONDS + 1) as u64;
        (
            (
                (word(17) % 100_000) as i64 + 1,
                (word(25) % 10_000_000_000) as i64 + 1,
            ),
            t::MIN_EPOCH_SECONDS + (word(33) % span) as i64,
        )
    } else {
        ((word(17) as i64, word(25) as i64), word(33) as i64)
    };
    check(&t::NativeInstant {
        value,
        unit,
        epoch_seconds,
    });
});
