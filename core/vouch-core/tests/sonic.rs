//! The mark in a sound (`watermarkEmbed`, `watermarkDetect`), through the one
//! entry every language calls: a JSON request and the raw samples beside it.
//!
//! The ids are pinned to what `mobile/sonic-dsp` makes, so a mark from either
//! engine is found by the other. The rest tries to make the core say a mark is
//! there when it is not, or to make it mark what it should not.

// The media rules are part of the std build only.
#![cfg(feature = "std")]

use std::f32::consts::TAU;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use vouch_core::media_rules::{bytes_json, bytes_json_text};

const RATE: u32 = 44_100;
const DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const NOW: &str = "2026-12-24T10:00:00.123Z";

// ---------------------------------------------------------------------------
// Sounds
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x9E37_79B9_7F4A_7C15 | 1)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn unit(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }
    fn range(&mut self, lo: f32, hi: f32) -> f32 {
        lo + self.unit() * (hi - lo)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn gauss(&mut self) -> f32 {
        let u1 = self.unit().max(1e-9);
        let u2 = self.unit();
        (-2.0 * u1.ln()).sqrt() * (TAU * u2).cos()
    }
}

fn pcm(x: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(x.len() * 2);
    for &v in x {
        out.extend_from_slice(&((v.clamp(-1.0, 1.0) * 32767.0).round() as i16).to_le_bytes());
    }
    out
}

fn samples(bytes: &[u8]) -> Vec<f32> {
    bytes
        .chunks_exact(2)
        .map(|c| i16::from_le_bytes([c[0], c[1]]) as f32 / 32768.0)
        .collect()
}

fn seconds(s: f32, rate: u32) -> usize {
    (s * rate as f32) as usize
}

/// Many tones at once, so every band of the mark has sound to hide in.
fn broadband(n: usize, rate: f32, seed: u64) -> Vec<f32> {
    let mut rng = Rng::new(seed);
    let parts: Vec<(f32, f32)> = (0..64)
        .map(|_| {
            (
                rng.range(150.0, 20_000.0f32.min(0.45 * rate)),
                rng.range(0.0, TAU),
            )
        })
        .collect();
    (0..n)
        .map(|i| {
            let t = i as f32 / rate;
            let s: f32 = parts.iter().map(|(f, p)| (TAU * f * t + p).sin()).sum();
            (s / parts.len() as f32 * 0.6 + rng.gauss() * 0.01).clamp(-1.0, 1.0)
        })
        .collect()
}

fn white(n: usize, level: f32, seed: u64) -> Vec<f32> {
    let mut rng = Rng::new(seed);
    (0..n).map(|_| rng.gauss() * level).collect()
}

fn tone(n: usize, freq: f32, level: f32, rate: f32) -> Vec<f32> {
    (0..n)
        .map(|i| level * (TAU * freq * i as f32 / rate).sin())
        .collect()
}

/// A voice-like sound: pulses at a pitch, through three vowel resonances.
fn voice(n: usize, rate: f32, seed: u64) -> Vec<f32> {
    let mut rng = Rng::new(seed);
    let f0 = rng.range(90.0, 220.0);
    let mut src = vec![0.0f32; n];
    let mut phase = 0.0f32;
    for (i, s) in src.iter_mut().enumerate() {
        phase += f0 * (1.0 + 0.1 * (TAU * 0.7 * i as f32 / rate).sin()) / rate;
        if phase >= 1.0 {
            phase -= 1.0;
            *s = 1.0;
        }
    }
    let mut out = vec![0.0f32; n];
    for &(freq, bw, gain) in &[
        (730.0f32, 90.0f32, 1.0f32),
        (1090.0, 110.0, 0.6),
        (2440.0, 150.0, 0.3),
    ] {
        let r = (-std::f32::consts::PI * bw / rate).exp();
        let c = 2.0 * r * (TAU * freq / rate).cos();
        let (mut y1, mut y2) = (0.0f32, 0.0f32);
        for (o, &x) in out.iter_mut().zip(&src) {
            let y = (1.0 - r) * x + c * y1 - r * r * y2;
            y2 = y1;
            y1 = y;
            *o += gain * y;
        }
    }
    let peak = out.iter().fold(0.0f32, |a, v| a.max(v.abs())).max(1e-9);
    out.iter()
        .enumerate()
        .map(|(i, v)| v / peak * 0.5 * (0.6 + 0.4 * (TAU * 3.0 * i as f32 / rate).sin().abs()))
        .collect()
}

/// The mark's own opening sweep, at the very start, with nothing after it.
fn sweep_only(n: usize, rate: f32) -> Vec<f32> {
    let m = (0.6 * rate) as usize;
    let k = 2000.0 / (m as f32 / rate);
    (0..n)
        .map(|i| {
            if i >= m {
                return 0.0;
            }
            let t = i as f32 / rate;
            let w = 0.5 - 0.5 * (TAU * i as f32 / (m as f32 - 1.0)).cos();
            0.3 * w * (TAU * (1500.0 * t + 0.5 * k * t * t)).sin()
        })
        .collect()
}

/// The mark's exact shape with random bits: only the check value refuses it.
fn fake_mark(n: usize, rate: f32, seed: u64) -> Vec<f32> {
    let mut rng = Rng::new(seed);
    let mut out = sweep_only(n, rate);
    let bits: Vec<bool> = (0..84).map(|_| rng.below(2) == 1).collect();
    let chip = (0.05 * rate) as usize;
    let start = (0.6 * rate) as usize;
    let bands = [
        (800.0f32, 1100.0f32, 1400.0f32, 1700.0f32),
        (2000.0, 2400.0, 2800.0, 3200.0),
        (4500.0, 5200.0, 5900.0, 6600.0),
        (8500.0, 9500.0, 11000.0, 12500.0),
    ];
    let mut c = 0;
    while start + (c + 1) * chip <= n {
        for &(l0, l1, h0, h1) in &bands {
            let (f0, f1) = if bits[c % 84] { (h0, h1) } else { (l0, l1) };
            for s in 0..chip {
                let t = s as f32 / rate;
                out[start + c * chip + s] += 0.003 * ((TAU * f0 * t).sin() + (TAU * f1 * t).sin());
            }
        }
        c += 1;
    }
    out
}

fn lowpass(x: &[f32], cutoff: f32, rate: f32) -> Vec<f32> {
    let w0 = TAU * cutoff / rate;
    let (sn, cs) = (w0.sin(), w0.cos());
    let alpha = sn / (2.0 * 0.707);
    let a0 = 1.0 + alpha;
    let (b0, b1, b2) = (
        (1.0 - cs) / 2.0 / a0,
        (1.0 - cs) / a0,
        (1.0 - cs) / 2.0 / a0,
    );
    let (a1, a2) = (-2.0 * cs / a0, (1.0 - alpha) / a0);
    let pass = |inp: &[f32]| -> Vec<f32> {
        let (mut x1, mut x2, mut y1, mut y2) = (0.0, 0.0, 0.0, 0.0);
        inp.iter()
            .map(|&x0| {
                let y0 = b0 * x0 + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2;
                x2 = x1;
                x1 = x0;
                y2 = y1;
                y1 = y0;
                y0
            })
            .collect()
    };
    pass(&pass(x))
}

fn add_noise(x: &[f32], snr_db: f32, seed: u64) -> Vec<f32> {
    let mut rng = Rng::new(seed);
    let p = x.iter().map(|v| v * v).sum::<f32>() / x.len() as f32;
    let std = (p / 10f32.powf(snr_db / 10.0)).sqrt();
    x.iter()
        .map(|&v| (v + rng.gauss() * std).clamp(-1.0, 1.0))
        .collect()
}

fn codec(x: &[f32], rate: f32, inter: f32) -> Vec<f32> {
    let bl = lowpass(x, inter / 2.0 * 0.95, rate);
    let ratio = rate / inter;
    let m = (x.len() as f32 / ratio) as usize;
    let down: Vec<f32> = (0..m).map(|i| bl[((i as f32) * ratio) as usize]).collect();
    (0..x.len())
        .map(|i| {
            let pos = i as f32 / ratio;
            let j = pos.floor() as usize;
            let frac = pos - j as f32;
            let a = down.get(j).copied().unwrap_or(0.0);
            let b = down.get(j + 1).copied().unwrap_or(a);
            a + (b - a) * frac
        })
        .collect()
}

/// Speaker to microphone: duller, echoes, room noise, a soft limit.
fn rerecord(x: &[f32], rate: f32, seed: u64) -> Vec<f32> {
    let bl = lowpass(x, 14_000.0, rate);
    let d = |ms: f32| (ms / 1000.0 * rate) as usize;
    let (d1, d2, d3) = (d(7.0), d(13.0), d(23.0));
    let rev: Vec<f32> = (0..bl.len())
        .map(|n| {
            let mut s = bl[n];
            if n >= d1 {
                s += 0.30 * bl[n - d1];
            }
            if n >= d2 {
                s += 0.18 * bl[n - d2];
            }
            if n >= d3 {
                s += 0.10 * bl[n - d3];
            }
            s
        })
        .collect();
    add_noise(&rev, 25.0, seed)
        .iter()
        .map(|&v| (0.7 * v).tanh())
        .collect()
}

// ---------------------------------------------------------------------------
// Calls
// ---------------------------------------------------------------------------

fn embed_request(rate: u32, did: &str, now: &str) -> Value {
    json!({"fn": "watermarkEmbed", "sampleRate": rate, "did": did, "now": now})
}

fn embed(sound: &[u8], rate: u32, did: &str, now: &str) -> Result<(Value, Vec<u8>), String> {
    match bytes_json(&embed_request(rate, did, now), sound) {
        Ok((answer, Some(marked))) => Ok((answer, marked)),
        Ok((answer, None)) => panic!("an embed answer with no sound: {answer}"),
        Err(e) => Err(e.to_string()),
    }
}

fn detect(sound: &[u8], rate: u32) -> Option<String> {
    let (answer, marked) = bytes_json(&json!({"fn": "watermarkDetect", "sampleRate": rate}), sound)
        .expect("a well formed detect request");
    assert!(marked.is_none(), "detect never gives bytes back");
    let keys: Vec<&str> = answer
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["detected", "valid", "payloadHash", "reason"]);
    assert_eq!(answer["detected"], answer["valid"]);
    match answer["detected"].as_bool().unwrap() {
        true => {
            assert!(answer["reason"].is_null());
            Some(answer["payloadHash"].as_str().unwrap().to_string())
        }
        false => {
            assert!(answer["payloadHash"].is_null());
            assert_eq!(answer["reason"], "no mark was found");
            None
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The id formula, written out: "sonic-" and 8 bytes of SHA-256(DID ":" ms),
/// then 4 bytes of SHA-256 of that, then SHA-256 of those 4 in hex.
fn expected_ids(did: &str, millis: u64) -> (String, String) {
    let mut h = Sha256::new();
    h.update(did.as_bytes());
    h.update(b":");
    h.update(millis.to_le_bytes());
    let watermark_id = format!("sonic-{}", hex(&h.finalize()[..8]));
    let id = Sha256::digest(watermark_id.as_bytes())[..4].to_vec();
    (watermark_id, hex(&Sha256::digest(&id)))
}

// ---------------------------------------------------------------------------
// Marking and finding
// ---------------------------------------------------------------------------

#[test]
fn a_marked_sound_gives_its_id_back() {
    let host = pcm(&broadband(seconds(5.0, RATE), RATE as f32, 7));
    let (answer, marked) = embed(&host, RATE, DID, NOW).unwrap();
    assert_eq!(marked.len(), host.len());
    assert_ne!(marked, host);
    let keys: Vec<&str> = answer
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["watermarkId", "payloadHash", "audioHash"]);
    // 2026-12-24T10:00:00.123Z is 1798106400123 ms.
    let (watermark_id, payload_hash) = expected_ids(DID, 1_798_106_400_123);
    assert_eq!(answer["watermarkId"], watermark_id.as_str());
    assert_eq!(answer["payloadHash"], payload_hash.as_str());
    assert_eq!(answer["audioHash"], hex(&Sha256::digest(&host)).as_str());
    assert_eq!(detect(&marked, RATE), Some(payload_hash));
    assert_eq!(detect(&host, RATE), None);
    // The answers never name the signer.
    assert!(!answer.to_string().contains("did:"));
}

#[test]
fn the_id_is_the_one_mobile_sonic_dsp_makes() {
    // Made by mobile/sonic-dsp's own embed() for this DID and time.
    let (watermark_id, payload_hash) = expected_ids("did:key:z6MkTest", 1_000_000);
    assert_eq!(watermark_id, PINNED_WATERMARK_ID);
    assert_eq!(payload_hash, PINNED_PAYLOAD_HASH);
    let host = pcm(&voice(seconds(5.0, RATE), RATE as f32, 3));
    let (answer, marked) = embed(&host, RATE, "did:key:z6MkTest", "1970-01-01T00:16:40Z").unwrap();
    assert_eq!(answer["watermarkId"], PINNED_WATERMARK_ID);
    assert_eq!(answer["payloadHash"], PINNED_PAYLOAD_HASH);
    assert_eq!(detect(&marked, RATE).as_deref(), Some(PINNED_PAYLOAD_HASH));
}

const PINNED_WATERMARK_ID: &str = "sonic-316fd21278c178e1";
const PINNED_PAYLOAD_HASH: &str =
    "9a9d7043d65c302f56f368c85ce9da8057207b12923b68f9971856e76978b534";

#[test]
fn the_time_is_read_to_the_millisecond() {
    let host = pcm(&broadband(seconds(4.9, RATE), RATE as f32, 11));
    let id = |now: &str| embed(&host, RATE, DID, now).unwrap().0["watermarkId"].clone();
    let base = id("2026-12-24T10:00:00.123Z");
    // The same instant written another way, and a part of a millisecond more.
    assert_eq!(id("2026-12-24T15:30:00.123+05:30"), base);
    assert_eq!(id("2026-12-24T10:00:00.123999999Z"), base);
    // One millisecond later, and another DID, give another id.
    assert_ne!(id("2026-12-24T10:00:00.124Z"), base);
    let other = embed(
        &host,
        RATE,
        "did:web:example.com",
        "2026-12-24T10:00:00.123Z",
    )
    .unwrap();
    assert_ne!(other.0["watermarkId"], base);
}

#[test]
fn marking_twice_gives_the_same_bytes() {
    let host = pcm(&voice(seconds(5.0, RATE), RATE as f32, 5));
    let a = embed(&host, RATE, DID, NOW).unwrap();
    let b = embed(&host, RATE, DID, NOW).unwrap();
    assert_eq!(a, b);
}

#[test]
fn a_mark_is_found_at_48_khz_and_in_silence() {
    let host = pcm(&voice(seconds(5.0, 48_000), 48_000.0, 9));
    let (answer, marked) = embed(&host, 48_000, DID, NOW).unwrap();
    assert_eq!(
        detect(&marked, 48_000).as_deref(),
        answer["payloadHash"].as_str()
    );

    let silence = vec![0u8; seconds(5.0, RATE) * 2];
    let (answer, marked) = embed(&silence, RATE, DID, NOW).unwrap();
    assert_eq!(
        detect(&marked, RATE).as_deref(),
        answer["payloadHash"].as_str()
    );
}

#[test]
fn a_mark_is_found_after_a_loud_start_and_in_silent_pauses() {
    // A loud first second, then a quiet voice broken by stretches of exact
    // silence, as speech made by a program often is.
    let rate = RATE as f32;
    let voice = voice(seconds(7.0, RATE), rate, 41);
    let (loud, gap) = (seconds(1.0, RATE), seconds(0.7, RATE));
    let host: Vec<f32> = voice
        .iter()
        .enumerate()
        .map(|(i, v)| match i {
            i if i < loud => (v * 1.9).clamp(-1.0, 1.0),
            i if (i / gap) % 2 == 1 => 0.0,
            _ => v * 0.02,
        })
        .collect();
    let (answer, marked) = embed(&pcm(&host), RATE, DID, NOW).unwrap();
    assert_eq!(
        detect(&marked, RATE).as_deref(),
        answer["payloadHash"].as_str()
    );
}

#[test]
fn a_mark_survives_hard_channels() {
    let rate = RATE as f32;
    let host = pcm(&broadband(seconds(10.0, RATE), rate, 42));
    let (answer, marked) = embed(&host, RATE, DID, NOW).unwrap();
    let want = answer["payloadHash"].as_str().unwrap().to_string();
    let wm = samples(&marked);
    for (name, damaged) in [
        ("noise 20 dB", add_noise(&wm, 20.0, 2)),
        ("lowpass 4 kHz", lowpass(&wm, 4_000.0, rate)),
        ("codec 8 kHz", codec(&wm, rate, 8_000.0)),
        ("re-recording", rerecord(&wm, rate, 7)),
    ] {
        assert_eq!(
            detect(&pcm(&damaged), RATE).as_deref(),
            Some(want.as_str()),
            "{name}"
        );
    }
}

// ---------------------------------------------------------------------------
// Never a mark that is not there
// ---------------------------------------------------------------------------

#[test]
fn unmarked_sounds_are_not_marked() {
    let rate = RATE as f32;
    let n = seconds(5.0, RATE);
    let mut clips: Vec<(String, Vec<f32>)> = vec![
        ("silence".into(), vec![0.0; n]),
        ("the sweep alone".into(), sweep_only(n, rate)),
        (
            "a square wave at full scale".into(),
            (0..n)
                .map(|i| if (i / 50) % 2 == 0 { 1.0 } else { -1.0 })
                .collect(),
        ),
        ("a steady offset".into(), vec![0.25; n]),
    ];
    for seed in 0..3u64 {
        clips.push((
            format!("noise {seed}"),
            white(n, [0.001, 0.05, 0.4][seed as usize], seed),
        ));
        clips.push((format!("tones {seed}"), broadband(n, rate, 100 + seed)));
        clips.push((format!("voice {seed}"), voice(n, rate, 200 + seed)));
        clips.push((
            format!("the mark's shape, random bits {seed}"),
            fake_mark(n, rate, 300 + seed),
        ));
    }
    for freq in [800.0f32, 1700.0, 2400.0, 3200.0, 5900.0, 12500.0] {
        clips.push((format!("a {freq} Hz tone"), tone(n, freq, 0.3, rate)));
    }
    for (name, clip) in &clips {
        assert_eq!(detect(&pcm(clip), RATE), None, "{name}");
    }
}

#[test]
fn a_cut_off_start_is_not_found() {
    let host = pcm(&broadband(seconds(10.0, RATE), RATE as f32, 13));
    let (_, marked) = embed(&host, RATE, DID, NOW).unwrap();
    // Without the opening sweep there is nowhere to start reading.
    let cut = &marked[seconds(1.0, RATE) * 2..];
    assert_eq!(detect(cut, RATE), None);
}

// ---------------------------------------------------------------------------
// What a mark is and is not
// ---------------------------------------------------------------------------

#[test]
fn a_copied_mark_is_found_in_another_sound() {
    // A mark says nothing about who made a sound: anyone can lift it from one
    // sound and lay it on another. This pins that limit, so no wrapper treats a
    // found mark as proof.
    let rate = RATE as f32;
    let first = broadband(seconds(6.0, RATE), rate, 21);
    let (answer, marked) = embed(&pcm(&first), RATE, DID, NOW).unwrap();
    let mark: Vec<f32> = samples(&marked)
        .iter()
        .zip(samples(&pcm(&first)))
        .map(|(m, o)| m - o)
        .collect();
    let second = broadband(seconds(6.0, RATE), rate, 22);
    let copied: Vec<f32> = second.iter().zip(&mark).map(|(s, m)| s + m).collect();
    assert_eq!(
        detect(&pcm(&copied), RATE).as_deref(),
        answer["payloadHash"].as_str()
    );
}

#[test]
fn two_marks_give_one_of_them_or_none() {
    let host = pcm(&broadband(seconds(6.0, RATE), RATE as f32, 31));
    let (a, marked_a) = embed(&host, RATE, DID, NOW).unwrap();
    let (b, marked_b) = embed(&host, RATE, "did:web:other.example", NOW).unwrap();
    let a_hash = a["payloadHash"].as_str().unwrap().to_string();
    let b_hash = b["payloadHash"].as_str().unwrap().to_string();
    assert_ne!(a_hash, b_hash);
    // The two marked sounds laid over each other.
    let mixed: Vec<f32> = samples(&marked_a)
        .iter()
        .zip(samples(&marked_b))
        .zip(samples(&host))
        .map(|((x, y), h)| x + y - h)
        .collect();
    let found = detect(&pcm(&mixed), RATE);
    assert!(
        found.is_none() || found == Some(a_hash.clone()) || found == Some(b_hash.clone()),
        "{found:?}"
    );
    // Marking a marked sound again: either refused, or the new mark is the
    // one found. Never the old one.
    match embed(
        &marked_a,
        RATE,
        "did:web:other.example",
        "2026-12-25T00:00:00Z",
    ) {
        Ok((again, remarked)) => {
            assert_ne!(again["payloadHash"].as_str(), Some(a_hash.as_str()));
            assert_eq!(
                detect(&remarked, RATE).as_deref(),
                again["payloadHash"].as_str()
            );
        }
        Err(e) => assert!(e.contains("could not be found again"), "{e}"),
    }
}

#[test]
fn a_loud_clipped_sound_is_marked_only_when_the_mark_can_be_found() {
    let n = seconds(5.0, RATE);
    let square: Vec<f32> = (0..n)
        .map(|i| if (i / 37) % 2 == 0 { 1.0 } else { -1.0 })
        .collect();
    let host = pcm(&square);
    match embed(&host, RATE, DID, NOW) {
        Ok((answer, marked)) => assert_eq!(
            detect(&marked, RATE).as_deref(),
            answer["payloadHash"].as_str()
        ),
        Err(e) => assert!(e.contains("could not be found again"), "{e}"),
    }
}

// ---------------------------------------------------------------------------
// Requests that are refused
// ---------------------------------------------------------------------------

#[test]
fn bad_requests_are_refused() {
    let sound = pcm(&broadband(seconds(5.0, RATE), RATE as f32, 1));
    let embeds = [
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": DID}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "now": NOW}),
        json!({"fn": "watermarkEmbed", "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": DID, "now": NOW, "extra": 1}),
        json!({"fn": "watermarkEmbed", "sampleRate": 22_050, "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": 44_099, "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": 192_001, "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": 44_100.0, "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": "44100", "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": -44_100, "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": u64::MAX, "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": true, "did": DID, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": "", "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": "not a did", "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": "did:key:", "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": "did:key:z6Mk#key-1", "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": format!("did:web:{}", "a".repeat(3000)), "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": 7, "now": NOW}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": DID, "now": "2026-12-24T10:00:00"}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": DID, "now": "2026-12-24 10:00:00Z"}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": DID, "now": "1969-12-31T23:59:59.999Z"}),
        json!({"fn": "watermarkEmbed", "sampleRate": RATE, "did": DID, "now": 1_798_106_400_123u64}),
        json!({"fn": "watermarkDetect", "sampleRate": RATE, "did": DID}),
        json!({"fn": "watermarkDetect"}),
        json!({"fn": "watermarkDetect", "sampleRate": 7_999}),
        json!({"fn": "watermarkDetect", "sampleRate": 192_001}),
        json!({"fn": "watermarkDetect", "sampleRate": 0}),
        json!({"fn": "watermarkDetect", "sampleRate": null}),
        json!({"fn": "watermarkdetect", "sampleRate": RATE}),
        json!({"sampleRate": RATE}),
        json!([]),
        json!("watermarkDetect"),
    ];
    for request in &embeds {
        assert!(bytes_json(request, &sound).is_err(), "{request}");
    }
    // A member twice in the text is refused, whichever value comes last.
    for text in [
        r#"{"fn":"watermarkDetect","sampleRate":44100,"sampleRate":48000}"#,
        r#"{"fn":"watermarkDetect","fn":"watermarkEmbed","sampleRate":44100}"#,
    ] {
        assert!(bytes_json_text(text, &sound).is_err(), "{text}");
    }
    // The same requests, well formed, pass.
    assert!(bytes_json(&embed_request(RATE, DID, NOW), &sound).is_ok());
    assert!(bytes_json(
        &json!({"fn": "watermarkDetect", "sampleRate": 8_000}),
        &sound
    )
    .is_ok());
    assert!(bytes_json(
        &json!({"fn": "watermarkDetect", "sampleRate": 192_000}),
        &sound
    )
    .is_ok());
}

#[test]
fn sounds_of_the_wrong_size_are_refused() {
    let detect_request = json!({"fn": "watermarkDetect", "sampleRate": RATE});
    let error = |request: &Value, sound: &[u8]| bytes_json(request, sound).unwrap_err().to_string();
    // Half a sample.
    let odd = vec![0u8; 10_001];
    assert!(error(&detect_request, &odd).contains("even number of bytes"));
    assert!(error(&embed_request(RATE, DID, NOW), &odd).contains("even number of bytes"));
    // Too short to work on at all.
    for len in [0usize, 2, 4094] {
        assert!(
            error(&detect_request, &vec![0u8; len]).contains("too short"),
            "{len}"
        );
    }
    assert_eq!(detect(&vec![0u8; 4096], RATE), None);
    // Too long.
    let huge = vec![0u8; 64 * 1024 * 1024 + 2];
    assert!(error(&detect_request, &huge).contains("too long"));
    assert!(error(&embed_request(RATE, DID, NOW), &huge).contains("too long"));
    drop(huge);
    // Too short to hold a whole mark: the sweep and 84 bits of 50 ms.
    let whole = (0.6 * 44_100.0) as usize + 84 * 2205;
    let host = broadband(whole, RATE as f32, 4);
    let short = pcm(&host[..whole - 1]);
    assert!(error(&embed_request(RATE, DID, NOW), &short).contains("whole mark"));
    let (answer, marked) = embed(&pcm(&host), RATE, DID, NOW).unwrap();
    assert_eq!(
        detect(&marked, RATE).as_deref(),
        answer["payloadHash"].as_str()
    );
}
