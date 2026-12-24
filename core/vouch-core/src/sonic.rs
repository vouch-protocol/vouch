//! A mark in a sound that people do not hear.
//!
//! The mark is a short id written into a sound as very quiet tones. A program
//! can later find the id again, even after the sound was made smaller, played
//! through a speaker and recorded, or mixed with noise. It is the engine of
//! `mobile/sonic-dsp`, written into the core so every language uses the same
//! one. The numbers are the same, so a mark made here is found there, and the
//! other way round.
//!
//! # How it works
//!
//! 1. A rising sweep (1.5 to 3.5 kHz, 0.6 seconds) at the start says where the
//!    mark begins.
//! 2. Then 4 bytes of id and a 2-byte check value. Each half byte gets 3 extra
//!    bits that fix one wrong bit (a Hamming code), so 84 bits in all.
//! 3. Each bit lasts 50 ms. A bit is one of two tone pairs, in each of four
//!    pitch bands at once. Each tone is kept below what the sound around it
//!    hides from the ear.
//! 4. The 84 bits repeat until the sound ends.
//! 5. To find a mark, the core looks for the sweep in the first 4 seconds (up
//!    to 8 likely places). At each place it adds up every repeat in every band,
//!    tries each mix of bands, and keeps an id only when its check value is
//!    right.
//!
//! # The two rules
//!
//! Both go through `vouch_media_bytes`: a small JSON request, and the sound
//! beside it as raw bytes. The sound is 16-bit signed samples, low byte first,
//! one channel.
//!
//! ```text
//! watermarkEmbed  {"fn", "sampleRate", "did", "now"}
//!    -> {"watermarkId", "payloadHash", "audioHash"}, and the marked sound,
//!       as many bytes as went in
//! watermarkDetect {"fn", "sampleRate"}
//!    -> {"detected", "valid", "payloadHash", "reason"}
//! ```
//!
//! - `sampleRate` is a whole number: 44100 to 192000 to mark, 8000 to 192000
//!   to look.
//! - `now` is a protocol time. With the DID it makes the id:
//!   `watermarkId` is "sonic-" and the first 8 bytes of
//!   SHA-256(DID, ":", the time in whole milliseconds as 8 bytes, low first).
//!   The mark holds the first 4 bytes of SHA-256(`watermarkId`).
//!   `payloadHash` is SHA-256 of those 4 bytes, in hex: the key to look up the
//!   stored record.
//! - `audioHash` is SHA-256 of the sound before it was marked, in hex.
//! - `valid` is the same as `detected`: a mark whose check value is right was
//!   found. `reason` says why not, or is null.
//! - A sound to mark is at least one whole mark long: 0.6 seconds of sweep and
//!   84 bits of 50 ms, about 4.8 seconds. Any sound is at most 64 MiB.
//!
//! # Limits
//!
//! - A mark never names a signer. The id is 32 bits, so among about 77,000
//!   marked sounds two are likely to share one. Confirm a found id against a
//!   stored record, and never take it as proof by itself.
//! - Anyone can copy a mark into another sound, or add one. A mark is a hint
//!   that a record may exist. A signature is what shows who.
//! - A sound with no mark gives an id by chance about 3 times in 10,000
//!   (measured on 10,000 clips of speech, music, noise, tones and the mark's
//!   own shape with random bits). A found id is a reason to look up a record,
//!   never a reason to accept.
//! - Marking checks its own work: if the mark cannot be found again in the
//!   marked sound, the request is refused and the sound is not changed.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::fourier::Plan;
use crate::rule_request::object;

// The engine's fixed numbers. They are the numbers of `mobile/sonic-dsp`, and
// a mark is found only when both sides use the same ones.

/// How long one bit lasts, in milliseconds.
const CHIP_MS: f32 = 50.0;
/// The fewest samples the engine works on.
const MIN_SAMPLES: usize = 2048;
/// How far below the loudness of the sound a tone sits at least, in dB.
const CARRIER_DB_BELOW_RMS: f32 = -48.0;
/// How many pitch bands carry the bits.
const NUM_LAYERS: usize = 4;
/// Each band: two tones for a 0 bit, then two tones for a 1 bit (Hz). Every
/// tone is at least 300 Hz from every other.
const LAYER_BANDS: [(f32, f32, f32, f32); NUM_LAYERS] = [
    (800.0, 1100.0, 1400.0, 1700.0),
    (2000.0, 2400.0, 2800.0, 3200.0),
    (4500.0, 5200.0, 5900.0, 6600.0),
    (8500.0, 9500.0, 11000.0, 12500.0),
];
/// The opening sweep: how long, and from which pitch to which.
const CHIRP_MS: f32 = 600.0;
const CHIRP_F0: f32 = 1500.0;
const CHIRP_F1: f32 = 3500.0;
/// How much louder than the bit tones the sweep is.
const CHIRP_GAIN: f32 = 90.0;
/// The id the mark carries, and its check value, in bytes.
const ID_BYTES: usize = 4;
const CRC_BYTES: usize = 2;
/// 7 code bits for each half byte of id and check value.
const CODE_BITS: usize = (ID_BYTES + CRC_BYTES) * 2 * 7;
/// An id a sound can spell by itself. Its check value is 0000, so its code
/// bits are 28 ones and then 56 zeros: a sound whose high and low tones trade
/// places once reads as this id. A real id is a hash and is this one about
/// once in 4.3 billion, so it is never taken as a mark.
const STEP_ID: [u8; ID_BYTES] = [0xFF, 0xFF, 0x00, 0x00];
/// How many likely starts of the sweep are tried.
const CANDIDATES: usize = 8;

// What a request may ask for.

const MIN_EMBED_RATE: u64 = 44_100;
const MIN_DETECT_RATE: u64 = 8_000;
const MAX_RATE: u64 = 192_000;
/// The longest sound taken: 64 MiB of samples, about 12 minutes at 44.1 kHz.
const MAX_SOUND_BYTES: usize = 64 * 1024 * 1024;
const MAX_DID_BYTES: usize = 2048;

const NOT_FOUND: &str = "no mark was found";

fn refusal(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

// ---------------------------------------------------------------------------
// The two rules
// ---------------------------------------------------------------------------

/// The samples with the mark in them. As many bytes as went in.
pub(crate) fn watermark_embed_bytes(request: &Value, data: &[u8]) -> Result<(Value, Vec<u8>)> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "sampleRate", "did", "now"])?;
    let rate = sample_rate(members, MIN_EMBED_RATE)?;
    let did = members
        .get("did")
        .and_then(Value::as_str)
        .ok_or_else(|| refusal("\"did\" must be a DID"))?;
    if did.len() > MAX_DID_BYTES || !crate::credentials::is_did_text(did) {
        return Err(refusal("\"did\" must be a DID"));
    }
    let millis = now_millis(members)?;
    let samples = sound(data)?;
    let whole_mark = chirp_len(rate as f32) + CODE_BITS * chip_len(rate as f32);
    if samples.len() < whole_mark {
        return Err(refusal(format!(
            "the sound is too short to hold a whole mark: it needs at least {whole_mark} samples at this rate, about 4.8 seconds"
        )));
    }

    let watermark_id = watermark_id(did, millis);
    let id = mark_id(&watermark_id);
    let marked = float_to_pcm(&embed_v3(&samples, &id, rate as f32));
    if marked.len() != data.len() {
        return Err(refusal(
            "the marked sound has another length than the sound",
        ));
    }
    // Look for the mark in exactly the bytes the caller gets back.
    match detect_v3(&pcm_to_float(&marked), rate as f32, ID_BYTES) {
        Some(found) if found == id => {}
        _ => {
            return Err(refusal(
                "the mark could not be found again in the marked sound, so nothing was changed",
            ))
        }
    }
    let answer = json!({
        "watermarkId": watermark_id,
        "payloadHash": sha256_hex(&id),
        "audioHash": sha256_hex(data),
    });
    Ok((answer, marked))
}

/// Whether a mark is there, and its id. A mark never names a signer.
pub(crate) fn watermark_detect_bytes(request: &Value, data: &[u8]) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "sampleRate"])?;
    let rate = sample_rate(members, MIN_DETECT_RATE)?;
    let samples = sound(data)?;
    Ok(match detect_v3(&samples, rate as f32, ID_BYTES) {
        Some(id) => json!({
            "detected": true,
            "valid": true,
            "payloadHash": sha256_hex(&id),
            "reason": null,
        }),
        None => json!({
            "detected": false,
            "valid": false,
            "payloadHash": null,
            "reason": NOT_FOUND,
        }),
    })
}

/// `sampleRate`: a whole number from `lowest` to [`MAX_RATE`].
fn sample_rate(members: &Map<String, Value>, lowest: u64) -> Result<u32> {
    let wrong = || {
        refusal(format!(
            "\"sampleRate\" must be a whole number from {lowest} to {MAX_RATE}"
        ))
    };
    let rate = members
        .get("sampleRate")
        .and_then(Value::as_u64)
        .ok_or_else(wrong)?;
    if !(lowest..=MAX_RATE).contains(&rate) {
        return Err(wrong());
    }
    u32::try_from(rate).map_err(|_| wrong())
}

/// `now` as whole milliseconds since 1970, rounded down.
fn now_millis(members: &Map<String, Value>) -> Result<u64> {
    let text = members
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| refusal("\"now\" must be a protocol time"))?;
    let ns = crate::time::parse_protocol_time_ns(text)?;
    u64::try_from(ns.div_euclid(1_000_000)).map_err(|_| refusal("\"now\" must not be before 1970"))
}

/// The raw bytes as samples between -1 and 1.
fn sound(data: &[u8]) -> Result<Vec<f32>> {
    if !data.len().is_multiple_of(2) {
        return Err(refusal(
            "the sound must be whole 16-bit samples, so an even number of bytes",
        ));
    }
    if data.len() < MIN_SAMPLES * 2 {
        return Err(refusal(format!(
            "the sound is too short: it needs at least {MIN_SAMPLES} samples"
        )));
    }
    if data.len() > MAX_SOUND_BYTES {
        return Err(refusal(format!(
            "the sound is too long: at most {MAX_SOUND_BYTES} bytes"
        )));
    }
    Ok(pcm_to_float(data))
}

// ---------------------------------------------------------------------------
// The id
// ---------------------------------------------------------------------------

/// "sonic-" and 16 hex letters, from the DID and the time.
fn watermark_id(did: &str, millis: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(did.as_bytes());
    hasher.update(b":");
    hasher.update(millis.to_le_bytes());
    let hash = hasher.finalize();
    format!("sonic-{}", hex(&hash[..8]))
}

/// The 4 bytes the mark carries: the start of SHA-256 of the watermark id.
fn mark_id(watermark_id: &str) -> Vec<u8> {
    Sha256::digest(watermark_id.as_bytes())[..ID_BYTES].to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LETTERS[(b >> 4) as usize] as char);
        out.push(LETTERS[(b & 15) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Samples
// ---------------------------------------------------------------------------

fn pcm_to_float(pcm: &[u8]) -> Vec<f32> {
    pcm.chunks_exact(2)
        .map(|chunk| {
            let sample = i16::from_le_bytes([chunk[0], chunk[1]]);
            sample as f32 / 32768.0
        })
        .collect()
}

fn float_to_pcm(samples: &[f32]) -> Vec<u8> {
    let mut pcm = Vec::with_capacity(samples.len() * 2);
    for &s in samples {
        let clamped = s.clamp(-1.0, 1.0);
        let i16_val = (clamped * 32767.0) as i16;
        pcm.extend_from_slice(&i16_val.to_le_bytes());
    }
    pcm
}

fn chip_len(sample_rate: f32) -> usize {
    (CHIP_MS / 1000.0 * sample_rate) as usize
}

fn chirp_len(sample_rate: f32) -> usize {
    (CHIRP_MS / 1000.0 * sample_rate) as usize
}

fn compute_rms(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum: f32 = samples.iter().map(|s| s * s).sum();
    (sum / samples.len() as f32).sqrt()
}

fn hann_window(size: usize) -> Vec<f32> {
    if size < 2 {
        return vec![1.0; size];
    }
    (0..size)
        .map(|n| 0.5 * (1.0 - (2.0 * core::f32::consts::PI * n as f32 / (size - 1) as f32).cos()))
        .collect()
}

/// sin(2 pi f0 t) + sin(2 pi f1 t) for each sample of one bit.
fn tone_pair(f0: f32, f1: f32, len: usize, sample_rate: f32) -> Vec<f32> {
    (0..len)
        .map(|s| {
            let t = s as f32 / sample_rate;
            (2.0 * core::f32::consts::PI * f0 * t).sin()
                + (2.0 * core::f32::consts::PI * f1 * t).sin()
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The check value and the code that fixes one wrong bit
// ---------------------------------------------------------------------------

/// CRC-16/CCITT-FALSE (polynomial 0x1021, start 0xFFFF), high byte first.
fn crc16(data: &[u8]) -> [u8; 2] {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc.to_be_bytes()
}

/// 4 data bits to 7 code bits: d0 d1 d2 d3, then the three checks.
fn hamming74_encode(data: u8) -> u8 {
    let d0 = data & 1;
    let d1 = (data >> 1) & 1;
    let d2 = (data >> 2) & 1;
    let d3 = (data >> 3) & 1;
    let p0 = d0 ^ d1 ^ d3;
    let p1 = d0 ^ d2 ^ d3;
    let p2 = d1 ^ d2 ^ d3;
    d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4) | (p1 << 5) | (p2 << 6)
}

/// Every byte as two code words, low half first, one bit per entry.
fn hamming_encode_payload(payload: &[u8]) -> Vec<u8> {
    let mut code_bits = Vec::with_capacity(payload.len() * 14);
    for &byte in payload {
        for half in [byte & 0x0F, (byte >> 4) & 0x0F] {
            let code = hamming74_encode(half);
            for bit in 0..7 {
                code_bits.push((code >> bit) & 1);
            }
        }
    }
    code_bits
}

/// The 4 data bits whose code word agrees best with the soft values: the sign
/// of each is the bit, its size is how sure.
fn hamming74_soft_decode(rel: &[f32; 7]) -> u8 {
    let mut best_data = 0u8;
    let mut best_score = f32::MIN;
    for data in 0..16u8 {
        let cw = hamming74_encode(data);
        let mut score = 0.0f32;
        for (b, &r) in rel.iter().enumerate() {
            if (cw >> b) & 1 == 1 {
                score += r;
            } else {
                score -= r;
            }
        }
        if score > best_score {
            best_score = score;
            best_data = data;
        }
    }
    best_data
}

fn hamming_soft_decode_payload_n(soft: &[f32], payload_len: usize) -> Option<Vec<u8>> {
    if soft.len() < payload_len * 14 {
        return None;
    }
    let mut payload = Vec::with_capacity(payload_len);
    for byte_idx in 0..payload_len {
        let lo_start = byte_idx * 14;
        let mut lo_rel = [0.0f32; 7];
        let mut hi_rel = [0.0f32; 7];
        for b in 0..7 {
            lo_rel[b] = soft[lo_start + b];
            hi_rel[b] = soft[lo_start + 7 + b];
        }
        let lo = hamming74_soft_decode(&lo_rel);
        let hi = hamming74_soft_decode(&hi_rel);
        payload.push(lo | (hi << 4));
    }
    Some(payload)
}

// ---------------------------------------------------------------------------
// How quiet a tone must be
// ---------------------------------------------------------------------------

/// The loudest tone near `carrier_freq` that the sound itself hides. Keeps the
/// Fourier plan and the window between calls, since nearly every call has the
/// same length.
struct Masking {
    plan: Option<Plan>,
    window: Vec<f32>,
    re: Vec<f64>,
    im: Vec<f64>,
}

impl Masking {
    fn new() -> Masking {
        Masking {
            plan: None,
            window: Vec::new(),
            re: Vec::new(),
            im: Vec::new(),
        }
    }

    fn amplitude(&mut self, samples: &[f32], sample_rate: f32, carrier_freq: f32) -> f32 {
        let floor = compute_rms(samples) * 10.0_f32.powf(CARRIER_DB_BELOW_RMS / 20.0);
        let frame_size = 2048.min(samples.len());
        if frame_size < 256 {
            return floor;
        }
        let fft_size = frame_size.next_power_of_two();
        if self.plan.as_ref().map(Plan::len) != Some(fft_size) {
            self.plan = Plan::new(fft_size);
        }
        if self.window.len() != frame_size {
            self.window = hann_window(frame_size);
        }
        self.re.clear();
        self.re.resize(fft_size, 0.0);
        self.im.clear();
        self.im.resize(fft_size, 0.0);
        for ((to, &s), &w) in self.re.iter_mut().zip(samples).zip(&self.window) {
            *to = (s * w) as f64;
        }
        let transformed = match self.plan.as_ref() {
            Some(plan) => plan.forward(&mut self.re, &mut self.im),
            None => false,
        };
        if !transformed {
            return floor.max(0.0005);
        }

        let half = fft_size / 2;
        let freq_resolution = sample_rate / fft_size as f32;
        let carrier_bin = (carrier_freq / freq_resolution) as usize;
        let band_width = (500.0 / freq_resolution) as usize;
        // The sound within 1.5 kHz either side hides the tone.
        let masker_start = carrier_bin.saturating_sub(band_width * 3).max(1);
        let masker_end = (carrier_bin + band_width * 3).min(half);
        let masker_energy: f32 = (masker_start..masker_end)
            .map(|k| {
                let (r, i) = (self.re[k] as f32, self.im[k] as f32);
                r * r + i * i
            })
            .sum();
        let masker_amplitude =
            (masker_energy / masker_end.saturating_sub(masker_start).max(1) as f32).sqrt();
        // High tones are heard less, so they may sit closer to the sound.
        let masking_offset_db = if carrier_freq > 10000.0 {
            -42.0
        } else if carrier_freq > 4000.0 {
            -45.0
        } else {
            -48.0
        };
        let threshold = masker_amplitude * 10.0_f32.powf(masking_offset_db / 20.0);
        threshold.max(floor).max(0.0005)
    }
}

// ---------------------------------------------------------------------------
// The opening sweep
// ---------------------------------------------------------------------------

/// A sweep from 1.5 to 3.5 kHz that swells in and out.
fn gen_chirp(sample_rate: f32, amplitude: f32) -> Vec<f32> {
    let n = chirp_len(sample_rate);
    if n == 0 {
        return Vec::new();
    }
    let dur = n as f32 / sample_rate;
    let k = (CHIRP_F1 - CHIRP_F0) / dur;
    (0..n)
        .map(|i| {
            let t = i as f32 / sample_rate;
            let phase = 2.0 * core::f32::consts::PI * (CHIRP_F0 * t + 0.5 * k * t * t);
            let w = if n > 1 {
                0.5 - 0.5 * (2.0 * core::f32::consts::PI * i as f32 / (n as f32 - 1.0)).cos()
            } else {
                1.0
            };
            phase.sin() * amplitude * w
        })
        .collect()
}

/// Up to `k` places where the sweep may start, best first, each at least one
/// sweep apart. A place counts only when its match stands out from the rest
/// (2.5 times the typical match). The check value decides among them.
fn find_chirp_candidates(samples: &[f32], chirp: &[f32], k: usize) -> Vec<usize> {
    let ls = samples.len();
    let lt = chirp.len();
    if lt == 0 || ls < lt || k == 0 {
        return Vec::new();
    }
    let mut n = 1usize;
    while n < ls + lt {
        n <<= 1;
    }
    let Some(plan) = Plan::new(n) else {
        return Vec::new();
    };
    // The match at every shift at once: the sound's spectrum times the
    // mirror of the sweep's, turned back.
    let mut s_re = vec![0.0f64; n];
    let mut s_im = vec![0.0f64; n];
    for (to, &from) in s_re.iter_mut().zip(samples) {
        *to = from as f64;
    }
    let mut t_re = vec![0.0f64; n];
    let mut t_im = vec![0.0f64; n];
    for (to, &from) in t_re.iter_mut().zip(chirp) {
        *to = from as f64;
    }
    if !plan.forward(&mut s_re, &mut s_im) || !plan.forward(&mut t_re, &mut t_im) {
        return Vec::new();
    }
    for j in 0..n {
        let (a, b, c, d) = (s_re[j], s_im[j], t_re[j], t_im[j]);
        s_re[j] = a * c + b * d;
        s_im[j] = b * c - a * d;
    }
    drop(t_re);
    drop(t_im);
    if !plan.inverse(&mut s_re, &mut s_im) {
        return Vec::new();
    }
    let scale = 1.0 / n as f32;
    // The running sum of the sound's energy, in 64-bit numbers, so a quiet
    // stretch after a loud one is still measured as it is.
    let mut prefix = vec![0.0f64; ls + 1];
    for i in 0..ls {
        let x = samples[i] as f64;
        prefix[i + 1] = prefix[i] + x * x;
    }
    let t_norm = chirp.iter().map(|x| x * x).sum::<f32>().max(1e-12).sqrt();

    // The match at every shift, against the loudness there, and its typical size.
    let mut nc = vec![0.0f32; ls - lt + 1];
    let mut sumsq = 0.0f64;
    for m in 0..=(ls - lt) {
        let raw = (s_re[m] as f32) * scale;
        let local = (prefix[m + lt] - prefix[m]).max(1e-12).sqrt() as f32;
        let v = raw / (t_norm * local);
        nc[m] = v;
        sumsq += (v as f64) * (v as f64);
    }
    let floor = (sumsq / nc.len().max(1) as f64).sqrt() as f32;
    let gate = 2.5 * floor.max(1e-6);

    let mut order: Vec<usize> = (0..nc.len()).collect();
    order.sort_by(|&a, &b| {
        nc[b]
            .partial_cmp(&nc[a])
            .unwrap_or(core::cmp::Ordering::Equal)
    });
    let mut picks: Vec<usize> = Vec::with_capacity(k);
    for &m in &order {
        if nc[m] < gate {
            break;
        }
        if picks.iter().all(|&p| p.abs_diff(m) >= lt) {
            picks.push(m);
            if picks.len() >= k {
                break;
            }
        }
    }
    picks
}

// ---------------------------------------------------------------------------
// Marking
// ---------------------------------------------------------------------------

/// The sweep, then the id and its check value, repeated to the end.
fn embed_v3(samples: &[f32], payload: &[u8], sample_rate: f32) -> Vec<f32> {
    let mut framed = payload.to_vec();
    framed.extend_from_slice(&crc16(payload));
    let code_bits = hamming_encode_payload(&framed);
    if code_bits.is_empty() {
        return samples.to_vec();
    }
    let mut output = samples.to_vec();
    let rms = compute_rms(samples);
    let base_amp = if rms > 1e-6 {
        rms * 10.0_f32.powf(CARRIER_DB_BELOW_RMS / 20.0)
    } else {
        0.001
    };

    let chirp = gen_chirp(sample_rate, base_amp * CHIRP_GAIN);
    for (to, &c) in output.iter_mut().zip(&chirp) {
        *to += c;
    }

    let spc = chip_len(sample_rate);
    let pos0 = chirp.len();
    let avail_chips = output.len().saturating_sub(pos0) / spc.max(1);
    let reps = (avail_chips / code_bits.len()).max(1);
    // For each band, the tone pair of a 0 bit and of a 1 bit.
    let tones: Vec<[Vec<f32>; 2]> = LAYER_BANDS
        .iter()
        .map(|&(low0, low1, high0, high1)| {
            [
                tone_pair(low0, low1, spc, sample_rate),
                tone_pair(high0, high1, spc, sample_rate),
            ]
        })
        .collect();
    let mut masking = Masking::new();

    for rep in 0..reps {
        let rep_off = pos0 + rep * code_bits.len() * spc;
        for (layer, &(low0, low1, high0, high1)) in LAYER_BANDS.iter().enumerate() {
            if high1 > sample_rate / 2.0 {
                continue;
            }
            for (bit_idx, &bit) in code_bits.iter().enumerate() {
                let (f0, f1) = if bit == 1 {
                    (high0, high1)
                } else {
                    (low0, low1)
                };
                let cf = (f0 + f1) / 2.0;
                let cs = rep_off + bit_idx * spc;
                if cs >= output.len() {
                    break;
                }
                let ce = (cs + spc).min(output.len());
                let amp = masking.amplitude(&output[cs..ce], sample_rate, cf)
                    / (NUM_LAYERS as f32).sqrt();
                let pair = &tones[layer][usize::from(bit == 1)];
                for (to, &tone) in output[cs..ce].iter_mut().zip(pair) {
                    *to += tone * amp * 0.5;
                }
            }
        }
    }
    output
}

// ---------------------------------------------------------------------------
// Finding a mark
// ---------------------------------------------------------------------------

/// One band's view of one bit: how much the 1 tones are there, less how much
/// the 0 tones are. The sign is the bit, the size how sure.
fn layer_chip_soft(chip: &[f32], window: &[f32], high: &[f32], low: &[f32]) -> f32 {
    let (mut ch, mut cl) = (0.0f32, 0.0f32);
    for (s, &x) in chip.iter().enumerate() {
        let w = window.get(s).copied().unwrap_or(0.0);
        let xw = x * w;
        ch += xw * high.get(s).copied().unwrap_or(0.0);
        cl += xw * low.get(s).copied().unwrap_or(0.0);
    }
    ch - cl
}

/// What a decode needs and does not change.
struct Decoder<'a> {
    samples: &'a [f32],
    spc: usize,
    window: Vec<f32>,
    /// For each band in use: the tone pair of a 1 bit, then of a 0 bit.
    bands: Vec<(Vec<f32>, Vec<f32>)>,
    payload_len: usize,
    frame_len: usize,
    code_bits_len: usize,
}

impl Decoder<'_> {
    /// The id when the mark starts at `pos0` and its check value is right.
    fn decode_at(&self, pos0: usize) -> Option<Vec<u8>> {
        let (spc, code_bits_len) = (self.spc, self.code_bits_len);
        let n_layers = self.bands.len();
        let avail_chips = self.samples.len().saturating_sub(pos0) / spc;
        // Every bit must be in the sound at least once. A start too near the
        // end is skipped: a bit that is not there is never filled in.
        if avail_chips < code_bits_len {
            return None;
        }
        // Count a last repeat that is at least half there, but fold only
        // whole repeats, so every bit is counted the same number of times.
        let reps_round = ((avail_chips as f32 / code_bits_len as f32).round() as usize).max(1);
        let reps = if reps_round * code_bits_len <= avail_chips {
            reps_round
        } else {
            (avail_chips / code_bits_len).max(1)
        };
        let total_chips = reps * code_bits_len;

        // Every band's soft value for every time each bit was sent.
        let mut samples_lb: Vec<Vec<Vec<f32>>> = vec![vec![Vec::new(); code_bits_len]; n_layers];
        for (li, (high, low)) in self.bands.iter().enumerate() {
            for chip in 0..total_chips {
                let cs = pos0 + chip * spc;
                if cs + spc > self.samples.len() {
                    break;
                }
                let b = chip % code_bits_len;
                let v = layer_chip_soft(&self.samples[cs..cs + spc], &self.window, high, low);
                samples_lb[li][b].push(v);
            }
        }

        // Each band to one scale, then weighed by how well its repeats agree:
        // a band the channel spoiled disagrees with itself and counts little.
        let mut layer_mean = vec![vec![0.0f32; code_bits_len]; n_layers];
        let mut weights = vec![0.0f32; n_layers];
        for li in 0..n_layers {
            let mut ss = 0.0f32;
            let mut cnt = 0u32;
            for list in &samples_lb[li] {
                for &v in list {
                    ss += v * v;
                    cnt += 1;
                }
            }
            let rms = (ss / cnt.max(1) as f32).sqrt();
            let sc = 1.0 / rms.max(1e-20);
            for b in 0..code_bits_len {
                let list = &samples_lb[li][b];
                layer_mean[li][b] = if list.is_empty() {
                    0.0
                } else {
                    list.iter().map(|&v| v * sc).sum::<f32>() / list.len() as f32
                };
            }
            let mut var = 0.0f32;
            for b in 0..code_bits_len {
                for &v in &samples_lb[li][b] {
                    let d = v * sc - layer_mean[li][b];
                    var += d * d;
                }
            }
            var /= cnt.max(1) as f32;
            let sig: f32 = layer_mean[li].iter().map(|v| v * v).sum::<f32>() / code_bits_len as f32;
            weights[li] = sig / (var + 1e-3);
        }
        if weights.iter().cloned().fold(0.0f32, f32::max) <= 1e-12 {
            for w in weights.iter_mut() {
                *w = 1.0;
            }
        }

        // A band can agree with itself and still be wrong, so try every mix
        // of bands. Among the mixes whose check value is right, keep the one
        // that agrees best with its own code word.
        let mut best: Option<(Vec<u8>, f32)> = None;
        for mask in 1..(1usize << n_layers) {
            let mut soft = vec![0.0f32; code_bits_len];
            for li in 0..n_layers {
                if mask & (1 << li) == 0 {
                    continue;
                }
                for b in 0..code_bits_len {
                    soft[b] += weights[li] * layer_mean[li][b];
                }
            }
            let Some(frame) = hamming_soft_decode_payload_n(&soft, self.frame_len) else {
                continue;
            };
            let code = hamming_encode_payload(&frame);
            let (mut dot, mut mag) = (0.0f32, 0.0f32);
            for b in 0..code_bits_len.min(code.len()) {
                let cw = if code[b] == 1 { 1.0 } else { -1.0 };
                dot += soft[b] * cw;
                mag += soft[b].abs();
            }
            let score = if mag > 1e-20 { dot / mag } else { 0.0 };
            let id = &frame[..self.payload_len];
            let crc_ok = crc16(id) == [frame[self.payload_len], frame[self.payload_len + 1]];
            if crc_ok && id != STEP_ID && best.as_ref().is_none_or(|(_, s)| score > *s) {
                best = Some((id.to_vec(), score));
            }
        }
        best.map(|(id, _)| id)
    }
}

/// The id of the mark in the sound, when there is one whose check value is
/// right. None otherwise: never a guess.
fn detect_v3(samples: &[f32], sample_rate: f32, payload_len: usize) -> Option<Vec<u8>> {
    let chirp = gen_chirp(sample_rate, 1.0);
    let spc = chip_len(sample_rate);
    let frame_len = payload_len + CRC_BYTES;
    let code_bits_len = frame_len * 2 * 7;
    if payload_len == 0 || spc == 0 || chirp.is_empty() {
        return None;
    }
    let bands: Vec<(Vec<f32>, Vec<f32>)> = LAYER_BANDS
        .iter()
        .filter(|&&(_, _, _, high1)| high1 <= sample_rate / 2.0)
        .map(|&(low0, low1, high0, high1)| {
            (
                tone_pair(high0, high1, spc, sample_rate),
                tone_pair(low0, low1, spc, sample_rate),
            )
        })
        .collect();
    if bands.is_empty() {
        return None;
    }
    let decoder = Decoder {
        samples,
        spc,
        window: hann_window(spc),
        bands,
        payload_len,
        frame_len,
        code_bits_len,
    };
    // The sweep is at the very start, so look only near it: the first
    // 4 seconds, enough for the small delays a codec or a speaker adds.
    let search_limit = ((sample_rate * 4.0) as usize)
        .max(chirp.len() * 3)
        .min(samples.len());
    for start in find_chirp_candidates(&samples[..search_limit], &chirp, CANDIDATES) {
        if let Some(id) = decoder.decode_at(start + chirp.len()) {
            return Some(id);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_fixes_one_wrong_bit() {
        for data in 0..16u8 {
            let code = hamming74_encode(data);
            for bit in 0..7 {
                let mut rel = [0.0f32; 7];
                for (b, r) in rel.iter_mut().enumerate() {
                    *r = if (code >> b) & 1 == 1 { 1.0 } else { -1.0 };
                }
                rel[bit] = -rel[bit];
                assert_eq!(hamming74_soft_decode(&rel), data, "{data} {bit}");
            }
        }
    }

    #[test]
    fn the_check_value_is_ccitt_false() {
        // The standard check value of CRC-16/CCITT-FALSE.
        assert_eq!(crc16(b"123456789"), [0x29, 0xB1]);
        assert_eq!(crc16(b""), [0xFF, 0xFF]);
    }

    #[test]
    fn the_step_id_is_one_flip_in_the_code_bits() {
        let mut frame = STEP_ID.to_vec();
        frame.extend_from_slice(&crc16(&STEP_ID));
        assert_eq!(&frame[ID_BYTES..], [0, 0]);
        let code = hamming_encode_payload(&frame);
        assert!(code[..28].iter().all(|&b| b == 1));
        assert!(code[28..].iter().all(|&b| b == 0));
    }

    /// A mark made by the engine itself, on soft noise, at 44.1 kHz.
    fn marked_noise(id: &[u8]) -> Vec<f32> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let noise: Vec<f32> = (0..300_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ((state >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 0.02
            })
            .collect();
        embed_v3(&noise, id, 44_100.0)
    }

    #[test]
    fn a_sound_that_spells_the_step_id_has_no_mark() {
        // The control: the same sound with another id is found.
        let other = [0x99, 0xC7, 0x2E, 0x1F];
        assert_eq!(
            detect_v3(&marked_noise(&other), 44_100.0, ID_BYTES),
            Some(other.to_vec())
        );
        assert_eq!(detect_v3(&marked_noise(&STEP_ID), 44_100.0, ID_BYTES), None);
    }

    #[test]
    fn a_mark_cut_short_is_not_filled_in() {
        // Id 5a1a4f00 has check value 0000, so its last 42 code bits are 0.
        let id = [0x5A, 0x1A, 0x4F, 0x00];
        assert_eq!(crc16(&id), [0, 0]);
        let marked = marked_noise(&id);
        assert_eq!(detect_v3(&marked, 44_100.0, ID_BYTES), Some(id.to_vec()));
        // The sweep and only the first 42 bits: the rest would read as 0 and
        // spell the same id, if a missing bit were ever filled in.
        let whole = gen_chirp(44_100.0, 1.0).len() + 42 * chip_len(44_100.0);
        for keep in [whole, whole + 41 * chip_len(44_100.0)] {
            assert_eq!(
                detect_v3(&marked[..keep], 44_100.0, ID_BYTES),
                None,
                "{keep}"
            );
        }
    }

    #[test]
    fn a_mark_is_84_bits() {
        assert_eq!(CODE_BITS, 84);
        assert_eq!(hamming_encode_payload(&[0, 1, 2, 3, 4, 5]).len(), CODE_BITS);
    }

    #[test]
    fn silence_has_no_place_to_start() {
        let chirp = gen_chirp(44_100.0, 1.0);
        assert!(find_chirp_candidates(&vec![0.0; 200_000], &chirp, 8).is_empty());
        assert!(detect_v3(&vec![0.0; 300_000], 44_100.0, ID_BYTES).is_none());
    }

    #[test]
    fn a_sweep_is_found_where_it_starts() {
        let chirp = gen_chirp(44_100.0, 1.0);
        let mut samples = vec![0.0f32; 120_000];
        let at = 12_345;
        for (i, c) in chirp.iter().enumerate() {
            samples[at + i] += c * 0.1;
        }
        let picks = find_chirp_candidates(&samples, &chirp, 8);
        assert_eq!(picks.first(), Some(&at));
    }

    #[test]
    fn masking_never_drops_below_its_floor() {
        let mut masking = Masking::new();
        for len in [0usize, 10, 255, 256, 1000, 2048, 2205, 4096] {
            let samples: Vec<f32> = (0..len)
                .map(|i| ((i * 7919) % 200) as f32 / 1000.0)
                .collect();
            for cf in [950.0f32, 2200.0, 6250.0, 11750.0] {
                let a = masking.amplitude(&samples, 44_100.0, cf);
                assert!(a.is_finite());
                if len >= 256 {
                    assert!(a >= 0.0005, "{len} {cf} {a}");
                }
            }
        }
    }
}
