//! Sealed amounts that add up without being opened.
//!
//! A device seals the number of work units it used in a commitment. Nobody
//! can read the number back from the commitment. Commitments multiply, and
//! the product is a commitment to the sum. So an operator opens one total,
//! and a checker sees that it really is the sum of the sealed parts.
//!
//! The numbers live in the 2048-bit group of RFC 3526 (group 14). Its prime
//! is `p = 2q + 1`, where `q` is prime too:
//!
//! ```text
//! commit(m, r) = g^m * h^r mod p
//! commit(m1, r1) * commit(m2, r2) = commit(m1 + m2, r1 + r2 mod q)
//! ```
//!
//! `g` is 4. `h` comes from a SHA-512 hash of a fixed text, squared, so
//! nobody knows how to write `h` as a power of `g`. `r` is the blinding: a
//! secret random number above zero and below `q` that hides `m`.
//!
//! One record may seal at most 2^53 - 1 units. A number near `q` would act
//! like a negative number in a sum, so it is refused.
//!
//! This is the same as `vouch/profiles/pacing/_pedersen.py`. The big-number
//! arithmetic is written here by hand. A power always does every
//! multiplication, whatever its exponent, so the time it takes does not
//! follow the secret.
//!
//! Numbers travel as multibase text: `u` and then the shortest big-endian
//! bytes of the number in base64url with no padding. Only that one form is
//! read.

use std::sync::OnceLock;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CoreError, Result};
use crate::rule_request::{object, unknown_rule};

/// Every fixed reason this file gives. `limits.reasons` lists them. These
/// rules answer with a value or an error, never with a reason.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.commit`.
const RULES: &[&str] = &[
    "pacing.commit.commit",
    "pacing.commit.aggregate",
    "pacing.commit.aggregateBlindings",
    "pacing.commit.verifyOpening",
];

/// The largest number of units one record may seal, plus one. It is the
/// largest whole number a JSON number holds exactly, and far below `q`, so a
/// sum of records can never wrap around.
pub(crate) const MAX_MAGNITUDE: u64 = 1 << 53;

/// RFC 3526 group 14: a 2048-bit safe prime, written big end first.
const P_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
);

/// The text hashed to make the second generator `h`.
const H_DOMAIN: &[u8] = b"vouch-pacing-pedersen-h/v1";

/// 64-bit words in a number of the group. Word 0 is the lowest.
const LIMBS: usize = 32;

/// Bytes in a number of the group.
const BYTES: usize = LIMBS * 8;

/// Bits of the exponent used at each step of a power.
const WINDOW: usize = 4;

/// One number of up to 2048 bits, lowest word first.
type Limbs = [u64; LIMBS];

/// A table of `base^0` to `base^15`, in Montgomery form.
type Table = [Limbs; 1 << WINDOW];

/// A commitment: a number above zero and below `p`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Commitment(Limbs);

/// A blinding, or a sum of blindings. It is secret, so it is wiped when
/// dropped. It holds any number below 2^2048; [`commit`] and
/// [`verify_opening`] take only one above zero and below `q`.
#[derive(Clone)]
pub(crate) struct Blinding(Zeroizing<Limbs>);

impl Commitment {
    /// Read a commitment from its multibase text. It must be above zero and
    /// below `p`.
    pub(crate) fn from_text(text: &str) -> Result<Commitment> {
        let value = decode(text, "commitment")?;
        if is_zero(&value) || !less(&value, &group().p) {
            return Err(CoreError::Json(
                "a commitment must be above zero and below p".into(),
            ));
        }
        Ok(Commitment(*value))
    }

    /// The multibase text of the commitment.
    pub(crate) fn to_text(&self) -> String {
        encode(&self.0)
    }
}

impl Blinding {
    /// Read a blinding from its multibase text.
    pub(crate) fn from_text(text: &str) -> Result<Blinding> {
        Ok(Blinding(decode(text, "blinding")?))
    }

    /// The multibase text of the blinding. The text is secret too, so it is
    /// written straight into a buffer that is wiped when dropped.
    pub(crate) fn to_text(&self) -> Zeroizing<String> {
        let bytes = to_be_bytes(&self.0);
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(BYTES - 1);
        // "u" and at most 342 letters of base64 for 256 bytes.
        let mut text = Zeroizing::new(vec![0u8; 1 + (BYTES * 4).div_ceil(3)]);
        text[0] = b'u';
        let written = URL_SAFE_NO_PAD
            .encode_slice(&bytes[start..], &mut text[1..])
            .expect("the buffer holds the text of 256 bytes");
        text.truncate(1 + written);
        // The letters are base64, so they are always text. The bytes move
        // into the string without a copy.
        let letters = core::mem::take(&mut *text);
        Zeroizing::new(String::from_utf8(letters).expect("base64 is ASCII"))
    }

    /// True when the blinding can seal a number: above zero and below `q`.
    fn usable(&self) -> bool {
        !is_zero(&self.0) && less(&self.0, &group().q)
    }
}

/// A fresh blinding, above zero and below `q`, from the system's random
/// source. Every such number is as likely as any other.
pub(crate) fn random_blinding() -> Result<Blinding> {
    let mut below = group().q;
    below[0] -= 1; // q is odd, so this takes nothing from the next word
    let mut bytes = Zeroizing::new([0u8; BYTES]);
    // A try fails only when the number lands in the top 2^-60 of the range,
    // so 64 tries always do.
    for _ in 0..64 {
        crate::random::fill(&mut bytes[..])
            .map_err(|e| CoreError::Crypto(format!("no random bytes for a blinding: {e}")))?;
        bytes[0] &= 0x7f;
        let value = Zeroizing::new(from_be_bytes(&bytes[..]));
        if less(&value, &below) {
            let mut blinding = Zeroizing::new([0u64; LIMBS]);
            add_into(&value, &number(1), &mut blinding);
            return Ok(Blinding(blinding));
        }
    }
    Err(CoreError::Crypto(
        "the random source gave no usable blinding".into(),
    ))
}

/// Seal `magnitude` units under `blinding`. The magnitude must be below
/// [`MAX_MAGNITUDE`] and the blinding above zero and below `q`.
pub(crate) fn commit(magnitude: u64, blinding: &Blinding) -> Result<Commitment> {
    if magnitude >= MAX_MAGNITUDE {
        return Err(CoreError::Json(
            "magnitude must be below 2^53, the most one record may seal".into(),
        ));
    }
    if !blinding.usable() {
        return Err(CoreError::Json(
            "blinding must be above zero and below q".into(),
        ));
    }
    Ok(Commitment(group().seal(magnitude.into(), &blinding.0)))
}

/// Multiply commitments. The product is a commitment to the sum of the
/// sealed numbers, under the sum of the blindings. No commitments give the
/// number 1, as in Python.
pub(crate) fn aggregate<'a>(commitments: impl IntoIterator<Item = &'a Commitment>) -> Commitment {
    let group = group();
    let mut product = group.one;
    for commitment in commitments {
        product = group.mul(&product, &group.to_mont(&commitment.0));
    }
    Commitment(group.from_mont(&product))
}

/// Add blindings, wrapping at `q`, to match [`aggregate`].
pub(crate) fn aggregate_blindings<'a>(
    blindings: impl IntoIterator<Item = &'a Blinding>,
) -> Blinding {
    let q = &group().q;
    // Every working copy is wiped when it is dropped.
    let mut total = Zeroizing::new([0u64; LIMBS]);
    let mut part = Zeroizing::new([0u64; LIMBS]);
    let mut sum = Zeroizing::new([0u64; LIMBS]);
    for blinding in blindings {
        reduce_below_q_into(&blinding.0, q, &mut part);
        // Both are below q, so the sum is below 2q = p - 1 and fits.
        add_into(&total, &part, &mut sum);
        minus_if_not_below_into(&sum, q, &mut total);
    }
    Blinding(total)
}

/// True when `magnitude` and `blinding` open `commitment`. Anything that
/// cannot be checked is false.
///
/// `record_count` is how many record commitments were multiplied to make
/// `commitment`. The opened number may not be more than that many records
/// can hold, so a total cannot open to a number no honest records could add
/// up to.
pub(crate) fn verify_opening(
    commitment: &Commitment,
    magnitude: u128,
    blinding: &Blinding,
    record_count: u64,
) -> bool {
    if record_count < 1 {
        return false;
    }
    let most = u128::from(record_count) * u128::from(MAX_MAGNITUDE - 1);
    if magnitude > most || !blinding.usable() {
        return false;
    }
    // The most is below 2^117, far below q, so the magnitude is a whole
    // exponent of the group.
    group().seal(magnitude, &blinding.0) == commitment.0
}

/// The rules of `pacing.commit`, by the name after it.
pub(crate) fn group_commit_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "commit" => commit_json(request),
        "aggregate" => aggregate_json(request),
        "aggregateBlindings" => aggregate_blindings_json(request),
        "verifyOpening" => verify_opening_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"magnitude": 5, "blinding": "u..." | null}` to `{"commitment": "u...",
/// "blinding": "u..."}`. With no blinding, a fresh random one is drawn, and
/// the answer holds it so the caller can open the commitment later.
fn commit_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "magnitude", "blinding"])?;
    let magnitude = match members.get("magnitude") {
        None => return Err(CoreError::Json("\"magnitude\" is required".into())),
        Some(value) => magnitude_of(value)?,
    };
    let blinding = match members.get("blinding") {
        None | Some(Value::Null) => random_blinding()?,
        Some(Value::String(text)) => Blinding::from_text(text)?,
        Some(_) => {
            return Err(CoreError::Json(
                "\"blinding\" must be multibase text or null".into(),
            ))
        }
    };
    let commitment = commit(magnitude, &blinding)?;
    Ok(json!({ "commitment": commitment.to_text(), "blinding": blinding.to_text().as_str() }))
}

/// `{"commitments": ["u...", ...]}` to `{"commitment": "u..."}`.
fn aggregate_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "commitments"])?;
    let commitments = texts(members, "commitments")?
        .into_iter()
        .map(Commitment::from_text)
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({ "commitment": aggregate(&commitments).to_text() }))
}

/// `{"blindings": ["u...", ...]}` to `{"blinding": "u..."}`.
fn aggregate_blindings_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "blindings"])?;
    let blindings = texts(members, "blindings")?
        .into_iter()
        .map(Blinding::from_text)
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({ "blinding": aggregate_blindings(&blindings).to_text().as_str() }))
}

/// `{"commitment": "u...", "magnitude": 5, "blinding": "u...",
/// "recordCount": 1}` to `{"valid": bool}`. `recordCount` is 1 when left
/// out. A member that is there but cannot be read gives false, as Python's
/// `verify_opening` does. A member left out is an error.
fn verify_opening_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &["fn", "commitment", "magnitude", "blinding", "recordCount"],
    )?;
    for name in ["commitment", "magnitude", "blinding"] {
        if !members.contains_key(name) {
            return Err(CoreError::Json(format!("\"{name}\" is required")));
        }
    }
    let valid = (|| {
        let commitment = Commitment::from_text(members.get("commitment")?.as_str()?).ok()?;
        let magnitude = members.get("magnitude")?.as_u64()?;
        let blinding = Blinding::from_text(members.get("blinding")?.as_str()?).ok()?;
        let record_count = match members.get("recordCount") {
            None => 1,
            Some(value) => value.as_u64()?,
        };
        Some(verify_opening(
            &commitment,
            magnitude.into(),
            &blinding,
            record_count,
        ))
    })()
    .unwrap_or(false);
    Ok(json!({ "valid": valid }))
}

/// A magnitude from JSON: a whole number, zero or more, below
/// [`MAX_MAGNITUDE`].
fn magnitude_of(value: &Value) -> Result<u64> {
    let refuse = |why: &str| Err(CoreError::Json(format!("\"magnitude\" {why}")));
    match value {
        Value::Number(n) => match n.as_u64() {
            Some(magnitude) if magnitude < MAX_MAGNITUDE => Ok(magnitude),
            Some(_) => refuse("must be below 2^53, the most one record may seal"),
            None if n.as_i64().is_some() => refuse("must be zero or more"),
            None => refuse("must be a whole number"),
        },
        _ => refuse("must be a whole number"),
    }
}

/// A member that must be a list of texts.
fn texts<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Vec<&'a str>> {
    let refuse = || CoreError::Json(format!("\"{name}\" must be a list of multibase texts"));
    members
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(refuse)?
        .iter()
        .map(|value| value.as_str().ok_or_else(refuse))
        .collect()
}

/// The fixed numbers of the group, worked out once.
struct Group {
    /// The prime.
    p: Limbs,
    /// `(p - 1) / 2`, the order of the group the commitments live in.
    q: Limbs,
    /// `-1 / p` modulo 2^64, for Montgomery multiplication.
    n0: u64,
    /// `2^4096 mod p`, to move a number into Montgomery form.
    r2: Limbs,
    /// `2^2048 mod p`: the number 1 in Montgomery form.
    one: Limbs,
    /// Powers of `g`.
    g: Table,
    /// Powers of `h`.
    h: Table,
}

/// The group, worked out on first use.
fn group() -> &'static Group {
    static GROUP: OnceLock<Group> = OnceLock::new();
    GROUP.get_or_init(Group::new)
}

impl Group {
    fn new() -> Group {
        let p = from_hex(P_HEX);
        // p is odd, so (p - 1) / 2 is p with its bits moved down by one.
        let mut q = [0u64; LIMBS];
        for (i, word) in q.iter_mut().enumerate() {
            *word = (p[i] >> 1) | p.get(i + 1).map_or(0, |next| next << 63);
        }
        // 2^2048 - p, which is below p because p is above 2^2047.
        let one = sub(&[0u64; LIMBS], &p).0;
        let mut r2 = one;
        for _ in 0..BYTES * 8 {
            r2 = double_mod(&r2, &p);
        }
        let mut group = Group {
            p,
            q,
            n0: neg_inverse(p[0]),
            r2,
            one,
            g: [[0u64; LIMBS]; 1 << WINDOW],
            h: [[0u64; LIMBS]; 1 << WINDOW],
        };
        group.g = group.table(&number(4));
        let h = group.derive_h();
        group.h = group.table(&h);
        group
    }

    /// The second generator: SHA-512 of the domain text and a counter, until
    /// there are 256 bytes, read as a number modulo `p` (at least 2), then
    /// squared.
    fn derive_h(&self) -> Limbs {
        let mut material = Vec::with_capacity(BYTES + 64);
        let mut counter: u32 = 0;
        while material.len() < BYTES {
            let mut hash = Sha512::new();
            hash.update(H_DOMAIN);
            hash.update(counter.to_be_bytes());
            material.extend_from_slice(&hash.finalize());
            counter += 1;
        }
        // Below 2^2048, which is below 2p, so one subtraction is enough.
        let mut candidate = minus_if_not_below(&from_be_bytes(&material[..BYTES]), &self.p);
        if less(&candidate, &number(2)) {
            candidate = number(2);
        }
        let candidate = self.to_mont(&candidate);
        self.from_mont(&self.mul(&candidate, &candidate))
    }

    /// `base^0` to `base^15` in Montgomery form. `base` is below `p`.
    fn table(&self, base: &Limbs) -> Table {
        let mut table = [self.one; 1 << WINDOW];
        table[1] = self.to_mont(base);
        for i in 2..table.len() {
            table[i] = self.mul(&table[i - 1], &table[1]);
        }
        table
    }

    /// `g^magnitude * h^blinding mod p`. Every step squares four times and
    /// multiplies twice, over all 2048 bits of both exponents, so the time
    /// does not follow either one.
    fn seal(&self, magnitude: u128, blinding: &Limbs) -> Limbs {
        let mut exponent = Zeroizing::new([0u64; LIMBS]);
        exponent[0] = magnitude as u64;
        exponent[1] = (magnitude >> 64) as u64;
        let mut acc = Zeroizing::new(self.one);
        let mut entry = Zeroizing::new([0u64; LIMBS]);
        // Every step writes into these wiped buffers, so no power of `h` to
        // a part of the blinding is left in a copy.
        let mut t = Zeroizing::new([0u64; LIMBS + 2]);
        let mut spare = Zeroizing::new([0u64; LIMBS]);
        for step in (0..BYTES * 8 / WINDOW).rev() {
            for _ in 0..WINDOW {
                self.product(&acc, &acc, &mut t);
                self.reduce_into(&mut t, &mut spare, &mut acc);
            }
            lookup_into(&self.g, window(&exponent, step), &mut entry);
            self.product(&acc, &entry, &mut t);
            self.reduce_into(&mut t, &mut spare, &mut acc);
            lookup_into(&self.h, window(blinding, step), &mut entry);
            self.product(&acc, &entry, &mut t);
            self.reduce_into(&mut t, &mut spare, &mut acc);
        }
        self.from_mont(&acc)
    }

    /// `x * R mod p`. `x` is below `p`.
    fn to_mont(&self, x: &Limbs) -> Limbs {
        self.mul(x, &self.r2)
    }

    /// `x / R mod p`.
    #[allow(clippy::wrong_self_convention)] // the pair of to_mont
    fn from_mont(&self, x: &Limbs) -> Limbs {
        self.mul(x, &number(1))
    }

    /// Montgomery multiplication: `a * b / 2^2048 mod p`, for `a` and `b`
    /// below `p`. The answer is below `p`. The same steps run for every
    /// input.
    fn mul(&self, a: &Limbs, b: &Limbs) -> Limbs {
        let mut t = Zeroizing::new([0u64; LIMBS + 2]);
        let mut spare = Zeroizing::new([0u64; LIMBS]);
        let mut out = [0u64; LIMBS];
        self.product(a, b, &mut t);
        self.reduce_into(&mut t, &mut spare, &mut out);
        out
    }

    /// The first part of [`Group::mul`]: `a * b / 2^2048`, below `2p`, in
    /// `t`.
    fn product(&self, a: &Limbs, b: &Limbs, t: &mut [u64; LIMBS + 2]) {
        let p = &self.p;
        t.fill(0);
        for &word in b.iter() {
            let mut carry = 0u64;
            for j in 0..LIMBS {
                let s = u128::from(t[j]) + u128::from(a[j]) * u128::from(word) + u128::from(carry);
                t[j] = s as u64;
                carry = (s >> 64) as u64;
            }
            let s = u128::from(t[LIMBS]) + u128::from(carry);
            t[LIMBS] = s as u64;
            t[LIMBS + 1] = (s >> 64) as u64;

            let m = t[0].wrapping_mul(self.n0);
            let s = u128::from(t[0]) + u128::from(m) * u128::from(p[0]);
            let mut carry = (s >> 64) as u64;
            for j in 1..LIMBS {
                let s = u128::from(t[j]) + u128::from(m) * u128::from(p[j]) + u128::from(carry);
                t[j - 1] = s as u64;
                carry = (s >> 64) as u64;
            }
            let s = u128::from(t[LIMBS]) + u128::from(carry);
            t[LIMBS - 1] = s as u64;
            t[LIMBS] = t[LIMBS + 1] + ((s >> 64) as u64);
        }
    }

    /// The second part: `t` is below `2p`. Take `p` away unless that goes
    /// below zero, and write the answer into `out`. `spare` holds the
    /// difference. `t` and `spare` are wiped after.
    fn reduce_into(&self, t: &mut [u64; LIMBS + 2], spare: &mut Limbs, out: &mut Limbs) {
        let low: &Limbs = t[..LIMBS].try_into().expect("t holds LIMBS + 2 words");
        let borrow = sub_into(low, &self.p, spare);
        let (_, under) = t[LIMBS].overflowing_sub(borrow);
        select_into(mask(under), low, spare, out);
        t.zeroize();
        spare.zeroize();
    }
}

/// A number below 2^64 as a number of the group.
fn number(n: u64) -> Limbs {
    let mut out = [0u64; LIMBS];
    out[0] = n;
    out
}

/// All ones when `flag` is true, else zero.
fn mask(flag: bool) -> u64 {
    core::hint::black_box(u64::from(flag)).wrapping_neg()
}

/// `a` where `mask` is all ones, `b` where it is zero.
fn select(mask: u64, a: &Limbs, b: &Limbs) -> Limbs {
    let mut out = [0u64; LIMBS];
    select_into(mask, a, b, &mut out);
    out
}

/// The same, written into `out`, so a secret answer goes only where the
/// caller keeps it.
fn select_into(mask: u64, a: &Limbs, b: &Limbs, out: &mut Limbs) {
    for i in 0..LIMBS {
        out[i] = (a[i] & mask) | (b[i] & !mask);
    }
}

/// `table[index]`, read by looking at every entry, so the time does not
/// show which one.
#[cfg(test)]
fn lookup(table: &Table, index: u64) -> Limbs {
    let mut out = [0u64; LIMBS];
    lookup_into(table, index, &mut out);
    out
}

/// The same, written into `out`.
fn lookup_into(table: &Table, index: u64, out: &mut Limbs) {
    out.fill(0);
    for (i, entry) in table.iter().enumerate() {
        let diff = (i as u64) ^ index;
        let differs = (diff | diff.wrapping_neg()) >> 63;
        let keep = core::hint::black_box(differs).wrapping_sub(1);
        for j in 0..LIMBS {
            out[j] |= entry[j] & keep;
        }
    }
}

/// The four bits of `exponent` at step `step` (step 0 is the lowest).
fn window(exponent: &Limbs, step: usize) -> u64 {
    let bit = step * WINDOW;
    (exponent[bit / 64] >> (bit % 64)) & ((1 << WINDOW) - 1)
}

/// `a + b` and the carry out of the top word.
fn add(a: &Limbs, b: &Limbs) -> (Limbs, u64) {
    let mut out = [0u64; LIMBS];
    let carry = add_into(a, b, &mut out);
    (out, carry)
}

/// `a + b` written into `out`, and the carry out of the top word.
fn add_into(a: &Limbs, b: &Limbs, out: &mut Limbs) -> u64 {
    let mut carry = 0u64;
    for i in 0..LIMBS {
        let s = u128::from(a[i]) + u128::from(b[i]) + u128::from(carry);
        out[i] = s as u64;
        carry = (s >> 64) as u64;
    }
    carry
}

/// `a - b` modulo 2^2048, and 1 when `b` was larger.
fn sub(a: &Limbs, b: &Limbs) -> (Limbs, u64) {
    let mut out = [0u64; LIMBS];
    let borrow = sub_into(a, b, &mut out);
    (out, borrow)
}

/// `a - b` modulo 2^2048 written into `out`, and 1 when `b` was larger.
fn sub_into(a: &Limbs, b: &Limbs, out: &mut Limbs) -> u64 {
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let d = u128::from(a[i])
            .wrapping_sub(u128::from(b[i]))
            .wrapping_sub(u128::from(borrow));
        out[i] = d as u64;
        borrow = ((d >> 64) as u64) & 1;
    }
    borrow
}

/// True when `a < b`. Only the borrow of `a - b` is kept, never the
/// difference, so a secret leaves no copy here.
fn less(a: &Limbs, b: &Limbs) -> bool {
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let d = u128::from(a[i])
            .wrapping_sub(u128::from(b[i]))
            .wrapping_sub(u128::from(borrow));
        borrow = ((d >> 64) as u64) & 1;
    }
    borrow == 1
}

/// True when `a` is zero.
fn is_zero(a: &Limbs) -> bool {
    a.iter().fold(0, |acc, word| acc | word) == 0
}

/// `a - m` when `a` is at least `m`, else `a`, the same steps either way.
fn minus_if_not_below(a: &Limbs, m: &Limbs) -> Limbs {
    let mut out = [0u64; LIMBS];
    minus_if_not_below_into(a, m, &mut out);
    out
}

/// The same, written into `out`. The difference is wiped, so no copy of a
/// secret is left behind.
fn minus_if_not_below_into(a: &Limbs, m: &Limbs, out: &mut Limbs) {
    let mut d = Zeroizing::new([0u64; LIMBS]);
    let borrow = sub_into(a, m, &mut d);
    select_into(mask(borrow == 1), a, &d, out);
}

/// `a mod q`, for any `a` below 2^2048.
#[cfg(test)]
fn reduce_below_q(a: &Limbs, q: &Limbs) -> Limbs {
    let mut out = [0u64; LIMBS];
    reduce_below_q_into(a, q, &mut out);
    out
}

/// `a mod q` written into `out`, for any `a` below 2^2048. That is below
/// 3q, so two subtractions are enough, and both always run.
fn reduce_below_q_into(a: &Limbs, q: &Limbs, out: &mut Limbs) {
    let mut once = Zeroizing::new([0u64; LIMBS]);
    minus_if_not_below_into(a, q, &mut once);
    minus_if_not_below_into(&once, q, out);
}

/// `2a mod p`, for `a` below `p`.
fn double_mod(a: &Limbs, p: &Limbs) -> Limbs {
    let (twice, carry) = add(a, a);
    let (d, borrow) = sub(&twice, p);
    // 2a is at least p when the doubling carried out, or when taking p away
    // did not go below zero.
    select(mask(carry == 1 || borrow == 0), &d, &twice)
}

/// `-1 / x` modulo 2^64, for odd `x`.
fn neg_inverse(x: u64) -> u64 {
    // Each step doubles the number of correct low bits: 1, 2, 4, ... 64.
    let mut inverse: u64 = 1;
    for _ in 0..6 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(x.wrapping_mul(inverse)));
    }
    inverse.wrapping_neg()
}

/// A number from at most 256 big-endian bytes.
fn from_be_bytes(bytes: &[u8]) -> Limbs {
    debug_assert!(bytes.len() <= BYTES);
    let mut out = [0u64; LIMBS];
    for (i, byte) in bytes.iter().rev().enumerate() {
        out[i / 8] |= u64::from(*byte) << ((i % 8) * 8);
    }
    out
}

/// The 256 big-endian bytes of a number.
fn to_be_bytes(value: &Limbs) -> Zeroizing<[u8; BYTES]> {
    let mut out = Zeroizing::new([0u8; BYTES]);
    for (i, word) in value.iter().enumerate() {
        let at = BYTES - 8 * (i + 1);
        out[at..at + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// A number from fixed hex text, big end first.
fn from_hex(hex: &str) -> Limbs {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("fixed hex text"))
        .collect();
    from_be_bytes(&bytes)
}

/// The multibase text of a number: `u` and the shortest big-endian bytes
/// (one byte for zero) in base64url with no padding, as Python writes it.
fn encode(value: &Limbs) -> String {
    let bytes = to_be_bytes(value);
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(BYTES - 1);
    crate::robotics::mb64(&bytes[start..])
}

/// A number from its multibase text, in the one form [`encode`] writes.
fn decode(text: &str, what: &str) -> Result<Zeroizing<Limbs>> {
    let refuse = |why: &str| CoreError::Json(format!("the {what} {why}"));
    let body = text
        .strip_prefix('u')
        .ok_or_else(|| refuse("must be multibase text that starts with \"u\""))?;
    // 256 bytes are 342 letters of base64url.
    if body.len() > 342 {
        return Err(refuse("is longer than 2048 bits"));
    }
    let bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| refuse("is not base64url with no padding"))?,
    );
    if bytes.is_empty() || bytes.len() > BYTES {
        return Err(refuse("must hold 1 to 256 bytes"));
    }
    if bytes.len() > 1 && bytes[0] == 0 {
        return Err(refuse("must be written in its shortest form"));
    }
    Ok(Zeroizing::new(from_be_bytes(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn q_is_half_of_p_less_one() {
        let g = group();
        let (twice, carry) = add(&g.q, &g.q);
        assert_eq!(carry, 0);
        assert_eq!(add(&twice, &number(1)).0, g.p);
        assert_eq!(g.n0.wrapping_mul(g.p[0]), u64::MAX, "n0 * p = -1 mod 2^64");
    }

    #[test]
    fn montgomery_form_goes_both_ways() {
        let g = group();
        let minus_one = sub(&g.p, &number(1)).0;
        for value in [
            number(0),
            number(1),
            number(2),
            number(u64::MAX),
            g.q,
            minus_one,
        ] {
            assert_eq!(g.from_mont(&g.to_mont(&value)), value);
        }
        // (p - 1)^2 = 1 mod p.
        let m = g.to_mont(&minus_one);
        assert_eq!(g.from_mont(&g.mul(&m, &m)), number(1));
        // 3 * 5 = 15.
        let product = g.mul(&g.to_mont(&number(3)), &g.to_mont(&number(5)));
        assert_eq!(g.from_mont(&product), number(15));
        // R^2 / R / R = 1.
        assert_eq!(g.from_mont(&g.from_mont(&g.r2)), number(1));
    }

    #[test]
    fn lookup_and_mask_pick_one_entry() {
        let mut table = [[0u64; LIMBS]; 1 << WINDOW];
        for (i, entry) in table.iter_mut().enumerate() {
            entry[0] = 100 + i as u64;
            entry[LIMBS - 1] = i as u64;
        }
        for i in 0..16 {
            assert_eq!(lookup(&table, i), table[i as usize]);
        }
        assert_eq!(mask(true), u64::MAX);
        assert_eq!(mask(false), 0);
    }

    #[test]
    fn the_second_generator_is_the_one_python_derives() {
        // From vouch/profiles/pacing/_pedersen.py: encode(H).
        let h = "uSqr6C3LXiDyhXhz3YUp-4AYySdPK9F0KhXn6nKaHGtRNWFfXZNI6iOr7NFfcGCASECP_fHACOzanvdYu0kMTBc8MqbsAYMycw8Oj4NeIzRIiGwFixlMGzrxm0d_ayk8yz1JJDav2yCc60IcphgzVJqrmZynCKKt5LNKftCIu9TFp_hugv_lQ8NB8Q3QXQW-kX91GgSOe5S2EzSfeLDAZm2lwl9nWB3BOJhyA7V6laYvv1dG8ToTp2l4Hskhr-oL4QrsvdZuSlY6pNhRXb1MG4v_0Tbh1U2qKgVdLqZT3_Ck1mKF5yplVyeLJTiEBaEamMLyImi1XjhdTDOz23UiZ9Q";
        let g = group();
        assert_eq!(encode(&g.from_mont(&g.h[1])), h);
        assert_eq!(encode(&g.from_mont(&g.g[1])), "uBA");
    }

    #[test]
    fn small_powers() {
        let g = group();
        let h = g.from_mont(&g.h[1]);
        assert_eq!(g.seal(0, &number(0)), number(1));
        assert_eq!(g.seal(0, &number(1)), h);
        assert_eq!(g.seal(1, &number(0)), number(4));
        assert_eq!(g.seal(2, &number(0)), number(16));
        assert_eq!(g.seal(31, &number(0)), number(1 << 62));
        // h is a square, so h^q = 1 and h^(q + 1) = h.
        assert_eq!(g.seal(0, &g.q), number(1));
        assert_eq!(g.seal(0, &add(&g.q, &number(1)).0), h);
    }

    #[test]
    fn reduce_below_q_takes_every_large_value_down() {
        let g = group();
        let all_ones = [u64::MAX; LIMBS];
        let reduced = reduce_below_q(&all_ones, &g.q);
        assert!(less(&reduced, &g.q));
        let (twice_q, _) = add(&g.q, &g.q);
        assert_eq!(add(&reduced, &twice_q).0, all_ones);
        assert_eq!(reduce_below_q(&g.q, &g.q), number(0));
        assert_eq!(reduce_below_q(&twice_q, &g.q), number(0));
        assert_eq!(reduce_below_q(&number(7), &g.q), number(7));
    }

    #[test]
    fn decode_reads_only_the_shortest_form() {
        assert_eq!(*decode("uAQ", "x").unwrap(), number(1));
        assert_eq!(*decode("uAA", "x").unwrap(), number(0));
        for bad in [
            "", "u", "AQ", "zAQ", "UAQ", "uAQ==", "uAQ=", "uAAE", "uAAA", "uAR", "uA", "uA$Q",
            "u+/8", "u AQ", "uAQ\n", "uAQ ",
        ] {
            assert!(decode(bad, "x").is_err(), "{bad:?} should be refused");
        }
        let longest = format!("u{}", URL_SAFE_NO_PAD.encode([0xffu8; 256]));
        assert_eq!(*decode(&longest, "x").unwrap(), [u64::MAX; LIMBS]);
        let too_long = format!("u{}", URL_SAFE_NO_PAD.encode([0x01u8; 257]));
        assert!(decode(&too_long, "x").is_err());
    }

    #[test]
    fn encode_matches_python() {
        assert_eq!(encode(&number(0)), "uAA");
        assert_eq!(encode(&number(1)), "uAQ");
        assert_eq!(encode(&number(256)), "uAQA");
        // From Python: encode(Q).
        let q = "uf__________kh-1RELRhGmJjMUXAbg5olIEnBEUz5joBBd9THYnNkSilBDzHGgJu98qM2eadIY2YFYU2-S-KG6fwmra2qOEi8kLauzEvP2N6JiF00xv2tYX_rlt6A1v29xw1_a1Ez9LXT5IIviWP8ySUMyj2ci2e4QA-XFCx34LMbSQbDirpzTSLH9R-kmevwbKuke5R1ssOMXmrEEKpXc9qlIO4S0s2s4YapyVeTAJ4ujYEZQwQvhlILyMXG2cd8c87lgwHQwHNk8HRdgPRR9rirvg3pilk7xXl-0qsC4wcyqS-dUq1corpEwxMfQKICrlHLUVWVTR__________w";
        assert_eq!(encode(&group().q), q);
    }

    #[test]
    fn a_blinding_is_written_as_any_number_is() {
        let values = [
            number(0),
            number(1),
            number(256),
            group().q,
            [u64::MAX; LIMBS],
        ];
        for value in values {
            let blinding = Blinding(Zeroizing::new(value));
            assert_eq!(blinding.to_text().as_str(), encode(&value));
        }
        let fresh = random_blinding().unwrap();
        let text = fresh.to_text();
        assert_eq!(*Blinding::from_text(&text).unwrap().0, *fresh.0);
    }

    #[test]
    fn random_blindings_are_usable_and_differ() {
        let a = random_blinding().unwrap();
        let b = random_blinding().unwrap();
        assert!(a.usable() && b.usable());
        assert_ne!(*a.0, *b.0);
    }

    /// The shared vectors, which Python writes. They go through the
    /// `pacing.commit` rules, the JSON entry every SDK reaches, so each
    /// language gets these exact bytes.
    #[test]
    fn the_shared_vectors() {
        let vector: Value =
            serde_json::from_str(include_str!("../../../test-vectors/pacing/vector.json")).unwrap();
        let sealed = &vector["commit"];
        let call = |name: &str, request: Value| {
            let mut request = request.as_object().unwrap().clone();
            request.insert("fn".into(), json!(format!("pacing.commit.{name}")));
            group_commit_rule(name, &Value::Object(request))
        };
        let list = |v: &Value| v.as_array().unwrap().clone();

        for one in list(&sealed["commit"]) {
            let request = json!({"magnitude": one["magnitude"], "blinding": one["blinding"]});
            let made = call("commit", request).unwrap();
            assert_eq!(made["commitment"], one["commitment"]);
            assert_eq!(made["blinding"], one["blinding"]);
        }
        for one in list(&sealed["refused"]) {
            let request = json!({"magnitude": one["magnitude"], "blinding": one["blinding"]});
            assert!(call("commit", request).is_err(), "{}", one["name"]);
        }
        for sum in [&sealed["aggregate"], &sealed["emptyAggregate"]] {
            let made = call("aggregate", json!({"commitments": sum["commitments"]})).unwrap();
            assert_eq!(made["commitment"], sum["commitment"]);
        }
        let sum = &sealed["aggregate"];
        let made = call("aggregateBlindings", json!({"blindings": sum["blindings"]})).unwrap();
        assert_eq!(made["blinding"], sum["blinding"]);
        for one in list(&sealed["unsummed"]) {
            let request = json!({"commitments": one["commitments"]});
            assert!(call("aggregate", request).is_err(), "{}", one["name"]);
        }
        for one in list(&sealed["openings"]) {
            let request = json!({
                "commitment": one["commitment"], "magnitude": one["magnitude"],
                "blinding": one["blinding"], "recordCount": one["recordCount"],
            });
            let made = call("verifyOpening", request).unwrap();
            assert_eq!(made["valid"], one["valid"], "{}", one["name"]);
        }
    }
}
