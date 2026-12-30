//! An identity inside a C2PA manifest, checked round by round.
//!
//! Each test builds a real manifest store by hand (JUMBF boxes, a COSE
//! signature, a certificate), puts it in a file, and plays the host: it
//! answers what `c2paStep` asks for. Then it attacks: a changed signature,
//! the wrong key, a store the reader does not see, a second read that
//! differs, an identity copied to another manifest, answers nobody asked for,
//! and text that does not parse.
#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use std::collections::BTreeMap;
use std::sync::Mutex;

use vouch_core::keys::Ed25519KeyPair;
use vouch_core::media_identity::COVENANT_TAKEN_OUT;
use vouch_core::media_rules::{bytes_json, rules_json};
use vouch_core::multikey::encode_mldsa_public;
use vouch_core::pq::{MlDsaKeyPair, MlDsaLevel};

const LABEL: &str = "urn:c2pa:0f6c7c53-1111-4f7a-9a2a-6a7f1f3e9a01";
const NOW: &str = "2026-12-24T10:00:00Z";
const LATER: &str = "2026-12-24T10:05:00Z";
const REMOTE: &str = "the C2PA manifest is stored outside the file; only manifests embedded in \
                      the file are read, and nothing is fetched";

// -- each identity's ML-DSA key ----------------------------------------------

/// The ML-DSA key of each test identity (by its DID), made once: (secret,
/// public). Every one is pinned by the host's verifier, as a verifier pins a
/// did:key issuer's ML-DSA key.
static MLDSA: Mutex<BTreeMap<String, (Vec<u8>, Vec<u8>)>> = Mutex::new(BTreeMap::new());

fn mldsa_of(did: &str) -> (Vec<u8>, Vec<u8>) {
    MLDSA
        .lock()
        .unwrap()
        .entry(did.to_string())
        .or_insert_with(|| {
            let pair = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
            (pair.secret_key().to_vec(), pair.public_key())
        })
        .clone()
}

/// The identity's ML-DSA key as `identityBind` takes it.
fn with_mldsa(mut req: Value) -> Value {
    let (secret, public) = mldsa_of(req["did"].as_str().unwrap());
    req["mldsaSecretKey"] = json!(STANDARD.encode(secret));
    req["mldsaPublicKey"] = json!(STANDARD.encode(public));
    req
}

/// Every ML-DSA key made so far, as `c2paStep` takes pinned keys.
fn pinned() -> Value {
    let keys = MLDSA.lock().unwrap();
    Value::Object(
        keys.iter()
            .map(|(did, (_, public))| (did.clone(), json!(encode_mldsa_public(public).unwrap())))
            .collect(),
    )
}

// -- DER, CBOR and JUMBF, written by hand ------------------------------------

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    match n {
        0..=0x7f => out.push(n as u8),
        0x80..=0xff => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

const ED_OID: &[u8] = &[0x2b, 0x65, 0x70];
const EC_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

fn bits(bytes: &[u8]) -> Vec<u8> {
    let mut b = vec![0];
    b.extend_from_slice(bytes);
    tlv(0x03, &b)
}

fn ed_spki(public: &[u8]) -> Vec<u8> {
    seq(&[seq(&[tlv(0x06, ED_OID)]), bits(public)])
}

fn ec_spki() -> Vec<u8> {
    let mut point = vec![4];
    point.extend([7u8; 64]);
    seq(&[seq(&[tlv(0x06, EC_OID), tlv(0x06, P256_OID)]), bits(&point)])
}

fn rsa_spki(modulus_bytes: usize) -> Vec<u8> {
    let mut n = vec![0, 0xc1];
    n.extend(vec![5u8; modulus_bytes - 1]);
    let key = seq(&[tlv(0x02, &n), tlv(0x02, &[1, 0, 1])]);
    seq(&[seq(&[tlv(0x06, RSA_OID), tlv(0x05, &[])]), bits(&key)])
}

/// A certificate for `spki`, signed by a throwaway CA. The serial is 4660.
fn certificate(spki: Vec<u8>) -> Vec<u8> {
    certificate_from(spki, b"260101000000Z", b"\x13\x05probe")
}

/// The same, valid from `not_before` (a UTCTime) and with `common_name`
/// (a whole DER string) as its subject.
fn certificate_from(spki: Vec<u8>, not_before: &[u8], common_name: &[u8]) -> Vec<u8> {
    let ca = Ed25519KeyPair::from_seed(&[9; 32]);
    let alg = seq(&[tlv(0x06, ED_OID)]);
    let validity = seq(&[tlv(0x17, not_before), tlv(0x17, b"280101000000Z")]);
    let pair = seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), common_name.to_vec()]);
    let name = seq(&[tlv(0x31, &pair)]);
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[0x12, 0x34]),
        alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
    ]);
    let signature = ca.sign(&tbs);
    seq(&[tbs, alg, bits(&signature)])
}

fn head(major: u8, v: u64) -> Vec<u8> {
    match v {
        0..=23 => vec![major << 5 | v as u8],
        24..=0xff => vec![major << 5 | 24, v as u8],
        0x100..=0xffff => vec![major << 5 | 25, (v >> 8) as u8, v as u8],
        _ => {
            let mut out = vec![major << 5 | 26];
            out.extend((v as u32).to_be_bytes());
            out
        }
    }
}

fn cbytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len() as u64), b.to_vec()].concat()
}

fn ctext(t: &str) -> Vec<u8> {
    [head(3, t.len() as u64), t.as_bytes().to_vec()].concat()
}

fn cint(v: i64) -> Vec<u8> {
    if v >= 0 {
        head(0, v as u64)
    } else {
        head(1, (-1 - v) as u64)
    }
}

fn carray(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}

fn cmap(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, pairs.len() as u64);
    for (k, v) in pairs {
        out.extend(k);
        out.extend(v);
    }
    out
}

const TAIL: [u8; 12] = [
    0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

fn jbox(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    out.extend(kind);
    out.extend(payload);
    out
}

fn superbox(code: &[u8; 4], label: &str, children: &[Vec<u8>]) -> Vec<u8> {
    let mut d = code.to_vec();
    d.extend(TAIL);
    d.push(0x03);
    d.extend(label.as_bytes());
    d.push(0);
    let mut payload = jbox(b"jumd", &d);
    payload.extend(children.concat());
    jbox(b"jumb", &payload)
}

/// How a test store is made.
#[allow(clippy::type_complexity)]
struct Store {
    leaf: Vec<u8>,
    alg: i64,
    /// Signs the bytes a COSE signature covers.
    sign: Box<dyn Fn(&[u8]) -> Vec<u8>>,
    unprotected: Vec<(Vec<u8>, Vec<u8>)>,
    signature_box_twice: bool,
}

impl Store {
    fn ed(key: &Ed25519KeyPair) -> Self {
        let signer = Ed25519KeyPair::from_seed(&key.seed());
        Store {
            leaf: certificate(ed_spki(&key.public_key())),
            alg: -8,
            sign: Box::new(move |data| signer.sign(data).to_vec()),
            unprotected: Vec::new(),
            signature_box_twice: false,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let claim = cmap(&[(ctext("instanceID"), ctext("x"))]);
        let protected = cmap(&[(cint(1), cint(self.alg)), (cint(33), cbytes(&self.leaf))]);
        let mut tbs = head(4, 4);
        tbs.extend(ctext("Signature1"));
        tbs.extend(cbytes(&protected));
        tbs.extend(cbytes(b""));
        tbs.extend(cbytes(&claim));
        let signature = (self.sign)(&tbs);
        let cose = [
            head(6, 18),
            carray(&[
                cbytes(&protected),
                cmap(&self.unprotected),
                vec![0xf6],
                cbytes(&signature),
            ]),
        ]
        .concat();
        let claim_box = superbox(b"c2cl", "c2pa.claim.v2", &[jbox(b"cbor", &claim)]);
        let sig_box = superbox(b"c2cs", "c2pa.signature", &[jbox(b"cbor", &cose)]);
        let mut parts = vec![claim_box, sig_box.clone()];
        if self.signature_box_twice {
            parts.push(sig_box);
        }
        let manifest = superbox(b"c2ma", LABEL, &parts);
        superbox(b"c2pa", "c2pa", &[manifest])
    }
}

fn wav(stores: &[Vec<u8>]) -> Vec<u8> {
    let mut body = b"WAVE".to_vec();
    body.extend(b"data");
    body.extend(4u32.to_le_bytes());
    body.extend([0u8; 4]);
    for s in stores {
        body.extend(b"C2PA");
        body.extend((s.len() as u32).to_le_bytes());
        body.extend(s);
        if s.len() % 2 == 1 {
            body.push(0);
        }
    }
    [
        b"RIFF".to_vec(),
        (body.len() as u32).to_le_bytes().to_vec(),
        body,
    ]
    .concat()
}

fn png(store: &[u8]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    for (kind, payload) in [
        (&b"IHDR"[..], &[0u8; 13][..]),
        (b"caBX", store),
        (b"IEND", &[]),
    ] {
        out.extend((payload.len() as u32).to_be_bytes());
        out.extend(kind);
        out.extend(payload);
        out.extend([0u8; 4]);
    }
    out
}

/// A JPEG whose store is cut into two APP11 pieces.
fn jpeg(store: &[u8]) -> Vec<u8> {
    let (header, body) = store.split_at(8);
    let (a, b) = body.split_at(body.len() / 2);
    let mut out = b"\xff\xd8".to_vec();
    for (n, piece) in [(1u32, a), (2, b)] {
        let mut seg = b"JP\x00\x01".to_vec();
        seg.extend(n.to_be_bytes());
        seg.extend(header);
        seg.extend(piece);
        out.extend([0xff, 0xeb]);
        out.extend(((seg.len() + 2) as u16).to_be_bytes());
        out.extend(seg);
    }
    out.extend([0xff, 0xd9]);
    out
}

// -- the identity, the report and the host ------------------------------------

fn fingerprint(der: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(der)))
}

fn rule(request: Value) -> Result<Value, String> {
    rules_json(&request).map_err(|e| e.to_string())
}

fn store_of(data: &[u8], mime: &str) -> Value {
    bytes_json(&json!({"fn": "manifestStore", "mime": mime}), data)
        .unwrap()
        .0
}

/// A `vouch.identity` assertion bound by `key` to a manifest signed with the
/// certificate `leaf`.
fn bound(
    key: &Ed25519KeyPair,
    leaf: &[u8],
    media: &str,
    title: &str,
    content: Option<&str>,
) -> Value {
    let mut req = json!({
        "fn": "identityBind", "did": key.did_key(), "displayName": "Asha", "media": media,
        "claimSigner": fingerprint(leaf), "title": title, "now": NOW,
        "seedB64": STANDARD.encode(key.seed()),
    });
    if let Some(c) = content {
        req["content"] = json!(c);
    }
    let answer = rule(with_mldsa(req)).unwrap();
    serde_json::from_str(answer["assertion"].as_str().unwrap()).unwrap()
}

fn report(assertions: Vec<Value>, title: &str) -> Value {
    json!({
        "active_manifest": LABEL,
        "manifests": {LABEL: {
            "title": title,
            "claim_generator_info": [{"name": "Vouch Protocol", "version": "1.0.0"}],
            "assertions": assertions,
            "signature_info": {"time": "2026-12-24T09:00:00+00:00", "cert_serial_number": "4660"},
        }},
        "validation_state": "Valid",
    })
}

/// The host: answers each question of `c2paStep` until it is done.
struct Host {
    data: Vec<u8>,
    mime: &'static str,
    media: &'static str,
    report: Option<String>,
    second: Option<String>,
    pixels: Value,
    signature: Value,
    documents: Value,
    can_fetch: bool,
    now: &'static str,
    /// The ML-DSA keys the verifier pinned.
    mldsa_keys: Value,
}

impl Host {
    fn new(data: Vec<u8>, report: &Value) -> Self {
        Host {
            data,
            mime: "audio/wav",
            media: "audio",
            report: Some(report.to_string()),
            second: Some(report.to_string()),
            pixels: json!(null),
            signature: json!(true),
            documents: json!(null),
            can_fetch: false,
            now: LATER,
            mldsa_keys: pinned(),
        }
    }

    fn request(&self, answers: &Value) -> Value {
        json!({
            "fn": "c2paStep", "report": self.report, "embedded": true, "mime": self.mime,
            "media": self.media, "canFetch": self.can_fetch, "checkStatus": true, "now": self.now,
            "answers": answers, "mldsaKeys": self.mldsa_keys,
        })
    }

    fn run(&self) -> Value {
        let mut answers = json!({});
        let mut asked = Vec::new();
        for _ in 0..10 {
            let answer = rule(self.request(&answers)).unwrap();
            if answer["next"] == "done" {
                return answer;
            }
            let need = &answer["need"];
            asked.push(need.clone());
            if need.get("store").is_some() {
                let got = store_of(&self.data, self.mime);
                for fact in ["storeB64", "storeReason", "mayHoldManifest", "audioType"] {
                    answers[fact] = got[fact].clone();
                }
            } else if need.get("readAgain").is_some() {
                answers["secondReport"] = json!(self.second);
            } else if let Some(v) = need.get("content") {
                answers["content"] = json!({v.to_string(): self.pixels});
            } else if let Some(s) = need.get("signature") {
                answers["signatures"] = json!({s["id"].as_str().unwrap(): self.signature});
            } else if let Some(dids) = need.get("documents") {
                let mut docs = json!({});
                for did in dids.as_array().unwrap() {
                    docs[did.as_str().unwrap()] = self.documents.clone();
                }
                answers["documents"] = docs;
            } else {
                panic!("asked for {need}");
            }
        }
        panic!("too many rounds: {asked:?}");
    }
}

fn key(n: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(&[n; 32])
}

fn audio_case() -> (Ed25519KeyPair, Store, Value) {
    let k = key(1);
    let store = Store::ed(&k);
    let assertion = bound(&k, &store.leaf, "audio", "voice", None);
    (k, store, report(vec![assertion], "voice"))
}

// -- what is accepted ----------------------------------------------------------

#[test]
fn a_bound_identity_verifies_in_a_wav_png_and_jpeg() {
    let (k, store, rep) = audio_case();
    let done = Host::new(wav(&[store.bytes()]), &rep).run();
    assert_eq!(done["valid"], json!(true), "{done}");
    assert_eq!(done["identityVerified"], json!(true), "{done}");
    assert_eq!(done["identity"]["did"], json!(k.did_key()));
    assert_eq!(done["identityVersion"], json!(2));
    assert_eq!(done["unverifiedFields"], json!(["signedAt"]));
    assert_eq!(done["claimGenerator"], json!("Vouch Protocol/1.0.0"));

    let pixels = "ab".repeat(32);
    let image = report(
        vec![bound(&k, &store.leaf, "image", "voice", Some(&pixels))],
        "voice",
    );
    for (data, mime) in [
        (png(&store.bytes()), "image/png"),
        (jpeg(&store.bytes()), "image/jpeg"),
    ] {
        let mut host = Host::new(data, &image);
        host.mime = mime;
        host.media = "image";
        host.pixels = json!(pixels);
        let done = host.run();
        assert_eq!(done["identityVerified"], json!(true), "{mime}: {done}");
        host.pixels = json!("cd".repeat(32));
        let done = host.run();
        assert_eq!(done["identityVerified"], json!(false), "{mime}");
        host.pixels = json!(null);
        let done = host.run();
        assert_eq!(
            done["identityReason"],
            json!("the image pixels could not be read to check the identity")
        );
    }
}

#[test]
fn another_algorithm_is_checked_by_the_host() {
    let k = key(2);
    let store = Store {
        leaf: certificate(ec_spki()),
        alg: -7,
        sign: Box::new(|_| vec![3u8; 64]),
        unprotected: Vec::new(),
        signature_box_twice: false,
    };
    let rep = report(
        vec![bound(&k, &store.leaf, "audio", "voice", None)],
        "voice",
    );
    let mut host = Host::new(wav(&[store.bytes()]), &rep);
    let first = rule(host.request(&json!({}))).unwrap();
    assert_eq!(first["need"], json!({"store": true}));
    assert_eq!(host.run()["identityVerified"], json!(true));
    for (answer, why) in [
        (json!(false), "does not check out"),
        (json!(null), "could not be checked by the host"),
    ] {
        host.signature = answer;
        let done = host.run();
        assert_eq!(done["identityVerified"], json!(false));
        assert!(
            done["identityReason"].as_str().unwrap().contains(why),
            "{done}"
        );
    }
    // An RSA key under 2048 bits never reaches the host.
    let small = Store {
        leaf: certificate(rsa_spki(128)),
        alg: -37,
        ..store
    };
    let rep = report(
        vec![bound(&k, &small.leaf, "audio", "voice", None)],
        "voice",
    );
    let done = Host::new(wav(&[small.bytes()]), &rep).run();
    assert!(done["identityReason"]
        .as_str()
        .unwrap()
        .ends_with("the signing certificate's key does not fit the algorithm"));
}

// -- what is refused -----------------------------------------------------------

fn reason(done: &Value) -> &str {
    done["identityReason"].as_str().unwrap_or("")
}

#[test]
fn a_changed_signature_or_the_wrong_key_is_refused() {
    let (k, mut store, rep) = audio_case();
    let signer = Ed25519KeyPair::from_seed(&k.seed());
    store.sign = Box::new(move |data| {
        let mut s = signer.sign(data).to_vec();
        s[10] ^= 1;
        s
    });
    let done = Host::new(wav(&[store.bytes()]), &rep).run();
    assert_eq!(done["valid"], json!(true));
    assert!(reason(&done).ends_with("does not check out with the certificate it carries"));

    let stranger = key(3);
    store.sign = Box::new(move |data| stranger.sign(data).to_vec());
    let done = Host::new(wav(&[store.bytes()]), &rep).run();
    assert!(reason(&done).ends_with("does not check out with the certificate it carries"));
}

#[test]
fn an_identity_copied_to_another_manifest_or_named_by_a_forger_is_only_claimed() {
    let (k, store, rep) = audio_case();
    let data = wav(&[store.bytes()]);
    // Another title.
    let mut moved = rep.clone();
    moved["manifests"][LABEL]["title"] = json!("someone else's");
    let done = Host::new(data.clone(), &moved).run();
    assert_eq!(done["identityVerified"], json!(false));
    assert!(reason(&done).contains("does not verify"), "{done}");
    assert_eq!(done["claimedIdentity"]["did"], json!(k.did_key()));
    assert_eq!(
        done["unverifiedFields"],
        json!(["title", "claimGenerator", "signedAt"])
    );
    // Another certificate signed the claim.
    let other = Store::ed(&key(4));
    let done = Host::new(wav(&[other.bytes()]), &rep).run();
    assert_eq!(done["identityVerified"], json!(false));
    // A forger writes the DID into an assertion, with a credential of their own.
    let forger = key(5);
    let mut forged = bound(&forger, &store.leaf, "audio", "voice", None);
    forged["data"]["did"] = json!(k.did_key());
    let done = Host::new(data.clone(), &report(vec![forged], "voice")).run();
    assert_eq!(done["identityVerified"], json!(false));
    assert_eq!(done["identity"], json!(null));
    // No credential at all.
    let mut bare = bound(&k, &store.leaf, "audio", "voice", None);
    bare["data"]
        .as_object_mut()
        .unwrap()
        .remove("vouch_credential");
    let done = Host::new(data.clone(), &report(vec![bare], "voice")).run();
    assert_eq!(
        reason(&done),
        "no Vouch Protocol credential from the DID ties it to this file"
    );
    // Two identities.
    let one = bound(&k, &store.leaf, "audio", "voice", None);
    let mut two = one.clone();
    two["label"] = json!("vouch.identity__1");
    let done = Host::new(data, &report(vec![one, two], "voice")).run();
    assert_eq!(
        reason(&done),
        "no single Vouch Protocol identity assertion in the manifest"
    );
}

#[test]
fn the_store_must_be_the_one_the_reader_checked() {
    let (_, store, rep) = audio_case();
    let data = wav(&[store.bytes()]);
    let mut host = Host::new(data.clone(), &rep);
    let mut changed = rep.clone();
    changed["validation_state"] = json!("Trusted");
    host.second = Some(changed.to_string());
    assert!(
        reason(&host.run()).ends_with("the manifest store found is not the one the reader checked")
    );
    host.second = None;
    assert!(reason(&host.run()).ends_with("the manifest store could not be checked again"));
    host.second = Some("{\"a\":1,\"a\":1}".into());
    assert!(reason(&host.run()).ends_with("the manifest store could not be checked again"));
    // The serial the reader saw is not the certificate's.
    let mut serial = rep.clone();
    serial["manifests"][LABEL]["signature_info"]["cert_serial_number"] = json!(4660);
    let done = Host::new(data, &serial).run();
    assert!(reason(&done).ends_with("the certificate found is not the one the reader checked"));
}

#[test]
fn a_file_without_its_store_or_with_two_is_not_valid() {
    let (_, store, rep) = audio_case();
    let done = Host::new(wav(&[]), &rep).run();
    assert_eq!(done["valid"], json!(false));
    assert_eq!(done["reason"], json!(REMOTE));
    let done = Host::new(wav(&[store.bytes(), store.bytes()]), &rep).run();
    assert_eq!(done["valid"], json!(false));
    assert_eq!(
        done["reason"],
        json!("the C2PA manifest store could not be taken from the file: the file has more than one C2PA manifest store")
    );
    // A type not read here: the manifest stays valid, the identity cannot be checked.
    let mut host = Host::new(wav(&[store.bytes()]), &rep);
    host.mime = "audio/mpeg";
    let done = host.run();
    assert_eq!(done["valid"], json!(true));
    assert!(reason(&done).ends_with("the manifest store of this file type is not read here"));
}

#[test]
fn the_signature_header_is_read_strictly() {
    let (_, mut store, rep) = audio_case();
    store.unprotected = vec![(cint(33), cbytes(&store.leaf))];
    let done = Host::new(wav(&[store.bytes()]), &rep).run();
    assert!(reason(&done).ends_with("carries a certificate chain outside its signed header"));
    store.unprotected = vec![(ctext("other"), cint(1))];
    let done = Host::new(wav(&[store.bytes()]), &rep).run();
    assert!(reason(&done).ends_with("unsigned header has an unexpected label"));
    store.unprotected = vec![(ctext("pad"), cbytes(&[0; 4])), (cint(-3), cint(1))];
    assert_eq!(
        Host::new(wav(&[store.bytes()]), &rep).run()["identityVerified"],
        json!(true)
    );
    store.unprotected = Vec::new();
    store.signature_box_twice = true;
    let done = Host::new(wav(&[store.bytes()]), &rep).run();
    assert!(reason(&done).ends_with("the manifest does not have exactly one signature"));
}

#[test]
fn a_certificate_is_read_strictly_in_a_store_and_in_pem() {
    let k = key(7);
    let spki = ed_spki(&k.public_key());
    let bad = [
        certificate_from(spki.clone(), b"260230000000Z", b"\x13\x05probe"),
        certificate_from(spki.clone(), b"2601010000Z", b"\x13\x05probe"),
        certificate_from(spki.clone(), b"260101000000Z", b"\x13\x05pr*be"),
        certificate_from(spki.clone(), b"260101000000Z", b"\x0c\x02\xff\xfe"),
        certificate_from(spki.clone(), b"260101000000Z", b"\x30\x00"),
        // An Ed448 key: not one a C2PA signature uses.
        certificate(seq(&[
            seq(&[tlv(0x06, &[0x2b, 0x65, 0x71])]),
            bits(&[1; 57]),
        ])),
    ];
    let good = certificate(spki.clone());
    let pem = |der: &[u8]| {
        format!(
            "note\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(der)
        )
    };
    let bind = |chain: String| {
        rule(with_mldsa(json!({
            "fn": "identityBind", "did": k.did_key(), "displayName": "Asha", "media": "audio",
            "certificateChainPem": chain, "title": "voice", "now": NOW,
            "seedB64": STANDARD.encode(k.seed()),
        })))
    };
    let from_pem = bind(pem(&good)).unwrap();
    let mut store = Store::ed(&k);
    store.leaf = good;
    let bound_here = bound(&k, &store.leaf, "audio", "voice", None);
    assert_eq!(
        from_pem["resource"],
        bound_here["data"]["vouch_credential"]["credentialSubject"]["intent"]["resource"]
    );
    let done = Host::new(wav(&[store.bytes()]), &report(vec![bound_here], "voice")).run();
    assert_eq!(done["identityVerified"], json!(true), "{done}");

    for leaf in bad {
        assert!(bind(pem(&leaf)).unwrap_err().contains("PEM"));
        store.leaf = leaf;
        let rep = report(
            vec![bound(&k, &store.leaf, "audio", "voice", None)],
            "voice",
        );
        let done = Host::new(wav(&[store.bytes()]), &rep).run();
        assert!(
            reason(&done).ends_with("the signing certificate could not be read"),
            "{done}"
        );
    }
}

#[test]
fn a_report_that_is_not_valid_or_not_read_is_refused() {
    let (_, store, rep) = audio_case();
    let data = wav(&[store.bytes()]);
    let mut bad = rep.clone();
    bad["validation_state"] = json!("Invalid");
    bad["validation_results"] =
        json!({"activeManifest": {"failure": [{"code": "claimSignature.mismatch"}, {}]}});
    let done = Host::new(data.clone(), &bad).run();
    assert_eq!(done["valid"], json!(false));
    assert_eq!(
        done["reason"],
        json!("C2PA validation failed (state Invalid, failures: claimSignature.mismatch, unknown)")
    );
    assert_eq!(
        done["identityReason"],
        json!("the manifest did not validate")
    );
    assert_eq!(done["claimedIdentity"]["displayName"], json!("Asha"));

    let mut host = Host::new(data.clone(), &rep);
    host.report = Some("{\"validation_state\":\"Valid\",\"validation_state\":\"Valid\"}".into());
    assert_eq!(
        host.run()["reason"],
        json!("No readable C2PA manifest: the C2PA manifest report is not JSON")
    );
    host.report = Some("[1]".into());
    assert_eq!(
        host.run()["reason"],
        json!("No readable C2PA manifest: the C2PA manifest report is not a JSON object")
    );
    let mut request = host.request(&json!({}));
    request["embedded"] = json!(false);
    assert_eq!(rule(request.clone()).unwrap()["reason"], json!(REMOTE));
    request["report"] = json!(null);
    request["embedded"] = json!(true);
    request["readError"] = json!("ManifestNotFound");
    request["noManifest"] = json!(true);
    // The core does not take the host's word: it asks for the bytes' facts.
    assert_eq!(
        rule(request.clone()).unwrap()["need"],
        json!({"store": true})
    );
    let plain = wav(&[]);
    let done = no_manifest_check(&request, &plain, "audio/wav");
    assert_eq!(
        done["reason"],
        json!("No readable C2PA manifest: ManifestNotFound")
    );
    assert_eq!(done["covenantReason"], json!(null));
    // Bytes that name a manifest stored at a web address, or hold a covenant
    // label, may hold a covenant: no.
    let mut remote = plain.clone();
    remote.extend_from_slice(b"<dcterms:provenance>https://x.example/m</dcterms:provenance>");
    let done = no_manifest_check(&request, &remote, "audio/wav");
    assert!(done["covenantReason"]
        .as_str()
        .unwrap()
        .starts_with("the file could not be checked"));
    let mut labelled = plain.clone();
    labelled.extend_from_slice(b"vouch.covenant");
    assert!(no_manifest_check(&request, &labelled, "audio/wav")["covenantReason"].is_string());
    // A sound file whose bytes are of another kind than its type says.
    let done = no_manifest_check(&request, b"ID3\x04\x00 not a wave", "audio/wav");
    assert!(done["covenantReason"]
        .as_str()
        .unwrap()
        .starts_with("the file is not what its type says"));
    let mut mp3 = request.clone();
    mp3["mime"] = json!("audio/mpeg");
    let done = no_manifest_check(&mp3, b"ID3\x04\x00 an mp3", "audio/mpeg");
    assert_eq!(done["covenantReason"], json!(null));
    // A store answer without the bytes' facts is an error, never a yes.
    let mut short = request.clone();
    short["answers"] = json!({"storeB64": null, "storeReason": "x"});
    assert!(rule(short).is_err());
}

/// The answer of `c2paStep` for a file the reader found no manifest in,
/// after the host hands over `manifestStore` over `data`.
fn no_manifest_check(request: &Value, data: &[u8], mime: &str) -> Value {
    let got = store_of(data, mime);
    let mut request = request.clone();
    request["answers"] = json!({
        "storeB64": got["storeB64"], "storeReason": got["storeReason"],
        "mayHoldManifest": got["mayHoldManifest"], "audioType": got["audioType"],
    });
    let done = rule(request).unwrap();
    assert_eq!(done["next"], json!("done"), "{done}");
    done
}

/// A report with the file's own manifest and one earlier manifest
/// (`urn:A`), as a file made from another one has.
fn with_earlier(mut report: Value, earlier: Vec<Value>) -> Value {
    report["manifests"]["urn:A"] = json!({"title": "the owner's", "assertions": earlier});
    report
}

fn check_covenant(done: &Value, operation: &str, when_none: bool) -> Value {
    rule(json!({
        "fn": "covenantCheck",
        "result": done,
        "operation": operation,
        "whenNone": when_none,
        "now": LATER,
    }))
    .unwrap()
}

#[test]
fn an_earlier_manifest_s_covenant_is_read_and_a_redaction_is_a_no() {
    let (k, store, _) = audio_case();
    let data = wav(&[store.bytes()]);
    let identity = bound(&k, &store.leaf, "audio", "voice", None);
    let preset = |name: &str| -> Value {
        serde_json::from_str(
            rule(json!({"fn": "covenant", "preset": name})).unwrap()["covenant"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    };
    let owner_no = json!({"label": "vouch.covenant", "data": preset("noAiTraining")});
    let own_yes = json!({"label": "vouch.covenant", "data": preset("permissive")});

    // (1) The file's own manifest has no covenant; the owner's earlier one
    // says no.
    let rep = with_earlier(
        report(vec![identity.clone()], "voice"),
        vec![owner_no.clone()],
    );
    let done = Host::new(data.clone(), &rep).run();
    assert_eq!(done["identityVerified"], json!(true), "{done}");
    assert_eq!(done["covenant"], json!(null));
    assert_eq!(done["earlierCovenants"].as_array().unwrap().len(), 1);
    let answer = check_covenant(&done, "ai_training", true);
    assert_eq!(answer["allowed"], json!(false), "{answer}");
    assert!(answer["reason"]
        .as_str()
        .unwrap()
        .starts_with("A covenant in an earlier manifest of the file"));

    // (2) The file's own covenant says yes, from a verified signer; the
    // owner's earlier no still holds.
    let rep = with_earlier(
        report(vec![identity.clone(), own_yes.clone()], "voice"),
        vec![owner_no.clone()],
    );
    let done = Host::new(data.clone(), &rep).run();
    assert!(done["covenant"].is_string(), "{done}");
    assert_eq!(
        check_covenant(&done, "ai_training", true)["allowed"],
        json!(false)
    );
    assert_eq!(
        check_covenant(&done, "commercial_use", true)["allowed"],
        json!(true)
    );

    // (3) A later manifest took the owner's covenant out.
    let mut rep = report(vec![identity.clone(), own_yes.clone()], "voice");
    rep["manifests"][LABEL]["redactions"] =
        json!(["self#jumbf=c2pa/urn:A/c2pa.assertions/vouch.covenant"]);
    rep = with_earlier(rep, vec![]);
    let done = Host::new(data.clone(), &rep).run();
    assert_eq!(done["covenantReason"], json!(COVENANT_TAKEN_OUT));
    assert_eq!(
        check_covenant(&done, "ai_training", true)["allowed"],
        json!(false)
    );
    // Escaped, in another letter case, or not readable: the same.
    for redactions in [
        json!(["self#jumbf=c2pa/urn:A/c2pa.assertions/Vouch%2ECovenant__1"]),
        json!("self#jumbf=c2pa/urn:A"),
        json!([7]),
    ] {
        let mut rep = report(vec![identity.clone()], "voice");
        rep["manifests"][LABEL]["redactions"] = redactions.clone();
        let done = Host::new(data.clone(), &rep).run();
        assert_eq!(
            done["covenantReason"],
            json!(COVENANT_TAKEN_OUT),
            "{redactions}"
        );
    }
    // A redaction of something else is not a no.
    let mut rep = report(vec![identity.clone()], "voice");
    rep["manifests"][LABEL]["redactions"] =
        json!(["self#jumbf=c2pa/urn:A/c2pa.assertions/c2pa.thumbnail"]);
    let done = Host::new(data.clone(), &rep).run();
    assert_eq!(done["covenantReason"], json!(null));

    // An earlier covenant with an odd label, or data that cannot be read.
    let mut odd = owner_no.clone();
    odd["label"] = json!("vouch.covenant.v2");
    let rep = with_earlier(report(vec![identity.clone()], "voice"), vec![odd]);
    let done = Host::new(data.clone(), &rep).run();
    assert!(done["covenantReason"]
        .as_str()
        .unwrap()
        .starts_with("a covenant in an earlier manifest of the file could not be read"));
    let mut broken = owner_no.clone();
    broken["data"]["policies"]["ai_training"] = json!("maybe");
    let rep = with_earlier(report(vec![identity.clone()], "voice"), vec![broken]);
    let done = Host::new(data.clone(), &rep).run();
    assert!(done["covenantReason"].is_string());

    // A manifest that is not valid, with a covenant only in an earlier one.
    let mut rep = with_earlier(report(vec![identity], "voice"), vec![owner_no]);
    rep["validation_state"] = json!("Invalid");
    let done = Host::new(data, &rep).run();
    assert!(done["covenantReason"]
        .as_str()
        .unwrap()
        .starts_with("the file has a covenant, and its manifest is not valid"));
}

#[test]
fn a_covenant_on_an_image_or_beside_an_unverified_identity_is_a_no() {
    let (k, store, _) = audio_case();
    let covenant = json!({"label": "vouch.covenant", "data": {"policies": {}}});
    // On an image.
    let image = report(
        vec![
            bound(&k, &store.leaf, "image", "voice", Some(&"ab".repeat(32))),
            covenant.clone(),
        ],
        "voice",
    );
    let mut host = Host::new(png(&store.bytes()), &image);
    host.mime = "image/png";
    host.media = "image";
    host.pixels = json!("ab".repeat(32));
    let done = host.run();
    assert_eq!(done["identityVerified"], json!(true), "{done}");
    assert_eq!(done["covenant"], json!(null));
    assert_eq!(
        check_covenant(&done, "ai_training", true)["allowed"],
        json!(false)
    );
    // On sound, with an identity that does not verify (another key).
    let other = bound(&key(9), &store.leaf, "audio", "another title", None);
    let rep = report(vec![other, covenant], "voice");
    let done = Host::new(wav(&[store.bytes()]), &rep).run();
    assert_eq!(done["identityVerified"], json!(false));
    assert_eq!(done["covenant"], json!(null));
    assert_eq!(
        check_covenant(&done, "ai_training", true)["allowed"],
        json!(false)
    );
}

#[test]
fn the_host_answers_only_what_was_asked() {
    let (_, store, rep) = audio_case();
    let host = Host::new(wav(&[store.bytes()]), &rep);
    let not_asked = [
        json!({"secondReport": rep.to_string()}),
        json!({"content": {"3": null}}),
        json!({"documents": {"did:web:a.example": null}}),
        json!({"storeReason": "x"}),
        json!({"somethingElse": 1}),
        json!({"content": []}),
    ];
    for answers in not_asked {
        assert!(rule(host.request(&answers)).is_err(), "{answers}");
    }
    let mut request = host.request(&json!({}));
    request["extra"] = json!(1);
    assert!(rule(request).is_err());
    let mut request = host.request(&json!({}));
    request["media"] = json!("video");
    assert!(rule(request)
        .unwrap_err()
        .contains("\"media\" must be \"image\" or \"audio\""));
    // A pixel digest that is not a digest, and a signature answer that is not
    // true, false or null.
    let k = key(1);
    let image = report(
        vec![bound(
            &k,
            &store.leaf,
            "image",
            "voice",
            Some(&"ab".repeat(32)),
        )],
        "voice",
    );
    let mut host = Host::new(png(&store.bytes()), &image);
    host.mime = "image/png";
    host.media = "image";
    let found = store_of(&host.data, "image/png");
    for pixels in [
        json!("AB".repeat(32)),
        json!("ab"),
        json!(3),
        json!({"a": 1}),
    ] {
        let answers = json!({
            "storeB64": found["storeB64"], "storeReason": null, "content": {"3": pixels},
        });
        assert!(rule(host.request(&answers)).is_err(), "{pixels}");
    }
    let answers = json!({"storeB64": 7});
    assert!(rule(host.request(&answers)).is_err());
    let answers = json!({"storeB64": "not base64!"});
    assert!(rule(host.request(&answers)).is_err());
    // A rule name nobody knows is refused.
    let mut request = host.request(&json!({}));
    request["fn"] = json!("c2paStepX");
    assert!(rule(request).is_err());
}

#[test]
fn a_did_web_identity_asks_for_its_document_and_a_failed_fetch_is_no() {
    let k = key(6);
    let store = Store::ed(&k);
    let did = "did:web:media.example.com";
    let answer = rule(with_mldsa(json!({
        "fn": "identityBind", "did": did, "displayName": "Asha", "media": "audio",
        "claimSigner": fingerprint(&store.leaf), "title": "voice", "now": NOW,
        "seedB64": STANDARD.encode(k.seed()),
    })))
    .unwrap();
    let assertion: Value = serde_json::from_str(answer["assertion"].as_str().unwrap()).unwrap();
    let rep = report(vec![assertion], "voice");
    let mut host = Host::new(wav(&[store.bytes()]), &rep);
    // The did:web identity publishes its ML-DSA key in its document: nothing
    // is pinned for it here.
    host.mldsa_keys = json!({});
    let done = host.run();
    assert!(reason(&done).contains("does not verify"), "{done}");
    host.can_fetch = true;
    let done = host.run();
    assert!(reason(&done).contains("does not verify"), "{done}");
    let multikey = k.public_multikey();
    let ml_multikey = encode_mldsa_public(&mldsa_of(did).1).unwrap();
    // Without the ML-DSA key in the document the post-quantum proof has no
    // key to be checked with: refused.
    let ed_only = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{"id": format!("{did}#key-1"), "type": "Multikey", "controller": did,
                                "publicKeyMultibase": multikey}],
        "assertionMethod": [format!("{did}#key-1")],
    });
    host.documents = json!(ed_only.to_string());
    assert_eq!(host.run()["identityVerified"], json!(false));
    let document = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [
            {"id": format!("{did}#key-1"), "type": "Multikey", "controller": did,
             "publicKeyMultibase": multikey},
            {"id": format!("{did}#key-2"), "type": "Multikey", "controller": did,
             "publicKeyMultibase": ml_multikey},
        ],
        "assertionMethod": [format!("{did}#key-1"), format!("{did}#key-2")],
    });
    host.documents = json!(document.to_string());
    assert_eq!(host.run()["identityVerified"], json!(true));
    host.documents = json!("{not json");
    assert_eq!(host.run()["identityVerified"], json!(false));
    // An ended credential.
    host.documents = document;
    host.now = "2028-01-01T00:00:00Z";
    assert_eq!(host.run()["identityVerified"], json!(false));
}

#[test]
fn covenants_are_handed_over_only_from_a_valid_manifest() {
    let (k, store, _) = audio_case();
    let data = wav(&[store.bytes()]);
    let identity = bound(&k, &store.leaf, "audio", "voice", None);
    let covenant =
        json!({"label": "vouch.covenant", "data": {"policies": {"ai_training": "DENY"}}});
    let done = Host::new(
        data.clone(),
        &report(vec![identity.clone(), covenant.clone()], "voice"),
    )
    .run();
    let text = done["covenant"].as_str().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(text).unwrap(),
        covenant["data"]
    );
    let mut odd = covenant.clone();
    odd["label"] = json!("VOUCH.covenant.v9");
    let done = Host::new(data.clone(), &report(vec![identity.clone(), odd], "voice")).run();
    assert_eq!(
        done["covenantReason"],
        json!("the covenant could not be read: its label 'VOUCH.covenant.v9' is not one this version knows")
    );
    let done = Host::new(
        data.clone(),
        &report(
            vec![identity.clone(), covenant.clone(), covenant.clone()],
            "voice",
        ),
    )
    .run();
    assert_eq!(
        done["covenantReason"],
        json!("the manifest has more than one covenant")
    );
    let mut bad = report(vec![identity, covenant], "voice");
    bad["validation_state"] = json!("Invalid");
    let done = Host::new(data, &bad).run();
    assert_eq!(done["covenant"], json!(null));
    assert!(done["covenantReason"]
        .as_str()
        .unwrap()
        .starts_with("the file has a covenant, and its manifest is not valid"));
}

#[test]
fn the_store_is_found_in_each_file_type() {
    let store = Store::ed(&key(1)).bytes();
    for (data, mime) in [
        (wav(std::slice::from_ref(&store)), "audio/wav"),
        (png(&store), "image/png"),
        (jpeg(&store), "image/jpeg"),
    ] {
        let got = store_of(&data, mime);
        assert_eq!(got["storeB64"], json!(STANDARD.encode(&store)), "{mime}");
    }
    assert_eq!(store_of(&store, "image/gif")["readsType"], json!(false));
    let got = store_of(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x09caBXab", "image/png");
    assert_eq!(got["storeReason"], json!("a PNG chunk is truncated"));
    let mut pieces = jpeg(&store);
    pieces[13] = 2; // the first piece now says it is the second
    assert_eq!(
        store_of(&pieces, "image/jpeg")["storeReason"],
        json!("the JPEG C2PA segments are out of order")
    );
    assert!(bytes_json(&json!({"fn": "manifestStore"}), &store).is_err());
}

// -- identityBind, manifest and selfCheck ---------------------------------------

#[test]
fn identity_bind_refuses_what_python_refuses() {
    let k = key(1);
    let base = json!({
        "fn": "identityBind", "did": k.did_key(), "displayName": "Asha", "media": "image",
        "content": "ab".repeat(32), "claimSigner": format!("sha256:{}", "0".repeat(64)), "title": "t",
        "now": NOW, "seedB64": STANDARD.encode(k.seed()),
    });
    // Post-quantum by default: the seed alone is refused, and says how to
    // fix it; the opt-out signs with the Ed25519 key alone.
    let alone = rule(base.clone()).unwrap_err();
    assert!(alone.contains("holds no post-quantum key"), "{alone}");
    assert!(alone.contains("\"postQuantum\": false"), "{alone}");
    let mut classical = base.clone();
    classical["postQuantum"] = json!(false);
    assert!(rule(classical.clone()).is_ok());
    // The ML-DSA key with the opt-out is a mistake, and so is half a key.
    assert!(rule(with_mldsa(classical)).is_err());
    let mut half = with_mldsa(base.clone());
    half.as_object_mut().unwrap().remove("mldsaPublicKey");
    assert!(rule(half).is_err());
    let mut wrong = with_mldsa(base.clone());
    wrong["mldsaPublicKey"] = json!(STANDARD.encode(mldsa_of("did:key:another").1));
    assert!(rule(wrong).is_err(), "an ML-DSA public key of another pair");
    let base = with_mldsa(base);
    assert!(rule(base.clone()).is_ok());
    let with = |name: &str, value: Value| {
        let mut r = base.clone();
        r[name] = value;
        rule(r)
    };
    assert!(with("seedB64", json!(STANDARD.encode([2u8; 32]))).is_err());
    assert!(with("content", json!(null))
        .unwrap_err()
        .contains("needs the image's content digest"));
    // A wrong media value is never echoed, since the request holds a seed.
    let seed = STANDARD.encode(k.seed());
    let error = with("media", json!(seed)).unwrap_err();
    assert!(error.contains("\"media\" must be \"image\" or \"audio\""));
    assert!(!error.contains(&seed), "{error}");
    assert!(with("claimSigner", json!("sha256:XYZ")).is_err());
    assert!(with("certificateChainPem", json!("x")).is_err());
    assert!(with("validSeconds", json!(0)).is_err());
    assert!(with("did", json!("nope")).is_err());
    assert!(with("unknown", json!(1)).is_err());

    // A key held elsewhere: the signature is checked before the assertion is
    // given. It signs the Ed25519 proof alone, so it needs the opt-out.
    let mut held = base.clone();
    for name in ["seedB64", "mldsaSecretKey", "mldsaPublicKey"] {
        held.as_object_mut().unwrap().remove(name);
    }
    held["publicKeyB64"] = json!(STANDARD.encode(k.public_key()));
    let elsewhere = rule(held.clone()).unwrap_err();
    assert!(elsewhere.contains("post_quantum: false"), "{elsewhere}");
    held["postQuantum"] = json!(false);
    let prepared = rule(held.clone()).unwrap();
    let input = STANDARD
        .decode(prepared["signingInput"].as_str().unwrap())
        .unwrap();
    let mut finish = held.clone();
    finish["issuedAt"] = prepared["issuedAt"].clone();
    finish["unsigned"] = prepared["unsigned"].clone();
    finish["signatureB64"] = json!(STANDARD.encode(k.sign(&input)));
    let done = rule(finish.clone()).unwrap();
    assert_eq!(done["resource"], prepared["resource"]);
    finish["signatureB64"] = json!(STANDARD.encode(key(2).sign(&input)));
    assert!(rule(finish.clone()).is_err());
    finish["signatureB64"] = json!(STANDARD.encode(k.sign(&input)));
    finish["title"] = json!("another");
    assert!(rule(finish).unwrap_err().contains("not for this identity"));
}

#[test]
fn the_manifest_definition_carries_the_identity() {
    let k = key(1);
    let assertion = bound(&k, &Store::ed(&k).leaf, "audio", "voice", None);
    let answer = rule(json!({
        "fn": "manifest", "media": "audio", "title": "voice", "format": "audio/wav",
        "identity": assertion.to_string(), "now": NOW,
        "covenant": json!({"label": "vouch.covenant", "data": {}}).to_string(),
    }))
    .unwrap();
    let manifest: Value = serde_json::from_str(answer["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(answer["claimGenerator"], json!("Vouch Protocol/1.0.0"));
    assert_eq!(answer["warning"], json!(null));
    assert_eq!(manifest["title"], json!("voice"));
    assert_eq!(manifest["assertions"][1], assertion);
    assert_eq!(manifest["assertions"][3]["label"], json!("vouch.covenant"));
    assert_eq!(
        manifest["assertions"][0]["data"]["actions"][0]["when"],
        json!(NOW)
    );
    // Unbound, with a covenant: a warning.
    let answer = rule(json!({
        "fn": "manifest", "media": "audio", "title": "voice", "did": k.did_key(),
        "displayName": "Asha", "now": NOW,
        "covenant": json!({"label": "vouch.covenant", "data": {}}).to_string(),
    }))
    .unwrap();
    assert!(answer["warning"].is_string());
    let image = rule(json!({
        "fn": "manifest", "media": "image", "title": "p.png", "did": k.did_key(),
        "displayName": "Asha", "now": NOW, "creativeWorkName": "My photo",
    }))
    .unwrap();
    let image: Value = serde_json::from_str(image["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(image["format"], json!("application/octet-stream"));
    assert_eq!(image["assertions"][1]["data"]["name"], json!("My photo"));
    assert_eq!(
        image["assertions"][2]["data"]["credential"]["issued_at"],
        json!("2026-12-24T10:00:00+00:00")
    );
    assert!(rule(json!({
        "fn": "manifest", "media": "image", "title": "p", "did": "did:web:a", "displayName": "A",
        "now": NOW, "covenant": "{}",
    }))
    .is_err());
}

#[test]
fn self_check_lets_only_a_missing_trust_anchor_pass() {
    let (_, _, rep) = audio_case();
    let check = |r: Value| {
        rule(json!({"fn": "selfCheck", "report": r.to_string(), "embedded": true})).unwrap()
    };
    assert_eq!(check(rep.clone())["ok"], json!(true));
    let mut untrusted = rep.clone();
    untrusted["validation_results"] =
        json!({"activeManifest": {"failure": [{"code": "signingCredential.untrusted"}]}});
    assert_eq!(check(untrusted.clone())["ok"], json!(true));
    untrusted["validation_results"]["activeManifest"]["failure"]
        .as_array_mut()
        .unwrap()
        .push(json!({"code": "assertion.dataHash.mismatch"}));
    assert_eq!(check(untrusted)["ok"], json!(false));
    let none = rule(json!({"fn": "selfCheck", "report": null, "readError": "boom"})).unwrap();
    assert_eq!(
        none["reason"],
        json!("the signed manifest could not be read: boom")
    );
    let remote =
        rule(json!({"fn": "selfCheck", "report": rep.to_string(), "embedded": false})).unwrap();
    assert_eq!(remote["ok"], json!(false));
}

// -- post-quantum by default ---------------------------------------------------

/// The verdict on `assertion` in an audio file signed by `k`, with these pins
/// and this post-quantum rule.
fn verdict(k: &Ed25519KeyPair, assertion: Value, pins: Value, require: Option<bool>) -> Value {
    let store = Store::ed(k);
    let mut host = Host::new(wav(&[store.bytes()]), &report(vec![assertion], "voice"));
    host.mldsa_keys = pins;
    let mut answers = json!({});
    for _ in 0..10 {
        let mut request = host.request(&answers);
        if let Some(require) = require {
            request["requirePostQuantum"] = json!(require);
        }
        let answer = rule(request).unwrap();
        if answer["next"] == "done" {
            return answer;
        }
        let need = &answer["need"];
        if need.get("store").is_some() {
            let got = store_of(&host.data, host.mime);
            for fact in ["storeB64", "storeReason", "mayHoldManifest", "audioType"] {
                answers[fact] = got[fact].clone();
            }
        } else if need.get("readAgain").is_some() {
            answers["secondReport"] = json!(host.second);
        } else if let Some(s) = need.get("signature") {
            answers["signatures"] = json!({s["id"].as_str().unwrap(): true});
        } else {
            panic!("asked for {need}");
        }
    }
    panic!("too many rounds");
}

#[test]
fn the_identity_credential_needs_its_post_quantum_proof_by_default() {
    let k = key(11);
    let leaf = Store::ed(&k).leaf;
    let did = k.did_key();
    let good = bound(&k, &leaf, "audio", "voice", None);
    let proofs = &good["data"]["vouch_credential"]["proof"];
    assert_eq!(proofs[0]["cryptosuite"], json!("eddsa-jcs-2022"));
    assert_eq!(proofs[1]["cryptosuite"], json!("mldsa44-jcs-2024"));
    let own = json!({ did.clone(): encode_mldsa_public(&mldsa_of(&did).1).unwrap() });
    assert_eq!(
        verdict(&k, good.clone(), own.clone(), None)["identityVerified"],
        json!(true)
    );

    // No ML-DSA key pinned for a did:key: refused, under the default and the
    // opt-out alike (a proof nobody can check proves nothing).
    for require in [None, Some(false)] {
        let done = verdict(&k, good.clone(), json!({}), require);
        assert_eq!(done["identityVerified"], json!(false), "{done}");
    }
    // Another identity's ML-DSA key pinned: refused.
    let other = json!({ did.clone(): encode_mldsa_public(&mldsa_of("did:key:other").1).unwrap() });
    assert_eq!(
        verdict(&k, good.clone(), other, None)["identityVerified"],
        json!(false)
    );

    // The ML-DSA proof stripped off: refused while the key is pinned, even
    // with the opt-out.
    let mut stripped = good.clone();
    let ed = proofs[0].clone();
    stripped["data"]["vouch_credential"]["proof"] = ed.clone();
    for require in [None, Some(false)] {
        let done = verdict(&k, stripped.clone(), own.clone(), require);
        assert_eq!(done["identityVerified"], json!(false), "{done}");
    }
    // The Ed25519 proof stripped off (the ML-DSA proof alone): refused.
    let mut alone = good.clone();
    alone["data"]["vouch_credential"]["proof"] = json!([proofs[1].clone()]);
    assert_eq!(
        verdict(&k, alone, own.clone(), Some(false))["identityVerified"],
        json!(false)
    );

    // An Ed25519-only identity: refused by default, taken with the opt-out
    // when its ML-DSA key is not known.
    let classical = rule(json!({
        "fn": "identityBind", "did": did, "displayName": "Asha", "media": "audio",
        "claimSigner": fingerprint(&leaf), "title": "voice", "now": NOW,
        "seedB64": STANDARD.encode(k.seed()), "postQuantum": false,
    }))
    .unwrap();
    let classical: Value = serde_json::from_str(classical["assertion"].as_str().unwrap()).unwrap();
    let refused = verdict(&k, classical.clone(), json!({}), None);
    assert_eq!(refused["identityVerified"], json!(false));
    assert!(
        refused["identityReason"]
            .as_str()
            .unwrap_or_default()
            .contains("post-quantum"),
        "{refused}"
    );
    let taken = verdict(&k, classical.clone(), json!({}), Some(false));
    assert_eq!(taken["identityVerified"], json!(true), "{taken}");
    assert_eq!(
        verdict(&k, classical, own, Some(false))["identityVerified"],
        json!(false)
    );
}

#[test]
fn the_post_quantum_settings_of_c2pa_step_are_read_strictly() {
    let (_, store, rep) = audio_case();
    let host = Host::new(wav(&[store.bytes()]), &rep);
    let mut request = host.request(&json!({}));
    request["requirePostQuantum"] = json!("yes");
    assert!(rule(request.clone()).is_err());
    request["requirePostQuantum"] = json!(true);
    request["mldsaKeys"] = json!({"did:key:z6Mk": "zNotAnMlDsaKey"});
    assert!(rule(request.clone()).is_err());
    request["mldsaKeys"] = json!(["not", "a", "map"]);
    assert!(rule(request).is_err());
}
