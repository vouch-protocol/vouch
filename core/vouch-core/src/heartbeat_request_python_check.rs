//! The answers of the reference, over many random inputs. It needs a
//! Python that can import the reference, so a normal run leaves it out.
//! For example:
//! `HEARTBEAT_PYTHON=python3 HEARTBEAT_REPO=<checkout> HEARTBEAT_ROUNDS=3000 HEARTBEAT_SEED=1 cargo test --lib python_check -- --ignored --nocapture`
//!
//! Where the reference answers and the core refuses, the core is counted
//! as stricter. Every other difference fails the test.

use super::*;
use crate::{behavioral, canary, voucher_build};
use base64::Engine as _;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const PYTHON: &str = r#"
import json, math, os, sys
from datetime import datetime, timedelta, timezone

root = os.path.realpath(os.environ["HEARTBEAT_REPO"])
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch import credential as cr
from vouch.crypto import jcs
from vouch.heartbeat import behavioral as hb, canary as hc, session as hs, trust as ht, validator as hv

for name, module in list(sys.modules.items()):
    path = getattr(module, "__file__", None) or ""
    if name.startswith("vouch") and path and not os.path.realpath(path).startswith(root):
        sys.exit(f"{name} comes from {path}, not {root}")

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
held = {"key": None}
validator = hv.HeartbeatValidator(
    validator_did="did:web:validator.example.com", key_resolver=lambda did: held["key"]
)

def at(us):
    return EPOCH + timedelta(microseconds=us)

def text(value):
    return jcs.canonicalize(value).decode()

class Signer:
    def __init__(self, seed, method):
        self._raw_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
        self.method = method

    def verification_method_id(self):
        return self.method

def refuse_constant(name):
    raise ValueError(name)

def request(case):
    try:
        d = json.loads(case["text"], parse_constant=refuse_constant)
    except (ValueError, RecursionError):
        return {"read": "body_not_json"}
    if not isinstance(d, dict):
        return {"read": "body_not_object"}
    out = {"read": None, "evidence": hv._evidence_text(d), "shape": None}
    try:
        req = hs.HeartbeatRequest.from_dict(d)
        out["content"] = req.content_digest()
        out["chain"] = req.content_digest(include_audience=False)
    except hs._CanaryShapeError as e:
        out["shape"] = f"canary_chain_error:{e}"
    except hs.HeartbeatError as e:
        out["shape"] = f"schema_invalid:{e}"
    except (ValueError, TypeError, RecursionError):
        out["shape"] = "schema_invalid:the request cannot be canonicalized"
    if out["shape"] is None:
        out["first"] = hs._first_heartbeat_problem(req)
        held["key"] = case.get("resolverKey")
        out["signature"] = validator._check_signature(d, req.subject_did)
        validator.require_action_leaf_hashes = case["requireLeaves"]
        out["root"] = validator._check_action_root(req)
    return out

def sign(case):
    req = hs.HeartbeatRequest.from_dict(case["body"])
    req.sign(Signer(case["seed"], case["method"]))
    return {"body": req.unsigned_dict(), "proof": req.proof}

def voucher(case):
    a = case.get("authority")
    if a is not None:
        a = dict(a, valid_until=at(a["valid_until"]))
    v = cr.build_session_voucher(
        case["subject"], case["validators"], decay_lambda=case["lambda"],
        initial_trust=case["trust"], max_ttl_seconds=case["maxTtl"], scope=case["scope"],
        valid_seconds=case["validSeconds"], authority_epoch=case.get("epoch"),
        issued_at=at(case["issuedUs"]), voucher_id=case["id"], authority=a,
        session_id=case.get("session"),
    )
    return text(v)

def observe(case):
    v = hc.CanaryVerifier()
    steps = []
    for commitment, reveal in case["steps"]:
        try:
            steps.append(v.observe(commitment, reveal))
        except hc.CanaryChainError as e:
            steps.append(str(e))
    return {"steps": steps, "last": v.last_commitment, "expecting": v._expecting_reveal,
            "broken": v.broken}

def collect(case):
    scorer = {"mean": None, "max": hb.max_drift_scorer}.get(case["scorer"])
    if case["scorer"] == "ewma":
        scorer = hb.ewma_drift_scorer(case["alpha"])
    c = hb.BehavioralCollector(intent_drift_scorer=scorer)
    for kind, *event in case["events"]:
        if kind == "call":
            c.record_api_call("e", tokens=event[0], resource=event[1], drift=event[2])
        elif kind == "tokens":
            c.record_tokens(event[0])
        elif kind == "resource":
            c.record_resource_access(event[0])
        else:
            c.record_drift_sample(event[0])
    return text(c.digest())

def problem(check):
    try:
        check()
        return None
    except (hc.CanaryChainError, hb.BehavioralAttestationError) as e:
        return str(e)

def time_until(case):
    found = ht.time_until_threshold(case["voucher"], case["threshold"], at(case["fromUs"]))
    return None if found is None else found.total_seconds()

def answer(fn, case):
    try:
        value = fn(case)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}
    if isinstance(value, float) and not math.isfinite(value):
        return {"error": f"not a finite number: {value}"}
    return {"value": value}

ops = {
    "request": request,
    "sign": sign,
    "observe": observe,
    "voucher": lambda c: answer(voucher, c),
    "collect": lambda c: answer(collect, c),
    "checkValue": lambda c: {"problem": problem(lambda: hc.check_canary_value(c["value"], "value"))},
    "checkDigest": lambda c: {"problem": problem(lambda: hb.validate_behavioral_digest(c["digest"], c["max"]))},
    "fits": lambda c: {"fits": hs._fits(c["value"], c["limit"])},
    "quorumId": lambda c: answer(lambda c: cr.quorum_voucher_id(c["digest"], c["dids"]), c),
    "halfLife": lambda c: answer(lambda c: ht.half_life_seconds(c["lambda"]), c),
    "timeUntil": lambda c: answer(time_until, c),
    "verifyReveal": lambda c: answer(lambda c: hc.verify_reveal(c["reveal"], c["commitment"]), c),
}
print(json.dumps(list(sys.version_info[:2])), flush=True)
for line in sys.stdin:
    case = json.loads(line)
    print(json.dumps(ops[case["op"]](case)), flush=True)
"#;

/// A small random number generator, so that a seed gives the same run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())].clone()
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| self.below(256) as u8)
    }
}

fn b64(raw: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

fn pair(seed: usize) -> crate::keys::Ed25519KeyPair {
    crate::keys::Ed25519KeyPair::from_seed_slice(&[seed as u8 + 1; 32]).unwrap()
}

fn did_key(seed: usize) -> String {
    let mk = crate::multikey::encode_ed25519_public(&pair(seed).public_key()).unwrap();
    format!("did:key:{mk}")
}

fn canary_value(d: &mut Dice) -> String {
    format!("u{}", b64(&d.bytes::<32>()))
}

/// Values that are wrong in some way for most members.
fn junk(d: &mut Dice) -> Value {
    d.pick(&[
        json!(null),
        json!(true),
        json!(0),
        json!(-1),
        json!(1.5),
        json!(""),
        json!("x"),
        json!([]),
        json!({}),
        json!(9_007_199_254_740_991u64),
        json!(9_007_199_254_740_992u64),
        json!("uAAAA"),
        json!([1, "a"]),
        json!({"session": "s"}),
        json!("genesis"),
        json!("did:web:validator.example.com"),
        json!(["did:web:validator.example.com", "did:web:other.example.com"]),
        json!(0.25),
        json!("u".repeat(44)),
    ])
}

/// A canary value that is wrong in some way.
fn bad_canary(d: &mut Dice) -> Value {
    let good = canary_value(d);
    match d.below(6) {
        0 => json!(good[..43]),
        1 => json!(format!("{}=", &good[..43])),
        // The last letter carries two unused bits; here they are set.
        2 => json!(format!("{}B", &good[..43])),
        3 => json!(format!("z{}", &good[1..])),
        4 => json!(format!("{}+{}", &good[..20], &good[21..])),
        _ => junk(d),
    }
}

fn nested(d: &mut Dice, depth: usize) -> Value {
    if depth == 0 || d.chance(3) {
        return match d.below(5) {
            0 => json!("é".repeat(d.below(6))),
            1 => json!("x".repeat(d.below(40))),
            2 => json!(d.below(1000)),
            3 => json!(null),
            _ => json!(0.5),
        };
    }
    if d.chance(2) {
        Value::Array((0..d.below(5)).map(|_| nested(d, depth - 1)).collect())
    } else {
        Value::Object(
            (0..d.below(5))
                .map(|i| {
                    (
                        format!("k{i}{}", "é".repeat(d.below(3))),
                        nested(d, depth - 1),
                    )
                })
                .collect(),
        )
    }
}

/// A heartbeat body that is well formed, for `subject`.
fn body(d: &mut Dice, subject: &str) -> Map<String, Value> {
    let index = d.pick(&[0u64, 0, 1, 2, 7, 9_007_199_254_740_991]);
    let mut b = json!({
        "version": "1.0",
        "type": "heartbeat_request",
        "subject_did": subject,
        "session_id": format!("urn:uuid:{:08x}-0000-4000-8000-000000000000", d.below(1 << 20)),
        "interval_index": index,
        "issued_at": d.pick(&[
            "2026-01-01T00:00:00Z",
            "2026-03-04T05:06:07Z",
            "2026-03-04T05:06:07.250Z",
            "2026-03-04T05:06:07.123456Z",
        ]),
        "actionMerkleRoot": format!("u{}", b64(&d.bytes::<32>())),
        "canaryCommitment": canary_value(d),
        "behavioralDigest": {
            "apiCalls": d.below(5),
            "tokensConsumed": d.below(1000),
            "resourcesAccessed": [],
            "intentDriftScore": 0.0,
        },
    });
    let m = b.as_object_mut().unwrap();
    if index > 0 && !d.chance(4) {
        m.insert("canaryReveal".into(), json!(canary_value(d)));
    }
    if index > 0 && d.chance(4) {
        let n = 1 + d.below(3);
        let reveals: Vec<String> = (0..n).map(|_| canary_value(d)).collect();
        m.insert("canaryEarlierReveals".into(), json!(reveals));
    }
    if d.chance(2) {
        m.insert("authorityEpoch".into(), json!(d.below(9)));
    }
    if d.chance(2) {
        let n = d.below(5);
        let mut leaves: Vec<String> = (0..n)
            .map(|_| format!("u{}", b64(&d.bytes::<32>())))
            .collect();
        if !d.chance(3) {
            let texts: Vec<&str> = leaves.iter().map(String::as_str).collect();
            m.insert(
                "actionMerkleRoot".into(),
                json!(action_root(&texts).unwrap()),
            );
        }
        if n > 0 && d.chance(5) {
            let last = leaves.pop().unwrap();
            let wrong = d.pick(&[
                format!("{last}="),
                format!("{}B", &last[..43]),
                last[..40].to_string(),
                last[1..].to_string(),
            ]);
            leaves.push(wrong);
        }
        m.insert("actionLeafHashes".into(), json!(leaves));
    }
    match d.below(3) {
        0 => {
            m.insert("audience".into(), json!("did:web:validator.example.com"));
        }
        1 => {
            m.insert(
                "audience".into(),
                json!(["did:web:validator.example.com", "did:web:b.example.com"]),
            );
        }
        _ => {}
    }
    if d.chance(3) {
        m.insert(
            "authorityStateDigest".into(),
            json!(format!("uEi{}", b64(&d.bytes::<33>()))),
        );
    }
    if index == 0 && d.chance(2) {
        let p = d.pick(&[json!("genesis"), json!({"session": "urn:uuid:earlier"})]);
        m.insert("predecessor".into(), p);
    }
    b.as_object().unwrap().clone()
}

const NAMES: [&str; 18] = [
    "version",
    "type",
    "subject_did",
    "session_id",
    "interval_index",
    "issued_at",
    "actionMerkleRoot",
    "canaryCommitment",
    "behavioralDigest",
    "canaryReveal",
    "canaryEarlierReveals",
    "authorityEpoch",
    "actionLeafHashes",
    "audience",
    "authorityStateDigest",
    "predecessor",
    "proof",
    "extra",
];

fn damage(d: &mut Dice, m: &mut Map<String, Value>) {
    match d.below(10) {
        0 => {
            m.remove(d.pick(&NAMES));
        }
        1 => {
            let j = junk(d);
            m.insert(d.pick(&NAMES).into(), j);
        }
        2 => {
            let name = d.pick(&["apiCalls", "tokensConsumed", "intentDriftScore", "x"]);
            let options = [junk(d), json!(-0.5), json!(2), json!(1)];
            let j = d.pick(&options);
            if let Some(Value::Object(digest)) = m.get_mut("behavioralDigest") {
                digest.insert(name.into(), j);
            }
        }
        3 => {
            let p = d.pick(&[
                json!("genesis"),
                json!({"session": "s"}),
                json!({"session": ""}),
                json!({"session": "s", "x": 1}),
                json!(5),
            ]);
            m.insert("predecessor".into(), p);
        }
        4 => {
            let t = d.pick(&[
                json!("yesterday"),
                json!("2026-01-01T00:00:00+00:00"),
                json!("2026-01-01t00:00:00z"),
                json!("10000-01-01T00:00:00Z"),
                json!("2026-02-30T00:00:00Z"),
                json!(5),
            ]);
            m.insert("issued_at".into(), t);
        }
        5 => {
            let c = bad_canary(d);
            let name = d.pick(&["canaryCommitment", "canaryReveal"]);
            m.insert(name.into(), c);
        }
        6 => {
            let options = [
                json!([]),
                json!(vec!["uAAAA"; 2]),
                json!(vec![canary_value(d); 17]),
                junk(d),
            ];
            let earlier = d.pick(&options);
            m.insert("canaryEarlierReveals".into(), earlier);
        }
        7 => {
            let a = d.pick(&[
                json!([]),
                json!(vec!["did:web:a"; 17]),
                json!(""),
                json!([5]),
                json!(["x".repeat(1025)]),
            ]);
            m.insert("audience".into(), a);
        }
        8 => {
            let n = nested(d, 4);
            m.insert("extra".into(), n);
        }
        _ => {
            let v = d.pick(&[
                json!("y".repeat(5000)),
                json!(-1),
                json!(1.5),
                json!(9_007_199_254_740_992u64),
            ]);
            let name = d.pick(&[
                "interval_index",
                "authorityEpoch",
                "actionMerkleRoot",
                "extra",
            ]);
            m.insert(name.into(), v);
        }
    }
}

fn damage_proof(d: &mut Dice, m: &mut Map<String, Value>) {
    let Some(Value::Object(proof)) = m.get_mut("proof") else {
        return;
    };
    match d.below(6) {
        0 => {
            proof.insert("proofPurpose".into(), json!("authentication"));
        }
        1 => {
            proof.insert("cryptosuite".into(), json!("eddsa-rdfc-2022"));
        }
        2 => {
            proof.insert("created".into(), json!("2026-01-01T00:00:01Z"));
        }
        3 => {
            let value = proof["proofValue"].as_str().unwrap_or("z").to_string();
            let flipped = if value.ends_with('2') { "3" } else { "2" };
            proof.insert(
                "proofValue".into(),
                json!(format!("{}{flipped}", &value[..value.len() - 1])),
            );
        }
        4 => {
            proof.remove(d.pick(&["proofPurpose", "verificationMethod", "proofValue", "type"]));
        }
        _ => {
            m.insert("proof".into(), junk(d));
        }
    }
}

/// One heartbeat as text, and the key a resolver gives for its agent.
fn request_case(d: &mut Dice) -> (String, Option<usize>) {
    let signer = d.below(3);
    let (subject, resolver) = match d.below(4) {
        0 | 1 => (did_key(signer), None),
        2 => ("did:web:agent.example.com".to_string(), Some(d.below(3))),
        _ => (did_key(signer), Some(d.below(3))),
    };
    let mut m = body(d, &subject);
    let damaged_first = d.chance(2);
    if damaged_first {
        for _ in 0..d.below(3) {
            damage(d, &mut m);
        }
    }
    if !d.chance(4) && !m.contains_key("proof") {
        let method = match d.below(5) {
            0 => format!("{subject}#key-1"),
            1 => format!("{subject}#x"),
            _ => crate::verification_method::ed25519_method(&subject),
        };
        let key = if d.chance(5) {
            pair(d.below(3))
        } else {
            pair(signer)
        };
        if let Ok(to_sign) = prepare_signature(&m, &method) {
            let proof =
                proof_json::attach(&to_sign.proof, &key.sign(&to_sign.signing_input)).unwrap();
            m.insert("proof".into(), proof);
        }
    }
    if !damaged_first {
        for _ in 0..d.below(2) {
            damage(d, &mut m);
        }
    }
    if d.chance(4) {
        damage_proof(d, &mut m);
    }
    if d.chance(4) {
        let options = [
            json!({"a": 1}),
            json!("x"),
            json!({"a": "x".repeat(20_000)}),
            nested(d, 9),
        ];
        let state = d.pick(&options);
        m.insert("authorityState".into(), state);
    }
    if d.chance(4) {
        let links = d.pick(&[
            json!([]),
            json!([{}]),
            json!(vec![json!({}); 6]),
            json!([{"a": "x".repeat(9000)}]),
            json!("x"),
        ]);
        m.insert("lineage".into(), links);
    }
    let mut text = serde_json::to_string(&m).unwrap();
    match d.below(14) {
        0 => {
            let zero = d.pick(&["-0", "-0.0", "0.0", "0e0", "-1e-400"]);
            text = text.replacen(
                "\"interval_index\":0",
                &format!("\"interval_index\":{zero}"),
                1,
            );
        }
        1 => {
            let zero = d.pick(&["-0", "-0.0", "1.0", "1e0"]);
            text = text.replacen("\"apiCalls\":0", &format!("\"apiCalls\":{zero}"), 1);
        }
        2 => {
            text.pop();
            text.push_str(",\"interval_index\":3}");
        }
        3 => text = text.replacen("\"intentDriftScore\":0.0", "\"intentDriftScore\":NaN", 1),
        4 => text.push_str(" x"),
        5 => text = d.pick(&["[]", "5", "\"x\"", "", "{"]).to_string(),
        6 => text = text.replacen("\"intentDriftScore\":0.0", "\"intentDriftScore\":1e400", 1),
        _ => {}
    }
    (text, resolver)
}

/// The core's answers for one heartbeat, in the form the script writes.
fn ours_request(text: &str, resolver: Option<usize>, require_leaves: bool) -> Value {
    let d = match read_request(text) {
        Err(reason) => return json!({ "read": reason }),
        Ok(d) => d,
    };
    let v = Value::Object(d.clone());
    let mut out = json!({
        "read": null,
        "evidence": evidence_text(&v),
        "shape": shape_problem(&v).map(|p| p.reason()),
    });
    if out["shape"].is_null() {
        out["content"] = json!(content_digest(&d, true));
        out["chain"] = json!(content_digest(&d, false));
        out["first"] = json!(first_heartbeat_problem(&d));
        let subject = d["subject_did"].as_str().unwrap();
        let key = resolver
            .map(|s| pair(s).public_key().to_vec())
            .or_else(|| did_key_public_key(subject));
        out["signature"] = json!(signature_problem(&d, subject, key.as_deref()));
        out["root"] = json!(action_root_problem(&d, require_leaves));
    }
    out
}

#[derive(Default)]
struct Tally {
    same: u64,
    stricter: u64,
    words: u64,
    different: u64,
    /// For each stricter answer: the reference's verdict, then the core's.
    kinds: BTreeMap<String, u64>,
}

/// The first refusal of a heartbeat answer, or "accepted".
fn verdict(a: &Value) -> String {
    for k in ["read", "shape", "first", "signature", "root"] {
        if let Some(why) = a.get(k).and_then(Value::as_str) {
            let short: String = why.chars().take(48).collect();
            return format!("{k} {short}");
        }
    }
    "accepted".into()
}

/// Compares one answer pair: `Some(true)` when the core refused where the
/// reference answered.
fn note(
    tally: &mut Tally,
    op: &str,
    case: &Value,
    want: &Value,
    got: &Value,
    stricter: bool,
    same: bool,
) {
    if same {
        tally.same += 1;
    } else if stricter {
        tally.stricter += 1;
        if tally.stricter <= 5 {
            println!("stricter {op}: {case}\nPython: {want}\nhere:   {got}\n");
        }
    } else {
        tally.different += 1;
        if tally.different <= 10 {
            println!("DIFFERENT {op}: {case}\nPython: {want}\nhere:   {got}\n");
        }
    }
}

fn compare_request(tally: &mut Tally, case: &Value, want: &Value, got: &Value) {
    let refused = |a: &Value| !a["read"].is_null() || !a["shape"].is_null();
    if want["read"] != got["read"] {
        let stricter = want["read"].is_null() && !got["read"].is_null();
        if stricter {
            *tally
                .kinds
                .entry(format!("{} -> {}", verdict(want), verdict(got)))
                .or_default() += 1;
        }
        return note(tally, "request", case, want, got, stricter, false);
    }
    if !want["read"].is_null() {
        return note(tally, "request", case, want, got, false, true);
    }
    if want["evidence"] != got["evidence"] {
        return note(tally, "request (evidence)", case, want, got, false, false);
    }
    if want["shape"] != got["shape"] {
        // The reason and the member it names, such as
        // "schema_invalid:audience": the rest is wording.
        let prefix = |a: &Value| {
            a["shape"]
                .as_str()
                .map(|s| s.split(' ').next().unwrap_or("").to_string())
        };
        if prefix(want).is_some() && prefix(want) == prefix(got) {
            tally.words += 1;
            if tally.words <= 5 {
                println!(
                    "words: Python {}\n       here   {}\n",
                    want["shape"], got["shape"]
                );
            }
            return note(tally, "request", case, want, got, false, true);
        }
        let stricter = !refused(want) && refused(got);
        if stricter {
            *tally
                .kinds
                .entry(format!("{} -> {}", verdict(want), verdict(got)))
                .or_default() += 1;
        }
        return note(tally, "request", case, want, got, stricter, false);
    }
    let same = ["content", "chain", "first", "signature", "root"]
        .iter()
        .all(|k| want.get(*k) == got.get(*k));
    // The core may refuse a signature or a root that the reference takes,
    // and nothing else may differ.
    let refuses_more = |k: &str| want[k] == got[k] || (want[k].is_null() && !got[k].is_null());
    let stricter = ["content", "chain", "first"].iter().all(|k| want.get(*k) == got.get(*k))
        && refuses_more("signature")
        // The core reads a leaf hash in its one spelling only. For another
        // spelling the two may refuse for different reasons.
        && (want["root"] == got["root"] || !got["root"].is_null());
    if stricter && !same {
        *tally
            .kinds
            .entry(format!("{} -> {}", verdict(want), verdict(got)))
            .or_default() += 1;
    }
    note(tally, "request", case, want, got, stricter, same)
}

fn number(v: &Value) -> Option<f64> {
    v.as_f64()
}

/// Both answer the same value, or both refuse; or only the core refuses.
fn compare_answer(
    tally: &mut Tally,
    op: &str,
    case: &Value,
    want: &Value,
    got: core::result::Result<Value, String>,
) {
    let got_json = match &got {
        Ok(v) => json!({ "value": v }),
        Err(e) => json!({ "error": e }),
    };
    match (want.get("value"), got) {
        (Some(w), Ok(g)) => {
            let same = match (number(w), number(&g)) {
                (Some(a), Some(b)) => a.to_bits() == b.to_bits() || (a == 0.0 && b == 0.0),
                _ => *w == g,
            };
            note(tally, op, case, want, &got_json, false, same)
        }
        (Some(_), Err(_)) => note(tally, op, case, want, &got_json, true, false),
        (None, Ok(_)) => note(tally, op, case, want, &got_json, false, false),
        (None, Err(_)) => note(tally, op, case, want, &got_json, false, true),
    }
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn voucher_case(d: &mut Dice) -> Value {
    let issued: i64 = d.pick(&[
        1_767_225_600_000_000,
        1_767_225_600_123_456,
        253_402_300_799_000_000 - 30_000_000,
        -62_135_596_800_000_000,
        -1_500_000,
    ]);
    let mut case = json!({
        "op": "voucher",
        "subject": did_key(0),
        "validators": d.pick(&[vec!["did:web:v.example.com"], vec!["did:web:a", "did:web:b"]]),
        "lambda": d.pick(&[0.01, 0.0, 1e-9, 2.5]),
        "trust": d.pick(&[1.0, 0.5, 0.0]),
        "maxTtl": d.pick(&[3600u64, 0, 86_400]),
        "scope": d.pick(&[vec!["agent_actions"], vec![], vec!["a", "b"]]),
        "validSeconds": d.pick(&[120u64, 1, 0, 60, 300_000_000_000]),
        "issuedUs": issued,
        "id": "urn:uuid:00000000-0000-8000-8000-000000000001",
    });
    if d.chance(3) {
        case["epoch"] = json!(d.pick(&[0u64, 7, 9_007_199_254_740_991, 9_007_199_254_740_992]));
    }
    if d.chance(2) {
        case["authority"] = json!({
            "digest": d.pick(&["uEiAAAA", ""]),
            "epoch": d.pick(&[0u64, 5, 9_007_199_254_740_992]),
            "status": d.pick(&["active", "", "suspended"]),
            "issuer": d.pick(&["did:web:issuer.example.com", ""]),
            "valid_until": issued + d.pick(&[-100_000_000i64, 0, 30_500_000, 10_000_000_000]),
        });
    }
    if d.chance(2) {
        case["session"] = json!("urn:uuid:s");
    }
    case
}

fn ours_voucher(case: &Value) -> core::result::Result<Value, String> {
    let list = |name: &str| texts(&case[name]);
    let (validators, scope) = (list("validators"), list("scope"));
    let authority = case
        .get("authority")
        .map(|a| voucher_build::VoucherAuthority {
            digest: a["digest"].as_str().unwrap().into(),
            epoch: a["epoch"].as_u64().unwrap(),
            status: a["status"].as_str().unwrap().into(),
            issuer: a["issuer"].as_str().unwrap().into(),
            valid_until_ns: i128::from(a["valid_until"].as_i64().unwrap()) * 1000,
        });
    let parts = voucher_build::VoucherParts {
        subject_did: case["subject"].as_str().unwrap(),
        validator_dids: &validators,
        decay_lambda: case["lambda"].as_f64().unwrap(),
        initial_trust: case["trust"].as_f64().unwrap(),
        max_ttl_seconds: case["maxTtl"].as_u64().unwrap(),
        scope: &scope,
        valid_seconds: case["validSeconds"].as_u64().unwrap(),
        authority_epoch: case.get("epoch").and_then(Value::as_u64),
        issued_at_ns: i128::from(case["issuedUs"].as_i64().unwrap()) * 1000,
        voucher_id: case["id"].as_str(),
        authority: authority.as_ref(),
        session_id: case.get("session").and_then(Value::as_str),
    };
    voucher_build::build_session_voucher(&parts)
        .map(|v| json!(String::from_utf8(crate::jcs::canonicalize(&Value::Object(v))).unwrap()))
        .map_err(|e| e.to_string())
}

fn time_case(d: &mut Dice) -> Value {
    let mut voucher = json!({
        "type": ["VerifiableCredential", "SessionVoucher"],
        "validFrom": d.pick(&["2026-01-01T00:00:00Z", "2026-01-01T00:00:00.123456Z", "soon"]),
        "credentialSubject": {
            "initialTrust": d.pick(&[json!(1.0), json!(0.5), json!(0), json!(2), json!("1")]),
            "decayLambda": d.pick(&[json!(0.01), json!(0), json!(1e-9), json!(5.0), json!(-1)]),
        },
    });
    if d.chance(8) {
        voucher.as_object_mut().unwrap().remove(d.pick(&[
            "type",
            "validFrom",
            "credentialSubject",
        ]));
    }
    let start: i64 = 1_767_225_600_000_000;
    json!({
        "op": "timeUntil",
        "voucher": voucher,
        "threshold": d.pick(&[json!(0.5), json!(0.7), json!(0), json!(-1), json!(1.0), json!(2.0), json!(1e-300)]),
        "fromUs": start + d.pick(&[-5_000_000i64, 0, 1, 12_345_678, 400_000_000_000, 3_600_000_000]),
    })
}

fn collect_case(d: &mut Dice) -> Value {
    let resources: Vec<String> = (0..70).map(|i| format!("r{i}")).collect();
    let events: Vec<Value> = (0..d.below(120))
        .map(|_| match d.below(4) {
            0 => {
                let r = if d.chance(2) {
                    json!(d.pick(&resources))
                } else {
                    json!(null)
                };
                let drift = if d.chance(2) {
                    json!(d.below(1001) as f64 / 1000.0)
                } else {
                    json!(null)
                };
                json!(["call", d.below(50), r, drift])
            }
            1 => json!(["tokens", d.below(1000)]),
            2 => json!(["resource", d.pick(&resources)]),
            _ => {
                let any = json!(d.below(1001) as f64 / 1000.0);
                json!([
                    "drift",
                    d.pick(&[json!(0.1), json!(0.0), json!(1.0), any, json!(1.5)])
                ])
            }
        })
        .collect();
    json!({
        "op": "collect",
        "events": events,
        "scorer": d.pick(&["mean", "max", "ewma"]),
        "alpha": d.pick(&[0.3, 1.0, 0.05, 0.0, 1.5]),
    })
}

fn ours_collect(case: &Value) -> core::result::Result<Value, String> {
    let (mut calls, mut tokens) = (0u64, 0u64);
    let (mut named, mut seen, mut samples) = (Vec::new(), HashSet::new(), Vec::new());
    let mut touch = |r: &str, named: &mut Vec<String>| {
        if seen.insert(r.to_string()) && named.len() < behavioral::DEFAULT_MAX_RESOURCES {
            named.push(r.to_string());
        }
    };
    for event in case["events"].as_array().unwrap() {
        match event[0].as_str().unwrap() {
            "call" => {
                calls += 1;
                tokens += event[1].as_u64().unwrap();
                if let Some(r) = event[2].as_str() {
                    touch(r, &mut named);
                }
                if let Some(x) = event[3].as_f64() {
                    samples.push(x);
                }
            }
            "tokens" => tokens += event[1].as_u64().unwrap(),
            "resource" => touch(event[1].as_str().unwrap(), &mut named),
            _ => samples.push(event[1].as_f64().unwrap()),
        }
    }
    let scorer = match case["scorer"].as_str().unwrap() {
        "mean" => behavioral::Scorer::Mean,
        "max" => behavioral::Scorer::Max,
        _ => behavioral::Scorer::Ewma(case["alpha"].as_f64().unwrap()),
    };
    let fail = |e: crate::error::CoreError| e.to_string();
    let total = Some(seen_len(&case["events"]));
    let activity = behavioral::Activity {
        api_calls: calls,
        tokens_consumed: tokens,
        resources: named,
        resources_total: total,
        drift: behavioral::score(&samples, scorer).map_err(fail)?,
    };
    let digest = behavioral::build(&activity).map_err(fail)?;
    Ok(json!(String::from_utf8(crate::jcs::canonicalize(
        &Value::Object(digest)
    ))
    .unwrap()))
}

/// How many different resources the events touch.
fn seen_len(events: &Value) -> u64 {
    let mut seen = HashSet::new();
    for event in events.as_array().unwrap() {
        let r = match event[0].as_str().unwrap() {
            "call" => event[2].as_str(),
            "resource" => event[1].as_str(),
            _ => None,
        };
        if let Some(r) = r {
            seen.insert(r.to_string());
        }
    }
    seen.len() as u64
}

fn digest_case(d: &mut Dice) -> Value {
    let mut digest = json!({
        "apiCalls": d.below(9),
        "tokensConsumed": d.below(900),
        "resourcesAccessed": (0..d.below(4)).map(|i| format!("r{i}")).collect::<Vec<_>>(),
        "intentDriftScore": d.pick(&[json!(0.0), json!(0.5), json!(1), json!(1.5), json!(-0.25), json!(1e300), json!(2)]),
    });
    let m = digest.as_object_mut().unwrap();
    if d.chance(2) {
        let options = [json!(0), json!(2), json!(3), json!(99), junk(d)];
        m.insert("resourcesTotal".into(), d.pick(&options));
    }
    if d.chance(2) {
        let options = [json!(true), json!(false), junk(d)];
        m.insert("resourcesTruncated".into(), d.pick(&options));
    }
    for _ in 0..d.below(3) {
        let name = d.pick(&[
            "apiCalls",
            "tokensConsumed",
            "resourcesAccessed",
            "intentDriftScore",
            "resourcesTotal",
        ]);
        if d.chance(3) {
            m.remove(name);
        } else {
            let options = [junk(d), json!(["a", 1]), json!(-0.5), json!(vec!["r"; 70])];
            let j = d.pick(&options);
            m.insert(name.into(), j);
        }
    }
    let digest = if d.chance(20) { junk(d) } else { digest };
    json!({"op": "checkDigest", "digest": digest, "max": d.pick(&[64u64, 64, 0, 2, 100])})
}

fn observe_case(d: &mut Dice) -> (Value, Vec<String>) {
    let secrets: Vec<String> = (0..6).map(|_| canary_value(d)).collect();
    let commitments: Vec<String> = secrets
        .iter()
        .map(|s| canary::commitment(s).unwrap())
        .collect();
    let steps: Vec<Value> = (0..1 + d.below(6))
        .map(|k| {
            let commitment = match d.below(12) {
                0 => bad_canary(d),
                _ => json!(commitments[k]),
            };
            let reveal = match (k, d.below(10)) {
                (0, _) => json!(null),
                (_, 0) => json!(null),
                (_, 1) => json!(secrets[d.below(6)]),
                (_, 2) => bad_canary(d),
                _ => json!(secrets[k - 1]),
            };
            json!([commitment, reveal])
        })
        .collect();
    (json!({"op": "observe", "steps": steps}), secrets)
}

fn ours_observe(case: &Value) -> Value {
    let mut state = canary::VerifierState::default();
    let mut steps = Vec::new();
    for step in case["steps"].as_array().unwrap() {
        let reveal = Some(&step[1]).filter(|r| !r.is_null());
        match canary::observe(&state, &step[0], reveal) {
            Ok((intact, next)) => {
                steps.push(json!(intact));
                state = next;
            }
            Err(e) => steps.push(json!(bare(e))),
        }
    }
    json!({
        "steps": steps,
        "last": state.last_commitment,
        "expecting": state.expecting_reveal,
        "broken": state.broken,
    })
}

/// The core's error text without the kind the error type puts first.
fn bare(e: crate::error::CoreError) -> String {
    match e {
        crate::error::CoreError::Json(m) => m,
        other => other.to_string(),
    }
}

/// A folder for the Python's HOME, removed when the test ends. It is new:
/// its name holds 16 random bytes, and it is made only if nothing is there
/// yet, readable by its owner alone. A folder someone left at that name is
/// never used.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Self {
        for _ in 0..8 {
            let mut name = [0u8; 16];
            crate::random::fill(&mut name).expect("random bytes");
            let hex: String = name.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("heartbeat-check-{hex}"));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(&path) {
                Ok(()) => return Scratch(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot make a folder for the Python's HOME: {e}"),
            }
        }
        panic!("no new folder name for the Python's HOME after 8 tries");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "needs a Python that can import vouch: set HEARTBEAT_PYTHON and HEARTBEAT_REPO"]
fn the_same_answers_as_the_reference() {
    let python = std::env::var("HEARTBEAT_PYTHON").expect("HEARTBEAT_PYTHON names a Python");
    let repo = std::env::var("HEARTBEAT_REPO").expect("HEARTBEAT_REPO names a checkout");
    let number = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |text| text.parse().expect("a number"))
    };
    let (rounds, seed) = (
        number("HEARTBEAT_ROUNDS", 2000),
        number("HEARTBEAT_SEED", 1),
    );
    let home = Scratch::new();
    let mut child = Command::new(python)
        .args(["-B", "-s", "-c", PYTHON])
        .env("PYTHONPATH", &repo)
        .env("HEARTBEAT_REPO", &repo)
        .env("HOME", &home.0)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONNOUSERSITE", "1")
        .env_remove("VOUCH_DIR")
        .env_remove("VOUCH_KEY")
        .env_remove("VOUCH_DID")
        .env_remove("VOUCH_KEY_PASSPHRASE")
        .env_remove("VOUCH_POLICY")
        .env_remove("VOUCH_GRANT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start Python");
    let mut stdin = child.stdin.take().unwrap();
    let mut answers = BufReader::new(child.stdout.take().unwrap()).lines();
    let version: Value =
        serde_json::from_str(&answers.next().expect("Python started").unwrap()).unwrap();
    let mut ask = |case: &Value| -> Value {
        writeln!(stdin, "{case}").unwrap();
        serde_json::from_str(&answers.next().expect("Python stopped").unwrap()).unwrap()
    };

    let mut tallies: BTreeMap<&str, Tally> = BTreeMap::new();
    let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    for _ in 0..rounds {
        for _ in 0..3 {
            let (text, resolver) = request_case(&mut d);
            let mut case = json!({"op": "request", "text": text});
            if let Some(s) = resolver {
                case["resolverKey"] =
                    json!(crate::multikey::encode_ed25519_public(&pair(s).public_key()).unwrap());
            }
            let require_leaves = !d.chance(3);
            case["requireLeaves"] = json!(require_leaves);
            let want = ask(&case);
            let got = ours_request(&text, resolver, require_leaves);
            compare_request(tallies.entry("request").or_default(), &case, &want, &got);
        }

        // The proof each side makes over one body is the same.
        let signer = d.below(3);
        let subject = if d.chance(3) {
            "did:web:agent.example.com".to_string()
        } else {
            did_key(signer)
        };
        let method = crate::verification_method::ed25519_method(&subject);
        let case = json!({"op": "sign", "body": body(&mut d, &subject), "seed": hex(&[signer as u8 + 1; 32]), "method": method});
        let want = ask(&case);
        let theirs = want["body"].as_object().unwrap();
        let to_sign = prepare_signature(theirs, &method).unwrap();
        let signature = pair(signer).sign(&to_sign.signing_input);
        let got =
            attach_signature(theirs, &method, &signature, &pair(signer).public_key()).unwrap();
        let same =
            crate::jcs::canonicalize(&got["proof"]) == crate::jcs::canonicalize(&want["proof"]);
        note(
            tallies.entry("sign").or_default(),
            "sign",
            &case,
            &want,
            &Value::Object(got),
            false,
            same,
        );

        let case = voucher_case(&mut d);
        let want = ask(&case);
        compare_answer(
            tallies.entry("voucher").or_default(),
            "voucher",
            &case,
            &want,
            ours_voucher(&case),
        );

        let pool = ["did:web:a", "did:web:b", "did:web:c", ""];
        let dids: Vec<String> = (0..d.below(4)).map(|_| d.pick(&pool).to_string()).collect();
        let digest = d.pick(&[
            "",
            "abc",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        ]);
        let case = json!({"op": "quorumId", "digest": digest, "dids": dids});
        let want = ask(&case);
        let got = voucher_build::quorum_voucher_id(digest, &dids)
            .map(Value::from)
            .map_err(bare);
        compare_answer(
            tallies.entry("quorumId").or_default(),
            "quorumId",
            &case,
            &want,
            got,
        );

        let lambda = d.pick(&[
            0.01, 0.1, 1e-300, 5e-324, 1e308, 0.0, -1.0, -0.0, 3.0, 1e-10,
        ]);
        let case = json!({"op": "halfLife", "lambda": lambda});
        let want = ask(&case);
        let got = voucher_build::half_life_seconds(lambda)
            .map(Value::from)
            .map_err(bare);
        compare_answer(
            tallies.entry("halfLife").or_default(),
            "halfLife",
            &case,
            &want,
            got,
        );

        let case = time_case(&mut d);
        let want = ask(&case);
        let from = i128::from(case["fromUs"].as_i64().unwrap()) * 1000;
        let got = voucher_build::time_until_threshold(
            &case["voucher"],
            case["threshold"].as_f64().unwrap(),
            from,
        )
        .map(|t| json!(t))
        .map_err(bare);
        compare_answer(
            tallies.entry("timeUntil").or_default(),
            "timeUntil",
            &case,
            &want,
            got,
        );

        let case = collect_case(&mut d);
        let want = ask(&case);
        compare_answer(
            tallies.entry("collect").or_default(),
            "collect",
            &case,
            &want,
            ours_collect(&case),
        );

        let case = digest_case(&mut d);
        let want = ask(&case);
        let got = json!({"problem": behavioral::digest_problem(&case["digest"], case["max"].as_u64().unwrap() as usize)});
        note(
            tallies.entry("checkDigest").or_default(),
            "checkDigest",
            &case,
            &want,
            &got,
            false,
            want == got,
        );

        let value = if d.chance(2) {
            json!(canary_value(&mut d))
        } else {
            bad_canary(&mut d)
        };
        let case = json!({"op": "checkValue", "value": value});
        let want = ask(&case);
        let got = json!({"problem": canary::value_problem(&case["value"], "value")});
        note(
            tallies.entry("checkValue").or_default(),
            "checkValue",
            &case,
            &want,
            &got,
            false,
            want == got,
        );

        let (case, secrets) = observe_case(&mut d);
        let want = ask(&case);
        let got = ours_observe(&case);
        note(
            tallies.entry("observe").or_default(),
            "observe",
            &case,
            &want,
            &got,
            false,
            want == got,
        );

        let options = [
            json!(secrets[0]),
            json!(secrets[1]),
            json!("uAAA"),
            json!(""),
            json!("x"),
            bad_canary(&mut d),
        ];
        let reveal = d.pick(&options);
        let options = [
            canary::commitment(&secrets[0]).unwrap(),
            String::new(),
            canary_value(&mut d),
        ];
        let commitment = d.pick(&options);
        if let Some(reveal) = reveal.as_str() {
            let case = json!({"op": "verifyReveal", "reveal": reveal, "commitment": commitment});
            let want = ask(&case);
            let got = canary::verify_reveal(reveal, &commitment)
                .map(Value::from)
                .map_err(bare);
            compare_answer(
                tallies.entry("verifyReveal").or_default(),
                "verifyReveal",
                &case,
                &want,
                got,
            );
        }

        let value = nested(&mut d, 10);
        let limit = d.below(300);
        let case = json!({"op": "fits", "value": value, "limit": limit});
        let want = ask(&case);
        let got = json!({"fits": fits(&case["value"], limit, FITS_DEPTH)});
        note(
            tallies.entry("fits").or_default(),
            "fits",
            &case,
            &want,
            &got,
            false,
            want == got,
        );
    }
    drop(stdin);
    child.wait().unwrap();
    drop(home);
    let mut different = 0;
    println!("Python {version}, seed {seed}, {rounds} rounds");
    for (op, t) in &tallies {
        println!(
            "{op:>13}: {} same, {} stricter, {} worded differently, {} different",
            t.same, t.stricter, t.words, t.different
        );
        different += t.different;
        for (kind, n) in &t.kinds {
            println!("{:>15} stricter: {kind}", n);
        }
    }
    assert_eq!(different, 0);
    assert!(tallies["request"].same > 0);
}

fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}
