//! Reports of tries, sent to the vitals service a job card counts at.
//!
//! A guard refuses a call outside the job card on its own: the call never
//! reaches the counter. So when one agent keeps trying, the guard tells the
//! vitals service, which may pause that agent (`crate::job_pause`). Two
//! kinds of report, each signed:
//!
//! - `VouchGuardReport`, by a guard the card's owner named in `watchedBy`.
//!   It carries the agent-signed calls it refused, with their arguments, the
//!   job pass and the session proof that came with each. The vitals service
//!   believes none of the guard's words: it checks every call again itself,
//!   and counts a call only when it is truly outside the card.
//! - `VouchRefusalReport`, by the agent itself: calls its own SDK refused
//!   before signing them. It is believed because it can only hurt the agent
//!   that signs it.
//!
//! ```json
//! {"@context": [...], "type": "VouchGuardReport",
//!  "guard": "<guard DID>", "job": "<card digest>", "member": "<agent DID>",
//!  "tries": [{"credential": {...}, "arguments": {...},
//!             "livePass": {...}, "sessionProof": {...}}],
//!  "validFrom": ..., "validUntil": ..., "proof": {eddsa-jcs-2022}}
//! ```
//!
//! A self-report has `"type": "VouchRefusalReport"`, no `guard`, and
//! `refused: [{action, target, resource, at}]`; its proof is the member's.
//! Each lasts at most 60 seconds and carries 1 to [`MAX_TRIES`] tries.
//!
//! Rules: `job.reportBuild`, `job.reportVerify`.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};
use sha2::Digest;

use crate::credentials::{VC_CONTEXT_V2, VOUCH_CONTEXT_V1};
use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::rule_request::object;
use crate::time::{epoch_seconds_to_iso, iso_to_epoch_seconds};

/// A guard's report.
pub const GUARD_REPORT: &str = "VouchGuardReport";
/// An agent's own report of what its SDK refused.
pub const REFUSAL_REPORT: &str = "VouchRefusalReport";
/// The most tries one report carries.
pub const MAX_TRIES: usize = 8;
/// How long a report lasts, in seconds.
pub const REPORT_SECONDS: i64 = 60;
/// How far a report's start may be ahead of the reader's clock.
pub const REPORT_SKEW_SECONDS: i64 = 5;
/// The longest text in a self-report's entry.
const MAX_TEXT: usize = 1024;

type ReportRule = fn(&Value) -> Result<Value>;

pub(crate) const RULES: &[(&str, ReportRule)] = &[
    ("job.reportBuild", build_json),
    ("job.reportVerify", verify_json),
    ("job.reportNote", note_json),
];

/// `{guard, code, credential, arguments?, livePass?, sessionProof?}` to
/// `{try}`: whether a call the guard `guard` refused with `code` goes in a
/// report, and what to send. `try` is null unless the refusal is a try
/// (`job.isTry`; a full line is the counter's to judge) under a job card
/// counted at a vitals service that names `guard` in `watchedBy`. Otherwise
/// `{card, job, member, mark, attempt}`: the card, its digest, the agent
/// that signed the call, the call's own fingerprint (`sha256:` and the hex
/// of its JCS bytes), and the try for `job.reportBuild`. Every guard in
/// every language asks this, so they all report the same calls.
fn note_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "guard",
            "code",
            "credential",
            "arguments",
            "livePass",
            "sessionProof",
        ],
    )?;
    let guard = text(m, "guard")?;
    let code = text(m, "code")?;
    let credential = m
        .get("credential")
        .filter(|c| c.is_object())
        .ok_or_else(|| bad("\"credential\" must be the signed call"))?;
    let none = json!({ "try": null });
    if !crate::job_pause::is_try(code, false) {
        return Ok(none);
    }
    let Some(card) = crate::job::chain_grants(credential).first().copied() else {
        return Ok(none);
    };
    let Some(read) = crate::job::job_of(card).and_then(|j| crate::job::Card::read(j).ok()) else {
        return Ok(none);
    };
    if !read.watched_by.iter().any(|d| d == guard) {
        return Ok(none);
    }
    let Some(member) = crate::decision::issuer_did(credential) else {
        return Ok(none);
    };
    let mut attempt = json!({
        "credential": credential,
        "arguments": m.get("arguments").filter(|a| a.is_object()).cloned().unwrap_or(json!({})),
    });
    for name in ["livePass", "sessionProof"] {
        if let Some(v) = m.get(name).filter(|v| v.is_object()) {
            attempt[name] = v.clone();
        }
    }
    let digest = sha2::Sha256::digest(crate::jcs::canonicalize(credential));
    let mark: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok(json!({"try": {
        "card": card,
        "job": crate::job::card_digest(card)?,
        "member": member,
        "mark": format!("sha256:{mark}"),
        "attempt": attempt,
    }}))
}

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn text<'a>(m: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    m.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(format!("\"{name}\" must be text")))
}

fn did_ok(did: &str) -> bool {
    did.starts_with("did:") && did.len() <= 512 && !did.chars().any(char::is_control)
}

/// A card digest as the chain names it: `u` and the base64url of a SHA-256
/// multihash (`uEi...`, 47 characters).
fn digest_ok(digest: &str) -> bool {
    digest.len() == 47
        && digest.starts_with("uEi")
        && digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// One try a guard refused: the signed call, its arguments, and the job
/// pass and session proof that came with it.
fn try_ok(t: &Value) -> bool {
    let Some(m) = t.as_object() else {
        return false;
    };
    let names_ok = m.keys().all(|k| {
        matches!(
            k.as_str(),
            "credential" | "arguments" | "livePass" | "sessionProof"
        )
    });
    names_ok
        && m.get("credential").is_some_and(Value::is_object)
        && m.get("arguments").is_some_and(Value::is_object)
        && m.get("livePass").is_none_or(Value::is_object)
        && m.get("sessionProof").is_none_or(Value::is_object)
}

/// One call an agent's SDK refused before signing it.
fn refused_ok(r: &Value) -> bool {
    let Some(m) = r.as_object() else {
        return false;
    };
    m.len() == 4
        && ["action", "target", "resource", "at"].iter().all(|k| {
            m.get(*k)
                .and_then(Value::as_str)
                .is_some_and(|v| !v.is_empty() && v.len() <= MAX_TEXT)
        })
        && m.get("at")
            .and_then(Value::as_str)
            .is_some_and(|at| crate::time::parse_protocol_time_ns(at).is_ok())
}

fn list<'a>(
    m: &'a Map<String, Value>,
    name: &str,
    ok: fn(&Value) -> bool,
) -> Result<&'a Vec<Value>> {
    m.get(name)
        .and_then(Value::as_array)
        .filter(|a| (1..=MAX_TRIES).contains(&a.len()) && a.iter().all(ok))
        .ok_or_else(|| bad(format!("\"{name}\" must list 1 to {MAX_TRIES} tries")))
}

/// `{kind, by, seed, job, member?, tries | refused, now}` to `{report}`:
/// a guard's report (`kind: "guard"`, `by` the guard's did:key, `member` the
/// agent that tried) or a self-report (`kind: "self"`, `by` the agent),
/// signed with `seed` (64 hex digits) and checked before it leaves.
fn build_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn", "kind", "by", "seed", "job", "member", "tries", "refused", "now",
        ],
    )?;
    let by = text(m, "by")?;
    let job = text(m, "job")?;
    let now = text(m, "now")?;
    if !by.starts_with("did:key:z") || !did_ok(by) {
        return Err(bad(
            "\"by\" must be the signer's did:key: no other key can be read here",
        ));
    }
    if !digest_ok(job) {
        return Err(bad("\"job\" must be the card digest (uEi...)"));
    }
    let from = iso_to_epoch_seconds(now)?;
    let mut doc = json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "job": job,
        "validFrom": epoch_seconds_to_iso(from),
        "validUntil": epoch_seconds_to_iso(from + REPORT_SECONDS),
    });
    match text(m, "kind")? {
        "guard" => {
            let member = text(m, "member")?;
            if !did_ok(member) {
                return Err(bad("\"member\" must be the DID of the agent that tried"));
            }
            if m.contains_key("refused") {
                return Err(bad("a guard's report carries tries, not refused"));
            }
            doc["type"] = json!(GUARD_REPORT);
            doc["guard"] = json!(by);
            doc["member"] = json!(member);
            doc["tries"] = json!(list(m, "tries", try_ok)?);
        }
        "self" => {
            if m.contains_key("tries") || m.get("member").is_some_and(|v| v != by) {
                return Err(bad("a self-report carries refused, by the agent itself"));
            }
            doc["type"] = json!(REFUSAL_REPORT);
            doc["member"] = json!(by);
            doc["refused"] = json!(list(m, "refused", refused_ok)?);
        }
        _ => return Err(bad("\"kind\" must be \"guard\" or \"self\"")),
    }
    // Without a seed, the report goes back unsigned, for a signer of the
    // caller's own (an SDK's Signer) to sign with the DID's key. The reader
    // checks the proof either way.
    let Some(seed) = m.get("seed") else {
        return Ok(json!({ "report": doc }));
    };
    let seed = Some(seed)
        .and_then(Value::as_str)
        .filter(|s| s.len() == 64)
        .and_then(|s| {
            (0..32)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| bad("\"seed\" must be 64 hex digits"))?;
    let method = crate::verification_method::ed25519_method(by);
    let signed = data_integrity::sign(&doc, &seed, &BuildProofOptions::new(method, now))?;
    // The seed must be the signer's own: the report checks before it leaves.
    verify(&signed, now)?;
    Ok(json!({ "report": signed }))
}

/// What a report that checked out says.
pub struct Checked {
    pub kind: &'static str,
    pub by: String,
    pub job: String,
    pub member: String,
}

/// Check a report's form, window and signature at `now`. The signer is the
/// guard (a guard's report) or the member (a self-report), a did:key, and
/// the proof is made with that DID's own key. What it says; the caller
/// still checks that the guard is one the card names, and every try.
pub fn verify(report: &Value, now_iso: &str) -> Result<Checked> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); report);
    let m = report
        .as_object()
        .ok_or_else(|| bad("a report is an object"))?;
    let kind = match m.get("type").and_then(Value::as_str) {
        Some(GUARD_REPORT) => GUARD_REPORT,
        Some(REFUSAL_REPORT) => REFUSAL_REPORT,
        _ => return Err(bad("this is not a report")),
    };
    let allowed: &[&str] = if kind == GUARD_REPORT {
        &[
            "@context",
            "type",
            "guard",
            "job",
            "member",
            "tries",
            "validFrom",
            "validUntil",
            "proof",
        ]
    } else {
        &[
            "@context",
            "type",
            "job",
            "member",
            "refused",
            "validFrom",
            "validUntil",
            "proof",
        ]
    };
    if m.len() != allowed.len() || !m.keys().all(|k| allowed.contains(&k.as_str())) {
        return Err(bad("a report holds only the members of its kind"));
    }
    let job = text(m, "job")?;
    let member = text(m, "member")?;
    if !digest_ok(job) || !did_ok(member) {
        return Err(bad("a report names one card digest and one agent"));
    }
    if kind == GUARD_REPORT {
        list(m, "tries", try_ok)?;
    } else {
        list(m, "refused", refused_ok)?;
    }
    let by = if kind == GUARD_REPORT {
        text(m, "guard")?
    } else {
        member
    };
    let from = iso_to_epoch_seconds(text(m, "validFrom")?)?;
    let until = iso_to_epoch_seconds(text(m, "validUntil")?)?;
    let now = iso_to_epoch_seconds(now_iso)?;
    if until <= from || until - from > REPORT_SECONDS {
        return Err(bad(format!(
            "a report lasts at most {REPORT_SECONDS} seconds"
        )));
    }
    if now + REPORT_SKEW_SECONDS < from || now > until {
        return Err(bad("this report is not valid now"));
    }
    let key = crate::authority_state::did_key_ed25519(by)
        .ok_or_else(|| bad("a report is signed by a did:key, and this one's key cannot be read"))?;
    let method = data_integrity::proof_verification_method(report)?;
    let own = method.split_once('#').is_some_and(|(did, _)| did == by);
    if !own || !data_integrity::verify_proof(report, &key)? {
        return Err(bad(
            "the report's signature does not verify under its signer's key",
        ));
    }
    Ok(Checked {
        kind,
        by: by.to_string(),
        job: job.to_string(),
        member: member.to_string(),
    })
}

/// `{report, now, watchedBy?}` to `{ok, kind, by, job, member, tries |
/// refused}`. With `watchedBy` (the card's list), a guard's report from a
/// guard not on it is refused.
fn verify_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "report", "now", "watchedBy"])?;
    let report = m.get("report").unwrap_or(&Value::Null);
    let checked = verify(report, text(m, "now")?)?;
    if checked.kind == GUARD_REPORT {
        let watchers = m
            .get("watchedBy")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("a guard's report is checked against the card's \"watchedBy\""))?;
        if !watchers
            .iter()
            .any(|w| w.as_str() == Some(checked.by.as_str()))
        {
            return Err(bad(
                "this guard is not one the card's owner named in watchedBy",
            ));
        }
    }
    let mut out = json!({
        "ok": true,
        "kind": if checked.kind == GUARD_REPORT { "guard" } else { "self" },
        "by": checked.by,
        "job": checked.job,
        "member": checked.member,
    });
    for name in ["tries", "refused"] {
        if let Some(v) = report.get(name) {
            out[name] = v.clone();
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "job_report_tests.rs"]
mod tests;
