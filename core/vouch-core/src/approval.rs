//! One approval: a person's signed answer to one exact thing.
//!
//! Every approval in Vouch Protocol is one credential type, `VouchApproval`,
//! and one verifier checks it. A robot's operator approving a physical action,
//! a job card's owner saying yes to one call, and an owner stopping a job are
//! all the same thing: a person signs `decision` about what `approves` names.
//!
//! ```json
//! {"type": ["VerifiableCredential", "VouchApproval"],
//!  "issuer": "<who decides>", "validFrom": ..., "validUntil": ...,
//!  "credentialSubject": {"id": "<who it is for>",
//!                        "approves": "<what: action:<id> | call:<digest> | job:<card digest>>",
//!                        "decision": "approve" | "reject" | "stop", ...},
//!  "proof": {eddsa-jcs-2022}}
//! ```
//!
//! What else the subject says depends on what is approved: a robot action
//! names the robot (`robotDid`), a job call names the card (`job`) and the
//! request (`request`). The verifier checks the signature, that the proof is
//! the issuer's, the window and the lifetime; the caller then checks that the
//! subject says exactly what it expects. It runs on a microcontroller too.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Map, Value};

use crate::collections::HashSet;
use crate::robotics_verify::{self as rv, Keys, VerifyOptions, Window};

/// The type every approval carries.
pub const APPROVAL_TYPE: &str = "VouchApproval";
/// A yes.
pub const APPROVE: &str = "approve";
/// A no.
pub const REJECT: &str = "reject";
/// Stop the job a card started, for every agent under it.
pub const STOP: &str = "stop";
/// How long an approval lasts when its builder gives no end.
pub const DEFAULT_APPROVAL_SECONDS: i64 = 300;
/// The longest an approval checked online may last: 15 minutes.
pub const MAX_APPROVAL_SECONDS: i64 = 900;

/// An approval that checked out.
#[derive(Debug, Clone)]
pub struct Checked {
    /// Who signed it.
    pub issuer: String,
    /// What it says.
    pub subject: Map<String, Value>,
    /// Its window, in nanoseconds since 1970.
    pub from_ns: i128,
    pub until_ns: i128,
}

impl Checked {
    /// One text member of the subject.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.subject.get(name).and_then(Value::as_str)
    }
}

/// Check one approval at `now_ns`: a `VouchApproval` whose proof is its
/// issuer's and verifies under the issuer's key from `keys`, from an issuer in
/// `trusted` (when given), with both ends of its window, `now_ns` inside it,
/// and a lifetime of at most `max_seconds`. The reason, when it does not.
pub fn verify(
    approval: &Value,
    keys: Keys<'_>,
    trusted: Option<&HashSet<String>>,
    max_seconds: i64,
    now_ns: i128,
) -> core::result::Result<Checked, String> {
    crate::nesting::deep_guard!(Err(crate::nesting::TOO_DEEP.into()); approval);
    if max_seconds < 1 {
        return Err("an approval's longest lifetime must be at least 1 second".into());
    }
    let opts = VerifyOptions {
        trusted_issuers: trusted,
        ..VerifyOptions::window(Window::Required)
    };
    let v = rv::verify_robotics_credential(approval, keys, Some(APPROVAL_TYPE), now_ns, opts)?;
    let (from_ns, until_ns) =
        window(approval).ok_or("an approval needs validFrom and validUntil")?;
    if until_ns <= from_ns {
        return Err("an approval must end after it starts".into());
    }
    if until_ns - from_ns > i128::from(max_seconds) * 1_000_000_000 {
        return Err(format!(
            "an approval may last at most {max_seconds} seconds"
        ));
    }
    let subject = v
        .subject
        .as_object()
        .cloned()
        .ok_or("credentialSubject is not an object")?;
    if !matches!(
        subject.get("decision").and_then(Value::as_str),
        Some(APPROVE | REJECT | STOP)
    ) {
        return Err("an approval's decision is approve, reject or stop".into());
    }
    if subject
        .get("approves")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err("an approval names what it approves".into());
    }
    Ok(Checked {
        issuer: v.issuer,
        subject,
        from_ns,
        until_ns,
    })
}

/// The window of an approval, when both ends are protocol times.
pub(crate) fn window(approval: &Value) -> Option<(i128, i128)> {
    Some((
        rv::time_ns(approval.get("validFrom"))?,
        rv::time_ns(approval.get("validUntil"))?,
    ))
}

/// True when the subject says exactly `expected`, member for member.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) fn says_exactly(checked: &Checked, expected: &Map<String, Value>) -> bool {
    checked.subject.len() == expected.len()
        && expected
            .iter()
            .all(|(k, v)| checked.subject.get(k) == Some(v))
}
