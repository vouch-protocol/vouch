//! Trace spans for signing and checking, for your own tracer. Off by default.
//!
//! The names and fields are those of the Python SDK's `vouch.telemetry`, and
//! the core decides what may go on a span ([`crate::span`]). A guard gives its
//! own spans to [`GuardOptions::on_span`](super::GuardOptions::on_span).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, RwLock};

use serde_json::{json, Value};

type Hook = Arc<dyn Fn(&Value) + Send + Sync>;

static HOOK: RwLock<Option<Hook>> = RwLock::new(None);

/// Give each span of a sign, delegate or verify in this process to `hook`:
/// `{"name", "attributes", "events"}`. A span never changes a result.
pub fn enable(hook: impl Fn(&Value) + Send + Sync + 'static) {
    if let Ok(mut kept) = HOOK.write() {
        *kept = Some(Arc::new(hook));
    }
}

/// Turn the spans off again.
pub fn disable() {
    if let Ok(mut kept) = HOOK.write() {
        *kept = None;
    }
}

fn hook() -> Option<Hook> {
    HOOK.read().ok().and_then(|kept| kept.clone())
}

pub(crate) fn enabled() -> bool {
    hook().is_some()
}

fn emit(request: &Value) {
    let Some(hook) = hook() else { return };
    if let Ok(span) = crate::span::span_json(request) {
        // A tracer that fails changes nothing.
        let _ = catch_unwind(AssertUnwindSafe(|| hook(&span)));
    }
}

/// The span of a signing. With no credential it was refused, and then no text
/// the caller chose goes on it.
pub(crate) fn signed(did: &str, mut intent: Value, credential: Option<&str>) {
    if credential.is_none() {
        if intent.get("action").is_some() {
            intent["action"] = "<action>".into();
        }
        if intent.get("delegatee").is_some() {
            intent["delegatee"] = "<did>".into();
        }
    }
    let mut request = json!({"fn": "span", "kind": "sign", "did": did, "intent": intent});
    if let Some(credential) = credential {
        request["credential"] = credential.into();
    }
    emit(&request);
}

pub(crate) fn verified(
    valid: bool,
    reason: Option<&str>,
    passport: Option<&Value>,
    credential: &str,
) {
    if !enabled() {
        return;
    }
    emit(&json!({
        "fn": "span",
        "kind": "verify",
        "decision": {"valid": valid, "reason": reason, "passport": passport},
        "credential": credential,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_are_those_of_the_shared_vector() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/telemetry-span/vector.json"
        );
        let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let spans: Arc<std::sync::Mutex<Vec<(std::thread::ThreadId, Value)>>> = Arc::default();
        let kept = spans.clone();
        enable(move |span| {
            kept.lock()
                .unwrap()
                .push((std::thread::current().id(), span.clone()));
        });
        // Other tests sign at the same time: take this thread's spans only.
        let take = || {
            let mut all = spans.lock().unwrap();
            let me = std::thread::current().id();
            let mine: Vec<Value> = all
                .iter()
                .filter(|(who, _)| *who == me)
                .map(|(_, span)| span.clone())
                .collect();
            all.retain(|(who, _)| *who != me);
            mine
        };
        let mut ran = 0;
        for case in vector["spans"].as_array().unwrap() {
            match case["kind"].as_str().unwrap() {
                "sign" | "delegate" => {
                    signed(
                        case["did"].as_str().unwrap(),
                        case["intent"].clone(),
                        case.get("credential")
                            .filter(|c| !c.is_null())
                            .map(Value::to_string)
                            .as_deref(),
                    );
                }
                "verify" => {
                    let mut request = json!({
                        "credential": case["credential"],
                        "now": case["now"],
                    });
                    if let Some(roots) = case.get("trustedRoots").filter(|r| !r.is_null()) {
                        request["trustedRoots"] = roots.clone();
                    }
                    // The vector's credentials are Ed25519 only, and it says
                    // when the check opts out of the post-quantum default.
                    if let Some(require) = case.get("requirePostQuantum") {
                        request["requirePostQuantum"] = require.clone();
                    }
                    let answer = crate::decision::decide_json(&request).unwrap();
                    verified(
                        answer["valid"] == true,
                        answer["reason"].as_str(),
                        answer.get("passport"),
                        case["credential"].as_str().unwrap(),
                    );
                }
                _ => continue,
            }
            assert_eq!(take(), [case["span"].clone()], "{}", case["name"]);
            ran += 1;
        }
        assert!(ran >= 15, "{ran}");

        let agent = super::super::AgentIdentity::create().unwrap();
        take();
        let credential = agent.sign("read", "files", "reports").unwrap();
        assert!(agent.verify(&credential).valid);
        let names: Vec<String> = take()
            .iter()
            .map(|span| span["name"].as_str().unwrap().into())
            .collect();
        assert_eq!(names, ["vouch.sign", "vouch.verify"]);
        disable();
        agent.sign("read", "files", "reports").unwrap();
        assert!(take().is_empty());
    }
}
