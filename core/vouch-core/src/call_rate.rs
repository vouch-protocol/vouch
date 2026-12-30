//! The call rate of a grant: may one more call run now?
//!
//! A grant can carry a rate, such as `{"limit": 30, "window": "PT1M"}`: at
//! most 30 calls in any one minute. This rule counts them with a sliding
//! window. The host keeps the times of the calls that ran (in milliseconds)
//! and passes them in with the time now. The answer says whether this call
//! may run, and gives the times to keep for the next call. Nothing here reads
//! a clock or a store.
//!
//! `{"fn": "rate.take", "rate": {...}, "usedMs": [...], "atMs": n}` to
//! `{"allowed": true, "usedMs": [...]}` (this call's time added), or
//! `{"allowed": false, "reason": "rate_limited", "usedMs": [...]}`. A time
//! still inside the window is kept, and so is a time later than `atMs` (a
//! clock that went back never frees a call). A rate that cannot be read is
//! an error, and an error is a refusal.

use serde_json::{json, Value};

use crate::attenuation::{as_int, parse_rate, MAX_SAFE_INTEGER};
use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// The rate allows no more calls in the window now.
pub(crate) const RATE_LIMITED: &str = "rate_limited";

pub(crate) const REASONS: &[&str] = &[RATE_LIMITED];

fn millis(v: &Value, what: &str) -> Result<i64> {
    as_int(v, 0, MAX_SAFE_INTEGER).ok_or_else(|| {
        CoreError::Json(format!(
            "{what} must be whole milliseconds from 0 to 2^53 - 1"
        ))
    })
}

/// `rate.take`: see the module notes.
pub(crate) fn take_json(request: &Value) -> Result<Value> {
    let r = object(request, &["fn", "rate", "usedMs", "atMs"])?;
    let (limit, window_s) = parse_rate(r.get("rate").unwrap_or(&Value::Null))?;
    let at = millis(r.get("atMs").unwrap_or(&Value::Null), "atMs")?;
    let used = r
        .get("usedMs")
        .and_then(Value::as_array)
        .ok_or_else(|| CoreError::Json("usedMs must be a list of times".into()))?;
    let window_ms = i128::from(window_s) * 1000;
    let mut kept: Vec<i64> = Vec::with_capacity(used.len() + 1);
    for v in used {
        let t = millis(v, "each time in usedMs")?;
        if i128::from(at) - i128::from(t) < window_ms {
            kept.push(t);
        }
    }
    kept.sort_unstable();
    let count = i64::try_from(kept.len()).unwrap_or(i64::MAX);
    if count >= limit {
        return Ok(json!({"allowed": false, "reason": RATE_LIMITED, "usedMs": kept}));
    }
    kept.push(at);
    kept.sort_unstable();
    Ok(json!({"allowed": true, "usedMs": kept}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(rate: Value, used: Value, at: i64) -> Value {
        take_json(&json!({"fn": "rate.take", "rate": rate, "usedMs": used, "atMs": at})).unwrap()
    }

    #[test]
    fn counts_inside_the_window_only() {
        let rate = json!({"limit": 2, "window": "PT1M"});
        let a = take(rate.clone(), json!([]), 1_000);
        assert_eq!(a, json!({"allowed": true, "usedMs": [1_000]}));
        let b = take(rate.clone(), json!([1_000]), 2_000);
        assert_eq!(b["allowed"], true);
        let c = take(rate.clone(), json!([1_000, 2_000]), 60_999);
        assert_eq!(c["allowed"], false);
        assert_eq!(c["reason"], RATE_LIMITED);
        // Exactly one window later, the first call no longer counts.
        let d = take(rate, json!([1_000, 2_000]), 61_000);
        assert_eq!(d, json!({"allowed": true, "usedMs": [2_000, 61_000]}));
    }

    #[test]
    fn a_clock_that_went_back_frees_nothing() {
        let rate = json!({"limit": 1, "window": "PT1S"});
        let a = take(rate, json!([90_000]), 10_000);
        assert_eq!(a["allowed"], false);
    }

    #[test]
    fn a_zero_limit_allows_nothing() {
        let a = take(json!({"limit": 0, "window": "PT1H"}), json!([]), 5);
        assert_eq!(a["allowed"], false);
    }

    #[test]
    fn bad_requests_are_errors() {
        for req in [
            json!({"fn": "rate.take", "rate": {"limit": 1.5, "window": "PT1M"}, "usedMs": [], "atMs": 1}),
            json!({"fn": "rate.take", "rate": {"limit": 1, "window": "PT0S"}, "usedMs": [], "atMs": 1}),
            json!({"fn": "rate.take", "rate": {"limit": -1, "window": "PT1M"}, "usedMs": [], "atMs": 1}),
            json!({"fn": "rate.take", "rate": {"limit": 1, "window": "PT1M"}, "usedMs": [1.5], "atMs": 1}),
            json!({"fn": "rate.take", "rate": {"limit": 1, "window": "PT1M"}, "usedMs": [], "atMs": -1}),
            json!({"fn": "rate.take", "rate": {"limit": 1, "window": "PT1M"}, "usedMs": {}, "atMs": 1}),
            json!({"fn": "rate.take", "rate": {"limit": 1, "window": "PT1M"}, "usedMs": [], "atMs": 1, "x": 1}),
            json!({"fn": "rate.take", "usedMs": [], "atMs": 1}),
        ] {
            assert!(take_json(&req).is_err(), "{req}");
        }
    }
}
