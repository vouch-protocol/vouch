//! The digest of what an agent did between two heartbeats.
//!
//! Each heartbeat carries a `behavioralDigest` (Specification 11.3): how many
//! calls the agent made, how many tokens it used, which resources it touched
//! (at most 64 named, with the true count when the list was cut), and when
//! its last call was. Facts only: a vitals service shows them and never
//! decides with them. The agent counts as it goes. Here the counts become the
//! digest, and a vitals service checks a digest it received. Any member
//! outside [`DIGEST_MEMBERS`] is refused.
//!
//! This follows `vouch/heartbeat/behavioral.py` (the reference).

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// How many resources a digest names. More are counted, not named.
pub const DEFAULT_MAX_RESOURCES: usize = 64;
/// The largest whole number every JSON reader holds exactly.
pub(crate) const MAX_SAFE_INTEGER: u64 = crate::attenuation::MAX_SAFE_INTEGER as u64;
const OPS: &str = "\"op\" must be one of: build, check";
/// Every member a digest may carry. Any other is refused.
pub const DIGEST_MEMBERS: [&str; 6] = [
    "apiCalls",
    "tokensConsumed",
    "resourcesAccessed",
    "resourcesTruncated",
    "resourcesTotal",
    "lastCallAt",
];

/// The refusal every heartbeat part gives for input it cannot take.
pub(crate) fn refuse(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

// Counts are read with `Value::as_u64`: a JSON whole number that is not
// negative. A number read as a float is none, `-0` too: once read it cannot
// be told from `-0.0`, which the reference refuses, and no writer sends `-0`
// for a count.

/// What an agent counted in one interval.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Activity {
    pub api_calls: u64,
    pub tokens_consumed: u64,
    /// The resources named, at most [`DEFAULT_MAX_RESOURCES`], each once.
    pub resources: Vec<String>,
    /// How many different resources were touched. None is the length of
    /// `resources`.
    pub resources_total: Option<u64>,
    /// When the last call was, a protocol time. None: no call was recorded.
    pub last_call_at: Option<String>,
}

/// Whether `text` is a protocol time (`crate::time`'s one grammar).
fn is_protocol_time(text: &str) -> bool {
    crate::time::parse_protocol_time_ns(text).is_ok()
}

/// The `behavioralDigest` of one interval, in the reference's order. A list
/// that was cut carries `resourcesTruncated` and `resourcesTotal`; one that
/// was not carries neither.
pub fn build(activity: &Activity) -> Result<Map<String, Value>> {
    for (name, count) in [
        ("apiCalls", activity.api_calls),
        ("tokensConsumed", activity.tokens_consumed),
    ] {
        if count > MAX_SAFE_INTEGER {
            return Err(refuse(format!(
                "{name} must be a whole number from 0 to 2^53 - 1"
            )));
        }
    }
    let named = activity.resources.len();
    if named > DEFAULT_MAX_RESOURCES {
        return Err(refuse(format!(
            "a digest names at most {DEFAULT_MAX_RESOURCES} resources"
        )));
    }
    let mut seen = crate::collections::HashSet::new();
    if !activity.resources.iter().all(|r| seen.insert(r.as_str())) {
        return Err(refuse("each resource is named once"));
    }
    let total = activity.resources_total.unwrap_or(named as u64);
    if total < named as u64 || total > MAX_SAFE_INTEGER {
        return Err(refuse(
            "resourcesTotal must be a whole number, at least the number of resources named",
        ));
    }
    if let Some(at) = &activity.last_call_at {
        if !is_protocol_time(at) {
            return Err(refuse("lastCallAt must be a protocol time"));
        }
    }
    let mut digest = Map::new();
    digest.insert("apiCalls".into(), json!(activity.api_calls));
    digest.insert("tokensConsumed".into(), json!(activity.tokens_consumed));
    digest.insert("resourcesAccessed".into(), json!(activity.resources));
    if total > named as u64 {
        digest.insert("resourcesTruncated".into(), json!(true));
        digest.insert("resourcesTotal".into(), json!(total));
    }
    if let Some(at) = &activity.last_call_at {
        digest.insert("lastCallAt".into(), json!(at));
    }
    Ok(digest)
}

/// Why a received `behavioralDigest` is not well formed, in the reference's
/// words, or None. It checks the form only: whether the numbers are worrying
/// is for a policy to say.
pub fn digest_problem(digest: &Value, max_resources: usize) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); digest);
    let Some(digest) = digest.as_object() else {
        return Some("digest must be a dict".into());
    };
    let mut unknown: Vec<&String> = digest
        .keys()
        .filter(|k| !DIGEST_MEMBERS.contains(&k.as_str()))
        .collect();
    unknown.sort();
    if let Some(name) = unknown.first() {
        return Some(format!("digest.{name} is not a digest member"));
    }
    for name in ["apiCalls", "tokensConsumed"] {
        let Some(value) = digest.get(name) else {
            return Some(format!("digest.{name} is required"));
        };
        if value.as_u64().is_none() {
            return Some(format!("digest.{name} must be a non-negative integer"));
        }
    }
    let resources = match digest.get("resourcesAccessed") {
        None | Some(Value::Null) => return Some("digest.resourcesAccessed is required".into()),
        Some(Value::Array(list)) => list,
        Some(_) => return Some("digest.resourcesAccessed must be a list".into()),
    };
    if resources.len() > max_resources {
        return Some(format!(
            "digest.resourcesAccessed has {} entries, more than {max_resources}",
            resources.len()
        ));
    }
    if !resources.iter().all(Value::is_string) {
        return Some("digest.resourcesAccessed entries must be strings".into());
    }
    let present = |name: &str| digest.get(name).filter(|v| !v.is_null());
    let total = present("resourcesTotal");
    let truncated = present("resourcesTruncated");
    let total = match total {
        None => None,
        Some(v) => match v.as_u64().filter(|t| *t >= resources.len() as u64) {
            Some(t) => Some(t),
            None => {
                return Some(
                    "digest.resourcesTotal must be an integer >= len(resourcesAccessed)".into(),
                )
            }
        },
    };
    let truncated = match truncated {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Some("digest.resourcesTruncated must be a boolean".into()),
    };
    if let (Some(total), Some(truncated)) = (total, truncated) {
        if truncated != (total > resources.len() as u64) {
            return Some("digest.resourcesTruncated disagrees with resourcesTotal".into());
        }
    }
    if let Some(at) = present("lastCallAt") {
        if !at.as_str().is_some_and(is_protocol_time) {
            return Some("digest.lastCallAt must be a protocol time".into());
        }
    }
    None
}

fn count_member(members: &Map<String, Value>, name: &str) -> Result<u64> {
    match members.get(name) {
        None => Err(refuse(format!("{name} is required"))),
        Some(v) => v
            .as_u64()
            .filter(|n| *n <= MAX_SAFE_INTEGER)
            .ok_or_else(|| refuse(format!("{name} must be a whole number from 0 to 2^53 - 1"))),
    }
}

fn activity_member(members: &Map<String, Value>) -> Result<Activity> {
    let resources = match members.get("resources") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list
            .iter()
            .map(|r| {
                r.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| refuse("resources must be a list of strings"))
            })
            .collect::<Result<_>>()?,
        Some(_) => return Err(refuse("resources must be a list of strings")),
    };
    let resources_total = match members.get("resourcesTotal") {
        None | Some(Value::Null) => None,
        Some(_) => Some(count_member(members, "resourcesTotal")?),
    };
    let last_call_at = match members.get("lastCallAt") {
        None | Some(Value::Null) => None,
        Some(Value::String(at)) => Some(at.clone()),
        Some(_) => return Err(refuse("lastCallAt must be a protocol time")),
    };
    Ok(Activity {
        api_calls: count_member(members, "apiCalls")?,
        tokens_consumed: count_member(members, "tokensConsumed")?,
        resources,
        resources_total,
        last_call_at,
    })
}

/// The digest of one interval's activity. `{"op": ...}` in:
///
/// * `build` `{apiCalls, tokensConsumed, resources?, resourcesTotal?, lastCallAt?}`
///   -> `{digest}` ([`build`]).
/// * `check` `{digest, maxResources?}` -> `{ok, problem}` ([`digest_problem`];
///   `maxResources` is 64 unless given).
pub(crate) fn digest_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let op = request
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| refuse(OPS))?;
    match op {
        "build" => {
            let members = object(
                request,
                &[
                    "fn",
                    "op",
                    "apiCalls",
                    "tokensConsumed",
                    "resources",
                    "resourcesTotal",
                    "lastCallAt",
                ],
            )?;
            Ok(json!({"digest": build(&activity_member(members)?)?}))
        }
        "check" => {
            let members = object(request, &["fn", "op", "digest", "maxResources"])?;
            let limit = match members.get("maxResources") {
                None | Some(Value::Null) => DEFAULT_MAX_RESOURCES,
                Some(v) => v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| refuse("maxResources must be a whole number"))?,
            };
            let problem = digest_problem(members.get("digest").unwrap_or(&Value::Null), limit);
            Ok(json!({"ok": problem.is_none(), "problem": problem}))
        }
        _ => Err(refuse(OPS)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_vector_digest() {
        let digest = build(&Activity {
            api_calls: 3,
            tokens_consumed: 250,
            resources: vec!["order:1".into(), "user:7".into(), "config:flags".into()],
            resources_total: None,
            last_call_at: Some("2026-01-01T00:00:00Z".into()),
        })
        .unwrap();
        assert_eq!(
            Value::Object(digest),
            json!({"apiCalls": 3, "tokensConsumed": 250,
                "resourcesAccessed": ["order:1", "user:7", "config:flags"],
                "lastCallAt": "2026-01-01T00:00:00Z"})
        );
        let none = build(&Activity::default()).unwrap();
        assert!(!none.contains_key("lastCallAt"));
        assert!(build(&Activity {
            last_call_at: Some("2026-01-01 00:00:00".into()),
            ..Activity::default()
        })
        .is_err());
    }

    #[test]
    fn a_cut_list_says_so() {
        let resources: Vec<String> = (0..64).map(|i| format!("r{i}")).collect();
        let digest = build(&Activity {
            resources: resources.clone(),
            resources_total: Some(70),
            ..Activity::default()
        })
        .unwrap();
        assert_eq!(digest["resourcesTruncated"], json!(true));
        assert_eq!(digest["resourcesTotal"], json!(70));
        assert!(digest_problem(&Value::Object(digest), 64).is_none());
        let mut more = resources.clone();
        more.push("r64".into());
        assert!(build(&Activity {
            resources: more,
            ..Activity::default()
        })
        .is_err());
        assert!(build(&Activity {
            resources: vec!["a".into(), "a".into()],
            ..Activity::default()
        })
        .is_err());
        assert!(build(&Activity {
            resources: vec!["a".into()],
            resources_total: Some(0),
            ..Activity::default()
        })
        .is_err());
        assert!(build(&Activity {
            api_calls: 1 << 53,
            ..Activity::default()
        })
        .is_err());
    }

    /// Facts only: a digest that still carries a drift score is refused,
    /// whatever its value, and so is any other member outside the list.
    #[test]
    fn the_old_drift_score_and_any_other_member_are_refused() {
        let good = json!({"apiCalls": 1, "tokensConsumed": 0, "resourcesAccessed": []});
        for score in [json!(0.0), json!(0.5), json!(1), json!(null)] {
            let mut d = good.clone();
            d["intentDriftScore"] = score;
            assert_eq!(
                digest_problem(&d, 64).unwrap(),
                "digest.intentDriftScore is not a digest member"
            );
        }
        let mut d = good.clone();
        d["zeta"] = json!(1);
        d["alpha"] = json!(1);
        assert_eq!(
            digest_problem(&d, 64).unwrap(),
            "digest.alpha is not a digest member"
        );
    }

    #[test]
    fn the_checks_and_their_words() {
        let p = |d: Value| digest_problem(&d, 64);
        let good = json!({"apiCalls": 1, "tokensConsumed": 0, "resourcesAccessed": [],
            "lastCallAt": "2026-01-01T00:00:00Z"});
        assert!(p(good.clone()).is_none());
        let with = |k: &str, v: Value| {
            let mut d = good.clone();
            d[k] = v;
            p(d).unwrap()
        };
        let without = |k: &str| {
            let mut d = good.clone();
            d.as_object_mut().unwrap().remove(k);
            p(d).unwrap()
        };
        assert!(p(
            json!({"apiCalls": 1, "tokensConsumed": 0, "resourcesAccessed": [],
            "lastCallAt": null})
        )
        .is_none());
        assert_eq!(p(json!([])).unwrap(), "digest must be a dict");
        assert_eq!(without("apiCalls"), "digest.apiCalls is required");
        assert_eq!(
            with("apiCalls", json!(-1)),
            "digest.apiCalls must be a non-negative integer"
        );
        assert_eq!(
            with("tokensConsumed", json!(true)),
            "digest.tokensConsumed must be a non-negative integer"
        );
        assert_eq!(
            with("tokensConsumed", json!(1.0)),
            "digest.tokensConsumed must be a non-negative integer"
        );
        assert_eq!(
            with("resourcesAccessed", json!(null)),
            "digest.resourcesAccessed is required"
        );
        assert_eq!(
            with("resourcesAccessed", json!("x")),
            "digest.resourcesAccessed must be a list"
        );
        assert_eq!(
            with("resourcesAccessed", json!([1])),
            "digest.resourcesAccessed entries must be strings"
        );
        assert_eq!(
            with("resourcesTotal", json!(-1)),
            "digest.resourcesTotal must be an integer >= len(resourcesAccessed)"
        );
        assert_eq!(
            with("resourcesTruncated", json!(1)),
            "digest.resourcesTruncated must be a boolean"
        );
        let mut both = good.clone();
        both["resourcesTotal"] = json!(3);
        both["resourcesTruncated"] = json!(false);
        assert_eq!(
            p(both).unwrap(),
            "digest.resourcesTruncated disagrees with resourcesTotal"
        );
        for bad in [
            json!(1),
            json!(""),
            json!("2026-01-01 00:00:00"),
            json!(true),
        ] {
            assert_eq!(
                with("lastCallAt", bad),
                "digest.lastCallAt must be a protocol time"
            );
        }
        // A negative zero reads as a float, which is no count.
        assert_eq!(
            with("apiCalls", json!(-0.0)),
            "digest.apiCalls must be a non-negative integer"
        );
        assert_eq!(
            with("tokensConsumed", json!(-0.0)),
            "digest.tokensConsumed must be a non-negative integer"
        );
        assert_eq!(
            with("resourcesTotal", json!(-0.0)),
            "digest.resourcesTotal must be an integer >= len(resourcesAccessed)"
        );
        let read: Value = serde_json::from_str(
            r#"{"apiCalls": -0, "tokensConsumed": 0, "resourcesAccessed": []}"#,
        )
        .unwrap();
        assert_eq!(
            p(read).unwrap(),
            "digest.apiCalls must be a non-negative integer"
        );
        let many: Vec<String> = (0..65).map(|i| i.to_string()).collect();
        assert_eq!(
            with("resourcesAccessed", json!(many)),
            "digest.resourcesAccessed has 65 entries, more than 64"
        );
    }

    #[test]
    fn the_rule_reads_only_its_members() {
        let r = |v: Value| digest_json(&v);
        let built = r(json!({"fn": "digest", "op": "build", "apiCalls": 2,
            "tokensConsumed": 9, "resources": ["a"], "lastCallAt": "2026-01-01T00:00:00Z"}))
        .unwrap();
        assert_eq!(built["digest"]["resourcesAccessed"], json!(["a"]));
        assert_eq!(built["digest"]["lastCallAt"], json!("2026-01-01T00:00:00Z"));
        assert!(r(json!({"fn": "digest", "op": "build", "apiCalls": 2})).is_err());
        assert!(r(json!({"fn": "digest", "op": "build", "apiCalls": 2,
            "tokensConsumed": 1, "x": 1}))
        .is_err());
        assert!(r(json!({"fn": "digest", "op": "build", "apiCalls": 2,
            "tokensConsumed": 1, "drift": 0.5}))
        .is_err());
        assert!(r(json!({"fn": "digest", "op": "build", "apiCalls": 2,
            "tokensConsumed": 1, "lastCallAt": 5}))
        .is_err());
        assert!(r(json!({"fn": "digest", "op": "score", "samples": [0.5]})).is_err());
        assert_eq!(
            r(json!({"fn": "digest", "op": "check", "digest": {}})).unwrap()["ok"],
            json!(false)
        );
        assert!(
            r(json!({"fn": "digest", "op": "check", "digest": {}, "maxResources": -1})).is_err()
        );
        assert!(r(json!({"fn": "digest"})).is_err());
    }
}
