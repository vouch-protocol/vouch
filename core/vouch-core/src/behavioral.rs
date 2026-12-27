//! The digest of what an agent did between two heartbeats.
//!
//! Each heartbeat carries a `behavioralDigest` (Specification 11.3): how many
//! calls the agent made, how many tokens it used, which resources it touched
//! (at most 64 named, with the true count when the list was cut), and an
//! intent drift score from 0 to 1. The agent counts as it goes. Here the
//! counts become the digest, a list of drift samples becomes one score, and a
//! vitals service checks a digest it received.
//!
//! This follows `vouch/heartbeat/behavioral.py` (the reference).

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// How many resources a digest names. More are counted, not named.
pub const DEFAULT_MAX_RESOURCES: usize = 64;
/// The largest whole number every JSON reader holds exactly.
pub(crate) const MAX_SAFE_INTEGER: u64 = crate::attenuation::MAX_SAFE_INTEGER as u64;
const OPS: &str = "\"op\" must be one of: build, score, check";

/// The refusal every heartbeat part gives for input it cannot take.
pub(crate) fn refuse(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

// Counts are read with `Value::as_u64`: a JSON whole number that is not
// negative. A number read as a float is none, `-0` too: once read it cannot
// be told from `-0.0`, which the reference refuses, and no writer sends `-0`
// for a count.

/// A JSON number that is not true or false.
fn number(value: &Value) -> Option<f64> {
    value.as_number().and_then(serde_json::Number::as_f64)
}

/// Python's `max(0.0, min(1.0, score))`: a score held to 0 to 1.
fn clamp(score: f64) -> f64 {
    let lower = if score < 1.0 { score } else { 1.0 };
    if lower > 0.0 {
        lower
    } else {
        0.0
    }
}

/// The sum of `values` as Python 3.12 and later add floats: one pass that
/// carries the rounding error of each addition and adds it at the end
/// (Neumaier). Older Pythons add plainly and may differ in the last digit.
fn python_sum(values: &[f64]) -> f64 {
    let Some((&first, rest)) = values.split_first() else {
        return 0.0;
    };
    // Python starts from the integer 0, and 0 + x is x, but -0.0 becomes 0.0.
    let mut sum = first + 0.0;
    let mut carried = 0.0;
    for &x in rest {
        let t = sum + x;
        carried += if sum.abs() >= x.abs() {
            (sum - t) + x
        } else {
            (x - t) + sum
        };
        sum = t;
    }
    if carried != 0.0 && carried.is_finite() {
        sum += carried;
    }
    sum
}

/// How drift samples become one score.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Scorer {
    /// The arithmetic mean (the default).
    Mean,
    /// The largest sample.
    Max,
    /// A moving average in which a newer sample counts `alpha` (above 0, at
    /// most 1) and the score before it counts the rest.
    Ewma(f64),
}

/// The score of drift samples, each from 0 to 1. No samples score 0.
pub fn score(samples: &[f64], scorer: Scorer) -> Result<f64> {
    if let Some(bad) = samples.iter().find(|s| !(0.0..=1.0).contains(*s)) {
        return Err(refuse(format!(
            "drift must be in [0, 1], got {}",
            crate::grant_chain::py_repr_float(*bad)
        )));
    }
    // The reference refuses a bad alpha when the scorer is made, before any
    // sample is seen.
    if let Scorer::Ewma(alpha) = scorer {
        if !(alpha > 0.0 && alpha <= 1.0) {
            return Err(refuse(format!(
                "alpha must be in (0, 1], got {}",
                crate::grant_chain::py_repr_float(alpha)
            )));
        }
    }
    let Some((&first, rest)) = samples.split_first() else {
        return Ok(0.0);
    };
    Ok(match scorer {
        Scorer::Mean => python_sum(samples) / samples.len() as f64,
        Scorer::Max => rest
            .iter()
            .fold(first, |best, &s| if s > best { s } else { best }),
        Scorer::Ewma(alpha) => rest
            .iter()
            .fold(first, |ema, &s| alpha * s + (1.0 - alpha) * ema),
    })
}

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
    /// The drift score. A score outside 0 to 1 is held to it, as the
    /// reference does for the score of a scorer of the agent's own.
    pub drift: f64,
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
    if !activity.drift.is_finite() {
        return Err(refuse("drift must be a number"));
    }
    let mut digest = Map::new();
    digest.insert("apiCalls".into(), json!(activity.api_calls));
    digest.insert("tokensConsumed".into(), json!(activity.tokens_consumed));
    digest.insert("resourcesAccessed".into(), json!(activity.resources));
    digest.insert("intentDriftScore".into(), json!(clamp(activity.drift)));
    if total > named as u64 {
        digest.insert("resourcesTruncated".into(), json!(true));
        digest.insert("resourcesTotal".into(), json!(total));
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
    let drift = match present("intentDriftScore") {
        None => return Some("digest.intentDriftScore is required".into()),
        Some(v) => v,
    };
    let Some(score) = number(drift) else {
        return Some("digest.intentDriftScore must be a number".into());
    };
    if !(0.0..=1.0).contains(&score) {
        return Some(format!(
            "digest.intentDriftScore must be in [0, 1], got {}",
            crate::grant_chain::py_repr(Some(drift))
        ));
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

fn samples_member(members: &Map<String, Value>) -> Result<Vec<f64>> {
    let list = members
        .get("samples")
        .and_then(Value::as_array)
        .ok_or_else(|| refuse("samples must be a list of numbers from 0 to 1"))?;
    list.iter()
        .map(|s| number(s).ok_or_else(|| refuse("samples must be a list of numbers from 0 to 1")))
        .collect()
}

fn scorer_member(members: &Map<String, Value>) -> Result<Scorer> {
    let alpha = members.get("alpha");
    let scorer = match members.get("scorer").and_then(Value::as_str) {
        None if members.get("scorer").is_some_and(|s| !s.is_null()) => {
            return Err(refuse("scorer must be mean, max or ewma"))
        }
        None | Some("mean") => Scorer::Mean,
        Some("max") => Scorer::Max,
        Some("ewma") => Scorer::Ewma(match alpha {
            None | Some(Value::Null) => 0.3,
            Some(v) => number(v).ok_or_else(|| refuse("alpha must be a number"))?,
        }),
        Some(_) => return Err(refuse("scorer must be mean, max or ewma")),
    };
    if alpha.is_some_and(|a| !a.is_null()) && !matches!(scorer, Scorer::Ewma(_)) {
        return Err(refuse("alpha goes with the ewma scorer only"));
    }
    Ok(scorer)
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
    let drift = match members.get("drift") {
        None | Some(Value::Null) => 0.0,
        Some(v) => number(v).ok_or_else(|| refuse("drift must be a number"))?,
    };
    Ok(Activity {
        api_calls: count_member(members, "apiCalls")?,
        tokens_consumed: count_member(members, "tokensConsumed")?,
        resources,
        resources_total,
        drift,
    })
}

/// The digest of one interval's activity. `{"op": ...}` in:
///
/// * `build` `{apiCalls, tokensConsumed, resources?, resourcesTotal?, drift?}`
///   -> `{digest}` ([`build`]).
/// * `score` `{samples, scorer?, alpha?}` -> `{score}`: `scorer` is `mean`
///   (the default), `max` or `ewma`, whose `alpha` is 0.3 unless given.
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
                    "drift",
                ],
            )?;
            Ok(json!({"digest": build(&activity_member(members)?)?}))
        }
        "score" => {
            let members = object(request, &["fn", "op", "samples", "scorer", "alpha"])?;
            let scorer = scorer_member(members)?;
            Ok(json!({"score": score(&samples_member(members)?, scorer)?}))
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
            drift: score(&[0.5, 0.25, 0.0, 0.25], Scorer::Mean).unwrap(),
        })
        .unwrap();
        assert_eq!(
            Value::Object(digest),
            json!({"apiCalls": 3, "tokensConsumed": 250,
                "resourcesAccessed": ["order:1", "user:7", "config:flags"],
                "intentDriftScore": 0.25})
        );
    }

    #[test]
    fn the_three_scorers() {
        let samples = [0.5, 0.25, 0.0, 0.25];
        assert_eq!(score(&samples, Scorer::Mean).unwrap(), 0.25);
        assert_eq!(score(&samples, Scorer::Max).unwrap(), 0.5);
        assert_eq!(score(&samples, Scorer::Ewma(0.3)).unwrap(), 0.28325);
        assert_eq!(score(&[], Scorer::Max).unwrap(), 0.0);
        assert!(score(&[1.5], Scorer::Mean).is_err());
        assert!(score(&[-0.1], Scorer::Mean).is_err());
        assert!(score(&[0.5], Scorer::Ewma(0.0)).is_err());
        assert!(score(&[0.5], Scorer::Ewma(1.5)).is_err());
    }

    /// Python 3.12 and later carry the rounding error: ten times 0.1 is 1.0.
    #[test]
    fn the_mean_adds_as_python_does() {
        assert_eq!(python_sum(&[0.1; 10]), 1.0);
        assert_eq!(score(&[0.1; 10], Scorer::Mean).unwrap(), 0.1);
        assert!(python_sum(&[-0.0]).is_sign_positive());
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

    #[test]
    fn a_drift_score_is_held_to_zero_and_one() {
        let at = |drift: f64| {
            build(&Activity {
                drift,
                ..Activity::default()
            })
            .unwrap()["intentDriftScore"]
                .clone()
        };
        assert_eq!(at(1.5), json!(1.0));
        assert_eq!(at(-2.0), json!(0.0));
        assert_eq!(at(0.75), json!(0.75));
    }

    #[test]
    fn the_checks_and_their_words() {
        let p = |d: Value| digest_problem(&d, 64);
        let good = json!({"apiCalls": 1, "tokensConsumed": 0, "resourcesAccessed": [],
            "intentDriftScore": 0});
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
        assert_eq!(
            without("intentDriftScore"),
            "digest.intentDriftScore is required"
        );
        assert_eq!(
            with("intentDriftScore", json!(false)),
            "digest.intentDriftScore must be a number"
        );
        assert_eq!(
            with("intentDriftScore", json!(1.5)),
            "digest.intentDriftScore must be in [0, 1], got 1.5"
        );
        assert_eq!(
            with("intentDriftScore", json!(2)),
            "digest.intentDriftScore must be in [0, 1], got 2"
        );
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
        let read: Value =
            serde_json::from_str(r#"{"apiCalls": -0, "tokensConsumed": 0, "resourcesAccessed": [], "intentDriftScore": -0.0}"#)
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
            "tokensConsumed": 9, "resources": ["a"], "drift": 0.5}))
        .unwrap();
        assert_eq!(built["digest"]["resourcesAccessed"], json!(["a"]));
        assert!(r(json!({"fn": "digest", "op": "build", "apiCalls": 2})).is_err());
        assert!(r(json!({"fn": "digest", "op": "build", "apiCalls": 2,
            "tokensConsumed": 1, "x": 1}))
        .is_err());
        assert_eq!(
            r(
                json!({"fn": "digest", "op": "score", "samples": [0.5, 0.25, 0.0, 0.25],
                "scorer": "ewma", "alpha": 0.3})
            )
            .unwrap(),
            json!({"score": 0.28325})
        );
        assert!(r(json!({"fn": "digest", "op": "score", "samples": [0.5], "alpha": 0.3})).is_err());
        assert!(r(json!({"fn": "digest", "op": "score", "samples": [true]})).is_err());
        assert!(r(json!({"fn": "digest", "op": "score", "samples": [0.5], "scorer": 1})).is_err());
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
