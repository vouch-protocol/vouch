//! The simple kept score: it goes up with success and down with failure, and
//! drifts back toward the base score when nothing happens for a while.
//!
//! The score is kept in the caller's store, one record for each agent, with
//! the loop of [`crate::limit_record`]. A store that cannot answer is a
//! refusal, never a middle score.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::error::Result;
use crate::limit_record::{self, Stored, Swap};
use crate::reputation_records::finite;
use crate::rule_request::{object, present, protocol_time, refuse, refused, text_member};

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

struct Config {
    base: f64,
    max: f64,
    min: f64,
    reward: f64,
    penalty: f64,
    rate: f64,
    threshold_days: f64,
    default: f64,
}

impl Config {
    fn read(given: Option<&Value>) -> Result<Config> {
        let empty = json!({});
        let given = object(
            given.unwrap_or(&empty),
            &[
                "baseScore",
                "maxScore",
                "minScore",
                "successReward",
                "failurePenalty",
                "decayRate",
                "decayThresholdDays",
                "defaultScore",
            ],
        )?;
        let number = |name: &str, default: f64, highest: f64| match given.get(name) {
            None => Ok(default),
            some => finite(some)
                .filter(|n| (0.0..=highest).contains(n))
                .ok_or_else(|| {
                    refused(format!(
                        "config.{name} must be a number from 0 to {highest}"
                    ))
                }),
        };
        Ok(Config {
            base: number("baseScore", 50.0, 100.0)?,
            max: number("maxScore", 100.0, 100.0)?,
            min: number("minScore", 0.0, 100.0)?,
            reward: number("successReward", 1.0, 100.0)?,
            penalty: number("failurePenalty", 2.0, 100.0)?,
            rate: number("decayRate", 0.1, 1.0)?,
            threshold_days: number("decayThresholdDays", 7.0, 1e9)?,
            default: number("defaultScore", 50.0, 100.0)?,
        })
    }

    /// The score after the time since the last action.
    fn decayed(&self, score: f64, last: Option<i64>, now: f64) -> f64 {
        let Some(last) = last.filter(|l| *l != 0) else {
            return score;
        };
        let days = (now - last as f64) / 86_400.0;
        if days < self.threshold_days {
            return score;
        }
        let factor = crate::steady_math::pow(1.0 - self.rate, days - self.threshold_days);
        round_half_even(self.base + (score - self.base) * factor)
    }
}

/// Python's `round(x)`.
fn round_half_even(x: f64) -> f64 {
    let away = x.round();
    if (x - x.trunc()).abs() == 0.5 {
        2.0 * (x / 2.0).round()
    } else {
        away
    }
}

/// What the store holds for one agent.
#[derive(Clone, Copy)]
struct Kept {
    score: f64,
    successes: u64,
    failures: u64,
    last: Option<i64>,
}

impl Kept {
    fn load(fields: &Map<String, Value>) -> Option<Kept> {
        let score = fields.get("score")?.as_str()?.parse::<f64>().ok()?;
        if !(0.0..=100.0).contains(&score) {
            return None;
        }
        let last = match fields.get("lastActionAt")? {
            Value::Null => None,
            v => Some(v.as_i64()?),
        };
        Some(Kept {
            score,
            successes: fields.get("successes")?.as_u64()?,
            failures: fields.get("failures")?.as_u64()?,
            last,
        })
    }

    /// The record's members. The score is text, so no digit changes.
    fn fields(&self) -> Map<String, Value> {
        let mut fields = Map::new();
        fields.insert("score".into(), json!(self.score.to_string()));
        fields.insert("successes".into(), json!(self.successes));
        fields.insert("failures".into(), json!(self.failures));
        fields.insert("lastActionAt".into(), json!(self.last));
        fields
    }
}

/// A score as a number, whole when it is whole.
fn score_value(score: f64) -> Value {
    if score.fract() == 0.0 {
        json!(score as i64)
    } else {
        json!(score)
    }
}

/// The answer that says what the score is. `raw` is the kept score before
/// fading.
fn reading(kept: &Kept, score: f64, raw: f64) -> Value {
    let total = kept.successes.saturating_add(kept.failures);
    let rate = if total > 0 {
        kept.successes as f64 / total as f64
    } else {
        0.0
    };
    let tier = match score {
        s if s >= 90.0 => "exceptional",
        s if s >= 75.0 => "trusted",
        s if s >= 50.0 => "neutral",
        s if s >= 25.0 => "cautionary",
        _ => "untrusted",
    };
    let mut answer = limit_record::answer(
        &[],
        Some(json!({
            "score": score_value(score),
            "totalActions": total,
            "successRate": rate,
            "lastActionAt": kept.last,
            "decayApplied": score != raw,
        })),
    );
    answer["tier"] = json!(tier);
    answer
}

/// One change to the kept score, or a reading of it.
///
/// `{"fn": "reputation.standing", "op": "read" | "success" | "failure" |
/// "slash" | "boost" | "reset", "did", "now", "amount"? (slash and boost),
/// "config"?: {"baseScore", "maxScore", "minScore", "successReward",
/// "failurePenalty", "decayRate", "decayThresholdDays", "defaultScore"},
/// "stored"?}` to `read`, `swap` or `done`. An allowed answer holds `numbers`
/// (`score`, `totalActions`, `successRate`, `lastActionAt`, `decayApplied`)
/// and `tier`. `defaultScore` is what an agent with no record starts from.
pub(crate) fn standing_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &["fn", "op", "did", "now", "amount", "config", "stored"],
    )?;
    let op = text_member(members, "op")?;
    let did = text_member(members, "did")?;
    if did.is_empty() {
        return refuse("did must not be empty");
    }
    let (_, now_ns) = protocol_time(members, "now")?;
    let config = Config::read(present(members, "config"))?;
    let amount = match (op, present(members, "amount")) {
        ("slash" | "boost", some) => Some(
            finite(some)
                .ok_or_else(|| refused("a score change must be a finite number"))?
                .abs(),
        ),
        ("read" | "success" | "failure" | "reset", None) => None,
        ("read" | "success" | "failure" | "reset", Some(_)) => {
            return refuse("only slash and boost take an amount")
        }
        _ => return refuse("op must be read, success, failure, slash, boost or reset"),
    };

    let key = limit_record::key("reputation", &json!({ "did": did }));
    let refusal = |reason| limit_record::answer(&[reason], None);
    let text = match limit_record::stored(request, &key)? {
        Stored::NotRead => {
            return Ok(limit_record::ask_read(
                &key,
                refusal(limit_record::UNAVAILABLE),
            ))
        }
        Stored::Nothing => None,
        Stored::Text(text) => Some(text),
        Stored::NotText => return Ok(limit_record::done(refusal(limit_record::UNREADABLE))),
    };
    let (kept, n) = match text {
        None => (
            Kept {
                score: config.default,
                successes: 0,
                failures: 0,
                last: None,
            },
            0,
        ),
        Some(text) => {
            let read = limit_record::read(text, &key)
                .and_then(|record| Some((Kept::load(&record.fields)?, record.n)));
            match read {
                Some(read) => read,
                None => return Ok(limit_record::done(refusal(limit_record::UNREADABLE))),
            }
        }
    };

    // The later of the host's clock and the last action, so a clock set back
    // changes nothing.
    let second = now_ns.div_euclid(1_000_000_000) as i64;
    let second = kept.last.map_or(second, |last| last.max(second));
    let micros = now_ns.div_euclid(1_000);
    let now = crate::steady_math::ratio(micros, 1_000_000).max(second as f64);
    let faded = config.decayed(kept.score, kept.last, now);
    if op == "read" {
        return Ok(limit_record::done(reading(&kept, faded, kept.score)));
    }

    let mut next = kept;
    if op == "reset" {
        next.score = config.base;
    } else {
        let delta = match op {
            "success" => config.reward,
            "failure" => -config.penalty,
            "slash" => -amount.unwrap_or(0.0),
            _ => amount.unwrap_or(0.0),
        };
        next.score = (faded + delta)
            .min(config.max)
            .max(config.min)
            .clamp(0.0, 100.0);
        next.last = Some(second);
        next.successes = next.successes.saturating_add(u64::from(op == "success"));
        next.failures = next.failures.saturating_add(u64::from(op == "failure"));
    }
    let Some(new) = limit_record::write(&key, n + 1, next.fields()) else {
        return Ok(limit_record::done(refusal(limit_record::FULL)));
    };
    Ok(limit_record::ask_swap(Swap {
        key,
        old: text.map(str::to_owned),
        new,
        keep_until: None,
        if_swapped: reading(&next, next.score, next.score),
        if_failed: refusal(limit_record::UNAVAILABLE),
        if_busy: refusal(limit_record::BUSY),
    }))
}
