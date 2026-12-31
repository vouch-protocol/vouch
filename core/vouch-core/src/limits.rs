//! Limits: budgets, call rates, the governor of a task, reputation and
//! pacing, as one JSON entry.
//!
//! The rules read no store, clock or network. A rule that keeps a total says
//! what to read and what to write, and the host's store does it in one step.
//! The one exception is `limits.fileRead` and `limits.fileSwap`, the file
//! store the SDKs share (see `limit_file`).

use serde_json::{json, Value};

use crate::error::Result;
use crate::rule_request::{not_built, object, rule_name, unknown_rule, with_secrets};
use crate::{
    argument_rules, budget, call_rate, census, custody, decision_record, disclosure, dissent, fuse,
    grade, group_commit, limit_record, log_order, oversight, pace, payee, prereg, recursion,
    redline, reputation, reputation_records, restraint, standing, task_call, task_policy,
    trust_levels,
};

const RULES: &[&str] = &[
    "limits.reasons",
    "budget.build",
    "budget.mandate",
    "budget.payeeKey",
    "budget.spend",
    "budget.check",
    "budget.record",
    "rate.take",
    "budget.reset",
    "limits.fileRead",
    "limits.fileSwap",
    "governor.request",
    "governor.levels",
    "governor.compile",
    "governor.prepareCall",
    "governor.task",
    "governor.epoch",
    "governor.record",
    "governor.verifyRecord",
    "reputation.receipt",
    "reputation.dispute",
    "reputation.resolution",
    "reputation.snapshot",
    "reputation.proof",
    "reputation.pointer",
    "reputation.admit",
    "reputation.score",
    "reputation.evaluate",
    "reputation.verify",
    "reputation.standing",
    "grade.step",
    "grade.badge",
    "pacing.pace.*",
    "pacing.loadAuth.*",
    "pacing.ordering.*",
    "pacing.commit.*",
    "pacing.census.*",
    "pacing.restraint.*",
    "pacing.custody.*",
    "pacing.oversight.*",
    "pacing.prereg.*",
    "pacing.redline.*",
    "pacing.recursion.*",
    "pacing.disclosure.*",
    "pacing.dissent.*",
    "pacing.fuse.*",
];

/// Every rule as one JSON request, with the rule's name in `fn`. The names of
/// `pacing` have three parts, such as `pacing.pace.accept`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "limits.reasons" => reasons_json(request),
        "budget.build" => budget::build_json(request),
        "budget.mandate" => budget::mandate_json(request),
        "budget.payeeKey" => payee::payee_key_json(request),
        "budget.spend" => budget::spend_json(request),
        "budget.check" => budget::check_json(request),
        "budget.record" => budget::record_json(request),
        "rate.take" => call_rate::take_json(request),
        "budget.reset" => budget::reset_json(request),
        #[cfg(feature = "revoked-file")]
        "limits.fileRead" => crate::limit_file::read_json(request),
        #[cfg(feature = "revoked-file")]
        "limits.fileSwap" => crate::limit_file::swap_json(request),
        "governor.request" => trust_levels::request_json(request),
        "governor.levels" => trust_levels::levels_json(request),
        "governor.compile" => task_policy::compile_json(request),
        "governor.prepareCall" => task_call::prepare_call_json(request),
        "governor.task" => task_call::task_json(request),
        "governor.epoch" => task_call::epoch_json(request),
        "governor.record" => decision_record::record_json(request),
        "governor.verifyRecord" => decision_record::verify_record_json(request),
        "reputation.receipt" => reputation_records::receipt_json(request),
        "reputation.dispute" => reputation_records::dispute_json(request),
        "reputation.resolution" => reputation_records::resolution_json(request),
        "reputation.snapshot" => reputation_records::snapshot_json(request),
        "reputation.proof" => reputation_records::proof_json(request),
        "reputation.pointer" => reputation_records::pointer_json(request),
        "reputation.admit" => reputation::admit_json(request),
        "reputation.score" => reputation::score_json(request),
        "reputation.evaluate" => reputation::evaluate_json(request),
        "reputation.verify" => reputation_records::verify_json(request),
        "reputation.standing" => standing::standing_json(request),
        "grade.step" => grade::step_json(request),
        "grade.badge" => grade::badge_json(request),
        name => pacing_rule(name, request).unwrap_or_else(|| unknown_rule(RULES)),
    }
}

/// [`rules_json`] on a request text that may hold a secret. The text and the
/// parsed request are wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}

/// A rule of `pacing.<module>`. `None` when there is no such module. With
/// `noted.` before its name, the answer may have `notes` for the caller's log.
/// A request with `stored` is a later step of a check that gave them already.
fn pacing_rule(name: &str, request: &Value) -> Option<Result<Value>> {
    if let Some(name) = name.strip_prefix(crate::pacing_notes::PREFIX) {
        // Named once, so that a name can't stack prefixes.
        if !name.starts_with("pacing.") {
            return None;
        }
        if request.get("stored").is_some() {
            return pacing_rule(name, request);
        }
        return crate::pacing_notes::with_notes(|| {
            pacing_rule(name, request).unwrap_or_else(|| unknown_rule(RULES))
        })
        .into();
    }
    let (module, rule) = name.strip_prefix("pacing.")?.split_once('.')?;
    Some(match module {
        "pace" => pace::pace_rule(rule, request),
        "loadAuth" => pace::load_auth_rule(rule, request),
        "ordering" => log_order::log_order_rule(rule, request),
        "commit" => group_commit::group_commit_rule(rule, request),
        "census" => census::census_rule(rule, request),
        "restraint" => restraint::restraint_rule(rule, request),
        "custody" => custody::custody_rule(rule, request),
        "oversight" => oversight::oversight_rule(rule, request),
        "prereg" => prereg::prereg_rule(rule, request),
        "redline" => redline::redline_rule(rule, request),
        "recursion" => recursion::recursion_rule(rule, request),
        "disclosure" => disclosure::disclosure_rule(rule, request),
        "dissent" => dissent::dissent_rule(rule, request),
        "fuse" => fuse::fuse_rule(rule, request),
        _ => return None,
    })
}

/// `{"fn": "limits.reasons"}` to `{"reasons": [...]}`: every fixed reason of
/// the parts this build has. A wrapper asks for it when an object is made, so
/// a library without these rules is found then.
fn reasons_json(request: &Value) -> Result<Value> {
    object(request, &["fn"])?;
    let parts = [
        limit_record::REASONS,
        budget::REASONS,
        call_rate::REASONS,
        payee::REASONS,
        task_policy::REASONS,
        argument_rules::REASONS,
        trust_levels::REASONS,
        task_call::REASONS,
        decision_record::REASONS,
        reputation::REASONS,
        reputation_records::REASONS,
        standing::REASONS,
        grade::REASONS,
        pace::REASONS,
        log_order::REASONS,
        group_commit::REASONS,
        census::REASONS,
        restraint::REASONS,
        custody::REASONS,
        oversight::REASONS,
        prereg::REASONS,
        redline::REASONS,
        recursion::REASONS,
        disclosure::REASONS,
        dissent::REASONS,
        fuse::REASONS,
    ];
    let mut reasons = parts.concat();
    if reasons.is_empty() {
        return not_built("limits.reasons");
    }
    reasons.sort_unstable();
    reasons.dedup();
    Ok(json!({ "reasons": reasons }))
}
