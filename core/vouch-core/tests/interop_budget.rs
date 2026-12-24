//! Budgets: the core answers as the Python reference does.
//!
//! `budget/cases.json` was made by the Python reference over random inputs:
//! sound and broken credentials, wrong keys and agents, payments in every
//! shape, records written by earlier payments, records that were changed, and
//! stores that fail or stay busy. Each case runs through `budget.*` here, with
//! this test playing the store, and the answer and the text written must be
//! Python's.
//!
//! Set `VOUCH_BUDGET_CASES` to the path of another case file to run that one
//! as well.

#[path = "budget/runner.rs"]
mod runner;

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

const CASES: &str = include_str!("budget/cases.json");

fn rules(request: &Value) -> Result<Value, String> {
    rules_json(request).map_err(|e| e.to_string())
}

/// True when this build reads payee names (`budget.payeeKey`).
fn names_built() -> bool {
    rules_json(&json!({"fn": "budget.payeeKey", "counterparty": "acme.com"})).is_ok()
}

fn check(text: &str, label: &str) {
    let names = names_built();
    let run = runner::run_cases(text, &rules, names);
    if run.skipped > 0 {
        eprintln!(
            "{label}: {} cases left out until budget.payeeKey is built",
            run.skipped
        );
    }
    assert!(run.ran > 0, "{label}: no case ran");
    assert!(
        run.failures.is_empty(),
        "{label}: {} of {} cases differ from Python:\n{}",
        run.failures.len(),
        run.ran,
        run.failures
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn budgets_answer_as_python_does() {
    check(CASES, "budget/cases.json");
}

#[test]
fn more_cases_when_given() {
    if let Ok(path) = std::env::var("VOUCH_BUDGET_CASES") {
        let text = std::fs::read_to_string(&path).expect("VOUCH_BUDGET_CASES names a file");
        check(&text, &path);
    }
}
