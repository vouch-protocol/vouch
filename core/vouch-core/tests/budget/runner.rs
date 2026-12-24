// Runs budget cases made by the Python reference through the core.
//
// Each case is one request, the text the store held, how the store behaved
// ("ok", "readFails", "swapFails" or "busy"), and what Python answered. The
// runner plays the store for the core and compares the answer, and the text
// the core asked to write, with Python's.
//
// This file is shared by the core's own tests and `tests/interop_budget.rs`,
// so it holds no attributes of its own.

use serde_json::{json, Value};

/// What a run found.
pub struct Run {
    pub ran: usize,
    /// Cases left out because they need payee names read, and the rules for
    /// names are not in this build.
    pub skipped: usize,
    pub failures: Vec<String>,
}

/// Run every case in `text`. With `names` false, the cases that need a
/// payee's name read are skipped.
pub fn run_cases(text: &str, rules: &dyn Fn(&Value) -> Result<Value, String>, names: bool) -> Run {
    let file: Value = serde_json::from_str(text).expect("the case file is JSON");
    let credentials = file["credentials"].as_array().expect("credentials");
    let mut run = Run {
        ran: 0,
        skipped: 0,
        failures: Vec::new(),
    };
    for (index, case) in file["cases"].as_array().expect("cases").iter().enumerate() {
        let credential = &credentials[case["credential"].as_u64().expect("index") as usize];
        if !names && needs_names(case, credential) {
            run.skipped += 1;
            continue;
        }
        run.ran += 1;
        if let Err(why) = one(case, credential, rules) {
            run.failures
                .push(format!("case {index} ({}): {why}", case["rule"]));
        }
    }
    run
}

/// True when the case reads a payee's name: the credential caps payees, or
/// the payment or mandate names one.
fn needs_names(case: &Value, credential: &Value) -> bool {
    let caps = &credential["credentialSubject"]["budget"]["perCounterparty"];
    let named = |v: &Value| !v.is_null();
    caps.as_object().is_some_and(|caps| !caps.is_empty())
        || named(&case["payment"]["counterparty"])
        || named(&case["mandate"]["payee"])
        || named(&case["mandate"]["counterparty"])
}

fn one(
    case: &Value,
    credential: &Value,
    rules: &dyn Fn(&Value) -> Result<Value, String>,
) -> Result<(), String> {
    let rule = case["rule"].as_str().ok_or("no rule")?;
    let mut request = json!({
        "fn": rule,
        "credential": credential,
        "publicKey": case["publicKey"],
        "agentDid": case["agentDid"],
        "now": case["now"],
    });
    if rule == "budget.mandate" {
        request["mandate"] = case["mandate"].clone();
        if let Some(scope) = case.get("scope") {
            request["scope"] = scope.clone();
        }
    } else {
        request["payment"] = case["payment"].clone();
        if let Some(pinned) = case.get("issuerDid") {
            request["issuerDid"] = pinned.clone();
        }
    }
    let mode = case["store"].as_str().unwrap_or("ok");
    let stored = case.get("stored").cloned().unwrap_or(Value::Null);
    let want = &case["want"];

    let mut tried: Option<(Value, Value)> = None;
    let mut answer = None;
    if rule == "budget.mandate" {
        // A mandate reads no store: the answer comes back at once.
        answer = Some(rules(&request)?);
    }
    // The store is read once, so the core answers within two steps.
    let mut steps = 0;
    while answer.is_none() && steps < 2 {
        steps += 1;
        let step = rules(&request)?;
        match step["next"].as_str() {
            Some("done") => {
                answer = Some(step["answer"].clone());
                break;
            }
            Some("read") => {
                if mode == "readFails" {
                    answer = Some(step["ifFailed"].clone());
                    break;
                }
                let key = step["key"].as_str().ok_or("a read with no key")?;
                request["stored"] = json!({ key: stored });
            }
            Some("swap") => {
                if step["old"] != stored {
                    return Err(format!("swap from {} over {}", step["old"], stored));
                }
                tried = Some((step["new"].clone(), step["keepUntil"].clone()));
                answer = Some(match mode {
                    "swapFails" => step["ifFailed"].clone(),
                    "busy" => step["ifBusy"].clone(),
                    _ => step["ifSwapped"].clone(),
                });
                break;
            }
            _ => return Err(format!("unknown step {step}")),
        }
    }
    let answer = answer.ok_or("no answer after two steps")?;

    let wanted = json!({
        "allowed": want["allowed"],
        "reasons": want["reasons"],
        "numbers": want["numbers"],
    });
    let got = json!({
        "allowed": answer["allowed"],
        "reasons": answer["reasons"],
        "numbers": answer["numbers"],
    });
    if got != wanted {
        return Err(format!("answered {got}, Python {wanted}"));
    }
    match (&tried, want.get("new")) {
        (None, None) => {}
        (Some((new, keep)), Some(python)) => {
            if new != python {
                return Err(format!("wrote {new}, Python {python}"));
            }
            if keep != &want["keepUntil"] {
                return Err(format!("keep until {keep}, Python {}", want["keepUntil"]));
            }
        }
        (Some((new, _)), None) => return Err(format!("wrote {new}, Python wrote nothing")),
        (None, Some(python)) => return Err(format!("wrote nothing, Python {python}")),
    }
    Ok(())
}
