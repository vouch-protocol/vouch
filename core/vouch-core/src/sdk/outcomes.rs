//! Say what you expect first, settle it later.
//!
//! Also the signed papers of an audit trail, the public log's proofs, an
//! agent's history. Each function takes one JSON
//! object and answers with one, the same on every SDK. A member that is a
//! signed record (`commitment`, `treeHead` and so on) may be given as the
//! object or as its JSON text. A signer is `{"did", "verificationMethod",
//! "created", "seed"}`, the seed in standard base64.

use serde_json::{json, Map, Value};

use super::second_signature::noted;
use crate::error::{CoreError, Result};

/// The members that hold a record's JSON text, and the lists of them.
const RECORDS: [&str; 18] = [
    "commitment",
    "credential",
    "context",
    "caveat",
    "parent",
    "attenuation",
    "secret",
    "treeHead",
    "oldHead",
    "newHead",
    "intentCredential",
    "executeCredential",
    "escrowReceipt",
    "logReceipt",
    "attestation",
    "justification",
    "document",
    "entry",
];
const LISTS: [&str; 4] = ["chain", "caveats", "vetoes", "otherIntents"];

/// The request a rule takes: `params` with the rule's name and records as text.
pub(super) fn request(rule: &str, params: &Value) -> Result<Map<String, Value>> {
    let Some(params) = params.as_object() else {
        return Err(CoreError::Json("the request must be an object".into()));
    };
    if params.contains_key("fn") {
        return Err(CoreError::Json("the request holds a member \"fn\"".into()));
    }
    let as_text = |value: &mut Value| {
        if value.is_object() {
            *value = Value::String(value.to_string());
        }
    };
    let mut out = params.clone();
    for name in RECORDS {
        if let Some(value) = out.get_mut(name) {
            as_text(value);
        }
    }
    for name in LISTS {
        if let Some(Value::Array(items)) = out.get_mut(name) {
            items.iter_mut().for_each(as_text);
        }
    }
    out.insert("fn".into(), json!(rule));
    Ok(out)
}

fn accountability(rule: &str, params: &Value) -> Result<Value> {
    crate::accountability_json::rules_json(&Value::Object(request(rule, params)?))
}

pub(super) fn reasoning(rule: &str, params: &Value) -> Result<Value> {
    let request = Value::Object(request(rule, params)?);
    crate::reasoning_json::rules_json_text(request.to_string())
}

/// `{"signer", "claim", "settlement", ...}` to the signed commitment and its secret.
pub fn commit_outcome(params: &Value) -> Result<Value> {
    accountability("commitOutcome", params)
}

/// Whether a commitment is whole and signed by `publicKey`.
pub fn verify_commitment(params: &Value) -> Result<Value> {
    let answer = accountability("verifyCommitment", params);
    noted(params, answer, &[("commitment", "mldsaPublicKey")])
}

/// Signs what came of a commitment.
pub fn attest_outcome(params: &Value) -> Result<Value> {
    accountability("attestOutcome", params)
}

/// Whether an attestation holds for its commitment.
pub fn verify_attestation(params: &Value) -> Result<Value> {
    let answer = accountability("verifyAttestation", params);
    let records = [
        ("attestation", "mldsaPublicKey"),
        ("commitment", "committerMldsaPublicKey"),
    ];
    noted(params, answer, &records)
}

/// An anchor that says when something existed.
pub fn timestamp_anchor(params: &Value) -> Result<Value> {
    accountability("timestampAnchor", params)
}

/// The pointer a credential carries to its accountability record.
pub fn accountability_pointer(params: &Value) -> Result<Value> {
    accountability("accountabilityPointer", params)
}

/// Whether a signed export of a trail is whole and signed by `publicKey`.
pub fn verify_export(params: &Value) -> Result<Value> {
    let answer = accountability("verifyExport", params);
    noted(params, answer, &[("document", "mldsaPublicKey")])
}

/// Signs a person's oversight of a trail.
pub fn build_oversight(params: &Value) -> Result<Value> {
    accountability("buildOversight", params)
}

/// Whether an oversight record holds.
pub fn verify_oversight(params: &Value) -> Result<Value> {
    let answer = accountability("verifyOversight", params);
    noted(params, answer, &[("document", "mldsaPublicKey")])
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "1UIH2hlJd9z0atv+wrwudbUtWopCGE/t/cAAJPDj6No=";

    fn signer() -> Value {
        json!({"did": "did:web:agent.example",
               "verificationMethod": "did:web:agent.example#key-1",
               "created": "2026-01-01T00:00:00Z",
               "seed": "FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=",
               "postQuantum": false})
    }

    fn text(answer: &Value) -> String {
        match &answer["document"] {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        }
    }

    #[test]
    fn an_outcome_is_committed_and_attested() {
        let commit = commit_outcome(&json!({"signer": signer(), "claim": {"price": 10},
            "settlement": {"method": "oracle", "resolutionCriteria": "close"}}))
        .unwrap();
        let commitment = text(&commit);
        let holds = |text: &str| {
            verify_commitment(
                &json!({"commitment": text, "publicKey": KEY, "requirePostQuantum": false}),
            )
            .unwrap()["ok"]
                == true
        };
        assert!(holds(&commitment));
        assert!(!holds(&commitment.replace("oracle", "friend")));
        let attest = |extra: Value| {
            let mut params = json!({"signer": signer(), "commitment": commitment,
                "outcome": {"price": 11}, "secret": commit["secret"]});
            params
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            attest_outcome(&params)
        };
        let attestation = text(&attest(json!({})).unwrap());
        let check = |text: &str| {
            verify_attestation(&json!({"attestation": text, "publicKey": KEY,
                "commitment": commitment, "committerPublicKey": KEY,
                "requirePostQuantum": false}))
            .unwrap()["ok"]
                == true
        };
        assert!(check(&attestation));
        assert!(!check(&attestation.replace("11", "12")));
        assert!(attest(json!({"claim": {"price": 99}, "secret": null})).is_err());
        assert!(commit_outcome(&json!({"fn": "history"})).is_err());
    }
}
