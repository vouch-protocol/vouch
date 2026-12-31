//! `AuditTrail`: a file where each line is chained to the one before.
//!
//! Programs in every language can share one trail.

use serde_json::{json, Map, Value};

use super::second_signature::{note, SecondSignature};
use crate::authority_state::parse_json_no_duplicates;
use crate::error::{CoreError, Result};

fn rule(request: Value) -> Result<Value> {
    crate::trail_file::rules_json(&request)
}

fn head_request(
    rule_name: &str,
    path: &str,
    head: Option<(&str, &str)>,
    second: SecondSignature,
) -> Value {
    let mut request = json!({"fn": rule_name, "path": path});
    if let Some((signed_head, public_key)) = head {
        request["signedHead"] = json!(signed_head);
        request["publicKey"] = json!(public_key);
        second.put_in(&mut request);
    }
    request
}

/// Say in the log what the check of a signed head left open.
fn noted(got: Result<Value>, head: Option<(&str, &str)>, second: SecondSignature) -> Result<Value> {
    let Some(signed) = head.and_then(|(h, _)| parse_json_no_duplicates(h).ok()) else {
        return got;
    };
    let why = match &got {
        Err(e) => Some(e.to_string()),
        Ok(answer) if answer["ok"] == Value::Bool(false) => Some(answer["reasons"].to_string()),
        Ok(_) => None,
    };
    note(&signed, second.require_post_quantum, why.as_deref());
    got
}

/// One thing to record.
#[derive(Debug, Default, Clone)]
pub struct AuditEntry {
    pub action: String,
    pub actor: Option<String>,
    pub resource: Option<String>,
    pub decision: Option<String>,
    pub metadata: Option<Value>,
    /// Now, when left out.
    pub timestamp: Option<String>,
}

/// A trail that is open to write to.
#[derive(Debug)]
pub struct AuditTrail {
    path: String,
    file: String,
    state: Value,
    proven_count: u64,
}

impl AuditTrail {
    /// Opens a trail (a missing file is a new one) and checks every line. With
    /// a signed head and its signer's key, the file must hold at least what
    /// the head covers.
    pub fn open(path: &str, head: Option<(&str, &str)>) -> Result<Self> {
        Self::open_with(path, head, SecondSignature::default())
    }

    /// [`Self::open`] with what is asked of the head's second signature.
    pub fn open_with(
        path: &str,
        head: Option<(&str, &str)>,
        second: SecondSignature,
    ) -> Result<Self> {
        let got = noted(rule(head_request("open", path, head, second)), head, second)?;
        Ok(Self {
            path: path.into(),
            file: got["file"].as_str().unwrap_or_default().into(),
            state: got["state"].clone(),
            proven_count: got["provenCount"].as_u64().unwrap_or_default(),
        })
    }

    /// Where the chain stands: `{"count", "head"}`.
    pub fn state(&self) -> &Value {
        &self.state
    }

    /// How many entries the signed head given at open covers.
    pub fn proven_count(&self) -> u64 {
        self.proven_count
    }

    /// Writes one entry and returns `{"line", "entryHash", "state"}`. An entry
    /// that is refused writes nothing.
    pub fn append(&mut self, entry: AuditEntry) -> Result<Value> {
        let mut record = Map::new();
        record.insert("action".into(), entry.action.into());
        let timestamp = entry
            .timestamp
            .unwrap_or_else(|| super::protocol_time(std::time::SystemTime::now()));
        record.insert("timestamp".into(), timestamp.into());
        let text = [
            ("actor", entry.actor),
            ("resource", entry.resource),
            ("decision", entry.decision),
        ];
        for (name, value) in text {
            if let Some(value) = value {
                record.insert(name.into(), value.into());
            }
        }
        if let Some(metadata) = entry.metadata {
            record.insert("metadata".into(), metadata);
        }
        let mut got = rule(json!({"fn": "append", "file": self.file, "entry": record}))?;
        let Some(file) = got.as_object_mut().and_then(|g| g.remove("file")) else {
            return Err(CoreError::Json("the trail gave no file back".into()));
        };
        self.file = file.as_str().unwrap_or_default().into();
        self.state = got["state"].clone();
        Ok(got)
    }

    /// Reads the file and checks every line now.
    pub fn verify(&self, head: Option<(&str, &str)>) -> Result<Value> {
        Self::read(&self.path, head)
    }

    /// [`Self::verify`] with what is asked of the head's second signature.
    pub fn verify_with(
        &self,
        head: Option<(&str, &str)>,
        second: SecondSignature,
    ) -> Result<Value> {
        Self::read_with(&self.path, head, second)
    }

    /// Signs where the chain stands: keep it apart from the trail, so a trail
    /// that was cut short shows.
    pub fn signed_head(&self, signer: &Value) -> Result<Value> {
        crate::accountability_json::rules_json(
            &json!({"fn": "signedHead", "state": self.state, "signer": signer}),
        )
    }

    /// The whole trail as one signed document.
    pub fn signed_export(&self, signer: &Value) -> Result<Value> {
        let got = self.verify(None)?;
        let Some(text) = got["text"].as_str() else {
            return Err(CoreError::Json(
                "the trail does not read, so it is not exported".into(),
            ));
        };
        crate::accountability_json::rules_json(
            &json!({"fn": "signedExport", "text": text, "signer": signer}),
        )
    }

    /// Checks a trail you did not write.
    pub fn read(path: &str, head: Option<(&str, &str)>) -> Result<Value> {
        Self::read_with(path, head, SecondSignature::default())
    }

    /// [`Self::read`] with what is asked of the head's second signature.
    pub fn read_with(
        path: &str,
        head: Option<(&str, &str)>,
        second: SecondSignature,
    ) -> Result<Value> {
        noted(rule(head_request("read", path, head, second)), head, second)
    }

    /// Cuts off a last line that a crash left half written.
    pub fn truncate_torn_tail(path: &str) -> Result<Value> {
        rule(json!({"fn": "truncateTornTail", "path": path}))
    }
}

/// Everything an agent did, from the files you name: `{"did", "auditTrails"?,
/// "auditHeads"?, "grants"?, ...}` to `{"did", "counts", "records"}`. Each
/// record says how far it was checked.
pub fn build_history(params: &Value) -> Result<Value> {
    let request = super::outcomes::request("history", params)?;
    rule(Value::Object(request))
}

/// `{"did", "records"}` to `{"table"}`.
pub fn render_table(params: &Value) -> Result<Value> {
    let request = super::outcomes::request("historyTable", params)?;
    crate::accountability_json::rules_json(&Value::Object(request))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trail_shows_every_change() {
        let folder = std::env::temp_dir().join(format!("vouch-sdk-trail-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("audit.jsonl");
        let path = file.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        let mut trail = AuditTrail::open(path, None).unwrap();
        for action in ["read_file", "run_command"] {
            let entry = AuditEntry {
                action: action.into(),
                ..AuditEntry::default()
            };
            trail.append(entry).unwrap();
        }
        let before = std::fs::read_to_string(path).unwrap();
        let big = AuditEntry {
            action: "x".into(),
            metadata: Some(json!({"n": 1e20})),
            ..AuditEntry::default()
        };
        assert!(trail.append(big).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), before);
        assert_eq!(trail.verify(None).unwrap()["ok"], true);
        std::fs::write(path, before.replace("read_file", "rm_file")).unwrap();
        assert_eq!(trail.verify(None).unwrap()["ok"], false);
        assert!(AuditTrail::open(path, None).is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
