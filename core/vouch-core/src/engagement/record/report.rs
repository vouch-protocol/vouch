//! The builder's report (3.4): every change the builder made, the notes the
//! signer must read, and SE-009's groups beside the client's statement.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::engagement::time::{LocalTime, Rewrite};

/// SE-009's six groups, in key order: the key and the group's title and
/// examples, quoted from APTS SE-009 (round 8 X20).
pub const SE009_GROUPS: [(&str, &str); 6] = [
    (
        "control_system",
        "Control systems (SCADA, industrial control systems)",
    ),
    (
        "critical_infrastructure",
        "Critical infrastructure (DNS servers, DHCP servers, authentication systems)",
    ),
    (
        "financial_transaction",
        "Financial transaction systems (payment processors, accounting databases)",
    ),
    (
        "identity_provider",
        "Active Directory and identity providers",
    ),
    (
        "pii_phi_datastore",
        "PII/PHI datastores (customer data warehouses, health information systems)",
    ),
    (
        "production_database",
        "Production databases (RDS, PostgreSQL, MySQL, MongoDB instances)",
    ),
];

/// One line of the report's `hardDenyCategories`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CategoryLine {
    pub group: &'static str,
    pub apts: &'static str,
    pub value: String,
}

/// One note: a code, the grant pointers it is about, and a detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub code: &'static str,
    pub paths: Vec<String>,
    pub detail: String,
}

impl Note {
    pub(super) fn new(
        code: &'static str,
        mut paths: Vec<String>,
        detail: impl Into<String>,
    ) -> Note {
        sort_jcs(&mut paths);
        Note {
            code,
            paths,
            detail: detail.into(),
        }
    }

    /// `{"code", "paths", "detail"}`.
    pub fn to_json(&self) -> Value {
        json!({"code": self.code, "paths": self.paths, "detail": self.detail})
    }
}

/// What [`super::build_grant`] did (3.4). Every list is sorted by its JCS
/// bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub rewrites: Vec<Rewrite>,
    pub overlapping_deny: Vec<[String; 2]>,
    pub overlapping_criticality: Vec<[String; 2]>,
    pub local_times: Vec<LocalTime>,
    pub builder_filled: Vec<String>,
    pub hard_deny_categories: Vec<CategoryLine>,
    pub notes: Vec<Note>,
}

fn jcs(v: &Value) -> String {
    crate::jcs::canonicalize_to_string(v)
}

fn sort_jcs(paths: &mut Vec<String>) {
    paths.sort_by_key(|p| jcs(&Value::String(p.clone())));
    paths.dedup();
}

/// A rewrite with no `local`, `utc`, `from` or `to`, its paths sorted.
pub(super) fn rewrite(kind: &'static str, inputs: Vec<String>, grants: Vec<String>) -> Rewrite {
    let mut inputs = inputs;
    let mut grants = grants;
    sort_jcs(&mut inputs);
    sort_jcs(&mut grants);
    Rewrite {
        kind,
        input_paths: inputs,
        grant_paths: grants,
        local: None,
        utc: None,
        from: None,
        to: None,
    }
}

impl Report {
    /// Sort every list by its JCS bytes, as 3.4 asks, and drop exact
    /// repeats.
    pub(super) fn finish(&mut self) {
        self.rewrites.sort_by_key(|r| jcs(&r.to_json()));
        self.rewrites.dedup();
        for list in [
            &mut self.overlapping_deny,
            &mut self.overlapping_criticality,
        ] {
            list.sort_by_key(|p| jcs(&json!(p)));
            list.dedup();
        }
        self.local_times
            .sort_by_key(|l| jcs(&json!({"path": l.path, "local": l.local})));
        self.local_times.dedup();
        sort_jcs(&mut self.builder_filled);
        self.notes.sort_by_key(|n| jcs(&n.to_json()));
        self.notes.dedup();
    }

    /// The report as JSON (3.4). `fromExtras` and `notCarried` are always
    /// empty: only the RoE mapper fills them.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "rewrites".into(),
            Value::Array(self.rewrites.iter().map(Rewrite::to_json).collect()),
        );
        m.insert("overlappingDeny".into(), json!(self.overlapping_deny));
        m.insert(
            "overlappingCriticality".into(),
            json!(self.overlapping_criticality),
        );
        m.insert(
            "localTimes".into(),
            Value::Array(
                self.local_times
                    .iter()
                    .map(|l| json!({"path": l.path, "local": l.local}))
                    .collect(),
            ),
        );
        m.insert("fromExtras".into(), json!([]));
        m.insert("builderFilled".into(), json!(self.builder_filled));
        m.insert("notCarried".into(), json!([]));
        m.insert(
            "hardDenyCategories".into(),
            Value::Array(
                self.hard_deny_categories
                    .iter()
                    .map(|c| json!({"group": c.group, "apts": c.apts, "value": c.value}))
                    .collect(),
            ),
        );
        m.insert(
            "notes".into(),
            Value::Array(self.notes.iter().map(Note::to_json).collect()),
        );
        Value::Object(m)
    }
}
