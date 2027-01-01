//! The Rust SDK: an identity that signs, a guard that decides, a policy read
//! from a file or written in code, and a memory of used credentials.
//!
//! It is behind the `sdk` feature, which is off by default. It reads files and
//! the clock, and the language bindings never turn it on:
//!
//! ```toml
//! vouch-core = { version = "5", features = ["sdk"] }
//! ```
//!
//! An agent signs what it is about to do, and a server asks its guard before
//! it does it:
//!
//! An identity signs with an Ed25519 key and an ML-DSA key. A did:key names
//! only the Ed25519 key, so the guard's policy pins the ML-DSA key beside it:
//!
//! ```
//! use serde_json::json;
//! use vouch_core::multikey::{encode_ed25519_public, encode_mldsa_public};
//! use vouch_core::sdk::{AgentIdentity, Call, Guard, Rules};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # std::env::set_current_dir(std::env::temp_dir())?; // for the audit file
//! let agent = AgentIdentity::create()?;
//! let mldsa = agent.mldsa_public_key().ok_or("no ML-DSA key")?;
//! let keys = json!({agent.did(): {
//!     "ed25519": encode_ed25519_public(&agent.public_key())?,
//!     "mldsa": encode_mldsa_public(&mldsa)?,
//! }});
//! let policy = json!({"version": 1, "target": "crm", "trust": {"roots": [agent.did()], "keys": keys}});
//! let gate = Guard::new(
//!     Rules::from_json(&policy.to_string())?.allow("read_customer", "customers/**")?,
//! )?;
//!
//! let credential = agent.sign("read_customer", "crm", "customers/7")?;
//! let call = Call::new("read_customer", "customers/7");
//! assert!(gate.check(&credential, &call).allowed);
//!
//! // A credential is good for one call.
//! assert!(!gate.check(&credential, &call).allowed);
//! # Ok(())
//! # }
//! ```

mod guard;
mod identity;
mod job;
pub mod job_store;
#[cfg(test)]
mod job_tools_tests;
mod peer;
mod policy;
mod replay;
mod replica;
mod revoke;

// Entry points that later work fills in. Each holds only its doc line now.
pub mod audit_trail;
pub mod budget;
pub mod calls;
pub mod capability;
pub mod deliberation;
pub mod fetch;
pub mod governor;
pub mod heartbeat;
pub mod heartbeat_store;
pub mod keystore;
pub mod limits;
pub mod lineage_store;
pub mod media;
pub mod outcomes;
pub mod pacing;
pub mod reputation;
pub mod robot_tools;
mod second_signature;
pub mod sidecar;
pub mod telemetry;
pub mod tools;
pub mod transparency;
pub mod transport;
pub mod trust;
pub mod vitals;

pub use crate::rules::RuleDecision;
pub use audit_trail::{build_history, render_table, AuditEntry, AuditTrail};
pub use budget::*;
pub use calls::{
    call_resource, sign_tools, CallError, CallOptions, CallResourceError, McpSession,
    SignToolsOptions, SignedTool,
};
pub use capability::{build_capability, chain_caveats, evaluate_caveat, verify_capability};
pub use deliberation::{check_execution, commit_intent, execute, verify_intent, veto_intent};
pub use fetch::{safe_fetch_did_document, safe_fetch_did_log, safe_fetch_json, Network};
pub use governor::*;
pub use guard::{
    Audit, AuthorityEpochs, Call, Decision, Guard, GuardOptions, GuardReason, HasuraResponse,
    HasuraWebhook, HttpCall, HttpDecision, HttpGuard, HttpRoute, MemoryRevocationStore, Refused,
    RevocationRegistry, RevocationStore, SpiffeBindings, ToolOptions,
};
pub use heartbeat::{HeartbeatSession, HeartbeatTarget, HeartbeatsAtOptions};
pub use identity::{
    grant_chain, AgentCardOptions, AgentIdentity, DelegateOptions, SignFunction, SignOptions,
    VerifyOptions, VerifyOutcome,
};
pub use job::{CheckCallOptions, HelperOptions, SignCallOptions};
pub use job_store::{jobs_folder, JobStore, MemoryJobStore};
pub use limits::*;
pub use media::*;
pub use outcomes::{
    accountability_pointer, attest_outcome, build_oversight, commit_outcome, timestamp_anchor,
    verify_attestation, verify_commitment, verify_export, verify_oversight,
};
pub use pacing::*;
pub use peer::{PeerCertificate, PeerCertificateError, SignatureCheck};
pub use policy::{DidList, Policy, PolicyError, RuleOptions, Rules};
pub use replay::{
    default_replay_store, MemoryReplayStore, ReplayStore, ReplayStoreFullError,
    DEFAULT_REPLAY_CAPACITY,
};
pub use replica::ReplicaOptions;
pub use reputation::*;
pub use revoke::{revoke, revoked, unrevoke, Revokable, RevokeResult};
pub use robot_tools::{
    check_motor_command, issue_robot_grant, robot_peer_message, MotorCheck, MotorCommand,
    RobotApprovalRequest, RobotCall, RobotGrantOptions, RobotTool, RobotTools, RobotToolsOptions,
};
pub use second_signature::SecondSignature;
pub use sidecar::SidecarClient;
pub use tools::*;
pub use transport::*;
pub use trust::{
    build_status_list_credential, build_status_list_entry, StatusList, StatusListError,
};
pub use vitals::{HeartbeatRefused, Vitals, VitalsOptions};

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// Any error, from a replay store or a fetch function of yours. `?` turns
/// yours into one.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The largest whole number every language reads exactly (2^53 - 1).
const MAX_AMOUNT: f64 = 9_007_199_254_740_991.0;

/// Seconds since 1970.
fn seconds(time: SystemTime) -> f64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => after.as_secs_f64(),
        Err(before) => -before.duration().as_secs_f64(),
    }
}

/// The time as a credential writes it, in whole seconds.
fn protocol_time(time: SystemTime) -> String {
    crate::time::epoch_seconds_to_iso(seconds(time).floor() as i64)
}

/// Run code that is not ours. `None` when it panics.
fn guarded<T>(run: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(run)).ok()
}

/// An amount as JSON, a whole number without a fraction. `None` when it is
/// not a number that every language compares the same way.
fn amount_json(amount: f64) -> Option<Value> {
    // NaN and infinity are never within the limit.
    let comparable = amount.abs() <= MAX_AMOUNT;
    comparable.then(|| match amount.fract() == 0.0 {
        true => Value::from(amount as i64),
        false => Value::from(amount),
    })
}
