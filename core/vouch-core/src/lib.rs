//! Vouch Protocol canonical core.
//!
//! One byte-exact Rust implementation of the protocol primitives (JCS
//! canonicalization, Ed25519 and ML-DSA proofs, did:key/multikey, Data Integrity
//! eddsa-jcs-2022, credentials, delegation, revocation), shared by every language
//! SDK through WASM and UniFFI/C-FFI so that no primitive is re-derived per
//! language. Behavior MUST match the TypeScript reference SDK byte-for-byte and
//! pass the shared interop vectors in `test-vectors/`.
//!
//! With the default `std` feature this is the full core. Built with
//! `--no-default-features --features alloc` it is `no_std` (it needs only a
//! heap), for microcontrollers: see `docs/microcontrollers.md` for what that
//! build covers.

#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(not(any(feature = "std", feature = "alloc")))]
compile_error!("vouch-core needs the `std` feature (default) or the `alloc` feature");

#[cfg(not(any(feature = "std", test)))]
#[macro_use]
extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate alloc;

/// The heap types that `std` puts in scope by default, imported explicitly so
/// the same source builds with and without `std`.
#[allow(unused_imports)]
pub(crate) mod prelude {
    pub use alloc::borrow::ToOwned;
    pub use alloc::boxed::Box;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec::Vec;
}

/// The set and map types in the public API. With `std` they are the standard
/// hash collections. Without `std` there is no hasher seeded from the OS, so
/// they are the ordered B-tree collections, which have the same methods for
/// everything the core does with them.
pub mod collections {
    #[cfg(feature = "std")]
    pub use std::collections::{HashMap, HashSet};

    #[cfg(not(feature = "std"))]
    pub use alloc::collections::{BTreeMap as HashMap, BTreeSet as HashSet};
}

#[cfg(feature = "std")]
pub mod accountability_json;
#[cfg(feature = "std")]
pub mod agent_card;
#[cfg(feature = "std")]
mod agent_lineage;
pub mod approval;
#[cfg(feature = "std")]
pub mod argument_rules;
pub mod attenuation;
#[cfg(feature = "std")]
pub mod attribution;
#[cfg(feature = "std")]
pub mod audit_trail;
pub mod authority_state;
#[cfg(feature = "std")]
pub mod badge;
#[cfg(feature = "std")]
pub mod behavioral;
#[cfg(feature = "std")]
pub mod budget;
#[cfg(feature = "std")]
pub mod call_rate;
#[cfg(feature = "std")]
pub mod call_text;
#[cfg(feature = "std")]
pub mod canary;
#[cfg(feature = "std")]
pub mod capability;
#[cfg(feature = "std")]
pub mod census;
#[cfg(feature = "std")]
pub mod commit_check;
#[cfg(feature = "std")]
pub mod conformance_receipt;
#[cfg(feature = "std")]
pub mod covenant;
pub mod credentials;
#[cfg(feature = "std")]
pub mod custody;
pub mod data_integrity;
pub mod decision;
#[cfg(feature = "std")]
pub mod decision_record;
pub mod delegatee_keys;
pub mod delegation;
#[cfg(feature = "std")]
pub mod deliberation;
#[cfg(feature = "std")]
mod der;
pub mod did_document;
#[cfg(feature = "std")]
pub mod did_registry;
pub mod did_web;
pub mod did_webvh;
#[cfg(feature = "std")]
pub mod disclosure;
#[cfg(feature = "std")]
pub mod dissent;
#[cfg(feature = "std")]
pub mod envelope;
pub mod error;
#[cfg(feature = "std")]
mod exact;
#[cfg(feature = "std")]
pub mod fetch_rules;
pub mod fleet;
#[cfg(feature = "std")]
pub mod flight_recorder;
mod float;
#[cfg(feature = "std")]
mod fourier;
#[cfg(feature = "std")]
pub mod fuse;
#[cfg(feature = "std")]
pub mod grade;
pub mod grant_chain;
#[cfg(feature = "std")]
pub mod group_commit;
#[cfg(feature = "std")]
pub mod guard;
#[cfg(feature = "std")]
pub mod guard_audit;
#[cfg(feature = "std")]
pub mod heartbeat;
#[cfg(feature = "std")]
pub mod heartbeat_agent;
#[cfg(feature = "std")]
pub mod heartbeat_lineage;
#[cfg(feature = "std")]
pub mod heartbeat_quorum;
#[cfg(feature = "std")]
mod heartbeat_request;
#[cfg(feature = "std")]
pub mod heartbeat_routes;
#[cfg(feature = "std")]
pub mod heartbeat_vitals;
pub mod help;
mod help_data;
#[cfg(feature = "std")]
pub mod history;
#[cfg(feature = "trail-file")]
mod history_files;
#[cfg(feature = "std")]
mod host_letters;
#[cfg(feature = "std")]
pub mod http_answer;
#[cfg(feature = "std")]
pub mod http_body;
#[cfg(feature = "std")]
mod http_call;
pub mod hybrid;
#[cfg(feature = "std")]
pub mod identity;
#[cfg(feature = "std")]
pub mod identity_file;
#[cfg(feature = "identity-store")]
pub mod identity_store;
#[cfg(feature = "std")]
pub mod integration_proof;
pub mod issuance;
pub mod jcs;
pub mod job;
mod job_approval;
#[cfg(feature = "std")]
mod job_count;
pub mod job_counter;
pub mod job_guard;
#[cfg(feature = "std")]
mod job_pass_agent;
pub mod job_pass_issue;
#[cfg(feature = "std")]
mod job_pause;
#[cfg(feature = "std")]
mod job_report;
#[cfg(feature = "revoked-file")]
mod job_store;
#[cfg(feature = "std")]
mod job_suggest;
#[cfg(feature = "std")]
mod job_text;
#[cfg(feature = "std")]
pub mod justification;
#[cfg(feature = "std")]
pub mod kernel_rules;
#[cfg(feature = "std")]
pub mod key_scan;
pub mod keys;
#[cfg(feature = "std")]
#[cfg(feature = "revoked-file")]
mod limit_file;
#[cfg(feature = "std")]
mod limit_record;
#[cfg(feature = "std")]
pub mod limits;
#[cfg(feature = "std")]
mod line_diff;
pub mod lineage;
pub mod live_pass;
#[cfg(feature = "std")]
mod live_pass_build;
#[cfg(feature = "revoked-file")]
mod lock_owner;
#[cfg(feature = "std")]
mod locked_box;
#[cfg(feature = "std")]
pub mod log_order;
#[cfg(feature = "std")]
pub mod manifest_store;
#[cfg(feature = "std")]
pub mod mcp_listing;
#[cfg(feature = "std")]
pub mod media_identity;
#[cfg(feature = "std")]
pub mod media_pixels;
#[cfg(feature = "std")]
pub mod media_record;
#[cfg(feature = "std")]
pub mod media_rules;
#[cfg(feature = "std")]
pub mod merkle;
pub mod mldsa_check;
pub mod multikey;
pub mod nesting;
#[cfg(feature = "identity-store")]
mod os_vault;
#[cfg(feature = "std")]
pub mod other_calls;
#[cfg(feature = "std")]
pub mod outcomes;
#[cfg(feature = "std")]
pub mod oversight;
#[cfg(feature = "std")]
pub mod pace;
#[cfg(feature = "std")]
pub mod payee;
#[cfg(feature = "std")]
mod payee_letters;
#[cfg(feature = "std")]
mod peer_cert;
#[cfg(feature = "std")]
pub mod policy;
#[cfg(feature = "std")]
mod policy_text;
pub mod pq;
#[cfg(feature = "std")]
pub mod prereg;
pub mod proof_json;
#[cfg(feature = "std")]
pub mod provenance;
#[cfg(feature = "std")]
mod py_json_line;
mod py_printable;
#[cfg(feature = "std")]
mod python_word;
mod random;
pub mod reasoning;
pub mod reasoning_json;
// The small build has no accountability rules, which use the rest.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub mod record_proof;
#[cfg(feature = "std")]
pub mod recovery;
#[cfg(feature = "std")]
pub mod recovery_json;
#[cfg(feature = "std")]
pub mod recursion;
#[cfg(feature = "std")]
pub mod redline;
#[cfg(feature = "std")]
pub mod reputation;
#[cfg(feature = "std")]
pub mod reputation_records;
#[cfg(feature = "std")]
pub mod restraint;
#[cfg(feature = "revoked-file")]
pub mod revoked_file;
pub mod revoked_list;
#[cfg(feature = "std")]
pub mod revoking;
#[cfg(feature = "std")]
pub mod robot_tools;
pub mod robotics;
pub mod robotics_call;
pub mod robotics_domain;
pub mod robotics_dtn;
pub mod robotics_json;
pub mod robotics_prepare;
pub mod robotics_segment;
pub mod robotics_verify;
pub mod root_of_trust;
#[cfg(feature = "std")]
pub mod route;
pub mod session_proof;
// The microcontroller build uses only the helpers its job rules need.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
mod rule_request;
#[cfg(feature = "std")]
pub mod rule_text;
#[cfg(feature = "std")]
pub mod rules;
#[cfg(feature = "sdk")]
pub mod sdk;
#[cfg(feature = "std")]
pub mod sign_request;
#[cfg(feature = "std")]
mod signed_record;
#[cfg(feature = "std")]
pub mod signed_tool;
pub mod slh;
#[cfg(feature = "std")]
pub mod sonic;
#[cfg(feature = "std")]
pub mod span;
#[cfg(feature = "std")]
pub mod spiffe_binding;
#[cfg(feature = "std")]
pub mod standing;
pub mod status_list;
// Only plain arithmetic, so the no_std build has it too. Some of it is used
// by std-only modules alone.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
mod steady_math;
#[cfg(feature = "std")]
pub mod task_call;
#[cfg(feature = "std")]
pub mod task_policy;
#[cfg(feature = "std")]
mod text_form;
#[cfg(feature = "std")]
mod text_form_data;
#[cfg(feature = "std")]
pub mod threshold;
#[cfg(feature = "std")]
pub mod threshold_json;
pub mod time;
pub mod time_json;
#[cfg(feature = "std")]
pub mod tool_listing;
#[cfg(feature = "std")]
pub mod tool_rules;
#[cfg(feature = "trail-file")]
pub mod trail_file;
#[cfg(feature = "std")]
pub mod transparency;
#[cfg(feature = "std")]
pub mod transport_rules;
#[cfg(feature = "std")]
pub mod trifecta;
#[cfg(feature = "std")]
pub mod trust_levels;
#[cfg(feature = "std")]
mod value_match;
pub mod verification_method;
#[cfg(feature = "std")]
pub mod verify_steps;
#[cfg(feature = "std")]
mod web_address;
/// Who may read or change a file on Windows: a key file (the owner-only
/// identity file), the limit file with its folders, and a job counter's
/// folder with the folders above it. Judging a list is
/// plain reading of its bytes, so it is built and tested on every system;
/// only Windows calls it, and each use needs only part of it.
#[cfg(any(feature = "identity-store", feature = "revoked-file", feature = "std"))]
#[cfg_attr(
    not(all(windows, feature = "identity-store", feature = "revoked-file")),
    allow(dead_code, unused_imports)
)]
mod windows_acl;
pub mod zdeflate;

pub use error::{CoreError, Result};

/// The serde_json this core is built with. Callers build the `Value`s they
/// pass in with it, so a `no_std` build gets the same serde_json features.
pub use serde_json;

/// The Rust examples in README.md run as doctests.
#[cfg(all(doctest, feature = "sdk"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
