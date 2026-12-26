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
pub mod attenuation;
#[cfg(feature = "std")]
pub mod audit_trail;
pub mod authority_state;
#[cfg(feature = "std")]
pub mod call_text;
#[cfg(feature = "std")]
pub mod capability;
pub mod credentials;
pub mod data_integrity;
pub mod decision;
pub mod delegation;
#[cfg(feature = "std")]
pub mod deliberation;
pub mod did_document;
#[cfg(feature = "std")]
pub mod did_registry;
pub mod did_web;
pub mod did_webvh;
pub mod error;
#[cfg(feature = "std")]
pub mod fetch_rules;
pub mod fleet;
#[cfg(feature = "std")]
pub mod flight_recorder;
mod float;
pub mod grant_chain;
#[cfg(feature = "std")]
pub mod guard;
pub mod help;
mod help_data;
#[cfg(feature = "std")]
pub mod history;
#[cfg(feature = "std")]
mod host_letters;
#[cfg(feature = "std")]
pub mod http_answer;
pub mod hybrid;
#[cfg(feature = "std")]
pub mod identity;
#[cfg(feature = "std")]
pub mod identity_file;
pub mod issuance;
pub mod jcs;
#[cfg(feature = "std")]
pub mod justification;
pub mod keys;
pub mod lineage;
#[cfg(feature = "std")]
mod locked_box;
#[cfg(feature = "std")]
pub mod mcp_listing;
#[cfg(feature = "std")]
pub mod merkle;
pub mod mldsa_check;
pub mod multikey;
pub mod nesting;
#[cfg(feature = "std")]
pub mod other_calls;
#[cfg(feature = "std")]
pub mod outcomes;
#[cfg(feature = "std")]
pub mod policy;
#[cfg(feature = "std")]
mod policy_text;
pub mod pq;
pub mod proof_json;
#[cfg(feature = "std")]
mod py_json_line;
mod py_printable;
mod random;
pub mod reasoning;
pub mod reasoning_json;
#[cfg(feature = "std")]
pub mod recovery;
#[cfg(feature = "std")]
pub mod recovery_json;
pub mod revoked_list;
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
mod rule_request;
#[cfg(feature = "std")]
pub mod rules;
#[cfg(feature = "sdk")]
pub mod sdk;
pub mod session_voucher;
#[cfg(feature = "std")]
pub mod sign_request;
pub mod slh;
#[cfg(feature = "std")]
pub mod span;
pub mod status_list;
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
#[cfg(feature = "trail-file")]
pub mod trail_file;
#[cfg(feature = "std")]
pub mod transparency;
pub mod verification_method;
#[cfg(feature = "std")]
pub mod verify_steps;
#[cfg(feature = "std")]
mod web_address;
pub mod zdeflate;

pub use error::{CoreError, Result};

/// The serde_json this core is built with. Callers build the `Value`s they
/// pass in with it, so a `no_std` build gets the same serde_json features.
pub use serde_json;
