//! Vouch Protocol canonical core.
//!
//! One byte-exact Rust implementation of the protocol primitives (JCS
//! canonicalization, Ed25519 and ML-DSA proofs, did:key/multikey, Data Integrity
//! eddsa-jcs-2022, credentials, delegation, revocation), shared by every language
//! SDK through WASM and UniFFI/C-FFI so that no primitive is re-derived per
//! language. Behavior MUST match the TypeScript reference SDK byte-for-byte and
//! pass the shared interop vectors in `test-vectors/`.

pub mod attenuation;
pub mod authority_state;
pub mod credentials;
pub mod data_integrity;
pub mod decision;
pub mod delegation;
pub mod did_document;
pub mod did_web;
pub mod did_webvh;
pub mod error;
pub mod fleet;
pub mod grant_chain;
pub mod hybrid;
pub mod issuance;
pub mod jcs;
pub mod keys;
pub mod lineage;
pub mod mldsa_check;
pub mod multikey;
pub mod pq;
pub mod proof_json;
mod py_printable;
pub mod reasoning;
pub mod reasoning_json;
pub mod recovery;
pub mod recovery_json;
pub mod robotics;
pub mod robotics_call;
pub mod robotics_domain;
pub mod robotics_dtn;
pub mod robotics_json;
pub mod robotics_prepare;
pub mod robotics_segment;
pub mod robotics_verify;
pub mod root_of_trust;
pub mod session_voucher;
pub mod slh;
pub mod status_list;
pub mod threshold;
pub mod threshold_json;
pub mod time;
pub mod time_json;
pub mod zdeflate;

pub use error::{CoreError, Result};
