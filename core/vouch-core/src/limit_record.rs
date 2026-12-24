//! The record a limit keeps in the caller's store, and the three answers of
//! a rule that keeps one: `read`, `swap` and `done`.
//!
//! A record that cannot be read is a refusal, never "nothing spent".

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];
