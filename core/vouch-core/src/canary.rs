//! The canary: a secret made for each heartbeat, promised in one and shown
//! in the next.

use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::Result;
use crate::rule_request::not_built;

/// A canary's commitment, and whether a shown secret fits it. A secret that
/// is still secret never comes through here.
pub(crate) fn canary_json(_request: &Value) -> Result<Value> {
    not_built("canary")
}

/// A new secret: 32 random bytes, written as text. The text is wiped when it is
/// dropped.
pub fn new_secret() -> Result<Zeroizing<String>> {
    not_built("canary")
}

/// The commitment to a secret, for the heartbeat before the one that shows it.
pub fn commitment(_secret: &str) -> Result<String> {
    not_built("canary")
}
