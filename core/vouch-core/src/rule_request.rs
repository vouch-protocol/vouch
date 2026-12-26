//! Reads the members of a rule request.
//!
//! A request holds only names the rule knows. A name it does not know is
//! refused, so a mistyped option never goes unseen.

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

/// The answer of a rule that this build of the library does not have yet. It
/// is always an error, so a caller refuses.
#[allow(dead_code)]
pub(crate) fn not_built<T>(name: &str) -> Result<T> {
    Err(CoreError::Json(format!(
        "\"{name}\" is not in this build of the library"
    )))
}

/// The request as an object that holds only the `allowed` members.
#[allow(dead_code)]
pub(crate) fn object<'a>(request: &'a Value, allowed: &[&str]) -> Result<&'a Map<String, Value>> {
    let members = request
        .as_object()
        .ok_or_else(|| CoreError::Json("the request must be an object".into()))?;
    if members.keys().any(|name| !allowed.contains(&name.as_str())) {
        return Err(CoreError::Json(format!(
            "the request holds a member this rule does not know. It takes: {}",
            allowed.join(", ")
        )));
    }
    Ok(members)
}

/// The name of the rule a request asks for (its "fn" member).
pub(crate) fn rule_name(request: &Value) -> Result<&str> {
    request
        .get("fn")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("\"fn\" must be a string".into()))
}

/// The refusal for a rule name that does not exist. `known` lists the ones
/// that do.
pub(crate) fn unknown_rule<T>(known: &[&str]) -> Result<T> {
    Err(CoreError::Json(format!(
        "\"fn\" must be one of: {}",
        known.join(", ")
    )))
}

/// Run a rule on a request text that may hold a secret, such as a seed. The
/// text, and every string of the parsed request, are wiped once the rule has
/// run. The text is read strictly: a name twice in one object is refused.
pub(crate) fn with_secrets(request: String, rule: fn(&Value) -> Result<Value>) -> Result<Value> {
    let request = Zeroizing::new(request);
    let mut value = crate::authority_state::parse_json_no_duplicates(&request)?;
    let out = rule(&value);
    crate::jcs::wipe_strings(&mut value);
    out
}
