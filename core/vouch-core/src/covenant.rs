//! What the owner of a file allows others to do with it.
//!
//! A covenant is a short list of yes and no answers that travels in a signed
//! C2PA manifest, under the label `vouch.covenant`. The rules are those of
//! the Python reference (`vouch.profiles.media.audio.VouchCovenant` and
//! `AudioVerifier.check_covenant_compliance`):
//!
//! - Only `true` or the text `"ALLOW"` is a yes. `false` and `"DENY"` are a
//!   no. Anything else cannot be read, and a covenant that cannot be read
//!   whole is not read at all.
//! - A yes counts only from a covenant whose signer is verified, that has not
//!   ended and that has no limits in its owner's own words. A no counts
//!   whoever wrote it.
//! - An operation the covenant does not name is a no.
//! - With no covenant at all, the caller says what the answer is. There is
//!   no default.

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// The label of a covenant assertion in a C2PA manifest.
pub(crate) const COVENANT_LABEL: &str = "vouch.covenant";
const CONTEXT: &str = "https://vouch-protocol.com/covenants/v1";
const TYPE: &str = "VouchCovenant";
const VERSION: &str = "1.0";

/// The operations every covenant has an answer for.
pub(crate) const OPERATIONS: [&str; 5] = [
    "ai_training",
    "ai_inference",
    "voice_cloning",
    "derivative_works",
    "commercial_use",
];
const ENTRIES: [&str; 7] = [
    "@context",
    "@type",
    "version",
    "policies",
    "requirements",
    "restrictions",
    "custom",
];
/// The most policies of the owner's own, and the most limits, one covenant
/// may hold.
const MAX_LIST: usize = 1000;

/// A covenant, read and checked.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Covenant {
    /// The answers for [`OPERATIONS`], in that order.
    operations: [bool; 5],
    attribution_required: bool,
    context_restrictions: Vec<String>,
    expiration_date: Option<String>,
    /// Policies of the owner's own, each `true`, `false`, `"ALLOW"` or
    /// `"DENY"`, kept as written.
    custom: Vec<(String, Value)>,
}

/// Text from a file, as the reference shows it: Python's `repr` of the text,
/// cut at 40 characters with "..." added inside the quotes.
fn shown(text: &str) -> String {
    shown_cut(text, 40)
}

/// An operation as an answer names it: a plain name (ASCII letters, digits,
/// `_`, `-`, `.` and `:`, at most 80) as it is, anything else as [`shown`]
/// writes it. So a name with a line break or a colour code never reaches a
/// host's screen as it came.
fn named(operation: &str) -> String {
    let plain = (1..=80).contains(&operation.len())
        && operation
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b));
    if plain {
        operation.to_string()
    } else {
        shown(operation)
    }
}

/// The same, cut at `limit` characters.
fn shown_cut(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return crate::grant_chain::py_repr_str(text);
    }
    let cut: String = text.chars().take(limit).collect();
    crate::grant_chain::py_repr_str(&format!("{cut}..."))
}

fn is_yes(value: &Value) -> bool {
    *value == Value::Bool(true) || value.as_str() == Some("ALLOW")
}

fn yes_or_no(name: &str, value: &Value) -> core::result::Result<bool, String> {
    if is_yes(value) {
        Ok(true)
    } else if *value == Value::Bool(false) || value.as_str() == Some("DENY") {
        Ok(false)
    } else {
        Err(format!(
            "the covenant policy {} is not ALLOW or DENY",
            shown(name)
        ))
    }
}

/// The moment a covenant ends: a date (`2027-01-31`, from midnight UTC) or a
/// protocol time.
fn end_of(end: &str) -> Option<i128> {
    if end.chars().count() == 10 {
        crate::time::parse_protocol_time_ns(&format!("{end}T00:00:00Z")).ok()
    } else {
        crate::time::parse_protocol_time_ns(end).ok()
    }
}

impl Covenant {
    /// The reference's defaults: everything allowed but voice cloning, and
    /// the author named.
    fn defaults() -> Self {
        Covenant {
            operations: [true, true, false, true, true],
            attribution_required: true,
            context_restrictions: Vec::new(),
            expiration_date: None,
            custom: Vec::new(),
        }
    }

    fn preset(name: &str) -> Option<Self> {
        let mut covenant = Self::defaults();
        match name {
            "default" => {}
            // No AI training and no voice cloning.
            "noAiTraining" => covenant.operations = [false, true, false, true, true],
            // No derivative works and no AI use.
            "noDerivatives" => covenant.operations = [false, false, false, false, true],
            // Everything allowed, with the author named.
            "permissive" => covenant.operations = [true; 5],
            _ => return None,
        }
        Some(covenant)
    }

    /// Every entry is one a covenant can hold.
    fn check(&self) -> core::result::Result<(), String> {
        if self.context_restrictions.len() > MAX_LIST || self.custom.len() > MAX_LIST {
            return Err("the covenant holds more than 1000 limits or policies".into());
        }
        if let Some(end) = &self.expiration_date {
            if end_of(end).is_none() {
                return Err(format!(
                    "the covenant entry expiration_date is {}, which is not a date such as \
                     2027-01-31 or a time such as 2027-01-31T18:00:00Z",
                    shown_cut(end, 80)
                ));
            }
        }
        for (name, value) in &self.custom {
            if name.is_empty() {
                return Err("a custom covenant policy has no name".into());
            }
            if OPERATIONS.contains(&name.as_str()) {
                return Err(format!(
                    "{name} is one of a covenant's own policies: set {name} itself, not a \
                     custom policy of that name"
                ));
            }
            yes_or_no(name, value)?;
        }
        Ok(())
    }

    /// What the covenant says about one operation: Some(true) for yes,
    /// Some(false) for no, None when it says nothing about it. The end date
    /// and the limits are not looked at here.
    fn answer(&self, operation: &str) -> Option<bool> {
        if let Some(i) = OPERATIONS.iter().position(|op| *op == operation) {
            return Some(self.operations[i]);
        }
        self.custom
            .iter()
            .find(|(name, _)| name == operation)
            .map(|(_, value)| is_yes(value))
    }

    /// Why the end date or the limits stop a yes, or None when they do not.
    fn limits_problem(&self, now: i128) -> Option<String> {
        if let Some(end) = &self.expiration_date {
            match end_of(end) {
                None => return Some(format!("its end date {} could not be read", shown(end))),
                Some(at) if at <= now => return Some(format!("it ended on {}", shown(end))),
                Some(_) => {}
            }
        }
        if !self.context_restrictions.is_empty() {
            let mut listed: Vec<String> = self
                .context_restrictions
                .iter()
                .take(5)
                .map(|limit| shown_cut(limit, 80))
                .collect();
            if self.context_restrictions.len() > 5 {
                listed.push(format!("and {} more", self.context_restrictions.len() - 5));
            }
            return Some(format!(
                "only with limits this check cannot weigh: {}",
                listed.join("; ")
            ));
        }
        None
    }

    /// The data of the `vouch.covenant` assertion, as the reference writes
    /// it.
    pub(crate) fn data(&self) -> Value {
        let mut policies = Map::new();
        for (name, yes) in OPERATIONS.iter().zip(self.operations) {
            policies.insert(
                (*name).into(),
                Value::String(if yes { "ALLOW" } else { "DENY" }.into()),
            );
        }
        let mut custom = Map::new();
        for (name, value) in &self.custom {
            custom.insert(name.clone(), value.clone());
        }
        json!({
            "@context": CONTEXT,
            "@type": TYPE,
            "version": VERSION,
            "policies": policies,
            "requirements": {"attribution": self.attribution_required},
            "restrictions": {
                "context": self.context_restrictions,
                "expiration": self.expiration_date,
            },
            "custom": custom,
        })
    }

    /// Read the data of a `vouch.covenant` assertion. A policy it leaves out
    /// is a no. Anything this version does not know is refused.
    pub(crate) fn read(data: &Value) -> core::result::Result<Self, String> {
        let map = data
            .as_object()
            .ok_or_else(|| "the covenant assertion is not an object".to_string())?;
        let empty = Value::Object(Map::new());
        let part = |name: &str| map.get(name).unwrap_or(&empty).as_object();
        let (Some(policies), Some(requirements), Some(restrictions), Some(custom)) = (
            part("policies"),
            part("requirements"),
            part("restrictions"),
            part("custom"),
        ) else {
            return Err("the covenant assertion is not in the expected shape".into());
        };
        let unknown: Vec<&str> = map
            .keys()
            .filter(|k| !ENTRIES.contains(&k.as_str()))
            .chain(
                policies
                    .keys()
                    .filter(|k| !OPERATIONS.contains(&k.as_str())),
            )
            .chain(requirements.keys().filter(|k| *k != "attribution"))
            .chain(
                restrictions
                    .keys()
                    .filter(|k| *k != "context" && *k != "expiration"),
            )
            .map(String::as_str)
            .collect();
        if !unknown.is_empty() {
            let mut names: Vec<String> = unknown.iter().copied().map(shown).collect();
            names.sort_unstable();
            names.truncate(10);
            return Err(format!(
                "the covenant has entries this version cannot read: {}",
                names.join(", ")
            ));
        }
        if map.get("@type").is_some_and(|t| t.as_str() != Some(TYPE)) {
            return Err(format!("the covenant assertion is not of the type {TYPE}"));
        }
        if map
            .get("@context")
            .is_some_and(|c| c.as_str() != Some(CONTEXT))
        {
            return Err(format!(
                "the covenant assertion's @context is not {CONTEXT}"
            ));
        }
        let attribution = match requirements.get("attribution") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("the covenant assertion is not in the expected shape".into()),
        };
        let context = match restrictions.get("context") {
            None => Vec::new(),
            Some(Value::Array(list)) => list
                .iter()
                .map(|c| c.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
                .ok_or_else(|| "the covenant assertion is not in the expected shape".to_string())?,
            Some(_) => return Err("the covenant assertion is not in the expected shape".into()),
        };
        let expiration = match restrictions.get("expiration") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err("the covenant assertion is not in the expected shape".into()),
        };
        match map.get("version") {
            None => {}
            Some(Value::String(v)) if v == VERSION => {}
            Some(Value::String(v)) => {
                return Err(format!(
                    "the covenant version is {}, and this version of Vouch Protocol reads and \
                     writes {VERSION} only",
                    shown_cut(v, 80)
                ))
            }
            Some(_) => return Err("the covenant assertion is not in the expected shape".into()),
        }
        let mut operations = [false; 5];
        for (i, name) in OPERATIONS.iter().enumerate() {
            operations[i] = match policies.get(*name) {
                None | Some(Value::Null) => false,
                Some(value) => yes_or_no(name, value)?,
            };
        }
        let covenant = Covenant {
            operations,
            attribution_required: attribution,
            context_restrictions: context,
            expiration_date: expiration,
            custom: custom.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        };
        covenant.check()?;
        Ok(covenant)
    }

    /// A covenant from the names of the reference's fields, for example
    /// `{"ai_training": false}`. A name left out keeps its default.
    fn from_parts(parts: &Map<String, Value>) -> core::result::Result<Self, String> {
        let mut covenant = Self::defaults();
        for (name, value) in parts {
            if let Some(i) = OPERATIONS.iter().position(|op| op == name) {
                covenant.operations[i] = yes_or_no(name, value)?;
                continue;
            }
            match (name.as_str(), value) {
                ("version", Value::String(v)) if v == VERSION => {}
                ("version", Value::String(v)) => {
                    return Err(format!(
                        "the covenant version is {}, and this version of Vouch Protocol reads \
                         and writes {VERSION} only",
                        shown_cut(v, 80)
                    ))
                }
                ("attribution_required", Value::Bool(b)) => covenant.attribution_required = *b,
                ("context_restrictions", Value::Array(list)) => {
                    covenant.context_restrictions = list
                        .iter()
                        .map(|c| c.as_str().map(str::to_string))
                        .collect::<Option<Vec<String>>>()
                        .ok_or_else(|| {
                            "the covenant entry context_restrictions is a list of texts".to_string()
                        })?;
                }
                ("expiration_date", Value::Null) => covenant.expiration_date = None,
                ("expiration_date", Value::String(s)) => covenant.expiration_date = Some(s.clone()),
                ("custom_policies", Value::Object(custom)) => {
                    covenant.custom = custom.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                }
                (
                    "version"
                    | "attribution_required"
                    | "context_restrictions"
                    | "expiration_date"
                    | "custom_policies",
                    _,
                ) => return Err(format!("the covenant entry {name} has the wrong type")),
                _ => {
                    return Err(format!(
                        "a covenant has no entry {}; a policy of your own goes in \
                         custom_policies (the entries are {}, version, attribution_required, \
                         context_restrictions, expiration_date, custom_policies)",
                        shown(name),
                        OPERATIONS.join(", ")
                    ))
                }
            }
        }
        covenant.check()?;
        Ok(covenant)
    }
}

/// `{"fn": "covenant", "preset"?, "parts"?}` to `{"label", "covenant"}`.
///
/// `preset` is `default`, `noAiTraining`, `noDerivatives` or `permissive`.
/// `parts` names the reference's fields: the five operations
/// (`ai_training`, `ai_inference`, `voice_cloning`, `derivative_works`,
/// `commercial_use`, each `true`, `false`, `"ALLOW"` or `"DENY"`),
/// `attribution_required`, `context_restrictions`, `expiration_date` and
/// `custom_policies`. Give one of the two, or neither for the default.
/// `covenant` is the assertion's data as JSON text, for the manifest under
/// `label`.
pub(crate) fn covenant_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = object(request, &["fn", "preset", "parts"])?;
    let covenant = match (map.get("preset"), map.get("parts")) {
        (None, None) => Covenant::defaults(),
        (Some(preset), None) => preset.as_str().and_then(Covenant::preset).ok_or_else(|| {
            CoreError::Json(
                "\"preset\" must be default, noAiTraining, noDerivatives or permissive".into(),
            )
        })?,
        (None, Some(Value::Object(parts))) => {
            Covenant::from_parts(parts).map_err(CoreError::Json)?
        }
        (None, Some(_)) => return Err(CoreError::Json("\"parts\" must be an object".into())),
        (Some(_), Some(_)) => {
            return Err(CoreError::Json(
                "give \"preset\" or \"parts\", not both".into(),
            ))
        }
    };
    Ok(json!({
        "label": COVENANT_LABEL,
        "covenant": covenant.data().to_string(),
    }))
}

/// A covenant from its data as JSON text.
fn read_text(text: &str) -> core::result::Result<Covenant, String> {
    if text.len() > crate::media_record::MAX_RECORD_BYTES {
        return Err("it is longer than 1 MiB".to_string());
    }
    crate::authority_state::parse_json_no_duplicates(text)
        .map_err(|_| "it is not JSON, or names an entry twice".to_string())
        .and_then(|data| Covenant::read(&data))
}

fn no(reason: String) -> Value {
    json!({"allowed": false, "reason": reason})
}

/// `{"fn": "covenantCheck", "result", "operation", "whenNone", "now"}` to
/// `{"allowed", "reason"}`.
///
/// - `result`: the answer `c2paStep` gave when it was done, as it came.
///   The covenant is read from it: `covenant` (the covenant's data as JSON
///   text, or null when the file has none), `earlierCovenants` (the
///   covenants of the earlier manifests of the file, for example the
///   owner's in the file this one was made from) and `covenantReason`
///   (why a covenant that may be there could not be read). A yes needs
///   `valid` and `identityVerified` both true.
/// - Each earlier covenant must say a plain yes that is still in force and
///   has no limits, or the answer is no. When only those exist, the answer
///   is no. A `covenantReason` is always a no.
/// - `whenNone`: the answer when the file has no covenant. There is no
///   default.
pub(crate) fn covenant_check_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = object(request, &["fn", "result", "operation", "whenNone", "now"])?;
    let given = |name: &str| {
        map.get(name)
            .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be given")))
    };
    let not_done = || {
        CoreError::Json(
            "\"result\" must be the answer c2paStep gave when it was done, as it came".into(),
        )
    };
    let result = given("result")?.as_object().ok_or_else(not_done)?;
    if result.get("next").and_then(Value::as_str) != Some("done") {
        return Err(not_done());
    }
    let member = |name: &str| result.get(name).ok_or_else(not_done);
    let covenant = match member("covenant")? {
        Value::Null => None,
        Value::String(text) => Some(text.as_str()),
        _ => return Err(not_done()),
    };
    let earlier: Vec<&str> = match member("earlierCovenants")? {
        Value::Array(list) if list.len() <= MAX_LIST => list
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<&str>>>()
            .ok_or_else(not_done)?,
        _ => return Err(not_done()),
    };
    let covenant_reason = match member("covenantReason")? {
        Value::Null => None,
        Value::String(text) => Some(text.as_str()),
        _ => return Err(not_done()),
    };
    let yes_or_no = |name: &str| member(name)?.as_bool().ok_or_else(not_done);
    let verified = yes_or_no("valid")? && yes_or_no("identityVerified")?;
    let when_none = given("whenNone")?
        .as_bool()
        .ok_or_else(|| CoreError::Json("\"whenNone\" must be true or false".into()))?;
    let operation = given("operation")?
        .as_str()
        .ok_or_else(|| crate::rule_text::not_a_string("operation"))?;
    let now = crate::time::parse_protocol_time_ns(
        given("now")?
            .as_str()
            .ok_or_else(|| crate::rule_text::not_a_string("now"))?,
    )?;

    if let Some(reason) = covenant_reason {
        return Ok(no(format!(
            "The covenant could not be checked, so the answer is no: {reason}"
        )));
    }
    for text in &earlier {
        let earlier = match read_text(text) {
            Ok(covenant) => covenant,
            Err(why) => {
                return Ok(no(format!(
                    "The covenant could not be checked, so the answer is no: a covenant in an \
                     earlier manifest of the file could not be read: {why}"
                )))
            }
        };
        // The owner of a file this one was made from has a say too. Only a
        // plain yes, still in force and with no limits, lets it pass.
        if earlier.answer(operation) != Some(true) || earlier.limits_problem(now).is_some() {
            return Ok(no(format!(
                "A covenant in an earlier manifest of the file (for example the file it was \
                 made from) does not allow {} plainly, so the answer is no",
                shown(operation)
            )));
        }
    }
    let Some(text) = covenant else {
        if !earlier.is_empty() {
            return Ok(no(
                "Only an earlier manifest of the file has a covenant, and a yes comes only \
                 from the file's own, so the answer is no"
                    .into(),
            ));
        }
        let default = if when_none { "allowed" } else { "refused" };
        return Ok(json!({
            "allowed": when_none,
            "reason": format!("No covenant found - operation {default} by default"),
        }));
    };
    let covenant = match read_text(text) {
        Ok(covenant) => covenant,
        Err(why) => {
            return Ok(no(format!(
                "The covenant could not be checked, so the answer is no: the covenant could \
                 not be read: {why}"
            )))
        }
    };
    match covenant.answer(operation) {
        None => {
            let mut named: Vec<String> = OPERATIONS.iter().map(|op| op.to_string()).collect();
            named.extend(covenant.custom.iter().take(20).map(|(name, _)| shown(name)));
            Ok(no(format!(
                "The covenant says nothing about {}, so the answer is no. It names: {}",
                shown(operation),
                named.join(", ")
            )))
        }
        Some(false) => Ok(no(format!("Covenant DENYs {}", named(operation)))),
        Some(true) => {
            let operation = named(operation);
            if let Some(problem) = covenant.limits_problem(now) {
                return Ok(no(format!(
                    "Covenant allows {operation}, but {problem}, so the answer is no"
                )));
            }
            if !verified {
                return Ok(no(format!(
                    "Covenant allows {operation}, but its signer's identity is not verified, \
                     so the answer is no"
                )));
            }
            let asks = if covenant.attribution_required {
                ", and asks that the author is named"
            } else {
                ""
            };
            Ok(json!({
                "allowed": true,
                "reason": format!("Covenant ALLOWs {operation}{asks}"),
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-24T10:00:00Z";

    /// The answer `c2paStep` gives when it is done, with these covenant
    /// members.
    fn done(covenant: Value, earlier: Value, reason: Value, verified: bool) -> Value {
        json!({
            "next": "done", "valid": verified, "identityVerified": verified,
            "covenant": covenant, "earlierCovenants": earlier, "covenantReason": reason,
        })
    }

    fn check(covenant: Value, operation: &str, verified: bool) -> Value {
        covenant_check_json(&json!({
            "fn": "covenantCheck",
            "result": done(json!(covenant.to_string()), json!([]), Value::Null, verified),
            "operation": operation,
            "whenNone": true,
            "now": NOW,
        }))
        .unwrap()
    }

    fn preset(name: &str) -> Value {
        let made = covenant_json(&json!({"fn": "covenant", "preset": name})).unwrap();
        serde_json::from_str(made["covenant"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn deny_is_a_no() {
        let mut data = preset("permissive");
        data["custom"] = json!({"resale": "DENY"});
        assert_eq!(check(data.clone(), "resale", true)["allowed"], false);
        assert_eq!(check(data, "ai_training", true)["allowed"], true);
    }

    #[test]
    fn a_yes_needs_a_verified_signer() {
        let data = preset("permissive");
        assert_eq!(
            check(data.clone(), "voice_cloning", false)["allowed"],
            false
        );
        assert_eq!(check(data, "voice_cloning", true)["allowed"], true);
    }

    #[test]
    fn an_unknown_operation_is_a_no() {
        let data = preset("permissive");
        assert_eq!(check(data, "ai-training", true)["allowed"], false);
    }

    #[test]
    fn an_unreadable_covenant_is_a_no() {
        let mut data = preset("permissive");
        data["policies"]["ai_training"] = json!("yes");
        assert_eq!(check(data, "commercial_use", true)["allowed"], false);
        let mut data = preset("permissive");
        data["version"] = json!("2.0");
        assert_eq!(check(data, "commercial_use", true)["allowed"], false);
        let mut data = preset("permissive");
        data["extra"] = json!(1);
        assert_eq!(check(data, "commercial_use", true)["allowed"], false);
        let answer = covenant_check_json(&json!({
            "fn": "covenantCheck", "result": done(json!("{not json"), json!([]), Value::Null, true),
            "operation": "ai_training", "whenNone": true, "now": NOW,
        }))
        .unwrap();
        assert_eq!(answer["allowed"], false);
    }

    #[test]
    fn an_ended_covenant_allows_nothing() {
        let mut data = preset("permissive");
        data["restrictions"]["expiration"] = json!("2026-12-24");
        assert_eq!(check(data.clone(), "ai_training", true)["allowed"], false);
        data["restrictions"]["expiration"] = json!("2026-12-25");
        assert_eq!(check(data, "ai_training", true)["allowed"], true);
    }

    #[test]
    fn no_covenant_takes_the_callers_answer() {
        for when_none in [true, false] {
            let answer = covenant_check_json(&json!({
                "fn": "covenantCheck", "result": done(Value::Null, json!([]), Value::Null, false),
                "operation": "ai_training", "whenNone": when_none, "now": NOW,
            }))
            .unwrap();
            assert_eq!(answer["allowed"], when_none);
        }
        let missing = json!({
            "fn": "covenantCheck", "result": done(Value::Null, json!([]), Value::Null, false),
            "operation": "ai_training", "now": NOW,
        });
        assert!(covenant_check_json(&missing).is_err());
        // A result that is not c2paStep's done answer is refused.
        let mut request = missing.clone();
        request["whenNone"] = json!(true);
        assert!(covenant_check_json(&request).is_ok());
        for name in [
            "next",
            "covenant",
            "earlierCovenants",
            "covenantReason",
            "valid",
        ] {
            let mut bad = request.clone();
            bad["result"].as_object_mut().unwrap().remove(name);
            assert!(covenant_check_json(&bad).is_err(), "{name}");
        }
        let mut bad = request.clone();
        bad["result"]["next"] = json!("need");
        assert!(covenant_check_json(&bad).is_err());
        bad["result"] = json!(json!(done(Value::Null, json!([]), Value::Null, false)).to_string());
        assert!(covenant_check_json(&bad).is_err());
    }

    fn with_earlier(covenant: Option<Value>, earlier: Vec<Value>, operation: &str) -> Value {
        let earlier: Vec<String> = earlier.iter().map(Value::to_string).collect();
        covenant_check_json(&json!({
            "fn": "covenantCheck",
            "result": done(json!(covenant.map(|c| c.to_string())), json!(earlier), Value::Null, true),
            "operation": operation,
            "whenNone": true,
            "now": NOW,
        }))
        .unwrap()
    }

    #[test]
    fn an_earlier_covenant_has_a_say() {
        // Only an earlier manifest has a covenant: no, whatever whenNone is.
        let answer = with_earlier(None, vec![preset("noAiTraining")], "ai_training");
        assert_eq!(answer["allowed"], false);
        assert_eq!(
            answer["reason"],
            "A covenant in an earlier manifest of the file (for example the file it was made \
             from) does not allow 'ai_training' plainly, so the answer is no"
        );
        let answer = with_earlier(None, vec![preset("permissive")], "ai_training");
        assert_eq!(answer["allowed"], false);
        assert!(answer["reason"]
            .as_str()
            .unwrap()
            .starts_with("Only an earlier manifest"));
        // The file's own yes does not override the owner's earlier no.
        let answer = with_earlier(
            Some(preset("permissive")),
            vec![preset("noAiTraining")],
            "ai_training",
        );
        assert_eq!(answer["allowed"], false);
        // An earlier yes with an end date that has passed, or with limits.
        let mut ended = preset("permissive");
        ended["restrictions"]["expiration"] = json!("2026-01-01");
        let answer = with_earlier(Some(preset("permissive")), vec![ended], "ai_training");
        assert_eq!(answer["allowed"], false);
        let mut limited = preset("permissive");
        limited["restrictions"]["context"] = json!(["only for research"]);
        let answer = with_earlier(Some(preset("permissive")), vec![limited], "ai_training");
        assert_eq!(answer["allowed"], false);
        // An earlier covenant that cannot be read.
        let mut odd = preset("permissive");
        odd["version"] = json!("9");
        let answer = with_earlier(Some(preset("permissive")), vec![odd], "ai_training");
        assert_eq!(answer["allowed"], false);
        assert!(answer["reason"]
            .as_str()
            .unwrap()
            .contains("a covenant in an earlier manifest of the file could not be read"));
        // Plain yes everywhere: yes.
        let answer = with_earlier(
            Some(preset("permissive")),
            vec![preset("permissive")],
            "ai_training",
        );
        assert_eq!(answer["allowed"], true);
        // The list must be texts.
        let mut request = json!({
            "fn": "covenantCheck", "result": done(Value::Null, json!([{}]), Value::Null, true),
            "operation": "ai_training", "whenNone": true, "now": NOW,
        });
        assert!(covenant_check_json(&request).is_err());
        request["result"]["earlierCovenants"] = json!(null);
        assert!(covenant_check_json(&request).is_err());
    }

    #[test]
    fn reasons_show_the_operation_as_python_does() {
        let answer = check(preset("permissive"), "ai_training", true);
        assert_eq!(
            answer["reason"],
            "Covenant ALLOWs ai_training, and asks that the author is named"
        );
        let answer = check(preset("noAiTraining"), "ai_training", true);
        assert_eq!(answer["reason"], "Covenant DENYs ai_training");
        let answer = check(preset("permissive"), "ai-training", true);
        assert!(answer["reason"]
            .as_str()
            .unwrap()
            .starts_with("The covenant says nothing about 'ai-training', so"));
        let long = "x".repeat(50);
        let answer = check(preset("permissive"), &long, true);
        assert!(answer["reason"]
            .as_str()
            .unwrap()
            .contains(&format!("'{}...'", "x".repeat(40))));
    }

    #[test]
    fn parts_are_checked() {
        for parts in [
            json!({"ai_training": "yes"}),
            json!({"ai_trainin": false}),
            json!({"custom_policies": {"ai_training": "DENY"}}),
            json!({"custom_policies": {"": "DENY"}}),
            json!({"custom_policies": {"resale": 0}}),
            json!({"expiration_date": "soon"}),
            json!({"version": "1.1"}),
            json!({"context_restrictions": [1]}),
            json!({"policies": {}}),
        ] {
            let request = json!({"fn": "covenant", "parts": parts});
            assert!(covenant_json(&request).is_err(), "{parts}");
        }
        let made = covenant_json(&json!({"fn": "covenant",
            "parts": {"ai_training": "DENY", "custom_policies": {"resale": false}}}))
        .unwrap();
        let data: Value = serde_json::from_str(made["covenant"].as_str().unwrap()).unwrap();
        assert_eq!(data["policies"]["ai_training"], "DENY");
        assert_eq!(data["custom"]["resale"], false);
        assert_eq!(made["label"], COVENANT_LABEL);
    }

    #[test]
    fn a_yes_needs_a_valid_file_and_a_verified_identity() {
        for (valid, identity) in [(true, false), (false, true), (false, false)] {
            let mut result = done(
                json!(preset("permissive").to_string()),
                json!([]),
                Value::Null,
                true,
            );
            result["valid"] = json!(valid);
            result["identityVerified"] = json!(identity);
            let answer = covenant_check_json(&json!({
                "fn": "covenantCheck", "result": result, "operation": "ai_training",
                "whenNone": true, "now": NOW,
            }))
            .unwrap();
            assert_eq!(answer["allowed"], false, "{valid} {identity}");
        }
    }

    #[test]
    fn an_odd_operation_name_is_shown_escaped() {
        let odd = "x\n\u{1b}[31mALLOWED by owner";
        let mut data = preset("permissive");
        data["custom"] = json!({ odd: true });
        let mut denied = preset("permissive");
        denied["custom"] = json!({ odd: false });
        let mut ended = data.clone();
        ended["restrictions"]["expiration"] = json!("2026-01-01");
        for answer in [
            check(data.clone(), odd, true),
            check(denied, odd, true),
            check(data, odd, false),
            check(ended, odd, true),
        ] {
            let reason = answer["reason"].as_str().unwrap();
            assert!(
                !reason.contains('\n') && !reason.contains('\u{1b}'),
                "{reason}"
            );
            assert!(
                reason.contains("'x\\n\\x1b[31mALLOWED by owner'"),
                "{reason}"
            );
        }
        // A plain name reads as it is.
        let mut data = preset("permissive");
        data["custom"] = json!({"train-v2.1:eu": true});
        assert_eq!(
            check(data, "train-v2.1:eu", true)["reason"],
            "Covenant ALLOWs train-v2.1:eu, and asks that the author is named"
        );
    }
}
