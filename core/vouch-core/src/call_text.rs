//! What a call is, in words: the resource made from a template or from all
//! the arguments, and the reading of an MCP `tools/call`.
//!
//! The agent that signs a call and the server that checks it make the same
//! text, so both sides use these rules. A filled template keeps two promises:
//!
//! - What stands before a field stays in charge of it. A value that is a place
//!   of its own, such as `/etc/passwd`, does not count as something under
//!   `reports/`, and neither does one with a `.` or `..` part.
//! - One text stands for one call. The value of a field that another field
//!   follows cannot hold the character between the two, and no value holds
//!   `*`, which a rule reads as a pattern for many names.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::authority_state::parse_json_no_duplicates;
use crate::error::{CoreError, Result};
use crate::grant_chain::py_repr_str;
use crate::jcs;
use crate::py_printable::is_printable;
use crate::rule_request::object;

/// The argument that carries the credential when `_meta` does not. It is never
/// part of the signed resource and never reaches the handler.
const CREDENTIAL_ARG: &str = "credential";
const CREDENTIAL_META_KEY: &str = "com.vouch-protocol/credential";
const LIVE_PASS_META_KEY: &str = "com.vouch-protocol/live-pass";
/// Where an MCP call carries the session proof of a job call (`_meta`).
const SESSION_PROOF_META_KEY: &str = "com.vouch-protocol/session-proof";

/// How a `resourceError` starts when the arguments do not fit the template.
pub(crate) const TEMPLATE_ERROR: &str = "TemplateError";

/// The `resourceError` of a call to a tool that takes a `credential` argument
/// of its own, when the caller's credential came in `_meta`: the argument is
/// taken out, so the tool would run without it.
pub(crate) const OWN_CREDENTIAL: &str = "OwnCredential";

/// What stands for an amount that cannot be compared. It is text, so no reader
/// takes it for a number or for "no amount", and the guard refuses the call.
const NO_NUMBER: &str = "not a number";

// ---------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------

/// A template cut at its `{name}` fields: the texts around the fields (one
/// more than there are fields), and the names.
fn cut(template: &str) -> (Vec<&str>, Vec<&str>) {
    let (mut texts, mut names) = (Vec::new(), Vec::new());
    let (mut start, mut at) = (0, 0);
    while let Some(open) = template[at..].find('{').map(|i| at + i) {
        at = open + 1;
        let rest = &template[at..];
        let long = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let is_name = long > 0 && !rest.as_bytes()[0].is_ascii_digit();
        if is_name && rest[long..].starts_with('}') {
            texts.push(&template[start..open]);
            names.push(&rest[..long]);
            at += long + 1;
            start = at;
        }
    }
    texts.push(&template[start..]);
    (texts, names)
}

/// The names `template` fills, in order: each `{name}` whose name is ASCII
/// letters, digits and `_`, not starting with a digit.
pub(crate) fn field_names(template: &str) -> Vec<&str> {
    cut(template).1
}

/// The template's own text: the pieces around its fields, in order.
pub(crate) fn fixed_texts(template: &str) -> Vec<&str> {
    cut(template).0
}

/// Why a template could not work for any call, or None. The server's owner
/// reads this, never a caller.
pub fn template_problem(template: &str) -> Option<String> {
    let (texts, _) = cut(template);
    let shown = py_repr_str(template);
    if template.is_empty() || texts.iter().any(|t| t.contains(['{', '}'])) {
        return Some(format!(
            "the resource template {shown} may hold text and {{name}} fields only"
        ));
    }
    template.contains("}{").then(|| {
        format!(
            "put a character such as / between the fields of the resource template {shown}, so \
             that one text stands for one call"
        )
    })
}

/// Fill the `{name}` fields of `template` from a call's arguments.
///
/// Errors, saying why, when an argument is missing or null, is a list or an
/// object, names a place of its own after a `/`, has a `.` or `..` part or
/// makes one with the text around it, holds the character that ends its field,
/// or holds `*`.
pub fn fill_template(
    template: &str,
    arguments: &Map<String, Value>,
) -> core::result::Result<String, String> {
    let (texts, names) = cut(template);
    let mut filled = texts[0].to_string();
    for (i, name) in names.iter().enumerate() {
        let value = match arguments.get(*name) {
            None | Some(Value::Null) => {
                return Err(format!(
                    "the template '{template}' names {{{name}}}, which this call does not pass"
                ))
            }
            Some(Value::String(text)) => text.clone(),
            Some(Value::Array(_)) => return Err(no_single_value(name, "a list")),
            Some(Value::Object(_)) => return Err(no_single_value(name, "an object")),
            Some(plain) => jcs::canonicalize_to_string(plain),
        };
        let after = texts[i + 1];
        let last = i + 1 == names.len();
        if let Some(why) = placed_problem(&value, name, template, texts[i], after, last) {
            return Err(why);
        }
        filled.push_str(&value);
        filled.push_str(after);
    }
    // The parts the author wrote are fine; one the values made is not.
    let own = dot_parts(&texts.join("x"));
    if dot_parts(&without_controls(&filled)) > own {
        return Err(format!(
            "these arguments give '{template}' a '.' or '..' part"
        ));
    }
    Ok(filled)
}

fn no_single_value(name: &str, what: &str) -> String {
    format!("{{{name}}} is {what}, and a template takes text, a number, or true or false")
}

/// Why `value` does not stay where the template puts it, or None.
fn placed_problem(
    value: &str,
    name: &str,
    template: &str,
    before: &str,
    after: &str,
    last: bool,
) -> Option<String> {
    if value.contains('*') {
        return Some(format!(
            "{{{name}}} holds '*', which a rule reads as a pattern for many names: a template \
             takes one name"
        ));
    }
    let plain = without_controls(value);
    if dot_parts(&plain) > 0 {
        return Some(format!(
            "{{{name}}} has a '.' or '..' part, so it may lead out of the rest of '{template}': \
             write the path without it"
        ));
    }
    if before.ends_with('/') && is_elsewhere(plain.trim_start_matches(is_space)) {
        return Some(format!(
            "{{{name}}} is a place of its own, so it is not under the rest of '{template}'"
        ));
    }
    if after.starts_with('/') && (value.is_empty() || value.ends_with('/')) {
        return Some(format!("{{{name}}} leaves an empty part in '{template}'"));
    }
    if last {
        return None;
    }
    match after.chars().next() {
        None => Some(format!(
            "nothing stands between {{{name}}} and the next field in '{template}'"
        )),
        Some(c) if value.contains(c) => Some(format!(
            "{{{name}}} holds '{c}', which ends that field in '{template}': put {{{name}}} last \
             in it"
        )),
        Some(_) => None,
    }
}

/// `text` without the characters a URL parser drops, wherever they stand.
fn without_controls(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_control()).collect()
}

/// The white space a schema or a URL parser may trim off a value's ends.
fn is_space(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200b}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// Whether a value names a place of its own, wherever it is put: an absolute
/// path, a drive letter (`C:`) or a web address.
fn is_elsewhere(value: &str) -> bool {
    if value.starts_with(['/', '\\']) {
        return true;
    }
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    let b = scheme.as_bytes();
    if !b.first().is_some_and(u8::is_ascii_alphabetic) {
        return false;
    }
    let known = ["http", "https", "ws", "wss", "ftp", "file"];
    b.len() == 1
        || known.iter().any(|k| scheme.eq_ignore_ascii_case(k))
        || (rest.starts_with("//")
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || b"+.-".contains(c)))
}

/// How many `.` and `..` parts `text` has. One program ends a part at `/`, the
/// next also at `\`, `?`, `#` or `;`, and some read `%2e` and `%2f` first.
fn dot_parts(text: &str) -> usize {
    let mut found = 0;
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        // A part starts at the start of the text, or after a divider.
        let end = (at == 0)
            .then(|| dots_end(rest))
            .flatten()
            .or_else(|| divider(rest).and_then(|n| dots_end(&rest[n..]).map(|e| n + e)));
        match end {
            Some(end) => {
                found += 1;
                at += end;
            }
            None => at += rest.chars().next().map_or(1, char::len_utf8),
        }
    }
    found
}

/// Where one or two dots end that fill a whole part from the start of `text`
/// (spaces around them do not count), or None.
fn dots_end(text: &str) -> Option<usize> {
    let spaces = |s: &str| s.len() - s.trim_start_matches(is_space).len();
    let mut at = spaces(text);
    at += dot(&text[at..])?;
    at += dot(&text[at..]).unwrap_or(0);
    at += spaces(&text[at..]);
    let rest = &text[at..];
    (rest.is_empty() || divider(rest).is_some()).then_some(at)
}

/// The length of the dot `text` starts with: `.`, `%2e`, `%252e` and so on.
fn dot(text: &str) -> Option<usize> {
    if text.starts_with('.') {
        return Some(1);
    }
    escaped(text, &["2e"])
}

/// The length of the divider `text` starts with.
fn divider(text: &str) -> Option<usize> {
    if text.starts_with(['/', '\\', '?', '#', ';']) {
        return Some(1);
    }
    escaped(text, &["2f", "5c"])
}

/// The length of the percent-written character `text` starts with, when it is
/// one of `codes`, however often it was written in percent signs again.
fn escaped(text: &str, codes: &[&str]) -> Option<usize> {
    let b = text.as_bytes();
    if b.first() != Some(&b'%') {
        return None;
    }
    let mut at = 1;
    while b[at..].starts_with(b"25") {
        at += 2;
    }
    let code = b.get(at..at + 2)?;
    codes
        .iter()
        .any(|c| code.eq_ignore_ascii_case(c.as_bytes()))
        .then_some(at + 2)
}

// ---------------------------------------------------------------------------
// What a call must name as its resource
// ---------------------------------------------------------------------------

/// What a call with these arguments must name as its resource, so the sending
/// side signs the same text a guard checks.
///
/// `arguments_json` is the call's arguments as a JSON object. An argument named
/// `credential` is left out. Without a `template` the resource is the canonical
/// (JCS) text of all of them. With one, such as `reports/{path}`, it is the
/// template filled from them.
///
/// Refused, with why: arguments that are no object, name a member twice, or
/// hold a whole number outside the 64-bit range, and arguments that do not fit
/// the template.
pub fn resource_of_call(
    arguments_json: &str,
    template: Option<&str>,
) -> core::result::Result<String, String> {
    let value = crate::authority_state::parse_json_no_duplicates(arguments_json)
        .map_err(|e| format!("the arguments are not a JSON object that reads one way: {e}"))?;
    let Value::Object(mut arguments) = value else {
        return Err("the arguments must be a JSON object".into());
    };
    arguments.shift_remove(CREDENTIAL_ARG);
    let Some(template) = template else {
        let text = args_text(&arguments);
        // A float such as 1e20 is written as a whole number that reads back
        // as another one, so two calls could share one text.
        jcs::check_whole_numbers(&text).map_err(|_| {
            "an argument holds a whole number outside the 64-bit range: write it as text"
                .to_string()
        })?;
        return Ok(text);
    };
    if let Some(problem) = template_problem(template) {
        return Err(problem);
    }
    let filled = fill_template(template, &arguments)?;
    if filled.is_empty() {
        return Err("the template gives no text for these arguments".into());
    }
    Ok(filled)
}

/// `{"fn": "callResource", "arguments": the arguments as JSON text,
/// "resource": "reports/{path}" | null}` to `{"resource": text}`, or
/// `{"problem": why}` when they cannot make one.
pub(crate) fn call_resource_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "arguments", "resource"])?;
    let arguments = members
        .get("arguments")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"arguments\" must be the arguments as JSON text"))?;
    let template = match members.get("resource") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.as_str()),
        Some(_) => return Err(bad("\"resource\" must be text, or null")),
    };
    Ok(match resource_of_call(arguments, template) {
        Ok(resource) => json!({ "resource": resource }),
        Err(why) => json!({ "problem": why }),
    })
}

// ---------------------------------------------------------------------------
// An MCP tools/call
// ---------------------------------------------------------------------------

/// Whether a log line and an audit entry show a resource a template made: at
/// most 128 printable characters (letters of any language count). Every SDK
/// follows this rule (test-vectors/guard-audit, "shown").
pub(crate) fn shown_resource(resource: &str) -> bool {
    resource.chars().count() <= 128 && resource.chars().all(is_printable)
}

/// `{"fn": "toolCall", "params": {...}, "resource": "reports/{path}" | null,
/// "amount": "cost" | null, "inputSchema": the tool's | null}` to
/// `{"credential", "call", "arguments"}`. A host that does not hand the schema
/// over may give `"schemaDefaults": {name: value}` in its place.
///
/// `call` goes back to `step` exactly as it is. It may hold a `resourceError`,
/// or an `amount` that is text: both mean that the call is refused.
/// For a credential under a job card, `call` holds `takes` too, the names of
/// the arguments the schema lists, and `takesAny`, whether the tool takes
/// others or does not say: the job step holds the call to them.
/// `arguments` is what the handler gets: the ones that were checked, with the
/// tool's defaults filled in and without the credential.
///
/// Read the request with a strict JSON reader
/// ([`crate::authority_state::parse_json_no_duplicates`]), as the bindings do:
/// it refuses a whole number that does not fit 64 bits, which a plain reader
/// rounds, so that two calls would share one text.
pub(crate) fn tool_call_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "params",
            "resource",
            "amount",
            "inputSchema",
            "schemaDefaults",
        ],
    )?;
    let given = |name: &str| members.get(name).filter(|v| !v.is_null());
    let text = |name: &str| match given(name) {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.as_str())),
        Some(_) => Err(bad(&format!("\"{name}\" must be text, or null"))),
    };
    let params = given("params")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("\"params\" must be the object of an MCP tools/call"))?;
    for name in ["name", "arguments", "_meta"] {
        if other_spelling(name, params).is_some() {
            return Err(bad(
                "\"params\" holds a member that differs from name, arguments or _meta only in \
                 letter case",
            ));
        }
    }
    let Some(Value::String(name)) = params.get("name") else {
        return Err(bad("params.name must be text"));
    };
    let mut sent = member_object(params, "arguments")?;
    let meta = member_object(params, "_meta")?;
    let argument = sent.shift_remove(CREDENTIAL_ARG);
    let (own, argument) = (
        sent_value(meta.get(CREDENTIAL_META_KEY)),
        sent_value(argument.as_ref()),
    );
    let tool = Tool::read(members)?;
    let mut arguments = tool.defaults.clone();
    let has_defaults = arguments.keys().any(|name| !sent.contains_key(name));
    arguments.extend(sent.clone());

    let mut call = Map::new();
    call.insert("action".into(), json!(name));
    // What the log shows the call acts on: a resource the template made,
    // when it is short plain text. The digest of the arguments follows it.
    let digest = args_digest(&sent);
    let mut shown: Option<String> = None;
    let made = match text("resource")? {
        _ if tool.takes_credential && own.is_some() && argument.is_some() => {
            Err(OWN_CREDENTIAL.to_string())
        }
        None => {
            if has_defaults {
                // Signed for the arguments as they were sent counts too.
                call.insert("resourceAsSent".into(), json!(args_text(&sent)));
            }
            Ok(args_text(&arguments))
        }
        Some(template) => {
            if let Some(problem) = template_problem(template) {
                return Err(bad(&problem));
            }
            let made = tool.resource(template, &arguments, &sent);
            if let Ok(resource) = &made {
                if shown_resource(resource) {
                    shown = Some(resource.clone());
                }
            }
            made.map_err(|why| format!("{TEMPLATE_ERROR}: {why}"))
        }
    };
    match made {
        Ok(resource) => call.insert("resource".into(), json!(resource)),
        Err(why) => {
            call.insert("resource".into(), Value::Null);
            call.insert("resourceError".into(), json!(why))
        }
    };
    call.insert("logResource".into(), json!(shown));
    call.insert("logArgs".into(), json!(digest));
    if let Some(name) = text("amount")? {
        let spends = arguments
            .get(name)
            .filter(|v| v.is_number() && tool.reads(name) && other_spelling(name, &sent).is_none());
        call.insert(
            "amount".into(),
            spends.cloned().unwrap_or_else(|| json!(NO_NUMBER)),
        );
    }
    if let Some(live_pass) = meta.get(LIVE_PASS_META_KEY).filter(|v| !v.is_null()) {
        call.insert("livePass".into(), live_pass.clone());
    }
    if let Some(proof) = meta.get(SESSION_PROOF_META_KEY).filter(|v| !v.is_null()) {
        call.insert("sessionProof".into(), proof.clone());
    }
    // The call answers a question the tool asked.
    let answers = |name: &str| params.get(name).is_some_and(|v| !v.is_null());
    if answers("inputResponses") || answers("requestState") {
        call.insert("laterRound".into(), json!(true));
    }
    let credential = own.or(argument).map(|sent| match sent {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    });
    if names_a_job(credential.as_deref()) {
        let schema = given("inputSchema");
        let listed = schema
            .and_then(|schema| schema.get("properties"))
            .and_then(Value::as_object);
        let names = listed.into_iter().flat_map(|listed| listed.keys());
        let takes: Vec<&String> = names.filter(|n| *n != CREDENTIAL_ARG).collect();
        call.insert("takes".into(), json!(takes));
        call.insert("takesAny".into(), json!(takes_others(schema)));
    }
    Ok(json!({ "credential": credential, "call": call, "arguments": arguments }))
}

/// Whether a tool takes arguments its schema's `properties` do not list: it
/// says so, may say so somewhere else, or has no schema. `{}` as
/// `additionalProperties` takes anything, as true does. Mirrors
/// `what_it_takes` in vouch/guard/_resource.py.
pub(crate) fn takes_others(schema: Option<&Value>) -> bool {
    let Some(schema) = schema.and_then(Value::as_object) else {
        return true;
    };
    let says = |name: &str| {
        !matches!(
            schema.get(name),
            None | Some(Value::Null | Value::Bool(false))
        )
    };
    [
        "additionalProperties",
        "patternProperties",
        "$ref",
        "allOf",
        "anyOf",
        "oneOf",
    ]
    .iter()
    .any(|name| says(name))
}

/// Whether a credential says that it is for a call under a job card. Nothing
/// is checked here: the guard does that.
fn names_a_job(credential: Option<&str>) -> bool {
    let read = credential.and_then(|text| parse_json_no_duplicates(text).ok());
    read.as_ref()
        .and_then(|c| c["credentialSubject"]["intent"]["resource"].as_str())
        .is_some_and(|resource| crate::job::card_id_in(resource).is_some())
}

fn bad(text: &str) -> CoreError {
    CoreError::Json(text.into())
}

/// A member that is an object, and an empty one when it is not there.
fn member_object(members: &Map<String, Value>, name: &str) -> Result<Map<String, Value>> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(object)) => Ok(object.clone()),
        Some(_) => Err(bad(&format!("\"{name}\" must be an object"))),
    }
}

/// A credential that was sent. Null and `""` are none. Anything else is the
/// credential, whatever it is.
fn sent_value(value: Option<&Value>) -> Option<&Value> {
    value.filter(|v| !v.is_null() && v.as_str() != Some(""))
}

/// What the host says of the tool.
struct Tool {
    /// The default of each argument that has one.
    defaults: Map<String, Value>,
    /// The arguments its schema lists. None when that is not known.
    names: Option<Vec<String>>,
    /// It lists an argument named `credential` for itself.
    takes_credential: bool,
}

impl Tool {
    fn read(members: &Map<String, Value>) -> Result<Self> {
        let mut defaults = member_object(members, "schemaDefaults")?;
        let schema = member_object(members, "inputSchema")?;
        if !schema.is_empty() && !defaults.is_empty() {
            return Err(bad("give \"inputSchema\" or \"schemaDefaults\", not both"));
        }
        let listed = schema.get("properties").and_then(Value::as_object);
        for (name, field) in listed.into_iter().flatten() {
            if let Some(default) = field.get("default") {
                defaults.insert(name.clone(), default.clone());
            }
        }
        defaults.retain(|name, value| !value.is_null() && name != CREDENTIAL_ARG);
        let names = listed.filter(|l| !l.is_empty());
        Ok(Tool {
            defaults,
            names: names.map(|l| l.keys().cloned().collect()),
            takes_credential: listed.is_some_and(|l| l.contains_key(CREDENTIAL_ARG)),
        })
    }

    /// Whether the tool reads an argument of this name. One it does not list
    /// says nothing about what the call does.
    fn reads(&self, name: &str) -> bool {
        let names = self.names.as_ref();
        names.is_none_or(|names| names.iter().any(|n| n == name))
    }

    /// The resource a template gives, or why it gives none. `sent` is the
    /// arguments without the tool's defaults.
    fn resource(
        &self,
        template: &str,
        arguments: &Map<String, Value>,
        sent: &Map<String, Value>,
    ) -> core::result::Result<String, String> {
        let fields = cut(template).1;
        let mut takes = self.names.iter().flatten().chain(arguments.keys());
        if fields.is_empty() && takes.any(|name| name != CREDENTIAL_ARG) {
            // One credential would cover every call, whatever the arguments.
            return Err("the resource template names none of the tool's arguments".into());
        }
        for field in fields {
            if let Some(other) = other_spelling(field, sent) {
                return Err(format!(
                    "the argument '{other}' differs from {{{field}}} only in letter case"
                ));
            }
        }
        let mut read = arguments.clone();
        read.retain(|name, _| self.reads(name));
        let resource = fill_template(template, &read)?;
        if resource.is_empty() {
            return Err("the template gives no text for these arguments".into());
        }
        Ok(resource)
    }
}

/// A name without its letter case. It goes through small, capital and small
/// letters, as some letters have more than one form of each: the long s
/// (U+017F) is an s, and the Kelvin sign (U+212A) is a k. An i is an i with a
/// dot or without one, as some readers take them.
pub(crate) fn folded(name: &str) -> String {
    let name = name.replace(['\u{130}', '\u{131}'], "i");
    name.to_lowercase().to_uppercase().to_lowercase()
}

/// A member that has the same name apart from letter case. Some JSON readers
/// take the two for one, so what is checked here and what the tool reads could
/// be two different values.
pub(crate) fn other_spelling<'a>(name: &str, members: &'a Map<String, Value>) -> Option<&'a str> {
    let mut names = members.keys().map(String::as_str);
    names.find(|other| *other != name && folded(other) == folded(name))
}

/// All of a call's arguments as one text: their canonical JSON.
fn args_text(arguments: &Map<String, Value>) -> String {
    jcs::canonicalize_to_string(&Value::Object(arguments.clone()))
}

/// What a log line shows for a call's arguments: a digest, never the values.
fn args_digest(arguments: &Map<String, Value>) -> String {
    let digest = Sha256::digest(args_text(arguments));
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("args=sha256:{hex}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resource_is_shown_as_the_shared_vector_says() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/guard-audit/vector.json"
        ))
        .unwrap();
        let cases = vector["shown"].as_array().unwrap();
        assert!(cases.len() >= 10);
        for case in cases {
            let resource = case["resource"].as_str().unwrap();
            assert_eq!(
                Value::Bool(shown_resource(resource)),
                case["shown"],
                "{resource:?}"
            );
        }
    }

    fn args(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn read(mut request: Value) -> Value {
        request["fn"] = json!("toolCall");
        tool_call_json(&request).unwrap()
    }

    #[test]
    fn a_template_is_cut_at_its_fields() {
        assert_eq!(cut("a/{b}/c"), (vec!["a/", "/c"], vec!["b"]));
        assert_eq!(cut("{{a}}"), (vec!["{", "}"], vec!["a"]));
        assert_eq!(cut("{0}{}{é}{a"), (vec!["{0}{}{é}{a"], vec![]));
        assert_eq!(cut(""), (vec![""], vec![]));
    }

    #[test]
    fn dots_are_counted_as_the_reference_counts_them() {
        for (text, parts) in [
            ("..", 1),
            (".", 1),
            ("...", 0),
            ("a/../b/./c", 2),
            ("/../..", 2),
            ("../../..", 3),
            ("%2e%2E%2f%252e", 2),
            ("a%5c..%5Cb", 1),
            ("a b. ", 0),
            ("a/ .. /b", 1),
            ("%", 0),
            ("%25", 0),
            ("%2", 0),
            ("é/..é", 0),
            ("é/..;é", 1),
            ("\u{3000}..\u{feff}", 1),
        ] {
            assert_eq!(dot_parts(text), parts, "{text:?}");
        }
    }

    #[test]
    fn a_value_with_other_letters_next_to_a_cut_does_not_panic() {
        for value in ["é", "%é", "%25é", "%2é", "/é.", "é:", ":é", "\u{feff}/é"] {
            for template in ["r/{a}", "{a}/r", "{a}é{b}", "é{a}"] {
                let _ = fill_template(template, &args(json!({"a": value, "b": value})));
            }
        }
    }

    #[test]
    fn the_arguments_become_the_resource() {
        let out = read(json!({"params": {
            "name": "read_file",
            "arguments": {"path": "q3", "limit": 5, "credential": "{\"a\":1}"},
        }}));
        assert_eq!(out["credential"], "{\"a\":1}");
        assert_eq!(out["arguments"], json!({"path": "q3", "limit": 5}));
        assert_eq!(out["call"]["resource"], "{\"limit\":5,\"path\":\"q3\"}");
        assert!(out["call"].get("resourceAsSent").is_none());
        assert!(out["call"].get("amount").is_none());
        assert!(out["call"]["logResource"].is_null());
        let shown = out["call"]["logArgs"].as_str().unwrap();
        assert!(shown.starts_with("args=sha256:") && !shown.contains("q3"));
    }

    #[test]
    fn a_default_is_filled_in_and_the_call_as_sent_counts_too() {
        let out = read(json!({
            "params": {"name": "read_file", "arguments": {"path": "q3"}},
            "schemaDefaults": {"limit": 5, "path": "other", "none": null, "credential": "x"},
        }));
        assert_eq!(out["credential"], Value::Null);
        assert_eq!(out["arguments"], json!({"limit": 5, "path": "q3"}));
        assert_eq!(out["call"]["resource"], "{\"limit\":5,\"path\":\"q3\"}");
        assert_eq!(out["call"]["resourceAsSent"], "{\"path\":\"q3\"}");
    }

    #[test]
    fn the_credential_in_meta_wins_and_never_reaches_the_handler() {
        for (given, want) in [
            (json!("meta"), "meta"),
            (json!({"id": "x"}), "{\"id\":\"x\"}"),
            (json!(false), "false"),
            (json!(0), "0"),
            (json!(""), "argument"),
            (Value::Null, "argument"),
        ] {
            let out = read(json!({"params": {
                "name": "t",
                "arguments": {"credential": "argument", "a": 1},
                "_meta": {
                    CREDENTIAL_META_KEY: given,
                    LIVE_PASS_META_KEY: {"v": 1},
                    SESSION_PROOF_META_KEY: {"p": 2},
                },
            }}));
            assert_eq!(out["credential"], want);
            assert_eq!(out["arguments"], json!({"a": 1}));
            assert_eq!(out["call"]["livePass"], json!({"v": 1}));
            assert_eq!(out["call"]["sessionProof"], json!({"p": 2}));
        }
    }

    #[test]
    fn a_resource_that_cannot_be_made_is_never_one_that_matches() {
        for (template, arguments, why) in [
            (
                "reports/{path}",
                json!({"path": "../x"}),
                "has a '.' or '..' part",
            ),
            ("reports/{path}", json!({}), "which this call does not pass"),
            ("reports/{path}", json!({"path": "*"}), "holds '*'"),
            (
                "reports",
                json!({"path": "q3"}),
                "names none of the tool's arguments",
            ),
            ("{path}", json!({"path": ""}), "gives no text"),
        ] {
            let out = read(json!({
                "params": {"name": "t", "arguments": arguments}, "resource": template,
            }));
            assert_eq!(out["call"]["resource"], Value::Null, "{template}");
            let error = out["call"]["resourceError"].as_str().unwrap();
            assert!(
                error.starts_with("TemplateError: ") && error.contains(why),
                "{error}"
            );
        }
    }

    #[test]
    fn an_amount_that_is_no_number_is_text_so_nothing_reads_it_as_none() {
        for (cost, want) in [
            (json!(12), json!(12)),
            (json!(1.5), json!(1.5)),
            (json!("12"), json!(NO_NUMBER)),
            (json!(true), json!(NO_NUMBER)),
            (Value::Null, json!(NO_NUMBER)),
            (json!([1]), json!(NO_NUMBER)),
        ] {
            let out = read(json!({
                "params": {"name": "t", "arguments": {"cost": cost}}, "amount": "cost",
            }));
            assert_eq!(out["call"]["amount"], want);
        }
        let missing = read(json!({"params": {"name": "t"}, "amount": "cost"}));
        assert_eq!(missing["call"]["amount"], NO_NUMBER);
    }

    #[test]
    fn an_argument_in_two_spellings_is_refused_where_a_name_counts() {
        let call = |arguments: Value, more: Value| {
            let mut request = json!({"params": {"name": "t", "arguments": arguments}});
            for (name, value) in more.as_object().unwrap() {
                request[name] = value.clone();
            }
            read(request)["call"].clone()
        };
        let by_id = json!({"resource": "customers/{userId}"});
        for other in ["userid", "USERID", "UserId", "u\u{17f}erId"] {
            for arguments in [
                json!({"userId": "7", other: "8"}),
                json!({other: "8", "userId": "7"}),
                json!({other: "8"}),
            ] {
                let call = call(arguments, by_id.clone());
                assert_eq!(call["resource"], Value::Null, "{other}");
                assert_eq!(
                    call["resourceError"],
                    format!(
                        "TemplateError: the argument '{other}' differs from {{userId}} only in \
                         letter case"
                    )
                );
            }
        }
        // The template does not name it, or every argument is signed.
        let fine = call(json!({"userId": "7", "note": "a", "Note": "b"}), by_id);
        assert_eq!(fine["resource"], "customers/7");
        let all = call(json!({"userId": "7", "userid": "8"}), json!({}));
        assert_eq!(all["resource"], "{\"userId\":\"7\",\"userid\":\"8\"}");
        // What the call spends.
        for arguments in [
            json!({"cost": 1, "Cost": 900}),
            json!({"COST": 900, "cost": 1}),
        ] {
            let call = call(arguments, json!({"amount": "cost"}));
            assert_eq!(call["amount"], NO_NUMBER);
        }
        // A default that the caller overrides in another spelling.
        let defaults = json!({"amount": "cost", "schemaDefaults": {"cost": 1}});
        assert_eq!(call(json!({"Cost": 900}), defaults)["amount"], NO_NUMBER);
    }

    #[test]
    fn an_argument_the_tool_does_not_list_says_nothing() {
        // The tool never reads it, whatever the caller writes there.
        let schema = json!({"properties": {"path": {"type": "string"}, "cost": {"default": 5}}});
        let call = |arguments: Value, resource: &str, amount: &str| {
            read(json!({
                "params": {"name": "t", "arguments": arguments},
                "resource": resource, "amount": amount, "inputSchema": schema,
            }))["call"]
                .clone()
        };
        let sent = json!({"path": "q3", "folder": "public", "price": 1});
        let fine = call(sent.clone(), "reports/{path}", "cost");
        assert_eq!(fine["resource"], "reports/q3");
        assert_eq!(fine["amount"], 5);
        let unread = call(sent, "reports/{folder}", "price");
        assert_eq!(unread["resource"], Value::Null);
        assert_eq!(
            unread["resourceError"],
            "TemplateError: the template 'reports/{folder}' names {folder}, which this call does \
             not pass"
        );
        assert_eq!(unread["amount"], NO_NUMBER);
        // A template that names nothing, for a tool that takes something.
        let fixed = call(json!({}), "reports", "cost");
        assert_eq!(
            fixed["resourceError"],
            "TemplateError: the resource template names none of the tool's arguments"
        );
    }

    #[test]
    fn a_schema_gives_the_defaults_and_its_mistakes_are_errors() {
        let ask = |schema: Value, more: Value| {
            let mut request = json!({
                "fn": "toolCall", "inputSchema": schema,
                "params": {"name": "t", "arguments": {"path": "q3"}},
            });
            for (name, value) in more.as_object().unwrap() {
                request[name] = value.clone();
            }
            tool_call_json(&request)
        };
        let schema = json!({"properties": {
            "path": {}, "limit": {"default": 5}, "none": {"default": null}, "odd": true,
            "credential": {"default": "x"},
        }});
        // A wrapper may always send schemaDefaults, empty when it has none.
        for more in [
            json!({}),
            json!({"schemaDefaults": {}}),
            json!({"schemaDefaults": null}),
        ] {
            let out = ask(schema.clone(), more).unwrap();
            assert_eq!(out["arguments"], json!({"limit": 5, "path": "q3"}));
            assert_eq!(out["call"]["resource"], "{\"limit\":5,\"path\":\"q3\"}");
            assert_eq!(out["call"]["resourceAsSent"], "{\"path\":\"q3\"}");
        }
        for nothing in [
            json!(null),
            json!({}),
            json!({"properties": {}}),
            json!({"type": "object"}),
        ] {
            let template = json!({"resource": "reports/{path}"});
            let out = ask(nothing, template).unwrap();
            assert_eq!(out["call"]["resource"], "reports/q3");
        }
        assert!(ask(json!([]), json!({})).is_err());
        assert!(ask(json!("{}"), json!({})).is_err());
        assert!(ask(schema, json!({"schemaDefaults": {"limit": 6}})).is_err());
    }

    #[test]
    fn a_credential_the_tool_takes_itself_is_told_apart() {
        let ask = |meta: Value, argument: Value, schema: Value| {
            read(json!({
                "params": {
                    "name": "t", "arguments": {"credential": argument, "a": 1},
                    "_meta": {CREDENTIAL_META_KEY: meta},
                },
                "inputSchema": schema,
            }))
        };
        let own = json!({"properties": {"credential": {"type": "string"}, "a": {}}});
        let out = ask(json!("the caller's"), json!("the tool's"), own.clone());
        assert_eq!(out["call"]["resource"], Value::Null);
        assert_eq!(out["call"]["resourceError"], OWN_CREDENTIAL);
        assert!(out["call"].get("resourceAsSent").is_none());
        // One of the two is not there, or the tool lists none.
        for (meta, argument, schema) in [
            (json!("c"), json!(""), own.clone()),
            (json!("c"), json!(null), own.clone()),
            (json!(""), json!("c"), own.clone()),
            (json!(null), json!("c"), own),
            (json!("c"), json!("d"), json!({"properties": {"a": {}}})),
            (json!("c"), json!("d"), json!(null)),
        ] {
            let out = ask(meta, argument, schema);
            assert_eq!(out["credential"], "c");
            assert_eq!(out["call"]["resource"], "{\"a\":1}");
        }
    }

    #[test]
    fn a_later_round_says_so() {
        for (member, value, later) in [
            ("inputResponses", json!({"q": "yes"}), true),
            ("inputResponses", json!({}), true),
            ("requestState", json!("s"), true),
            ("requestState", json!(null), false),
            ("task", json!({}), false),
        ] {
            let out = read(json!({"params": {"name": "t", member: value}}));
            assert_eq!(out["call"].get("laterRound").is_some(), later, "{member}");
        }
    }

    #[test]
    fn a_request_that_is_not_a_tool_call_is_an_error() {
        for mut request in [
            json!({}),
            json!({"params": null}),
            json!({"params": []}),
            json!({"params": {"arguments": {}}}),
            json!({"params": {"name": 7}}),
            json!({"params": {"name": "t", "arguments": [1]}}),
            json!({"params": {"name": "t", "_meta": "x"}}),
            json!({"params": {"name": "t"}, "resource": ""}),
            json!({"params": {"name": "t"}, "resource": 7}),
            json!({"params": {"name": "t"}, "resource": "{a}{b}"}),
            json!({"params": {"name": "t"}, "resource": "{a"}),
            json!({"params": {"name": "t"}, "amount": ""}),
            json!({"params": {"name": "t"}, "schemaDefaults": []}),
            json!({"params": {"name": "t"}, "schemaDefault": {}}),
            json!({"params": {"name": "t", "Name": "u"}}),
            json!({"params": {"name": "t", "arguments": {}, "Arguments": {"path": "x"}}}),
            json!({"params": {"name": "t", "_META": {}}}),
        ] {
            request["fn"] = json!("toolCall");
            assert!(tool_call_json(&request).is_err(), "{request}");
        }
    }
}
