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

use crate::error::{CoreError, Result};
use crate::grant_chain::py_repr_str;
use crate::jcs;
use crate::py_printable::is_printable;
use crate::rule_request::object;

/// The argument that carries the credential when `_meta` does not. It is never
/// part of the signed resource and never reaches the handler.
const CREDENTIAL_ARG: &str = "credential";
const CREDENTIAL_META_KEY: &str = "com.vouch-protocol/credential";
const SESSION_VOUCHER_META_KEY: &str = "com.vouch-protocol/session-voucher";

/// How a `resourceError` starts when the arguments do not fit the template.
pub(crate) const TEMPLATE_ERROR: &str = "TemplateError";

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
// An MCP tools/call
// ---------------------------------------------------------------------------

/// `{"fn": "toolCall", "params": {...}, "resource": "reports/{path}" | null,
/// "amount": "cost" | null, "schemaDefaults": {...}}` to `{"credential",
/// "call", "arguments"}`.
///
/// `call` goes back to `step` exactly as it is. It may hold a `resourceError`,
/// or an `amount` that is text: both mean that the call is refused.
/// `arguments` is what the handler gets: the ones that were checked, with the
/// tool's defaults filled in and without the credential.
///
/// Read the request with a strict JSON reader
/// ([`crate::authority_state::parse_json_no_duplicates`]), as the bindings do:
/// it refuses a whole number that does not fit 64 bits, which a plain reader
/// rounds, so that two calls would share one text.
pub(crate) fn tool_call_json(request: &Value) -> Result<Value> {
    let bad = |text: &str| CoreError::Json(text.into());
    let members = object(
        request,
        &["fn", "params", "resource", "amount", "schemaDefaults"],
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
    let inside = |owner: &Map<String, Value>, member: &str| match owner.get(member) {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(o)) => Ok(o.clone()),
        Some(_) => Err(bad(&format!("\"{member}\" must be an object"))),
    };
    let mut sent = inside(params, "arguments")?;
    let meta = inside(params, "_meta")?;
    let argument = sent.shift_remove(CREDENTIAL_ARG);
    let mut arguments = inside(members, "schemaDefaults")?;
    arguments.retain(|name, value| !value.is_null() && name != CREDENTIAL_ARG);
    let has_defaults = arguments.keys().any(|name| !sent.contains_key(name));
    arguments.extend(sent.clone());

    let mut call = Map::new();
    call.insert("action".into(), json!(name));
    let digest = args_digest(&sent);
    let shown = match text("resource")? {
        None => {
            call.insert("resource".into(), json!(args_text(&arguments)));
            if has_defaults {
                // Signed for the arguments as they were sent counts too.
                call.insert("resourceAsSent".into(), json!(args_text(&sent)));
            }
            digest
        }
        Some(template) => {
            if let Some(problem) = template_problem(template) {
                return Err(CoreError::Json(problem));
            }
            match resource_from(template, &arguments, &sent) {
                Ok(resource) => {
                    let short = resource.chars().count() <= 128;
                    let plain = short && resource.chars().all(is_printable);
                    let shown = if plain {
                        format!("{resource} {digest}")
                    } else {
                        digest
                    };
                    call.insert("resource".into(), json!(resource));
                    shown
                }
                Err(why) => {
                    call.insert("resource".into(), Value::Null);
                    call.insert(
                        "resourceError".into(),
                        json!(format!("{TEMPLATE_ERROR}: {why}")),
                    );
                    digest
                }
            }
        }
    };
    call.insert("logResource".into(), json!(shown));
    if let Some(name) = text("amount")? {
        let spends = arguments
            .get(name)
            .filter(|v| v.is_number() && other_spelling(name, &sent).is_none());
        call.insert(
            "amount".into(),
            spends.cloned().unwrap_or_else(|| json!(NO_NUMBER)),
        );
    }
    if let Some(voucher) = meta.get(SESSION_VOUCHER_META_KEY).filter(|v| !v.is_null()) {
        call.insert("sessionVoucher".into(), voucher.clone());
    }
    Ok(json!({
        "credential": credential_text(meta.get(CREDENTIAL_META_KEY), argument.as_ref()),
        "call": call,
        "arguments": arguments,
    }))
}

/// A member that has the same name apart from letter case. Some JSON readers
/// take the two for one, so what is checked here and what the tool reads could
/// be two different values.
fn other_spelling<'a>(name: &str, members: &'a Map<String, Value>) -> Option<&'a str> {
    // Both ways, as some letters have more than one small or capital form.
    let folded = |text: &str| text.to_uppercase().to_lowercase();
    let mut names = members.keys().map(String::as_str);
    names.find(|other| *other != name && folded(other) == folded(name))
}

/// The resource a template gives, or why it gives none. `sent` is the
/// arguments without the tool's defaults.
fn resource_from(
    template: &str,
    arguments: &Map<String, Value>,
    sent: &Map<String, Value>,
) -> core::result::Result<String, String> {
    let fields = cut(template).1;
    if fields.is_empty() && !arguments.is_empty() {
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
    let resource = fill_template(template, arguments)?;
    if resource.is_empty() {
        return Err("the template gives no text for these arguments".into());
    }
    Ok(resource)
}

/// The credential as text: the one in `_meta`, or when there is none there,
/// the argument. Anything that is there is the credential, whatever it is.
fn credential_text(meta: Option<&Value>, argument: Option<&Value>) -> Value {
    let there = |v: &&Value| !v.is_null() && v.as_str() != Some("");
    match meta.filter(there).or_else(|| argument.filter(there)) {
        None => Value::Null,
        Some(Value::String(text)) => json!(text),
        Some(other) => json!(other.to_string()),
    }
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
        let shown = out["call"]["logResource"].as_str().unwrap();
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
                "_meta": {CREDENTIAL_META_KEY: given, SESSION_VOUCHER_META_KEY: {"v": 1}},
            }}));
            assert_eq!(out["credential"], want);
            assert_eq!(out["arguments"], json!({"a": 1}));
            assert_eq!(out["call"]["sessionVoucher"], json!({"v": 1}));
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
