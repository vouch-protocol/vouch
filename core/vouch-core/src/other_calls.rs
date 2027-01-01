//! Calls that come some other way than MCP or plain HTTP: a tool call that an
//! OpenAI model asks for, and the question the Hasura GraphQL engine asks its
//! login webhook.
//!
//! Each is turned into the call that `step` checks. For Hasura there is also
//! the way back: from a decision to what the webhook answers.

use std::collections::HashSet;

use serde::de::IgnoredAny;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::authority_state::parse_json_no_duplicates;
use crate::call_text::tool_call_json;
use crate::did_web::normalize_root;
use crate::error::{CoreError, Result};
use crate::grant_chain::{py_repr, py_repr_float};
use crate::rule_request::object;

fn bad(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

// ---------------------------------------------------------------------------
// OpenAI
// ---------------------------------------------------------------------------

/// Why no resource could be made of a tool call's arguments.
const NOT_AN_OBJECT: &str = "arguments are not an object";
const NAMED_TWICE: &str = "an argument is named twice";
const TWO_READINGS: &str = "arguments can be read in two ways";
const NOT_JSON: &str = "arguments are not JSON";
/// JSON whose only fault is a whole number outside the 64-bit range: the
/// guard's resource error for it, as for any other call.
const WIDE_NUMBER: &str = "WholeNumber: an argument holds a whole number outside the 64-bit \
                           range, which has no exact JSON reading: write it as text";

/// `{"fn": "openaiCall", "toolCall": {...} | text, "resource":
/// "reports/{path}" | null, "amount": "cost" | null}` to `{"call",
/// "arguments"}`.
///
/// `toolCall` is the model's tool call as the OpenAI library gives it, from
/// Chat Completions or from the Responses API. Its credential comes beside it,
/// never in it.
///
/// `call` goes to `step` exactly as it is. Run the function with `arguments`
/// and nothing else: they are the ones that were checked. They are null when no
/// function may run, and `step` then refuses the call.
///
/// The model writes the arguments as text. JSON that holds a number that not
/// every language reads the same way is refused. So is any text that names one
/// thing twice in an object, also when it is no JSON as a whole, and any other
/// text that is no JSON, as in Python. Blank text stands for itself, as
/// `{"_raw": text}`.
pub fn openai_call_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "toolCall", "resource", "amount"])?;
    let tool_call = match members.get("toolCall") {
        Some(Value::String(text)) => parse_json_no_duplicates(text)?,
        Some(other) => other.clone(),
        None => Value::Null,
    };
    if !tool_call.is_object() {
        return Err(bad("\"toolCall\" must be the object of a tool call"));
    }
    let function = tool_call.get("function").unwrap_or(&tool_call);
    let name = function["name"].as_str().filter(|n| !n.is_empty());
    let arguments = match name {
        Some(_) => read_arguments(&function["arguments"]),
        None => Err(NOT_AN_OBJECT),
    };
    match arguments {
        Err(why) => Ok(json!({
            "call": { "action": name.unwrap_or("-"), "resource": null, "resourceError": why },
            "arguments": null,
        })),
        Ok(arguments) => {
            let mut answer = tool_call_json(&json!({
                "fn": "toolCall",
                "params": { "name": name, "arguments": arguments },
                "resource": members.get("resource"),
                "amount": members.get("amount"),
            }))?;
            let (mut call, checked) = (answer["call"].take(), answer["arguments"].take());
            // The log shows the digest of the arguments alone.
            call["logResource"] = Value::Null;
            // No resource could be made of them, so no function may run.
            let arguments = (!call["resource"].is_null()).then_some(checked);
            Ok(json!({ "call": call, "arguments": arguments }))
        }
    }
}

/// The arguments of a tool call, or why they are not used.
fn read_arguments(written: &Value) -> core::result::Result<Map<String, Value>, &'static str> {
    let as_text = |text: &str| Map::from_iter([("_raw".to_string(), json!(text))]);
    match written {
        Value::Null => Ok(Map::new()),
        Value::Object(arguments) => Ok(arguments.clone()),
        Value::Array(_) => Err(NOT_AN_OBJECT),
        Value::String(text) => match parse_json_no_duplicates(text) {
            Ok(Value::Object(arguments)) => Ok(arguments),
            Ok(_) => Err(NOT_AN_OBJECT),
            Err(_) if names_a_thing_twice(text) => Err(NAMED_TWICE),
            Err(_) if is_wide_number_json(text) => Err(WIDE_NUMBER),
            Err(_) if some_reader_takes(text) => Err(TWO_READINGS),
            Err(_) if !text.trim().is_empty() => Err(NOT_JSON),
            Err(_) => Ok(as_text(text)),
        },
        other => Ok(as_text(&py_repr(Some(other)))),
    }
}

/// Whether `text` is a JSON object whose only fault is a whole number outside
/// the 64-bit range. A reader keeps such a number only as the nearest double.
fn is_wide_number_json(text: &str) -> bool {
    crate::jcs::check_whole_numbers(text).is_err()
        && serde_json::from_str::<Value>(text).is_ok_and(|v| v.is_object())
}

/// Whether a JSON reader that is less strict than ours takes `text`: one that
/// rounds a long number, knows `NaN` or lets half a letter pass.
fn some_reader_takes(text: &str) -> bool {
    let has_a_word_for_no_number = || {
        // Outside of quotes, so every second piece. `\\` and `\"` end no text.
        let plain = text.replace("\\\\", "").replace("\\\"", "");
        let mut outside = plain.split('"').step_by(2);
        outside.any(|t| t.contains("NaN") || t.contains("Infinity"))
    };
    serde_json::from_str::<IgnoredAny>(text).is_ok() || has_a_word_for_no_number()
}

/// Whether an object in `text` has two members of one name. It looks at every
/// object there is, whatever stands before, between or after them, so a text
/// that goes wrong somewhere else hides nothing. A name is a text in quotes with
/// a `:` after it.
fn names_a_thing_twice(text: &str) -> bool {
    // The names in each object that is open.
    let mut open: Vec<HashSet<Vec<u16>>> = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(['{', '}', '"']) {
        let mark = rest.as_bytes()[at];
        rest = &rest[at + 1..];
        match mark {
            b'{' => open.push(HashSet::new()),
            b'}' => drop(open.pop()),
            _ => {
                let Some(end) = closing_quote(rest) else {
                    return false;
                };
                let name = letters(&rest[..end]);
                rest = &rest[end + 1..];
                let is_name = rest
                    .trim_start_matches([' ', '\t', '\n', '\r'])
                    .starts_with(':');
                if is_name && open.last_mut().is_some_and(|names| !names.insert(name)) {
                    return true;
                }
            }
        }
    }
    false
}

/// Where the text in quotes that `rest` stands in ends.
fn closing_quote(rest: &str) -> Option<usize> {
    let mut escaped = false;
    rest.bytes().position(|b| {
        let ends = b == b'"' && !escaped;
        escaped = b == b'\\' && !escaped;
        ends
    })
}

/// The letters of a text in quotes with its escapes read, as UTF-16, where half
/// a letter has a place too.
fn letters(quoted: &str) -> Vec<u16> {
    let mut out = Vec::new();
    let mut rest = quoted.chars();
    while let Some(c) = rest.next() {
        let escape = if c == '\\' { rest.next() } else { None };
        let plain = match escape {
            None => c,
            Some('b') => '\u{8}',
            Some('f') => '\u{c}',
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some('u') => {
                let code = rest
                    .as_str()
                    .get(..4)
                    .map(|hex| u16::from_str_radix(hex, 16));
                if let Some(Ok(unit)) = code {
                    out.push(unit);
                    rest = rest.as_str()[4..].chars();
                    continue;
                }
                'u'
            }
            Some(other) => other,
        };
        out.extend_from_slice(plain.encode_utf16(&mut [0; 2]));
    }
    out
}

// ---------------------------------------------------------------------------
// Hasura
// ---------------------------------------------------------------------------

/// The action that every credential for the webhook names.
pub const HASURA_ACTION: &str = "hasura.request";
/// The header that carries a credential, when the owner names no other.
const CREDENTIAL_HEADER: &str = "Vouch-Credential";
/// Stands for the credential of a request that carries two. It is not JSON, so
/// the guard says that it cannot be read.
const TWO_CREDENTIALS: &str = "more than one credential header";

/// `{"fn": "hasuraCall", "headers": [[name, value], ...], "resource": the
/// address of the GraphQL endpoint, "header": "Vouch-Credential", "roles":
/// {...} | null}` to `{"credential": text | null, "call": {...}}`, for `step`.
///
/// `roles` is what `hasuraSession` takes. A role in its `didRoles` is for that
/// one agent, so the guard is told those names.
///
/// `headers` holds every header line of the request, in order. One line only
/// may carry a credential.
pub fn hasura_call_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "headers", "resource", "header", "roles"])?;
    let roles = Roles::read(members.get("roles").unwrap_or(&Value::Null))?;
    let named: Vec<&str> = roles.dids.iter().map(|(did, _)| *did).collect();

    let filled = |name: &str| members.get(name)?.as_str().filter(|t| !t.is_empty());
    let resource = filled("resource").ok_or_else(|| {
        bad("\"resource\" must be the address of the GraphQL endpoint that agents sign for")
    })?;
    let header = match members.get("header") {
        None | Some(Value::Null) => CREDENTIAL_HEADER,
        Some(_) => {
            filled("header").ok_or_else(|| bad("\"header\" must be the name of a header"))?
        }
    };
    let wrong = || bad("\"headers\" must be a list of [name, value], both text");
    let mut credentials = Vec::new();
    for line in members
        .get("headers")
        .and_then(Value::as_array)
        .ok_or_else(wrong)?
    {
        let (name, value) = pair(line).ok_or_else(wrong)?;
        if name.eq_ignore_ascii_case(header) {
            credentials.push(value);
        }
    }
    Ok(json!({
        "credential": match credentials[..] {
            [] => None,
            [one] => Some(one),
            _ => Some(TWO_CREDENTIALS),
        },
        "call": {
            "action": HASURA_ACTION,
            "resource": resource,
            "logResource": resource,
            "callersByName": named,
        },
    }))
}

/// Two texts written as a list.
fn pair(value: &Value) -> Option<(&str, &str)> {
    match value.as_array()?.as_slice() {
        [first, second] => Some((first.as_str()?, second.as_str()?)),
        _ => None,
    }
}

/// `{"fn": "hasuraSession", "decision": {...}, "roles": {...} | null}` to
/// `{"allowed", "status": 200 | 401, "contentType", "body": text}`: what the
/// webhook answers Hasura.
///
/// `decision` is the last one of the guard, exactly as it came. After a yes
/// the body holds the session variables, with the role from `roles`. After
/// anything else it holds the reason.
///
/// `roles` may hold `didRoles` (a DID to its role), `orgRoles` (a DID or a
/// domain), `orgPrefixRoles` (the start of a DID, in whole parts),
/// `defaultRole` and `delegatedRole`. Each of the first three is an object, or
/// a list of `[name, role]` for a language whose maps keep no order: the first
/// one that fits counts.
pub fn hasura_session_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "decision", "roles"])?;
    let roles = Roles::read(members.get("roles").unwrap_or(&Value::Null))?;
    let decision = members.get("decision").unwrap_or(&Value::Null);
    let allowed = decision["allowed"]
        .as_bool()
        .ok_or_else(|| bad("\"decision\" must be a decision of the guard"))?;
    if crate::decision::has_old_issuer(decision.get("passport")) {
        return Err(bad(crate::decision::RENAMED_ISSUER));
    }
    let body = if allowed {
        session(&decision["passport"], &roles)
            .ok_or_else(|| bad("the decision holds no verified credential"))?
    } else {
        json!({ "error": decision["reason"] })
    };
    Ok(json!({
        "allowed": allowed,
        "status": if allowed { 200 } else { 401 },
        "contentType": "application/json",
        "body": body.to_string(),
    }))
}

/// The session variables for a verified credential. Its `reputationScore` is
/// the signer's own word, so no variable repeats it.
fn session(passport: &Value, roles: &Roles) -> Option<Value> {
    let signer = passport["issuer"].as_str()?;
    let chain = passport["delegationChain"].as_array()?;
    let mut out = Map::new();
    // Who said which post-quantum key is the signer's, when this server has it
    // from a grant alone. A role for one DID needs the root's own word.
    let named_by = passport["keyNamedBy"].as_str();
    if named_by.is_some() && chain.len() > 1 && roles.dids.iter().any(|(did, _)| *did == signer) {
        return None;
    }
    let role = roles.role(signer, !chain.is_empty());
    out.insert("X-Hasura-Role".into(), json!(role));
    out.insert("X-Hasura-User-Id".into(), json!(signer));
    if let Some(first) = chain.first() {
        let depth = chain.len().to_string();
        out.insert("X-Hasura-Vouch-Delegation-Depth".into(), json!(depth));
        let root = first["issuer"].as_str()?;
        out.insert("X-Hasura-Vouch-Root-Issuer".into(), json!(root));
    }
    if let Some(who) = named_by {
        // A row rule on X-Hasura-User-Id can ask for a caller whose keys this
        // server knows itself: this variable is then absent.
        out.insert("X-Hasura-Vouch-Key-Named-By".into(), json!(who));
    }
    let intent = &passport["intent"];
    if !intent.as_object()?.is_empty() {
        let digest = Sha256::digest(python_json(intent));
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        out.insert("X-Hasura-Vouch-Intent".into(), json!(hex));
    }
    Some(Value::Object(out))
}

/// Which signer gets which Hasura role. The owner of the server writes it.
struct Roles<'a> {
    dids: Vec<(&'a str, &'a str)>,
    orgs: Vec<(&'a str, &'a str)>,
    prefixes: Vec<(&'a str, &'a str)>,
    delegated: &'a str,
    default: &'a str,
}

impl<'a> Roles<'a> {
    fn read(value: &'a Value) -> Result<Self> {
        let names = [
            "didRoles",
            "orgRoles",
            "orgPrefixRoles",
            "defaultRole",
            "delegatedRole",
        ];
        if !value.is_null() {
            object(value, &names)?;
        }
        let list = |name: &str| match value.get(name) {
            None | Some(Value::Null) => Some(Vec::new()),
            Some(Value::Object(roles)) => roles
                .iter()
                .map(|(who, role)| Some((who.as_str(), role.as_str()?)))
                .collect(),
            Some(roles) => roles.as_array()?.iter().map(pair).collect(),
        };
        let role = |name: &str, usual: &'a str| match value.get(name) {
            None | Some(Value::Null) => Some(usual),
            Some(role) => role.as_str(),
        };
        let read = || {
            Some(Roles {
                dids: list("didRoles")?,
                orgs: list("orgRoles")?,
                prefixes: list("orgPrefixRoles")?,
                delegated: role("delegatedRole", "agent_delegated")?,
                default: role("defaultRole", "agent_minimal")?,
            })
        };
        read().ok_or_else(|| bad("\"roles\" must give each name one role, as text"))
    }

    /// The role of a signer. One that acts for somebody else gets the role for
    /// that, unless its own DID has one: an organization's role never makes it
    /// wider.
    fn role(&self, signer: &str, delegated: bool) -> &'a str {
        let first = |list: &[(&'a str, &'a str)], fits: &dyn Fn(&str) -> bool| {
            list.iter()
                .find(|(who, _)| fits(who))
                .map(|(_, role)| *role)
        };
        let is_org = |org: &str| normalize_root(org).is_ok_and(|did| did == signer);
        let is_under = |start: &str| {
            let whole = format!("{}:", start.strip_suffix(':').unwrap_or(start));
            whole.starts_with("did:") && signer.starts_with(&whole)
        };
        first(&self.dids, &|did| did == signer)
            .or_else(|| delegated.then_some(self.delegated))
            .or_else(|| first(&self.orgs, &is_org))
            .or_else(|| first(&self.prefixes, &is_under))
            .unwrap_or(self.default)
    }
}

/// The text Python's `json.dumps(value, sort_keys=True)` writes, byte for
/// byte: spaces after `,` and `:`, names in order, floats as `repr` writes them
/// and everything outside plain ASCII as `\uXXXX`.
fn python_json(value: &Value) -> String {
    match value {
        Value::Number(n) if n.is_f64() => py_repr_float(n.as_f64().unwrap_or(f64::NAN)),
        Value::Null | Value::Bool(_) | Value::Number(_) => value.to_string(),
        Value::String(text) => python_text(text),
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(python_json).collect();
            format!("[{}]", items.join(", "))
        }
        Value::Object(members) => {
            let mut members: Vec<_> = members.iter().collect();
            members.sort_by_key(|(name, _)| *name);
            let members: Vec<String> = members
                .into_iter()
                .map(|(name, v)| format!("{}: {}", python_text(name), python_json(v)))
                .collect();
            format!("{{{}}}", members.join(", "))
        }
    }
}

fn python_text(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}
