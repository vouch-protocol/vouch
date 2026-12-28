//! One HTTP request as a server received it, read the way the Python
//! reference (`vouch.guard.fastapi` and `vouch.guard._resource`) reads it.
//!
//! The host hands over the facts it got from its web server: the method, the
//! scheme, the request target as sent, every header line, and, when asked,
//! the body. `httpCall` answers with the credential and the call for `step`,
//! or with a refusal made before any check. `httpAnswer` turns a decision
//! into the status and the body to send back. Nothing is read from a socket
//! here.

use std::net::Ipv6Addr;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::guard::{
    DETAIL_STORE_UNAVAILABLE, DETAIL_TOO_LARGE, REASON_ALREADY_USED, REASON_BODY_TOO_LARGE,
    REASON_BUSY, REASON_BUSY_ISSUER, REASON_DID_NOT_VERIFY, REASON_GRANT_REVOKED,
    REASON_GRANT_STATUS_UNAVAILABLE, REASON_GRANT_SUSPENDED, REASON_NOT_READABLE,
    REASON_NO_CREDENTIAL, REASON_REVOKED, REASON_STATUS_UNAVAILABLE, REASON_SUSPENDED,
    REASON_UNTRUSTED_ISSUER,
};
use crate::guard_audit::REASON_AUDIT_NOT_WRITTEN;
use crate::help::{code_for, help_for};
use crate::rule_request::object;
use crate::web_address::{has_a_dot_part, tail_has_a_dot_part, url_text};

const REASON_INVALID_RESOURCE: &str = "invalid resource";
const DETAIL_HOST: &str = "the request's Host header is not a plain host and port";
const DETAIL_HOST_CASE: &str = "the request's Host header must be in lower case";
const DETAIL_PORT_ZEROS: &str =
    "the request's Host header must write its port without leading zeros";
const DETAIL_DEFAULT_PORT: &str =
    "the request's Host header must leave out the default port, 80 for http and 443 for https";
const DETAIL_TARGET: &str = "the request target is not a plain path and query";
const DETAIL_SCHEME: &str = "the request's scheme is not http or https";
const DETAIL_UNSIGNED_BODY: &str = "a request with this method must be sent without a body";
const DETAIL_BODY_MISSING: &str = "the request's body did not reach the guard";

/// HTTP methods whose request body is part of the resource by default.
const BODY_BOUND: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

/// `amount: "query:total"`: the handler reads `total` from the query.
const QUERY: &str = "query:";
/// What an amount that the request does not say once, as a number, is sent
/// as. The check refuses it.
const NOT_SAID: &str = "not said";

fn bad(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The host
// ---------------------------------------------------------------------------

/// An IPv6 address in its short form, as URL parsers write it: lower-case
/// hex, and the first longest run of two or more zero groups as `::`.
fn ipv6_text(address: Ipv6Addr) -> String {
    let groups = address.segments();
    let (mut start, mut length) = (0, 0);
    let mut at = 0;
    while at < 8 {
        let mut end = at;
        while end < 8 && groups[end] == 0 {
            end += 1;
        }
        if end - at > length {
            (start, length) = (at, end - at);
        }
        at = end.max(at + 1);
    }
    let text: Vec<String> = groups.iter().map(|g| format!("{g:x}")).collect();
    if length < 2 {
        return text.join(":");
    }
    format!(
        "{}::{}",
        text[..start].join(":"),
        text[start + length..].join(":")
    )
}

/// Whether an `xn--` label is the encoded form of an international label, as
/// a URL parser keeps it unchanged (`_encoded_label` of the reference).
fn encoded_label(label: &str) -> bool {
    let encoded = &label[4..];
    let Some(points) = crate::payee::punycode_decode(encoded) else {
        return false;
    };
    let Some(chars) = points
        .into_iter()
        .map(char::from_u32)
        .collect::<Option<Vec<char>>>()
    else {
        return false;
    };
    if chars.iter().all(char::is_ascii) {
        return false;
    }
    let text: String = chars.iter().collect();
    crate::payee::punycode_encode(&chars).as_deref() == Some(encoded)
        && !crate::payee::is_mark(chars[0])
        && chars
            .iter()
            .all(|&c| c != ' ' && crate::py_printable::is_printable(c))
        && crate::text_form::is_nfkc(&text)
        && text.to_lowercase() == text
}

/// Whether a label is one a URL parser reads as a number.
fn is_number_label(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()),
    }
}

fn is_dotted_quad(name: &str) -> bool {
    let octet = |l: &str| {
        !l.is_empty()
            && l.bytes().all(|b| b.is_ascii_digit())
            && (l == "0" || !l.starts_with('0'))
            && l.parse::<u8>().is_ok()
    };
    name.split('.').count() == 4 && name.split('.').all(octet)
}

fn host_name_ok(name: &str) -> bool {
    let bare = name.strip_suffix('.').unwrap_or(name);
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    name.len() <= 254 && !bare.is_empty() && bare.split('.').all(label_ok)
}

/// Whether `text` is a host and an optional port, written the one way a URL
/// parser writes them (`plain_host` of the reference).
fn plain_host(text: &str) -> bool {
    if text.is_empty() || text.len() > 260 {
        return false;
    }
    let rest = if let Some(inside) = text.strip_prefix('[') {
        let Some((literal, rest)) = inside.split_once(']') else {
            return false;
        };
        let shape = (2..=45).contains(&literal.len())
            && literal
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b':' | b'.'));
        let written = literal.parse::<Ipv6Addr>().map(ipv6_text);
        if !shape || written.as_deref() != Ok(literal) {
            return false;
        }
        rest
    } else {
        let (name, rest) = text.split_at(text.find(':').unwrap_or(text.len()));
        if !host_name_ok(name) {
            return false;
        }
        let bare = name.strip_suffix('.').unwrap_or(name);
        let last = bare.rsplit('.').next().unwrap_or_default();
        if is_number_label(last) && !is_dotted_quad(name) {
            return false;
        }
        if !bare
            .split('.')
            .all(|l| !l.starts_with("xn--") || encoded_label(l))
        {
            return false;
        }
        rest
    };
    if rest.is_empty() {
        return true;
    }
    let Some(port) = rest.strip_prefix(':') else {
        return false;
    };
    (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
}

/// Why the Host header cannot be signed as it was sent, or None.
fn host_problem(host: &str, default: u16) -> Option<&'static str> {
    if !plain_host(host) {
        let lower = host.to_lowercase();
        return Some(if lower != host && plain_host(&lower) {
            DETAIL_HOST_CASE
        } else {
            DETAIL_HOST
        });
    }
    let port = match host.strip_prefix('[') {
        Some(inside) => inside.split_once("]:").map_or("", |(_, p)| p),
        None => host.split_once(':').map_or("", |(_, p)| p),
    };
    if port.len() > 1 && port.starts_with('0') {
        return Some(DETAIL_PORT_ZEROS);
    }
    (port.parse::<u16>() == Ok(default)).then_some(DETAIL_DEFAULT_PORT)
}

// ---------------------------------------------------------------------------
// The path, the query and the address
// ---------------------------------------------------------------------------

/// `text` with its escapes decoded once, or None when the bytes are not UTF-8.
fn decoded_once(text: &str) -> Option<String> {
    let raw = text.as_bytes();
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while at < raw.len() {
        if raw[at] == b'%' && at + 2 < raw.len() {
            if let (Some(a), Some(b)) = (hex(raw[at + 1]), hex(raw[at + 2])) {
                out.push((a * 16 + b) as u8);
                at += 3;
                continue;
            }
        }
        out.push(raw[at]);
        at += 1;
    }
    String::from_utf8(out).ok()
}

/// Whether every reader splits the path the same way.
fn plain_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut pieces: Vec<&str> = rest.split('/').collect();
    pieces.pop();
    !pieces.contains(&"") && !has_a_dot_part(path)
}

struct Request {
    method: String,
    /// The path as the router reads it, for the log.
    path: String,
    headers: Vec<(String, String)>,
}

impl Request {
    /// Every line of a header, joined as web servers join them.
    fn joined(&self, name: &str) -> Option<String> {
        let values: Vec<&str> = self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect();
        (!values.is_empty()).then(|| values.join(", "))
    }

    /// Whether the headers say a body comes with the request.
    fn announces_body(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                || (name.eq_ignore_ascii_case("content-length") && {
                    let digits = value.trim_matches([' ', '\t']);
                    digits.is_empty() || !digits.bytes().all(|b| b == b'0')
                })
        })
    }

    /// Whether the headers declare a body longer than `limit`.
    fn declares_more_than(&self, limit: u64) -> bool {
        self.joined("content-length").is_some_and(|v| {
            !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit())
                && v.parse::<u64>().map_or(true, |n| n > limit)
        })
    }
}

/// The server's own address as a URL writes it, from `{"host", "port"}`.
fn server_host(server: &Value, default: u16) -> Option<String> {
    let name = server.get("host")?.as_str()?;
    let port = u16::try_from(server.get("port")?.as_u64()?).ok()?;
    let name = match name.contains(':') {
        true => format!("[{}]", ipv6_text(name.parse().ok()?)),
        false => name.to_ascii_lowercase(),
    };
    Some(match port == default {
        true => name,
        false => format!("{name}:{port}"),
    })
}

/// The URL the request names, as the app's router reads it, and the path it
/// reads; or why there is none.
fn address(
    request: &Map<String, Value>,
    headers: &[(String, String)],
) -> Result<std::result::Result<(String, String), &'static str>> {
    let scheme = request
        .get("scheme")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"scheme\" must be a string"))?;
    let Some(default) = default_port(scheme) else {
        return Ok(Err(DETAIL_SCHEME));
    };
    let hosts: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .collect();
    let host = match hosts[..] {
        [host] => host.to_string(),
        [] => match request.get("server").and_then(|s| server_host(s, default)) {
            Some(host) => host,
            None => return Ok(Err(DETAIL_HOST)),
        },
        _ => return Ok(Err(DETAIL_HOST)),
    };
    if let Some(problem) = host_problem(&host, default) {
        return Ok(Err(problem));
    }
    let target = request
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"target\" must be a string"))?;
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    let route_path = match request.get("routePath") {
        None | Some(Value::Null) => match decoded_once(raw_path) {
            Some(path) => path,
            None => return Ok(Err(DETAIL_TARGET)),
        },
        Some(Value::String(path)) => path.clone(),
        Some(_) => return Err(bad("\"routePath\" must be a string or null")),
    };
    if !plain_path(&route_path) {
        return Ok(Err(DETAIL_TARGET));
    }
    let mut sent = url_text(raw_path, false);
    match decoded_once(&sent) {
        None => return Ok(Err(DETAIL_TARGET)),
        Some(seen) if seen != route_path => {
            // Something before the guard wrote the path again: sign what the
            // router reads.
            sent = url_text(&route_path.replace('%', "%25"), false);
        }
        Some(_) => {}
    }
    match decoded_once(raw_query) {
        Some(query) if !tail_has_a_dot_part(&format!("?{query}")) => {}
        _ => return Ok(Err(DETAIL_TARGET)),
    }
    let mut url = format!("{scheme}://{host}{sent}");
    if !raw_query.is_empty() {
        url.push('?');
        url.push_str(&url_text(raw_query, true));
    }
    Ok(Ok((url, route_path)))
}

/// The default resource of an HTTP request: the method, the URL and, for the
/// methods that carry one, the digest of the body.
fn http_resource(method: &str, url: &str, body: &[u8]) -> String {
    if BODY_BOUND.contains(&method) && (method != "DELETE" || !body.is_empty()) {
        let hex: String = Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        return format!("{method} {url}#sha256:{hex}");
    }
    format!("{method} {url}")
}

// ---------------------------------------------------------------------------
// The amount
// ---------------------------------------------------------------------------

/// The pairs of a query, decoded as a form is.
fn query_pairs(query: &str) -> Vec<(String, String)> {
    let plain = |t: &str| decoded_once(&t.replace('+', " ")).unwrap_or_default();
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (plain(k), plain(v))
        })
        .collect()
}

/// A path or query parameter's number.
fn text_number(text: &str) -> Option<Value> {
    let digits = |t: &str| (1..=300).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit());
    let ok = match text.split_once('.') {
        Some((a, b)) => digits(a) && digits(b),
        None => digits(text),
    };
    if !ok {
        return None;
    }
    match text.parse::<u64>() {
        Ok(whole) => Some(whole.into()),
        Err(_) => text.parse::<f64>().ok().map(Value::from),
    }
}

/// Whether a body may be read for an amount: JSON, or one whose sender did not
/// say what it is.
fn may_be_json(request: &Request) -> bool {
    let kind = request.joined("content-type").unwrap_or_default();
    let kind = kind
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    kind.is_empty() || kind == "text/plain" || kind == "application/json" || kind.ends_with("+json")
}

/// The members of the JSON object a body holds: none when it holds no object,
/// None when the next reader may read it another way.
fn members(body: &[u8]) -> Option<Map<String, Value>> {
    let text = std::str::from_utf8(body).ok()?;
    let start = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if !text.contains('\0') && !start.starts_with('{') {
        return Some(Map::new());
    }
    match crate::authority_state::parse_json_no_duplicates(text) {
        Ok(Value::Object(object)) => Some(object),
        _ => None,
    }
}

struct Spend<'a> {
    name: &'a str,
    asks_query: bool,
    in_path: bool,
    in_body: bool,
}

impl<'a> Spend<'a> {
    fn new(amount: &'a str, params: &Map<String, Value>, body_bound: bool) -> Self {
        let asks_query = amount.starts_with(QUERY);
        let name = amount.strip_prefix(QUERY).unwrap_or(amount);
        let in_path = !asks_query && params.contains_key(name);
        Spend {
            name,
            asks_query,
            in_path,
            in_body: !asks_query && !in_path && body_bound,
        }
    }

    /// What the request spends, read from one place only; `NOT_SAID` when it
    /// does not say it there once, as a number, or says it elsewhere too.
    fn read(
        &self,
        query: &str,
        params: &Map<String, Value>,
        sent: Option<&Map<String, Value>>,
    ) -> Value {
        let not_said = || Value::from(NOT_SAID);
        // total[]=5 counts too: some programs read it as total.
        let asked: Vec<(String, String)> = query_pairs(query)
            .into_iter()
            .filter(|(k, _)| k.split('[').next() == Some(self.name))
            .collect();
        let member = sent.and_then(|s| s.get(self.name));
        if self.in_body {
            return match member {
                Some(value) if asked.is_empty() && value.is_number() => value.clone(),
                _ => not_said(),
            };
        }
        if sent.is_none() || member.is_some() {
            return not_said();
        }
        if self.in_path && !self.asks_query {
            let value = params.get(self.name);
            return match (asked.is_empty(), value) {
                (true, Some(Value::Number(n))) => Value::Number(n.clone()),
                (true, Some(Value::String(t))) => text_number(t).unwrap_or_else(not_said),
                _ => not_said(),
            };
        }
        match &asked[..] {
            [(key, value)] if key == self.name => text_number(value).unwrap_or_else(not_said),
            _ => not_said(),
        }
    }
}

// ---------------------------------------------------------------------------
// httpCall
// ---------------------------------------------------------------------------

/// What the host has of the body.
enum Body {
    Unread,
    Gone,
    TooLarge,
    Bytes(Vec<u8>),
}

fn body_of(value: Option<&Value>) -> Result<Body> {
    Ok(match value {
        None => Body::Unread,
        Some(Value::String(s)) if s == "unread" => Body::Unread,
        Some(Value::String(s)) if s == "none" => Body::Bytes(Vec::new()),
        Some(Value::String(s)) if s == "gone" => Body::Gone,
        Some(Value::String(s)) if s == "tooLarge" => Body::TooLarge,
        Some(Value::Object(o)) => match o.get("b64").and_then(Value::as_str) {
            Some(text) => Body::Bytes(crate::did_webvh::base64_decode(text, "body")?),
            None => return Err(bad("\"body\" holds no \"b64\"")),
        },
        Some(_) => return Err(bad("\"body\" is not one this rule knows")),
    })
}

fn done(action: &str, reason: &str, detail: Option<&str>) -> Value {
    // The action is the route's own text. Nothing the caller sent is shown.
    let log = format!("DENY   -  -  {action}  {reason}");
    let mut decision = json!({"allowed": false, "reason": reason, "detail": detail, "log": log});
    if let Some(help) = help_for(reason, detail) {
        decision["help"] = help.into();
    }
    if let Some(code) = code_for(reason, detail) {
        decision["code"] = code.into();
    }
    json!({"next": "done", "decision": decision, "advice": []})
}

/// `{"fn": "httpCall", "policy": text (or "maxBytes": n), "action": ...,
/// "request": {...}, "route": {...}}` to one of `{"next": "body", "limit": n}`, `{"next":
/// "check", "credential", "call", "advice"}` or `{"next": "done",
/// "decision", "advice"}`.
///
/// `request` is `{"method", "scheme", "target" (path and query as sent),
/// "routePath" (what the router matched, or null), "headers": [[name,
/// value], ...], "server": {"host", "port"} | null, "body": "unread" |
/// "none" | "gone" | "tooLarge" | {"b64"}}`. `route` is `{"resource":
/// template | null, "params": {...}, "bindBody": bool, "amount": name |
/// "query:name" | null, "header", "livePassHeader"}`.
pub(crate) fn http_call_json(request: &Value) -> Result<Value> {
    let top = object(
        request,
        &["fn", "policy", "maxBytes", "action", "request", "route"],
    )?;
    let text = |map: &Map<String, Value>, name: &str| -> Result<String> {
        map.get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| bad(format!("\"{name}\" must be a string")))
    };
    let action = text(top, "action")?;
    // The longest credential and body: the host's `maxBytes`, or else the
    // policy's.
    let limit = match top.get("maxBytes") {
        Some(n) => n
            .as_u64()
            .ok_or_else(|| bad("\"maxBytes\" must be a number"))?,
        None => {
            crate::policy::load(&text(top, "policy")?, "policy")
                .map_err(|_| bad("the policy did not load"))?
                .credential
                .max_bytes
        }
    };
    let facts = object(
        top.get("request").unwrap_or(&Value::Null),
        &[
            "method",
            "scheme",
            "target",
            "routePath",
            "headers",
            "server",
            "body",
        ],
    )?;
    let route = object(
        top.get("route").unwrap_or(&Value::Null),
        &[
            "resource",
            "params",
            "bindBody",
            "amount",
            "header",
            "livePassHeader",
        ],
    )?;
    let headers: Vec<(String, String)> = facts
        .get("headers")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("\"headers\" must be a list"))?
        .iter()
        .map(|line| match line.as_array().map(Vec::as_slice) {
            Some([Value::String(n), Value::String(v)]) => Ok((n.clone(), v.clone())),
            _ => Err(bad("each header is a name and a value")),
        })
        .collect::<Result<_>>()?;
    let resource = match route.get("resource") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
        Some(_) => return Err(bad("\"resource\" must be text or null")),
    };
    let empty = Map::new();
    let params = match route.get("params") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(o)) => o,
        Some(_) => return Err(bad("\"params\" must be an object")),
    };
    let bind_body = match route.get("bindBody") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(bad("\"bindBody\" must be true or false")),
    };
    let amount = match route.get("amount") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() && s != QUERY => Some(s.as_str()),
        Some(_) => return Err(bad("\"amount\" takes a name")),
    };
    let header = match route.get("header") {
        None | Some(Value::Null) => "Vouch-Credential",
        Some(v) => v
            .as_str()
            .ok_or_else(|| bad("\"header\" must be a string"))?,
    };
    let live_pass_header = match route.get("livePassHeader") {
        None | Some(Value::Null) => "Vouch-Live-Pass",
        Some(v) => v
            .as_str()
            .ok_or_else(|| bad("\"livePassHeader\" must be a string"))?,
    };
    let seen = Request {
        method: text(facts, "method")?.to_uppercase(),
        path: String::new(),
        headers,
    };
    let (url, path) = match address(facts, &seen.headers)? {
        Ok(found) => found,
        Err(why) => return Ok(done(&action, REASON_INVALID_RESOURCE, Some(why))),
    };
    let seen = Request { path, ..seen };
    let method = seen.method.as_str();
    let body_bound = BODY_BOUND.contains(&method);
    let body = body_of(facts.get("body"))?;
    let ask = || json!({"next": "body", "limit": limit});

    // A body that the credential for this method does not cover.
    if resource.is_none() && bind_body && !body_bound {
        let came = match &body {
            _ if seen.announces_body() => true,
            Body::Unread => return Ok(ask()),
            Body::Gone => false,
            Body::TooLarge => true,
            Body::Bytes(b) => !b.is_empty(),
        };
        if came {
            return Ok(done(
                &action,
                REASON_INVALID_RESOURCE,
                Some(DETAIL_UNSIGNED_BODY),
            ));
        }
    }
    let credential = seen.joined(header);
    if credential.as_ref().is_some_and(|c| c.len() as u64 > limit) {
        return Ok(done(&action, REASON_NOT_READABLE, Some(DETAIL_TOO_LARGE)));
    }
    let live_pass = seen
        .joined(live_pass_header)
        .filter(|t| !t.is_empty() && t.len() as u64 <= limit)
        .and_then(|t| serde_json::from_str::<Value>(&t).ok());

    let spend = amount.map(|a| Spend::new(a, params, body_bound));
    let needs_body_for_resource = resource.is_none() && bind_body && body_bound;
    let needs_body_for_amount = spend.is_some() && may_be_json(&seen);
    if needs_body_for_resource || needs_body_for_amount {
        match &body {
            Body::TooLarge => return Ok(done(&action, REASON_BODY_TOO_LARGE, None)),
            _ if seen.declares_more_than(limit) => {
                return Ok(done(&action, REASON_BODY_TOO_LARGE, None))
            }
            Body::Bytes(b) if b.len() as u64 > limit => {
                return Ok(done(&action, REASON_BODY_TOO_LARGE, None))
            }
            Body::Unread => return Ok(ask()),
            _ => {}
        }
    }
    if needs_body_for_resource {
        // Code in front of the guard read the body and passed none on.
        let empty_but_announced =
            matches!(&body, Body::Bytes(b) if b.is_empty()) && seen.announces_body();
        if matches!(body, Body::Gone) || empty_but_announced {
            return Ok(done(
                &action,
                REASON_INVALID_RESOURCE,
                Some(DETAIL_BODY_MISSING),
            ));
        }
    }
    let bytes: &[u8] = match &body {
        Body::Bytes(b) => b,
        _ => &[],
    };

    let mut advice = Vec::new();
    let (value, error) = match resource {
        Some(template) if template.contains('{') => {
            match crate::call_text::fill_template(template, params) {
                Ok(filled) => (filled, None),
                Err(why) => (String::new(), Some(format!("TemplateError: {why}"))),
            }
        }
        Some(text) => (text.to_string(), None),
        None if !bind_body || !body_bound => (format!("{method} {url}"), None),
        None => (http_resource(method, &url, bytes), None),
    };
    if resource.is_some() && bind_body && body_bound {
        advice.push(format!(
            "a signature for {action} covers its resource and not the request's body or query. \
             Leave resource out, and it covers the whole request"
        ));
    }
    if let Some(template) = resource {
        let named = params
            .keys()
            .any(|k| template.contains(&format!("{{{k}}}")));
        if !params.is_empty() && !named {
            let first = params.keys().min().cloned().unwrap_or_default();
            advice.push(format!(
                "the resource '{template}' for {action} names none of the route's path \
                 parameters, so one signature covers the route whatever they hold. Name one in \
                 it, such as '{template}/{{{first}}}'"
            ));
        }
    }

    let mut call = Map::new();
    call.insert("action".into(), action.clone().into());
    call.insert(
        "resource".into(),
        match error {
            Some(_) => Value::Null,
            None => value.into(),
        },
    );
    if let Some(error) = error {
        call.insert("resourceError".into(), error.into());
    }
    if let Some(spend) = spend {
        let sent = match may_be_json(&seen) {
            true => members(bytes),
            false => Some(Map::new()),
        };
        let query = url.split_once('?').map_or("", |(_, q)| q);
        call.insert("amount".into(), spend.read(query, params, sent.as_ref()));
    }
    if let Some(pass) = live_pass.filter(|v| !v.is_null()) {
        call.insert("livePass".into(), pass);
    }
    call.insert(
        "logResource".into(),
        format!("{method} {}", seen.path).into(),
    );
    Ok(json!({"next": "check", "credential": credential, "call": call, "advice": advice}))
}

// ---------------------------------------------------------------------------
// httpAnswer
// ---------------------------------------------------------------------------

/// The HTTP status a refusal maps to.
fn status_for(reason: &str, detail: Option<&str>) -> u16 {
    let unavailable = [
        REASON_BUSY,
        REASON_BUSY_ISSUER,
        REASON_STATUS_UNAVAILABLE,
        REASON_GRANT_STATUS_UNAVAILABLE,
        REASON_AUDIT_NOT_WRITTEN,
    ];
    let unauthenticated = [
        REASON_NO_CREDENTIAL,
        REASON_NOT_READABLE,
        REASON_UNTRUSTED_ISSUER,
        REASON_DID_NOT_VERIFY,
        REASON_ALREADY_USED,
        REASON_REVOKED,
        REASON_SUSPENDED,
        REASON_GRANT_REVOKED,
        REASON_GRANT_SUSPENDED,
    ];
    if unavailable.contains(&reason) || detail == Some(DETAIL_STORE_UNAVAILABLE) {
        503
    } else if reason == REASON_BODY_TOO_LARGE
        || (reason == REASON_NOT_READABLE && detail == Some(DETAIL_TOO_LARGE))
    {
        413
    } else if unauthenticated.contains(&reason) {
        401
    } else {
        403
    }
}

/// `{"fn": "httpAnswer", "decision": {"reason", "detail"}, "action"}` to
/// `{"status", "contentType", "body"}`: the refusal to send back.
pub(crate) fn http_answer_for_json(request: &Value) -> Result<Value> {
    let top = object(request, &["fn", "decision", "action"])?;
    let decision = top
        .get("decision")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("\"decision\" must be an object"))?;
    let reason = decision
        .get("reason")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("a refusal has a reason"))?;
    let detail = decision.get("detail").and_then(Value::as_str);
    let action = top
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"action\" must be a string"))?;
    let mut body = Map::new();
    body.insert("error".into(), "refused".into());
    body.insert("reason".into(), reason.into());
    body.insert("tool".into(), action.into());
    if let Some(detail) = detail.filter(|d| !d.is_empty()) {
        body.insert("detail".into(), detail.into());
    }
    if let Some(code) = code_for(reason, detail) {
        body.insert("code".into(), code.into());
    }
    if let Some(help) = help_for(reason, detail) {
        body.insert("help".into(), help.into());
    }
    Ok(json!({
        "status": status_for(reason, detail),
        "contentType": "application/json",
        "body": Value::Object(body).to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amount_of(target: &str, body: &str, amount: &str, params: Value) -> Value {
        let policy = json!({
            "version": 1,
            "target": "api",
            "trust": {"allowAnyIssuer": true},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        });
        let answer = http_call_json(&json!({
            "fn": "httpCall",
            "policy": policy.to_string(),
            "action": "charge",
            "request": {
                "method": "POST",
                "scheme": "https",
                "target": target,
                "headers": [["Host", "api.example"], ["Content-Type", "application/json"]],
                "body": {"b64": base64(body)},
            },
            "route": {"amount": amount, "params": params},
        }))
        .unwrap();
        answer["call"]["amount"].clone()
    }

    fn base64(text: &str) -> String {
        use ::base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode(text)
    }

    #[test]
    fn an_amount_is_read_from_one_place_once() {
        let none = json!({});
        assert_eq!(amount_of("/c", r#"{"total":5}"#, "total", none.clone()), 5);
        assert_eq!(
            amount_of("/c?total=007", "{}", "query:total", none.clone()),
            7
        );
        assert_eq!(amount_of("/c", "{}", "total", json!({"total": "2.5"})), 2.5);
        for (target, body) in [
            ("/c?total=1", r#"{"total":5}"#),
            ("/c?total[]=1", r#"{"total":5}"#),
            ("/c", r#"{"total":5,"total":1}"#),
            ("/c", r#"{"total":"5"}"#),
            ("/c", r#"{}"#),
        ] {
            assert_eq!(
                amount_of(target, body, "total", none.clone()),
                NOT_SAID,
                "{target} {body}"
            );
        }
        assert_eq!(
            amount_of("/c?total=1&total=2", "{}", "query:total", none),
            NOT_SAID
        );
    }

    /// Every SDK takes the caller's workload from the client certificate
    /// alone, and counts on this: nothing in a request puts one in the call.
    #[test]
    fn a_request_never_names_the_workload() {
        let policy = json!({
            "version": 1,
            "target": "api",
            "trust": {"allowAnyIssuer": true},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        });
        let spiffe = "spiffe://example.org/agent";
        let answer = http_call_json(&json!({
            "fn": "httpCall",
            "policy": policy.to_string(),
            "action": "charge",
            "request": {
                "method": "POST",
                "scheme": "https",
                "target": "/c?peerSpiffeId=spiffe%3A%2F%2Fexample.org%2Fagent",
                "headers": [
                    ["Host", "api.example"],
                    ["Content-Type", "application/json"],
                    ["peerSpiffeId", spiffe],
                    ["X-Peer-Spiffe-Id", spiffe],
                ],
                "body": {"b64": base64(&format!(r#"{{"peerSpiffeId":"{spiffe}","total":5}}"#))},
            },
            "route": {"amount": "total", "params": {"peerSpiffeId": spiffe}},
        }))
        .unwrap();
        let call = answer["call"].as_object().expect(&answer.to_string());
        assert!(!call.contains_key("peerSpiffeId"), "{call:?}");
        assert_eq!(call["amount"], 5);
    }
}
