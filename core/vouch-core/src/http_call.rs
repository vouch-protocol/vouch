//! One HTTP request as a server received it, read the way the Python
//! reference (`vouch.guard.fastapi` and `vouch.guard._resource`) reads it.
//!
//! The host hands over the facts it got from its web server: the method, the
//! scheme, the request target as sent, every header line, and, when asked,
//! the body. `httpCall` answers with the credential and the call for `step`,
//! or with a refusal made before any check. `httpAnswer` turns a decision
//! into the status and the body to send back. Nothing is read from a socket
//! here.

use std::borrow::Cow;
use std::collections::HashSet;
use std::net::Ipv6Addr;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::call_text::{folded, other_spelling, template_problem};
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
use crate::http_body::{self, BodyProofs};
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
const DETAIL_BODY_TYPE: &str = "the guard cannot look for the amount in a body of this type";
const DETAIL_TOO_MANY: &str = "the request's query or form has more than 500 parts";
const DETAIL_OVER_PATH: &str =
    "a query or form field of the request may change what its path names";
const DETAIL_METHOD_HEADER: &str = "a header of the request names another method than its own";

/// HTTP methods whose request body is part of the resource by default.
const BODY_BOUND: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

/// Headers that some servers take the method from, in place of the request's own.
const METHOD_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// `amount: "query:total"`: the handler reads `total` from the query.
const QUERY: &str = "query:";
/// `amount: "body:total"`: the handler reads `total` from the JSON body.
const IN_BODY: &str = "body:";
/// `amount: "path:total"`: the handler reads the path parameter `total`.
const IN_PATH: &str = "path:";
/// The most parts a query or a form may have beside an amount. Servers stop
/// reading after a number of them, some at 1000, and the rest never reaches the
/// handler.
const MOST_PARTS: usize = 500;
/// The deepest a JSON body may nest, and the longest a whole number in it may
/// be. Not every reader takes more.
const DEEPEST: usize = 256;
const LONGEST_NUMBER: usize = 4300;
/// What an amount that the request does not say once, as a number, is sent
/// as. The check refuses it.
const NOT_SAID: &str = "not said";

/// The header that carries the session proof of a call under a job card.
const SESSION_PROOF_HEADER: &str = "Vouch-Session-Proof";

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

/// Whether each `%` starts an escape of two hex digits. Readers differ about
/// any other one, such as `%u0074`.
fn whole_escapes(text: &str) -> bool {
    text.split('%').skip(1).all(|rest| {
        let digits = rest.as_bytes().get(..2);
        digits.is_some_and(|d| d.iter().all(u8::is_ascii_hexdigit))
    })
}

/// Whether every reader splits the path the same way. Some drop a `;` and what
/// follows it, which leaves nothing of a part that starts with one.
fn plain_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut pieces: Vec<&str> = rest.split('/').collect();
    if pieces.iter().any(|piece| piece.starts_with(';')) {
        return false;
    }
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
        self.joined("transfer-encoding").is_some() || self.states_a_length()
    }

    /// Whether the headers give the body a length other than 0.
    fn states_a_length(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-length") && {
                let digits = value.trim_matches([' ', '\t']);
                digits.is_empty() || !digits.bytes().all(|b| b == b'0')
            }
        })
    }

    /// Whether a header names another method than the request's own. It may say
    /// its own more than once.
    fn names_another_method(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            METHOD_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h))
                && value.split(',').any(|said| {
                    !said
                        .trim_matches([' ', '\t'])
                        .eq_ignore_ascii_case(&self.method)
                })
        })
    }

    /// Whether the headers call the body a form.
    fn is_a_form(&self) -> bool {
        let said = self.joined("content-type").unwrap_or_default();
        let said = said.to_ascii_lowercase();
        said.contains("form-urlencoded") || said.contains("multipart/")
    }

    /// Whether the body is one multipart form, not packed, in letters that every
    /// reader takes for the same ones.
    fn is_plain_multipart(&self) -> bool {
        let said = self.joined("content-type").unwrap_or_default();
        let said = said.to_ascii_lowercase();
        said.starts_with("multipart/form-data") && !said.contains("charset") && !self.packed()
    }

    /// The boundary of a multipart form, or nothing when the header does not say
    /// it once and plainly.
    fn boundary(&self) -> String {
        let said = self.joined("content-type").unwrap_or_default();
        let low = said.to_ascii_lowercase();
        if low.matches("boundary").count() != 1 {
            return String::new();
        }
        let Some((before, _)) = low.split_once("boundary=") else {
            return String::new();
        };
        let after = &said[before.len() + "boundary=".len()..];
        let name = match after.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or_default(),
            None => after.split([';', ' ', '\t']).next().unwrap_or_default(),
        };
        match name.contains(['\\', '"', '\'', '%']) {
            true => String::new(),
            false => name.to_string(),
        }
    }

    /// Whether the body is packed, with gzip say.
    fn packed(&self) -> bool {
        self.joined("content-encoding").is_some_and(|v| {
            let v = v.trim_matches([' ', '\t']);
            !v.is_empty() && !v.eq_ignore_ascii_case("identity")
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

/// The path and query of a target. A client may also send the whole URL as the
/// target, as it does to a proxy. It must then name the same host, or there is
/// none.
fn without_host<'a>(target: &'a str, host: &str) -> Option<&'a str> {
    let Some(rest) = ["http://", "https://"]
        .iter()
        .find_map(|scheme| target.strip_prefix(scheme))
    else {
        return target.starts_with('/').then_some(target);
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    (&rest[..end] == host).then_some(&rest[end..])
}

/// The URL the client asked for, and its path decoded once; or why there is
/// none. `routePath` is what the router matched. A router that a prefix was
/// taken off for, such as a mounted one, sees the end of the path. One that
/// sees anything else was handed another request, so there is no URL. With
/// `spends`, an amount may be in the query, so each `%` there has to start an
/// escape too.
fn address(
    request: &Map<String, Value>,
    headers: &[(String, String)],
    spends: bool,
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
    let Some(target) = without_host(target, &host) else {
        return Ok(Err(DETAIL_TARGET));
    };
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    if !whole_escapes(raw_path) || (spends && !whole_escapes(raw_query)) {
        return Ok(Err(DETAIL_TARGET));
    }
    let raw_path = if raw_path.is_empty() { "/" } else { raw_path };
    let Some(path) = decoded_once(raw_path) else {
        return Ok(Err(DETAIL_TARGET));
    };
    let routed = match request.get("routePath") {
        None | Some(Value::Null) => true,
        // Some routers, such as ASP.NET Core's, leave a `/` in an escape as it is.
        Some(Value::String(seen)) => {
            path.ends_with(seen.as_str())
                || decoded_once(&raw_path.replace("%2F", "%252F").replace("%2f", "%252f"))
                    .is_some_and(|kept| kept.ends_with(seen.as_str()))
        }
        Some(_) => return Err(bad("\"routePath\" must be a string or null")),
    };
    if !routed || !plain_path(&path) {
        return Ok(Err(DETAIL_TARGET));
    }
    let mut sent = url_text(raw_path, false);
    if decoded_once(&sent).as_deref() != Some(path.as_str()) {
        sent = url_text(&path.replace('%', "%25"), false);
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
    Ok(Ok((url, path)))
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

/// The parts of a name, without letter case: `order[total]` and `order.total`
/// are both `order` and `total`. Many programs read such a name as a member
/// inside another, and some end a name at a zero character. Many also drop the
/// spaces, control characters and byte order marks around one, and some the `?`
/// that a second one leaves at the start of a query.
fn name_parts(name: &str) -> Vec<String> {
    folded(name)
        .split(['[', ']', '.', '\0'])
        .map(|part| {
            part.trim_matches(|c: char| c <= ' ' || c == '?' || around(c))
                .to_string()
        })
        .filter(|part| !part.is_empty())
        .collect()
}

/// White space, and what some readers drop as if it were.
fn around(c: char) -> bool {
    c <= ' ' || c.is_whitespace() || c == '\u{feff}'
}

/// Whether a text is in more than [`MOST_PARTS`] parts, empty ones too.
fn too_many_parts(text: &[u8]) -> bool {
    text.iter().filter(|b| **b == b'&').count() >= MOST_PARTS
}

/// Whether some reader may take `said` for `name`.
fn reads_as(name: &str, said: &str) -> bool {
    let (want, parts) = (name_parts(name), name_parts(said));
    folded(name) == folded(said)
        || (!want.is_empty() && parts.windows(want.len()).any(|some| some == want))
}

/// A name in `held` that some reader may take for `name`, and that is not
/// `name` itself.
fn other_name(name: &str, held: &Map<String, Value>) -> bool {
    held.keys().any(|said| said != name && reads_as(name, said))
}

/// Each name in a query or a form that some reader may take for `name`. Some
/// split the pairs at `;` too. A name that is no text, or still holds a `%`
/// once decoded, counts: a second decoding could give any name.
fn said_in_pairs(name: &str, text: &str) -> Vec<String> {
    text.split(['&', ';'])
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let said = pair.split_once('=').map_or(pair, |(said, _)| said);
            decoded_once(&said.replace('+', " ")).unwrap_or_else(|| "\u{fffd}".into())
        })
        .filter(|said| said.contains(['%', '\u{fffd}']) || reads_as(name, said))
        .collect()
}

/// Whether a path says `name` beside a part, as in `/pay/5;total=6`.
fn said_in_path(name: &str, path: &str) -> bool {
    path.split('/')
        .filter_map(|part| part.split_once(';'))
        .any(|(_, pairs)| !said_in_pairs(name, pairs).is_empty())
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

/// What the sender says a body is.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// JSON, or a body whose sender did not say what it is.
    Json,
    /// `total=5&note=x`.
    Form,
    /// Two types at once, so the next reader may pick the other one.
    Two,
    /// An upload, XML, or text in letters other than UTF-8, say. The guard
    /// does not look into it.
    Other,
}

fn kind_of(request: &Request) -> Kind {
    let said = request.joined("content-type").unwrap_or_default();
    if said.contains(',') {
        return Kind::Two;
    }
    let said = said.to_ascii_lowercase();
    let mut parts = said.split(';').map(str::trim);
    let kind = parts.next().unwrap_or_default();
    // Latin letters write every name in ASCII as UTF-8 does, and the body still
    // has to be UTF-8.
    let utf8 = parts
        .filter(|part| part.starts_with("charset"))
        .all(|part| {
            let letters = part.split_once('=').map_or("", |(_, v)| v);
            matches!(
                letters.trim().trim_matches('"'),
                "utf-8" | "utf8" | "us-ascii" | "iso-8859-1" | "latin1" | "windows-1252"
            )
        });
    match kind {
        _ if !utf8 => Kind::Other,
        "" | "text/plain" | "application/json" | "text/json" => Kind::Json,
        "application/x-www-form-urlencoded" if !request.packed() => Kind::Form,
        other if other.ends_with("+json") => Kind::Json,
        _ => Kind::Other,
    }
}

/// Whether a reader that takes comments or odd white space may find JSON in a
/// text that is not declared to be an object.
fn may_be_an_object(text: &str) -> bool {
    let start = text.trim_start_matches(around);
    ["{", "//", "/*"].iter().any(|s| start.starts_with(s))
}

/// The members of the JSON object a body holds: none when it holds no object,
/// None when the next reader may read it another way. A byte order mark at the
/// start is no part of the JSON: a reader drops it or takes no such body. Only
/// numbers keep their value.
fn members(body: &[u8], packed: bool) -> Option<Map<String, Value>> {
    let text = std::str::from_utf8(body).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !text.contains('\0') && !may_be_an_object(text) {
        // A packed body holds what the next reader unpacks.
        return (!packed || text.is_empty()).then(Map::new);
    }
    let mut reader = JsonText { text, at: 0 };
    let held = reader.object(0)?;
    reader.space();
    (reader.at == text.len()).then_some(())?;
    held.into_iter()
        .map(|(name, value)| Some((String::from_utf16(&name).ok()?, value)))
        .collect()
}

/// A reader of a body's JSON that takes what servers take, and nothing else: a
/// number of any size, half of a surrogate pair in a text, and lists inside
/// lists. A name twice in one object is refused, as readers differ about it.
struct JsonText<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> JsonText<'a> {
    fn next(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.next(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn take(&mut self, byte: u8) -> Option<()> {
        self.space();
        (self.next()? == byte).then(|| self.at += 1)
    }

    /// The members of the object that starts here.
    fn object(&mut self, depth: usize) -> Option<Vec<(Vec<u16>, Value)>> {
        self.take(b'{')?;
        let (mut held, mut seen) = (Vec::new(), HashSet::new());
        self.space();
        if self.next()? == b'}' {
            self.at += 1;
            return Some(held);
        }
        loop {
            self.space();
            let name = self.string()?;
            seen.insert(name.clone()).then_some(())?;
            self.take(b':')?;
            held.push((name, self.value(depth + 1)?));
            self.space();
            self.at += 1;
            match self.text.as_bytes().get(self.at - 1)? {
                b',' => {}
                b'}' => return Some(held),
                _ => return None,
            }
        }
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        self.space();
        match self.next()? {
            b'{' | b'[' if depth >= DEEPEST => None,
            b'{' => self.object(depth).map(|_| Value::Null),
            b'[' => {
                self.at += 1;
                self.space();
                if self.next()? == b']' {
                    self.at += 1;
                    return Some(Value::Null);
                }
                loop {
                    self.value(depth + 1)?;
                    self.space();
                    self.at += 1;
                    match self.text.as_bytes().get(self.at - 1)? {
                        b',' => {}
                        b']' => return Some(Value::Null),
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(|_| Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => {
                let word = ["true", "false", "null"]
                    .into_iter()
                    .find(|word| self.text[self.at..].starts_with(word))?;
                self.at += word.len();
                Some(Value::Null)
            }
        }
    }

    /// A number, or null for one that is not finite.
    fn number(&mut self) -> Option<Value> {
        let start = self.at;
        let digits = |me: &mut Self| {
            let from = me.at;
            while matches!(me.next(), Some(b'0'..=b'9')) {
                me.at += 1;
            }
            me.at - from
        };
        if self.next() == Some(b'-') {
            self.at += 1;
        }
        let zero = self.next() == Some(b'0');
        let whole = digits(self);
        if whole == 0 || (zero && whole > 1) {
            return None;
        }
        let mut decimal = false;
        if self.next() == Some(b'.') {
            self.at += 1;
            decimal = true;
            (digits(self) > 0).then_some(())?;
        }
        if matches!(self.next(), Some(b'e' | b'E')) {
            self.at += 1;
            decimal = true;
            if matches!(self.next(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            (digits(self) > 0).then_some(())?;
        }
        if !decimal && whole > LONGEST_NUMBER {
            return None;
        }
        Some(serde_json::from_str(&self.text[start..self.at]).unwrap_or_default())
    }

    /// A text, as the UTF-16 units most readers hold it in.
    fn string(&mut self) -> Option<Vec<u16>> {
        (self.next()? == b'"').then(|| self.at += 1)?;
        let mut out = Vec::new();
        loop {
            let c = self.text[self.at..].chars().next()?;
            self.at += c.len_utf8();
            match c {
                '"' => return Some(out),
                '\0'..='\x1f' => return None,
                '\\' => {
                    let escape = self.next()?;
                    self.at += 1;
                    out.push(u16::from(match escape {
                        b'"' | b'\\' | b'/' => escape,
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'u' => {
                            let hex = self.text.get(self.at..self.at + 4)?;
                            hex.bytes().all(|b| b.is_ascii_hexdigit()).then_some(())?;
                            self.at += 4;
                            out.push(u16::from_str_radix(hex, 16).ok()?);
                            continue;
                        }
                        _ => return None,
                    }));
                }
                c => out.extend_from_slice(c.encode_utf16(&mut [0; 2])),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Fields that some frameworks take before the path
// ---------------------------------------------------------------------------

type Fields<'a> = Vec<(Cow<'a, str>, Cow<'a, str>)>;

/// The fields of a form, each with its value: None when the next reader may
/// read it another way. Another body has none. A file in an upload need not be
/// text: bytes that are none become `\u{fffd}`, which `over_path` refuses in a
/// name.
fn form_fields<'a>(request: &Request, body: &'a [u8]) -> Option<Fields<'a>> {
    if body.is_empty() || !request.is_a_form() {
        return Some(Vec::new());
    }
    let owned = |fields: Fields| -> Fields<'a> {
        let own = |t: Cow<str>| Cow::Owned(t.into_owned());
        fields.into_iter().map(|(n, v)| (own(n), own(v))).collect()
    };
    match kind_of(request) {
        Kind::Form => Some(pairs_of(&String::from_utf8_lossy(body))),
        Kind::Other if request.is_plain_multipart() => match String::from_utf8_lossy(body) {
            Cow::Borrowed(text) => multipart_fields(text, &request.boundary()),
            Cow::Owned(text) => multipart_fields(&text, &request.boundary()).map(owned),
        },
        _ => None,
    }
}

/// The pairs of a query or a form, split at `;` too. A name or a value that is
/// no text is given as one no path holds.
fn pairs_of(text: &str) -> Fields<'static> {
    let plain = |t: &str| decoded_once(&t.replace('+', " ")).unwrap_or_else(|| "\u{fffd}".into());
    text.split(['&', ';'])
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| (plain(name).into(), plain(value).into()))
        .collect()
}

/// The fields of a multipart form. Every `Content-Disposition` line counts,
/// wherever it is, so that no other reading of the body finds one more. The value
/// of a part in letters other than UTF-8 is `\u{fffd}`: a server that decodes it
/// reads something else than the guard.
fn multipart_fields<'a>(text: &'a str, boundary: &str) -> Option<Fields<'a>> {
    // Letters keep their places: only ASCII ones change.
    let low = text.to_ascii_lowercase();
    let (mut out, mut at) = (Vec::new(), 0);
    for _ in 0..=MOST_PARTS {
        let Some(found) = low[at..].find("content-disposition") else {
            return Some(out);
        };
        at += found;
        // The headers of a part end at an empty line.
        let (end, blank) = ["\r\n\r\n", "\n\n"]
            .iter()
            .filter_map(|blank| text[at..].find(blank).map(|end| (at + end, blank.len())))
            .min()?;
        let head = &text[at..end];
        let value = text[end + blank..].split("\r\n--").next()?;
        // The other headers of the part may come before this one, so all that
        // follows the line that starts the part counts, or when that line is
        // not clear, all that follows the last empty line.
        let before = &text[..at];
        let blank_line = before.rfind("\r\n\r\n");
        let line = format!("\r\n--{boundary}\r\n");
        let first = (!boundary.is_empty())
            .then(|| before.rfind(&line))
            .flatten();
        let part = &low[first.max(blank_line).unwrap_or(0)..end];
        let value = match letters_of(part) {
            // Many servers end the headers at `\r\n\r\n` alone.
            _ if blank == "\n\n".len() => "\u{fffd}",
            Letters::Utf8 => value,
            Letters::Ascii if value.is_ascii() => value,
            _ => "\u{fffd}",
        };
        for (from, _) in low[at..end].match_indices("name") {
            let before = head[..from].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-') {
                continue; // filename=
            }
            let said = head[from + 4..].trim_start();
            if said.starts_with(['*', '\u{fffd}']) {
                return None;
            }
            let Some(said) = said.strip_prefix('=') else {
                continue;
            };
            let said = said.trim_start();
            let name = match said.strip_prefix('"') {
                Some(quoted) => quoted.split_once('"')?.0,
                None => said.split([';', ' ', '\t', '\r', '\n']).next()?,
            };
            if name.contains(['\\', '%', '\'', '\r', '\n']) || name.contains("=?") {
                return None;
            }
            out.push((name.into(), value.into()));
        }
        at = end;
    }
    None
}

#[derive(PartialEq)]
enum Letters {
    Utf8,
    Ascii,
    Other,
}

/// The letters that the headers of a part, in lower case, say its value is in.
fn letters_of(headers: &str) -> Letters {
    let mut found = Letters::Utf8;
    for said in headers.split("charset").skip(1) {
        let said = said.trim_start().strip_prefix('=').map(str::trim_start);
        let said = said.map(|t| t.strip_prefix('"').unwrap_or(t));
        let name = said.and_then(|t| t.split(['"', ';', ' ', '\t', '\r', '\n']).next());
        match name {
            Some("utf-8" | "utf8") => {}
            Some("us-ascii") => found = Letters::Ascii,
            _ => return Letters::Other,
        }
    }
    found
}

/// Whether a field may take the place of a path parameter that `names` lists,
/// with another value than the path's, or one that cannot be read clearly.
fn over_path(fields: &Fields, names: &[&str], params: &Map<String, Value>) -> bool {
    fields.iter().any(|(said, value)| {
        said.contains(['%', '\u{fffd}'])
            || names.iter().any(|name| {
                let held = match params.get(*name) {
                    Some(Value::String(text)) => text.clone(),
                    Some(other) => other.to_string(),
                    None => return false,
                };
                reads_as(name, said) && (held != *value || value.contains('\u{fffd}'))
            })
    })
}

/// Where the handler reads what the request spends.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// For `path:name`, and for a plain `name` that is a path parameter.
    Path,
    /// For `query:name`, and for a plain `name` that is no path parameter when
    /// the method, such as GET, carries no body.
    Query,
    /// For `body:name`, and for a plain `name` that is no path parameter.
    Body,
    /// `path:name` when no path parameter has that name, or `body:name` for a
    /// method that carries no body.
    Nowhere,
}

struct Spend<'a> {
    name: &'a str,
    place: Place,
    /// Whether the body is looked into: where the amount is, or for a second
    /// one that the handler could take in its place.
    looks: bool,
}

impl<'a> Spend<'a> {
    fn new(
        amount: &'a str,
        params: &Map<String, Value>,
        body_bound: bool,
        body_has_none: bool,
    ) -> Self {
        let (place, name) = if let Some(name) = amount.strip_prefix(QUERY) {
            (Place::Query, name)
        } else if let Some(name) = amount.strip_prefix(IN_BODY) {
            (Place::Body, name)
        } else if let Some(name) = amount.strip_prefix(IN_PATH) {
            (Place::Path, name)
        } else if params.contains_key(amount) {
            (Place::Path, amount)
        } else if !body_bound {
            (Place::Query, amount)
        } else if body_has_none {
            (Place::Path, amount)
        } else {
            (Place::Body, amount)
        };
        let place = match place {
            Place::Path if !params.contains_key(name) => Place::Nowhere,
            Place::Body if !body_bound => Place::Nowhere,
            _ => place,
        };
        let looks = match place {
            Place::Nowhere => false,
            Place::Body => true,
            Place::Path | Place::Query => !body_has_none,
        };
        Spend { name, place, looks }
    }

    /// Whether the body's text is needed.
    fn reads_body(&self, kind: Kind) -> bool {
        self.looks && (kind == Kind::Json || (kind == Kind::Form && self.place != Place::Body))
    }

    /// What the request spends, read from one place only; None when it does
    /// not say it there once, as a number, or says it elsewhere too.
    fn read(
        &self,
        request: &Request,
        query: &str,
        params: &Map<String, Value>,
        kind: Kind,
        body: &[u8],
    ) -> Option<Value> {
        let sent = match kind {
            _ if !self.looks => Map::new(),
            Kind::Json => members(body, request.packed())?,
            Kind::Form => {
                let form = std::str::from_utf8(body).ok()?;
                // Some readers go by what the body looks like.
                let start = form.trim_start_matches(around);
                if may_be_an_object(form)
                    || start.starts_with('[')
                    || !said_in_pairs(self.name, form).is_empty()
                {
                    return None;
                }
                Map::new()
            }
            Kind::Two => return None,
            Kind::Other => Map::new(),
        };
        if other_name(self.name, &sent)
            || other_name(self.name, params)
            || said_in_path(self.name, &request.path)
        {
            return None;
        }
        let asked = said_in_pairs(self.name, query);
        match (
            self.place,
            &asked[..],
            sent.get(self.name),
            params.get(self.name),
        ) {
            (Place::Body, [], Some(Value::Number(n)), None)
            | (Place::Path, [], None, Some(Value::Number(n))) => Some(Value::Number(n.clone())),
            (Place::Path, [], None, Some(Value::String(t))) => text_number(t),
            (Place::Query, [said], None, None) if said == self.name => query_pairs(query)
                .iter()
                .find(|(k, _)| k == self.name)
                .and_then(|(_, v)| text_number(v)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// httpCall
// ---------------------------------------------------------------------------

/// What the host has of the body.
enum Body {
    Unread,
    /// The host has no way to read it.
    Gone,
    /// It could not be read to its end.
    Failed,
    TooLarge,
    Bytes(Vec<u8>),
}

fn body_of(value: Option<&Value>) -> Result<Body> {
    Ok(match value {
        None => Body::Unread,
        Some(Value::String(s)) if s == "unread" => Body::Unread,
        Some(Value::String(s)) if s == "none" => Body::Bytes(Vec::new()),
        Some(Value::String(s)) if s == "gone" => Body::Gone,
        Some(Value::String(s)) if s == "failed" => Body::Failed,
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

/// A route's resource, filled from its path parameters.
fn route_resource(
    template: &str,
    params: &Map<String, Value>,
) -> std::result::Result<String, String> {
    for field in crate::call_text::field_names(template) {
        if let Some(other) = other_spelling(field, params) {
            return Err(format!(
                "the argument '{other}' differs from {{{field}}} only in letter case"
            ));
        }
    }
    crate::call_text::fill_template(template, params)
}

/// Why a route could not work for any request, or None: its resource template
/// or the name of its amount. The server's owner reads this, never a caller.
pub(crate) fn route_problem(resource: Option<&str>, amount: Option<&str>) -> Option<String> {
    if matches!(amount, Some("" | QUERY | IN_BODY | IN_PATH)) {
        return Some(
            "amount takes a name, path:name for a path parameter, body:name for a member of the \
             JSON body, or query:name"
                .into(),
        );
    }
    resource.and_then(template_problem)
}

/// `{"fn": "httpRoute", "resource": template | null, "amount": name |
/// "path:name" | "body:name" | "query:name" | null}` to `{"problem": why |
/// null}`. An SDK asks when a route is made, so that a mistake shows before the first request.
pub(crate) fn http_route_json(request: &Value) -> Result<Value> {
    let top = object(request, &["fn", "resource", "amount"])?;
    let text = |name: &str| match top.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(bad(format!("\"{name}\" must be text or null"))),
    };
    Ok(json!({"problem": route_problem(text("resource")?, text("amount")?)}))
}

/// `{"fn": "httpCall", "policy": text (or "maxBytes": n), "action": ...,
/// "request": {...}, "route": {...}}` to one of `{"next": "body", "limit": n}`, `{"next":
/// "check", "credential", "call", "advice"}` or `{"next": "done",
/// "decision", "advice"}`.
///
/// `request` is `{"method", "scheme", "target" (path and query as sent),
/// "routePath" (what the router matched, the end of the target's path, or
/// null), "headers": [[name, value], ...], "server": {"host", "port"} | null,
/// "body": "unread" | "none" | "gone" (the host has no way to read it) |
/// "failed" (it could not be read) | "tooLarge" | {"b64"}}`. `route` is
/// `{"resource": template | null, "params": {...}, "bindBody": bool,
/// "amount": name | "path:name" | "body:name" | "query:name" | null,
/// "bodyCredential": bool, "bodyHasNoAmount": bool, "overPath": ["form", "query"], "amountLine",
/// "header", "livePassHeader"}`. A plain `amount` is the path parameter of that name in
/// `params`, or else a member of the JSON body, or of the query when the method
/// carries no body. With a prefix it is in that place and nowhere else.
/// `amountLine` is the line an owner writes to set the amount in the host's
/// language, with `{}` where its text goes.
/// `overPath` says what the host's framework may read before the path: a field
/// there that names a part of the resource has to agree with the path. With
/// `bodyHasNoAmount`, the owner says that the handler never takes the amount
/// from the body: a plain name is then a path parameter, and the guard does not
/// look into the body for a second one.
///
/// A JSON body of a method that carries one may hold the credential, the live
/// pass and the session proof, in place of the headers ([`http_body`]). The
/// guard looks there where the signature covers the body. On any other route it
/// looks only with `bodyCredential`, and then refuses a body it cannot read
/// whole as JSON. `lookedInBody` in the answer says whether it looked.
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
            "bodyHasNoAmount",
            "bodyCredential",
            "overPath",
            "amountLine",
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
    if let Some(problem) = resource.and_then(template_problem) {
        return Err(bad(problem));
    }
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
        Some(Value::String(s)) if route_problem(None, Some(s)).is_none() => Some(s.as_str()),
        Some(_) => return Err(bad("\"amount\" takes a name")),
    };
    let body_has_none = match route.get("bodyHasNoAmount") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(bad("\"bodyHasNoAmount\" must be true or false")),
    };
    let in_body_too = match route.get("bodyCredential") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(bad("\"bodyCredential\" must be true or false")),
    };
    let over = |name: &str| {
        let said = route.get("overPath").and_then(Value::as_array);
        said.is_some_and(|said| said.iter().any(|s| s == name))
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
    let (url, path) = match address(facts, &seen.headers, amount.is_some())? {
        Ok(found) => found,
        Err(why) => return Ok(done(&action, REASON_INVALID_RESOURCE, Some(why))),
    };
    let seen = Request { path, ..seen };
    if seen.names_another_method() {
        return Ok(done(
            &action,
            REASON_INVALID_RESOURCE,
            Some(DETAIL_METHOD_HEADER),
        ));
    }
    let method = seen.method.as_str();
    let body_bound = BODY_BOUND.contains(&method);
    let query = url.split_once('?').map_or("", |(_, q)| q);
    if amount.is_some() && too_many_parts(query.as_bytes()) {
        return Ok(done(
            &action,
            REASON_INVALID_RESOURCE,
            Some(DETAIL_TOO_MANY),
        ));
    }
    let spend = amount.map(|a| Spend::new(a, params, body_bound, body_has_none));
    let looks = spend.as_ref().is_some_and(|s| s.looks);
    let body = body_of(facts.get("body"))?;
    let ask = || json!({"next": "body", "limit": limit});

    // A body that the credential for this method does not cover, or that many
    // servers and libraries drop, so that nobody can tell what it says.
    let may_hold_one = amount.is_some() && !body_has_none;
    if !body_bound && ((resource.is_none() && bind_body) || may_hold_one || in_body_too) {
        let came = match &body {
            _ if seen.announces_body() => true,
            Body::Unread => return Ok(ask()),
            Body::Failed => {
                return Ok(done(
                    &action,
                    REASON_INVALID_RESOURCE,
                    Some(DETAIL_BODY_MISSING),
                ))
            }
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
    let mut credential = seen.joined(header);
    if credential.as_ref().is_some_and(|c| c.len() as u64 > limit) {
        return Ok(done(&action, REASON_NOT_READABLE, Some(DETAIL_TOO_LARGE)));
    }
    let json_header = |name: &str| {
        seen.joined(name)
            .filter(|t| !t.is_empty() && t.len() as u64 <= limit)
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .filter(|v| !v.is_null())
    };
    let mut live_pass = json_header(live_pass_header);
    let mut session_proof = json_header(SESSION_PROOF_HEADER);

    let needs_body_for_resource = resource.is_none() && bind_body && body_bound;
    let kind = kind_of(&seen);
    let needs_body_for_amount = spend.as_ref().is_some_and(|s| s.reads_body(kind));
    // The path parameters that say what the request acts on, where the
    // signature does not cover the body or the query.
    let acts_on: Vec<&str> = match resource {
        Some(template) => crate::call_text::field_names(template),
        None if !bind_body => params.keys().map(String::as_str).collect(),
        None => Vec::new(),
    };
    let needs_form = over("form") && !acts_on.is_empty() && seen.is_a_form();
    // A JSON body may carry the proofs. Where the signature does not cover the
    // body, it may be an upload of any size, which the handler reads for
    // itself. So there the guard looks only when the route says so.
    let whole = body_bound && in_body_too && !needs_body_for_resource;
    let looks_in_body = needs_body_for_resource || whole;
    if body_bound && !looks_in_body && credential.is_none() {
        return Ok(done(
            &action,
            REASON_NO_CREDENTIAL,
            Some(http_body::DETAIL_BODY_NOT_READ),
        ));
    }
    if looks_in_body || needs_body_for_amount || needs_form {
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
    // Code in front of the guard read the body and passed none on, or the
    // body did not come whole.
    let missing = match &body {
        Body::Failed => looks_in_body || needs_body_for_amount || needs_form,
        Body::Gone => {
            looks_in_body || ((needs_body_for_amount || needs_form) && seen.announces_body())
        }
        Body::Bytes(b) => looks_in_body && b.is_empty() && seen.announces_body(),
        _ => false,
    };
    if missing {
        return Ok(done(
            &action,
            REASON_INVALID_RESOURCE,
            Some(DETAIL_BODY_MISSING),
        ));
    }
    // The credential signs the other members of a body that carries it.
    let mut signed_text = None;
    if let (true, Body::Bytes(sent)) = (looks_in_body, &body) {
        let found = match core::str::from_utf8(sent) {
            Ok(_) if whole && seen.packed() => Err(http_body::DETAIL_BODY_NOT_JSON),
            Ok(text) if whole => http_body::read_whole(text),
            Err(_) if whole => Err(http_body::DETAIL_BODY_NOT_JSON),
            Ok(text) => http_body::read(text),
            Err(_) => Ok(BodyProofs::None),
        };
        match found {
            Err(why) => return Ok(done(&action, REASON_NOT_READABLE, Some(why))),
            Ok(BodyProofs::None) => {}
            Ok(BodyProofs::Found { mut proofs, rest }) => {
                let names = [header, live_pass_header, SESSION_PROOF_HEADER];
                if names.iter().any(|name| seen.joined(name).is_some()) {
                    return Ok(done(
                        &action,
                        REASON_NOT_READABLE,
                        Some(http_body::DETAIL_TWO_PLACES),
                    ));
                }
                credential = proofs.get("credential").map(Value::to_string);
                live_pass = proofs.remove("livePass");
                session_proof = proofs.remove("sessionProof");
                signed_text = Some(rest);
            }
        }
    }
    // A body the guard cannot look into may hold a second amount, unless it is
    // empty.
    if kind == Kind::Other && looks {
        let holds = match &body {
            _ if seen.states_a_length() => true,
            Body::Unread => return Ok(ask()),
            Body::Gone => seen.announces_body(),
            Body::Failed | Body::TooLarge => true,
            Body::Bytes(b) => !b.is_empty(),
        };
        if holds {
            return Ok(done(
                &action,
                REASON_INVALID_RESOURCE,
                Some(DETAIL_BODY_TYPE),
            ));
        }
    }
    let bytes: &[u8] = match &body {
        Body::Bytes(b) => b,
        _ => &[],
    };
    // The headers say that a body comes, and none did, so the handler may read
    // one that the guard never saw.
    let reads = needs_body_for_amount || (looks && kind == Kind::Other) || needs_form;
    if reads && bytes.is_empty() && seen.announces_body() {
        return Ok(done(
            &action,
            REASON_INVALID_RESOURCE,
            Some(DETAIL_BODY_MISSING),
        ));
    }
    if needs_body_for_amount && kind == Kind::Form && too_many_parts(bytes) {
        return Ok(done(
            &action,
            REASON_INVALID_RESOURCE,
            Some(DETAIL_TOO_MANY),
        ));
    }
    let changes = (over("query") && over_path(&pairs_of(query), &acts_on, params))
        || (needs_form
            && form_fields(&seen, bytes).map_or(true, |f| over_path(&f, &acts_on, params)));
    if changes && !acts_on.is_empty() {
        return Ok(done(
            &action,
            REASON_INVALID_RESOURCE,
            Some(DETAIL_OVER_PATH),
        ));
    }

    let mut advice = Vec::new();
    let (value, error) = match resource {
        Some(template) if template.contains('{') => match route_resource(template, params) {
            Ok(filled) => (filled, None),
            Err(why) => (String::new(), Some(format!("TemplateError: {why}"))),
        },
        Some(text) => (text.to_string(), None),
        None if !bind_body || !body_bound => (format!("{method} {url}"), None),
        None => {
            let signed = signed_text.as_deref().map_or(bytes, str::as_bytes);
            (http_resource(method, &url, signed), None)
        }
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
        let name = spend.name;
        let spends = spend.read(&seen, query, params, kind, bytes);
        let plain = amount == Some(name) && !params.contains_key(name);
        if plain && spends.is_some() {
            let line = |place: &str| {
                let line = route.get("amountLine").and_then(Value::as_str);
                line.unwrap_or("amount \"{}\"")
                    .replacen("{}", &format!("{place}{name}"), 1)
            };
            let (place, here, or) = match spend.place {
                Place::Query => ("the query", QUERY, IN_BODY),
                _ => ("the JSON body", IN_BODY, QUERY),
            };
            advice.push(format!(
                "the guard reads {name} for {action} from {place}, because a plain name does not \
                 say where it is. If the handler reads it there, write {}. If not, write {} or {}",
                line(here),
                line(or),
                line(IN_PATH)
            ));
        }
        if plain && spends.is_none() {
            let held: Vec<&str> = params.keys().map(String::as_str).collect();
            let held = match held.is_empty() {
                true => "none came".to_string(),
                false => held.join(", "),
            };
            let then = match (spend.place, body_has_none) {
                (Place::Query, _) => ", then in the query",
                (_, true) => "",
                _ => ", then in the JSON body",
            };
            advice.push(format!(
                "a request for {action} does not say {name} once, as a number, where the guard \
                 looks, so it is refused. It looked in the route's path parameters \
                 ({held}){then}. Say where it is: write path:{name} and give the guard the \
                 route's path parameters, or write query:{name} or body:{name}"
            ));
        }
        call.insert("amount".into(), spends.unwrap_or_else(|| NOT_SAID.into()));
    }
    if let Some(pass) = live_pass {
        call.insert("livePass".into(), pass);
    }
    if let Some(proof) = session_proof {
        call.insert("sessionProof".into(), proof);
    }
    call.insert(
        "logResource".into(),
        format!("{method} {}", seen.path).into(),
    );
    Ok(json!({
        "next": "check",
        "credential": credential,
        "call": call,
        "advice": advice,
        "lookedInBody": looks_in_body,
    }))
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

    /// A request to a route with a resource of its own.
    fn upload(looks: bool, method: &str, lines: &[(&str, &str)], body: Value) -> Value {
        let mut headers = vec![json!(["Host", "api.example"])];
        headers.extend(lines.iter().map(|(name, value)| json!([name, value])));
        http_call_json(&json!({
            "fn": "httpCall", "policy": "", "maxBytes": 100, "action": "send",
            "request": {"method": method, "scheme": "https", "target": "/up",
                        "headers": headers, "body": body},
            "route": {"resource": "files", "bodyCredential": looks},
        }))
        .unwrap()
    }

    #[test]
    fn a_body_the_signature_leaves_out_is_looked_into_only_when_the_route_says_so() {
        let held = json!({"b64": base64(r#"{"vouchProtocol":{"credential":{"a":1}}}"#)});
        let header = ("Vouch-Credential", "{}");
        let unread = json!("unread");
        for kind in ["application/json", "text/plain", ""] {
            let kind = ("Content-Type", kind);
            // Left out: the body is not asked for, and the answer says so.
            for body in [&unread, &held, &json!("gone"), &json!("tooLarge")] {
                let left = upload(false, "POST", &[kind, header], body.clone());
                assert_eq!(left["credential"], "{}", "{kind:?} {body}");
                assert_eq!(left["lookedInBody"], false);
                let none = upload(false, "POST", &[kind], body.clone());
                assert_eq!(none["decision"]["reason"], REASON_NO_CREDENTIAL);
                assert_eq!(none["decision"]["detail"], http_body::DETAIL_BODY_NOT_READ);
            }
            // Asked for: one place, whatever the headers call the body.
            assert_eq!(
                upload(true, "POST", &[kind], unread.clone())["next"],
                "body"
            );
            let found = upload(true, "POST", &[kind], held.clone());
            assert_eq!(found["credential"], r#"{"a":1}"#);
            assert_eq!(found["call"]["resource"], "files");
            assert_eq!(found["lookedInBody"], true);
            for name in ["Vouch-Credential", "vouch-live-pass", "Vouch-Session-Proof"] {
                let both = upload(true, "POST", &[kind, (name, "{}")], held.clone());
                assert_eq!(
                    both["decision"]["detail"],
                    http_body::DETAIL_TWO_PLACES,
                    "{name}"
                );
            }
        }
        let left = upload(false, "GET", &[header], held.clone());
        assert_eq!(left["lookedInBody"], false);
        assert_eq!(left["credential"], "{}");
    }

    #[test]
    fn a_route_that_looks_in_the_body_refuses_one_it_cannot_read_whole() {
        let header = ("Vouch-Credential", "{}");
        let text = |body: &str| json!({"b64": base64(body)});
        for (method, lines, body, detail) in [
            ("GET", vec![], text("{}"), DETAIL_UNSIGNED_BODY),
            (
                "GET",
                vec![("Content-Length", "2")],
                json!("unread"),
                DETAIL_UNSIGNED_BODY,
            ),
            ("POST", vec![], json!("gone"), DETAIL_BODY_MISSING),
            ("POST", vec![], json!("failed"), DETAIL_BODY_MISSING),
            (
                "POST",
                vec![("Content-Length", "2")],
                json!("none"),
                DETAIL_BODY_MISSING,
            ),
            ("POST", vec![], text("a=1"), http_body::DETAIL_BODY_NOT_JSON),
            (
                "POST",
                vec![],
                json!({"b64": "/w=="}),
                http_body::DETAIL_BODY_NOT_JSON,
            ),
            (
                "POST",
                vec![("Content-Encoding", "gzip")],
                text("{}"),
                http_body::DETAIL_BODY_NOT_JSON,
            ),
        ] {
            let lines = [&[header], &lines[..]].concat();
            let answer = upload(true, method, &lines, body.clone());
            assert_eq!(
                answer["decision"]["detail"], detail,
                "{method} {lines:?} {body}"
            );
        }
        for body in [json!("tooLarge"), text(&format!("[{}1]", " ".repeat(100)))] {
            let answer = upload(true, "POST", &[header], body);
            assert_eq!(answer["decision"]["reason"], REASON_BODY_TOO_LARGE);
        }
        // No body at all is fine: the credential came in the header.
        let answer = upload(true, "DELETE", &[header], json!("none"));
        assert_eq!(
            (&answer["next"], &answer["credential"]),
            (&json!("check"), &json!("{}"))
        );
    }

    #[test]
    fn an_amount_is_read_from_one_place_once() {
        let none = json!({});
        let five = json!({"total": "5"});
        assert_eq!(
            amount_of("/c", r#"{"total":5}"#, "body:total", none.clone()),
            5
        );
        assert_eq!(
            amount_of("/c?total=007", "{}", "query:total", none.clone()),
            7
        );
        let half = json!({"total": "2.5"});
        assert_eq!(amount_of("/c", "{}", "total", half.clone()), 2.5);
        assert_eq!(amount_of("/c", "{}", "path:total", half), 2.5);
        // A plain name that no path parameter has is in the JSON body.
        for params in [&none, &json!({"to": "bob"})] {
            let body = r#"{"total":5}"#;
            assert_eq!(amount_of("/c?page=2", body, "total", params.clone()), 5);
        }
        for (target, body, amount, params) in [
            ("/c?total=1", r#"{"total":5}"#, "body:total", &none),
            ("/c?total[]=1", r#"{"total":5}"#, "body:total", &none),
            ("/c", r#"{"total":5,"total":1}"#, "body:total", &none),
            ("/c", r#"{"total":"5"}"#, "body:total", &none),
            ("/c", r#"{}"#, "body:total", &none),
            ("/c", r#"{"total":5}"#, "body:total", &five),
            ("/c?total=1&total=2", "{}", "query:total", &none),
            ("/c?total=5", "{}", "query:total", &five),
            // A plain name is not read from the query of a POST.
            ("/c?total=5", "{}", "total", &none),
            ("/c?total=5", r#"{"total":5}"#, "total", &none),
            ("/c", r#"{"total":5}"#, "total", &five),
            ("/c", r#"{"total":5}"#, "total", &json!({"total": ""})),
            ("/c", r#"{"total":5}"#, "total", &json!({"total": null})),
            ("/c", r#"{"total":5}"#, "total", &json!({"Total": "9"})),
            ("/c", r#"{"total":5}"#, "path:total", &none),
            ("/c?total=5", "{}", "path:total", &none),
        ] {
            assert_eq!(
                amount_of(target, body, amount, params.clone()),
                NOT_SAID,
                "{target} {body} {amount}"
            );
        }
    }

    /// The cases for a host whose framework takes a form or a query field before
    /// the path.
    #[test]
    fn a_field_agrees_with_the_path_where_it_could_take_its_place() {
        let vector: Value =
            serde_json::from_str(include_str!("../../../test-vectors/http-call/vector.json"))
                .unwrap();
        let cases = vector["overPath"].as_array().unwrap();
        assert!(cases.len() >= 45);
        for case in cases {
            let (name, over) = (&case["name"], &case["reads"]);
            let body = match case["request"]["bodyB64"].as_str() {
                Some(bytes) => bytes.to_string(),
                None => base64(case["request"]["body"].as_str().unwrap_or_default()),
            };
            let ask = |over: Value| {
                let mut route = case["route"].clone();
                route["overPath"] = over;
                let mut request = case["request"].clone();
                request.as_object_mut().unwrap().remove("bodyB64");
                request["body"] = json!({"b64": body});
                let headers = request["headers"].as_array_mut().unwrap();
                headers.push(json!(["Vouch-Credential", "{}"]));
                http_call_json(&json!({
                    "fn": "httpCall", "maxBytes": 16384, "action": "call",
                    "request": request, "route": route,
                }))
                .unwrap()
            };
            let answer = ask(json!([over]));
            match case["expect"]["allowed"] == true {
                true => assert_eq!(answer["next"], "check", "{name}"),
                false => assert_eq!(
                    answer["decision"]["detail"], case["expect"]["detail"],
                    "{name}"
                ),
            }
            // Nothing is asked of a host that reads the path alone.
            assert_eq!(ask(json!([]))["next"], "check", "{name}");
        }
    }

    #[test]
    fn a_form_is_asked_for_where_a_field_could_take_the_paths_place() {
        let ask = |kind: &str, body: Value| {
            http_call_json(&json!({
                "fn": "httpCall", "maxBytes": 64, "action": "call",
                "request": {
                    "method": "POST", "scheme": "https", "target": "/invoices/1", "body": body,
                    "headers": [["Host", "a.example"], ["Content-Type", kind], ["Content-Length", "9"],
                                ["Vouch-Credential", "{}"]],
                },
                "route": {"resource": "invoices/{id}", "params": {"id": "1"}, "overPath": ["form"]},
            }))
            .unwrap()
        };
        let form = "application/x-www-form-urlencoded";
        assert_eq!(ask(form, json!("unread"))["next"], "body");
        assert_eq!(ask("application/json", json!("unread"))["next"], "check");
        for (body, why) in [
            (json!("gone"), DETAIL_BODY_MISSING),
            (json!("failed"), DETAIL_BODY_MISSING),
            (json!("none"), DETAIL_BODY_MISSING),
        ] {
            assert_eq!(ask(form, body)["decision"]["detail"], why);
        }
        let large = ask(form, json!("tooLarge"));
        assert_eq!(large["decision"]["reason"], REASON_BODY_TOO_LARGE);
    }

    #[test]
    fn an_owner_hears_where_a_plain_amount_is_looked_for() {
        let post = json!({"method": "POST", "headers": [["Host", "api.example"]]});
        for (request, params, looked) in [
            (json!({}), json!({}), "(none came), then in the query"),
            (post, json!({"to": "bob"}), "(to), then in the JSON body"),
        ] {
            let answer = asked(request, json!({"amount": "total", "params": params})).unwrap();
            assert_eq!(answer["call"]["amount"], NOT_SAID);
            let advice = answer["advice"][0].as_str().unwrap();
            for part in [looked, "write path:total", "query:total or body:total"] {
                assert!(advice.contains(part), "{advice}");
            }
        }
        let answer = asked(
            json!({}),
            json!({"amount": "total", "params": {"total": "5"}}),
        );
        assert_eq!(answer.unwrap()["advice"], json!([]));
    }

    #[test]
    fn an_owner_hears_where_a_plain_amount_is_read() {
        let get = json!({"target": "/pay?total=5"});
        let post = json!({
            "method": "POST",
            "headers": [["Host", "api.example"], ["Content-Type", "application/json"]],
            "body": {"b64": base64("{\"total\":5}")},
        });
        for (request, place, here, or) in [
            (&get, "the query", "query", "body"),
            (&post, "the JSON body", "body", "query"),
        ] {
            let route = json!({"amount": "total", "amountLine": "Amount: \"{}\""});
            let answer = asked(request.clone(), route).unwrap();
            assert_eq!(answer["call"]["amount"], 5);
            assert_eq!(
                answer["advice"],
                json!([format!(
                    "the guard reads total for read from {place}, because a plain name does not \
                     say where it is. If the handler reads it there, write Amount: \
                     \"{here}:total\". If not, write Amount: \"{or}:total\" or Amount: \
                     \"path:total\""
                )])
            );
            let said = json!({"amount": format!("{here}:total")});
            let answer = asked(request.clone(), said).unwrap();
            assert_eq!(answer["call"]["amount"], 5);
            assert_eq!(answer["advice"], json!([]));
        }
    }

    #[test]
    fn a_name_is_read_in_every_way_a_reader_may() {
        for said in [
            "total",
            "Total",
            "[total]",
            "total[]",
            "a[b][TOTAL]",
            "a.total",
            "total.a",
            " total\t",
            "total\0x",
        ] {
            assert!(reads_as("total", said), "{said:?}");
        }
        for said in ["", "tot", "totals", "sub_total", "to.tal", "to tal"] {
            assert!(!reads_as("total", said), "{said:?}");
        }
        assert!(reads_as("a.total", "x[A][total]"));
        assert!(!reads_as("a.total", "total"));
        assert!(!reads_as(".", "a.b"));
        for held in ["%2574otal=1", "%C1%B4otal", "a;total=1", "%u0074otal=1"] {
            assert_eq!(said_in_pairs("total", held).len(), 1, "{held}");
        }
        assert!(said_in_pairs("total", "a=%2574&b=total;c=100%").is_empty());
    }

    #[test]
    fn each_percent_sign_starts_an_escape() {
        for target in ["/a%20b?c=%2F", "/a", "/%41%5a"] {
            assert!(whole_escapes(target), "{target}");
        }
        for target in ["/%", "/a%4", "/a%4?b", "/%u0074", "/a?b=%%41", "/%\u{e9}9"] {
            assert!(!whole_escapes(target), "{target}");
        }
    }

    #[test]
    fn an_amount_said_under_another_spelling_is_not_said() {
        let none = json!({});
        for (target, body, amount, params) in [
            ("/c", r#"{"total":5,"Total":9}"#, "body:total", &none),
            ("/c", r#"{"TOTAL":9,"total":5}"#, "body:total", &none),
            ("/c", "{\"cost\":5,\"co\u{17f}t\":9}", "body:cost", &none),
            (
                "/c",
                "{\"kilos\":5,\"\u{212a}ilos\":9}",
                "body:kilos",
                &none,
            ),
            (
                "/c",
                "{\"limit\":5,\"L\u{130}M\u{131}T\":9}",
                "body:limit",
                &none,
            ),
            ("/c?Total=9", r#"{"total":5}"#, "body:total", &none),
            ("/c?total=5&TOTAL=9", "{}", "query:total", &none),
            ("/c?total=5", r#"{"Total":9}"#, "query:total", &none),
            ("/c", r#"{"Total":9}"#, "total", &json!({"total": "5"})),
            ("/c", "{}", "total", &json!({"total": "5", "Total": "9"})),
        ] {
            let got = amount_of(target, body, amount, params.clone());
            assert_eq!(got, NOT_SAID, "{target} {body} {params}");
        }
        assert_eq!(
            amount_of("/c?totals=9", r#"{"total":5,"tot":9}"#, "body:total", none),
            5
        );
    }

    #[test]
    fn a_body_of_a_type_the_guard_cannot_look_into_is_refused() {
        let route = json!({"resource": "a", "amount": "total", "params": {"total": "5"}});
        let mut own = route.clone();
        own["bodyHasNoAmount"] = json!(true);
        let headers = |length: &str| {
            json!([
                ["Host", "api.example"],
                ["Content-Type", "image/png"],
                ["Content-Length", length],
                ["Vouch-Credential", "{}"],
            ])
        };
        let ask = |body: Value, length: &str, route: &Value| {
            let request = json!({"method": "POST", "body": body, "headers": headers(length)});
            asked(request, route.clone()).unwrap()
        };
        // The length alone says so, and nothing is read.
        for body in [json!("unread"), json!("gone"), json!({"b64": base64("x")})] {
            let answer = ask(body.clone(), "1", &route);
            assert_eq!(answer["decision"]["detail"], DETAIL_BODY_TYPE, "{body}");
            assert_eq!(ask(body, "1", &own)["call"]["amount"], 5);
        }
        assert_eq!(ask(json!("unread"), "0", &route)["next"], "body");
        assert_eq!(ask(json!("none"), "0", &route)["call"]["amount"], 5);
        for body in ["tooLarge", "failed"] {
            let answer = ask(json!(body), "0", &route);
            assert_eq!(answer["decision"]["detail"], DETAIL_BODY_TYPE, "{body}");
        }
    }

    /// What `httpCall` answers for a request to `/admin/x`, with `request`
    /// and `route` on top.
    fn asked(request: Value, route: Value) -> Result<Value> {
        let policy = json!({
            "version": 1,
            "target": "api",
            "trust": {"allowAnyIssuer": true},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        });
        let mut call = json!({
            "fn": "httpCall",
            "policy": policy.to_string(),
            "action": "read",
            "request": {
                "method": "GET",
                "scheme": "https",
                "target": "/admin/x",
                "headers": [["Host", "api.example"]],
                "body": "none",
            },
            "route": route,
        });
        for (name, value) in request.as_object().unwrap() {
            call["request"][name] = value.clone();
        }
        http_call_json(&call)
    }

    #[test]
    fn the_live_pass_and_the_session_proof_come_with_the_call() {
        let headers = json!([
            ["Host", "api.example"],
            ["vouch-live-pass", r#"{"a":"pass"}"#],
            ["vouch-session-proof", r#"{"a":"proof"}"#],
        ]);
        let answer = asked(json!({"headers": headers}), json!({})).unwrap();
        assert_eq!(answer["call"]["livePass"], json!({"a": "pass"}));
        assert_eq!(answer["call"]["sessionProof"], json!({"a": "proof"}));
        let answer = asked(json!({}), json!({})).unwrap();
        assert!(answer["call"].get("sessionProof").is_none());
    }

    #[test]
    fn a_body_that_is_not_whole_is_refused() {
        let line = json!(["Vouch-Credential", "{}"]);
        let length = json!([["Host", "api.example"], ["Content-Length", "9"], line]);
        let host = json!([["Host", "api.example"], line]);
        for (method, body, headers, route) in [
            ("GET", "failed", &host, json!({})),
            ("POST", "failed", &host, json!({})),
            ("POST", "gone", &host, json!({})),
            ("POST", "none", &length, json!({})),
            ("GET", "failed", &host, json!({"amount": "query:total"})),
            (
                "POST",
                "failed",
                &host,
                json!({"resource": "a", "amount": "body:total"}),
            ),
            (
                "POST",
                "gone",
                &length,
                json!({"resource": "a", "amount": "query:total"}),
            ),
        ] {
            let request = json!({"method": method, "body": body, "headers": headers});
            let answer = asked(request, route).unwrap();
            assert_eq!(answer["next"], "done", "{method} {body}: {answer}");
            assert_eq!(answer["decision"]["detail"], DETAIL_BODY_MISSING);
        }
        // Only the host's headers can say that a body it does not hand over is there.
        let answer = asked(json!({"body": "gone"}), json!({})).unwrap();
        assert_eq!(answer["next"], "check");
        let answer = asked(json!({"body": "gone", "headers": length}), json!({})).unwrap();
        assert_eq!(answer["decision"]["detail"], DETAIL_UNSIGNED_BODY);
    }

    #[test]
    fn the_whole_path_the_client_asked_for_is_named() {
        for route_path in [json!(null), json!("/admin/x"), json!("/x")] {
            let answer = asked(json!({"routePath": route_path}), json!({})).unwrap();
            assert_eq!(
                answer["call"]["resource"], "GET https://api.example/admin/x",
                "{route_path}"
            );
        }
        for route_path in ["/public/x", "/y", "/other/admin/x"] {
            let answer = asked(json!({"routePath": route_path}), json!({})).unwrap();
            assert_eq!(answer["decision"]["detail"], DETAIL_TARGET, "{route_path}");
        }
    }

    #[test]
    fn a_target_may_be_the_whole_url_on_the_same_host() {
        for (target, resource) in [
            ("https://api.example/a?b=c", "GET https://api.example/a?b=c"),
            ("http://api.example/a", "GET https://api.example/a"),
            ("https://api.example", "GET https://api.example/"),
            ("https://api.example?b=c", "GET https://api.example/?b=c"),
        ] {
            let answer = asked(json!({"target": target}), json!({})).unwrap();
            assert_eq!(answer["call"]["resource"], resource, "{target}");
        }
        for target in [
            "https://other.example/a",
            "https://api.example@other.example/a",
            "https://api.example:8443/a",
            "HTTPS://api.example/a",
            "ftp://api.example/a",
            "//api.example/a",
            "*",
            "a",
            "",
        ] {
            let answer = asked(json!({"target": target}), json!({})).unwrap();
            assert_eq!(answer["decision"]["detail"], DETAIL_TARGET, "{target}");
        }
    }

    #[test]
    fn a_route_that_could_not_work_is_an_error() {
        for template in ["files/{path...}", "files/{file-name}", "{a}{b}", "a/{"] {
            let params = json!({"path": "a", "a": "a", "b": "b"});
            let route = json!({"resource": template, "params": params});
            assert!(asked(json!({}), route).is_err(), "{template}");
            let said = http_route_json(&json!({"fn": "httpRoute", "resource": template}));
            assert!(said.unwrap()["problem"].is_string(), "{template}");
        }
        for route in [
            json!({"fn": "httpRoute"}),
            json!({"fn": "httpRoute", "resource": "files/{path}", "amount": "query:total"}),
        ] {
            assert_eq!(http_route_json(&route).unwrap(), json!({"problem": null}));
        }
        for amount in ["", "query:", "body:", "path:"] {
            let said = http_route_json(&json!({"fn": "httpRoute", "amount": amount}));
            assert!(said.unwrap()["problem"].is_string(), "{amount}");
        }
        // A parameter that differs from a field only in letter case fills nothing.
        let route = json!({"resource": "a/{id}", "params": {"id": "1", "ID": "2"}});
        let answer = asked(json!({}), route).unwrap();
        assert!(answer["call"]["resourceError"].is_string(), "{answer}");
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
            "route": {"amount": "body:total", "params": {"peerSpiffeId": spiffe}},
        }))
        .unwrap();
        let call = answer["call"].as_object().expect(&answer.to_string());
        assert!(!call.contains_key("peerSpiffeId"), "{call:?}");
        assert_eq!(call["amount"], 5);
    }
}
