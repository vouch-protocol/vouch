//! What may be fetched, from which address, and how much of it. The host
//! makes the connection.
//!
//! The rules are the ones the Python reference keeps in `vouch/net`, so every
//! language fetches the same way:
//!
//! - https only, and no user name or password in the address;
//! - the host is looked up once, and every address in that one answer must be
//!   public ([`addresses_json`]); the host connects only to an address that
//!   was checked, and gives TLS the host's own name;
//! - no proxy, and no redirect: an answer other than 200 is a failed fetch;
//! - one deadline for all of it, from the look-up to the last byte
//!   ([`FETCH_SECONDS`]);
//! - a byte limit on all that is received, checked before anything is parsed
//!   ([`crate::http_answer`]).
//!
//! The signing sidecar is the one place where an address need not be
//! public: it runs on this machine or on the user's own network. There the
//! rule is about the token: it goes only to this machine, or over https.

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// The User-Agent of every fetch, as Python sends it.
pub(crate) const USER_AGENT: &str = "vouch-protocol/fetch (+https://vouch-protocol.org)";
/// Seconds one fetch may take, from the look-up to the last byte.
pub(crate) const FETCH_SECONDS: u64 = 10;
/// What an answer may hold beyond its body: the status line, the headers,
/// chunk framing and trailers.
pub(crate) const ANSWER_ALLOWANCE: usize = 32 * 1024;
/// The most bytes the status line and headers may take, and the trailers.
pub(crate) const MAX_HEAD_BYTES: usize = 16 * 1024;
/// How deeply a fetched JSON document may nest. Python takes 512 levels; the
/// core's JSON reader reads at most 127 on the caller's stack, so a deeper
/// document is refused here, in the same words.
const MAX_JSON_DEPTH: usize = 127;
/// How many values a DID document may hold, counted by its commas and
/// brackets before it is parsed.
const MAX_DOCUMENT_VALUES: usize = 100_000;
/// The same for a status list, which is one long text and a few short values.
const MAX_LIST_VALUES: usize = 10_000;
/// The longest status list address taken.
const MAX_URL_CHARS: usize = 2048;
/// The most addresses one look-up may give.
const MAX_ADDRESSES: usize = 256;
/// Where a sidecar listens unless told otherwise.
const DEFAULT_SIDECAR: &str = "http://127.0.0.1:8877";

/// What is fetched. Each kind has its own size limit and Accept header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A did:web DID document.
    Document,
    /// A did:webvh log.
    Log,
    /// A status list credential.
    StatusList,
    /// An answer of the signing sidecar.
    Sidecar,
    /// An answer of a vitals service's job counter.
    Vitals,
}

impl Kind {
    /// The kind a request names in `kind`. `sidecar` is taken only where
    /// `with_sidecar` says so.
    pub(crate) fn from_request(members: &Map<String, Value>, with_sidecar: bool) -> Result<Kind> {
        match members.get("kind").and_then(Value::as_str) {
            Some("document") => Ok(Kind::Document),
            Some("log") => Ok(Kind::Log),
            Some("statusList") => Ok(Kind::StatusList),
            Some("sidecar") if with_sidecar => Ok(Kind::Sidecar),
            Some("vitals") if with_sidecar => Ok(Kind::Vitals),
            _ if with_sidecar => Err(CoreError::Json(
                "\"kind\" must be \"document\", \"log\", \"statusList\", \"sidecar\" or \"vitals\""
                    .into(),
            )),
            _ => Err(CoreError::Json(
                "\"kind\" must be \"document\", \"log\" or \"statusList\"".into(),
            )),
        }
    }

    /// The largest body taken.
    pub(crate) fn max_bytes(self) -> usize {
        match self {
            Kind::Document | Kind::Log => 1024 * 1024,
            Kind::StatusList => 5 * 1024 * 1024,
            Kind::Sidecar => 4 * 1024 * 1024,
            // As the Python, TypeScript and Go counter clients read it.
            Kind::Vitals => 64 * 1024,
        }
    }

    /// The most bytes one answer may hold in all.
    pub(crate) fn answer_limit(self) -> usize {
        self.max_bytes() + ANSWER_ALLOWANCE
    }

    fn accept(self) -> &'static str {
        match self {
            Kind::Document => "application/did+json, application/json",
            Kind::Log => "text/jsonl, application/jsonl, application/json",
            Kind::StatusList => "application/vc+ld+json, application/ld+json, application/json",
            Kind::Sidecar | Kind::Vitals => "application/json",
        }
    }
}

/// `{"refusal": why}`.
pub(crate) fn refusal(why: impl Into<String>) -> Value {
    json!({ "refusal": why.into() })
}

fn text_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be a string")))
}

pub(crate) use crate::identity::b64;

// =============================================================================
// fetchUrl
// =============================================================================

/// Where one fetch goes.
pub(crate) struct Target {
    /// The address, as the credential or the DID gives it.
    url: String,
    /// The host to look up and to name in TLS: lower case, an IPv6 address
    /// without its brackets.
    host: String,
    port: u16,
    /// The path and query sent in the request line.
    path: String,
}

impl Target {
    /// The host as `network.fetchHosts` names it: with its port unless that
    /// is 443, an IPv6 address in brackets.
    fn listed_name(&self) -> String {
        host_header(&self.host, self.port, 443)
    }
}

/// `{"kind", "did" | "url", "hosts"?}` to `{"url", "host", "port",
/// "request", "accept", "maxBytes", "seconds"}`, or `{"refusal"}`.
///
/// - `document` takes a did:web DID, `log` a did:webvh DID, and `statusList`
///   the address in a credential's `credentialStatus`.
/// - `hosts` is `network.fetchHosts`. When it names any host, the address
///   must be on one of them. A host with no port and the same host on 443
///   are one host.
/// - `request` is the HTTP/1.1 request to send, in base64. Look `host` up
///   once, check every address with `addresses`, then connect to one of
///   them. `maxBytes` is the largest body, `seconds` the deadline for all of
///   it.
pub(crate) fn fetch_url_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "kind", "did", "url", "hosts"])?;
    let kind = Kind::from_request(members, false)?;
    let hosts = hosts_of(members)?;
    let target = match kind {
        Kind::StatusList => {
            if members.contains_key("did") {
                return Err(CoreError::Json(
                    "a status list is fetched from its url: leave did out".into(),
                ));
            }
            list_target(text_member(members, "url")?)
        }
        _ => {
            if members.contains_key("url") {
                return Err(CoreError::Json(
                    "a DID document or log is fetched from its did: leave url out".into(),
                ));
            }
            did_target(kind, text_member(members, "did")?)
        }
    };
    let target = match target {
        Ok(target) => target,
        // With a hosts list, a DID with no host that can be read is on no
        // host in it, as the reference checks the list first.
        Err(_)
            if kind == Kind::Document
                && !hosts.is_empty()
                && !text_member(members, "did")?.starts_with("did:webvh:") =>
        {
            return Ok(refusal(
                "the DID document host is not in network.fetchHosts",
            ))
        }
        Err(why) => return Ok(refusal(why)),
    };
    // The same check for every kind, before any look-up: a local name or an
    // address that is not public is never fetched.
    if is_local_name(&target.host) {
        return Ok(refusal("a local address is not fetched"));
    }
    if (target.host.contains(':') || parse_v4(&target.host).is_some())
        && !is_public_address(&target.host)
    {
        return Ok(refusal("a non-public address is not fetched"));
    }
    if !hosts.is_empty() && !host_listed(&target.listed_name(), &hosts) {
        return Ok(refusal(match kind {
            Kind::StatusList => "the status list host is not in network.fetchHosts",
            _ => "the DID document host is not in network.fetchHosts",
        }));
    }
    let bytes = get_request(&target, kind.accept());
    Ok(json!({
        "url": target.url,
        "host": target.host,
        "port": target.port,
        "request": b64(bytes.as_bytes()),
        "accept": kind.accept(),
        "maxBytes": kind.max_bytes(),
        "seconds": FETCH_SECONDS,
    }))
}

/// The GET request Python's `http.client` sends for a fetch, byte for byte.
fn get_request(target: &Target, accept: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nAccept: {accept}\r\n\
         User-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n",
        path = target.path,
        host = host_header(&target.host, target.port, 443),
    )
}

/// The Host header: the host, in brackets when it is an IPv6 address, and
/// its port when that is not the scheme's own.
fn host_header(host: &str, port: u16, default_port: u16) -> String {
    let name = match host.contains(':') {
        true => format!("[{host}]"),
        false => host.to_string(),
    };
    match port == default_port {
        true => name,
        false => format!("{name}:{port}"),
    }
}

/// The `hosts` member: a list of host names, lower case. Absent or null is
/// an empty list, which allows any host.
fn hosts_of(members: &Map<String, Value>) -> Result<Vec<String>> {
    let not_a_list = || CoreError::Json("\"hosts\" must be a list of host names".into());
    match members.get("hosts") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_lowercase).ok_or_else(not_a_list))
            .collect(),
        Some(_) => Err(not_a_list()),
    }
}

/// Whether `host` (with its port when that is not 443) is one of `hosts`. A
/// name with no port and the same name on 443 are one host. A subdomain or
/// another port is a different one.
fn host_listed(host: &str, hosts: &[String]) -> bool {
    let plain = |h: &str| {
        let h = h.to_lowercase();
        match h.strip_suffix(":443") {
            Some(bare) => bare.to_string(),
            None => h,
        }
    };
    let want = plain(host);
    hosts.iter().any(|h| plain(h) == want)
}

/// Where the document of a did:web DID, or the log of a did:webvh DID, is.
fn did_target(kind: Kind, did: &str) -> core::result::Result<Target, String> {
    if kind == Kind::Log {
        if !crate::did_webvh::is_did_webvh(did) {
            return Err("only a did:webvh log is fetched".into());
        }
        let parsed = crate::did_webvh::parse(did).map_err(|e| e.text.to_string())?;
        let url = parsed.log_url();
        let path_at = 8 + url[8..].find('/').unwrap_or(url.len() - 8);
        return Ok(Target {
            path: url[path_at..].to_string(),
            url,
            host: parsed.host.to_ascii_lowercase(),
            port: parsed.port.unwrap_or(443),
        });
    }
    if crate::did_webvh::is_did_webvh(did) {
        return Err("a did:webvh document comes from its log: fetch the log".into());
    }
    if !did.starts_with("did:web:") {
        return Err("not a did:web identifier".into());
    }
    let parsed = crate::did_web::parse_did_web(did).map_err(|e| match e {
        CoreError::InvalidDid(why) => why,
        other => other.to_string(),
    })?;
    let authority = match parsed.port {
        Some(port) => format!("{}:{port}", parsed.host),
        None => parsed.host.clone(),
    };
    let path = match parsed.segments.is_empty() {
        true => "/.well-known/did.json".to_string(),
        false => format!("/{}/did.json", parsed.segments.join("/")),
    };
    Ok(Target {
        url: format!("https://{authority}{path}"),
        host: parsed.host.to_ascii_lowercase(),
        port: parsed.port.unwrap_or(443),
        path,
    })
}

/// The refusal for a status list URL that is not https, or names a user.
pub(crate) const NOT_PLAIN_HTTPS: &str = "a status list URL is https with no user name or password";

/// The host and port part of a status list URL, as the reference's
/// `check_plain_https` reads it: `https://` in any case, then a host with no
/// user name, no backslash and no blank in it.
pub(crate) fn list_authority(url: &str) -> core::result::Result<&str, &'static str> {
    let rest = match url.get(..8) {
        Some(scheme) if scheme.eq_ignore_ascii_case("https://") => &url[8..],
        _ => return Err(NOT_PLAIN_HTTPS),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let bad = |c: char| c == '@' || c == '\\' || crate::did_web::py_space(c);
    if authority.is_empty() || authority.contains(bad) {
        return Err(NOT_PLAIN_HTTPS);
    }
    Ok(authority)
}

/// Where a status list is. The address is `https://`, then a host that is a
/// plain name or a public IP address, an optional port, and a path of
/// visible ASCII characters. A fragment is not sent.
pub(crate) fn list_target(url: &str) -> core::result::Result<Target, String> {
    const NOT_USABLE: &str = "the status list URL is not one that is fetched";
    let authority = list_authority(url)?;
    if !url.starts_with("https://") {
        return Err("status list URL must be https://".into());
    }
    if url.chars().count() > MAX_URL_CHARS {
        return Err(NOT_USABLE.into());
    }
    let (host, port) = split_authority(authority).ok_or(NOT_USABLE)?;
    if is_local_name(&host) {
        return Err("a local address is not fetched".into());
    }
    if host.contains(':') || parse_v4(&host).is_some() {
        if !is_public_address(&host) {
            return Err("a non-public address is not fetched".into());
        }
    } else if !is_plain_name(&host, false) {
        return Err(NOT_USABLE.into());
    }
    // The path and the query as Python's http.client sends them: no
    // fragment, and no "?" when the query is empty.
    // The authority starts right after the 8 bytes of "https://".
    let after = &url[8 + authority.len()..];
    let before_fragment = after.split('#').next().unwrap_or_default();
    let (path, query) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));
    let visible = |s: &str| s.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !visible(path) || !visible(query) {
        return Err(NOT_USABLE.into());
    }
    // Python's URL reader cuts ";..." off the last path segment and never
    // sends it, so such a list would be fetched from another place.
    if path.rsplit('/').next().unwrap_or_default().contains(';') {
        return Err(NOT_USABLE.into());
    }
    let mut sent = match path.is_empty() {
        true => "/".to_string(),
        false => path.to_string(),
    };
    if !query.is_empty() {
        sent.push('?');
        sent.push_str(query);
    }
    Ok(Target {
        url: url.to_string(),
        host,
        port: port.unwrap_or(443),
        path: sent,
    })
}

/// The host (lower case, an IPv6 address without brackets) and the port of
/// `host[:port]` or `[v6][:port]`. None when it is neither.
fn split_authority(authority: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(inside) => {
            let (address, after) = inside.split_once(']')?;
            parse_v6(address)?;
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':')?),
            };
            (address, port)
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        None => None,
        Some(digits) => Some(port_number(digits)?),
    };
    Some((host.to_ascii_lowercase(), port))
}

/// A port: 1 to 5 digits with no leading zero, from 1 to 65535.
fn port_number(digits: &str) -> Option<u16> {
    let plain = !digits.is_empty()
        && digits.len() <= 5
        && !digits.starts_with('0')
        && digits.bytes().all(|b| b.is_ascii_digit());
    match plain {
        true => digits.parse::<u16>().ok(),
        false => None,
    }
}

/// `localhost`, or a name under it, in any case and with or without a dot at
/// the end.
fn is_local_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// A host name of letters, digits and hyphens (and underscores when
/// `underscore` says so), in labels of 1 to 63 characters, at most 253 in
/// all, that no reader takes for an IPv4 address.
fn is_plain_name(host: &str, underscore: bool) -> bool {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || (underscore && b == b'_'))
    };
    let last_numeric = host
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(label_ok)
        && !last_numeric
        && !crate::did_web::is_inet_aton_address(host)
}

// =============================================================================
// addresses
// =============================================================================

/// `{"ips"}` to `{"allowed": true}` or `{"refusal"}`. One address that is not
/// public refuses all of them, and so does an empty list.
pub(crate) fn addresses_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "ips"])?;
    let not_a_list = || CoreError::Json("\"ips\" must be a list of addresses".into());
    let ips: Vec<&str> = members
        .get("ips")
        .and_then(Value::as_array)
        .ok_or_else(not_a_list)?
        .iter()
        .map(|ip| ip.as_str().ok_or_else(not_a_list))
        .collect::<Result<_>>()?;
    if ips.is_empty() {
        return Ok(refusal("the host could not be resolved"));
    }
    if ips.len() > MAX_ADDRESSES {
        return Ok(refusal("the host has too many addresses"));
    }
    if !ips.iter().all(|ip| is_public_address(ip)) {
        return Ok(refusal(
            "the host resolves to an address that is not public",
        ));
    }
    Ok(json!({ "allowed": true }))
}

/// IPv4 ranges that are not public: every range the Python reference (3.13)
/// or the TypeScript SDK refuses.
const V4_NOT_PUBLIC: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

/// IPv6 ranges inside 2000::/3, the only public part, that are not public.
const V6_NOT_PUBLIC: &[(u128, u32)] = &[
    (0x2001 << 112, 23),
    ((0x2001 << 112) | (0x0db8 << 96), 32),
    (0x2002 << 112, 16),
    (0x3fff << 112, 20),
];

fn in_v6(n: u128, base: u128, bits: u32) -> bool {
    (n ^ base) >> (128 - bits) == 0
}

fn v4_public(a: [u8; 4]) -> bool {
    let n = u32::from_be_bytes(a);
    !V4_NOT_PUBLIC
        .iter()
        .any(|(base, bits)| (n ^ u32::from_be_bytes(*base)) >> (32 - bits) == 0)
}

fn v6_public(n: u128) -> bool {
    // An IPv4-mapped address, and one in the NAT64 prefix 64:ff9b::/96, is
    // judged by the IPv4 address it carries.
    if in_v6(n, 0xffff << 32, 96) || in_v6(n, 0x0064_ff9b << 96, 96) {
        return v4_public((n as u32).to_be_bytes());
    }
    in_v6(n, 0x2 << 124, 3)
        && !V6_NOT_PUBLIC
            .iter()
            .any(|(base, bits)| in_v6(n, *base, *bits))
}

/// True only for a globally routable unicast address, written as Python's
/// `ipaddress` reads one: IPv4 in four decimal parts with no leading zero,
/// or IPv6 with no zone.
pub(crate) fn is_public_address(text: &str) -> bool {
    if let Some(v4) = parse_v4(text) {
        return v4_public(v4);
    }
    parse_v6(text).is_some_and(v6_public)
}

/// An IPv4 address as Python's `ipaddress` reads one.
pub(crate) fn parse_v4(text: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split('.');
    for slot in out.iter_mut() {
        let part = parts.next()?;
        let plain = !part.is_empty()
            && part.len() <= 3
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'));
        if !plain {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    match parts.next() {
        Some(_) => None,
        None => Some(out),
    }
}

/// An IPv6 address as Python's `ipaddress` reads one, with no zone.
pub(crate) fn parse_v6(text: &str) -> Option<u128> {
    if text.is_empty() || text.len() > 45 || text.contains('%') {
        return None;
    }
    let mut parts: Vec<&str> = text.split(':').collect();
    if parts.len() < 3 {
        return None;
    }
    // An IPv4 address at the end is the last two groups.
    let mut tail: Vec<u16> = Vec::new();
    if parts[parts.len() - 1].contains('.') {
        let v4 = parse_v4(parts.pop()?)?;
        tail = vec![
            u16::from_be_bytes([v4[0], v4[1]]),
            u16::from_be_bytes([v4[2], v4[3]]),
        ];
    }
    let count = parts.len() + tail.len();
    if count > 9 {
        return None;
    }
    let empty = |i: usize| parts.get(i).is_some_and(|p| p.is_empty());
    let mut skip = None;
    for i in 1..count - 1 {
        if empty(i) {
            if skip.is_some() {
                return None;
            }
            skip = Some(i);
        }
    }
    let (high, low) = match skip {
        Some(at) => {
            let mut high = at;
            let mut low = count - at - 1;
            if empty(0) {
                high -= 1;
                if high != 0 {
                    return None;
                }
            }
            if empty(count - 1) {
                low -= 1;
                if low != 0 {
                    return None;
                }
            }
            if high + low > 7 {
                return None;
            }
            (high, low)
        }
        None if count != 8 || empty(0) || empty(count - 1) => return None,
        None => (8, 0),
    };
    let group = |i: usize| -> Option<u128> {
        match parts.get(i) {
            Some(hex) => {
                let plain =
                    !hex.is_empty() && hex.len() <= 4 && hex.bytes().all(|b| b.is_ascii_hexdigit());
                match plain {
                    true => u16::from_str_radix(hex, 16).ok().map(u128::from),
                    false => None,
                }
            }
            None => tail.get(i - parts.len()).map(|g| u128::from(*g)),
        }
    };
    let mut n: u128 = 0;
    for i in 0..high {
        n = (n << 16) | group(i)?;
    }
    // "::" alone leaves no group to shift: the value stays 0.
    n = n.checked_shl(16 * (8 - high - low) as u32).unwrap_or(0);
    for i in count - low..count {
        n = (n << 16) | group(i)?;
    }
    Some(n)
}

/// Whether `host` is this machine: `localhost`, 127.x.x.x written as four
/// plain decimal numbers, or ::1 in any IPv6 spelling. Every other spelling
/// of these addresses (IPv4-mapped, IPv4-compatible, a shorthand IPv4 form,
/// a dot at the end) is another host, as in every SDK's sidecar client.
fn is_this_machine(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some(v4) = parse_v4(host) {
        return v4[0] == 127;
    }
    parse_v6(host) == Some(1)
}

/// Whether a token the caller gave may reach `host` over plain http: this
/// machine, a private address (10/8, 172.16/12, 192.168/16, 169.254/16,
/// fc00::/7, fe80::/10), or one word with no dot such as `vouch-sidecar`, as
/// Docker Compose and Kubernetes name a service. An IPv4 address counts only
/// when written as four plain numbers, an IPv4 address inside an IPv6 one
/// (`::ffff:10.0.0.5`) is another host, and so is an IPv6 zone. The same rule
/// as the Python and TypeScript clients (`_is_nearby`, `isNearby`).
fn is_nearby(host: &str) -> bool {
    if is_this_machine(host) || is_service_name(host) {
        return true;
    }
    if let Some([a, b, _, _]) = parse_v4(host) {
        return a == 10
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 169 && b == 254);
    }
    match parse_v6(host) {
        Some(v6) => v6 >> 121 == 0xfc >> 1 || v6 >> 118 == 0xfe80 >> 6,
        None => false,
    }
}

/// One word with no dot that starts with a letter: letters, digits, `-` and
/// `_`, at most 63. Starting with a letter, it is never read as a number such
/// as 167772165 (10.0.0.5). A name that starts with `xn--` is the ASCII form
/// of another name, so it does not count. `host` is in lower case.
fn is_service_name(host: &str) -> bool {
    let bytes = host.as_bytes();
    !host.starts_with("xn--")
        && (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

// =============================================================================
// fetched
// =============================================================================

/// `{"kind", "bodyB64"}` to `{"text"}` or `{"refusal"}`, for a language with
/// its own HTTP client: the body of a 200 answer, held to the limits of its
/// kind. A document and a status list must be UTF-8 JSON objects with no
/// member named twice. A log must be UTF-8 text; its lines are checked when
/// it is verified.
pub(crate) fn fetched_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "kind", "bodyB64"])?;
    let kind = Kind::from_request(members, false)?;
    let body = crate::did_webvh::base64_decode(text_member(members, "bodyB64")?, "bodyB64")?;
    Ok(match checked_body(kind, &body) {
        Ok(text) => json!({ "text": text }),
        Err(why) => refusal(why),
    })
}

/// The body as text, when it keeps the rules of its kind. The words of each
/// refusal are Python's.
pub(crate) fn checked_body(kind: Kind, body: &[u8]) -> core::result::Result<String, String> {
    let (large, deep, many, not_json, not_object, most) = match kind {
        Kind::Document => (
            "the document is larger than 1048576 bytes",
            "the DID document is nested too deeply",
            "the DID document holds too many values",
            "the DID document is not valid JSON",
            "the DID document is not a JSON object",
            MAX_DOCUMENT_VALUES,
        ),
        Kind::StatusList => (
            "status list response is too large",
            "status list JSON is nested too deeply",
            "status list holds too many values",
            "status list is not valid JSON",
            "status list is not a JSON object",
            MAX_LIST_VALUES,
        ),
        Kind::Log => {
            if body.len() > kind.max_bytes() {
                return Err("the DID log is larger than the limit".into());
            }
            return core::str::from_utf8(body)
                .map(str::to_string)
                .map_err(|_| "the DID log is not UTF-8 text".into());
        }
        Kind::Sidecar | Kind::Vitals => {
            return Err("a sidecar or vitals answer is not a fetched document".into())
        }
    };
    if body.len() > kind.max_bytes() {
        return Err(large.into());
    }
    if crate::nesting::text_too_deep(body, MAX_JSON_DEPTH) {
        return Err(deep.into());
    }
    if too_many_values(body, most) {
        return Err(many.into());
    }
    let text = core::str::from_utf8(body).map_err(|_| not_json.to_string())?;
    match crate::authority_state::parse_json_no_duplicates(text) {
        Ok(Value::Object(_)) => Ok(text.to_string()),
        Ok(_) => Err(not_object.into()),
        Err(_) => Err(not_json.into()),
    }
}

/// Whether JSON text holds more than `most` values, counted before it is
/// parsed: every comma and every opening bracket.
fn too_many_values(body: &[u8], most: usize) -> bool {
    body.iter()
        .filter(|b| matches!(b, b',' | b'[' | b'{'))
        .count()
        > most
}

// =============================================================================
// sidecarRequest
// =============================================================================

/// `{"url", "token", "method", "path", "body", "savedToken"?}` to `{"host",
/// "port", "tls", "addresses", "tokenSent", "bytesB64"}`, or `{"refusal"}`.
///
/// - `url` is the sidecar's address (`VOUCH_SIDECAR_URL`, else
///   `http://127.0.0.1:8877`), `path` one of its paths, `method` GET or POST,
///   and `body` the JSON object to send, or null.
/// - This machine is `localhost`, 127.x.x.x as four plain numbers, or ::1.
/// - A token the caller gave goes over https, or over plain http to a nearby
///   sidecar: this machine, a private address, or one word with no dot (see
///   `is_nearby`). For any other plain http address it is refused.
/// - A token that came from `~/.vouch/sidecar-token` (`savedToken`) goes to
///   this machine only, over http or https. To any other host the call goes
///   without it, and `tokenSent` is false.
/// - When `addresses` is not null, connect only to one of them, with no
///   look-up. `localhost` is always 127.0.0.1 or ::1.
/// - When `privateOnly` is true (a token over plain http to a one-word name),
///   look the name up, then drop every address that is not loopback
///   (127/8, ::1), private (10/8, 172.16/12, 192.168/16, fc00::/7) or
///   link-local (169.254/16, fe80::/10), and refuse the call without sending
///   anything when none is left: a search domain or a name server can send
///   such a name to the internet. The member is left out otherwise.
/// - Read the answer with `httpAnswer`, kind `sidecar`.
pub(crate) fn sidecar_request_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &["fn", "url", "token", "method", "path", "body", "savedToken"],
    )?;
    let url = text_member(members, "url")?;
    // Spaces around a token are not part of it, and a blank token is none,
    // as the Python and TypeScript clients read it.
    let token = match members.get("token") {
        None | Some(Value::Null) => None,
        Some(Value::String(token)) => {
            Some(token.trim_matches(crate::did_web::py_space)).filter(|t| !t.is_empty())
        }
        Some(_) => return Err(CoreError::Json("\"token\" must be a string or null".into())),
    };
    let method = match members.get("method").and_then(Value::as_str) {
        Some(method @ ("GET" | "POST")) => method,
        _ => {
            return Err(CoreError::Json(
                "\"method\" must be \"GET\" or \"POST\"".into(),
            ))
        }
    };
    let path = text_member(members, "path")?;
    let path_ok = path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'));
    if !path_ok {
        return Err(CoreError::Json(
            "\"path\" must start with / and hold only letters, digits, /, -, _ and .".into(),
        ));
    }
    let body = match members.get("body") {
        None | Some(Value::Null) => None,
        Some(body @ Value::Object(_)) => Some(body),
        Some(_) => return Err(CoreError::Json("\"body\" must be an object or null".into())),
    };
    let saved = match members.get("savedToken") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(saved)) => *saved,
        Some(_) => {
            return Err(CoreError::Json(
                "\"savedToken\" must be true or false".into(),
            ))
        }
    };

    let at = match sidecar_address(url) {
        Ok(at) => at,
        Err(why) => return Ok(refusal(why)),
    };
    let here = is_this_machine(&at.host);
    // The saved token is for the sidecar on this machine, whatever the scheme.
    let token = token.filter(|_| here || !saved);
    if token.is_some() && !at.tls && !is_nearby(&at.host) {
        return Ok(refusal(format!(
            "the token is not sent to {} over plain http: that is for a sidecar on this \
             machine, at a private address such as 10.0.0.5, or named by one word with no \
             dot such as vouch-sidecar. Give the sidecar an https address, or leave the \
             token out when it needs none",
            at.host
        )));
    }
    if !(at.host.contains(':') || parse_v4(&at.host).is_some() || is_plain_name(&at.host, true)) {
        return Ok(refusal(not_a_sidecar(url)));
    }
    if token.is_some_and(|t| !t.bytes().all(|b| (0x20..=0x7e).contains(&b))) {
        return Ok(refusal(
            "the sidecar token holds a character that cannot be sent, such as a line break",
        ));
    }

    request_bytes(at, method, path, body, token)
}

/// The bytes of one request to a sidecar or a vitals service at `at`, and
/// where to send them: the answer of [`sidecar_request_json`] and
/// [`vitals_request_json`].
fn request_bytes(
    at: SidecarAt,
    method: &str,
    path: &str,
    body: Option<&Value>,
    token: Option<&str>,
) -> Result<Value> {
    // The request, as Python's http.client writes it.
    let data = match body.map(py_compact_json).transpose() {
        Ok(data) => data,
        Err(_) => return Err(crate::nesting::too_deep()),
    };
    let default_port = if at.tls { 443 } else { 80 };
    let mut head = format!(
        "{method} {prefix}{path} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\n",
        prefix = at.prefix,
        host = host_header(&at.host, at.port, default_port),
    );
    match (&data, method) {
        (Some(data), _) => head.push_str(&format!("Content-Length: {}\r\n", data.len())),
        (None, "POST") => head.push_str("Content-Length: 0\r\n"),
        (None, _) => {}
    }
    head.push_str("Accept: application/json\r\nConnection: close\r\n");
    if data.is_some() {
        head.push_str("Content-Type: application/json\r\n");
    }
    const BEARER: &str = "Authorization: Bearer ";
    // Made once at its full size: a buffer that grew after the token was in
    // it would leave a copy of the token behind, unwiped.
    let size = head.len()
        + token.map_or(0, |t| BEARER.len() + t.len() + 2)
        + 2
        + data.as_ref().map_or(0, |d| d.len());
    let mut bytes = Zeroizing::new(String::with_capacity(size));
    bytes.push_str(&head);
    if let Some(token) = token {
        bytes.push_str(BEARER);
        bytes.push_str(token);
        bytes.push_str("\r\n");
    }
    bytes.push_str("\r\n");
    if let Some(data) = &data {
        bytes.push_str(data);
    }
    debug_assert_eq!(bytes.len(), size);
    let addresses = if at.host == "localhost" {
        json!(["127.0.0.1", "::1"])
    } else if at.host.contains(':') || parse_v4(&at.host).is_some() {
        json!([at.host])
    } else {
        Value::Null
    };
    // A token over plain http to a name the caller looks up: only the
    // nearby addresses the name stands for may get it.
    let private_only = token.is_some() && !at.tls && addresses.is_null();
    // The bytes hold the token, so their text is moved into the answer, which
    // the caller wipes. json! would copy it and drop the first copy unwiped.
    let mut answer = Map::new();
    answer.insert("host".into(), Value::String(at.host));
    answer.insert("port".into(), json!(at.port));
    answer.insert("tls".into(), Value::Bool(at.tls));
    answer.insert("addresses".into(), addresses);
    if private_only {
        answer.insert("privateOnly".into(), Value::Bool(true));
    }
    answer.insert("tokenSent".into(), Value::Bool(token.is_some()));
    answer.insert("bytesB64".into(), Value::String(b64(bytes.as_bytes())));
    Ok(Value::Object(answer))
}

// =============================================================================
// vitalsRequest
// =============================================================================

/// The paths a guard sends a vitals service's job counter, and the ones an
/// agent sends the vitals service.
const VITALS_PATHS: [&str; 5] = [
    "/count",
    "/still-allowed",
    "/report",
    "/heartbeat",
    "/job-pass",
];

/// `{"url", "path", "body", "token"?}` to `{"host", "port", "tls",
/// "addresses", "tokenSent", "bytesB64"}`, or `{"refusal"}`: one POST of a
/// guard to the job counter at a vitals service, as the Python, TypeScript
/// and Go counter clients send it.
///
/// - `url` is `http://` to this machine only (`localhost`, 127.x.x.x as four
///   plain numbers, or ::1), or `https://` to any host, with no user name or
///   password. A path it carries is left out.
/// - `path` is `/count`, `/still-allowed` or `/report` (a guard's report of
///   tries), or an agent's `/heartbeat` or `/job-pass`, `body` the JSON object
///   to send,
///   and `token` the count token (`VOUCH_VITALS_COUNT_TOKEN`), or null.
/// - Connect to `addresses` when given, else to what `host` stands for; use
///   TLS when `tls` is true.
/// - Read the answer with `httpAnswer`, kind `vitals`: any status but a
///   redirect gives the body, which the counter client reads.
pub(crate) fn vitals_request_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "url", "path", "body", "token"])?;
    let url = text_member(members, "url")?;
    let path = text_member(members, "path")?;
    if !VITALS_PATHS.contains(&path) {
        return Err(CoreError::Json(
            "\"path\" must be \"/count\", \"/still-allowed\", \"/report\", \"/heartbeat\" or \
             \"/job-pass\""
                .into(),
        ));
    }
    let body = match members.get("body") {
        Some(body @ Value::Object(_)) => body,
        _ => return Err(CoreError::Json("\"body\" must be an object".into())),
    };
    let token = match members.get("token") {
        None | Some(Value::Null) => None,
        Some(Value::String(token)) => {
            Some(token.trim_matches(crate::did_web::py_space)).filter(|t| !t.is_empty())
        }
        Some(_) => return Err(CoreError::Json("\"token\" must be a string or null".into())),
    };
    if token.is_some_and(|t| !t.bytes().all(|b| (0x20..=0x7e).contains(&b))) {
        return Ok(refusal(
            "the count token holds a character that cannot be sent, such as a line break",
        ));
    }
    let not_one = || {
        format!(
            "{} is not a vitals service address: use http(s)://host:port",
            crate::grant_chain::py_repr_str(url)
        )
    };
    let mut at = match sidecar_address(url) {
        Ok(at) => at,
        Err(_) if url.contains('@') => {
            return Ok(refusal(
                "a vitals service address holds no user name or password",
            ))
        }
        Err(_) => return Ok(refusal(not_one())),
    };
    if !(at.host.contains(':') || parse_v4(&at.host).is_some() || is_plain_name(&at.host, true)) {
        return Ok(refusal(not_one()));
    }
    if !at.tls && !is_this_machine(&at.host) {
        return Ok(refusal(format!(
            "{} is plain http to another machine: the signed calls and the count token would \
             travel in the clear. Use https (a TLS proxy in front of vouch vitals)",
            crate::grant_chain::py_repr_str(url)
        )));
    }
    at.prefix = String::new();
    request_bytes(at, "POST", path, Some(body), token)
}

/// `{"ips": [address], "host": name}` to `{"ips": [address]}`: the addresses a
/// one-word name stands for that a token may reach over plain http, which is
/// this machine and private or link-local addresses. `{"refusal": why}` when
/// none is left. Used when [`sidecar_request_json`] answers `privateOnly`.
pub(crate) fn nearby_addresses_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "ips", "host"])?;
    let not_a_list = || CoreError::Json("\"ips\" must be a list of addresses".into());
    let host = text_member(members, "host")?;
    let ips: Vec<&str> = members
        .get("ips")
        .and_then(Value::as_array)
        .ok_or_else(not_a_list)?
        .iter()
        .map(|ip| ip.as_str().ok_or_else(not_a_list))
        .collect::<Result<_>>()?;
    let nearby: Vec<&str> = ips
        .into_iter()
        .filter(|ip| is_private_address(ip))
        .collect();
    if nearby.is_empty() {
        return Ok(refusal(format!(
            "the token is not sent to {host} over plain http: the name stands for no address \
             on this machine or a private network. Give the sidecar an https address, or \
             leave the token out when it needs none"
        )));
    }
    Ok(json!({ "ips": nearby }))
}

/// Whether an address a name lookup gave is this machine or on a private
/// network. A zone (`%eth0`) is not part of the address.
fn is_private_address(text: &str) -> bool {
    let text = text.split('%').next().unwrap_or_default();
    if let Some([a, b, _, _]) = parse_v4(text) {
        return a == 127
            || a == 10
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 169 && b == 254);
    }
    match parse_v6(text) {
        Some(v6) => v6 == 1 || v6 >> 121 == 0xfc >> 1 || v6 >> 118 == 0xfe80 >> 6,
        None => false,
    }
}

/// A sidecar's address, taken apart.
struct SidecarAt {
    tls: bool,
    /// Lower case, an IPv6 address without brackets.
    host: String,
    port: u16,
    /// A path the address carries before the call's own path, with no / at
    /// its end.
    prefix: String,
}

/// The sidecar's address: `http://` or `https://`, a host (a name of letters,
/// digits, hyphens, underscores and dots, an IPv4 address, or an IPv6
/// address in brackets), an optional port from 1 to 65535, and an optional
/// path. One with a user name or a password is refused without being shown.
/// The host itself is checked by the caller, after the token rule, so a token
/// that may not go there is refused in the token rule's words.
fn sidecar_address(url: &str) -> core::result::Result<SidecarAt, String> {
    const USER_INFO: &str = "the sidecar's address holds a user name or a password, so it is \
                             not used: leave them out, and pass the token as token or \
                             VOUCH_SIDECAR_TOKEN";
    let not_one = || not_a_sidecar(url);
    let base = url.trim_end_matches('/');
    let parts = base.split_once("://").and_then(|(scheme, rest)| {
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            _ => return None,
        };
        let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, prefix) = rest.split_at(cut);
        Some((tls, authority, prefix))
    });
    let (tls, authority, prefix) = match parts {
        Some((_, authority, _)) if authority.contains('@') => return Err(USER_INFO.into()),
        Some(parts) => parts,
        None if url.contains('@') => return Err(USER_INFO.into()),
        None => return Err(not_one()),
    };
    // Python takes an empty port ("host:") for the scheme's own.
    let authority = authority.strip_suffix(':').unwrap_or(authority);
    let (host, port) = split_authority(authority).ok_or_else(not_one)?;
    let prefix_ok = prefix
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'?' && b != b'#');
    if !prefix_ok {
        return Err(not_one());
    }
    Ok(SidecarAt {
        tls,
        host,
        port: port.unwrap_or(if tls { 443 } else { 80 }),
        prefix: prefix.to_string(),
    })
}

fn not_a_sidecar(url: &str) -> String {
    format!(
        "{} is not the address of a sidecar: it is http:// or https:// with a host, such as \
         {DEFAULT_SIDECAR}",
        crate::grant_chain::py_repr_str(url)
    )
}

/// The deepest a sidecar request's body may nest. Python's `json.dumps`
/// stops near 1,000 levels; the core stops at 512, as for a call's
/// arguments, so a body that deep is refused here and never sent.
const MAX_BODY_NESTING: usize = 512;

/// `value` as Python's `json.dumps(value, separators=(",", ":"))` writes it:
/// members in their order, every character outside printable ASCII escaped.
/// A body that nests deeper than [`MAX_BODY_NESTING`] is refused.
fn py_compact_json(value: &Value) -> core::result::Result<String, crate::py_json_line::TooDeep> {
    let style = crate::py_json_line::Style {
        ascii: true,
        sort: false,
        compact: true,
    };
    crate::py_json_line::dumps_with(value, style, Some(MAX_BODY_NESTING))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vitals(url: &str, path: &str, token: Option<&str>) -> Value {
        vitals_request_json(&json!({
            "fn": "vitalsRequest", "url": url, "path": path,
            "body": {"credential": {"id": "x"}, "nonce": "n"}, "token": token,
        }))
        .unwrap()
    }

    #[test]
    fn a_count_goes_over_http_to_this_machine_only_and_over_https_anywhere() {
        let here = vitals("http://127.0.0.1:8088/", "/count", Some("t0k"));
        assert_eq!(here["host"], "127.0.0.1");
        assert_eq!(here["port"], 8088);
        assert_eq!(here["tls"], false);
        assert_eq!(here["addresses"], json!(["127.0.0.1"]));
        let bytes =
            crate::did_webvh::base64_decode(here["bytesB64"].as_str().unwrap(), "b").unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.starts_with("POST /count HTTP/1.1\r\nHost: 127.0.0.1:8088\r\n"),
            "{text}"
        );
        assert!(text.contains("Authorization: Bearer t0k\r\n"), "{text}");
        assert!(
            text.ends_with("\r\n\r\n{\"credential\":{\"id\":\"x\"},\"nonce\":\"n\"}"),
            "{text}"
        );
        let local = vitals("http://localhost:1", "/still-allowed", None);
        assert_eq!(local["addresses"], json!(["127.0.0.1", "::1"]));
        // A path in the address is not sent.
        let far = vitals("https://vitals.example.com/x", "/count", None);
        assert_eq!(far["tls"], true);
        let bytes =
            crate::did_webvh::base64_decode(far["bytesB64"].as_str().unwrap(), "b").unwrap();
        assert!(String::from_utf8(bytes)
            .unwrap()
            .starts_with("POST /count HTTP/1.1\r\n"));
        for (url, why) in [
            ("http://vitals.example.com", "plain http to another machine"),
            ("http://10.0.0.5:8088", "plain http to another machine"),
            ("http://127.1", "not a vitals service address"),
            ("http://user:pw@127.0.0.1:1", "no user name or password"),
            ("ftp://127.0.0.1", "not a vitals service address"),
        ] {
            let said = vitals(url, "/count", None);
            assert!(
                said["refusal"].as_str().unwrap().contains(why),
                "{url}: {said}"
            );
        }
        assert!(vitals("http://127.0.0.1:1", "/count", Some("a\nb"))["refusal"].is_string());
        for path in ["/stop", "/approve", "/count/../stop", "count"] {
            assert!(vitals_request_json(&json!({
                "fn": "vitalsRequest", "url": "http://127.0.0.1:1", "path": path, "body": {}
            }))
            .is_err());
        }
    }

    fn n6(text: &str) -> u128 {
        parse_v6(text).unwrap_or_else(|| panic!("{text} must parse"))
    }

    #[test]
    fn ipv6_forms_python_reads() {
        assert_eq!(n6("::"), 0);
        assert_eq!(n6("::1"), 1);
        assert_eq!(n6("1::"), 1 << 112);
        assert_eq!(n6("1:2:3:4:5:6:7::"), n6("1:2:3:4:5:6:7:0"));
        assert_eq!(n6("::2:3:4:5:6:7:8"), n6("0:2:3:4:5:6:7:8"));
        assert_eq!(n6("::ffff:1.2.3.4"), 0xffff_0102_0304);
        assert_eq!(n6("1:2:3:4:5:6:1.2.3.4"), n6("1:2:3:4:5:6:102:304"));
        for bad in [
            "",
            ":",
            "::::",
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            ":1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:",
            "1:2:3:4:5:6:7:8::",
            "::1:2:3:4:5:6:7:8",
            "12345::",
            "::g",
            "fe80::1%eth0",
            "::ffff:01.2.3.4",
            "::1.2.3",
            "1.2.3.4::",
            "[::1]",
            " ::1",
        ] {
            assert_eq!(parse_v6(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_table_refuses_what_either_reference_refuses() {
        for public in [
            "8.8.8.8",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(is_public_address(public), "{public}");
        }
        for inside in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.9",
            "192.88.99.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001:4:112::1",
            "2002:808:808::1",
            "3fff::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::808:808",
            "::8.8.8.8",
            "100::1",
            "5f00::1",
            "08.8.8.8",
            "8.8.8",
            "1.2.3.256",
        ] {
            assert!(!is_public_address(inside), "{inside}");
        }
    }

    #[test]
    fn this_machine_names() {
        for local in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "0:0:0:0:0:0:0:1",
            "::0.0.0.1",
        ] {
            assert!(is_this_machine(local), "{local}");
        }
        for other in [
            "localhost.",
            "a.localhost",
            "10.0.0.1",
            "::2",
            "example.com",
            "::ffff:8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::127.0.0.1",
            "127.1",
            "127.0.0.01",
            "127.0.0.1.",
            "0x7f000001",
            "2130706433",
        ] {
            assert!(!is_this_machine(other), "{other}");
        }
    }

    #[test]
    fn python_json_text() {
        let out = py_compact_json(
            &json!({"b": 1, "a": [true, null, 1.5, 1e16, -0.0, "x\u{e9}\u{1f600}\"\\\n\u{7f}"]}),
        )
        .ok()
        .unwrap();
        assert_eq!(
            out,
            r#"{"b":1,"a":[true,null,1.5,1e+16,-0.0,"x\u00e9\ud83d\ude00\"\\\n\u007f"]}"#
        );
    }

    #[test]
    fn a_body_too_deep_is_not_written() {
        let mut deep = json!(1);
        for _ in 0..MAX_BODY_NESTING {
            deep = json!([deep]);
        }
        assert!(py_compact_json(&deep).is_ok());
        let deeper = json!([deep]);
        assert!(py_compact_json(&deeper).is_err());
    }
}
