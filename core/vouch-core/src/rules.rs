//! The rules of a policy: which action, on which target and resource, each
//! caller may do. Nothing is allowed unless a rule allows it.
//!
//! A resource is read part by part, between the `/`. `*` matches one part and
//! never crosses a `/`. `**` matches any number of parts. Everything else is
//! exact, letters in their own case. A web address has one form and is read as
//! [`crate::web_address`] says.
//!
//! The functions here have the names they have in the Python reference,
//! `vouch/policy/rules.py`.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::py_printable::is_printable;
use crate::rule_request::object;
use crate::web_address::{
    covers, decoded, find_mark, has_a_dot_part, has_control_chars, hides_a_climb, host_and_port,
    ipv4, is_dot, is_space, is_url_like, label_fits, match_segments, odd_host_in_name, own_port,
    piece_matches, schemes_in, shown, start_problem, tail_has_a_dot_part, url_problem, url_start,
    Url,
};

/// The wildcard: a block for any caller, or a rule for any action or target.
pub const ANY: &str = "*";

/// The consequence tiers a rule may name.
pub const TIERS: [&str; 3] = ["routine", "sensitive", "critical"];

pub const ALLOWED: &str = "allowed";
pub const REASON_UNKNOWN_DID: &str = "unknown did";
pub const REASON_NO_MATCHING_RULE: &str = "no matching rule";
pub const REASON_RESOURCE_OUTSIDE_SCOPE: &str = "resource outside scope";
pub const REASON_INVALID_RESOURCE: &str = "invalid resource";
pub const REASON_MALFORMED_RULES: &str = "malformed rules";

/// A pattern with more parts than this does not load.
const MAX_PATTERN_SEGMENTS: usize = 64;
/// The longest resource or pattern that is read, in characters.
const MAX_LENGTH: usize = 16_384;
/// The most blocks in a policy, and entries in a block.
const MAX_ITEMS: usize = 10_000;
/// The longest pattern in a policy, in characters.
const MAX_WRITTEN_LENGTH: usize = 4096;
/// The longest action, target and id, in characters.
const MAX_NAME_LENGTH: usize = 256;
/// The longest DID, in characters.
const MAX_DID_LENGTH: usize = 2048;
/// The most patterns in one entry's `except`.
const MAX_EXCEPTS: usize = 64;

/// The rules' answer for one call. `allow` is the whole answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDecision {
    pub allow: bool,
    pub reason: &'static str,
    pub rule_id: Option<String>,
    pub tier: Option<String>,
    /// The id of the entry whose `except` refused the call. For the server's
    /// own log only, never for the caller.
    pub fence: Option<String>,
    /// With `fence`, when the resource is refused because it is not in a
    /// strict form, which that `except` needs: which forms are allowed
    /// ([`STRICT_FORM`]). For the server's own log and the owner only.
    pub plain_problem: Option<String>,
}

impl RuleDecision {
    /// A refusal with one of the fixed reasons.
    pub fn refused(reason: &'static str) -> Self {
        RuleDecision {
            allow: false,
            reason,
            rule_id: None,
            tier: None,
            fence: None,
            plain_problem: None,
        }
    }
}

/// One allow entry. The patterns are in their normalised form.
#[derive(Debug, Clone)]
struct Rule {
    action: String,
    target: String,
    resource: String,
    id: String,
    tier: Option<String>,
    /// What the entry leaves out: refused, whatever any entry allows.
    excepts: Vec<String>,
}

impl Rule {
    fn matches_act(&self, action: &str, target: &str) -> bool {
        (self.action == ANY || self.action == action)
            && (self.target == ANY || self.target == target)
    }
}

/// The rules of one policy. The default has none, so it allows nothing.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    written: bool,
    /// The entries for each DID, in the order the DIDs are first written.
    blocks: Vec<(String, Vec<Rule>)>,
    /// Where each DID is in `blocks`.
    by_did: HashMap<String, usize>,
}

// ---------------------------------------------------------------------------
// Normalising a resource and a pattern
// ---------------------------------------------------------------------------

fn longer_than(text: &str, limit: usize) -> bool {
    // A character takes one byte or more.
    text.len() > limit && text.chars().count() > limit
}

/// Whether a name that is not a web address is unusable: it starts like a web
/// address, hides a `.` or `..` part, has one written another way or after its
/// first `?` or `#`, holds a `scheme:/` and a `.` or `..` part anywhere, or
/// holds a `scheme:/` and then a host with a character a URL reader may end
/// the host at.
fn name_out_of_form(value: &str) -> bool {
    if is_url_like(value) || hides_a_climb(value) || odd_host_in_name(value).is_some() {
        return true;
    }
    let hidden = |part: &str| is_dot(part) && part != "." && part != "..";
    if shown(value).is_none_or(|plain| plain.split('/').any(hidden)) {
        return true;
    }
    if find_mark(value, &["?", "#", "%3f", "%23"]).is_some_and(|at| has_a_dot_part(&value[at..])) {
        return true;
    }
    !schemes_in(value).is_empty() && value.split(['/', '\\', '?', '#']).any(is_dot)
}

/// A resource in the form it is matched in, or `None` when it is unusable,
/// which refuses the call.
///
/// It reads the text only: no file and no symbolic link. A server that turns
/// a resource into a path must also keep that path inside its own folder.
///
/// Unusable are an empty text, one longer than 16384 characters, control
/// characters, a path that climbs above its root, text that starts like a web
/// address but is not in its one form, and a `.` or `..` part that a server
/// may see and this could not resolve.
pub fn normalize_resource(value: &str) -> Option<String> {
    if value.is_empty() || longer_than(value, MAX_LENGTH) || has_control_chars(value) {
        return None;
    }
    if let Some(url) = Url::read(value) {
        let names = url.authority_names();
        let dots = names
            .iter()
            .chain(&url.segments)
            .any(|part| has_a_dot_part(part));
        let usable =
            url_problem(value, &url, false).is_none() && !dots && !tail_has_a_dot_part(url.tail);
        return usable.then(|| url.one_form());
    }
    if name_out_of_form(value) {
        return None;
    }
    let mut parts = Vec::new();
    for segment in value.split('/') {
        match segment {
            "" | "." => {}
            // Above the root there is nothing to go back to.
            ".." => drop(parts.pop()?),
            _ => parts.push(segment),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

const NOT_VALID: &str = "pattern is not a valid resource pattern";
const URL_FORM_SAID: &str =
    "a web address is written scheme://host/path or METHOD scheme://host/path";
const A_DOT_PART: &str = r#"it has a "." or ".." part; write the path it leads to instead"#;
const READS_AS_A_DOT: &str =
    "it has a part that reads as \".\" or \"..\", such as \"..;\", \".. \" or \"..%20\"; no request \
     with such a part is allowed, so leave it out";
const NOT_A_WHOLE_PART: &str =
    r#"it has a "**" inside a part; write "*" there, or "**" alone between "/""#;

fn refused(reason: impl AsRef<str>) -> String {
    format!("{NOT_VALID}, because {}", reason.as_ref())
}

fn refused_url(problem: impl AsRef<str>) -> String {
    refused(format!("{URL_FORM_SAID}, but {}", problem.as_ref()))
}

/// A rule's resource pattern in the form it is matched in, or why it does not
/// load, in a few plain words.
///
/// It is stricter than [`normalize_resource`]: a pattern with a `.` or `..`
/// part does not load, as what its writer meant is not clear.
pub fn normalize_pattern(value: &str) -> core::result::Result<String, String> {
    if value.is_empty() {
        return Err(NOT_VALID.into());
    }
    if longer_than(value, MAX_LENGTH) {
        return Err(refused(format!(
            "it is longer than {MAX_LENGTH} characters; write a shorter rule, with * or ** for \
             the long parts"
        )));
    }
    if has_control_chars(value) {
        return Err(refused("it holds a control character"));
    }
    if decoded(value).is_none() {
        return Err(refused(
            "its percent escapes do not spell UTF-8 text, so no call can match it",
        ));
    }
    match Url::read(value) {
        Some(url) => normalize_url_pattern(value, url),
        None => normalize_name_pattern(value),
    }
}

/// [`normalize_pattern`] for a pattern that is not a web address.
fn normalize_name_pattern(value: &str) -> core::result::Result<String, String> {
    if let Some(problem) = start_problem(value) {
        return Err(refused_url(problem));
    }
    if let Some((scheme, odd)) = odd_host_in_name(value) {
        return Err(refused(format!(
            "the host after \"{scheme}\" holds \"{odd}\" before the next \"/\", so no call can \
             match it"
        )));
    }
    if hides_a_climb(value) {
        // As a call's name is read: once more decoded, no call can match.
        return Err(refused(READS_AS_A_DOT));
    }
    let segments: Vec<&str> = value.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err(refused("it has nothing but slashes"));
    }
    if segments.len() > MAX_PATTERN_SEGMENTS {
        return Err(too_many_segments());
    }
    match segments_problem(&segments) {
        Some(problem) => Err(refused(problem)),
        None => Ok(segments.join("/")),
    }
}

/// [`normalize_pattern`] for a web address. Its query or fragment is matched
/// apart from the path, so a `**` may only end it. One that ends in `/**`, as
/// `vouch policy init` once wrote it, loads without that `/**`, which allows
/// less.
fn normalize_url_pattern(value: &str, mut url: Url) -> core::result::Result<String, String> {
    if let Some(problem) = url_problem(value, &url, true) {
        return Err(refused_url(problem));
    }
    let shorter = url.tail.strip_suffix("/**");
    if let Some(tail) = shorter.filter(|tail| !tail.contains("**")) {
        if tail.ends_with(is_space) {
            return Err(refused_url("it ends with a space; take it out"));
        }
        url.tail = tail;
    }
    let tail = url.tail;
    let normalised = url.joined();
    // Counted at every "/", a query's too.
    let count = normalised.split('/').filter(|s| !s.is_empty()).count();
    if count > MAX_PATTERN_SEGMENTS {
        return Err(too_many_segments());
    }
    if url.authority_names().into_iter().any(is_dot) {
        return Err(refused(
            r#"its host or user name reads as "." or "..", so no call can match it"#,
        ));
    }
    let segments: Vec<&str> = [url.host]
        .into_iter()
        .chain(url.segments.iter().copied())
        .collect();
    if let Some(problem) = segments_problem(&segments) {
        return Err(refused(problem));
    }
    if url.segments.iter().any(|part| has_a_dot_part(part)) {
        // Read once its escapes are decoded, as a call's path is.
        return Err(refused(READS_AS_A_DOT));
    }
    if tail_has_a_dot_part(tail) {
        return Err(refused(A_DOT_PART));
    }
    if tail.is_empty() {
        return Ok(url.one_form());
    }
    let head = &normalised[..normalised.len() - tail.len()];
    let before = head.rsplit('/').next().unwrap_or_default();
    if before == "**" && matches!(&tail[1..], "*" | "**") {
        return Err(refused(format!(
            r#""**" already covers any query and fragment, so drop "{tail}""#
        )));
    }
    if before.contains("**") {
        return Err(refused(
            "it has a \"**\" right before its query or fragment; write \"*\" there, or end the \
             rule with \"**\", which covers any query",
        ));
    }
    // A "**" may end a query or fragment, where it stands for the rest.
    let inside = match tail.strip_suffix("**") {
        Some(rest) if !rest.ends_with('*') => rest,
        _ => tail,
    };
    if inside.contains("**") {
        return Err(refused(
            r#"it has a "**" inside its query or fragment; "**" may only end it"#,
        ));
    }
    Ok(url.one_form())
}

fn too_many_segments() -> String {
    format!("pattern has more than {MAX_PATTERN_SEGMENTS} segments")
}

/// What is wrong with a pattern's parts, or `None`.
fn segments_problem(segments: &[&str]) -> Option<&'static str> {
    segments.iter().find_map(|segment| match *segment {
        "." | ".." => Some(A_DOT_PART),
        segment if is_dot(segment) => Some(READS_AS_A_DOT),
        segment if segment != "**" && segment.contains("**") => Some(NOT_A_WHOLE_PART),
        _ => None,
    })
}

/// Whether a normalised pattern covers a normalised resource. A pattern
/// written as a web address covers only web addresses.
pub fn resource_matches(pattern: &str, resource: &str) -> bool {
    if url_start(resource) > 0 {
        return covers(pattern, resource);
    }
    let mine: Vec<&str> = pattern.split('/').collect();
    let theirs: Vec<&str> = resource.split('/').collect();
    url_start(pattern) == 0
        && match_segments(&mine, &theirs, |pattern, part, _| {
            piece_matches(pattern, part)
        })
}

// ---------------------------------------------------------------------------
// Except lists
// ---------------------------------------------------------------------------

/// Why a call is refused where an `except` holds when its resource is not in
/// one of the two strict forms (see [`strict_problem`]). The same words in
/// every language: the shared vectors pin them (`strict_form` in
/// `test-vectors/policy-rules/cases.json`).
pub const STRICT_FORM: &str = "where an except holds, a resource must be a path such as \
reports/q3.txt or /etc/hosts, its parts made only of letters, digits, \".\", \"_\" and \"-\", or \
an https address with a host name, such as https://api.example/items?page=2 or GET \
https://api.example/items";

/// Why an `except` does not load when it is not in a strict form.
const EXCEPT_FORM: &str = "must be a path whose parts hold only letters, digits, \".\", \"_\", \
\"-\" and \"*\", or a web address scheme://host/path with such parts and a host that is a name, \
an IPv4 address or \"*\", as the calls it covers must be written strictly";

/// Whether a part of a path is in a strict form: made only of letters,
/// digits, `.`, `_` and `-` (and `*` in an `except`), not `.` or `..`, and
/// not ending in a `.`, which Windows drops, so `private.` there is
/// `private`.
fn strict_part(part: &str, pattern: bool) -> bool {
    let allowed =
        |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b) || (pattern && b == b'*');
    !part.is_empty() && part.bytes().all(allowed) && !part.ends_with('.')
}

/// Whether every part of a path is in a strict form (see [`strict_part`]).
fn strict_parts<'a>(mut parts: impl Iterator<Item = &'a str>, pattern: bool) -> bool {
    parts.all(|part| strict_part(part, pattern))
}

/// The first strict form: an optional `/`, then one or more parts (see
/// [`strict_part`]) joined by single `/`, with no `/` at the end and no `-`
/// at the start, which a tool reads as an option.
fn strict_path(value: &str, pattern: bool) -> bool {
    let body = value.strip_prefix('/').unwrap_or(value);
    !body.is_empty() && !value.starts_with('-') && strict_parts(body.split('/'), pattern)
}

/// A label of a host name in the https form: `a-z`, `0-9` and `-`, not
/// starting or ending with `-`.
fn dns_label(label: &str) -> bool {
    let raw = label.as_bytes();
    let inner = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    match (raw.first(), raw.last()) {
        (Some(first), Some(last)) => {
            inner(first) && inner(last) && raw.iter().all(|b| inner(b) || *b == b'-')
        }
        _ => false,
    }
}

/// A host in the https form: two or more labels (see [`dns_label`]), the last
/// not all digits, so no IP address, no port and no user name.
fn strict_host(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() > 1
        && labels.iter().all(|label| dns_label(label))
        && !all_digits(labels[labels.len() - 1])
}

/// The query of a web address in the https form: letters, digits,
/// `. _ ~ = & -`, and `%` with two hex digits.
fn strict_query(query: &str) -> bool {
    let raw = query.as_bytes();
    let mut at = 0;
    while at < raw.len() {
        match raw[at] {
            b'%' if raw.len() > at + 2
                && raw[at + 1].is_ascii_hexdigit()
                && raw[at + 2].is_ascii_hexdigit() =>
            {
                at += 3;
            }
            b if b.is_ascii_alphanumeric() || b"._~=&-".contains(&b) => at += 1,
            _ => return false,
        }
    }
    true
}

/// The digest of a request's body that a web guard writes after the address:
/// `#sha256:` and 64 hex digits in lower case.
fn body_digest(end: &str) -> bool {
    end.strip_prefix("#sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A host a web guard read from the Host header, with `any_host`.
fn guard_host(host: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b".:[]-".contains(&b);
    !host.is_empty() && host.bytes().all(allowed)
}

/// The text up to the first of `marks`, and the rest from it.
fn up_to<'a>(text: &'a str, marks: &[char]) -> (&'a str, &'a str) {
    text.split_at(text.find(marks).unwrap_or(text.len()))
}

/// The second strict form: an optional method word in upper case and one
/// space, `https://`, a host (see [`strict_host`]), then an optional path of
/// parts as in [`strict_part`] or `/` alone, an optional `?` and query (see
/// [`strict_query`]), and, after a method word, an optional `#sha256:` and 64
/// hex digits, as a web guard writes a request's body. With `any_host` (a web
/// guard read the host from the Host header, so it counts for nothing) the
/// scheme may also be `http` and the host any host and port.
fn strict_url(value: &str, any_host: bool) -> bool {
    let words = value.bytes().take_while(u8::is_ascii_uppercase).count();
    let (method, rest) = match value.as_bytes().get(words) {
        Some(b' ') if words > 0 => (true, &value[words + 1..]),
        _ => (false, value),
    };
    let (rest, plain) = if let Some(rest) = rest.strip_prefix("https://") {
        (rest, false)
    } else if let Some(rest) = rest.strip_prefix("http://") {
        (rest, true)
    } else {
        return false;
    };
    if plain && !any_host {
        return false;
    }
    let (host, rest) = up_to(rest, &['/', '?', '#']);
    let (path, rest) = match rest.starts_with('/') {
        true => up_to(rest, &['?', '#']),
        false => ("", rest),
    };
    let (query, end) = match rest.strip_prefix('?') {
        Some(rest) => {
            let (query, end) = up_to(rest, &['#']);
            (Some(query), end)
        }
        None => (None, rest),
    };
    let host_ok = if any_host {
        guard_host(host)
    } else {
        strict_host(host)
    };
    let path_ok = matches!(path, "" | "/") || strict_parts(path[1..].split('/'), false);
    host_ok
        && path_ok
        && query.is_none_or(strict_query)
        && (end.is_empty() || (method && body_digest(end)))
}

/// `None` when a call's resource is in one of the two strict forms an
/// `except` needs (a path, [`strict_path`], or an https address,
/// [`strict_url`]), else [`STRICT_FORM`]. Anything else, however a tool would
/// read it, is refused where an `except` holds.
pub fn strict_problem(resource: &str, any_host: bool) -> Option<&'static str> {
    if strict_path(resource, false) || strict_url(resource, any_host) {
        return None;
    }
    Some(STRICT_FORM)
}

fn without_user(host: &str) -> &str {
    host.rsplit('@').next().unwrap_or(host)
}

/// A normalised resource (or, with `pattern`, an `except`) as a fence
/// compares them: its parts, with ASCII letters in lower case. A web address
/// is `method scheme://`, its host and its path parts, with nothing that
/// leaves the server or the path the same: no user name, query, fragment or
/// `/` at the end, and no host for file. A call with no port gets its
/// scheme's own.
fn fence_parts(normalised: &str, pattern: bool) -> Vec<String> {
    let folded = normalised.to_ascii_lowercase();
    let Some(url) = Url::read(&folded) else {
        return folded.split('/').map(Into::into).collect();
    };
    let (method, scheme) = url.method_and_scheme();
    let mut host = match scheme.as_str() {
        "file" => String::new(),
        _ => without_user(url.host).to_string(),
    };
    if !host.is_empty() && !pattern && host_and_port(&host).1.is_none() {
        if let Some(port) = own_port(&scheme) {
            host = format!("{host}:{port}");
        }
    }
    let mut parts = vec![format!("{method} {scheme}://")];
    match host.as_str() {
        "**" => parts.extend(["*".into(), "**".into()]),
        _ => parts.push(host),
    }
    let mut path: Vec<String> = url.segments.iter().map(|part| part.to_string()).collect();
    if path.last().is_some_and(String::is_empty) {
        path.pop();
    }
    parts.extend(path);
    parts
}

/// The start of an address that names no scheme (see [`readings`]).
const NO_SCHEME: &str = " ://";

/// Whether a part is an address's start, `method scheme://`.
fn is_start(part: &str) -> bool {
    part.ends_with("://")
}

fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// The IPv4 address a reader that takes every number as decimal, with any
/// zeros in front, takes a host's labels for, or `None`. Older readers do
/// this, so `0127.0.0.1` is `127.0.0.1` to them and `87.0.0.1` to a URL
/// reader (see [`ipv4`]).
fn decimal_ipv4(labels: &[&str]) -> Option<String> {
    if labels.is_empty() || !labels.iter().all(|label| all_digits(label)) {
        return None;
    }
    let decimal: Vec<&str> = labels
        .iter()
        .map(|label| match label.trim_start_matches('0') {
            "" => "0",
            digits => digits,
        })
        .collect();
    ipv4(&decimal)
}

/// The hosts a tool reads the first part of a path as when it takes the path
/// for an address with no scheme, as curl reads `api.example/x`: the part
/// itself, or, for a number, the IPv4 address a URL reader takes it for
/// (`0251.0376.0251.0376` is `169.254.169.254`) and the one a reader that
/// takes every number as decimal does.
fn hosts_of(first: &str) -> Vec<String> {
    let labels: Vec<&str> = first.split('.').collect();
    let mut out: Vec<String> = Vec::new();
    for host in [ipv4(&labels), decimal_ipv4(&labels)].into_iter().flatten() {
        if !out.contains(&host) {
            out.push(host);
        }
    }
    if out.is_empty() {
        out.push(first.to_string());
    }
    out
}

/// A call in a strict form (from [`fence_parts`]), and what else a tool may
/// read it as. A web address is read only as itself. A path is also a `file:`
/// address, as `/etc/x` is `file:///etc/x`, and an address with no scheme
/// whose host is its first part (see [`hosts_of`]), as curl reads
/// `api.example/x`.
fn readings(call: Vec<String>) -> Vec<Vec<String>> {
    if is_start(&call[0]) {
        return vec![call];
    }
    let mut out = Vec::new();
    let mut file = vec![" file://".to_string(), String::new()];
    file.extend_from_slice(&call);
    for host in hosts_of(&call[0]) {
        let mut address = vec![NO_SCHEME.to_string(), host];
        address.extend_from_slice(&call[1..]);
        out.push(address);
    }
    out.insert(0, file);
    out.insert(0, call);
    out
}

/// The text before the first `mark` and after it, or all of it and nothing.
fn partition_at(text: &str, mark: char) -> (&str, &str) {
    text.split_once(mark).unwrap_or((text, ""))
}

/// Whether the first part of a path looks like a host: two or more labels
/// between dots, none empty, as in `admin.corp.example`, `localhost`, or a
/// number a URL reader takes for an IPv4 address, as in `2852039166`.
fn host_like(first: &str) -> bool {
    let labels: Vec<&str> = first.split('.').collect();
    first == "localhost"
        || ipv4(&labels).is_some()
        || (labels.len() > 1 && labels.iter().all(|label| !label.is_empty()))
}

/// Whether a fence's scheme (`scheme://`) fits a call's: every scheme fits
/// every other, but `file` fits only itself.
fn schemes_fit(scheme: &str, theirs: &str) -> bool {
    scheme == theirs || (scheme != "file://" && theirs != "file://")
}

/// The method word and the `scheme://` of an address's start.
fn method_and_scheme_of(start: &str) -> (&str, &str) {
    start.split_once(' ').unwrap_or(("", start))
}

/// Whether a server may run a call with method `theirs` as `method`: many
/// answer `HEAD` with their `GET` handler, and many run a `POST` as the
/// method it names in a `_method` field or an override header.
fn runs_as(method: &str, theirs: &str) -> bool {
    theirs == "post" || (method, theirs) == ("get", "head")
}

/// Whether one part of a fence covers one part of a call (both from
/// [`fence_parts`]). Where the two leave something open, it does:
///
/// - a method word that only one of them has does not count, and a method
///   also covers what a server may run as it (see [`runs_as`]);
/// - a scheme fits every scheme but `file`, which fits only itself, as many
///   clients answer one server and path on several schemes; a fence or a call
///   with no scheme (see [`readings`]) fits every scheme;
/// - an `except` with no port covers every port, and one with a port also a
///   call with none, when the scheme's own port is not known;
/// - a `*` that is a host name's first label covers one label or more.
fn fence_fits(pattern: &str, segment: &str, url: bool, place: usize) -> bool {
    if url && place == 0 && is_start(pattern) {
        let (method, scheme) = method_and_scheme_of(pattern);
        let (theirs, their_scheme) = method_and_scheme_of(segment);
        let same =
            schemes_fit(scheme, their_scheme) || pattern == NO_SCHEME || segment == NO_SCHEME;
        let method_fits = matches!(method, "" | "*" | "**")
            || method == theirs
            || theirs.is_empty()
            || runs_as(method, theirs);
        return same && method_fits;
    }
    if url && place == 1 {
        let (name, port) = host_and_port(pattern);
        let (host, their_port) = host_and_port(segment);
        if let (Some(port), Some(their_port)) = (port, their_port) {
            if port != "*" && !label_fits(port, their_port) {
                return false;
            }
        }
        if name == "*" {
            return true;
        }
        let mine: Vec<&str> = name.split('.').collect();
        let mut labels: Vec<&str> = host.split('.').collect();
        if mine[0] == "*" {
            labels.drain(..labels.len().saturating_sub(mine.len()));
        }
        return mine.len() == labels.len()
            && mine.iter().zip(labels).all(|(m, t)| label_fits(m, t));
    }
    piece_matches(pattern, segment)
}

/// Whether a fence's host (with its port) can cover the host of a path read
/// as an address with no scheme. A fence with no host (a `file:` address)
/// cannot. A fence whose host is `*` alone covers one that looks like a host
/// (see [`host_like`]), as in `x.example/admin` or `169.254.169.254/admin`,
/// but a plain name such as `reports/admin` is no host.
fn names_host(fence_host: &str, call_host: &str) -> bool {
    match host_and_port(fence_host).0 {
        "" => false,
        "*" => host_like(call_host),
        _ => true,
    }
}

/// Whether an `except` covers a call: a name the `except` matches, or
/// anything under one. With `under`, also whether it covers something under
/// the call's resource: some first parts of the `except` match the resource
/// whole, and what is left can match what lies below. `fence` is from
/// [`fences`] and `call` from [`readings`]. With `any_host` a web address's
/// host and port count for nothing, as a web guard reads them from the Host
/// header.
fn fence_covers(fence: &[String], call: &[String], under: bool, any_host: bool) -> bool {
    let url = is_start(&call[0]);
    if call[0] == NO_SCHEME && !names_host(&fence[1], &call[1]) {
        return false;
    }
    let fits = |pattern: &str, segment: &str, place: usize| {
        (any_host && url && place == 1) || fence_fits(pattern, segment, url, place)
    };
    let theirs: Vec<&str> = call.iter().map(String::as_str).collect();
    let mine: Vec<&str> = fence.iter().map(String::as_str).collect();
    let mut whole = mine.clone();
    whole.push("**");
    if match_segments(&whole, &theirs, fits) {
        return true;
    }
    under && (1..mine.len()).any(|end| match_segments(&mine[..end], &theirs, fits))
}

/// An `except` as a fence compares it (see [`fence_parts`]). One written as a
/// path whose first part looks like a host (see [`host_like`]) is also read
/// as an address with no scheme on that host (see [`hosts_of`]), so
/// `169.254.169.254` covers `http://169.254.169.254/x` on every scheme and
/// port, as a path is read that way too.
fn fences(pattern: &str) -> Vec<Vec<String>> {
    let fence = fence_parts(pattern, true);
    if is_start(&fence[0]) || !host_like(&fence[0]) {
        return vec![fence];
    }
    let mut out = vec![fence.clone()];
    for host in hosts_of(&fence[0]) {
        let mut read = vec![NO_SCHEME.to_string(), host];
        read.extend_from_slice(&fence[1..]);
        out.push(read);
    }
    out
}

/// [`fence_fits`] for an entry's own pattern read as a name, where a `*`
/// stands for any text: a part of the `except` covers it only when it covers
/// every name it stands for. A `**` inside the entry is covered only by a
/// `**`, and a method the entry leaves open only by one the `except` leaves
/// open.
fn entry_fits(pattern: &str, segment: &str, url: bool, place: usize) -> bool {
    if segment == "**" {
        return false;
    }
    if url && place == 0 {
        let (method, scheme) = method_and_scheme_of(pattern);
        let (theirs, their_scheme) = method_and_scheme_of(segment);
        let open = |method: &str| matches!(method, "" | "*" | "**");
        return (schemes_fit(scheme, their_scheme) || pattern == NO_SCHEME)
            && (open(method) || (method == theirs && !open(theirs)) || runs_as(method, theirs));
    }
    fence_fits(pattern, segment, url, place)
}

/// Whether an `except` (normalised) covers every name its entry's resource
/// pattern (normalised) allows, so the entry would allow nothing. The entry's
/// `**` at its end may stand for nothing, and a `**` alone for any one name or
/// more.
fn covers_entry(pattern: &str, resource: &str) -> bool {
    let mut entry = fence_parts(resource, false);
    let url = is_start(&entry[0]);
    while entry.len() > if url { 2 } else { 1 } && entry.last().is_some_and(|part| part == "**") {
        entry.pop();
    }
    if entry == ["**"] {
        entry = vec!["*".into()];
    }
    let theirs: Vec<&str> = entry.iter().map(String::as_str).collect();
    let fits =
        |pattern: &str, segment: &str, place: usize| entry_fits(pattern, segment, url, place);
    fences(pattern).iter().any(|fence| {
        let mut mine: Vec<&str> = fence.iter().map(String::as_str).collect();
        mine.push("**");
        is_start(&fence[0]) == url && match_segments(&mine, &theirs, fits)
    })
}

/// The start of an `except` written as a web address: an optional method
/// word in upper case, or `*` or `**`, and one space, then a scheme of
/// lower-case letters and digits that starts with a letter, and `://`. The
/// scheme and the length of the start, or `None`.
fn except_start(normalised: &str) -> Option<(&str, usize)> {
    let raw = normalised.as_bytes();
    let words = raw.iter().take_while(|b| b.is_ascii_uppercase()).count();
    let stars = raw.iter().take_while(|b| **b == b'*').count();
    let word = if words > 0 { words } else { stars };
    let from = match raw.get(word) {
        Some(b' ') if word > 0 && (words > 0 || stars <= 2) => word + 1,
        _ => 0,
    };
    let rest = &normalised[from..];
    let (scheme, _) = rest.split_once("://")?;
    let mut letters = scheme.bytes();
    let first = letters.next()?;
    let in_scheme = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (first.is_ascii_lowercase() && letters.all(in_scheme))
        .then_some((scheme, from + scheme.len() + "://".len()))
}

/// The name of an `except`'s host when it is `**` or labels of letters,
/// digits, `-` and `*` between single dots, with an optional port of digits
/// or `*`; else `None`.
fn except_host(host: &str) -> Option<&str> {
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    let port_ok = port.is_none_or(|port| port == "*" || all_digits(port));
    let in_label = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'*';
    let label_ok = |label: &str| !label.is_empty() && label.bytes().all(in_label);
    let name_ok = name == "**" || name.split('.').all(label_ok);
    (port_ok && name_ok).then_some(name)
}

/// Whether an `except`, normalised, is in a strict form: a path as
/// [`strict_path`] says, with `*` allowed in its parts, or a web address with
/// an optional method word, a scheme of lower-case letters and digits, a host
/// of labels of letters, digits, `-` and `*` (or `**`), a number only as four
/// decimal numbers, with an optional port, or none for `file:`, and a path of
/// such parts. No user name, query or fragment.
fn except_in_form(normalised: &str) -> bool {
    let Some((scheme, end)) = except_start(normalised) else {
        return strict_path(normalised, true);
    };
    let (host, path) = match normalised[end..].split_once('/') {
        Some((host, path)) => (host, Some(path)),
        None => (&normalised[end..], None),
    };
    let named = match except_host(host) {
        None => host.is_empty() && scheme == "file",
        // A number host only as four decimal numbers, the form a path's
        // first part is read in (see hosts_of).
        Some(name) => {
            let labels: Vec<&str> = name.split('.').collect();
            ipv4(&labels).is_none_or(|read| read == name)
        }
    };
    named && path.is_none_or(|path| path.is_empty() || strict_parts(path.split('/'), true))
}

/// One `except` pattern, normalised, or what is wrong with it. It covers every
/// name it matches and everything under each of them. `resource` is the
/// entry's own pattern, normalised, or `None` when it does not load.
fn normalize_except(value: &Value, resource: Option<&str>) -> core::result::Result<String, String> {
    let Some(value) = value.as_str().filter(|text| !text.is_empty()) else {
        return Err("must be a non-empty string".into());
    };
    if longer_than(value, MAX_WRITTEN_LENGTH) {
        return Err(format!("must be at most {MAX_WRITTEN_LENGTH} characters"));
    }
    let normalised = normalize_pattern(value)?;
    if Url::read(&normalised).is_some_and(|url| !url.tail.is_empty()) {
        return Err(
            "must have no query or fragment, as an except covers a path whatever query a call adds"
                .into(),
        );
    }
    if !except_in_form(&normalised) {
        return Err(EXCEPT_FORM.into());
    }
    if let Some(resource) = resource {
        if covers_entry(&normalised, resource) {
            return Err(
                "covers all of the entry's resource, so the entry would allow nothing".into(),
            );
        }
        if !resource_matches(resource, &normalised) {
            return Err("must lie inside the entry's resource".into());
        }
    }
    Ok(normalised)
}

// ---------------------------------------------------------------------------
// The DID of a block with an except
// ---------------------------------------------------------------------------

/// What is wrong with one label of a `did:web` domain, or `None`.
fn label_problem(label: &str) -> Option<String> {
    if label.is_empty() {
        return Some("its domain has an empty part".into());
    }
    if label.contains('%') {
        return Some("its domain holds an escape such as %2E".into());
    }
    let odd = |c: &char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-');
    if let Some(odd) = label.chars().find(odd) {
        return Some(format!("its domain holds \"{odd}\""));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Some("a part of its domain starts or ends with \"-\"".into());
    }
    (label.len() > 63).then(|| "a part of its domain is longer than 63 characters".into())
}

/// Whether a text is an SCID: 46 characters of base58.
fn is_scid(text: &str) -> bool {
    let base58 = |b: u8| b.is_ascii_alphanumeric() && !b"0OIl".contains(&b);
    text.len() == 46 && text.bytes().all(base58)
}

/// What keeps a `did:web` or `did:webvh` DID, split at its `:` with its
/// domain at `at`, from the form a caller can present, in a few words, or
/// `None`. That form is: a domain of lower-case letter, digit and hyphen labels
/// that is not an IP address, then an optional `%3A` and a port from 1 to
/// 65535, then path segments of letters, digits, `.`, `_` and `-` that are not
/// `.` or `..`. A `did:webvh` also has its 46-character SCID, and a domain of
/// two labels or more that does not end in `localhost`.
fn web_did_problem(parts: &[&str], at: usize) -> Option<String> {
    let lowered = lower_port_escape(parts[at]);
    let (domain, port) = lowered.split_once("%3a").unwrap_or((&lowered, ""));
    let plain_port = matches!(port.as_bytes(), [b'1'..=b'9', rest @ ..]
        if rest.len() <= 4 && rest.iter().all(u8::is_ascii_digit));
    if !port.is_empty() && (!plain_port || port.parse::<u32>().is_ok_and(|p| p > 65535)) {
        return Some("its port is not a number from 1 to 65535 with no 0 in front".into());
    }
    if domain.chars().count() > 253 {
        return Some("its domain is longer than 253 characters".into());
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if let Some(problem) = labels.iter().find_map(|label| label_problem(label)) {
        return Some(problem);
    }
    let last = labels[labels.len() - 1];
    if last.bytes().all(|b| b.is_ascii_digit()) || ipv4(&labels).is_some() {
        return Some("its domain is an IP address or ends in a number".into());
    }
    if at == 3 && !is_scid(parts[2]) {
        return Some("it has no 46-character SCID before its domain".into());
    }
    if at == 3 && labels.len() < 2 {
        return Some("its domain has one part only".into());
    }
    if at == 3 && last == "localhost" {
        return Some("its domain ends in localhost".into());
    }
    for part in &parts[at + 1..] {
        let odd = |c: &char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if part.is_empty() {
            return Some("it has an empty part between two \":\"".into());
        }
        if let Some(odd) = part.chars().find(odd) {
            return Some(format!("a part of its path holds \"{odd}\""));
        }
        if matches!(*part, "." | "..") {
            return Some("a part of its path is \".\" or \"..\"".into());
        }
    }
    None
}

/// The text with each `%3A` written `%3a`.
fn lower_port_escape(text: &str) -> String {
    text.replace("%3A", "%3a")
}

/// The problem, and the DID to write instead when that one would load.
fn with_hint(problem: &str, shown: &str) -> String {
    match block_did_problem(shown) {
        None => format!("{problem}; write {shown}"),
        Some(_) => problem.into(),
    }
}

/// What is wrong with the DID of a block that has an `except`, when no
/// caller's DID can match it, or `None`. Its excepts would then hold for
/// nobody. A caller's DID is `did:`, a method in lower case, `:` and printable
/// ASCII with no space, holds no `#` or `?` (those make a DID URL) and does not
/// end in `:`. A `did:web` or `did:webvh` names its domain in lower case, with
/// no dot at its end, and is in the form [`web_did_problem`] reads. The words
/// name the DID to write instead only when that one loads.
pub fn block_did_problem(did: &str) -> Option<String> {
    if did == ANY {
        return None;
    }
    let in_method = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let written = did.strip_prefix("did:").is_some_and(|body| {
        let (method, rest) = partition_at(body, ':');
        !method.is_empty()
            && method.bytes().all(in_method)
            && body.contains(':')
            && !rest.is_empty()
            && rest.bytes().all(|b| (b'!'..=b'~').contains(&b))
    });
    if !written {
        return Some(
            "is not written as a DID: did:, a method in lower case, :, and then no space, so no \
             caller's DID matches it"
                .into(),
        );
    }
    if let Some(cut) = did.find(['#', '?']) {
        let problem = format!(
            "is a DID URL, as it holds \"{}\", so no caller's DID matches it",
            &did[cut..cut + 1]
        );
        return Some(with_hint(&problem, did[..cut].trim_end_matches(':')));
    }
    if did.ends_with(':') {
        return Some(with_hint(
            "ends in \":\", so no caller's DID matches it",
            did.trim_end_matches(':'),
        ));
    }
    let parts: Vec<&str> = did.split(':').collect();
    let at = match parts[1] {
        "web" => 2,
        "webvh" => 3,
        _ => return None,
    };
    if parts.len() <= at {
        return Some(format!(
            "is not a did:{} DID a caller can present, as it needs both a 46-character SCID and \
             a domain, so no caller's DID matches it",
            parts[1]
        ));
    }
    let lower = lower_outside_escapes(parts[at]);
    let domain = without_end_dots(&lower);
    if domain == parts[at] {
        let cause = web_did_problem(&parts, at)?;
        return Some(format!(
            "is not a did:{} DID a caller can present, as {cause}, so no caller's DID matches it",
            parts[1]
        ));
    }
    let mut shown: Vec<&str> = parts.clone();
    shown[at] = &domain;
    let shown = shown.join(":");
    if domain != lower {
        return Some(with_hint(
            "has a dot at the end of its domain, so no caller's DID matches it",
            &shown,
        ));
    }
    Some(with_hint(
        "has an upper-case letter in its domain, so no caller's DID matches it",
        &shown,
    ))
}

/// The text with its ASCII letters in lower case, but not those of a percent
/// escape, which stays as it is.
fn lower_outside_escapes(text: &str) -> String {
    let raw = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < raw.len() {
        let escape = raw[at] == b'%'
            && raw
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit));
        if escape {
            out.push_str(&text[at..at + 3]);
            at += 3;
        } else {
            let c = text[at..].chars().next().unwrap_or_default();
            out.push(c.to_ascii_lowercase());
            at += c.len_utf8();
        }
    }
    out
}

/// A domain without the dots at its end, which may stand before a `%3A` and
/// the digits of a port.
fn without_end_dots(domain: &str) -> String {
    let raw = domain.as_bytes();
    // The port at the end, as "%3A" or "%3a" and digits, stays after the dots.
    let mut port_at = raw.len();
    while port_at > 0 && raw[port_at - 1].is_ascii_digit() {
        port_at -= 1;
    }
    let has_port = port_at >= 3 && raw[port_at - 3..port_at].eq_ignore_ascii_case(b"%3a");
    let (body, port) = if has_port {
        domain.split_at(port_at - 3)
    } else {
        (domain, "")
    };
    let trimmed = body.trim_end_matches('.');
    if trimmed.len() == body.len() {
        return domain.into();
    }
    format!("{trimmed}{port}")
}

impl RuleSet {
    /// `(entry id, not plain)` for an entry whose `except` covers the
    /// resource, or `None`. With `under`, also one that covers anything under
    /// it, for a grant that would cover all of it. `not plain` is true when
    /// the resource is refused because it is not in a strict form (see
    /// [`strict_problem`]), which that entry's `except` needs, and false when
    /// the `except` covers it.
    ///
    /// An `except` holds in the caller's block, the `"*"` block and the block
    /// of every DID in `chain`, for a call the entry's own action and target
    /// cover. With no chain known (`None`) every block's hold: the caller's
    /// and `"*"` first, then the rest by DID, so the same entry is named in
    /// every language. Where one holds, the resource as sent must be in a
    /// strict form; one that is not counts as fenced.
    pub fn fence_hit(
        &self,
        did: &str,
        action: &str,
        target: &str,
        resource: &str,
        chain: Option<&[String]>,
        under: bool,
    ) -> Option<(String, bool)> {
        self.fence_hit_why(did, action, target, resource, chain, under, false)
            .map(|(id, why)| (id, why.is_some()))
    }

    /// [`RuleSet::fence_hit`] as `(entry id, why not plain)`, the second
    /// `None` when the `except` covers the call. With `any_host` the caller
    /// picked the web address's host, as a web guard reads it from the Host
    /// header, so an `except` covers its path on every host.
    #[allow(clippy::too_many_arguments)]
    fn fence_hit_why(
        &self,
        did: &str,
        action: &str,
        target: &str,
        resource: &str,
        chain: Option<&[String]>,
        under: bool,
        any_host: bool,
    ) -> Option<(String, Option<String>)> {
        let mut names: Vec<&str> = vec![did, ANY];
        match chain {
            Some(chain) => names.extend(chain.iter().map(String::as_str)),
            None => {
                let mut all: Vec<&str> = self.blocks.iter().map(|(did, _)| did.as_str()).collect();
                all.sort_unstable();
                names.extend(all);
            }
        }
        let mut seen = HashSet::new();
        names.retain(|name| seen.insert(*name));
        let entries: Vec<&Rule> = names
            .into_iter()
            .flat_map(|name| self.entries(name))
            .filter(|rule| !rule.excepts.is_empty() && rule.matches_act(action, target))
            .collect();
        let first = entries.first()?;
        let normalised = match strict_problem(resource, any_host) {
            None => normalize_resource(resource),
            Some(_) => None,
        };
        let Some(normalised) = normalised else {
            return Some((first.id.clone(), Some(STRICT_FORM.to_string())));
        };
        let readings = readings(fence_parts(&normalised, false));
        let (call, others) = readings.split_first()?;
        for rule in entries {
            for pattern in &rule.excepts {
                for fence in fences(pattern) {
                    // A path's other readings are addresses: an address fence
                    // is held against those. A web guard picks the host of
                    // the call itself only, so any_host holds for it alone.
                    let address = is_start(&fence[0]);
                    let covered = fence_covers(&fence, call, under, any_host)
                        || others
                            .iter()
                            .filter(|reading| is_start(&reading[0]) == address)
                            .any(|reading| fence_covers(&fence, reading, under, false));
                    if covered {
                        return Some((rule.id.clone(), None));
                    }
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Rule sets
// ---------------------------------------------------------------------------

impl RuleSet {
    /// Whether the policy has a `rules` section, even an empty one.
    pub fn written(&self) -> bool {
        self.written
    }

    /// Whether there is no block at all.
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Whether an entry names this DID itself (`"*"` for the entries for any
    /// caller).
    pub fn names(&self, did: &str) -> bool {
        !self.entries(did).is_empty()
    }

    /// The DID of every block, `"*"` included, in the order written.
    pub fn dids(&self) -> impl Iterator<Item = &str> {
        self.blocks.iter().map(|(did, _)| did.as_str())
    }

    /// Add one block. Two blocks for one DID are one.
    fn add(&mut self, did: &str, entries: Vec<Rule>) {
        let at = *self.by_did.entry(did.into()).or_insert_with(|| {
            self.blocks.push((did.into(), Vec::new()));
            self.blocks.len() - 1
        });
        self.blocks[at].1.extend(entries);
    }

    fn entries(&self, did: &str) -> &[Rule] {
        self.by_did
            .get(did)
            .map_or(&[], |&at| self.blocks[at].1.as_slice())
    }

    /// The tiers of the entries that allow `action` on `target` for `did`
    /// (`None`: only the `"*"` block), on any resource. `target` `None`
    /// matches any target. An entry with no tier gives `None` in the list.
    /// Empty: no entry allows the action at all. The job card suggester
    /// reads this as the owner's standing rules.
    pub fn action_tiers(
        &self,
        did: Option<&str>,
        action: &str,
        target: Option<&str>,
    ) -> Vec<Option<String>> {
        let own = match did {
            Some(d) if d != ANY => self.entries(d),
            _ => &[],
        };
        own.iter()
            .chain(self.entries(ANY))
            .filter(|rule| {
                (rule.action == ANY || rule.action == action)
                    && target.map_or(true, |t| rule.target == ANY || rule.target == t)
            })
            .map(|rule| rule.tier.clone())
            .collect()
    }

    /// The tier of an allowed call: `own`, the caller's, or a stricter one
    /// that the policy asks of an agent in its `chain`. An agent whose own
    /// block names a tier for this call keeps it when it hands the call on.
    /// `*` blocks are left out: they say nothing of an agent of the chain that
    /// they do not say of the caller. `None` stands for `default`.
    pub fn strictest_tier(
        &self,
        own: Option<&str>,
        action: &str,
        target: &str,
        resource: &str,
        chain: &[String],
        default: &str,
    ) -> String {
        // A name that is not known is as strict as the strictest.
        let rank = |tier: &str| {
            let at = TIERS.iter().position(|known| *known == tier);
            at.unwrap_or(TIERS.len())
        };
        let own = own.unwrap_or(default);
        let Some(normalised) = normalize_resource(resource) else {
            return own.into();
        };
        let mut strictest = own;
        for did in chain.iter().filter(|did| *did != ANY) {
            let first = self
                .entries(did)
                .iter()
                .filter(|rule| rule.matches_act(action, target))
                .find(|rule| resource_matches(&rule.resource, &normalised));
            if let Some(rule) = first {
                let tier = rule.tier.as_deref().unwrap_or(default);
                if rank(tier) > rank(strictest) {
                    strictest = tier;
                }
            }
        }
        strictest.into()
    }

    /// The rules as they are written in a policy, with every default filled in.
    pub fn to_json(&self) -> Value {
        let entry = |rule: &Rule| {
            let mut out = Map::new();
            out.insert("id".into(), json!(rule.id));
            out.insert("action".into(), json!(rule.action));
            out.insert("target".into(), json!(rule.target));
            out.insert("resource".into(), json!(rule.resource));
            if let Some(tier) = &rule.tier {
                out.insert("tier".into(), json!(tier));
            }
            if !rule.excepts.is_empty() {
                out.insert("except".into(), json!(rule.excepts));
            }
            Value::Object(out)
        };
        let block = |(did, rules): &(String, Vec<Rule>)| json!({"did": did, "allow": rules.iter().map(entry).collect::<Vec<_>>()});
        self.blocks.iter().map(block).collect()
    }

    /// Decide one call. `chain` is the DIDs of the caller's delegation chain,
    /// root first, and empty for a caller that has none. `None` means the
    /// chain is not known, and then the `except` of every block holds.
    ///
    /// Only the caller's own block and the `"*"` block allow. An `except`
    /// refuses what it covers, whatever any entry allows, and a DID in the
    /// chain adds only its excepts.
    pub fn check(
        &self,
        did: &str,
        action: &str,
        target: &str,
        resource: &str,
        chain: Option<&[String]>,
    ) -> RuleDecision {
        let Some(normalised) = normalize_resource(resource) else {
            return RuleDecision::refused(REASON_INVALID_RESOURCE);
        };
        let own = if did == ANY { &[] } else { self.entries(did) };
        let mut rules = own.iter().chain(self.entries(ANY)).peekable();
        if rules.peek().is_none() {
            return RuleDecision::refused(REASON_UNKNOWN_DID);
        }
        let mut acts = rules
            .filter(|rule| rule.matches_act(action, target))
            .peekable();
        if acts.peek().is_none() {
            return RuleDecision::refused(REASON_NO_MATCHING_RULE);
        }
        let Some(rule) = acts.find(|rule| resource_matches(&rule.resource, &normalised)) else {
            return RuleDecision::refused(REASON_RESOURCE_OUTSIDE_SCOPE);
        };
        if let Some((fence, why)) =
            self.fence_hit_why(did, action, target, resource, chain, false, false)
        {
            return RuleDecision {
                fence: Some(fence),
                plain_problem: why,
                ..RuleDecision::refused(REASON_RESOURCE_OUTSIDE_SCOPE)
            };
        }
        RuleDecision {
            allow: true,
            reason: ALLOWED,
            rule_id: Some(rule.id.clone()),
            tier: rule.tier.clone(),
            fence: None,
            plain_problem: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

/// The problems found, each with its JSON pointer. The same line is kept once.
#[derive(Default)]
struct Problems {
    found: Vec<(String, String)>,
    seen: HashSet<(String, String)>,
}

impl Problems {
    fn add(&mut self, pointer: impl Into<String>, message: impl Into<String>) {
        let line = (pointer.into(), message.into());
        if self.seen.insert(line.clone()) {
            self.found.push(line);
        }
    }

    fn unknown_keys(&mut self, object: &Map<String, Value>, pointer: &str, known: &[&str]) {
        for key in object.keys().filter(|key| !known.contains(&key.as_str())) {
            self.add(pointer, format!("unknown key \"{}\"", cut(key)));
        }
    }

    /// An action or a target: a text of 1 to 256 characters.
    fn name(&mut self, value: Option<&Value>, pointer: String) -> Option<String> {
        let Some(name) = value
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
        else {
            self.add(pointer, "must be a non-empty string");
            return None;
        };
        let control = |c: char| c.is_ascii_control();
        if longer_than(name, MAX_NAME_LENGTH) || name.contains(control) {
            self.add(
                pointer,
                format!("must be at most {MAX_NAME_LENGTH} characters, with no control characters"),
            );
            return None;
        }
        Some(name.into())
    }
}

/// The text, or its start when it has more than 80 characters.
fn cut(text: &str) -> String {
    if !longer_than(text, 80) {
        return text.into();
    }
    text.chars().take(77).chain("...".chars()).collect()
}

/// Whether a block may be for this text: `did:`, a method in small letters and
/// digits, and a name with no space or character that does not print.
fn is_did(text: &str) -> bool {
    let Some((method, name)) = text
        .strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    let in_method = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    !longer_than(text, MAX_DID_LENGTH)
        && !method.is_empty()
        && method.bytes().all(in_method)
        && !name.is_empty()
        && name.chars().all(|c| c != ' ' && is_printable(c))
}

/// `{"fn": "strictestTier", "blocks", "own", "action", "target", "resource",
/// "chain", "default"}` to `{"tier"}`: [`RuleSet::strictest_tier`] for a host
/// that holds its rules itself. `blocks` are the blocks of the DIDs in
/// `chain`, as they were read, with each entry's `action`, `target`,
/// `resource` and `tier`.
pub(crate) fn strictest_tier_json(request: &Value) -> Result<Value> {
    let members = [
        "fn", "blocks", "own", "action", "target", "resource", "chain", "default",
    ];
    object(request, &members)?;
    let bad = |name: &str| CoreError::Json(format!("\"{name}\" is not what strictestTier takes"));
    let text = |from: &Value, name: &str| {
        let value = from.get(name).and_then(Value::as_str);
        value.map(String::from).ok_or_else(|| bad(name))
    };
    let tier = |from: &Value, name: &str| match from.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(tier)) => Ok(Some(tier.clone())),
        Some(_) => Err(bad(name)),
    };
    let list = |from: &Value, name: &str| {
        let value = from.get(name).and_then(Value::as_array);
        value.cloned().ok_or_else(|| bad(name))
    };
    let mut rules = RuleSet::default();
    for block in list(request, "blocks")? {
        let read = |entry: &Value| -> Result<Rule> {
            Ok(Rule {
                action: text(entry, "action")?,
                target: text(entry, "target")?,
                resource: text(entry, "resource")?,
                tier: tier(entry, "tier")?,
                id: String::new(),
                excepts: Vec::new(),
            })
        };
        let entries: Result<Vec<Rule>> = list(&block, "allow")?.iter().map(read).collect();
        rules.add(&text(&block, "did")?, entries?);
    }
    let chain = list(request, "chain")?;
    let chain: Option<Vec<String>> = (chain.iter().map(|d| d.as_str().map(String::from))).collect();
    let strictest = rules.strictest_tier(
        tier(request, "own")?.as_deref(),
        &text(request, "action")?,
        &text(request, "target")?,
        &text(request, "resource")?,
        &chain.ok_or_else(|| bad("chain"))?,
        &text(request, "default")?,
    );
    Ok(json!({ "tier": strictest }))
}

/// The `rules` section of a policy: a list of `{"did", "allow"}` blocks. An
/// entry without a target takes `default_target`. Every problem comes back
/// with its JSON pointer from the top of the document, such as
/// `("/rules/0/did", "must be a DID or \"*\"")`.
pub fn load_blocks(
    blocks: &Value,
    default_target: Option<&str>,
) -> core::result::Result<RuleSet, Vec<(String, String)>> {
    // A target of nothing is no target.
    let default_target = default_target.filter(|target| !target.is_empty());
    let mut problems = Problems::default();
    let mut rules = RuleSet {
        written: true,
        ..RuleSet::default()
    };
    match blocks.as_array() {
        None => problems.add("/rules", "must be a list"),
        Some(blocks) if blocks.len() > MAX_ITEMS => {
            problems.add("/rules", format!("must have at most {MAX_ITEMS} items"));
        }
        Some(blocks) => {
            for (at, block) in blocks.iter().enumerate() {
                let pointer = format!("/rules/{at}");
                read_block(&mut rules, block, &pointer, default_target, &mut problems);
            }
        }
    }
    if problems.found.is_empty() {
        Ok(rules)
    } else {
        Err(problems.found)
    }
}

/// Read one block into the rules, naming each problem.
fn read_block(
    rules: &mut RuleSet,
    block: &Value,
    pointer: &str,
    default_target: Option<&str>,
    problems: &mut Problems,
) {
    let Some(block) = block.as_object() else {
        problems.add(pointer, "must be an object");
        return;
    };
    problems.unknown_keys(block, pointer, &["did", "allow"]);
    let did = block.get("did").and_then(Value::as_str).unwrap_or_default();
    let not_a_did = did != ANY && !is_did(did);
    if not_a_did {
        problems.add(format!("{pointer}/did"), r#"must be a DID or "*""#);
    }
    let Some(allow) = block.get("allow").and_then(Value::as_array) else {
        problems.add(format!("{pointer}/allow"), "must be a list");
        return;
    };
    let fenced = allow.iter().any(|entry| {
        entry
            .as_object()
            .is_some_and(|entry| entry.contains_key("except"))
    });
    if let Some(problem) = block
        .get("did")
        .and_then(Value::as_str)
        .filter(|_| fenced && !not_a_did)
    {
        if let Some(problem) = block_did_problem(problem) {
            problems.add(format!("{pointer}/did"), problem);
        }
    }
    if allow.len() > MAX_ITEMS {
        let message = format!("must have at most {MAX_ITEMS} items");
        problems.add(format!("{pointer}/allow"), message);
        return;
    }
    let mut entries = Vec::new();
    for (at, entry) in allow.iter().enumerate() {
        let default_id = format!("{did}#{at}");
        let pointer = format!("{pointer}/allow/{at}");
        entries.extend(read_entry(
            entry,
            &pointer,
            default_id,
            default_target,
            problems,
        ));
    }
    rules.add(did, entries);
}

/// Read one allow entry, naming each problem. `None` when one of them leaves no
/// rule to make.
fn read_entry(
    entry: &Value,
    pointer: &str,
    default_id: String,
    default_target: Option<&str>,
    problems: &mut Problems,
) -> Option<Rule> {
    let Some(entry) = entry.as_object() else {
        problems.add(pointer, "must be an object");
        return None;
    };
    let known = ["id", "action", "target", "resource", "tier", "except"];
    problems.unknown_keys(entry, pointer, &known);
    let action = problems.name(entry.get("action"), format!("{pointer}/action"));
    let target = match entry.get("target") {
        Some(target) => problems.name(Some(target), format!("{pointer}/target")),
        None if default_target.is_none() => {
            problems.add(
                pointer,
                "has no target and the policy has no top-level target",
            );
            None
        }
        None => default_target.map(Into::into),
    };
    let resource = match entry.get("resource").and_then(Value::as_str) {
        None | Some("") => Err("must be a non-empty string".into()),
        Some(written) if longer_than(written, MAX_WRITTEN_LENGTH) => {
            Err(format!("must be at most {MAX_WRITTEN_LENGTH} characters"))
        }
        Some(written) => normalize_pattern(written),
    };
    let resource = resource
        .map_err(|problem| problems.add(format!("{pointer}/resource"), problem))
        .ok();
    let excepts = match entry.get("except") {
        Some(list) => {
            let pointer = format!("{pointer}/except");
            read_excepts(list, &pointer, resource.as_deref(), problems)
        }
        None => Vec::new(),
    };
    let id = match entry.get("id") {
        None => Some(default_id),
        Some(Value::String(id)) if id.is_empty() => Some(default_id),
        Some(Value::String(id)) if !longer_than(id, MAX_NAME_LENGTH) => Some(id.clone()),
        Some(_) => {
            let message = format!("must be a string of at most {MAX_NAME_LENGTH} characters");
            problems.add(format!("{pointer}/id"), message);
            None
        }
    };
    let tier = entry.get("tier");
    if tier.is_some_and(|tier| !TIERS.map(Value::from).contains(tier)) {
        let message = format!("must be one of {}", TIERS.join(", "));
        problems.add(format!("{pointer}/tier"), message);
    }
    // An entry with any problem is never used, as the rules do not load.
    Some(Rule {
        action: action?,
        target: target?,
        resource: resource?,
        id: id?,
        tier: tier.and_then(Value::as_str).map(Into::into),
        excepts,
    })
}

/// Read an entry's `except` list, naming each problem.
fn read_excepts(
    list: &Value,
    pointer: &str,
    resource: Option<&str>,
    problems: &mut Problems,
) -> Vec<String> {
    let Some(list) = list
        .as_array()
        .filter(|l| (1..=MAX_EXCEPTS).contains(&l.len()))
    else {
        let message = format!("must be a list of 1 to {MAX_EXCEPTS} resource patterns");
        problems.add(pointer, message);
        return Vec::new();
    };
    let mut excepts = Vec::new();
    for (at, pattern) in list.iter().enumerate() {
        match normalize_except(pattern, resource) {
            Ok(pattern) => excepts.push(pattern),
            Err(problem) => problems.add(format!("{pointer}/{at}"), problem),
        }
    }
    excepts
}

// ---------------------------------------------------------------------------
// Rules written in code
// ---------------------------------------------------------------------------

/// Where a problem in rules written in code says it was found, as a file's
/// name would.
const SOURCE: &str = "<rules>";

/// `{"fn": "allow", "document": {...}, "did": "*", "entry": {...}}` to
/// `{"document"}` with the entry added, or `{"errors": [...]}`.
///
/// The whole document is then read by the loader the policy file goes
/// through, so a mistake gets the file's message. An entry for the DID of the
/// last block joins it; any other starts a block.
pub(crate) fn allow_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "document", "did", "entry"])?;
    let member = |name: &str| {
        members
            .get(name)
            .cloned()
            .ok_or_else(|| CoreError::Json(format!("\"{name}\" is needed")))
    };
    let (mut document, did, entry) = (member("document")?, member("did")?, member("entry")?);
    if let Some(document) = document.as_object_mut() {
        let rules = document.entry("rules").or_insert_with(|| json!([]));
        if let Some(blocks) = rules.as_array_mut() {
            let last = blocks
                .last_mut()
                .filter(|block| block.get("did") == Some(&did));
            match last.and_then(|block| block.get_mut("allow")?.as_array_mut()) {
                Some(allow) => allow.push(entry),
                None => blocks.push(json!({"did": did, "allow": [entry]})),
            }
        }
    }
    Ok(match crate::policy::load(&document.to_string(), SOURCE) {
        Ok(_) => json!({"document": document}),
        Err(errors) => json!({"errors": errors}),
    })
}
