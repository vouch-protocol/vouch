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
    ipv4, is_dot, is_space, is_url_like, label_fits, mark_at, match_segments, number_host_problem,
    odd_host_in_name, own_port, piece_matches, schemes_in, shown, starred_start_problem,
    start_problem, tail_has_a_dot_part, tail_problem, url_problem, url_start, Url,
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
    if let Some(problem) = starred_start_problem(value) {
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
    if let Some(problem) = tail_problem(url.method_and_scheme().0, tail) {
        return Err(refused(problem));
    }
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

/// Whether a resource is written plain, as an `except` needs a call to be. A
/// server or the tool behind it may read any other name in several ways (an
/// escape, a stream name, a short name, a trailing dot, a wildcard, a quoted
/// name). A plain name it reads in one. A plain name is printable ASCII with:
///
/// - no `%`, backslash, `;`, quote, backtick, `<`, `>`, `|`, `^`, `[`, `]`, `{`
///   or `}`, so no IPv6 address either;
/// - no `*` (a web address may hold one in its query), no `:$`, no `~` right
///   before a digit, and no `(` right after `$`, `+`, `@`, `!` or `:`;
/// - no part, between `/` and `:`, that starts with a space, starts with a `:`
///   or ends in a dot or a space;
/// - outside a web address, no `?`, a `#` only at the start of a part, and no
///   web scheme, as in `https:host/path`;
/// - in a web address, no host with an empty label, and none that is a number
///   written another way than an IPv4 address is.
///
/// With `pattern` it is an `except`, which may also hold `*`.
fn is_plain(resource: &str, pattern: bool) -> bool {
    let text = if pattern {
        resource.replace('*', "x")
    } else {
        resource.to_string()
    };
    if !has_only_plain_text(&text) {
        return false;
    }
    let Some(url) = Url::read(resource) else {
        return is_plain_name(&text);
    };
    let query = text.find(['?', '#']).unwrap_or(text.len());
    if text[..query].contains('*') {
        return false;
    }
    let (name, _port) = host_and_port(without_user(url.host));
    !name.starts_with('.') && !name.contains("..") && number_host_problem(name, pattern).is_none()
}

/// The part of [`is_plain`] that is the same for a name and a web address.
fn has_only_plain_text(text: &str) -> bool {
    let raw = text.as_bytes();
    let is_odd = |(at, &byte): (usize, &u8)| {
        let before = at.checked_sub(1).map(|at| raw[at]);
        let after = raw.get(at + 1).copied();
        let starts = matches!(before, None | Some(b'/' | b':'));
        let ends = matches!(after, None | Some(b'/' | b':' | b'?' | b'#'));
        !(0x20..=0x7e).contains(&byte)
            || b"%\\;<>|^\"'`[]{}".contains(&byte)
            || byte == b':' && after == Some(b'$')
            || byte == b'~' && after.is_some_and(|next| next.is_ascii_digit())
            || b"$+@!:".contains(&byte) && after == Some(b'(')
            || starts && matches!(byte, b' ' | b':')
            || ends && matches!(byte, b'.' | b' ')
    };
    !raw.iter().enumerate().any(is_odd)
}

/// The part of [`is_plain`] for a name that is not a web address, where a `?`
/// or `#` starts no query of its own, and some read `https:host` as an
/// address.
fn is_plain_name(text: &str) -> bool {
    let inner_hash = text
        .match_indices('#')
        .any(|(at, _)| at > 0 && !text[..at].ends_with('/'));
    let schemes = ["http:", "https:", "ws:", "wss:", "ftp:", "file:"];
    let web_scheme = (0..text.len()).any(|at| {
        let starts = at == 0 || matches!(text.as_bytes()[at - 1], b'/' | b':' | b' ');
        starts && mark_at(text, at, &schemes).is_some()
    });
    !text.contains(['*', '?']) && !inner_hash && !web_scheme
}

/// A host without the user name before it.
fn without_user(host: &str) -> &str {
    host.rsplit('@').next().unwrap_or(host)
}

/// The start of an address that names no scheme (see [`readings`]).
const NO_SCHEME: &str = " ://";

/// Whether these parts, from [`fence_parts`], are a web address.
fn is_address(parts: &[String]) -> bool {
    parts[0].ends_with("://")
}

/// A normalised resource (or, with `pattern`, an `except`) as a fence
/// compares them: its parts, with ASCII letters in lower case. A web address
/// is `method scheme://`, its host and its path parts, with nothing that
/// leaves the server or the path the same: no user name, query, fragment or `/`
/// at the end, `https` for http, ws and wss, and no host for file. A call with
/// no port gets its scheme's own.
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
    let has_no_port = !host.is_empty() && host_and_port(&host).1.is_none();
    if let Some(port) = own_port(&scheme).filter(|_| has_no_port && !pattern) {
        host = format!("{host}:{port}");
    }
    let scheme = match scheme.as_str() {
        "http" | "ws" | "wss" => "https",
        scheme => scheme,
    };
    let mut parts = vec![format!("{method} {scheme}://")];
    match host.as_str() {
        "**" => parts.extend(["*".into(), "**".into()]),
        _ => parts.push(host),
    }
    parts.extend(url.segments.iter().map(|part| part.to_string()));
    if parts.len() > 2 && parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}

/// A call, from [`fence_parts`], and what else a tool may read it as. A name
/// may be a path on this computer, as `/etc/x` is `file:///etc/x`, or an
/// address without its scheme, as curl reads `api.example/x` and git reads
/// `git@h.example:x`. A `file:` address may be the name of its path.
fn readings(call: Vec<String>) -> Vec<Vec<String>> {
    if is_address(&call) {
        let path = call[0].ends_with(" file://") && call.len() > 2;
        let name = path.then(|| call[2..].to_vec());
        return [call].into_iter().chain(name).collect();
    }
    let first = call[0].rsplit(' ').next().unwrap_or_default();
    let first = without_user(first);
    let (host, after) = first.split_once(':').unwrap_or((first, ""));
    let labels: Vec<&str> = host.split('.').collect();
    let host = ipv4(&labels).unwrap_or_else(|| host.into());
    let mut address = vec![NO_SCHEME.to_string()];
    if after.is_empty() {
        address.push(host);
    } else if after.bytes().all(|b| b.is_ascii_digit()) {
        address.push(format!("{host}:{after}"));
    } else {
        address.extend([host, after.into()]);
    }
    address.extend_from_slice(&call[1..]);
    let mut file = vec![" file://".to_string(), String::new()];
    file.extend_from_slice(&call);
    vec![call, file, address]
}

/// Whether one part of a fence covers one part of a call, both from
/// [`fence_parts`], where the call is a web address. Where the two leave
/// something open, it does:
///
/// - a method word that only one of them has does not count;
/// - an `except` with no port covers every port, and one with a port also a
///   call with none, when the scheme's own port is not known;
/// - a `*` that is a host name's first label covers one label or more.
fn fence_fits(pattern: &str, segment: &str, place: usize) -> bool {
    if place == 0 && pattern.ends_with("://") {
        let (method, scheme) = pattern.split_once(' ').unwrap_or(("", pattern));
        let (theirs, their_scheme) = segment.split_once(' ').unwrap_or(("", segment));
        let same = scheme == their_scheme || segment == NO_SCHEME;
        return same
            && (matches!(method, "" | "*" | "**") || method == theirs || theirs.is_empty());
    }
    if place != 1 {
        return fence_part_fits(pattern, segment);
    }
    let (name, port) = host_and_port(pattern);
    let (host, their_port) = host_and_port(segment);
    if let (Some(port), Some(their_port)) = (port, their_port) {
        if port != "*" && !label_fits(port, their_port) {
            return false;
        }
    }
    let mine: Vec<&str> = name.split('.').collect();
    let mut labels: Vec<&str> = host.split('.').collect();
    if mine[0] == "*" {
        labels.drain(..labels.len().saturating_sub(mine.len()));
    }
    name == "*"
        || mine.len() == labels.len() && mine.iter().zip(labels).all(|(m, t)| label_fits(m, t))
}

/// The same for a part of a name or a path. It counts whole and up to each `:`
/// in it, so `reports/a.txt` covers `reports/a.txt:notes`.
fn fence_part_fits(pattern: &str, segment: &str) -> bool {
    piece_matches(pattern, segment)
        || segment.contains(':') && piece_matches(&format!("{pattern}:*"), segment)
}

/// Whether an `except` covers a call: a name the `except` matches, or
/// anything under one. `fence` is from [`fence_parts`] and `call` from
/// [`readings`].
fn fence_covers(fence: &[String], call: &[String]) -> bool {
    let names_no_host = |host: &String| matches!(host_and_port(host).0, "" | "*");
    if call[0] == NO_SCHEME && fence.get(1).is_some_and(names_no_host) {
        return false; // Nothing says that the name is a host.
    }
    let mut mine: Vec<&str> = fence.iter().map(String::as_str).collect();
    mine.push("**");
    let theirs: Vec<&str> = call.iter().map(String::as_str).collect();
    if is_address(call) {
        match_segments(&mine, &theirs, fence_fits)
    } else {
        match_segments(&mine, &theirs, |pattern, part, _| {
            fence_part_fits(pattern, part)
        })
    }
}

/// Why an `except` that is not plain does not load.
const NOT_WRITTEN_PLAIN: &str =
    "must be written plain, as a call it covers must be: printable ASCII with none of \
     % \\ ; ? ' \" ` < > | ^ [ ] { }, no :$, no ~ before a digit, no ( after $ + @ ! or :, no # \
     inside a part, and no part that starts with a space or : or ends in a dot or space. Write a \
     web address in full, as in https://host/path, and leave out an IPv6 address, as no call to \
     one is allowed where an except holds";

/// A normalised pattern without the `**` parts at its end: what is left names
/// all of what the pattern covers, as an `except` reads it.
fn without_rest(mut pattern: &str) -> &str {
    while let Some(rest) = pattern.strip_suffix("/**") {
        pattern = rest;
    }
    if pattern == "**" {
        ""
    } else {
        pattern
    }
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
    // Also in its one form: a policy written back out holds that form, and
    // must load again.
    if !is_plain(value, true) || !is_plain(&normalised, true) {
        return Err(NOT_WRITTEN_PLAIN.into());
    }
    if let Some(resource) = resource {
        if without_rest(&normalised) == without_rest(resource) {
            return Err(
                "is the whole of the entry's resource, so the entry would allow nothing".into(),
            );
        }
        if !resource_matches(resource, &normalised) {
            return Err("must lie inside the entry's resource".into());
        }
    }
    Ok(normalised)
}

impl RuleSet {
    /// The id of an entry whose `except` covers the call, or `None`.
    ///
    /// An `except` holds in the caller's block, the `"*"` block and the block
    /// of every DID in the chain, and with no chain known in every block, for
    /// a call the entry's own action and target cover. Where one holds, the
    /// resource as sent and in its one form must be plain. One that is not
    /// counts as fenced.
    fn fenced(
        &self,
        did: &str,
        action: &str,
        target: &str,
        resource: &str,
        normalised: &str,
        chain: Option<&[String]>,
    ) -> Option<&str> {
        let blocks: Vec<&[Rule]> = match chain {
            None => self
                .blocks
                .iter()
                .map(|(_, entries)| &entries[..])
                .collect(),
            Some(chain) => [did, ANY]
                .into_iter()
                .chain(chain.iter().map(String::as_str))
                .map(|did| self.entries(did))
                .collect(),
        };
        let mut entries = blocks
            .into_iter()
            .flatten()
            .filter(|rule| !rule.excepts.is_empty() && rule.matches_act(action, target))
            .peekable();
        let first = *entries.peek()?;
        if !is_plain(resource, false) || !is_plain(normalised, false) {
            return Some(&first.id);
        }
        let readings = readings(fence_parts(normalised, false));
        let covered = |pattern: &String| {
            let fence = fence_parts(pattern, true);
            // A name's other readings are addresses, and an address's a name.
            readings.iter().enumerate().any(|(at, call)| {
                (at == 0 || is_address(call) == is_address(&fence)) && fence_covers(&fence, call)
            })
        };
        let entry = entries.find(|rule| rule.excepts.iter().any(covered))?;
        Some(&entry.id)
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

    fn entries(&self, did: &str) -> &[Rule] {
        self.by_did
            .get(did)
            .map_or(&[], |&at| self.blocks[at].1.as_slice())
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
        if let Some(fence) = self.fenced(did, action, target, resource, &normalised, chain) {
            return RuleDecision {
                fence: Some(fence.into()),
                ..RuleDecision::refused(REASON_RESOURCE_OUTSIDE_SCOPE)
            };
        }
        RuleDecision {
            allow: true,
            reason: ALLOWED,
            rule_id: Some(rule.id.clone()),
            tier: rule.tier.clone(),
            fence: None,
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
    if did != ANY && !is_did(did) {
        problems.add(format!("{pointer}/did"), r#"must be a DID or "*""#);
    }
    let Some(allow) = block.get("allow").and_then(Value::as_array) else {
        problems.add(format!("{pointer}/allow"), "must be a list");
        return;
    };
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
    // Two blocks for one DID are one.
    let at = *rules.by_did.entry(did.into()).or_insert_with(|| {
        rules.blocks.push((did.into(), Vec::new()));
        rules.blocks.len() - 1
    });
    rules.blocks[at].1.extend(entries);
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
