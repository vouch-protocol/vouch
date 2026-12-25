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
    odd_host_in_name, own_port, piece_matches, schemes_in, shown, start_problem,
    tail_has_a_dot_part, url_problem, url_start, Url,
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
    /// With `fence`, when the resource is refused because it is not written
    /// plain: why, in a few words that start with "it" or "its" (see
    /// [`plain_call_problem`]). For the server's own log and the owner only.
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

/// Whether a character is one of `/`, `:`, `?` and `#`, where a part starts.
fn starts_a_part(byte: u8) -> bool {
    matches!(byte, b'/' | b':' | b'?' | b'#')
}

/// The first sign a plain resource holds nowhere, or a pair some tools read in
/// their own way: one of `%\;<>|^"'`[]{}`, or `:$`, `~` and a digit, or `(`
/// after one of `$+@!:`. Searched left to right, each place in that order.
fn odd_sign(text: &str) -> Option<&str> {
    let raw = text.as_bytes();
    (0..raw.len()).find_map(|at| {
        let next = raw.get(at + 1).copied();
        if b"%\\;<>|^\"'`[]{}".contains(&raw[at]) {
            return Some(&text[at..at + 1]);
        }
        let pair = match (raw[at], next) {
            (b':', Some(b'$')) => true,
            (b'~', Some(digit)) => digit.is_ascii_digit(),
            (sign, Some(b'(')) => b"$+@!:".contains(&sign),
            _ => false,
        };
        pair.then(|| &text[at..at + 2])
    })
}

/// What a shell reads in its own way: a variable, as in `$HOME`, `$1` or `$@`,
/// and `&`.
fn shell_sign(text: &str) -> Option<&str> {
    let raw = text.as_bytes();
    (0..raw.len()).find_map(|at| match raw[at] {
        b'&' => Some(&text[at..at + 1]),
        b'$' => raw
            .get(at + 1)
            .filter(|&&b| b.is_ascii_alphanumeric() || b"_@*#?!$-".contains(&b))
            .map(|_| &text[at..at + 2]),
        _ => None,
    })
}

/// Why a name whose first part, or an address whose host, has two or more `:`
/// is not plain: a tool may read it as an IPv6 address written without its
/// brackets.
const TWO_COLONS: &str = "its first part or host holds two or more \":\", as an IPv6 address \
                          does, and no call to one is allowed where an except holds";

/// Why a resource is not written plain, as an `except` needs a call to be, in
/// a few words that start with "it" or "its", or `None` when it is plain. A
/// server or the tool behind it may read one name in several ways; a plain
/// name it reads in one. The checks run in the order the Python reference,
/// `plain_problem` in `vouch/policy/rules.py`, runs them, so each names the
/// same cause. With `pattern` it is an `except`, which may also hold `*`.
pub fn plain_problem(resource: &str, pattern: bool) -> Option<String> {
    let text = if pattern {
        resource.replace('*', "x")
    } else {
        resource.to_string()
    };
    let raw = text.as_bytes();
    let url = url_start(resource) > 0;
    let head = if url {
        &text[..text.find(['?', '#']).unwrap_or(text.len())]
    } else {
        &text[..]
    };
    if raw.iter().any(|b| !(0x20..=0x7e).contains(b)) {
        return Some("it holds a character that is not printable ASCII".into());
    }
    if let Some(odd) = odd_sign(&text) {
        if odd == "[" || odd == "]" {
            return Some(format!(
                "it holds \"{odd}\", as an IPv6 address does, and no call to one is allowed \
                 where an except holds"
            ));
        }
        return Some(format!("it holds \"{odd}\""));
    }
    if let Some(shell) = shell_sign(head) {
        let does = if shell == "&" {
            "ends a command in"
        } else {
            "is a variable to"
        };
        return Some(format!("it holds \"{shell}\", which {does} a shell"));
    }
    let after = |at: usize| at == 0 || starts_a_part(raw[at - 1]);
    if (0..raw.len()).any(|at| matches!(raw[at], b' ' | b':') && after(at)) {
        return Some("it has a part that starts with a space or a \":\"".into());
    }
    let ends = |at: usize| raw.get(at + 1).is_none_or(|&b| starts_a_part(b));
    if (0..raw.len()).any(|at| matches!(raw[at], b'.' | b' ') && ends(at)) {
        return Some("it has a part that ends in a dot or a space".into());
    }
    let head_raw = head.as_bytes();
    let dollar = (0..head_raw.len())
        .any(|at| head_raw[at] == b'$' && head_raw.get(at + 1).is_none_or(|&b| starts_a_part(b)));
    if dollar {
        return Some(
            "it has a part that ends in \"$\", as in c$, which Windows reads as a whole drive"
                .into(),
        );
    }
    if !url {
        return name_plain_problem(&text);
    }
    if head.contains('*') {
        return Some("it holds a \"*\" in its path".into());
    }
    let url = Url::read(resource)?;
    let (_method, scheme) = url.method_and_scheme();
    if scheme.contains('+') {
        return Some(
            "its scheme holds a \"+\", as in git+https, which a tool reads as another scheme"
                .into(),
        );
    }
    if scheme.contains('.') {
        return Some(
            "its scheme holds a \".\", as in compress.zlib, which a tool reads as a file on this \
             computer"
                .into(),
        );
    }
    if FILE_SCHEMES.contains(&scheme.as_str()) {
        return Some(format!(
            "its scheme {scheme} reads a file on this computer, whatever host it names"
        ));
    }
    let host = without_user(url.host);
    if host.matches(':').count() > 1 {
        return Some(TWO_COLONS.into());
    }
    if scheme == "file" && host.contains('~') {
        return Some("its host holds a \"~\", which a tool may read as a home folder".into());
    }
    let (name, _port) = host_and_port(host);
    if name.starts_with('.') || name.contains("..") {
        return Some("its host has an empty part, as in a..example".into());
    }
    number_host_problem(name, pattern)
}

/// The part of [`plain_problem`] for a name that is not a web address.
fn name_plain_problem(text: &str) -> Option<String> {
    let raw = text.as_bytes();
    let home = (0..raw.len())
        .any(|at| raw[at] == b'~' && (at == 0 || matches!(raw[at - 1], b'/' | b':' | b' ' | b'=')));
    if home {
        return Some("it holds a \"~\", which a shell reads as a home folder".into());
    }
    if let Some(at) = text.find(['*', '?']) {
        return Some(format!("it holds \"{}\"", &text[at..at + 1]));
    }
    if (1..raw.len()).any(|at| raw[at] == b'#' && raw[at - 1] != b'/') {
        return Some("it holds a \"#\" inside a part".into());
    }
    if text.contains("://") {
        return Some(
            "it holds \"://\" after its start, so a tool may read an address there".into(),
        );
    }
    let schemes = ["https:", "http:", "wss:", "ws:", "ftp:", "file:"];
    let web_scheme = (0..raw.len()).any(|at| {
        let free = at == 0 || !(raw[at - 1].is_ascii_alphanumeric() || raw[at - 1] == b'_');
        free && mark_at(text, at, &schemes).is_some()
    });
    if web_scheme {
        return Some(
            "it holds a web scheme without its \"//\"; write a web address in full, as in \
             https://host/path"
                .into(),
        );
    }
    let local = (0..raw.len()).any(|at| {
        let free = at == 0 || !(raw[at - 1].is_ascii_alphanumeric() || raw[at - 1] == b'_');
        free && raw[at..]
            .get(..6)
            .is_some_and(|word| word.eq_ignore_ascii_case(b"local:"))
    });
    if local {
        return Some(
            "it holds \"local:\", which a file tool reads as a file on this computer".into(),
        );
    }
    let first = text.split('/').next().unwrap_or_default();
    if first.matches(':').count() > 1 {
        return Some(TWO_COLONS.into());
    }
    option_colon(text).then(|| {
        "it starts with an option word and a \":\", as in /out:x or -Path:x, which a tool reads \
         as the name after the \":\""
            .into()
    })
}

/// Schemes that read a file on this computer whatever host they name, as PHP
/// reads `phar://x/y` and `zip://x#y`, and fsspec reads `local://x/y` as the
/// file `x/y`.
const FILE_SCHEMES: [&str; 9] = [
    "expect", "glob", "local", "netdoc", "ogg", "phar", "php", "rar", "zip",
];

/// Whether a name holds an option word and a `:`, as in `/out:x` or
/// `-Path:x`, which a tool reads as the name after the `:`: at its start or
/// after a space, `=` or `@`, one or more `-` or `/`, a letter or digit, then
/// letters, digits, `_`, `.` and `-`, and a `:`, as in `-out_file:x`.
fn option_colon(text: &str) -> bool {
    let raw = text.as_bytes();
    (0..raw.len()).any(|at| {
        if !(at == 0 || matches!(raw[at - 1], b' ' | b'=' | b'@')) {
            return false;
        }
        let mut end = at;
        while end < raw.len() && matches!(raw[end], b'-' | b'/') {
            end += 1;
        }
        if end == at || !raw.get(end).is_some_and(u8::is_ascii_alphanumeric) {
            return false;
        }
        end += 1;
        while end < raw.len() && (raw[end].is_ascii_alphanumeric() || b"_.-".contains(&raw[end])) {
            end += 1;
        }
        raw.get(end) == Some(&b':')
    })
}

/// A host without the user name before it.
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

/// The host of a `file:` address, in lower case and without its port, or ""
/// for anything else.
fn file_host(normalised: &str) -> String {
    let folded = normalised.to_ascii_lowercase();
    match Url::read(&folded) {
        Some(url) if url.method_and_scheme().1 == "file" => {
            host_and_port(without_user(url.host)).0.to_string()
        }
        _ => String::new(),
    }
}

/// The start of an address that names no scheme (see [`readings`]).
const NO_SCHEME: &str = " ://";

/// The same, for a reading that is surely an address, as it came after a `//`
/// or a user name: a fence whose host is `*` covers any host there.
const AN_ADDRESS: &str = " ?://";

/// Whether a part is an address's start, `method scheme://`.
fn is_start(part: &str) -> bool {
    part.ends_with("://")
}

/// Whether a name starts with a drive, as in `c:reports` or `c:/reports`.
fn starts_with_drive(name: &str) -> bool {
    matches!(name.as_bytes(), [letter, b':', ..] if letter.is_ascii_lowercase())
}

/// The text after the last space, and then after the last `@`.
fn last_word_host(first: &str) -> &str {
    without_user(first.rsplit(' ').next().unwrap_or(first))
}

/// Why a name is not plain when its port is written with a sign or a `_`.
const SIGNED_PORT: &str =
    "it has a port written with a sign or a \"_\", which some tools read as a number";

/// Why a name is not plain when its port is out of range.
const PORT_RANGE: &str = "its port is not a number from 1 to 65535";

/// Why a name is not plain when its host is a number that tools read two ways.
const ZERO_IN_FRONT: &str = "its host is an IP address with a 0 in front of a number, which \
                             some tools read as octal and others as decimal; write it as four \
                             numbers from 0 to 255 with no 0 in front";

/// Whether a text is one or more ASCII digits.
fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// The IPv4 address a reader that takes every number as decimal, with any
/// zeros in front, takes a host's labels for, or `None`. Older readers do
/// this, so `0127.0.0.1` is `127.0.0.1` to them and `87.0.0.1` to a URL
/// reader (see [`ipv4`]).
fn decimal_ipv4(labels: &[&str]) -> Option<String> {
    let labels = match labels {
        [rest @ .., last] if !rest.is_empty() && last.is_empty() => rest,
        _ => labels,
    };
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

/// Why the first part of a name (or an `except`) cannot be read as an address
/// with no scheme (see [`no_scheme`]), or `None`: its port is written with a
/// sign or a `_`, as in `+8080` or `80_80`, which some readers take as 8080,
/// or is not one from 1 to 65535, or its host is a number that a URL reader
/// and a decimal reader take for two addresses (see [`decimal_ipv4`]).
fn no_scheme_problem(first: &str) -> Option<&'static str> {
    let (host, after) = partition_at(last_word_host(first), ':');
    let number_like = {
        let unsigned = after.strip_prefix(['+', '-']).unwrap_or(after);
        unsigned.starts_with(|c: char| c.is_ascii_digit())
            && unsigned.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    };
    if number_like && !all_digits(after) {
        return Some(SIGNED_PORT);
    }
    if all_digits(after) {
        let digits = after.trim_start_matches('0');
        let fits = !digits.is_empty()
            && digits.len() <= 5
            && digits.parse::<u32>().is_ok_and(|port| port <= 65535);
        if !fits {
            return Some(PORT_RANGE);
        }
    }
    let labels: Vec<&str> = host.split('.').collect();
    match decimal_ipv4(&labels) {
        Some(decimal) if Some(&decimal) != ipv4(&labels).as_ref() => Some(ZERO_IN_FRONT),
        _ => None,
    }
}

/// The first part of a name (or an `except`) read as an address with no
/// scheme, as curl reads `api.example:8443/x` and git reads
/// `git@h.example:org/x`: its host, an IPv4 address in its one form, with its
/// port as a URL reader takes it (`08443` is 8443), or else what follows the
/// `:`. `None` when [`no_scheme_problem`] names a problem.
fn no_scheme(first: &str) -> Option<Vec<String>> {
    if no_scheme_problem(first).is_some() {
        return None;
    }
    let (host, after) = partition_at(last_word_host(first), ':');
    let labels: Vec<&str> = host.split('.').collect();
    let host = ipv4(&labels).unwrap_or_else(|| host.into());
    if !all_digits(after) {
        return Some(if after.is_empty() {
            vec![host]
        } else {
            vec![host, after.into()]
        });
    }
    Some(vec![format!("{host}:{}", after.trim_start_matches('0'))])
}

/// Whether a host name (with no port, in lower case) is this computer: empty,
/// `localhost`, `localhost.localdomain`, a name that ends in `.localhost`, or
/// a number a URL reader takes for `0.0.0.0` or an address from `127.0.0.0`
/// to `127.255.255.255`.
fn is_local(name: &str) -> bool {
    if matches!(name, "" | "localhost" | "localhost.localdomain") || name.ends_with(".localhost") {
        return true;
    }
    let labels: Vec<&str> = name.split('.').collect();
    ipv4(&labels).is_some_and(|address| address == "0.0.0.0" || address.starts_with("127."))
}

/// An address on this computer (see [`is_local`]) read as the name of its path
/// and as a `file:` address, with and without a first part that starts with
/// `~`, as ssh reads `localhost/~/x` as `x` in the home folder.
fn local_paths(path: &[String]) -> Vec<Vec<String>> {
    let mut paths = vec![path.to_vec()];
    if path.first().is_some_and(|first| first.starts_with('~')) {
        paths.push(path[1..].to_vec());
    }
    let mut out = with_drives(paths.clone());
    for one in paths {
        let mut file = vec![" file://".to_string(), String::new()];
        file.extend(one);
        out.push(file);
    }
    out
}

/// The text before the first `mark` and after it, or all of it and nothing.
fn partition_at(text: &str, mark: char) -> (&str, &str) {
    text.split_once(mark).unwrap_or((text, ""))
}

/// Whether the first part of an `except` that is a name looks like a host:
/// two or more labels between dots, none empty, as in `admin.corp.example` or
/// `169.254.169.254`, `localhost`, or a number a URL reader takes for an IPv4
/// address, as in `2852039166`.
fn host_like(first: &str) -> bool {
    let host = partition_at(last_word_host(first), ':').0;
    let labels: Vec<&str> = host.split('.').collect();
    if host == "localhost" || (!host.is_empty() && ipv4(&labels).is_some()) {
        return true;
    }
    labels.len() > 1 && labels.iter().all(|label| !label.is_empty())
}

/// The names, and each one that starts with a drive also without it and with
/// the drive as a part of its own: `c:reports/x` is also `reports/x` and
/// `c:/reports/x`, as Windows reads it on the drive's current folder.
fn with_drives(names: Vec<Vec<String>>) -> Vec<Vec<String>> {
    let mut out = names.clone();
    for name in &names {
        if name.first().is_some_and(|first| starts_with_drive(first)) {
            let rest = &name[0][2..];
            let mut without = Vec::new();
            if !rest.is_empty() {
                without.push(rest.to_string());
            }
            without.extend_from_slice(&name[1..]);
            out.push(without);
            if !rest.is_empty() {
                let mut apart = vec![name[0][..2].to_string(), rest.to_string()];
                apart.extend_from_slice(&name[1..]);
                out.push(apart);
            }
        }
    }
    out
}

/// The most forms a word may give (see [`named_by`]).
const MAX_FORMS: usize = 64;

/// Why a name is not plain when a word in it gives too many names.
const TOO_MANY_OPTIONS: &str = "it has a group of more than 64 short options";
const TOO_MANY_FORMS: &str = "it can be read as more than 64 names";

/// Why a name is not plain when it names a Windows web folder.
const A_WEB_FOLDER: &str = "it names a Windows web folder, as in host@SSL or host@8080, which \
                            Windows reaches over the web";

/// A word without what some tools read before the name it gives: an option up
/// to its last `=`, as in `--file=x` or `if=x`, and a leading `@` or `-`, as
/// in `@x`. A group of short options is also read from each place inside it,
/// without any `@` there, as `-T/etc/x` names `/etc/x`, `-xf/etc/x` names
/// `/etc/x` and `-d@x` names `x`. Each form is read the same way again, as in
/// `x=-x169.254.169.254`. Each one differs from the word. `Err` says why the
/// word is not plain: a group of short options is longer than 64 signs or
/// there are more than 64 forms, as no call written plain has that many.
fn named_by(word: &str) -> core::result::Result<Vec<String>, &'static str> {
    let mut out: Vec<String> = Vec::new();
    let mut todo = vec![word.to_string()];
    while let Some(next) = todo.pop() {
        let value = next.rsplit('=').next().unwrap_or_default();
        let mut forms = vec![value.trim_start_matches(['@', '-']).to_string()];
        let options = value.trim_start_matches('@');
        let raw = options.as_bytes();
        let short = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if raw.first() == Some(&b'-') && raw.get(1).is_some_and(short) {
            let end = 1 + raw[1..].iter().take_while(|b| short(b)).count();
            if end > MAX_FORMS {
                return Err(TOO_MANY_OPTIONS);
            }
            forms.extend((2..=end).map(|at| options[at..].trim_start_matches('@').to_string()));
        }
        for form in forms {
            if form != word && !out.contains(&form) {
                if out.len() == MAX_FORMS {
                    return Err(TOO_MANY_FORMS);
                }
                out.push(form.clone());
                todo.push(form);
            }
        }
    }
    Ok(out)
}

/// The part of a network path that is a web folder's root, as in
/// `//host/DavWWWRoot/x`, which is `x` on that host.
const WEB_ROOT: &str = "davwwwroot";

/// An address with no scheme, and the same without a first part that is a web
/// folder's root, as Windows reads `//host/DavWWWRoot/x` as `x` on that host.
fn without_web_root(reading: Vec<String>) -> Vec<Vec<String>> {
    if reading.get(2).is_some_and(|part| part == WEB_ROOT) {
        let mut without = reading[..2].to_vec();
        without.extend_from_slice(&reading[3..]);
        return vec![reading, without];
    }
    vec![reading]
}

/// Whether a host names a web folder as Windows does in a network path:
/// `host@SSL`, `host@8080` or `host@SSL@8443`, which it reaches over HTTP or
/// HTTPS. The text is in lower case.
fn web_folder(first: &str) -> bool {
    let raw = first.as_bytes();
    (0..raw.len()).filter(|&at| raw[at] == b'@').any(|at| {
        let rest = &raw[at + 1..];
        let end = if rest.starts_with(b"ssl") {
            3
        } else {
            rest.iter().take_while(|b| b.is_ascii_digit()).count()
        };
        end > 0 && rest.get(end).is_none_or(|&b| b == b'@' || b == b':')
    })
}

/// A call (from [`fence_parts`]), and what else a tool may read it as, or why
/// it is not plain, as a tool may read it as an address no rule can name.
/// A name may be a path on this computer, as `/etc/x` is `file:///etc/x`, a
/// name after a method word, an option sign or a drive (see [`named_by`] and
/// [`with_drives`]), or an address without its scheme (see [`no_scheme`]). A
/// `file:` address may be the name of its path, with or without its host and
/// its drive, and one with a host other than `localhost` is also an address
/// with no scheme, as Windows reads `file://host/share/x` as a network path. A
/// web address on another scheme, and an address with no scheme, whose host
/// is this computer (see [`is_local`]) is also the name of its path (see
/// [`local_paths`]), as scp reads `u@localhost:/etc/x` as `/etc/x`. A web
/// address whose path starts with a `~` part is also read without it. An
/// empty reading is the root, which everything is under.
fn readings(
    call: Vec<String>,
    file_host: &str,
) -> core::result::Result<Vec<Vec<String>>, &'static str> {
    if is_start(&call[0]) {
        let mut out = vec![call.clone()];
        if call.get(2).is_some_and(|part| part.starts_with('~')) {
            let mut without = call[..2].to_vec();
            without.extend_from_slice(&call[3..]);
            out.push(without);
        }
        let path = call[2..].to_vec();
        if !call[0].ends_with(" file://") {
            if is_local(host_and_port(&call[1]).0) {
                out.extend(local_paths(&path));
            }
            return Ok(out);
        }
        let mut names = vec![path.clone()];
        if !file_host.is_empty() {
            let mut hosted = vec![file_host.to_string()];
            hosted.extend_from_slice(&path);
            names.push(hosted);
        }
        out.extend(with_drives(names));
        if !matches!(file_host, "" | "localhost") {
            let labels: Vec<&str> = file_host.split('.').collect();
            let host = ipv4(&labels).unwrap_or_else(|| file_host.into());
            let mut address = vec![AN_ADDRESS.to_string(), host];
            address.extend(path);
            out.extend(without_web_root(address));
        }
        return Ok(out);
    }
    let mut names = vec![call.clone()];
    let word = call[0].rsplit(' ').next().unwrap_or_default().to_string();
    if word != call[0] {
        let mut name = vec![word.clone()];
        name.extend_from_slice(&call[1..]);
        names.push(name);
    }
    let forms = named_by(&word)?;
    // What follows an option sign and an empty value, as in --url=//host/x,
    // is surely an address.
    let bare = word
        .rsplit('=')
        .next()
        .unwrap_or_default()
        .trim_start_matches(['@', '-'])
        .is_empty();
    let mut starts = vec![(call.clone(), false)];
    for named in forms {
        let empty = named.is_empty();
        let mut name = Vec::new();
        if !empty {
            name.push(named);
        }
        name.extend_from_slice(&call[1..]);
        if !name.is_empty() {
            starts.push((name.clone(), bare && empty));
        }
        names.push(name);
    }
    let mut addresses = Vec::new();
    for (start, sure) in &starts {
        let first = start[0].rsplit(' ').next().unwrap_or_default();
        if let Some(problem) = no_scheme_problem(first) {
            return Err(problem);
        }
        if web_folder(first) {
            return Err(A_WEB_FOLDER);
        }
        let address = no_scheme(first).unwrap_or_default();
        let local = address
            .first()
            .is_some_and(|host| is_local(host_and_port(host).0));
        let mut path = address.get(1..).unwrap_or_default().to_vec();
        path.extend_from_slice(&start[1..]);
        let user = first.rfind('@').is_some_and(|at| at > 0);
        let mark = if *sure || user { AN_ADDRESS } else { NO_SCHEME };
        let mut reading = vec![mark.to_string()];
        reading.extend(address);
        reading.extend_from_slice(&start[1..]);
        addresses.extend(without_web_root(reading));
        if local {
            addresses.extend(local_paths(&path));
        }
    }
    let mut out = with_drives(names);
    let mut file = vec![" file://".to_string(), String::new()];
    file.extend(call);
    out.push(file);
    out.extend(addresses);
    Ok(out)
}

/// A call's resource as [`readings`] reads it, from the resource as sent: its
/// readings, or why it is not plain.
fn call_readings(resource: &str) -> core::result::Result<Vec<Vec<String>>, String> {
    let Some(normalised) = normalize_resource(resource) else {
        return Err("it is not a resource the rules can read".into());
    };
    if let Some(problem) =
        plain_problem(resource, false).or_else(|| plain_problem(&normalised, false))
    {
        return Err(problem);
    }
    readings(fence_parts(&normalised, false), &file_host(&normalised)).map_err(Into::into)
}

/// Why a call's resource is not written plain, as an `except` needs it to be,
/// in a few words that start with "it" or "its", or `None` when it is plain.
/// These are the words for the server's log and for the owner. A caller is
/// told only `resource outside scope`.
pub fn plain_call_problem(resource: &str) -> Option<String> {
    call_readings(resource).err()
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

/// Whether one part of a fence covers one part of a call (both from
/// [`fence_parts`]). Where the two leave something open, it does:
///
/// - a method word that only one of them has does not count, and `GET` covers
///   `HEAD`, which many servers answer with their GET handler;
/// - a scheme fits every scheme but `file`, which fits only itself; a fence or
///   a call with no scheme fits every scheme;
/// - an `except` with no port covers every port, and one with a port also a
///   call with none, when the scheme's own port is not known;
/// - a `*` that is a host name's first label covers one label or more;
/// - a part of a name or path counts whole and up to each `:` in it, so
///   `reports/a.txt` covers `reports/a.txt:notes`.
fn fence_fits(pattern: &str, segment: &str, url: bool, place: usize) -> bool {
    if url && place == 0 && is_start(pattern) {
        let (method, scheme) = method_and_scheme_of(pattern);
        let (theirs, their_scheme) = method_and_scheme_of(segment);
        let unnamed = |start: &str| start == NO_SCHEME || start == AN_ADDRESS;
        let same = schemes_fit(scheme, their_scheme) || unnamed(pattern) || unnamed(segment);
        let method_fits = matches!(method, "" | "*" | "**")
            || method == theirs
            || theirs.is_empty()
            || (method, theirs) == ("get", "head");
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
        || segment.contains(':') && piece_matches(&format!("{pattern}:*"), segment)
}

/// Whether a fence's host (with its port) can cover the host of a call read as
/// an address with no scheme. A fence with no host (a `file:` address) cannot.
/// A fence whose host is `*` alone covers one that has a port or looks like a
/// host (see [`host_like`]), but a plain name such as `reports/admin` is no
/// host.
fn names_host(fence_host: &str, call_host: &str, sure: bool) -> bool {
    match host_and_port(fence_host).0 {
        "" => false,
        "*" => sure || host_and_port(call_host).1.is_some() || host_like(call_host),
        _ => true,
    }
}

/// Whether an `except` covers a call: a name the `except` matches, or
/// anything under one. With `under`, also whether it covers something under
/// the call's resource. `fence` is from [`fences`] and `call` from
/// [`readings`]; an empty call is the root, and everything is under it.
fn fence_covers(fence: &[String], call: &[String], under: bool) -> bool {
    if call.is_empty() {
        return under;
    }
    let url = is_start(&call[0]);
    let unnamed = call[0] == NO_SCHEME || call[0] == AN_ADDRESS;
    if unnamed && !names_host(&fence[1], &call[1], call[0] == AN_ADDRESS) {
        return false;
    }
    let fits =
        |pattern: &str, segment: &str, place: usize| fence_fits(pattern, segment, url, place);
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
/// name whose first part looks like a host (see [`host_like`]) is also read as
/// an address with no scheme, so `169.254.169.254` covers
/// `http://169.254.169.254/x` on every scheme and port. One that starts with a
/// drive and names more is also read without it, so `c:/reports` covers
/// `/reports`, which Windows reads on the current drive.
fn fences(pattern: &str) -> Vec<Vec<String>> {
    let fence = fence_parts(pattern, true);
    if is_start(&fence[0]) {
        return vec![fence];
    }
    let mut out = vec![fence.clone()];
    let drive = fence[0].len() == 2 && starts_with_drive(&fence[0]);
    if drive && fence.len() > 1 {
        out.push(fence[1..].to_vec());
    }
    if host_like(&fence[0]) {
        if let Some(address) = no_scheme(&fence[0]) {
            let mut read = vec![NO_SCHEME.to_string()];
            read.extend(address);
            read.extend_from_slice(&fence[1..]);
            out.push(read);
        }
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
            && (open(method)
                || (method == theirs && !open(theirs))
                || (method, theirs) == ("get", "head"));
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

/// What is wrong with the first part of an `except` that is a name, in the
/// words of [`plain_problem`], or `None`: a drive with a name right after it,
/// as in `c:secret`, which Windows reads in the drive's current folder, and a
/// host that [`no_scheme_problem`] finds a problem with.
fn first_part_problem(first: &str) -> Option<String> {
    let folded = first.to_ascii_lowercase();
    if starts_with_drive(&folded) && first.chars().count() > 2 {
        let (drive, rest) = first.split_at(2);
        return Some(format!(
            "it names a drive with no / after it; write {drive}/{rest}"
        ));
    }
    if host_like(&folded) {
        return no_scheme_problem(&folded).map(Into::into);
    }
    None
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
    let mut problem = plain_problem(value, true).or_else(|| plain_problem(&normalised, true));
    if problem.is_none() && url_start(&normalised) == 0 {
        problem = first_part_problem(normalised.split('/').next().unwrap_or_default());
    }
    if let Some(problem) = problem {
        return Err(format!(
            "must be written plain, as a call it covers must be, but {problem}"
        ));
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
    /// the resource is refused because it is not written plain, which that
    /// entry's `except` needs, and false when the `except` covers it.
    ///
    /// An `except` holds in the caller's block, the `"*"` block and the block
    /// of every DID in `chain`, for a call the entry's own action and target
    /// cover. With no chain known (`None`) every block's hold: the caller's
    /// and `"*"` first, then the rest by DID, so the same entry is named in
    /// every language. Where one holds, the resource as sent and in its one
    /// form must be plain; one that is not, or is not usable, counts as fenced.
    pub fn fence_hit(
        &self,
        did: &str,
        action: &str,
        target: &str,
        resource: &str,
        chain: Option<&[String]>,
        under: bool,
    ) -> Option<(String, bool)> {
        self.fence_hit_why(did, action, target, resource, chain, under)
            .map(|(id, why)| (id, why.is_some()))
    }

    /// [`RuleSet::fence_hit`] as `(entry id, why not plain)`, the second
    /// `None` when the `except` covers the call.
    fn fence_hit_why(
        &self,
        did: &str,
        action: &str,
        target: &str,
        resource: &str,
        chain: Option<&[String]>,
        under: bool,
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
        let readings = match call_readings(resource) {
            Ok(readings) => readings,
            Err(problem) => return Some((first.id.clone(), Some(problem))),
        };
        let (call, others) = readings.split_first()?;
        for rule in entries {
            for pattern in &rule.excepts {
                for fence in fences(pattern) {
                    // A name's other readings are addresses, and an address's
                    // a name. An empty reading is a name: the root.
                    let address = is_start(&fence[0]);
                    let kind = |reading: &&Vec<String>| match reading.first() {
                        Some(start) => is_start(start) == address,
                        None => !address,
                    };
                    let mut read: Vec<&Vec<String>> = others
                        .iter()
                        .filter(|r| !r.is_empty())
                        .filter(kind)
                        .collect();
                    read.extend(others.iter().filter(|r| r.is_empty()).filter(kind));
                    let covered = |reading: &&Vec<String>| fence_covers(&fence, reading, under);
                    if [call].iter().chain(read.iter()).any(covered) {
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
        if let Some((fence, why)) = self.fence_hit_why(did, action, target, resource, chain, false)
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
