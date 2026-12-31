//! Web addresses in a rule and in a call: one form for each, and how a
//! pattern fits one.
//!
//! The functions here have the names and the order they have in the Python
//! reference, `vouch/policy/rules.py`, so a change there is easy to follow.
//! The table of what each one reads is in the description at the top of that
//! file and in `test-vectors/policy-rules/README.md`.

use std::collections::HashMap;

use crate::host_letters::{BOUNDS, UPPER_BOUNDS};

/// Whether a character is read as a space: the space, and the Unicode spaces
/// that look like one.
pub(crate) fn is_space(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200b}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// Whether the text holds a control character.
pub(crate) fn has_control_chars(text: &str) -> bool {
    text.chars().any(char::is_control)
}

/// The dots some tools turn into plain ones (fullwidth, one dot leader, small
/// full stop, two dot leader and its vertical form), and the fullwidth `;` and
/// `?`, which end a part for some servers once mapped: the text each stands
/// for, or `None` for any other character.
fn look_alike_dot(c: char) -> Option<&'static str> {
    match c {
        '\u{ff0e}' | '\u{2024}' | '\u{fe52}' => Some("."),
        '\u{2025}' | '\u{fe30}' => Some(".."),
        '\u{ff1b}' => Some(";"),
        '\u{ff1f}' => Some("?"),
        _ => None,
    }
}

/// Whether a character is one of the slashes and backslashes some tools turn
/// into plain ones: fullwidth slash and backslash, division slash, fraction
/// slash, big solidus, set minus, small reverse solidus, yen sign and won sign.
fn is_look_alike_slash(c: char) -> bool {
    matches!(
        c,
        '\u{ff0f}'
            | '\u{ff3c}'
            | '\u{2215}'
            | '\u{2044}'
            | '\u{29f8}'
            | '\u{2216}'
            | '\u{fe68}'
            | '\u{a5}'
            | '\u{20a9}'
    )
}

/// The schemes a URL client fetches. Their addresses have a host and no user
/// name; only `file:` may leave the host empty.
const FETCHED: [&str; 6] = ["http", "https", "ws", "wss", "ftp", "file"];

/// Where a `*` stops inside a query or fragment: `/`, `\`, `&`, `;`, `#` and
/// their escapes. Some servers split a query at `;`, so a value never runs
/// past one.
const IN_A_QUERY: [&str; 10] = ["/", "\\", "&", ";", "#", "%2f", "%5c", "%26", "%3b", "%23"];
/// Where a `*` stops inside a part of a path.
const IN_A_PART: [&str; 2] = [";", "%3b"];
/// What a web address's path may not hold: "/", "\", "?" and "#", encoded.
const ENCODED_IN_PATH: [&str; 4] = ["%2f", "%5c", "%3f", "%23"];
/// An escaped "%" before the escape of a ".", "/" or "\\", which a server that
/// decodes twice reads as that character.
const TWICE_ESCAPED: [&str; 3] = ["%252e", "%252f", "%255c"];

/// The port each scheme uses when an address names none.
pub(crate) fn own_port(scheme: &str) -> Option<&'static str> {
    match scheme {
        "http" | "ws" => Some("80"),
        "https" | "wss" => Some("443"),
        "ftp" => Some("21"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Small readers
// ---------------------------------------------------------------------------

/// The length of the mark that stands at `at`, its letters in either case.
pub(crate) fn mark_at(text: &str, at: usize, marks: &[&str]) -> Option<usize> {
    let rest = &text.as_bytes()[at..];
    marks
        .iter()
        .map(|mark| mark.len())
        .zip(marks)
        .find(|(len, mark)| {
            rest.len() >= *len && rest[..*len].eq_ignore_ascii_case(mark.as_bytes())
        })
        .map(|(len, _)| len)
}

/// Where the first of the marks stands, or `None`.
pub(crate) fn find_mark(text: &str, marks: &[&str]) -> Option<usize> {
    (0..text.len()).find(|&at| mark_at(text, at, marks).is_some())
}

/// The text split at each mark, with the marks kept: a piece, a mark, a
/// piece, and so on. Empty pieces stay.
fn split_at_marks<'a>(text: &'a str, marks: &[&str]) -> Vec<&'a str> {
    let (mut out, mut from, mut at) = (Vec::new(), 0, 0);
    while at < text.len() {
        match mark_at(text, at, marks) {
            Some(len) => {
                out.push(&text[from..at]);
                out.push(&text[at..at + len]);
                at += len;
                from = at;
            }
            None => at += 1,
        }
    }
    out.push(&text[from..]);
    out
}

/// The byte an escape at `at` stands for, or `None` when none starts there.
fn escape_at(raw: &[u8], at: usize) -> Option<u8> {
    let digit = |i: usize| raw.get(i).and_then(|&b| (b as char).to_digit(16));
    if raw.get(at) != Some(&b'%') {
        return None;
    }
    Some((digit(at + 1)? * 16 + digit(at + 2)?) as u8)
}

/// The text with every percent escape decoded, a run of them at a time as
/// UTF-8, or `None` when one does not spell UTF-8 text. A `%` that starts no
/// escape stays as it is.
pub(crate) fn decoded(text: &str) -> Option<String> {
    let raw = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut from, mut at) = (0, 0);
    while at < raw.len() {
        let (start, mut run) = (at, Vec::new());
        while let Some(byte) = escape_at(raw, at) {
            run.push(byte);
            at += 3;
        }
        if run.is_empty() {
            at += 1;
            continue;
        }
        out.push_str(&text[from..start]);
        out.push_str(core::str::from_utf8(&run).ok()?);
        from = at;
    }
    out.push_str(&text[from..]);
    Some(out)
}

/// The text with a backslash and each look-alike slash as `/`, and each
/// look-alike dot as the text it stands for.
fn undisguised(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match look_alike_dot(c) {
            Some(plain) => out.push_str(plain),
            None if c == '\\' || is_look_alike_slash(c) => out.push('/'),
            None => out.push(c),
        }
    }
    out
}

/// The text as a server may read it once it decodes it. `None` when an escape
/// does not spell UTF-8 text.
pub(crate) fn shown(text: &str) -> Option<String> {
    decoded(text).map(|plain| undisguised(&plain))
}

/// A URL's path, or its query or fragment with `query`, in the one form a web
/// guard signs and the rules read a web address in.
///
/// Each escape is written in upper case, and one that stands for a letter,
/// digit, `-`, `.`, `_` or `~` is written plain. A `%` that starts no escape
/// becomes `%25`. Any other character than those and `!$&()*+,;=:@/` (and `?`
/// in a query) is written as the escapes of its UTF-8 bytes.
pub(crate) fn url_text(text: &str, query: bool) -> String {
    let raw = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < raw.len() {
        let escaped = escape_at(raw, at);
        let byte = escaped.unwrap_or(raw[at]);
        let plain = byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
        let kept = b"!$&()*+,;=:@/".contains(&byte) || (query && byte == b'?');
        if plain || (kept && escaped.is_none()) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
        at += if escaped.is_some() { 3 } else { 1 };
    }
    out
}

// ---------------------------------------------------------------------------
// "." and ".." parts
// ---------------------------------------------------------------------------

/// The text without what the dot check drops at both of its ends: a tab, the
/// spaces, `+` (a space in a query) and the control characters.
fn bare(text: &str) -> &str {
    text.trim_matches(|c: char| c == '+' || c.is_control() || is_space(c))
}

/// Whether a piece is `.` or `..` up to its first `;`, `?` or `#`, once what
/// some tools drop at both ends is gone. A look-alike dot counts as a dot, and
/// a fullwidth `;` or `?` as the plain one.
fn reads_as_dots(piece: &str) -> bool {
    let mut plain = String::with_capacity(piece.len());
    for c in piece.chars() {
        match look_alike_dot(c) {
            Some(text) => plain.push_str(text),
            None => plain.push(c),
        }
    }
    let cut = plain.split([';', '?', '#']).next().unwrap_or_default();
    matches!(bare(cut), "." | "..")
}

/// Whether a part reads as `.` or `..`, also when its escapes are decoded once
/// more, as a server that decodes twice reads it.
pub(crate) fn is_dot(piece: &str) -> bool {
    if reads_as_dots(piece) {
        return true;
    }
    if !piece.contains('%') {
        return false;
    }
    shown(piece).is_some_and(|again| again != piece && again.split('/').any(reads_as_dots))
}

/// Whether the text holds a `.` or `..` part between `/` or `\`, plain,
/// encoded or written with look-alikes, or an escape that does not spell
/// UTF-8 text.
pub(crate) fn has_a_dot_part(text: &str) -> bool {
    shown(text).is_none_or(|plain| plain.split('/').any(is_dot))
}

/// The same for a web address's query or fragment, whose pieces also split at
/// `&`, `=`, `;`, `#` and `?`.
pub(crate) fn tail_has_a_dot_part(tail: &str) -> bool {
    shown(tail).is_none_or(|plain| plain.split(['/', '&', '=', ';', '#', '?']).any(is_dot))
}

/// Whether a name holds a `.` or `..` part that only shows once a server
/// decodes it, such as `%2e%2e/`, `..%2f` or `..\`.
pub(crate) fn hides_a_climb(value: &str) -> bool {
    let pieces = split_at_marks(value, &["/", "?", "#", "%3f", "%23"]);
    pieces.into_iter().step_by(2).any(|segment| {
        shown(segment).is_none_or(|plain| plain != segment && plain.split('/').any(is_dot))
    })
}

// ---------------------------------------------------------------------------
// The start of a web address
// ---------------------------------------------------------------------------

/// The pieces of text that starts as a web address does, in its one form or
/// not: what comes before it, a method word, the gap after it, the scheme, and
/// the slashes and backslashes after the ":".
struct Start<'a> {
    lead: &'a str,
    method: &'a str,
    gap: &'a str,
    scheme: &'a str,
    slashes: &'a str,
}

/// The text cut where the characters stop being ones that `keep` takes.
fn run(text: &str, keep: impl Fn(char) -> bool) -> (&str, &str) {
    text.split_at(text.find(|c| !keep(c)).unwrap_or(text.len()))
}

/// Read the start of a web address. With `starred`, a `*` may stand anywhere
/// in the method word and the scheme; else the method word is `*` or `**`
/// alone, or a word, and the scheme has two or more characters.
fn read_start(value: &str, starred: bool) -> Option<Start<'_>> {
    let is_slash = |c: char| c == '/' || c == '\\';
    let starts_well =
        |word: &str| word.starts_with(|c: char| c.is_ascii_alphabetic() || (starred && c == '*'));
    let (lead, rest) = run(value, |c| is_slash(c) || is_space(c));

    let (word, after) = run(rest, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '*')
    });
    let (gap, after_gap) = run(after, is_space);
    let is_method =
        starts_well(word) && (starred || !word.contains('*')) || matches!(word, "*" | "**");
    let (method, gap, rest) = if is_method && !gap.is_empty() {
        (word, gap, after_gap)
    } else {
        ("", "", rest)
    };

    let (scheme, rest) = run(rest, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-') || (starred && c == '*')
    });
    if !starts_well(scheme) || (!starred && scheme.len() < 2) {
        return None;
    }
    let (slashes, _) = run(rest.strip_prefix(':')?, is_slash);
    (!slashes.is_empty()).then_some(Start {
        lead,
        method,
        gap,
        scheme,
        slashes,
    })
}

/// How long the `METHOD scheme://` start of a web address is, or 0 when the
/// value is not a web address. One letter before `://` is a drive.
pub(crate) fn url_start(value: &str) -> usize {
    match read_start(value, false) {
        Some(s)
            if s.lead.is_empty() && matches!(s.gap, "" | " ") && s.slashes.starts_with("//") =>
        {
            s.method.len() + s.gap.len() + s.scheme.len() + "://".len()
        }
        _ => 0,
    }
}

/// Whether a URL reader may take the value for a web address, in its one form
/// or not.
pub(crate) fn is_url_like(value: &str) -> bool {
    read_start(value, false).is_some()
}

/// What is wrong with the start of text that looks like a web address but is
/// not in its one form, in a few words.
pub(crate) fn start_problem(value: &str) -> Option<String> {
    let start = read_start(value, false)?;
    let scheme = start.scheme;
    Some(if !start.lead.is_empty() {
        r#"it has a "/", "\" or space before its start; begin with the method word or scheme"#
            .into()
    } else if !start.method.is_empty() && start.gap != " " {
        "it has more than one space, or another kind of space, after the method word; write one plain space".into()
    } else if start.slashes.contains('\\') {
        format!(r#"it has a backslash after "{scheme}:"; write "//""#)
    } else {
        format!(r#"it has one "/" after "{scheme}:"; write two"#)
    })
}

/// Where a `scheme:/` or `scheme:\` stands in a name, left to right, as where
/// it starts and where its ":" is. The scheme is two or more ASCII letters,
/// digits, `+`, `.` and `-` that start with a letter, taken from as far left
/// as it goes.
pub(crate) fn schemes_in(value: &str) -> Vec<(usize, usize)> {
    let raw = value.as_bytes();
    let mut found = Vec::new();
    for colon in 0..raw.len() {
        if raw[colon] != b':' || !matches!(raw.get(colon + 1), Some(b'/' | b'\\')) {
            continue;
        }
        let kept = |b: &&u8| b.is_ascii_alphanumeric() || b"+.-".contains(b);
        let start = colon - raw[..colon].iter().rev().take_while(kept).count();
        let first = (start..colon.saturating_sub(1)).find(|&at| raw[at].is_ascii_alphabetic());
        found.extend(first.map(|at| (at, colon)));
    }
    found
}

/// Where a host in a name holds a character a URL reader may end the host at,
/// before the next `/`, and how long that character is as written.
fn odd_in_host(text: &str) -> Option<(usize, usize)> {
    for (at, c) in text.char_indices() {
        let odd =
            matches!(c, '?' | '#' | '@' | '\\' | '\u{ff20}' | '\u{fe6b}') || is_look_alike_slash(c);
        if odd {
            return Some((at, c.len_utf8()));
        }
        if c == '/' {
            return None;
        }
        if let Some(len) = mark_at(text, at, &["%3f", "%23", "%40", "%5c", "%2f"]) {
            return Some((at, len));
        }
    }
    None
}

/// The scheme with its slashes, and the odd character, for the first
/// `scheme:/` in a name whose host holds a character a URL reader may end the
/// host at. `None` when there is none.
pub(crate) fn odd_host_in_name(value: &str) -> Option<(&str, &str)> {
    for (start, colon) in schemes_in(value) {
        let slashes = run(&value[colon + 1..], |c| c == '/' || c == '\\').0;
        let host = colon + 1 + slashes.len();
        if let Some((at, len)) = odd_in_host(&value[host..]) {
            return Some((&value[start..host], &value[host + at..host + at + len]));
        }
        // A backslash after the first slash is one too, the last one first.
        if let Some(at) = slashes.rfind('\\').filter(|&at| at > 0) {
            let odd = colon + 1 + at;
            return Some((&value[start..odd], &value[odd..odd + 1]));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// The parts of a web address
// ---------------------------------------------------------------------------

/// The path part, and everything from the first `?` or `#`: the query or
/// fragment, empty when there is none.
fn split_tail(value: &str) -> (&str, &str) {
    value.split_at(value.find(['?', '#']).unwrap_or(value.len()))
}

/// The text before the first `mark` and after it, or all of it and nothing.
fn partition(text: &str, mark: char) -> (&str, &str) {
    text.split_once(mark).unwrap_or((text, ""))
}

/// A web address in its parts. The path starts at the first `/` after the
/// host and ends before the tail, its query or fragment. A `/` at the end of
/// the path leaves an empty last segment; a path of `/` alone has none.
pub(crate) struct Url<'a> {
    pub start: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub segments: Vec<&'a str>,
    pub tail: &'a str,
}

impl<'a> Url<'a> {
    /// The parts of a value that [`url_start`] takes for a web address, or
    /// `None` when it does not.
    pub fn read(value: &'a str) -> Option<Self> {
        let (start, rest) = value.split_at(url_start(value));
        if start.is_empty() {
            return None;
        }
        let (rest, tail) = split_tail(rest);
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let segments = if path.trim_matches('/').is_empty() {
            Vec::new()
        } else {
            path.split('/').skip(1).collect()
        };
        Some(Url {
            start,
            host,
            path,
            segments,
            tail,
        })
    }

    /// The method word (or "") as written, and the scheme in lower case.
    pub fn method_and_scheme(&self) -> (&'a str, String) {
        let words = &self.start[..self.start.len() - "://".len()];
        let (method, scheme) = words.split_once(' ').unwrap_or(("", words));
        (method, scheme.to_ascii_lowercase())
    }

    /// The names between the `//` and the path that a tool may read as a
    /// folder: the user name and password, and the host name without its
    /// port. An IPv6 address in brackets is none.
    pub fn authority_names(&self) -> Vec<&'a str> {
        let (mut names, host) = match self.host.split_once('@') {
            Some((user, host)) => (user.split(':').collect(), host),
            None => (Vec::new(), self.host),
        };
        if !host.starts_with('[') {
            names.push(partition(host, ':').0);
        }
        names
    }

    /// The address put back together: its start, its host, its path segments,
    /// then the tail, after the `/` of a path that is `/` alone.
    pub fn joined(&self) -> String {
        let segments: Vec<String> = self.segments.iter().map(|s| (*s).to_string()).collect();
        join(self.start, self.host, self.path, &segments, self.tail)
    }

    /// The address in its one form, as a rule and a call are read: the method
    /// word in upper case, the scheme in lower case and the port without
    /// leading zeros. For http, https, ws, wss, ftp and file also the host's
    /// ASCII letters in lower case, no port when it is the scheme's own, and
    /// the path, query and fragment as [`url_text`] writes them. Another
    /// scheme keeps its host, path and tail as written.
    pub fn one_form(&self) -> String {
        let (method, scheme) = self.method_and_scheme();
        let (user, host) = self
            .host
            .split_at(self.host.rfind('@').map_or(0, |at| at + 1));
        let cut = if host.starts_with('[') {
            host.find(']').map_or(0, |at| at + 1)
        } else {
            host.find(':').unwrap_or(host.len())
        };
        let (name, port) = host.split_at(cut);
        let mut name = name.to_string();
        let mut port = port.to_string();
        if port.len() > 1 && !port.contains('*') {
            port = format!(":{}", port[1..].trim_start_matches('0'));
        }
        let mut segments: Vec<String> = self.segments.iter().map(|s| (*s).to_string()).collect();
        let mut tail = self.tail.to_string();
        if FETCHED.contains(&scheme.as_str()) {
            name.make_ascii_lowercase();
            if port
                .strip_prefix(':')
                .is_some_and(|p| Some(p) == own_port(&scheme))
            {
                port.clear();
            }
            segments = segments.iter().map(|s| url_text(s, false)).collect();
            if let Some(whole) = self.tail.strip_prefix('?') {
                let (query, fragment) = match whole.split_once('#') {
                    Some((query, fragment)) => (query, format!("#{}", url_text(fragment, true))),
                    None => (whole, String::new()),
                };
                tail = format!("?{}{fragment}", url_text(query, true));
            } else if let Some(fragment) = self.tail.strip_prefix('#') {
                tail = format!("#{}", url_text(fragment, true));
            }
        }
        let gap = if method.is_empty() { "" } else { " " };
        let start = format!("{}{gap}{scheme}://", method.to_ascii_uppercase());
        join(
            &start,
            &format!("{user}{name}{port}"),
            self.path,
            &segments,
            &tail,
        )
    }
}

/// A web address from its parts. A path of `/` alone keeps its `/` only
/// before a query or fragment.
fn join(start: &str, host: &str, path: &str, segments: &[String], tail: &str) -> String {
    let mut out = format!("{start}{host}");
    for segment in segments {
        out.push('/');
        out.push_str(segment);
    }
    if !tail.is_empty() && path == "/" {
        out.push('/');
    }
    out + tail
}

// ---------------------------------------------------------------------------
// The host
// ---------------------------------------------------------------------------

/// Whether a code point is in a table of runs: each pair is the first of a
/// run and the one after its last.
fn in_runs(bounds: &[u32], c: char) -> bool {
    bounds.partition_point(|&bound| bound <= c as u32) % 2 == 1
}

fn is_plain_host_character(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~')
}

/// Whether a host name may hold the character; in a rule also a `*`.
fn in_host_name(c: char, pattern: bool) -> bool {
    is_plain_host_character(c) || (pattern && c == '*') || in_runs(BOUNDS, c)
}

/// What is wrong with the text between a web address's `//` and its path, in
/// a few words, or `None`. It is a host: a name or an IPv6 address in
/// brackets, then an optional `:` and port number. A rule may write `*` in the
/// name and the port. For a scheme a URL client fetches that is all, and only
/// `file:` may leave the host empty. Any other scheme may leave it empty, or
/// put one plain user name before it, as in `git@` or `name:secret@`.
fn host_problem(authority: &str, scheme: &str, pattern: bool) -> Option<String> {
    let fetched = FETCHED.contains(&scheme);
    let (user, host) = match authority.split_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, authority),
    };
    if user.is_some() && fetched {
        return Some(format!(
            r#""{scheme}:" takes no user name before the host; write {scheme}://host/path"#
        ));
    }
    if user.is_some_and(|user| user.contains('%')) {
        return Some(
            "its user name or password holds \"%\"; leave the password out of the rule, and \
             write the user name as plain text"
                .into(),
        );
    }
    if host.contains('%') {
        return Some(
            "its host holds \"%\"; write the host as plain text, with no zone id, or name a \
             local socket with a plain name rule, such as unix/var/run/docker.sock"
                .into(),
        );
    }
    if authority.contains(is_space) {
        return Some("its host holds a space; take it out".into());
    }
    if host.contains('@') {
        return Some(r#"it holds a second "@" before its path, so no rule can allow it"#.into());
    }
    if let Some(user) = user {
        let bad = user
            .chars()
            .find(|&c| !is_plain_host_character(c) && c != ':')
            .or_else(|| (user.matches(':').count() > 1).then_some(':'));
        if user.is_empty() || bad.is_some() {
            let said = bad.map_or("is empty".into(), |bad| format!(r#"holds "{bad}""#));
            return Some(format!(
                "its user name before the host {said}; write it exactly, with letters, \
                 digits, \".\", \"-\", \"_\", \"~\" and at most one \":\""
            ));
        }
        if host.is_empty() {
            return Some("it has a user name and no host; write the host after the @".into());
        }
    }
    if host.contains(',') {
        return Some(
            "it names more than one host; a rule names one host, so write one rule for each".into(),
        );
    }
    if host.is_empty() {
        return (fetched && scheme != "file")
            .then(|| format!(r#""{scheme}:" needs a host; write {scheme}://host/path"#));
    }
    if let (true, [drive, b':']) = (scheme == "file", host.as_bytes()) {
        if drive.is_ascii_alphabetic() {
            return Some(
                "it has a drive where the host goes; write three slashes before the drive, as in \
                 file:///C:/data"
                    .into(),
            );
        }
    }
    let (name, port) = if let Some(inside) = host.strip_prefix('[') {
        let Some((literal, port)) = inside.split_once(']') else {
            return Some(r#"its IPv6 address needs its closing "]""#.into());
        };
        if let Some(problem) = ipv6_problem(literal) {
            return Some(problem);
        }
        (&host[..host.len() - port.len()], port)
    } else {
        let (name, port) = host.split_at(host.find(':').unwrap_or(host.len()));
        if let Some(problem) = host_name_problem(name, pattern) {
            return Some(problem);
        }
        (name, port)
    };
    if let Some(problem) = port_problem(port, pattern) {
        return Some(problem);
    }
    if !fetched {
        return None;
    }
    if let Some(bad) = name
        .chars()
        .find(|&c| !c.is_ascii() && in_runs(UPPER_BOUNDS, c))
    {
        return Some(format!(
            r#"its host holds the upper-case letter "{bad}"; write the host in lower case"#
        ));
    }
    if name.starts_with('[') {
        return None;
    }
    number_host_problem(name, pattern)
}

/// What is wrong with an IPv6 address, the text between its brackets.
fn ipv6_problem(literal: &str) -> Option<String> {
    let known = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.';
    (literal.is_empty() || !literal.chars().all(known))
        .then(|| r#"its IPv6 address in brackets holds only hex digits, ":" and ".""#.into())
}

/// What is wrong with a host name, before its port.
fn host_name_problem(name: &str, pattern: bool) -> Option<String> {
    if name.is_empty() {
        return Some("it has a port and no host name; write the host before the port".into());
    }
    let bad = name.chars().find(|&c| !in_host_name(c, pattern))?;
    Some(format!(
        "its host holds \"{bad}\"; write a host of letters and marks from Unicode 15.0, \
         digits, \".\", \"-\", \"_\" and \"~\", or its xn-- form"
    ))
}

/// What is wrong with what follows a host: nothing, or `:` and a port.
fn port_problem(port: &str, pattern: bool) -> Option<String> {
    let first = port.chars().next()?;
    if first != ':' {
        return Some(format!(
            r#"its host holds "{first}" after "]"; write a port as :8443"#
        ));
    }
    let digits = &port[1..];
    let known = |c: char| c.is_ascii_digit() || (pattern && c == '*');
    if digits.is_empty() || !digits.chars().all(known) {
        return Some("its port is not a number; write it as digits, as in :8443".into());
    }
    if digits.contains('*') {
        return None;
    }
    let in_range = digits.trim_start_matches('0').parse::<u16>().is_ok();
    (!in_range).then(|| {
        "its port is not between 1 and 65535; write a port in that range, as in :8443".into()
    })
}

/// Whether a host's label is a number from 0 to 255 with no leading zeros.
fn is_octet(label: &str) -> bool {
    label.bytes().all(|b| b.is_ascii_digit())
        && (label == "0" || !label.starts_with('0'))
        && label.parse::<u8>().is_ok()
}

/// What is wrong with a host name that a URL reader takes for an IPv4
/// address, as its last label is a number, or `None`. It must be one written
/// as four numbers from 0 to 255 with no leading zeros; a rule may write `*`
/// for whole numbers, as in `10.0.0.*`.
pub(crate) fn number_host_problem(name: &str, pattern: bool) -> Option<String> {
    let labels: Vec<&str> = name.split('.').collect();
    let last = match labels[..] {
        [.., before, ""] => before,
        [.., last] => last,
        [] => "",
    };
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    let is_number = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    if !is_number || (labels.len() == 4 && labels.iter().all(|label| is_octet(label))) {
        return None;
    }
    let mut address = None;
    if pattern && name.contains('*') {
        if labels.len() == 4 && labels.iter().all(|l| l.contains('*') || is_octet(l)) {
            return None;
        }
    } else {
        address = ipv4(&labels);
    }
    Some(match address {
        Some(address) => {
            format!("its host {name} is read as the IP address {address}; write {address}")
        }
        None => "its host ends in a number, so it is read as an IP address, but it is not four \
                 numbers from 0 to 255; write the address that way, as in 127.0.0.1"
            .into(),
    })
}

/// The IPv4 address a URL reader takes a host's labels for, as four numbers,
/// or `None` when it takes none (the WHATWG URL rules: a label is a decimal
/// number, an octal one after a "0", or a hex one after "0x"; the last stands
/// for the bytes the others leave).
pub(crate) fn ipv4(labels: &[&str]) -> Option<String> {
    let labels = match labels {
        [first @ .., ""] if !first.is_empty() => first,
        all => all,
    };
    if labels.len() > 4 {
        return None;
    }
    let mut numbers = Vec::new();
    for label in labels {
        let hex = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"));
        let (digits, base) = match hex {
            Some(digits) => (digits, 16),
            None if label.len() > 1 && label.starts_with('0') => (&label[1..], 8),
            None => (*label, 10),
        };
        if (digits.is_empty() && base != 16) || !digits.chars().all(|c| c.is_digit(base)) {
            return None;
        }
        // A label may have any number of zeros in front, as 00000000000251
        // is 169.
        let digits = digits.trim_start_matches('0');
        if digits.len() > 12 {
            return None;
        }
        numbers.push(match digits {
            "" => 0,
            _ => u64::from_str_radix(digits, base).ok()?,
        });
    }
    let (&last, others) = numbers.split_last()?;
    if others.iter().any(|&n| n > 255) || last >> (8 * (4 - others.len())) != 0 {
        return None;
    }
    let high = others.iter().zip([24, 16, 8]);
    let value = last + high.map(|(n, shift)| n << shift).sum::<u64>();
    let bytes = (value as u32).to_be_bytes();
    Some(bytes.map(|byte| byte.to_string()).join("."))
}

/// What breaks a web address's one form, in a few words, or `None`.
pub(crate) fn url_problem(value: &str, url: &Url, pattern: bool) -> Option<String> {
    let (method, scheme) = url.method_and_scheme();
    if !pattern && method.starts_with('*') {
        return Some("a call names its method".into());
    }
    let plain = decoded(value);
    if plain.as_deref().is_some_and(has_control_chars) {
        return Some(
            "its escapes spell a control character, such as %0A or %00; take it out".into(),
        );
    }
    if find_mark(value, &TWICE_ESCAPED).is_some() {
        return Some(
            "it holds %252e, %252f or %255c, which a server that decodes twice reads as \".\", \
             \"/\" or \"\\\"; no rule can allow that"
                .into(),
        );
    }
    if value.contains('\\') {
        return Some(r#"it holds a backslash; write "/" instead"#.into());
    }
    let end = if url.tail.is_empty() {
        value.trim_end_matches('/')
    } else {
        value
    };
    if end.ends_with(is_space) {
        return Some("it ends with a space; take it out".into());
    }
    if let Some(problem) = host_problem(url.host, &scheme, pattern) {
        return Some(problem);
    }
    if url.path.contains("//") {
        return Some(
            r#"its path holds "//"; write one "/", as no rule can allow a path with "//""#.into(),
        );
    }
    if find_mark(url.path, &ENCODED_IN_PATH).is_some() {
        return Some(
            "its path holds an encoded \"/\", \"\\\", \"?\" or \"#\"; no rule can allow that, so ask \
             for the address with its path decoded"
                .into(),
        );
    }
    None
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

/// Whether a pattern, where `*` stands for any text, covers the text.
pub(crate) fn piece_matches(pattern: &str, text: &str) -> bool {
    let mut pieces: Vec<&str> = pattern.split('*').collect();
    if pieces.len() == 1 {
        return text == pattern;
    }
    let (start, end) = (pieces.remove(0), pieces.pop().unwrap_or_default());
    let Some(mut rest) = text.strip_prefix(start).and_then(|t| t.strip_suffix(end)) else {
        return false;
    };
    for piece in pieces {
        let Some(at) = rest.find(piece) else {
            return false;
        };
        rest = &rest[at + piece.len()..];
    }
    true
}

/// Whether one label of a pattern's host covers one label of a host, where
/// each `*` stands for one or more characters.
pub(crate) fn label_fits(pattern: &str, text: &str) -> bool {
    let mut pieces: Vec<&str> = pattern.split('*').collect();
    if pieces.len() == 1 {
        return text == pattern;
    }
    let (start, end) = (pieces.remove(0), pieces.pop().unwrap_or_default());
    let Some(mut rest) = text.strip_prefix(start).and_then(|t| t.strip_suffix(end)) else {
        return false;
    };
    for piece in pieces {
        let mut characters = rest.chars();
        if characters.next().is_none() {
            return false;
        }
        rest = characters.as_str();
        let Some(at) = rest.find(piece) else {
            return false;
        };
        rest = &rest[at + piece.len()..];
    }
    !rest.is_empty()
}

/// A host as its name and its port; the port is `None` when there is none.
pub(crate) fn host_and_port(host: &str) -> (&str, Option<&str>) {
    if host.starts_with('[') {
        let end = host.find(']').map_or(0, |at| at + 1);
        return (
            &host[..end],
            host[end..]
                .chars()
                .next()
                .map(|c| &host[end + c.len_utf8()..]),
        );
    }
    match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    }
}

/// Whether a pattern's host name and port cover a web address's. A name of
/// `*` alone covers any one host name, dots and all. Otherwise the names are
/// compared label by label. A port of `*` covers any port and no port; no port
/// covers only no port.
fn name_and_port_fit(pattern: &str, host: &str) -> bool {
    let (name, port) = host_and_port(pattern);
    let (their_name, their_port) = host_and_port(host);
    let port_fits = match (port, their_port) {
        (Some("*"), _) | (None, None) => true,
        (Some(port), Some(their_port)) => label_fits(port, their_port),
        _ => false,
    };
    if !port_fits {
        return false;
    }
    if name == "*" {
        return !their_name.is_empty();
    }
    if name.starts_with('[') || their_name.starts_with('[') {
        // An IPv6 address is one whole, never labels.
        return name == their_name;
    }
    let mine: Vec<&str> = name.split('.').collect();
    let theirs: Vec<&str> = their_name.split('.').collect();
    mine.len() == theirs.len() && mine.iter().zip(theirs).all(|(m, t)| label_fits(m, t))
}

/// Whether a pattern's host covers a web address's host. A `*` never stands
/// for an empty host and never reaches across an `@`, and the user name before
/// an `@` is compared exactly.
fn host_fits(pattern: &str, host: &str) -> bool {
    if !host.is_empty() && !pattern.contains('@') && !host.contains('@') {
        return name_and_port_fit(pattern, host);
    }
    if pattern == host {
        return true;
    }
    match (pattern.split_once('@'), host.split_once('@')) {
        (Some((mine, name)), Some((theirs, other))) => {
            !other.is_empty() && mine == theirs && name_and_port_fit(name, other)
        }
        _ => false,
    }
}

/// Whether one pattern segment matches one segment of a web address, the one
/// at `place`. The host is segment 1, and the empty segment after a `/` at the
/// end of the path matches only an empty one.
fn fits(pattern: &str, segment: &str, place: usize) -> bool {
    if place == 1 {
        return host_fits(pattern, segment);
    }
    if segment.is_empty() {
        return pattern.is_empty();
    }
    if place == 0 || !segment.contains([';', '%']) {
        return piece_matches(pattern, segment);
    }
    // A "*" in a path part stops at ";" and its escape, as in a query.
    let mine = split_at_marks(pattern, &IN_A_PART);
    let theirs = split_at_marks(segment, &IN_A_PART);
    mine.len() == theirs.len()
        && mine.iter().zip(theirs).enumerate().all(|(at, (m, t))| {
            if at % 2 == 1 {
                *m == t
            } else {
                piece_matches(m, t)
            }
        })
}

/// Whether a pattern's segments cover a resource's, where `fits` says whether
/// one covers another at its place. A `**` takes as few segments as it can.
/// When what follows it does not fit, only the last `**` takes one more: an
/// earlier one would gain nothing.
pub(crate) fn match_segments(
    pattern: &[&str],
    resource: &[&str],
    fits: impl Fn(&str, &str, usize) -> bool,
) -> bool {
    let (mut at, mut place) = (0, 0);
    // The last "**", and where what follows it was tried.
    let mut last: Option<(usize, usize)> = None;
    while place < resource.len() {
        let next = pattern.get(at);
        if next == Some(&"**") {
            last = Some((at, place));
            at += 1;
        } else if next.is_some_and(|next| fits(next, resource[place], place)) {
            at += 1;
            place += 1;
        } else if let Some((star, took)) = last {
            last = Some((star, took + 1));
            at = star + 1;
            place = took + 1;
        } else {
            return false;
        }
    }
    pattern[at..].iter().all(|segment| *segment == "**")
}

/// How a normalised resource or pattern is matched against a web address: its
/// segments, and the query or fragment that is matched apart from them. A
/// pattern written as a name is cut there too. A rule's `**` host is a `*` and
/// a `**`, so it takes a host first.
fn view(value: &str) -> (Vec<&str>, &str) {
    let Some(url) = Url::read(value) else {
        let (head, tail) = split_tail(value);
        return (head.split('/').filter(|s| !s.is_empty()).collect(), tail);
    };
    let mut segments = vec![&url.start[..url.start.len() - "//".len()]];
    match url.host {
        "**" => segments.extend(["*:*", "**"]),
        host => segments.push(host),
    }
    segments.extend(url.segments);
    (segments, url.tail)
}

/// A web address's query or fragment, from its `?` or `#`, as pieces and the
/// marks between them. Empty pieces stay. No query is one empty piece.
fn query_pieces(tail: &str) -> Vec<&str> {
    let Some(mark) = tail.chars().next() else {
        return vec![""];
    };
    // The mark a tail starts with is part of its first piece, never a break.
    let from = mark.len_utf8();
    let mut pieces = split_at_marks(&tail[from..], &IN_A_QUERY);
    pieces[0] = &tail[..from + pieces[0].len()];
    pieces
}

/// Whether a rule's query or fragment covers a web address's. A `*` stops at
/// `/`, `\`, `&`, `#` and their escapes, an empty piece matches only an empty
/// piece, and a `**` that ends the rule's stands for the rest of it, empty or
/// not.
fn query_fits(pattern: &str, tail: &str) -> bool {
    let open = pattern.strip_suffix("**");
    let mine = query_pieces(open.unwrap_or(pattern));
    let mut theirs = query_pieces(tail);
    if open.is_some() {
        theirs.truncate(mine.len());
    }
    let last = mine.len() - 1;
    mine.len() == theirs.len()
        && mine.iter().zip(theirs).enumerate().all(|(at, (m, t))| {
            if at % 2 == 1 {
                *m == t
            } else if open.is_some() && at == last {
                piece_matches(&format!("{m}*"), t)
            } else {
                m.is_empty() == t.is_empty() && piece_matches(m, t)
            }
        })
}

/// The keys of a web address's query, from its `?` to its `#`: the text
/// before the first `=` of each piece between `&` and `;`.
fn query_keys(tail: &str) -> Vec<&str> {
    let Some(query) = tail.strip_prefix('?') else {
        return Vec::new();
    };
    let query = partition(query, '#').0;
    query
        .split(['&', ';'])
        .map(|piece| partition(piece, '=').0)
        .collect()
}

/// How many times each key comes.
fn counted<'a>(keys: impl Iterator<Item = &'a str>) -> HashMap<&'a str, usize> {
    let mut seen = HashMap::new();
    for key in keys {
        *seen.entry(key).or_insert(0) += 1;
    }
    seen
}

/// Whether each key a rule's query names (one with no `*`) comes as many
/// times in the address's query as in the rule's, keys compared in the one
/// form. A server that reads one value per key may read the other one, so
/// `?user=alice&**` does not cover `?user=alice&user=bob`.
fn keys_fit(pattern: &str, tail: &str) -> bool {
    let named = query_keys(pattern).into_iter();
    let named = counted(named.filter(|key| !key.is_empty() && !key.contains('*')));
    if named.is_empty() {
        return true;
    }
    let theirs = counted(query_keys(tail).into_iter());
    named
        .iter()
        .all(|(key, count)| theirs.get(key) == Some(count))
}

/// Whether a normalised pattern covers a normalised web address. The path and
/// the query or fragment are matched apart. A pattern without a query allows
/// any when its last segment is `*` or `**`, and none otherwise.
pub(crate) fn covers(pattern: &str, address: &str) -> bool {
    let (segments, tail) = view(pattern);
    let (theirs, their_tail) = view(address);
    if !match_segments(&segments, &theirs, fits) {
        return false;
    }
    if tail == "?**" && !their_tail.starts_with('?') {
        return true;
    }
    if tail.is_empty() {
        return their_tail.is_empty() || matches!(segments.last(), Some(&("*" | "**")));
    }
    query_fits(tail, their_tail) && keys_fit(tail, their_tail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// A shared vector of `test-vectors/policy-rules`, or of the folder
    /// `VOUCH_RULES_REPO` names. A file that is not there fails the test.
    fn shared(name: &str) -> Value {
        let here = concat!(env!("CARGO_MANIFEST_DIR"), "/../..").to_string();
        let repo = std::env::var("VOUCH_RULES_REPO").unwrap_or(here);
        let path = format!("{repo}/test-vectors/policy-rules/{name}");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{path} is needed"));
        serde_json::from_str(&text).expect("a shared vector is JSON")
    }

    #[test]
    fn the_letters_are_the_shared_ones() {
        let table = shared("host-letters.json");
        let runs = |bounds: &[u32]| -> Value {
            bounds
                .chunks(2)
                .map(|run| json!([run[0], run[1] - 1]))
                .collect()
        };
        assert_eq!(runs(BOUNDS), table["ranges"]);
        assert_eq!(runs(UPPER_BOUNDS), table["upper"]);
        // Each table is searched by halves, so it must be in order.
        assert!(BOUNDS.is_sorted() && UPPER_BOUNDS.is_sorted());
    }

    #[test]
    fn a_url_text_reads_back_as_itself() {
        for (text, query, want) in [
            ("/files/café", false, "/files/caf%C3%A9"),
            ("/%66iles/caf%c3%a9", false, "/files/caf%C3%A9"),
            ("q='x y'", true, "q=%27x%20y%27"),
            ("a?b", false, "a%3Fb"),
            ("a?b", true, "a?b"),
            ("100%", false, "100%25"),
            ("%2", false, "%252"),
            ("%é", false, "%25%C3%A9"),
            ("a%2fb%3b", false, "a%2Fb%3B"),
        ] {
            assert_eq!(url_text(text, query), want);
            assert_eq!(url_text(want, query), want);
        }
    }
}
