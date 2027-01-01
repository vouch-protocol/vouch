//! A strict reader for one HTTP/1.1 answer.
//!
//! A language whose HTTP client cannot be told which address to connect to
//! opens the connection itself, sends the request `fetchUrl` or
//! `sidecarRequest` made, and after each read hands every byte received so
//! far to `httpAnswer`. The core says how much more it needs, or what the
//! answer is. It reads the answer the way the Python reference does
//! (`vouch/net/ssrf.py`): the status line and headers in at most 16 KiB, a
//! body by Content-Length, chunked, or (a DID document only) up to the end of
//! the connection, and every byte received counted toward one limit.

use serde_json::{json, Value};

use crate::error::{CoreError, Result};
use crate::fetch_rules::{checked_body, refusal, Kind, MAX_HEAD_BYTES};
use crate::rule_request::object;

/// Why a log or a status list with no stated end is refused.
const UNFRAMED: &str = "the answer has no Content-Length and is not chunked";
/// The longest chunk-size line.
const MAX_CHUNK_LINE: usize = 1024;
/// The answers that ask for a redirect.
const REDIRECTS: [u16; 5] = [301, 302, 303, 307, 308];

/// `{"kind", "bytesB64", "ended"}` to one of:
///
/// - `{"more": n}`: read again. `n` is how many bytes are still needed, when
///   that is known, else null.
/// - `{"status", "text"}`: the answer. For a document, a log or a status
///   list the status is always 200 and the text has passed the checks of
///   `fetched`. For the sidecar it is a 2xx status and the body. For a
///   vitals service it is any status that is no redirect, and the body.
/// - `{"refusal"}`: no answer to use. It carries `status` when the server
///   answered with one that is refused (a redirect, a 404, or the
///   sidecar's own refusal, whose words are then the text). It carries
///   `unusable: true` when what came is no DID document or log: a fetch that
///   failed leaves a pinned key in force, and this does not.
///
/// `bytesB64` is everything received so far, in base64. `ended` is true only
/// when the server closed the connection. When the deadline passes, the
/// fetch has failed: do not call this with `ended` true.
pub(crate) fn http_answer_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "kind", "bytesB64", "ended"])?;
    let kind = Kind::from_request(members, true)?;
    let bytes = match members.get("bytesB64").and_then(Value::as_str) {
        Some(text) => crate::did_webvh::base64_decode(text, "bytesB64")?,
        None => return Err(CoreError::Json("\"bytesB64\" must be a string".into())),
    };
    let ended = members
        .get("ended")
        .and_then(Value::as_bool)
        .ok_or_else(|| CoreError::Json("\"ended\" must be true or false".into()))?;
    Ok(read(kind, &bytes, ended))
}

/// One step of reading.
enum Step<T> {
    Ready(T),
    More(Option<usize>),
    Stop(String),
}

/// The value of a step that is ready, or the step itself, returned.
macro_rules! ready {
    ($step:expr) => {
        match $step {
            Step::Ready(value) => value,
            Step::More(n) => return Step::More(n),
            Step::Stop(why) => return Step::Stop(why),
        }
    };
}

/// The status line and the headers.
struct Head {
    status: u16,
    /// The reason phrase, as Latin-1 text.
    reason: String,
    /// Each header: its name in lower case, and its value with the spaces at
    /// either end taken off.
    headers: Vec<(String, String)>,
    /// Where the body starts.
    end: usize,
}

impl Head {
    /// The last value of a header.
    fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// The answer to `bytes`, which is all that was received so far.
///
/// Only the first `answer_limit` bytes are read, as Python never takes in
/// more: when the answer needs more than that, it is refused as too large.
/// What comes after the end of a complete answer is not read.
fn read(kind: Kind, bytes: &[u8], ended: bool) -> Value {
    let limit = kind.answer_limit();
    let over = bytes.len() > limit;
    let view = &bytes[..bytes.len().min(limit)];
    let ended = ended && !over;
    let more = |n: Option<usize>| match over {
        true if kind == Kind::Log => unusable(format!("the answer is larger than {limit} bytes")),
        true => refusal(format!("the answer is larger than {limit} bytes")),
        false => json!({ "more": n }),
    };
    let head = match head(view, ended) {
        Step::Ready(head) => head,
        Step::More(n) => return more(n),
        Step::Stop(why) => return refusal(why),
    };
    let status = head.status;
    let refused = |why: String| json!({ "refusal": why, "status": status });
    if kind == Kind::Vitals {
        // A vitals service says no in a JSON body too, with its own status:
        // the counter client reads the body whatever the status.
        if (300..400).contains(&status) {
            return refused(
                "it sent a redirect, and redirects are not followed: check the vitals service's \
                 address"
                    .into(),
            );
        }
        if status < 200 {
            return refused("the vitals service's answer is not one this client reads".into());
        }
        let body = match body(view, &head, kind, ended) {
            Step::Ready(body) => body,
            Step::More(n) => return more(n),
            Step::Stop(why) => return refusal(why),
        };
        return match String::from_utf8(body) {
            Ok(text) => json!({ "status": status, "text": text }),
            Err(_) => refused("the vitals service's answer is not UTF-8 text".into()),
        };
    }
    if kind == Kind::Sidecar {
        if (300..400).contains(&status) {
            return refused(
                "it sent a redirect, and redirects are not followed: check the sidecar's address"
                    .into(),
            );
        }
        if status < 200 {
            return refused("the sidecar's answer is not one this client reads".into());
        }
    } else if REDIRECTS.contains(&status) {
        return refused(format!("HTTP {status}: redirects are not followed"));
    } else if status != 200 {
        return refused(format!("HTTP {status}"));
    }
    let body = match (kind, status) {
        // An answer that has no body, as Python's http.client reads it.
        (Kind::Sidecar, 204) => Vec::new(),
        _ => match body(view, &head, kind, ended) {
            Step::Ready(body) => body,
            Step::More(n) => return more(n),
            // A log that is too large came and was refused, as in Python.
            Step::Stop(why) if kind == Kind::Log && why == too_large(kind.max_bytes()) => {
                return unusable(why)
            }
            Step::Stop(why) => return refusal(why),
        },
    };
    if kind != Kind::Sidecar {
        return match checked_body(kind, &body) {
            Ok(text) => json!({ "status": 200, "text": text }),
            Err(why) if kind != Kind::StatusList => unusable(why),
            Err(why) => refusal(why),
        };
    }
    if (200..300).contains(&status) {
        return match String::from_utf8(body) {
            Ok(text) => json!({ "status": status, "text": text }),
            Err(_) => refused("the sidecar's answer is not UTF-8 text".into()),
        };
    }
    // The sidecar said no: its own words, else the reason phrase.
    let said = String::from_utf8_lossy(&body);
    let said = said.trim_matches(crate::did_web::py_space);
    let reason = head.reason.trim_matches(crate::did_web::py_space);
    refused(match (said.is_empty(), reason.is_empty()) {
        (false, _) => sidecar_words(said),
        (true, false) => sidecar_words(reason),
        (true, true) => "no reason given".to_string(),
    })
}

fn too_large(max: usize) -> String {
    format!("the document is larger than {max} bytes")
}

/// A refusal of a document or a log that the server did send. A guard must
/// not take it for a fetch that failed.
fn unusable(why: String) -> Value {
    json!({ "refusal": why, "unusable": true })
}

/// How many characters of the sidecar's own words a refusal repeats.
const SIDECAR_WORDS: usize = 300;

/// The sidecar's words as a refusal repeats them: each character that is not
/// plain printable ASCII becomes `?`, and the text is cut to
/// [`SIDECAR_WORDS`] characters, with `...` at the end when something was
/// cut. So the words cannot move the cursor, turn text around, or fill a
/// log.
fn sidecar_words(said: &str) -> String {
    let plain: String = said
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect();
    crate::py_printable::cut(&plain, SIDECAR_WORDS)
}

/// The next line from `start`: where it ends and where the next one starts.
/// It may be at most `limit` bytes long, its CRLF left out.
fn line(view: &[u8], start: usize, limit: usize, ended: bool) -> Step<(usize, usize)> {
    let rest = &view[start..];
    // A CRLF past `limit` makes the line too long, so look no further.
    let window = &rest[..rest.len().min(limit + 2)];
    match window.windows(2).position(|pair| pair == b"\r\n") {
        Some(end) => Step::Ready((start + end, start + end + 2)),
        None if rest.len() > limit => Step::Stop("the answer has a line that is too long".into()),
        None if ended => Step::Stop("the answer ended early".into()),
        None => Step::More(None),
    }
}

/// `HTTP/1.0` or `HTTP/1.1`, a space, three digits, then nothing or a space
/// and a reason with no line feed in it.
fn status_line(line: &[u8]) -> Option<(u16, &[u8])> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let rest = match rest.first()? {
        b'0' | b'1' => rest[1..].strip_prefix(b" ")?,
        _ => return None,
    };
    let digits = rest.get(..3)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let status = digits
        .iter()
        .fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
    match &rest[3..] {
        [] => Some((status, b"")),
        [b' ', reason @ ..] if !reason.contains(&b'\n') => Some((status, reason)),
        _ => None,
    }
}

/// A header name: one or more token characters.
fn is_token(byte: &u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(byte)
}

/// Bytes with the ASCII spaces at either end taken off, as Python's
/// `bytes.strip()` does.
fn strip(bytes: &[u8]) -> &[u8] {
    let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = bytes.iter().position(|b| !space(b)).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !space(b))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}

/// The status line and the headers, read strictly.
fn head(view: &[u8], ended: bool) -> Step<Head> {
    let (end, mut at) = ready!(line(view, 0, MAX_HEAD_BYTES, ended));
    let Some((status, reason)) = status_line(&view[..end]) else {
        return Step::Stop("the answer is not HTTP/1.x".into());
    };
    let mut used = end;
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let (line_end, next) = ready!(line(view, at, MAX_HEAD_BYTES, ended));
        used += line_end - at + 2;
        if used > MAX_HEAD_BYTES {
            return Step::Stop("the answer's headers are too long".into());
        }
        if line_end == at {
            return Step::Ready(Head {
                status,
                reason: latin1(reason),
                headers,
                end: next,
            });
        }
        let text = &view[at..line_end];
        let Some(colon) = text.iter().position(|b| *b == b':') else {
            return Step::Stop("the answer has a malformed header".into());
        };
        let name = &text[..colon];
        if name.is_empty() || !name.iter().all(is_token) {
            return Step::Stop("the answer has a malformed header".into());
        }
        let name = latin1(name).to_ascii_lowercase();
        let once = ["content-length", "transfer-encoding", "location"];
        if once.contains(&name.as_str()) && headers.iter().any(|(n, _)| *n == name) {
            return Step::Stop(format!("the answer repeats {name}"));
        }
        headers.push((name, latin1(strip(&text[colon + 1..]))));
        at = next;
    }
}

/// The body: by Content-Length, chunked, or up to the end of the connection.
/// Any other transfer encoding is refused. It may be at most the kind's
/// limit. A log or a status list must say where it ends, by Content-Length or
/// chunks: an answer cut short by a dropped connection then cannot pass as a
/// whole one.
fn body(view: &[u8], head: &Head, kind: Kind, ended: bool) -> Step<Vec<u8>> {
    let max = kind.max_bytes();
    let larger = || Step::Stop(too_large(max));
    let length = head.get("content-length");
    if let Some(encoding) = head.get("transfer-encoding") {
        if encoding.to_lowercase() != "chunked" || length.is_some() {
            return Step::Stop("the answer uses a transfer encoding that is not supported".into());
        }
        return chunked(view, head.end, max, ended);
    }
    if let Some(length) = length {
        let plain =
            !length.is_empty() && length.len() <= 12 && length.bytes().all(|b| b.is_ascii_digit());
        let Some(length) = plain.then(|| length.parse::<u64>().ok()).flatten() else {
            return Step::Stop("the answer has a malformed Content-Length".into());
        };
        if length > max as u64 {
            return larger();
        }
        let need = head.end + length as usize;
        return match view.len() >= need {
            true => Step::Ready(view[head.end..need].to_vec()),
            false if ended => Step::Stop("the answer ended early".into()),
            false => Step::More(Some(need - view.len())),
        };
    }
    if matches!(kind, Kind::Log | Kind::StatusList) {
        return Step::Stop(UNFRAMED.into());
    }
    if view.len() - head.end > max {
        return larger();
    }
    match ended {
        true => Step::Ready(view[head.end..].to_vec()),
        // Only the end, or one byte past the limit, settles this answer, so a
        // caller need not ask again before then.
        false => Step::More(Some(head.end + max + 1 - view.len())),
    }
}

/// A chunked body, and the trailers after it.
fn chunked(view: &[u8], start: usize, max: usize, ended: bool) -> Step<Vec<u8>> {
    let malformed = || Step::Stop("the answer has a malformed chunk".into());
    let mut at = start;
    let mut body = Vec::new();
    loop {
        let (line_end, next) = ready!(line(view, at, MAX_CHUNK_LINE, ended));
        let size_line = &view[at..line_end];
        let size_text = strip(size_line.split(|b| *b == b';').next().unwrap_or_default());
        let hex = !size_text.is_empty()
            && size_text.len() <= 8
            && size_text.iter().all(u8::is_ascii_hexdigit);
        if !hex {
            return malformed();
        }
        let size = size_text.iter().fold(0usize, |n, d| {
            n * 16 + (*d as char).to_digit(16).unwrap_or(0) as usize
        });
        if size == 0 {
            at = next;
            break;
        }
        if body.len() + size > max {
            return Step::Stop(too_large(max));
        }
        let need = next + size + 2;
        if view.len() < need {
            return match ended {
                true => Step::Stop("the answer ended early".into()),
                false => Step::More(Some(need - view.len())),
            };
        }
        body.extend_from_slice(&view[next..next + size]);
        if &view[next + size..need] != b"\r\n" {
            return malformed();
        }
        at = need;
    }
    let mut used = 0;
    loop {
        let (line_end, next) = ready!(line(view, at, MAX_HEAD_BYTES, ended));
        used += line_end - at + 2;
        if used > MAX_HEAD_BYTES {
            return Step::Stop("the answer's trailers are too long".into());
        }
        if line_end == at {
            return Step::Ready(body);
        }
        at = next;
    }
}
