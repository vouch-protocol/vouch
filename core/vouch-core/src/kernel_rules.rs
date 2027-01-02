//! The rule set for the Linux kernel that follows from a grant.
//!
//! A grant's `credentialSubject.intent.kernelScope` lists what an agent may
//! reach: files and folders (`file`), a host and port (`connect`), and hosts
//! it may ping (`icmp`). This module turns that list into a rule set the same
//! way every time (profile `vouch-kernel-rules/1`), so anyone who holds the
//! grant gets the same rule set and the same digest. Python
//! (`vouch.tools.kernel_rules`) is the reference, and the Go helper
//! (`ebpf/rules`) runs the same steps. All three are checked against
//! `test-vectors/kernel-rules`.
//!
//! The steps:
//!
//! 1. Every entry is checked. Unknown fields, wrong types, relative paths,
//!    "." or ".." path parts, and bad hosts or ports are refused.
//! 2. Paths lose repeated slashes and a trailing slash. Host names go to lower
//!    case. IP addresses are written in their standard short form.
//! 3. Entries of the same kind for the same path (or host and port, or host
//!    for `icmp`) become one rule: the union of their operations, and single
//!    use if any of them is. An `icmp` entry is never single use.
//! 4. Each rule's operations are sorted.
//! 5. Rules are sorted by kind, then by path bytes, or by host bytes and port.
//! 6. The digest is `"u"` and the base64url (no padding) of the bytes
//!    `0x12 0x20` and the SHA-256 of the rule set in canonical form (RFC 8785).
//!
//! Any entry may also carry `labels` for the two-of-three breaker:
//! `private_data`, `untrusted_input` and `exfiltration`. The breaker is on
//! when any entry lists one. Then every rule carries its sorted labels, a
//! `connect` or `icmp` entry without labels gets `exfiltration` and
//! `untrusted_input`, a writable file entry must list its labels, and a host
//! name or port 53 must keep both network labels. Without labels, or with
//! only empty lists, the rule set is exactly as before.
//!
//! Requests (the `kernelRules` and `kernelNarrower` rules of
//! `vouch_tool_rules`):
//!
//! ```text
//! kernelRules    {"fn","grant": text} or {"fn","scope": [...]}, and
//!                optionally "chainBreaker": true when another grant of the
//!                same chain turns the breaker on (stricter checks, the same
//!                rule set)
//!                -> {"ruleSet","canonical","digest"} | {"refused": reason}
//! kernelNarrower {"fn","child","parent"}, each a kernel scope (a list) or a
//!                rule set exactly as kernelRules gives it
//!                -> {"narrower": true|false,"reason": text|null} | {"refused": reason}
//! ```
//!
//! Only `"narrower": true` means yes. A refusal has no `narrower` member.

use alloc::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::did_web::is_inet_aton_address;
use crate::error::{CoreError, Result};
use crate::grant_chain::py_repr_str;
use crate::rule_request::object;

/// The name of this version of the steps. It is part of every rule set, so
/// a change to the steps changes every digest.
pub const PROFILE_ID: &str = "vouch-kernel-rules/1";

/// The longest path accepted, in bytes.
pub const MAX_PATH_BYTES: usize = 200;
/// The most entries one kernel scope may hold.
pub const MAX_ENTRIES: usize = 128;
/// The longest host name accepted.
pub const MAX_HOST_BYTES: usize = 253;

const KIND_CONNECT: &str = "connect";
const KIND_FILE: &str = "file";
const KIND_ICMP: &str = "icmp";

const OP_CONNECT: &str = "connect";
const OP_PING: &str = "ping";
const OP_READ: &str = "read";
const OP_WRITE: &str = "write";

// The breaker's labels are the three classes `vouch trifecta` names.
use crate::trifecta::{
    EXFILTRATION as LABEL_EXFILTRATION, PRIVATE_DATA as LABEL_PRIVATE_DATA,
    UNTRUSTED_INPUT as LABEL_UNTRUSTED_INPUT,
};
/// The two-of-three breaker's classes, in sorted order.
/// Name lookups: a connect entry for this port always keeps the network
/// labels.
const DNS_PORT: u16 = 53;

const LABELS: [&str; 3] = [
    LABEL_EXFILTRATION,
    LABEL_PRIVATE_DATA,
    LABEL_UNTRUSTED_INPUT,
];

/// One rule of a rule set.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    kind: &'static str,
    /// The path of a file rule, or the host of a connect or icmp rule.
    target: String,
    port: u16,
    read: bool,
    write: bool,
    single_use: bool,
    /// The rule's breaker labels (sorted, merged by union). Written only
    /// when the scope has the breaker on.
    labels: BTreeSet<&'static str>,
}

impl Rule {
    fn new(kind: &'static str, target: String, port: u16) -> Rule {
        Rule {
            kind,
            target,
            port,
            read: false,
            write: false,
            single_use: false,
            labels: BTreeSet::new(),
        }
    }

    fn ops(&self) -> Vec<&'static str> {
        match self.kind {
            KIND_CONNECT => vec![OP_CONNECT],
            KIND_ICMP => vec![OP_PING],
            _ => {
                let mut ops = Vec::new();
                if self.read {
                    ops.push(OP_READ);
                }
                if self.write {
                    ops.push(OP_WRITE);
                }
                ops
            }
        }
    }

    /// The rule as JSON, its members in the order Python writes them.
    fn to_json(&self, breaker: bool) -> Value {
        let mut out = Map::new();
        out.insert("kind".into(), Value::from(self.kind));
        match self.kind {
            KIND_FILE => {
                out.insert("path".into(), Value::from(self.target.as_str()));
            }
            KIND_CONNECT => {
                out.insert("host".into(), Value::from(self.target.as_str()));
                out.insert("port".into(), Value::from(self.port));
            }
            _ => {
                out.insert("host".into(), Value::from(self.target.as_str()));
            }
        }
        out.insert("ops".into(), Value::from(self.ops()));
        out.insert("singleUse".into(), Value::from(self.single_use));
        if breaker {
            out.insert(
                "labels".into(),
                Value::from(self.labels.iter().copied().collect::<Vec<_>>()),
            );
        }
        Value::Object(out)
    }
}

/// A refusal, with its reason in Python's words.
type Refusal = String;
type Checked<T> = core::result::Result<T, Refusal>;

fn entry_error(i: usize, what: &str) -> Refusal {
    format!("kernelScope entry {}{what}", i + 1)
}

/// A grant's `credentialSubject.intent.kernelScope` list.
fn kernel_scope_of(grant: &Value) -> Checked<&Value> {
    let grant = grant
        .as_object()
        .ok_or_else(|| "the grant is not a JSON object".to_string())?;
    let subject = grant
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| "the grant has no credentialSubject object".to_string())?;
    let intent = subject
        .get("intent")
        .and_then(Value::as_object)
        .ok_or_else(|| "the grant has no intent object".to_string())?;
    let scope = intent
        .get("kernelScope")
        .ok_or_else(|| "the grant has no kernelScope".to_string())?;
    if !scope.is_array() {
        return Err("kernelScope is not a list".into());
    }
    Ok(scope)
}

fn only_fields(entry: &Map<String, Value>, i: usize, allowed: &[&str]) -> Checked<()> {
    match entry.keys().find(|name| !allowed.contains(&name.as_str())) {
        Some(name) => Err(entry_error(
            i,
            &format!(" has an unknown field {}", py_repr_str(name)),
        )),
        None => Ok(()),
    }
}

fn single_use(entry: &Map<String, Value>, i: usize) -> Checked<bool> {
    match entry.get("singleUse") {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(entry_error(i, ": singleUse must be true or false")),
    }
}

fn normalize_path(raw: Option<&Value>, i: usize) -> Checked<String> {
    let raw = match raw {
        Some(Value::String(raw)) if !raw.is_empty() => raw,
        _ => return Err(entry_error(i, ": a file entry needs a path")),
    };
    if raw.contains('\0') {
        return Err(entry_error(
            i,
            ": the path holds a byte that is not allowed",
        ));
    }
    if !raw.starts_with('/') {
        return Err(entry_error(
            i,
            &format!(": the path {} is not absolute", py_repr_str(raw)),
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." {
            return Err(entry_error(
                i,
                &format!(
                    ": the path {} contains {}",
                    py_repr_str(raw),
                    py_repr_str(part)
                ),
            ));
        }
        parts.push(part);
    }
    let path = format!("/{}", parts.join("/"));
    if path.len() > MAX_PATH_BYTES {
        return Err(entry_error(
            i,
            &format!(": the path is longer than {MAX_PATH_BYTES} bytes"),
        ));
    }
    Ok(path)
}

/// The operations of a file entry: (read, write).
fn file_ops(raw: Option<&Value>, i: usize) -> Checked<(bool, bool)> {
    let list = match raw {
        Some(Value::Array(list)) if !list.is_empty() => list,
        _ => return Err(entry_error(i, ": a file entry needs a non-empty ops list")),
    };
    let (mut read, mut write) = (false, false);
    for item in list {
        match item.as_str() {
            Some(OP_READ) => read = true,
            Some(OP_WRITE) => write = true,
            _ => return Err(entry_error(i, ": file ops are \"read\" and \"write\"")),
        }
    }
    Ok((read, write))
}

/// What Python's `ipaddress.ip_address` makes of a text.
enum Address {
    V4(u32),
    V6 { value: u128, scoped: bool },
}

/// An IPv4 address the way Python reads one: four parts of one to three ASCII
/// digits, no leading zero, none above 255.
fn parse_ipv4(text: &str) -> Option<u32> {
    if text.is_empty() || text.contains('/') {
        return None;
    }
    let octets: Vec<&str> = text.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    let mut value: u32 = 0;
    for octet in octets {
        if octet.is_empty() || !octet.bytes().all(|b| b.is_ascii_digit()) || octet.len() > 3 {
            return None;
        }
        if octet != "0" && octet.starts_with('0') {
            return None;
        }
        let number: u32 = octet.parse().ok()?;
        if number > 255 {
            return None;
        }
        value = (value << 8) | number;
    }
    Some(value)
}

fn parse_hextet(text: &str) -> Option<u128> {
    if text.is_empty() || text.len() > 4 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(text, 16).ok()
}

/// An IPv6 address the way Python reads one, with or without a zone.
fn parse_ipv6(text: &str) -> Option<Address> {
    if text.contains('/') {
        return None;
    }
    let (address, scoped) = match text.split_once('%') {
        None => (text, false),
        Some((_, zone)) if zone.is_empty() || zone.contains('%') => return None,
        Some((address, _)) => (address, true),
    };
    if address.is_empty() || address.chars().count() > 45 {
        return None;
    }
    // At most ten parts, as Python's split(':', maxsplit=9).
    let mut parts: Vec<String> = address.splitn(10, ':').map(str::to_string).collect();
    if parts.len() < 3 {
        return None;
    }
    if parts.last().is_some_and(|last| last.contains('.')) {
        let v4 = parse_ipv4(&parts.pop()?)?;
        parts.push(format!("{:x}", (v4 >> 16) & 0xFFFF));
        parts.push(format!("{:x}", v4 & 0xFFFF));
    }
    if parts.len() > 9 {
        return None;
    }
    let count = parts.len();
    let mut skip: Option<usize> = None;
    for (i, part) in parts.iter().enumerate().take(count - 1).skip(1) {
        if part.is_empty() {
            if skip.is_some() {
                return None;
            }
            skip = Some(i);
        }
    }
    let (high, low, skipped) = match skip {
        Some(at) => {
            let mut high = at;
            let mut low = count - at - 1;
            if parts[0].is_empty() {
                high -= 1;
                if high != 0 {
                    return None;
                }
            }
            if parts[count - 1].is_empty() {
                low -= 1;
                if low != 0 {
                    return None;
                }
            }
            let skipped = 8usize.checked_sub(high + low)?;
            if skipped < 1 {
                return None;
            }
            (high, low, skipped)
        }
        None => {
            if count != 8 || parts[0].is_empty() || parts[count - 1].is_empty() {
                return None;
            }
            (count, 0, 0)
        }
    };
    let mut value: u128 = 0;
    for part in &parts[..high] {
        value = (value << 16) | parse_hextet(part)?;
    }
    // All eight parts skipped ("::") leaves zero.
    value = value.checked_shl(16 * skipped as u32).unwrap_or(0);
    for part in &parts[count - low..] {
        value = (value << 16) | parse_hextet(part)?;
    }
    Some(Address::V6 { value, scoped })
}

fn parse_address(text: &str) -> Option<Address> {
    if let Some(v4) = parse_ipv4(text) {
        return Some(Address::V4(v4));
    }
    parse_ipv6(text)
}

fn ipv4_text(value: u32) -> String {
    let b = value.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

/// Python's short form of an IPv6 address: hex parts without leading zeros,
/// and the longest run of two or more zero parts (the first, on a tie) as
/// "::".
fn ipv6_text(value: u128) -> String {
    let hextets: Vec<String> = (0..8)
        .map(|i| format!("{:x}", (value >> (112 - 16 * i)) & 0xFFFF))
        .collect();
    let (mut best_start, mut best_len) = (0usize, 0usize);
    let (mut start, mut len) = (0usize, 0usize);
    for (i, hextet) in hextets.iter().enumerate() {
        if hextet == "0" {
            if len == 0 {
                start = i;
            }
            len += 1;
            if len > best_len {
                best_len = len;
                best_start = start;
            }
        } else {
            len = 0;
        }
    }
    if best_len < 2 {
        return hextets.join(":");
    }
    let head = hextets[..best_start].join(":");
    let tail = hextets[best_start + best_len..].join(":");
    format!("{head}::{tail}")
}

fn normalize_host(raw: Option<&Value>, i: usize) -> Checked<String> {
    let raw = match raw {
        Some(Value::String(raw)) if !raw.is_empty() => raw,
        _ => return Err(entry_error(i, ": a connect entry needs a host")),
    };
    match parse_address(raw) {
        Some(Address::V4(value)) => return Ok(ipv4_text(value)),
        Some(Address::V6 { value, scoped }) => {
            if scoped || (value >> 32) == 0xFFFF {
                return Err(entry_error(
                    i,
                    &format!(
                        ": write the address {} without a zone or IPv4 mapping",
                        py_repr_str(raw)
                    ),
                ));
            }
            return Ok(ipv6_text(value));
        }
        None => {}
    }
    if raw.contains(':') || raw.contains('%') {
        return Err(entry_error(
            i,
            &format!(": {} is not a valid address", py_repr_str(raw)),
        ));
    }
    let punycode = || {
        entry_error(
            i,
            &format!(
                ": {} is not a valid host name (use punycode for other letters)",
                py_repr_str(raw)
            ),
        )
    };
    if !raw.is_ascii() {
        return Err(punycode());
    }
    let host = raw.to_ascii_lowercase();
    if host.len() > MAX_HOST_BYTES {
        return Err(entry_error(i, ": the host name is too long"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(punycode());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(entry_error(
                i,
                &format!(": {} is not a valid host name", py_repr_str(raw)),
            ));
        }
    }
    let last = labels[labels.len() - 1];
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(entry_error(
            i,
            &format!(
                ": {} is neither an address nor a host name",
                py_repr_str(raw)
            ),
        ));
    }
    if is_inet_aton_address(&host) {
        return Err(entry_error(
            i,
            &format!(
                ": {} is an IP address written another way; \
                 write it as a plain address such as 127.0.0.1",
                py_repr_str(raw)
            ),
        ));
    }
    Ok(host)
}

fn port_of(raw: Option<&Value>, i: usize) -> Checked<u16> {
    // A JSON integer only: 443.0, "443" and true are refused, as in Python.
    match raw.and_then(Value::as_u64) {
        Some(port) if (1..=65535).contains(&port) => Ok(port as u16),
        _ => Err(entry_error(
            i,
            ": the port must be a whole number from 1 to 65535",
        )),
    }
}

/// An entry's `labels`, or None when it has no such field.
fn labels_of(entry: &Map<String, Value>, i: usize) -> Checked<Option<BTreeSet<&'static str>>> {
    let raw = match entry.get("labels") {
        None => return Ok(None),
        Some(raw) => raw,
    };
    let list = raw
        .as_array()
        .ok_or_else(|| entry_error(i, ": labels must be a list"))?;
    let mut out = BTreeSet::new();
    for item in list {
        match item.as_str().and_then(|s| LABELS.iter().find(|l| **l == s)) {
            Some(label) => {
                out.insert(*label);
            }
            None => {
                return Err(entry_error(
                    i,
                    ": labels are \"private_data\", \"untrusted_input\" and \"exfiltration\"",
                ))
            }
        }
    }
    Ok(Some(out))
}

/// The breaker is on when any entry has a non-empty `labels` list.
fn breaker_on(scope: &[Value]) -> bool {
    scope.iter().any(|entry| {
        entry
            .get("labels")
            .and_then(Value::as_array)
            .is_some_and(|list| !list.is_empty())
    })
}

/// A network entry's labels: the default when it lists none and the
/// breaker is on. A host name must keep "exfiltration" and "untrusted_input", since
/// other names can share its addresses.
fn network_labels(
    labels: Option<BTreeSet<&'static str>>,
    host: &str,
    port: u16,
    on: bool,
    chain: bool,
    i: usize,
) -> Checked<BTreeSet<&'static str>> {
    let labels = match labels {
        None if on => {
            return Ok([LABEL_EXFILTRATION, LABEL_UNTRUSTED_INPUT]
                .into_iter()
                .collect())
        }
        None => return Ok(BTreeSet::new()),
        // With the breaker off in the whole chain, empty lists change
        // nothing.
        Some(labels) if !on && !chain => return Ok(labels),
        Some(labels) => labels,
    };
    if parse_address(host).is_none()
        && !(labels.contains(LABEL_EXFILTRATION) && labels.contains(LABEL_UNTRUSTED_INPUT))
    {
        return Err(entry_error(
            i,
            &format!(
                ": labels for the host name {} must include \"exfiltration\" and \"untrusted_input\", \
                 because other names can share its addresses; use an IP address for fewer",
                py_repr_str(host)
            ),
        ));
    }
    if port == DNS_PORT
        && !(labels.contains(LABEL_EXFILTRATION) && labels.contains(LABEL_UNTRUSTED_INPUT))
    {
        return Err(entry_error(i, ": labels for port 53 must include \"exfiltration\" and \"untrusted_input\", because name lookups carry data out and bring answers in"));
    }
    Ok(labels)
}

/// Whether `ops`, when present, is exactly the one-item list `[op]`.
fn only_op(entry: &Map<String, Value>, op: &str) -> bool {
    match entry.get("ops") {
        None => true,
        Some(Value::Array(list)) => list.len() == 1 && list[0].as_str() == Some(op),
        Some(_) => false,
    }
}

/// Turn a kernel scope list into its rules, sorted, and whether the
/// breaker is on.
fn compile_rules(scope: &Value) -> Checked<(Vec<Rule>, bool)> {
    compile_rules_in(scope, false)
}

/// `compile_rules` for a grant of a chain whose breaker another grant turns
/// on (`chain`): every writable file entry must then list its labels, and
/// network labels are checked. It changes what is refused, never the rule
/// set or its digest.
fn compile_rules_in(scope: &Value, chain: bool) -> Checked<(Vec<Rule>, bool)> {
    let scope = scope
        .as_array()
        .ok_or_else(|| "kernelScope is not a list".to_string())?;
    if scope.len() > MAX_ENTRIES {
        return Err(format!(
            "kernelScope has {} entries; the most allowed is {MAX_ENTRIES}",
            scope.len()
        ));
    }
    // A BTreeMap keeps its keys in byte order: connect rules by host bytes
    // then port, file rules by path bytes, icmp rules by host bytes.
    let mut files: BTreeMap<Vec<u8>, Rule> = BTreeMap::new();
    let mut nets: BTreeMap<(Vec<u8>, u16), Rule> = BTreeMap::new();
    let mut pings: BTreeMap<Vec<u8>, Rule> = BTreeMap::new();
    let on = breaker_on(scope);
    for (i, entry) in scope.iter().enumerate() {
        let entry = entry
            .as_object()
            .ok_or_else(|| entry_error(i, " is not an object"))?;
        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| entry_error(i, " has no kind"))?;
        let single = single_use(entry, i)?;
        match kind {
            KIND_FILE => {
                only_fields(entry, i, &["kind", "path", "ops", "singleUse", "labels"])?;
                let path = normalize_path(entry.get("path"), i)?;
                let (read, write) = file_ops(entry.get("ops"), i)?;
                let labels = labels_of(entry, i)?;
                if (on || chain) && labels.is_none() && write {
                    return Err(entry_error(
                        i,
                        ": with labels in use, an entry that allows write must list its \
                         labels (an empty list for none)",
                    ));
                }
                let rule = files
                    .entry(path.as_bytes().to_vec())
                    .or_insert_with(|| Rule::new(KIND_FILE, path, 0));
                rule.read |= read;
                rule.write |= write;
                rule.single_use |= single;
                rule.labels.extend(labels.unwrap_or_default());
            }
            KIND_CONNECT => {
                only_fields(
                    entry,
                    i,
                    &["kind", "host", "port", "ops", "singleUse", "labels"],
                )?;
                let host = normalize_host(entry.get("host"), i)?;
                let port = port_of(entry.get("port"), i)?;
                let labels = network_labels(labels_of(entry, i)?, &host, port, on, chain, i)?;
                if !only_op(entry, OP_CONNECT) {
                    return Err(entry_error(
                        i,
                        ": a connect entry's ops must be [\"connect\"]",
                    ));
                }
                let rule = nets
                    .entry((host.as_bytes().to_vec(), port))
                    .or_insert_with(|| Rule::new(KIND_CONNECT, host, port));
                rule.single_use |= single;
                rule.labels.extend(labels);
            }
            KIND_ICMP => {
                only_fields(entry, i, &["kind", "host", "ops", "labels"])?;
                let host = normalize_host(entry.get("host"), i)?;
                let labels = network_labels(labels_of(entry, i)?, &host, 0, on, chain, i)?;
                if !only_op(entry, OP_PING) {
                    return Err(entry_error(i, ": an icmp entry's ops must be [\"ping\"]"));
                }
                pings
                    .entry(host.as_bytes().to_vec())
                    .or_insert_with(|| Rule::new(KIND_ICMP, host, 0))
                    .labels
                    .extend(labels);
            }
            other => {
                return Err(entry_error(
                    i,
                    &format!(
                        " has kind {}; the kinds are \"file\", \"connect\" and \"icmp\"",
                        py_repr_str(other)
                    ),
                ));
            }
        }
    }
    Ok((
        nets.into_values()
            .chain(files.into_values())
            .chain(pings.into_values())
            .collect(),
        on,
    ))
}

fn rule_set_json(rules: &[Rule], breaker: bool) -> Value {
    json!({
        "profile": PROFILE_ID,
        "rules": rules.iter().map(|rule| rule.to_json(breaker)).collect::<Vec<_>>(),
    })
}

/// The digest of a rule set: `"u"` and the base64url (no padding) of
/// `0x12 0x20` and the SHA-256 of its canonical form.
fn rule_set_digest(canonical: &[u8]) -> String {
    let mut bytes = vec![0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(canonical));
    format!(
        "u{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// The rules of one side of `kernelNarrower`: a kernel scope (a list), or a
/// rule set exactly as `kernelRules` gives it. A rule set in any other form
/// (another profile, unsorted, merged rules written twice, a path or host
/// not in its short form, an extra member) is refused.
fn side(value: &Value, name: &str) -> Checked<Vec<Rule>> {
    if value.is_array() {
        return compile_rules(value)
            .map(|(rules, _)| rules)
            .map_err(|why| format!("{name}: {why}"));
    }
    let not_compiled =
        || format!("{name} is not a kernel scope or a rule set as kernelRules gives it");
    let set = value.as_object().ok_or_else(not_compiled)?;
    if set.len() != 2 || set.get("profile").and_then(Value::as_str) != Some(PROFILE_ID) {
        return Err(not_compiled());
    }
    let rules = set
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(not_compiled)?;
    // Write the rules back as scope entries and compile them again. Only a
    // rule set that comes back the same is taken.
    let mut scope = Vec::with_capacity(rules.len());
    for rule in rules {
        let mut entry = rule.as_object().ok_or_else(not_compiled)?.clone();
        if entry.get("kind").and_then(Value::as_str) == Some(KIND_ICMP)
            && entry.remove("singleUse") != Some(Value::Bool(false))
        {
            return Err(not_compiled());
        }
        scope.push(Value::Object(entry));
    }
    let (compiled, breaker) = compile_rules(&Value::Array(scope)).map_err(|_| not_compiled())?;
    if &rule_set_json(&compiled, breaker) != value {
        return Err(not_compiled());
    }
    Ok(compiled)
}

fn covers(pattern: &str, path: &str) -> bool {
    pattern == "/"
        || pattern == path
        || (path.len() > pattern.len()
            && path.starts_with(pattern)
            && path.as_bytes()[pattern.len()] == b'/')
}

/// What the file rules of a set allow on `path`: (read, write, single use).
fn file_answer(rules: &[Rule], path: &str) -> (bool, bool, bool) {
    let (mut read, mut write, mut single) = (false, false, false);
    for rule in rules {
        if rule.kind == KIND_FILE && covers(&rule.target, path) {
            read |= rule.read;
            write |= rule.write;
            single |= rule.single_use;
        }
    }
    (read, write, single)
}

/// `None` when `child` allows nothing that `parent` does not, otherwise the
/// reason. Wherever the parent is single use, the child must be single use
/// too.
fn check_narrower(child: &[Rule], parent: &[Rule]) -> Option<String> {
    let patterns = child
        .iter()
        .chain(parent.iter())
        .filter(|rule| rule.kind == KIND_FILE)
        .map(|rule| rule.target.as_str());
    for pattern in patterns {
        let (child_read, child_write, child_single) = file_answer(child, pattern);
        let (parent_read, parent_write, parent_single) = file_answer(parent, pattern);
        for (op, asked, allowed) in [
            (OP_READ, child_read, parent_read),
            (OP_WRITE, child_write, parent_write),
        ] {
            if !asked {
                continue;
            }
            if !allowed {
                return Some(format!(
                    "the child asks for {op} on {pattern}, which the parent does not allow"
                ));
            }
            if parent_single && !child_single {
                return Some(format!(
                    "the parent allows {op} on {pattern} once only, and the child asks for it \
                     without that limit"
                ));
            }
        }
    }
    for rule in child.iter().filter(|rule| rule.kind == KIND_CONNECT) {
        let place = if rule.target.contains(':') {
            format!("[{}]:{}", rule.target, rule.port)
        } else {
            format!("{}:{}", rule.target, rule.port)
        };
        let found = parent
            .iter()
            .find(|p| p.kind == KIND_CONNECT && p.target == rule.target && p.port == rule.port);
        match found {
            None => {
                return Some(format!(
                    "the child asks to connect to {place}, which the parent does not allow"
                ))
            }
            Some(p) if p.single_use && !rule.single_use => {
                return Some(format!(
                    "the parent allows connecting to {place} once only, and the child asks for \
                     it without that limit"
                ))
            }
            Some(_) => {}
        }
    }
    for rule in child.iter().filter(|rule| rule.kind == KIND_ICMP) {
        if !parent
            .iter()
            .any(|p| p.kind == KIND_ICMP && p.target == rule.target)
        {
            return Some(format!(
                "the child asks to ping {}, which the parent does not allow",
                rule.target
            ));
        }
    }
    None
}

fn refused(reason: Refusal) -> Value {
    json!({ "refused": reason })
}

/// A grant to its rules and their digest.
pub(crate) fn kernel_rules_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "grant", "scope", "chainBreaker"])?;
    // Whether another grant of the chain turns the breaker on. Optional, so
    // a request without it is read as before.
    let chain = match members.get("chainBreaker") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => {
            return Err(CoreError::Json(
                "\"chainBreaker\" must be true or false".into(),
            ))
        }
    };
    let parsed;
    let scope = match (members.get("grant"), members.get("scope")) {
        (Some(Value::String(text)), None) => {
            // Read strictly: a name twice in one object is refused, so two
            // readers can never see two different kernel scopes.
            parsed = match crate::authority_state::parse_json_no_duplicates(text) {
                Ok(grant) => grant,
                Err(_) => return Ok(refused("the grant is not valid JSON".into())),
            };
            match kernel_scope_of(&parsed) {
                Ok(scope) => scope,
                Err(why) => return Ok(refused(why)),
            }
        }
        (Some(_), None) => {
            return Err(CoreError::Json(
                "\"grant\" must be the grant's JSON text".into(),
            ))
        }
        (None, Some(scope)) => scope,
        _ => {
            return Err(CoreError::Json(
                "give exactly one of \"grant\" (the grant's JSON text) and \"scope\" \
                 (a kernel scope list)"
                    .into(),
            ))
        }
    };
    let (rules, breaker) = match compile_rules_in(scope, chain) {
        Ok(compiled) => compiled,
        Err(why) => return Ok(refused(why)),
    };
    let rule_set = rule_set_json(&rules, breaker);
    let canonical = crate::jcs::canonicalize_to_string(&rule_set);
    let digest = rule_set_digest(canonical.as_bytes());
    Ok(json!({ "ruleSet": rule_set, "canonical": canonical, "digest": digest }))
}

/// Whether any grant of a chain turns the breaker on: true when one of them
/// has a kernel scope entry with a non-empty `labels` list. A grant whose
/// scope cannot be read counts as none. Pass the answer as `chainBreaker`
/// when compiling each grant of the chain. The same rule as Python's
/// `chain_breaker_on`.
pub fn chain_breaker_on(grants: &[Value]) -> bool {
    grants.iter().any(|grant| match kernel_scope_of(grant) {
        Ok(Value::Array(scope)) => breaker_on(scope),
        _ => false,
    })
}

/// `chain_breaker_on` over grants given as their JSON text, so a caller in
/// any language gets the chain flag without working it out itself.
pub(crate) fn kernel_chain_breaker_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "grants"])?;
    let Some(Value::Array(texts)) = members.get("grants") else {
        return Err(CoreError::Json(
            "\"grants\" must be a list of the chain's grants, each as its JSON text".into(),
        ));
    };
    let mut grants = Vec::with_capacity(texts.len());
    for text in texts {
        let Value::String(text) = text else {
            return Err(CoreError::Json(
                "\"grants\" must be a list of the chain's grants, each as its JSON text".into(),
            ));
        };
        // A grant that cannot be read counts as none, as in Python and Go.
        if let Ok(grant) = crate::authority_state::parse_json_no_duplicates(text) {
            grants.push(grant);
        }
    }
    Ok(json!({ "chainBreaker": chain_breaker_on(&grants) }))
}

/// Whether one rule set allows no more than another.
pub(crate) fn kernel_narrower_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "child", "parent"])?;
    let (Some(child), Some(parent)) = (members.get("child"), members.get("parent")) else {
        return Err(CoreError::Json(
            "\"child\" and \"parent\" are both needed: a kernel scope list or a rule set each"
                .into(),
        ));
    };
    let child = match side(child, "child") {
        Ok(rules) => rules,
        Err(why) => return Ok(refused(why)),
    };
    let parent = match side(parent, "parent") {
        Ok(rules) => rules,
        Err(why) => return Ok(refused(why)),
    };
    Ok(match check_narrower(&child, &parent) {
        None => json!({ "narrower": true, "reason": null }),
        Some(reason) => json!({ "narrower": false, "reason": reason }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(scope: Value) -> Value {
        kernel_rules_json(&json!({"fn": "kernelRules", "scope": scope})).unwrap()
    }

    #[test]
    fn chain_breaker_on_reads_every_grant() {
        let grant = |scope: Value| {
            json!({"credentialSubject": {"intent": {"kernelScope": scope}}}).to_string()
        };
        let plain = grant(json!([{"kind": "file", "path": "/srv", "ops": ["read"]}]));
        let empty = grant(json!([{"kind": "file", "path": "/srv", "ops": ["read"], "labels": []}]));
        let labeled = grant(
            json!([{"kind": "file", "path": "/srv", "ops": ["read"], "labels": ["private_data"]}]),
        );
        let ask = |grants: Value| {
            kernel_chain_breaker_json(&json!({"fn": "kernelChainBreaker", "grants": grants}))
        };
        assert_eq!(ask(json!([plain, empty])).unwrap()["chainBreaker"], false);
        assert_eq!(
            ask(json!([plain, "not json", labeled])).unwrap()["chainBreaker"],
            true
        );
        assert_eq!(ask(json!([])).unwrap()["chainBreaker"], false);
        assert!(ask(json!("x")).is_err());
        assert!(ask(json!([{}])).is_err());
    }

    #[test]
    fn chain_breaker_is_stricter_and_keeps_the_rule_set() {
        let work = json!([{"kind": "file", "path": "/srv/work", "ops": ["read", "write"]}]);
        let alone = compile(work.clone());
        assert!(alone["ruleSet"].is_object());
        let chained =
            kernel_rules_json(&json!({"fn": "kernelRules", "scope": work, "chainBreaker": true}))
                .unwrap();
        assert!(chained["refused"].is_string());
        let empty =
            json!([{"kind": "file", "path": "/srv/work", "ops": ["read", "write"], "labels": []}]);
        let chained =
            kernel_rules_json(&json!({"fn": "kernelRules", "scope": empty, "chainBreaker": true}))
                .unwrap();
        assert_eq!(chained["digest"], alone["digest"]);
        for bad in [json!("yes"), json!(1), json!(null)] {
            let request = json!({"fn": "kernelRules", "scope": [], "chainBreaker": bad});
            assert!(kernel_rules_json(&request).is_err(), "{request}");
        }
    }

    #[test]
    fn labels_turn_the_breaker_on_and_leave_old_scopes_alone() {
        let plain = compile(json!([{"kind": "file", "path": "/srv", "ops": ["read"]}]));
        let empty =
            compile(json!([{"kind": "file", "path": "/srv", "ops": ["read"], "labels": []}]));
        assert_eq!(plain, empty);
        assert!(plain["ruleSet"]["rules"][0].get("labels").is_none());
        let on = compile(json!([
            {"kind": "file", "path": "/srv", "ops": ["read"], "labels": ["private_data"]},
            {"kind": "file", "path": "/srv", "ops": ["read"], "labels": ["untrusted_input", "private_data"]},
            {"kind": "connect", "host": "api.example.com", "port": 443},
        ]));
        let rules = &on["ruleSet"]["rules"];
        assert_eq!(
            rules[0]["labels"],
            json!(["exfiltration", "untrusted_input"])
        );
        assert_eq!(
            rules[1]["labels"],
            json!(["private_data", "untrusted_input"])
        );
        let lowered = compile(json!([
            {"kind": "connect", "host": "db.example.com", "port": 5432, "labels": ["private_data"]},
        ]));
        assert!(lowered["refused"]
            .as_str()
            .unwrap()
            .contains("must include"));
        let unlabeled_write = compile(json!([
            {"kind": "file", "path": "/a", "ops": ["read"], "labels": ["private_data"]},
            {"kind": "file", "path": "/b", "ops": ["write"]},
        ]));
        assert!(unlabeled_write["refused"]
            .as_str()
            .unwrap()
            .contains("must list its labels"));
        // A labeled rule set is taken back as a side of kernelNarrower.
        let answer = kernel_narrower_json(&json!({
            "fn": "kernelNarrower", "child": on["ruleSet"], "parent": on["ruleSet"],
        }))
        .unwrap();
        assert!(answer.get("refused").is_none(), "{answer}");
    }

    fn host(raw: &str) -> Checked<String> {
        normalize_host(Some(&Value::from(raw)), 0)
    }

    #[test]
    fn addresses_take_python_short_form() {
        assert_eq!(host("2001:DB8:0:0:0:0:0:1").unwrap(), "2001:db8::1");
        assert_eq!(
            host("2001:db8:0:1:1:1:1:1").unwrap(),
            "2001:db8:0:1:1:1:1:1"
        );
        assert_eq!(host("0:0:1:0:0:1:0:0").unwrap(), "::1:0:0:1:0:0");
        assert_eq!(host("1:0:0:2:0:0:0:3").unwrap(), "1:0:0:2::3");
        assert_eq!(host("::").unwrap(), "::");
        assert_eq!(host("::1.2.3.4").unwrap(), "::102:304");
        assert_eq!(host("1::").unwrap(), "1::");
        assert_eq!(host("1:2:3:4:5:6:7::").unwrap(), "1:2:3:4:5:6:7:0");
        assert_eq!(host("10.0.0.5").unwrap(), "10.0.0.5");
        assert_eq!(host("API.Example.COM").unwrap(), "api.example.com");
    }

    #[test]
    fn bad_addresses_and_names_are_refused() {
        for raw in [
            "::ffff:10.0.0.1",
            "fe80::1%eth0",
            "fe80::1%",
            "010.0.0.1",
            "1.2.3",
            "1.2.3.256",
            "-bad.example",
            "bad-.example",
            "exa mple.com",
            "b\u{fc}cher.example",
            "\u{212a}example.com",
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            ":1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:",
            "12345::",
            "example..com",
            "example.com.",
            "a/b",
            "\u{0661}.2.3.4",
        ] {
            assert!(host(raw).is_err(), "{raw}");
        }
        let long = format!("{}com", "a.".repeat(130));
        assert_eq!(
            host(&long).unwrap_err(),
            "kernelScope entry 1: the host name is too long"
        );
    }

    #[test]
    fn ip_addresses_written_another_way_are_refused() {
        for raw in [
            "0x7f000001",
            "0X7F000001",
            "127.0x1",
            "0177.0x1",
            "0x7f.0x1",
        ] {
            assert_eq!(
                host(raw).unwrap_err(),
                format!(
                    "kernelScope entry 1: {} is an IP address written another way; \
                     write it as a plain address such as 127.0.0.1",
                    py_repr_str(raw)
                ),
                "{raw}"
            );
        }
        // Hex-looking names that are not addresses stay names.
        assert_eq!(host("0xdead.example").unwrap(), "0xdead.example");
        assert_eq!(host("0x").unwrap(), "0x");
    }

    #[test]
    fn refusals_quote_values_as_python_does() {
        let out = compile(json!([{"kind": "file", "path": "srv", "ops": ["read"]}]));
        assert_eq!(
            out["refused"],
            "kernelScope entry 1: the path 'srv' is not absolute"
        );
        let out = compile(json!([{"kind": "file", "path": "/a/../b", "ops": ["read"]}]));
        assert_eq!(
            out["refused"],
            "kernelScope entry 1: the path '/a/../b' contains '..'"
        );
        let out = compile(json!([{"kind": "listen"}]));
        assert_eq!(
            out["refused"],
            "kernelScope entry 1 has kind 'listen'; the kinds are \"file\", \"connect\" and \"icmp\""
        );
        let out = compile(json!([{"kind": "icmp", "host": "a.example", "singleUse": false}]));
        assert_eq!(
            out["refused"],
            "kernelScope entry 1 has an unknown field 'singleUse'"
        );
    }

    #[test]
    fn a_port_must_be_a_plain_whole_number() {
        for port in [
            json!(0),
            json!(65536),
            json!("443"),
            json!(true),
            json!(443.0),
            json!(-1),
            json!(null),
        ] {
            let out = compile(json!([{"kind": "connect", "host": "a.example", "port": port}]));
            assert!(out.get("refused").is_some(), "{port}");
            assert!(out.get("ruleSet").is_none(), "{port}");
        }
    }

    #[test]
    fn a_grant_is_read_from_its_text() {
        let grant = r#"{"credentialSubject":{"intent":{"kernelScope":[{"kind":"file","path":"/srv","ops":["read"]}]}}}"#;
        let out = kernel_rules_json(&json!({"fn": "kernelRules", "grant": grant})).unwrap();
        assert_eq!(out["ruleSet"]["rules"][0]["path"], "/srv");
        for (text, reason) in [
            ("{", "the grant is not valid JSON"),
            (r#"{"a":1,"a":2}"#, "the grant is not valid JSON"),
            ("[]", "the grant is not a JSON object"),
            ("{}", "the grant has no credentialSubject object"),
            (
                r#"{"credentialSubject":{}}"#,
                "the grant has no intent object",
            ),
            (
                r#"{"credentialSubject":{"intent":{}}}"#,
                "the grant has no kernelScope",
            ),
            (
                r#"{"credentialSubject":{"intent":{"kernelScope":{}}}}"#,
                "kernelScope is not a list",
            ),
        ] {
            let out = kernel_rules_json(&json!({"fn": "kernelRules", "grant": text})).unwrap();
            assert_eq!(out["refused"], reason, "{text}");
        }
        for bad in [
            json!({"fn": "kernelRules", "grant": {}}),
            json!({"fn": "kernelRules"}),
            json!({"fn": "kernelRules", "scope": [], "grant": "{}"}),
            json!({"fn": "kernelRules", "scope": [], "extra": 1}),
        ] {
            assert!(kernel_rules_json(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_rule_set_side_must_be_in_compiled_form() {
        let parent = json!([
            {"kind": "file", "path": "/srv", "ops": ["read"]},
            {"kind": "icmp", "host": "a.example"}
        ]);
        let compiled = compile(parent.clone())["ruleSet"].clone();
        let ask = |child: Value, parent: Value| {
            kernel_narrower_json(&json!({"fn": "kernelNarrower", "child": child, "parent": parent}))
                .unwrap()
        };
        assert_eq!(ask(compiled.clone(), parent.clone())["narrower"], true);
        assert_eq!(ask(parent.clone(), compiled.clone())["narrower"], true);
        let mut unsorted = compiled.clone();
        unsorted["rules"].as_array_mut().unwrap().reverse();
        let mut long_path = compiled.clone();
        long_path["rules"][0]["path"] = json!("//srv");
        let mut other = compiled.clone();
        other["profile"] = json!("vouch-kernel-rules/2");
        let mut once = compiled.clone();
        once["rules"][1]["singleUse"] = json!(true);
        let mut extra = compiled.clone();
        extra["note"] = json!(1);
        let mut twice = compiled.clone();
        let first = twice["rules"][0].clone();
        twice["rules"].as_array_mut().unwrap().insert(0, first);
        for bad in [
            unsorted,
            long_path,
            other.clone(),
            once,
            extra,
            twice,
            json!("x"),
        ] {
            let out = ask(bad.clone(), parent.clone());
            assert!(out.get("refused").is_some(), "{bad}");
            assert!(out.get("narrower").is_none(), "{bad}");
        }
        assert!(ask(other.clone(), other).get("refused").is_some());
        assert!(kernel_narrower_json(&json!({"fn": "kernelNarrower", "child": []})).is_err());
    }

    #[test]
    fn a_folder_that_only_shares_a_prefix_is_not_covered() {
        assert!(covers("/srv", "/srv/x"));
        assert!(covers("/", "/anything"));
        assert!(!covers("/srv", "/srvx"));
        assert!(!covers("/srv/x", "/srv"));
    }
}
