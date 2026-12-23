//! Engagement grant: DNS names and domain selectors (design record
//! `docs/engagement/adr/001-engagement-grant.md`, sections 3.3.1 and 3.3.2,
//! with the round-5 changes Y11, Z6 and Z11 and the round-6 changes V4, V10
//! and V18).
//!
//! Three readings of a name:
//!
//! - a **builder** reads an entry's name, lowers ASCII letters and reports it
//!   ([`build_name`]);
//! - the **validator** requires the canonical spelling, so upper case is
//!   `not_canonical` ([`validate_name`]);
//! - a **target** host or alias is never rewritten and matches without ASCII
//!   case ([`check_target_host`], [`check_target_alias`]).
//!
//! A name in a decision's `resolutions` follows the validator's reading, or
//! a looser form kept for matching only ([`parse_resolution_name`]).
//!
//! Every check runs in the record's order and the first failure names the
//! code. Where a rule has several parts (rule 6: empty, too long, not a host
//! label), each part runs over every label before the next part runs.
//!
//! The refusal type, [`Refusal`], and the codes in [`codes`] are shared with
//! the addresses module.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;
use core::fmt;

use serde_json::{json, Value};

use crate::did_web::{is_inet_aton_address, is_ldh_label};

use super::addresses::ServiceSet;

pub mod public_suffix;
#[rustfmt::skip]
mod public_suffix_table;
pub mod punycode;
#[rustfmt::skip]
mod separators;
#[cfg(test)]
mod tests;

pub use self::public_suffix::Section;

// =============================================================================
// Refusals
// =============================================================================

/// A refused value: a stable snake_case `code`, an RFC 6901 `path` relative to
/// the value the function was given (empty for the value itself), and a plain
/// English `detail` that says what to fix. The caller prefixes the path with
/// [`Refusal::at`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The stable code (design record section 4).
    pub code: &'static str,
    /// Where, as a JSON Pointer relative to the value checked.
    pub path: String,
    /// What to fix.
    pub detail: String,
}

impl Refusal {
    /// A refusal of the value itself.
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            path: String::new(),
            detail: detail.into(),
        }
    }

    /// The same refusal, with `prefix` put in front of its path.
    pub fn at(mut self, prefix: &str) -> Self {
        let mut path = String::with_capacity(prefix.len() + self.path.len());
        path.push_str(prefix);
        path.push_str(&self.path);
        self.path = path;
        self
    }

    /// `{"code", "path", "detail"}`.
    pub fn to_json(&self) -> Value {
        json!({"code": self.code, "path": self.path, "detail": self.detail})
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "{}: {}", self.code, self.detail)
        } else {
            write!(f, "{} at {}: {}", self.code, self.path, self.detail)
        }
    }
}

impl core::error::Error for Refusal {}

/// One JSON Pointer reference token for a member name (RFC 6901: `~` is
/// written `~0` and `/` is written `~1`), with its leading `/`.
pub fn pointer_token(member: &str) -> String {
    let mut out = String::with_capacity(member.len() + 1);
    out.push('/');
    for c in member.chars() {
        match c {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(c),
        }
    }
    out
}

/// The codes the names, addresses and services rules give, as section 4 of
/// the design record names them, plus `kind_not_in_profile` (round 5, Y11).
pub mod codes {
    // Decision inputs (3.8).
    pub const RESOLUTIONS_INVALID: &str = "resolutions_invalid";
    // Parsing and shape.
    pub const WRONG_TYPE: &str = "wrong_type";
    pub const UNKNOWN_MEMBER: &str = "unknown_member";
    pub const NOT_CANONICAL: &str = "not_canonical";
    pub const LIST_TOO_LONG: &str = "list_too_long";
    pub const DUPLICATE_ENTRY: &str = "duplicate_entry";
    // Required fields: an absent required member of a list entry or nested
    // object, at its own path, unless its rule names its own code (round 9
    // R9-4).
    pub const MISSING_MEMBER: &str = "missing_member";
    // Names (3.3.1).
    pub const HOST_EMPTY: &str = "host_empty";
    pub const HOST_TOO_LONG: &str = "host_too_long";
    pub const HOST_TRAILING_DOT: &str = "host_trailing_dot";
    pub const HOST_NOT_ASCII: &str = "host_not_ascii";
    pub const HOST_EMPTY_LABEL: &str = "host_empty_label";
    pub const HOST_LABEL_TOO_LONG: &str = "host_label_too_long";
    pub const HOST_BAD_LABEL: &str = "host_bad_label";
    pub const HOST_BAD_A_LABEL: &str = "host_bad_a_label";
    pub const HOST_DEVIATION_CHARACTER: &str = "host_deviation_character";
    pub const HOST_SINGLE_LABEL: &str = "host_single_label";
    pub const HOST_NUMERIC_TLD: &str = "host_numeric_tld";
    pub const HOST_SPECIAL_USE: &str = "host_special_use";
    pub const HOST_IS_ADDRESS: &str = "host_is_address";
    // Selectors (3.3.2).
    pub const WILDCARD_POSITION: &str = "wildcard_position";
    pub const WILDCARD_POLICY_UNKNOWN: &str = "wildcard_policy_unknown";
    pub const SELECTOR_FORM_NOT_ALLOWED: &str = "selector_form_not_allowed";
    pub const WILDCARD_PUBLIC_SUFFIX: &str = "wildcard_public_suffix";
    pub const WILDCARD_SPANS_PUBLIC_SUFFIX: &str = "wildcard_spans_public_suffix";
    pub const WILDCARD_UNAPPROVED: &str = "wildcard_unapproved";
    pub const THIRD_PARTY_NOT_EXACT: &str = "third_party_not_exact";
    pub const APPROVAL_NOT_ALLOWED: &str = "approval_not_allowed";
    pub const MISSING_MAX_DEPTH: &str = "missing_max_depth";
    pub const MAX_DEPTH_INVALID: &str = "max_depth_invalid";
    pub const THIRD_PARTY_UNAPPROVED: &str = "third_party_unapproved";
    pub const KIND_NOT_IN_PROFILE: &str = "kind_not_in_profile";
    // Addresses (3.3.3 to 3.3.6).
    pub const ADDRESS_INVALID: &str = "address_invalid";
    pub const ADDRESS_IPV4_NONSTANDARD: &str = "address_ipv4_nonstandard";
    pub const ADDRESS_ZONE_ID: &str = "address_zone_id";
    pub const ADDRESS_BRACKETED: &str = "address_bracketed";
    pub const ADDRESS_IPV4_MAPPED: &str = "address_ipv4_mapped";
    pub const ADDRESS_EMBEDS_IPV4: &str = "address_embeds_ipv4";
    pub const PREFIX_INVALID: &str = "prefix_invalid";
    pub const PREFIX_LENGTH_INVALID: &str = "prefix_length_invalid";
    pub const PREFIX_HOST_BITS_SET: &str = "prefix_host_bits_set";
    pub const ADDRESS_RANGE_FORBIDDEN: &str = "address_range_forbidden";
    pub const SPECIAL_RANGE_UNACKNOWLEDGED: &str = "special_range_unacknowledged";
    pub const RANGE_CLASS_UNKNOWN: &str = "range_class_unknown";
    pub const METADATA_ENDPOINT_IN_SCOPE: &str = "metadata_endpoint_in_scope";
    pub const NAT64_PREFIX_INVALID: &str = "nat64_prefix_invalid";
    // Pinned data (3.11).
    pub const DATA_VERSION_INVALID: &str = "data_version_invalid";
    pub const PUBLIC_SUFFIX_LIST_OUTDATED: &str = "public_suffix_list_outdated";
    pub const CLOUD_METADATA_OUTDATED: &str = "cloud_metadata_outdated";
    pub const MISSING_NAT64_PREFIXES: &str = "missing_nat64_prefixes";
    pub const MISSING_ENTRY_ADDRESSES: &str = "missing_entry_addresses";
    // Services (3.3.7, 3.3.8).
    pub const SERVICES_NOT_APPLICABLE: &str = "services_not_applicable";
    pub const MISSING_SERVICES: &str = "missing_services";
    pub const MISSING_PORTS: &str = "missing_ports";
    pub const PORTS_NOT_APPLICABLE: &str = "ports_not_applicable";
    pub const PORT_INVALID: &str = "port_invalid";
    pub const PROTOCOL_UNKNOWN: &str = "protocol_unknown";

    /// Every refusal code above.
    pub const ALL: &[&str] = &[
        WRONG_TYPE,
        UNKNOWN_MEMBER,
        NOT_CANONICAL,
        LIST_TOO_LONG,
        DUPLICATE_ENTRY,
        MISSING_MEMBER,
        HOST_EMPTY,
        HOST_TOO_LONG,
        HOST_TRAILING_DOT,
        HOST_NOT_ASCII,
        HOST_EMPTY_LABEL,
        HOST_LABEL_TOO_LONG,
        HOST_BAD_LABEL,
        HOST_BAD_A_LABEL,
        HOST_DEVIATION_CHARACTER,
        HOST_SINGLE_LABEL,
        HOST_NUMERIC_TLD,
        HOST_SPECIAL_USE,
        HOST_IS_ADDRESS,
        WILDCARD_POSITION,
        WILDCARD_POLICY_UNKNOWN,
        SELECTOR_FORM_NOT_ALLOWED,
        WILDCARD_PUBLIC_SUFFIX,
        WILDCARD_SPANS_PUBLIC_SUFFIX,
        WILDCARD_UNAPPROVED,
        THIRD_PARTY_NOT_EXACT,
        APPROVAL_NOT_ALLOWED,
        MISSING_MAX_DEPTH,
        MAX_DEPTH_INVALID,
        THIRD_PARTY_UNAPPROVED,
        KIND_NOT_IN_PROFILE,
        ADDRESS_INVALID,
        ADDRESS_IPV4_NONSTANDARD,
        ADDRESS_ZONE_ID,
        ADDRESS_BRACKETED,
        ADDRESS_IPV4_MAPPED,
        ADDRESS_EMBEDS_IPV4,
        PREFIX_INVALID,
        PREFIX_LENGTH_INVALID,
        PREFIX_HOST_BITS_SET,
        ADDRESS_RANGE_FORBIDDEN,
        SPECIAL_RANGE_UNACKNOWLEDGED,
        RANGE_CLASS_UNKNOWN,
        METADATA_ENDPOINT_IN_SCOPE,
        NAT64_PREFIX_INVALID,
        DATA_VERSION_INVALID,
        PUBLIC_SUFFIX_LIST_OUTDATED,
        CLOUD_METADATA_OUTDATED,
        MISSING_NAT64_PREFIXES,
        MISSING_ENTRY_ADDRESSES,
        SERVICES_NOT_APPLICABLE,
        MISSING_SERVICES,
        MISSING_PORTS,
        PORTS_NOT_APPLICABLE,
        PORT_INVALID,
        PROTOCOL_UNKNOWN,
        RESOLUTIONS_INVALID,
    ];

    // Decision reasons these rules give (never refusals of a grant).
    /// A target at an IPv6 router anycast address: a target parse reason,
    /// given at 3.8 step 1 (round 6 V7, round 16 F16-2).
    pub const REASON_ADDRESS_RESERVED_ANYCAST: &str = "address_reserved_anycast";

    // Report notes and rewrite kinds these rules produce (never refusals).
    pub const NOTE_METADATA_IN_SELECTOR: &str = "metadata_in_selector";
    pub const NOTE_SPECIAL_RANGE_ACKNOWLEDGED: &str = "special_range_acknowledged";
    pub const NOTE_SHARED_ADDRESS_DENY: &str = "shared_address_deny";
    pub const NOTE_THIRD_PARTY_SELECTOR: &str = "third_party_selector";
    pub const REWRITE_LOWERED: &str = "lowered";
    pub const REWRITE_WIDENED_DENY: &str = "widened_deny";
    /// A criticality shorthand `*.name` at or above the default, read as
    /// `name_and_subdomains`, which also covers the name itself (round 12
    /// F12-12).
    pub const REWRITE_WIDENED_CRITICALITY: &str = "widened_criticality";
    pub const REWRITE_DROPPED_REDUNDANT: &str = "dropped_redundant";
    pub const REWRITE_MERGED: &str = "merged";
    pub const REWRITE_SPLIT_BY_SERVICES: &str = "split_by_services";
    pub const REWRITE_SERVICES_REDUCED: &str = "services_reduced";
    /// A wildcard deeper than the room below its name, capped (round 6 V10).
    pub const REWRITE_MAX_DEPTH_CAPPED: &str = "max_depth_capped";
}

fn refuse(code: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal::new(code, detail)
}

// =============================================================================
// DNS names (3.3.1)
// =============================================================================

/// The longest name, in bytes (RFC 1034, without the trailing dot).
pub const MAX_NAME_BYTES: usize = 253;
/// The longest label, in bytes.
pub const MAX_LABEL_BYTES: usize = 63;

/// The Unicode version the separator set (rule 11) was derived from.
pub const SEPARATOR_UNICODE_VERSION: &str = separators::UNICODE_VERSION;
/// How many code points the separator set holds.
pub const SEPARATOR_COUNT: u32 = separators::COUNT;
/// SHA-256 of the separator set's JSON form, as `versions.json` records it.
pub const SEPARATOR_SHA256: &str = separators::SHA256;

/// True for a code point whose NFKC form holds a full stop or a label
/// separator (U+002E, U+3002, U+FF0E, U+FF61), from the generated set.
pub fn holds_separator(c: char) -> bool {
    let c = c as u32;
    separators::RANGES
        .binary_search_by(|(lo, hi)| {
            if *hi < c {
                core::cmp::Ordering::Less
            } else if *lo > c {
                core::cmp::Ordering::Greater
            } else {
                core::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// The separator set as inclusive ranges, for tests and generators.
pub fn separator_ranges() -> &'static [(u32, u32)] {
    separators::RANGES
}

/// True for the four characters that UTS 46's two modes convert differently:
/// ß (U+00DF), final sigma ς (U+03C2), ZWNJ (U+200C) and ZWJ (U+200D).
pub fn is_deviation_character(c: char) -> bool {
    matches!(c, '\u{00DF}' | '\u{03C2}' | '\u{200C}' | '\u{200D}')
}

fn starts_with_ace(label: &str) -> bool {
    label.len() >= 4 && label.as_bytes()[..4].eq_ignore_ascii_case(b"xn--")
}

/// Rule 11 for one label that starts `xn--` (in any case): it decodes
/// (RFC 3492) to at least one non-ASCII code point, encodes back to itself
/// (ignoring ASCII case when `ignore_case`, as for targets), and holds no
/// code point of the separator set. Returns the decoded label.
pub fn check_a_label(label: &str, ignore_case: bool) -> Result<Vec<char>, Refusal> {
    if !starts_with_ace(label) || !label.is_ascii() {
        return Err(refuse(
            codes::HOST_BAD_A_LABEL,
            format!("{label:?} does not start with xn--, so it is not an A-label"),
        ));
    }
    let encoded = &label[4..];
    let decoded = punycode::decode(encoded).ok_or_else(|| {
        refuse(
            codes::HOST_BAD_A_LABEL,
            format!("{label:?} is not valid Punycode (RFC 3492); write the A-label UTS 46 gives"),
        )
    })?;
    if decoded.iter().all(|c| c.is_ascii()) {
        return Err(refuse(
            codes::HOST_BAD_A_LABEL,
            format!(
                "{label:?} decodes to ASCII only; an xn-- label must hold a non-ASCII character"
            ),
        ));
    }
    let back = punycode::encode(&decoded).ok_or_else(|| {
        refuse(
            codes::HOST_BAD_A_LABEL,
            format!("{label:?} does not encode back to an A-label"),
        )
    })?;
    let same = if ignore_case {
        back.eq_ignore_ascii_case(encoded)
    } else {
        back == encoded
    };
    if !same {
        return Err(refuse(
            codes::HOST_BAD_A_LABEL,
            format!(
                "{label:?} does not encode back to itself; the A-label of what it decodes to is \
                 \"xn--{back}\""
            ),
        ));
    }
    if let Some(c) = decoded.iter().find(|c| holds_separator(**c)) {
        return Err(refuse(
            codes::HOST_BAD_A_LABEL,
            format!(
                "{label:?} decodes to U+{:04X}, a label separator or a character whose NFKC form \
                 holds a full stop, so the name could split into other labels",
                *c as u32
            ),
        ));
    }
    Ok(decoded)
}

/// True when the label is a number in the WHATWG sense: all ASCII digits, or
/// `0x` (either case) and hex digits.
fn is_numeric_label(label: &str) -> bool {
    let b = label.as_bytes();
    if !b.is_empty() && b.iter().all(u8::is_ascii_digit) {
        return true;
    }
    b.len() >= 2
        && b[0] == b'0'
        && (b[1] == b'x' || b[1] == b'X')
        && b[2..].iter().all(u8::is_ascii_hexdigit)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    Entry,
    Target,
}

/// Rules 1 to 12 of 3.3.1. An entry is lowered at rule 5; a target is kept.
fn check_name(text: &str, reading: Reading) -> Result<String, Refusal> {
    // 1. Length.
    if text.is_empty() {
        return Err(refuse(
            codes::HOST_EMPTY,
            "the name is empty; give a DNS name such as app.example.com",
        ));
    }
    if text.len() > MAX_NAME_BYTES {
        return Err(refuse(
            codes::HOST_TOO_LONG,
            format!(
                "a DNS name is at most {MAX_NAME_BYTES} bytes; this one has {}",
                text.len()
            ),
        ));
    }
    // 2. A trailing dot is refused, never stripped.
    if text.ends_with('.') {
        return Err(refuse(
            codes::HOST_TRAILING_DOT,
            "remove the trailing dot: names are written without it, and callers resolve them as \
             absolute names with search domains off",
        ));
    }
    // 3. ASCII only.
    if !text.is_ascii() {
        return Err(refuse(
            codes::HOST_NOT_ASCII,
            "write the name in ASCII: convert it with UTS 46 non-transitional processing and \
             write each internationalized label as its A-label (xn--...)",
        ));
    }
    // 4. A colon means an address.
    if text.contains(':') {
        return Err(refuse(
            codes::HOST_IS_ADDRESS,
            "a name cannot hold ':'; write an IPv6 address as an address, not a name",
        ));
    }
    // 5. Case.
    let name = match reading {
        Reading::Entry => text.to_ascii_lowercase(),
        Reading::Target => text.to_string(),
    };
    let labels: Vec<&str> = name.split('.').collect();
    // 6. Labels: empty, then too long, then not a host label.
    if let Some(i) = labels.iter().position(|l| l.is_empty()) {
        return Err(refuse(
            codes::HOST_EMPTY_LABEL,
            format!("label {} is empty; remove the extra dot", i + 1),
        ));
    }
    if let Some(i) = labels.iter().position(|l| l.len() > MAX_LABEL_BYTES) {
        return Err(refuse(
            codes::HOST_LABEL_TOO_LONG,
            format!(
                "label {} has {} bytes; a label is at most {MAX_LABEL_BYTES}",
                i + 1,
                labels[i].len()
            ),
        ));
    }
    if let Some(i) = labels.iter().position(|l| !is_ldh_label(l)) {
        return Err(refuse(
            codes::HOST_BAD_LABEL,
            format!(
                "label {} ({:?}) must be letters, digits and hyphens, not starting or ending \
                 with a hyphen",
                i + 1,
                labels[i]
            ),
        ));
    }
    // 7. An IPv4 address in any form inet_aton reads.
    if is_inet_aton_address(&name) {
        return Err(refuse(
            codes::HOST_IS_ADDRESS,
            "this name is an IPv4 address in a form C's inet_aton reads; write the address in \
             dotted decimal as an address, not a name",
        ));
    }
    // 8. One label only.
    if labels.len() == 1 {
        return Err(refuse(
            codes::HOST_SINGLE_LABEL,
            "a name needs at least two labels; a single-label name depends on the resolver's \
             search domains",
        ));
    }
    let last = labels[labels.len() - 1];
    // 9. The last label is a number.
    if is_numeric_label(last) {
        return Err(refuse(
            codes::HOST_NUMERIC_TLD,
            format!(
                "the last label ({last:?}) is a number, so URL parsers read the name as an \
                 IPv4 address"
            ),
        ));
    }
    // 10. localhost.
    if last.eq_ignore_ascii_case("localhost") {
        return Err(refuse(
            codes::HOST_SPECIAL_USE,
            "names under localhost (RFC 6761) always mean the local machine",
        ));
    }
    // 11. A-labels.
    let mut decoded: Vec<(usize, Vec<char>)> = Vec::new();
    for (i, label) in labels.iter().enumerate() {
        if starts_with_ace(label) {
            let u = check_a_label(label, reading == Reading::Target).map_err(|mut e| {
                e.detail = format!("label {}: {}", i + 1, e.detail);
                e
            })?;
            decoded.push((i, u));
        }
    }
    // 12. Deviation characters.
    for (i, u) in &decoded {
        if let Some(c) = u.iter().find(|c| is_deviation_character(**c)) {
            return Err(refuse(
                codes::HOST_DEVIATION_CHARACTER,
                format!(
                    "label {} decodes to U+{:04X}, which the two UTS 46 modes convert \
                     differently, so one written name could reach two hosts; such names cannot \
                     be scoped",
                    i + 1,
                    *c as u32
                ),
            ));
        }
    }
    Ok(name)
}

/// A name a builder accepted: its canonical (lower-case) spelling, and
/// whether the builder lowered it (the report's `lowered`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltName {
    /// The canonical name.
    pub name: String,
    /// True when the input held an upper-case ASCII letter.
    pub lowered: bool,
}

/// Read an entry's name as a builder does (3.3.1 rules 1 to 12): refuse it
/// with the first failing rule's code, or return its canonical spelling.
pub fn build_name(text: &str) -> Result<BuiltName, Refusal> {
    let name = check_name(text, Reading::Entry)?;
    let lowered = name != text;
    Ok(BuiltName { name, lowered })
}

/// Read an entry's name as the validator does: a refused name gives its
/// rule's code; an accepted name not written canonically is `not_canonical`.
pub fn validate_name(text: &str) -> Result<(), Refusal> {
    let built = build_name(text)?;
    if built.lowered {
        return Err(refuse(
            codes::NOT_CANONICAL,
            format!("write the name in lower case: {:?}", built.name),
        ));
    }
    Ok(())
}

/// Read a target's host (3.3.1): the same rules, nothing rewritten, and an
/// A-label's round trip compared without ASCII case.
pub fn check_target_host(text: &str) -> Result<(), Refusal> {
    check_name(text, Reading::Target).map(|_| ())
}

/// Read a target's alias: a CNAME target may end with one dot, because CNAME
/// data is absolute. Returns the alias without that dot, which is how it is
/// matched; the rest follows the host rules.
pub fn check_target_alias(text: &str) -> Result<&str, Refusal> {
    let bare = text.strip_suffix('.').unwrap_or(text);
    check_target_host(bare)?;
    Ok(bare)
}

/// For step 1 of the decision (3.8): when a host or alias failed only for
/// its trailing dot, the name without that dot, so the deny step can still
/// compare it. None otherwise.
pub fn trailing_dot_fallback(text: &str) -> Option<&str> {
    let bare = text.strip_suffix('.')?;
    check_target_host(bare).ok().map(|_| bare)
}

/// Two names are the same name when they are equal without ASCII case
/// (RFC 4343).
pub fn names_equal(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

// =============================================================================
// The pinned Public Suffix List (3.11)
// =============================================================================

/// The pinned list's version, as `dataVersions.publicSuffixList` records it
/// (`2026-12-21_22-43-22_UTC`).
pub const PUBLIC_SUFFIX_LIST_VERSION: &str = public_suffix::VERSION;

/// True for a list version written `YYYY-MM-DD_HH-MM-SS_UTC`, the form of
/// the list's own VERSION line, with each field in range. Versions in that
/// form sort by their bytes.
pub fn is_public_suffix_list_version(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 23 || &b[19..] != b"_UTC" {
        return false;
    }
    let shape = b"dddd-dd-dd_dd-dd-dd";
    if !b[..19].iter().zip(shape).all(|(c, s)| {
        if *s == b'd' {
            c.is_ascii_digit()
        } else {
            c == s
        }
    }) {
        return false;
    }
    let field = |at: usize| u32::from(b[at] - b'0') * 10 + u32::from(b[at + 1] - b'0');
    (1..=12).contains(&field(5))
        && (1..=31).contains(&field(8))
        && field(11) <= 23
        && field(14) <= 59
        && field(17) <= 59
}

/// Check the list version a grant records (3.11): a malformed version is
/// `data_version_invalid`; a version newer than this core's list is
/// `public_suffix_list_outdated`, so the refusal points at the core's data
/// and never at the grant. An older or equal version passes.
pub fn check_public_suffix_list_version(recorded: &str) -> Result<(), Refusal> {
    if !is_public_suffix_list_version(recorded) {
        return Err(refuse(
            codes::DATA_VERSION_INVALID,
            "publicSuffixList is the list's version, written YYYY-MM-DD_HH-MM-SS_UTC",
        ));
    }
    if recorded > PUBLIC_SUFFIX_LIST_VERSION {
        return Err(refuse(
            codes::PUBLIC_SUFFIX_LIST_OUTDATED,
            format!(
                "the grant was built with Public Suffix List {recorded}, newer than this core's \
                 {PUBLIC_SUFFIX_LIST_VERSION}; update the core"
            ),
        ));
    }
    Ok(())
}

// =============================================================================
// Domain selectors (3.3.2)
// =============================================================================

/// The selector kinds of profile 1 (round 5, Y11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SelectorKind {
    /// `"domain"`.
    Domain,
    /// `"ipRange"`.
    IpRange,
}

impl SelectorKind {
    /// The kind's token.
    pub fn as_str(self) -> &'static str {
        match self {
            SelectorKind::Domain => "domain",
            SelectorKind::IpRange => "ipRange",
        }
    }

    /// Read a selector's `kind`. `cloudAccount`, `cloudResource` and
    /// `repository` belong to profile 2 and are `kind_not_in_profile`; so is
    /// any other kind, which no profile defines. The refusal's path is the
    /// selector's own.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        match text {
            "domain" => Ok(SelectorKind::Domain),
            "ipRange" => Ok(SelectorKind::IpRange),
            "cloudAccount" | "cloudResource" | "repository" => Err(refuse(
                codes::KIND_NOT_IN_PROFILE,
                format!(
                    "a {text} selector belongs to the cloud and repository profile; profile \
                     vouch-engagement-grant/1 takes domain and ipRange selectors only"
                ),
            )),
            _ => Err(refuse(
                codes::KIND_NOT_IN_PROFILE,
                format!("{text:?} is not a selector kind; profile 1 takes domain and ipRange"),
            )),
        }
    }
}

/// A wildcard policy (3.3.2). No synonyms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WildcardPolicy {
    /// The name itself.
    ExactOnly,
    /// Exactly one more label in front of the name (RFC 9525's wildcard).
    SingleLevel,
    /// One or more labels in front of the name.
    AllSubdomains,
    /// The name and everything below it.
    NameAndSubdomains,
}

impl WildcardPolicy {
    /// Every policy.
    pub const ALL: [WildcardPolicy; 4] = [
        WildcardPolicy::ExactOnly,
        WildcardPolicy::SingleLevel,
        WildcardPolicy::AllSubdomains,
        WildcardPolicy::NameAndSubdomains,
    ];

    /// The policy's token.
    pub fn as_str(self) -> &'static str {
        match self {
            WildcardPolicy::ExactOnly => "exact_only",
            WildcardPolicy::SingleLevel => "single_level",
            WildcardPolicy::AllSubdomains => "all_subdomains",
            WildcardPolicy::NameAndSubdomains => "name_and_subdomains",
        }
    }

    /// Read a policy token; anything else is `wildcard_policy_unknown`.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        WildcardPolicy::ALL
            .iter()
            .copied()
            .find(|p| p.as_str() == text)
            .ok_or_else(|| {
                refuse(
                    codes::WILDCARD_POLICY_UNKNOWN,
                    format!(
                        "{text:?} is not a wildcard policy; use exact_only, single_level, \
                         all_subdomains or name_and_subdomains"
                    ),
                )
            })
    }

    /// True when the policy may appear in `role` (the table of 3.3.2).
    pub fn allowed_in(self, role: EntryRole) -> bool {
        match self {
            WildcardPolicy::ExactOnly => true,
            WildcardPolicy::SingleLevel | WildcardPolicy::AllSubdomains => role != EntryRole::Deny,
            WildcardPolicy::NameAndSubdomains => role != EntryRole::Allow,
        }
    }

    /// The depths below the name the policy covers, as (least, most); None
    /// for the most means no limit. `max_depth` applies to `all_subdomains`.
    pub(crate) fn depths(self, max_depth: Option<u8>) -> (u32, Option<u32>) {
        match self {
            WildcardPolicy::ExactOnly => (0, Some(0)),
            WildcardPolicy::SingleLevel => (1, Some(1)),
            WildcardPolicy::AllSubdomains => (1, max_depth.map(u32::from)),
            WildcardPolicy::NameAndSubdomains => (0, None),
        }
    }
}

/// Where an entry sits, which decides the forms it may take and how it
/// matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryRole {
    /// `targets.assets`.
    Allow,
    /// `hardDeny`.
    Deny,
    /// `assetCriticality.assets`, below the default level: it widens what
    /// runs, so it follows the allow-side public-suffix rule.
    CriticalityBelowDefault,
    /// `assetCriticality.assets`, at or above the default level.
    CriticalityAtOrAboveDefault,
}

impl EntryRole {
    /// True for the roles that widen what runs: allow entries and
    /// criticality entries below the default.
    pub fn widens(self) -> bool {
        matches!(self, EntryRole::Allow | EntryRole::CriticalityBelowDefault)
    }
}

/// The smallest and largest `maxDepth` (3.3.2).
pub const MAX_DEPTH_RANGE: (i64, i64) = (2, 127);

/// The most labels a name below `name` can have within the 253-byte limit
/// (round 6 V10): each label takes at least one byte and a dot, so B =
/// floor((253 - bytes of `name`) / 2). A wildcard on a name with B = 0 is
/// `selector_form_not_allowed`. With B = 1, builders write `all_subdomains`
/// as `single_level`; with a larger B, they lower an allow `maxDepth` above B
/// to B. Both are reported as `max_depth_capped`, and the validator refuses
/// what a builder would change ([`check_domain_selector`]).
pub fn depth_bound(name: &str) -> u32 {
    (MAX_NAME_BYTES.saturating_sub(name.len()) / 2) as u32
}

/// A domain selector's shape: its canonical name, policy and depth limit.
/// The order is the record's selector order for domains: `name` and then the
/// policy token, compared by bytes, then `maxDepth` as a number, absent
/// first (round 6, canon L11).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DomainSelector {
    /// The canonical (lower-case) name.
    pub name: String,
    /// The wildcard policy.
    pub policy: WildcardPolicy,
    /// `maxDepth`, on allow `all_subdomains` entries only.
    pub max_depth: Option<u8>,
}

/// How many labels `host` has in front of `anchor`: Some(0) when they are
/// the same name, Some(d) when `host` is `d` labels and a dot in front of
/// `anchor`, None otherwise. Compared label by label, without ASCII case.
fn depth_below(host: &str, anchor: &str) -> Option<u32> {
    let (h, a) = (host.as_bytes(), anchor.as_bytes());
    if h.len() == a.len() {
        return h.eq_ignore_ascii_case(a).then_some(0);
    }
    if h.len() < a.len() + 2 {
        return None;
    }
    let cut = h.len() - a.len();
    if h[cut - 1] != b'.' || !h[cut..].eq_ignore_ascii_case(a) {
        return None;
    }
    let dots = h[..cut - 1].iter().filter(|b| **b == b'.').count();
    u32::try_from(dots + 1).ok()
}

impl DomainSelector {
    /// True when the selector matches a target name, label by label and
    /// without ASCII case. There is no substring matching: `single_level
    /// example.com` never matches `example.com`, `evil-example.com`,
    /// `a.b.example.com` or `a.b.example.com.evil`. The name must have
    /// passed the target rules (an alias without its one trailing dot).
    pub fn matches(&self, host: &str) -> bool {
        let Some(depth) = depth_below(host, &self.name) else {
            return false;
        };
        let (least, most) = self.policy.depths(self.max_depth);
        depth >= least && !matches!(most, Some(m) if depth > m)
    }

    /// True when every name the `child` matches, this selector matches too:
    /// section 5's containment by shape, which is complete for one parent.
    /// For allow selectors this is exactly section 5's domain rows.
    pub fn contains(&self, child: &DomainSelector) -> bool {
        let Some(d) = depth_below(&child.name, &self.name) else {
            return false;
        };
        let (p_least, p_most) = self.policy.depths(self.max_depth);
        let (c_least, c_most) = child.policy.depths(child.max_depth);
        if c_least + d < p_least {
            return false;
        }
        match (p_most, c_most) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(p), Some(c)) => c + d <= p,
        }
    }
}

/// The members of a domain selector object that the rules of 3.3.2 read.
/// The caller reads the JSON (types, `approvalReference` as text,
/// `thirdPartyAuthorization` as a digest, `sharedAddress` with
/// [`read_shared_address`]) and passes what is present.
#[derive(Clone, Copy, Debug)]
pub struct DomainSelectorFields<'a> {
    /// `name`.
    pub name: &'a str,
    /// `wildcardPolicy`.
    pub wildcard_policy: &'a str,
    /// `maxDepth`, read as an integer.
    pub max_depth: Option<i64>,
    /// `approvalReference` is present.
    pub approval_reference: bool,
    /// `thirdPartyAuthorization` is present.
    pub third_party_authorization: bool,
    /// `sharedAddress` is present. Its value is read by
    /// [`read_shared_address`] (round 7 W5); this check only places it.
    pub shared_address: bool,
}

/// Which reader runs the rules. A few rules run in the builders only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// `buildGrant`, `buildSubGrant`, `grantFromRoe`: names are lowered and
    /// the third-party check runs.
    Build,
    /// `validateGrant`: names must be canonical.
    Validate,
}

/// A domain selector that passed 3.3.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedDomainSelector {
    /// The selector's shape, canonical.
    pub selector: DomainSelector,
    /// The builder lowered the name (report `lowered`).
    pub lowered: bool,
    /// The selector as the request wrote it (name lowered), when the builder
    /// capped its depth to the room below the name: `all_subdomains` written
    /// as `single_level`, or `maxDepth` lowered (report `max_depth_capped`,
    /// round 6 V10).
    pub capped_from: Option<DomainSelector>,
    /// Report notes: `metadata_in_selector`, `shared_address_deny`,
    /// `third_party_selector`.
    pub notes: Vec<&'static str>,
}

/// The public-suffix rules of 3.3.2 for a selector in a role:
///
/// - a `single_level`, `all_subdomains` or `name_and_subdomains` entry whose
///   name is a public suffix is `wildcard_public_suffix`, in every role (E6:
///   `*.co.uk` is refused, `*.example.co.uk` accepted);
/// - in allow entries and criticality entries below the default, such an
///   entry that reaches a list rule below its name is
///   `wildcard_spans_public_suffix`: one label for `single_level`, any depth
///   for the other two;
/// - `exact_only` may name a public suffix.
pub fn check_public_suffix(selector: &DomainSelector, role: EntryRole) -> Result<(), Refusal> {
    if selector.policy == WildcardPolicy::ExactOnly {
        return Ok(());
    }
    let name = &selector.name;
    if public_suffix::is_public_suffix(name) {
        return Err(refuse(
            codes::WILDCARD_PUBLIC_SUFFIX,
            format!(
                "{name} is a public suffix, so a {} entry on it would cover names that belong to \
                 many owners; list the names you mean",
                selector.policy.as_str()
            ),
        ));
    }
    if role.widens() {
        let spans = match selector.policy {
            WildcardPolicy::SingleLevel => public_suffix::rule_one_label_below(name),
            _ => public_suffix::rule_below(name),
        };
        if spans {
            return Err(refuse(
                codes::WILDCARD_SPANS_PUBLIC_SUFFIX,
                format!(
                    "the Public Suffix List has a rule below {name} within this {} entry's \
                     reach, so it would cover names that belong to other owners; name the \
                     hosts or narrow the wildcard",
                    selector.policy.as_str()
                ),
            ));
        }
    }
    Ok(())
}

/// Run every rule of 3.3.2 on a domain selector in a role, in the record's
/// order: the name (3.3.1), the policy and the roles it may appear in,
/// `maxDepth` and approval as the request wrote them, the room below the name
/// ([`depth_bound`], round 6 V10), third parties, public suffixes,
/// `sharedAddress`, then the metadata table (3.3.6). The first failure names
/// the code; paths are relative to the selector object.
///
/// The room below the name: B = 0 refuses every wildcard form. When the
/// selector reaches deeper than B, a builder caps it and says so in
/// [`CheckedDomainSelector::capped_from`]: with B = 1, `all_subdomains`
/// becomes `single_level` and drops `maxDepth`; with a larger B, an allow
/// `maxDepth` above B becomes B. The checks after the room rule read the
/// capped selector. The validator refuses a selector a builder would cap as
/// `not_canonical` (at `/wildcardPolicy` when a builder would write
/// `single_level`, else at `/maxDepth`), but only after every other check
/// passed, so a refused value gives the builder's code (record 3.4, round 19
/// F19-1).
pub fn check_domain_selector(
    fields: &DomainSelectorFields<'_>,
    role: EntryRole,
    stage: Stage,
) -> Result<CheckedDomainSelector, Refusal> {
    // The name.
    let (name, lowered) = match stage {
        Stage::Build => {
            let b = build_name(fields.name).map_err(|e| e.at("/name"))?;
            (b.name, b.lowered)
        }
        Stage::Validate => {
            validate_name(fields.name).map_err(|e| e.at("/name"))?;
            (fields.name.to_string(), false)
        }
    };
    // The policy, and the roles it may appear in.
    let policy =
        WildcardPolicy::parse(fields.wildcard_policy).map_err(|e| e.at("/wildcardPolicy"))?;
    if !policy.allowed_in(role) {
        return Err(refuse(
            codes::SELECTOR_FORM_NOT_ALLOWED,
            format!("{} is not allowed in this kind of entry", policy.as_str()),
        )
        .at("/wildcardPolicy"));
    }
    // maxDepth, as the request wrote it.
    let needs_depth = policy == WildcardPolicy::AllSubdomains && role == EntryRole::Allow;
    let requested_depth = match (needs_depth, fields.max_depth) {
        (true, None) => {
            return Err(refuse(
                codes::MISSING_MAX_DEPTH,
                "an allow all_subdomains entry needs maxDepth, from 2 to 127",
            )
            .at("/maxDepth"))
        }
        (true, Some(d)) if !(MAX_DEPTH_RANGE.0..=MAX_DEPTH_RANGE.1).contains(&d) => {
            return Err(refuse(
                codes::MAX_DEPTH_INVALID,
                format!("maxDepth is {d}; it must be from 2 to 127 (use single_level for one)"),
            )
            .at("/maxDepth"))
        }
        (true, Some(d)) => Some(d as u8),
        (false, Some(_)) => {
            return Err(refuse(
                codes::MAX_DEPTH_INVALID,
                "maxDepth is allowed only on an allow all_subdomains entry",
            )
            .at("/maxDepth"))
        }
        (false, None) => None,
    };
    // Approval.
    if role == EntryRole::Allow {
        if policy == WildcardPolicy::AllSubdomains && !fields.approval_reference {
            return Err(refuse(
                codes::WILDCARD_UNAPPROVED,
                "an allow all_subdomains entry needs approvalReference, naming the client's \
                 approval of the wildcard",
            )
            .at("/approvalReference"));
        }
    } else if fields.approval_reference {
        return Err(refuse(
            codes::APPROVAL_NOT_ALLOWED,
            "approvalReference is allowed only on allow domain entries",
        )
        .at("/approvalReference"));
    }
    // Room below the name (round 6 V10): none means no wildcard. Round 14
    // F14-14 (canon R14-7): in the deny list and in a raising criticality
    // entry, shorthand widens a bare name, so the detail asks for a selector
    // object and says why.
    let room = depth_bound(&name);
    if policy != WildcardPolicy::ExactOnly && room == 0 {
        let widened = matches!(
            role,
            EntryRole::Deny | EntryRole::CriticalityAtOrAboveDefault
        );
        return Err(refuse(
            codes::SELECTOR_FORM_NOT_ALLOWED,
            format!(
                "no name fits below {name} within {MAX_NAME_BYTES} bytes, so a {} entry on it \
                 matches only the name itself; write a selector object with wildcardPolicy \
                 exact_only{}",
                policy.as_str(),
                if widened {
                    "; a bare name in this list is widened (in the RoE route, a deny entry \
                     takes it through the targetSelectors extra)"
                } else {
                    ""
                }
            ),
        )
        .at("/wildcardPolicy"));
    }
    // Capped to the room below the name: builders rewrite, and every later
    // check reads the capped selector. The validator refuses a cap last.
    let (out_policy, max_depth) = if policy == WildcardPolicy::AllSubdomains && room == 1 {
        (WildcardPolicy::SingleLevel, None)
    } else {
        match requested_depth {
            Some(d) if u32::from(d) > room => (policy, Some(room as u8)),
            other => (policy, other),
        }
    };
    let capped = out_policy != policy || max_depth != requested_depth;
    let capped_from = capped.then(|| DomainSelector {
        name: name.clone(),
        policy,
        max_depth: requested_depth,
    });
    // Third parties.
    if fields.third_party_authorization {
        if role != EntryRole::Allow {
            return Err(refuse(
                codes::SELECTOR_FORM_NOT_ALLOWED,
                "thirdPartyAuthorization is allowed only on allow domain entries",
            )
            .at("/thirdPartyAuthorization"));
        }
        if out_policy != WildcardPolicy::ExactOnly {
            return Err(refuse(
                codes::THIRD_PARTY_NOT_EXACT,
                "a third-party name must be exact_only; list each third-party host",
            )
            .at("/thirdPartyAuthorization"));
        }
    } else if stage == Stage::Build
        && role == EntryRole::Allow
        && public_suffix::at_or_under_private_suffix(&name)
    {
        return Err(refuse(
            codes::THIRD_PARTY_UNAPPROVED,
            format!(
                "{name} is at or under a shared suffix from the Public Suffix List's private \
                 section, so it belongs to a third party; add thirdPartyAuthorization, the digest \
                 of the third party's written permission, on an exact_only entry"
            ),
        )
        .at("/thirdPartyAuthorization"));
    }
    let selector = DomainSelector {
        name,
        policy: out_policy,
        max_depth,
    };
    // Public suffixes.
    check_public_suffix(&selector, role).map_err(|e| e.at("/name"))?;
    // sharedAddress.
    let mut notes = Vec::new();
    if fields.shared_address {
        if role != EntryRole::Deny {
            return Err(refuse(
                codes::SELECTOR_FORM_NOT_ALLOWED,
                "sharedAddress is allowed only on a domain selector inside a deny entry",
            )
            .at("/sharedAddress"));
        }
        notes.push(codes::NOTE_SHARED_ADDRESS_DENY);
    }
    // The metadata table.
    if role == EntryRole::Allow {
        let held = super::addresses::cloud_metadata()
            .filter(|e| e.kind == super::addresses::MetadataKind::Name)
            .any(|e| selector.matches(e.value));
        if held {
            if selector.policy == WildcardPolicy::ExactOnly {
                return Err(refuse(
                    codes::METADATA_ENDPOINT_IN_SCOPE,
                    format!(
                        "{} is a cloud metadata endpoint, which is never tested",
                        selector.name
                    ),
                )
                .at("/name"));
            }
            notes.push(codes::NOTE_METADATA_IN_SELECTOR);
        }
    }
    // The report shows the signer every name that skips the client's own
    // proof.
    if fields.third_party_authorization {
        notes.push(codes::NOTE_THIRD_PARTY_SELECTOR);
    }
    if capped && stage == Stage::Validate {
        // The record's 3.3.2: the validator refuses what a builder would
        // change, as not_canonical, at the member the builder rewrites.
        // Round 19 F19-1: last, after every other check of the selector,
        // so a value refused anyway gets the builder's code.
        return Err(if out_policy != policy {
            refuse(
                codes::NOT_CANONICAL,
                format!(
                    "only one label fits below {} within {MAX_NAME_BYTES} bytes, so \
                     all_subdomains matches what single_level does; a builder writes \
                     single_level",
                    selector.name
                ),
            )
            .at("/wildcardPolicy")
        } else {
            refuse(
                codes::NOT_CANONICAL,
                format!(
                    "maxDepth is {}, but at most {room} labels fit below {} ({} bytes) \
                     within {MAX_NAME_BYTES} bytes; a builder writes maxDepth {room}",
                    requested_depth.unwrap_or_default(),
                    selector.name,
                    selector.name.len()
                ),
            )
            .at("/maxDepth")
        });
    }
    Ok(CheckedDomainSelector {
        selector,
        lowered,
        capped_from,
        notes,
    })
}

impl PartialOrd for DomainSelector {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DomainSelector {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (
            self.name.as_bytes(),
            self.policy.as_str().as_bytes(),
            self.max_depth,
        )
            .cmp(&(
                other.name.as_bytes(),
                other.policy.as_str().as_bytes(),
                other.max_depth,
            ))
    }
}

// =============================================================================
// The canonical form of allow domain selectors (3.3.7, Z6)
// =============================================================================

/// An allow domain selector with the members the canonical-form rules read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainAllow {
    /// The selector's shape, already checked.
    pub selector: DomainSelector,
    /// Its services.
    pub services: ServiceSet,
    /// `approvalReference`, if any.
    pub approval_reference: Option<String>,
    /// `thirdPartyAuthorization`, if any.
    pub third_party_authorization: Option<String>,
}

/// One selector of the canonical allow set and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReducedDomainAllow {
    /// The selector, with its kept services.
    pub entry: DomainAllow,
    /// The inputs merged into it (more than one: `merged`), sorted.
    pub sources: Vec<usize>,
    /// Its services shrank because larger selectors hold some of them
    /// (`services_reduced`).
    pub reduced: bool,
}

/// The canonical allow domain set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainAllowSet {
    /// The kept selectors, in selector order.
    pub entries: Vec<ReducedDomainAllow>,
    /// The inputs dropped because larger selectors hold all their services
    /// (`dropped_redundant`), sorted.
    pub dropped: Vec<usize>,
}

/// The canonical form of allow domain selectors (3.3.7):
///
/// 1. Selectors of the same shape (same `name`, policy and `maxDepth`)
///    merge into one with the union of their services. Two of the same
///    shape whose `approvalReference` or `thirdPartyAuthorization` differs,
///    or where one lacks it, are `duplicate_entry` (Z6), at the later
///    input's path (`/i`).
/// 2. Each selector then keeps only the services that no strictly larger
///    allow selector containing it holds (section 5), and one left with none
///    is dropped. A selector that carries `thirdPartyAuthorization` keeps
///    its services and is never dropped (Z6).
///
/// Containment is found by looking up each ancestor name, at most 127, so
/// the work is O(n log n) for a fixed depth.
pub fn reduce_domain_allow(entries: &[DomainAllow]) -> Result<DomainAllowSet, Refusal> {
    // 1. Merge same shapes.
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|a, b| {
        entries[*a]
            .selector
            .cmp(&entries[*b].selector)
            .then(a.cmp(b))
    });
    let mut merged: Vec<(DomainAllow, Vec<usize>)> = Vec::new();
    for i in order {
        let e = &entries[i];
        match merged.last_mut() {
            Some((m, src)) if m.selector == e.selector => {
                if m.approval_reference != e.approval_reference
                    || m.third_party_authorization != e.third_party_authorization
                {
                    // Sorted by shape, then input order, so i is the later input.
                    let later = i;
                    return Err(refuse(
                        codes::DUPLICATE_ENTRY,
                        format!(
                            "two allow selectors on {} with policy {} differ in \
                             approvalReference or thirdPartyAuthorization; give one entry",
                            e.selector.name,
                            e.selector.policy.as_str()
                        ),
                    )
                    .at(&format!("/{later}")));
                }
                m.services = m.services.union(&e.services);
                src.push(i);
            }
            _ => merged.push((e.clone(), vec![i])),
        }
    }
    // 2. Reduce by containment.
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (k, (m, _)) in merged.iter().enumerate() {
        by_name.entry(m.selector.name.as_str()).or_default().push(k);
    }
    let mut out = Vec::with_capacity(merged.len());
    let mut dropped = Vec::new();
    for (k, (m, src)) in merged.iter().enumerate() {
        let mut sources = src.clone();
        sources.sort_unstable();
        if m.third_party_authorization.is_some() {
            out.push(ReducedDomainAllow {
                entry: m.clone(),
                sources,
                reduced: false,
            });
            continue;
        }
        let mut larger = ServiceSet::default();
        let mut name = m.selector.name.as_str();
        loop {
            if let Some(cands) = by_name.get(name) {
                for &c in cands {
                    let p = &merged[c].0;
                    if c != k && p.selector.contains(&m.selector) {
                        larger = larger.union(&p.services);
                    }
                }
            }
            match name.split_once('.') {
                Some((_, parent)) => name = parent,
                None => break,
            }
        }
        let kept = m.services.difference(&larger);
        if kept.is_empty() {
            dropped.extend(sources);
            continue;
        }
        let reduced = kept != m.services;
        let mut entry = m.clone();
        entry.services = kept;
        out.push(ReducedDomainAllow {
            entry,
            sources,
            reduced,
        });
    }
    dropped.sort_unstable();
    Ok(DomainAllowSet {
        entries: out,
        dropped,
    })
}

// =============================================================================
// Builder shorthand (3.3.2)
// =============================================================================

/// Which family a shorthand string belongs to: a string with a `/` is a
/// prefix; a string with a `:`, or made only of digits and dots, is an
/// address; anything else is a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShorthandFamily {
    /// A prefix, read by `addresses::shorthand_prefix`.
    Prefix,
    /// An address, made `/32` or `/128` by `addresses::shorthand_prefix`.
    Address,
    /// A name, read by [`domain_shorthand`].
    Name,
}

/// The family of a shorthand string.
pub fn shorthand_family(text: &str) -> ShorthandFamily {
    if text.contains('/') {
        ShorthandFamily::Prefix
    } else if text.contains(':')
        || (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    {
        ShorthandFamily::Address
    } else {
        ShorthandFamily::Name
    }
}

/// The detail for a shorthand string that is a host written with a scheme
/// or a port (round 14 F14-19, conformance L6): it holds `://`, as in
/// `https://edi.partnerco.example`, or it is a name followed by `:` and a
/// port, as in `edi.partnerco.example:443`. Such a string holds a `/` or a
/// `:`, so it reads as a prefix or an address and keeps that family's code
/// ([`super::addresses::shorthand_prefix`]); only the detail changes. When
/// the host inside is a name in the loose form, the detail names it. `None`
/// for any other string.
pub fn host_with_scheme_or_port_detail(text: &str) -> Option<String> {
    let name_and_port = |s: &str| match s.rsplit_once(':') {
        Some((host, port)) => {
            !host.is_empty()
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && shorthand_family(host) == ShorthandFamily::Name
        }
        None => false,
    };
    let after_scheme = text.split_once("://").map(|(_, rest)| rest);
    if after_scheme.is_none() && !name_and_port(text) {
        return None;
    }
    // The host: after the scheme, before any path, query or fragment, then
    // without a port.
    let rest = after_scheme.unwrap_or(text);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => authority,
    }
    .to_ascii_lowercase();
    let advice = "write the host name alone, with no scheme, port or path";
    Some(if is_loose_name(&host) {
        format!("{advice}: {host}")
    } else {
        String::from(advice)
    })
}

/// The list a shorthand string sits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShorthandList {
    /// `targets.assets`.
    Assets,
    /// `hardDeny`.
    HardDeny,
    /// `assetCriticality.assets`, at the given side of the default.
    Criticality {
        /// The entry's level is at or above the default.
        at_or_above_default: bool,
    },
}

impl ShorthandList {
    /// The role an entry of this list plays.
    pub fn role(self) -> EntryRole {
        match self {
            ShorthandList::Assets => EntryRole::Allow,
            ShorthandList::HardDeny => EntryRole::Deny,
            ShorthandList::Criticality {
                at_or_above_default: true,
            } => EntryRole::CriticalityAtOrAboveDefault,
            ShorthandList::Criticality {
                at_or_above_default: false,
            } => EntryRole::CriticalityBelowDefault,
        }
    }
}

/// A domain selector read from shorthand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShorthandName {
    /// The selector, checked by [`check_domain_selector`] in the list's role.
    pub checked: CheckedDomainSelector,
    /// The deny list widened the string to `name_and_subdomains` (report
    /// `widened_deny`).
    pub widened_deny: bool,
    /// A criticality name string at or above the default, bare or `*.name`,
    /// became `name_and_subdomains` (report `widened_criticality`, round 12
    /// F12-12 and round 13 F13-7).
    pub widened_criticality: bool,
}

/// Read a name string in shorthand (3.3.2, builders only):
///
/// - in `targets.assets`, `a.example.com` is `exact_only` and
///   `*.example.com` is `single_level` on `example.com`;
/// - in `hardDeny`, any name, with or without `*.`, is `name_and_subdomains`
///   on the name without `*.`, reported as `widened_deny`;
/// - in `assetCriticality.assets`, at or above the default, a bare name and
///   `*.name` both become `name_and_subdomains` on the name, reported as
///   `widened_criticality`, because a wider match there only raises more
///   (round 12 F12-12, round 13 F13-7); below the default, a bare name is
///   `exact_only` and `*.name` is `single_level`, reported as nothing.
///
/// A `*` anywhere else is `wildcard_position`. The result then passes every
/// rule of [`check_domain_selector`] in the list's role; a refusal's path is
/// the string's own.
pub fn domain_shorthand(text: &str, list: ShorthandList) -> Result<ShorthandName, Refusal> {
    let (star, name) = match text.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if name.contains('*') {
        return Err(refuse(
            codes::WILDCARD_POSITION,
            "a * may only open a name, as in *.example.com; write a selector object for any \
             other form",
        ));
    }
    let raising = list
        == ShorthandList::Criticality {
            at_or_above_default: true,
        };
    let policy = match (list, star) {
        // Round 13 F13-7: at or above the default, a bare name widens too.
        (ShorthandList::HardDeny, _) => WildcardPolicy::NameAndSubdomains,
        _ if raising => WildcardPolicy::NameAndSubdomains,
        (_, false) => WildcardPolicy::ExactOnly,
        (_, true) => WildcardPolicy::SingleLevel,
    };
    let fields = DomainSelectorFields {
        name,
        wildcard_policy: policy.as_str(),
        max_depth: None,
        approval_reference: false,
        third_party_authorization: false,
        shared_address: false,
    };
    let checked = check_domain_selector(&fields, list.role(), Stage::Build).map_err(|mut e| {
        e.path = String::new();
        e
    })?;
    Ok(ShorthandName {
        checked,
        widened_deny: list == ShorthandList::HardDeny,
        widened_criticality: raising,
    })
}

// =============================================================================
// Flags written `true` only (round 6, canon L6)
// =============================================================================

/// Read a member that is `true` or absent: `addressesUnknown` (3.3.10).
/// Absent is false. `false` is `wrong_type`, in builders and the validator
/// alike, because one statement must have one spelling: the client writes
/// false by leaving the member out. Any other value is `wrong_type` too. The
/// path is the member's own; the caller prefixes it.
///
/// `requireAddressMatch` and the flags of `stopConditions` are read by
/// [`read_droppable_flag`] (round 15 F15-10): a builder drops their `false`,
/// and the validator refuses it as `not_canonical`. Their other values are
/// read here.
///
/// `sharedAddress` is no longer a flag (round 7 W5): it is an object read by
/// [`read_shared_address`], so `"sharedAddress": true` is `wrong_type`.
pub fn read_true_flag(member: &str, value: Option<&Value>) -> Result<bool, Refusal> {
    match value {
        None => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(Value::Bool(false)) => Err(refuse(
            codes::WRONG_TYPE,
            format!("{member} is true or left out; leave it out instead of writing false"),
        )),
        Some(_) => Err(refuse(
            codes::WRONG_TYPE,
            format!("{member} is the value true, or left out"),
        )),
    }
}

/// Read `targets.requireAddressMatch` or a flag of `stopConditions` (3.2,
/// round 15 F15-10). A grant writes each as `true` or leaves it out. A
/// builder reads a request's `false` as left out, as the RoE route leaves
/// it out (3.10), and the caller reports `dropped_redundant` at the
/// member's path; the validator refuses `false` (`not_canonical`), so a
/// grant keeps one spelling. Any other value is read by [`read_true_flag`].
/// Returns the flag, and whether a builder dropped a `false`. The path is
/// the member's own; the caller prefixes it.
pub fn read_droppable_flag(
    member: &str,
    value: Option<&Value>,
    stage: Stage,
) -> Result<(bool, bool), Refusal> {
    if value == Some(&Value::Bool(false)) {
        return match stage {
            Stage::Build => Ok((false, true)),
            Stage::Validate => Err(refuse(
                codes::NOT_CANONICAL,
                format!("{member} is true or left out in a grant; a builder drops false"),
            )),
        };
    }
    read_true_flag(member, value).map(|on| (on, false))
}

// =============================================================================
// The shared-address mark (3.3.2, round 7 W5)
// =============================================================================

/// The most hosts a `sharedAddress` lists, after canonicalization (3.9):
/// 4096, as `targets.assets` (round 13 F13-11), so a mark can list every
/// proxied host of a CDN-fronted estate. A host is found by sorted search.
pub const MAX_SHARED_HOSTS: usize = 4096;

/// A deny entry's `sharedAddress` (round 7 W5): the allowed hosts served
/// from the denied name's address, and the TCP ports on which the shared
/// front end picks the site by the name the connection carries. The
/// exception of 3.8 step 2 holds only for a listed host on a listed port.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SharedAddress {
    /// Canonical (lower-case) host names, sorted by bytes, each once.
    pub hosts: Vec<String>,
    /// The TCP ports, canonical.
    pub tcp_ports: super::addresses::PortSet,
    /// The shared front end's addresses, aggregated and sorted (round 8
    /// X1). They only bound the exception; they never add matching.
    pub addresses: Vec<super::addresses::Prefix>,
}

impl SharedAddress {
    /// The canonical value: `{"hosts": [...], "tcpPorts": [...],
    /// "addresses": [...]}`.
    pub fn to_json(&self) -> Value {
        json!({
            "hosts": self.hosts,
            "tcpPorts": self.tcp_ports.to_json(),
            "addresses": self
                .addresses
                .iter()
                .map(|p| p.canonical_text())
                .collect::<Vec<_>>(),
        })
    }

    /// True when the mark lists `host` (compared without ASCII case), `port`
    /// and `address` (round 8 X1: the target's address lies inside the
    /// mark's addresses).
    pub fn holds(&self, host: &str, port: u16, address: super::addresses::Address) -> bool {
        self.tcp_ports.contains(port)
            && self.hosts.iter().any(|h| names_equal(h, host))
            && self.addresses.iter().any(|p| p.contains_address(address))
    }
}

/// What [`read_shared_address`] read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadSharedAddress {
    /// The canonical mark.
    pub value: SharedAddress,
    /// Indexes of `hosts` entries a builder lowered (report `lowered`).
    pub lowered: Vec<usize>,
    /// Indexes of `hosts` entries a builder dropped as repeats (report
    /// `dropped_duplicate`).
    pub dropped: Vec<usize>,
    /// For each canonical host, the index of its first input.
    pub host_sources: Vec<usize>,
    /// For each canonical address block, the index of its first input.
    pub address_sources: Vec<usize>,
    /// A builder aggregated or reordered `addresses` (report `merged`).
    pub addresses_merged: bool,
}

/// The most blocks in a `sharedAddress.addresses` list, after aggregation
/// (round 8 X1): 4096 (round 15 F15-13), as an entry's `addresses` and a
/// mark's `hosts`, because some CDNs publish more than 64 blocks after
/// aggregation and a mark has no `addressesUnknown` way out.
pub const MAX_SHARED_ADDRESSES: usize = 4096;

/// Read a `sharedAddress` value (3.3.2, round 7 W5, round 8 X1 and X16): an
/// object with exactly `hosts`, `tcpPorts` and `addresses` (`wrong_type` for
/// any other value, `true` included; `unknown_member` for another member,
/// the byte-smallest first). `hosts` is a non-empty list of names in 3.3.1's
/// form, lowered by a builder, sorted and unique; `tcpPorts` a non-empty
/// list in 3.3.7's port form; `addresses` a non-empty list of prefixes,
/// aggregated (RFC 4632). A missing or empty member is
/// `selector_form_not_allowed`. More than [`MAX_SHARED_HOSTS`] hosts, 256
/// port ranges or [`MAX_SHARED_ADDRESSES`] address blocks after
/// canonicalization is `list_too_long`. The validator refuses what a
/// builder would change (`not_canonical`). The carrying-range check of the
/// addresses, and the rule that they lie inside the entry's own
/// `addresses`, are the entry reader's, which knows the grant's NAT64
/// prefixes. Where the mark may appear (a domain selector inside a deny
/// entry) is [`check_domain_selector`]'s rule. Paths are relative to the
/// value.
pub fn read_shared_address(value: &Value, stage: Stage) -> Result<ReadSharedAddress, Refusal> {
    let Value::Object(obj) = value else {
        return Err(refuse(
            codes::WRONG_TYPE,
            "sharedAddress is an object {\"hosts\": [...], \"tcpPorts\": [...], \"addresses\": \
             [...]} naming the allowed hosts served from the same address, the TCP ports the \
             shared front end picks the site on, and that front end's addresses",
        ));
    };
    if let Some(k) = obj
        .keys()
        .filter(|k| !["addresses", "hosts", "tcpPorts"].contains(&k.as_str()))
        .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()))
    {
        return Err(refuse(
            codes::UNKNOWN_MEMBER,
            format!("sharedAddress has only hosts, tcpPorts and addresses, not {k:?}"),
        )
        .at(&pointer_token(k)));
    }
    let list =
        |member: &str| -> Result<&Vec<Value>, Refusal> {
            match obj.get(member) {
                Some(Value::Array(items)) if !items.is_empty() => Ok(items),
                Some(Value::Array(_)) | None => Err(refuse(
                    codes::SELECTOR_FORM_NOT_ALLOWED,
                    format!(
                        "sharedAddress needs a non-empty {member} list: the mark holds only for a \
                     listed host on a listed TCP port, at a listed address"
                    ),
                )
                .at(&pointer_token(member))),
                Some(_) => Err(refuse(codes::WRONG_TYPE, format!("{member} is a list"))
                    .at(&pointer_token(member))),
            }
        };
    // hosts
    let items = list("hosts")?;
    let mut hosts: Vec<(String, usize)> = Vec::with_capacity(items.len());
    let mut lowered = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("/hosts/{i}");
        let Value::String(text) = item else {
            return Err(refuse(codes::WRONG_TYPE, "each host is a string").at(&at));
        };
        match stage {
            Stage::Build => {
                let b = build_name(text).map_err(|e| e.at(&at))?;
                if b.lowered {
                    lowered.push(i);
                }
                hosts.push((b.name, i));
            }
            Stage::Validate => {
                validate_name(text).map_err(|e| e.at(&at))?;
                hosts.push((text.clone(), i));
            }
        }
    }
    let mut sorted = hosts.clone();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()).then(a.1.cmp(&b.1)));
    let mut dropped = Vec::new();
    let mut unique: Vec<String> = Vec::with_capacity(sorted.len());
    let mut host_sources: Vec<usize> = Vec::with_capacity(sorted.len());
    for (name, i) in sorted {
        if unique.last() == Some(&name) {
            dropped.push(i);
        } else {
            unique.push(name);
            host_sources.push(i);
        }
    }
    dropped.sort_unstable();
    if unique.len() > MAX_SHARED_HOSTS {
        return Err(refuse(
            codes::LIST_TOO_LONG,
            format!("at most {MAX_SHARED_HOSTS} hosts in sharedAddress, after canonicalization"),
        )
        .at("/hosts"));
    }
    if stage == Stage::Validate {
        if let Some(i) =
            (0..hosts.len()).find(|&i| hosts[i].0 != unique.get(i).cloned().unwrap_or_default())
        {
            return Err(refuse(
                codes::NOT_CANONICAL,
                "sharedAddress.hosts is sorted by bytes, with each host once",
            )
            .at(&format!("/hosts/{i}")));
        }
    }
    // tcpPorts
    let items = list("tcpPorts")?;
    let mut ranges = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("/tcpPorts/{i}");
        let Value::String(text) = item else {
            return Err(refuse(
                codes::WRONG_TYPE,
                "each port is a string, such as \"443\" or \"8000-8080\"",
            )
            .at(&at));
        };
        ranges.push(super::addresses::PortRange::parse(text).map_err(|e| e.at(&at))?);
    }
    let tcp_ports = super::addresses::PortSet::from_ranges(ranges);
    if tcp_ports.ranges().len() > super::addresses::services::MAX_PORT_RANGES {
        return Err(refuse(
            codes::LIST_TOO_LONG,
            format!(
                "at most {} port ranges in sharedAddress.tcpPorts, after merging",
                super::addresses::services::MAX_PORT_RANGES
            ),
        )
        .at("/tcpPorts"));
    }
    if stage == Stage::Validate && tcp_ports.to_json() != Value::Array(items.clone()) {
        return Err(refuse(
            codes::NOT_CANONICAL,
            format!(
                "write tcpPorts canonically, sorted and merged: {}",
                tcp_ports.to_json()
            ),
        )
        .at("/tcpPorts"));
    }
    // addresses (round 8 X1)
    let items = list("addresses")?;
    // One pair per input, so a block's sources are input indexes.
    let mut parsed: Vec<(super::addresses::Prefix, ())> = Vec::with_capacity(items.len());
    let mut texts: Vec<&str> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let at = format!("/addresses/{i}");
        let Value::String(text) = item else {
            return Err(refuse(
                codes::WRONG_TYPE,
                "each address is a prefix string, such as \"203.0.113.10/32\"",
            )
            .at(&at));
        };
        parsed.push((
            super::addresses::parse_prefix(text).map_err(|e| e.at(&at))?,
            (),
        ));
        texts.push(text);
    }
    let blocks = super::addresses::aggregate_by(&parsed, |_, _| ());
    if blocks.len() > MAX_SHARED_ADDRESSES {
        return Err(refuse(
            codes::LIST_TOO_LONG,
            format!(
                "at most {MAX_SHARED_ADDRESSES} prefixes in sharedAddress.addresses, after \
                 merging"
            ),
        )
        .at("/addresses"));
    }
    let addresses: Vec<super::addresses::Prefix> = blocks.iter().map(|b| b.prefix).collect();
    let address_sources: Vec<usize> = blocks
        .iter()
        .map(|b| b.sources.iter().copied().min().unwrap_or(0))
        .collect();
    let addresses_merged =
        addresses.len() != texts.len() || addresses.iter().zip(&parsed).any(|(a, (p, _))| a != p);
    if stage == Stage::Validate
        && (addresses_merged
            || addresses
                .iter()
                .zip(&texts)
                .any(|(a, t)| a.canonical_text() != *t))
    {
        return Err(refuse(
            codes::NOT_CANONICAL,
            "write sharedAddress.addresses as the smallest set of prefixes that covers them, \
             sorted",
        )
        .at("/addresses"));
    }
    Ok(ReadSharedAddress {
        value: SharedAddress {
            hosts: unique,
            tcp_ports,
            addresses,
        },
        lowered,
        dropped,
        host_sources,
        address_sources,
        addresses_merged,
    })
}

// =============================================================================
// Names in `resolutions` (3.8, round 6 V4)
// =============================================================================

/// A name in a decision's `resolutions`, as [`parse_resolution_name`] read
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionName {
    /// A name that follows 3.3.1, written canonically (lower case).
    Name(String),
    /// A name 3.3.1 refuses, kept in the loose form because a resolver
    /// returned it and a pattern entry can still match it label by label.
    /// It is used for matching only, never as a target or an entry.
    Loose {
        /// The name, as written (lower case).
        name: String,
        /// The 3.3.1 code that refused it, for logs.
        refused: &'static str,
    },
}

impl ResolutionName {
    /// The name's text.
    pub fn as_str(&self) -> &str {
        match self {
            ResolutionName::Name(n) => n,
            ResolutionName::Loose { name, .. } => name,
        }
    }

    /// True for a name kept in the loose form.
    pub fn is_loose(&self) -> bool {
        matches!(self, ResolutionName::Loose { .. })
    }

    /// The entries the name may match (round 6 V4). A 3.3.1 name may match
    /// any entry. A loose name matches deny entries and criticality entries
    /// at or above the default, and never an entry below the default, so it
    /// holds its address at least at the default. The decision layer applies
    /// this before [`ResolutionName::matches`].
    pub fn may_match(&self, role: EntryRole) -> bool {
        match self {
            ResolutionName::Name(_) => true,
            ResolutionName::Loose { .. } => {
                matches!(
                    role,
                    EntryRole::Deny | EntryRole::CriticalityAtOrAboveDefault
                )
            }
        }
    }

    /// True when the selector matches the name, label by label (3.3.2):
    /// the same matching as [`DomainSelector::matches`], whose comparison
    /// also holds for the loose form's labels.
    pub fn matches(&self, selector: &DomainSelector) -> bool {
        selector.matches(self.as_str())
    }
}

/// True for a name in the loose form (round 6 V4): 1 to 253 bytes; labels
/// of 1 to 63 bytes, each made of lower-case ASCII letters, digits, `-` and
/// `_`; so no empty label and no trailing dot. A single label is allowed,
/// and an `xn--` label is taken as it is, without the A-label rules (3.3.1
/// rules 11 and 12).
pub fn is_loose_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_NAME_BYTES
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL_BYTES
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// Read one name of a decision's `resolutions` (3.8, round 6 V4). A name
/// that follows 3.3.1 as the validator reads it (lower case) is a
/// [`ResolutionName::Name`]. Else a name in the loose form
/// ([`is_loose_name`]) is a [`ResolutionName::Loose`], kept for matching.
/// Anything else is `resolutions_invalid`: upper case included, because the
/// gateway lowers ASCII case before it passes a name (A16-2), and so are an
/// empty name, a trailing dot, an empty label, a label over 63 bytes, a name
/// over 253 bytes, and any byte other than the loose form's.
pub fn parse_resolution_name(text: &str) -> Result<ResolutionName, Refusal> {
    let strict = match validate_name(text) {
        Ok(()) => return Ok(ResolutionName::Name(text.to_string())),
        Err(e) => e,
    };
    if is_loose_name(text) {
        return Ok(ResolutionName::Loose {
            name: text.to_string(),
            refused: strict.code,
        });
    }
    let shown: String = text.chars().take(64).collect();
    let why = if strict.code == codes::NOT_CANONICAL {
        String::from("names in resolutions are lower case; the gateway lowers ASCII case first")
    } else {
        format!(
            "{} ({}), and it is not in the loose form either: labels of 1 to 63 bytes of \
             lower-case letters, digits, - and _, at most 253 bytes in all",
            strict.detail, strict.code
        )
    };
    Err(refuse(
        codes::RESOLUTIONS_INVALID,
        format!("resolutions name {shown:?}: {why}"),
    ))
}
