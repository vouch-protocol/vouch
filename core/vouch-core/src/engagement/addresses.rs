//! Engagement grant: IP addresses, prefixes, special ranges and the cloud
//! metadata table (design record `docs/engagement/adr/001-engagement-grant.md`,
//! sections 3.3.3 to 3.3.6, with the round-5 changes Y11 and Z1 to Z5 and
//! the round-6 changes V7 to V9 and V18).
//!
//! - [`parse_address`] reads every accepted spelling: strict dotted-decimal
//!   IPv4, and any RFC 4291 text form of IPv6. [`Address::canonical_text`]
//!   writes dotted decimal, or RFC 5952 section 4 and never a dotted tail.
//! - [`carrying_refusal`] refuses an address in an IPv6 range that carries
//!   an IPv4 address, in a NAT64 prefix the grant lists, or with an ISATAP
//!   interface identifier. [`check_resolution_address`] refuses the same
//!   addresses in `resolutions`.
//! - [`reserved_anycast`] and [`check_reserved_anycast`] find the IPv6
//!   addresses every router of a subnet answers at.
//! - [`parse_prefix`] reads `address/length` and refuses host bits;
//!   [`check_prefix_carrying`], [`check_allow_block`] and
//!   [`check_allow_blocks`] apply the role rules; [`aggregate_by`] writes the
//!   smallest covering set of blocks; [`carve_translator_prefixes`] takes a
//!   listed translator prefix out of an allow block (round 10 R10-3), and
//!   [`check_written_allow_block`] refuses an allow selector written inside
//!   one (round 11 F11-5).
//!
//! Address order is numeric everywhere (Z1): IPv4 first, then the address
//! value, then the prefix length. That is the derived order of [`Address`]
//! and [`Prefix`], and slices of them compare element by element with the
//! shorter list first.

#[allow(unused_imports)]
use crate::prelude::*;

use core::fmt;

use serde_json::Value;

use super::names::{codes, Refusal};

pub mod services;
#[rustfmt::skip]
mod tables;
#[cfg(test)]
mod tests;

pub use self::services::{PortRange, PortSet, Protocol, ServiceSet};

fn refuse(code: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal::new(code, detail)
}

// =============================================================================
// Addresses (3.3.3)
// =============================================================================

/// An IP address. The derived order is IPv4 first, then by value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Address {
    /// An IPv4 address.
    V4(u32),
    /// An IPv6 address.
    V6(u128),
}

impl Address {
    /// 32 for IPv4, 128 for IPv6.
    pub fn bits(self) -> u8 {
        match self {
            Address::V4(_) => 32,
            Address::V6(_) => 128,
        }
    }

    /// The address as an integer.
    pub fn value(self) -> u128 {
        match self {
            Address::V4(v) => u128::from(v),
            Address::V6(v) => v,
        }
    }

    /// True for IPv4.
    pub fn is_ipv4(self) -> bool {
        matches!(self, Address::V4(_))
    }

    fn with_value(self, value: u128) -> Address {
        match self {
            Address::V4(_) => Address::V4(value as u32),
            Address::V6(_) => Address::V6(value),
        }
    }

    /// Dotted decimal for IPv4. For IPv6, RFC 5952 section 4 and nothing
    /// else (round 6, V9): lower-case hex groups without leading zeros, and
    /// the longest run of two or more zero groups written `::`, the first on
    /// a tie. The dotted IPv4 tail of RFC 5952 section 5 is never written,
    /// though [`parse_address`] reads it on input.
    pub fn canonical_text(self) -> String {
        match self {
            Address::V4(v) => dotted(v),
            Address::V6(v) => ipv6_text(v),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_text())
    }
}

fn dotted(v: u32) -> String {
    let b = v.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn ipv6_text(v: u128) -> String {
    let groups: Vec<u16> = (0..8).map(|i| (v >> (112 - 16 * i)) as u16).collect();
    let (mut best_at, mut best_len) = (usize::MAX, 0usize);
    let mut i = 0;
    while i < 8 {
        if groups[i] == 0 {
            let start = i;
            while i < 8 && groups[i] == 0 {
                i += 1;
            }
            if i - start > best_len && i - start >= 2 {
                best_at = start;
                best_len = i - start;
            }
        } else {
            i += 1;
        }
    }
    let hex = |gs: &[u16]| {
        gs.iter()
            .map(|g| format!("{g:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    if best_at == usize::MAX {
        hex(&groups)
    } else {
        format!(
            "{}::{}",
            hex(&groups[..best_at]),
            hex(&groups[best_at + best_len..])
        )
    }
}

/// A number the way C's `strtoul(.., 0)` reads one inside `inet_aton`: `0x`
/// hex, a leading `0` octal, else decimal. Digits only: no sign, no space.
fn c_number(part: &str) -> Option<u64> {
    let (digits, radix) =
        if let Some(h) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            (h, 16)
        } else if part.len() > 1 && part.starts_with('0') {
            (&part[1..], 8)
        } else {
            (part, 10)
        };
    if digits.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for c in digits.chars() {
        let d = c.to_digit(radix)?;
        value = value
            .checked_mul(u64::from(radix))?
            .checked_add(u64::from(d))?;
    }
    Some(value)
}

/// The IPv4 address C's `inet_aton` reads from `text` (`0300.0.2.1`,
/// `0xc0000201`, `192.0.2`), or None when it reads none. It agrees with
/// `did_web::is_inet_aton_address` except that it refuses a sign, as glibc
/// does.
pub fn inet_aton_value(text: &str) -> Option<u32> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut values = Vec::with_capacity(parts.len());
    for p in &parts {
        values.push(c_number(p)?);
    }
    let (last, head) = values.split_last()?;
    if head.iter().any(|v| *v > 255) {
        return None;
    }
    let bits = 8 * (5 - parts.len() as u32);
    if bits < 64 && *last >= (1u64 << bits) {
        return None;
    }
    let mut out: u32 = 0;
    for (i, v) in head.iter().enumerate() {
        out |= (*v as u32) << (24 - 8 * i as u32);
    }
    Some(out | *last as u32)
}

/// Strict IPv4: four decimal parts, 0 to 255, no leading zero except `0`.
fn strict_ipv4(text: &str) -> Option<u32> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u32 = 0;
    for p in parts {
        let b = p.as_bytes();
        if b.is_empty() || b.len() > 3 || !b.iter().all(u8::is_ascii_digit) {
            return None;
        }
        if b.len() > 1 && b[0] == b'0' {
            return None;
        }
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        out = (out << 8) | v;
    }
    Some(out)
}

fn parse_ipv4(text: &str) -> Result<u32, Refusal> {
    if let Some(v) = strict_ipv4(text) {
        return Ok(v);
    }
    match inet_aton_value(text) {
        Some(v) => Err(refuse(
            codes::ADDRESS_IPV4_NONSTANDARD,
            format!(
                "write {}: C's inet_aton reads {text:?} as {}, but an IPv4 address is written as \
                 four decimal parts from 0 to 255 with no leading zeros",
                dotted(v),
                dotted(v)
            ),
        )),
        None => Err(refuse(
            codes::ADDRESS_INVALID,
            format!("{text:?} is not an IP address"),
        )),
    }
}

fn hex_group(text: &str) -> Option<u16> {
    let b = text.as_bytes();
    if b.is_empty() || b.len() > 4 || !b.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u16::from_str_radix(text, 16).ok()
}

/// The groups of one side of an IPv6 address, the last of which may be a
/// dotted IPv4 tail when `tail_allowed`.
fn ipv6_groups(part: &str, tail_allowed: bool) -> Result<Vec<u16>, Refusal> {
    let invalid = || {
        refuse(
            codes::ADDRESS_INVALID,
            "this is not an RFC 4291 IPv6 address",
        )
    };
    if part.is_empty() {
        return Ok(Vec::new());
    }
    let pieces: Vec<&str> = part.split(':').collect();
    let mut groups = Vec::with_capacity(8);
    let mut tail: Option<&str> = None;
    for (i, piece) in pieces.iter().enumerate() {
        if piece.contains('.') {
            if !(tail_allowed && i + 1 == pieces.len()) {
                return Err(invalid());
            }
            tail = Some(piece);
        } else {
            groups.push(hex_group(piece).ok_or_else(invalid)?);
        }
    }
    if let Some(t) = tail {
        let v4 = parse_ipv4(t).map_err(|e| {
            if e.code == codes::ADDRESS_IPV4_NONSTANDARD {
                let mut e = e;
                e.detail = format!("the IPv4 part of this IPv6 address: {}", e.detail);
                e
            } else {
                invalid()
            }
        })?;
        groups.push((v4 >> 16) as u16);
        groups.push(v4 as u16);
    }
    Ok(groups)
}

fn parse_ipv6(text: &str) -> Result<u128, Refusal> {
    let invalid = || {
        refuse(
            codes::ADDRESS_INVALID,
            "this is not an RFC 4291 IPv6 address",
        )
    };
    let (head, tail) = match text.find("::") {
        Some(at) => {
            let rest = &text[at + 2..];
            if rest.contains("::") {
                return Err(invalid());
            }
            (&text[..at], Some(rest))
        }
        None => (text, None),
    };
    let head_groups = ipv6_groups(head, tail.is_none())?;
    let tail_groups = match tail {
        Some(t) => ipv6_groups(t, true)?,
        None => Vec::new(),
    };
    let explicit = head_groups.len() + tail_groups.len();
    let groups: Vec<u16> = match tail {
        None if explicit == 8 => head_groups,
        // "::" stands for one or more zero groups (RFC 4291).
        Some(_) if explicit <= 7 => {
            let mut g = head_groups;
            g.resize(8 - tail_groups.len(), 0);
            g.extend(tail_groups);
            g
        }
        _ => return Err(invalid()),
    };
    Ok(groups
        .iter()
        .fold(0u128, |acc, g| (acc << 16) | u128::from(*g)))
}

/// Read an IP address in any spelling the profile accepts (3.3.3): IPv4 as
/// exactly four decimal parts, IPv6 in any RFC 4291 text form, with a dotted
/// IPv4 tail following the IPv4 rule. A zone ID is `address_zone_id`,
/// square brackets `address_bracketed`, another IPv4 spelling C would read
/// `address_ipv4_nonstandard`, anything else `address_invalid`. This reads
/// the grammar only; [`carrying_refusal`] applies the carrying ranges.
pub fn parse_address(text: &str) -> Result<Address, Refusal> {
    if text.is_empty() {
        return Err(refuse(codes::ADDRESS_INVALID, "the address is empty"));
    }
    if text.contains('[') || text.contains(']') {
        return Err(refuse(
            codes::ADDRESS_BRACKETED,
            "write the address without square brackets",
        ));
    }
    if text.contains('%') {
        return Err(refuse(
            codes::ADDRESS_ZONE_ID,
            "an address with a zone ID (%...) is local to one link; write the address alone",
        ));
    }
    if text.contains(':') {
        return parse_ipv6(text).map(Address::V6).map_err(|e| {
            if e.code != codes::ADDRESS_INVALID {
                return e;
            }
            match text.split_once(':') {
                Some((host, port))
                    if !port.contains(':')
                        && !port.is_empty()
                        && port.bytes().all(|b| b.is_ascii_digit())
                        && strict_ipv4(host).is_some() =>
                {
                    refuse(
                        codes::ADDRESS_INVALID,
                        "a port is glued on; give the address alone and the port in its own member",
                    )
                }
                _ => e,
            }
        });
    }
    parse_ipv4(text).map(Address::V4)
}

/// Read an address the validator's way: [`parse_address`] and
/// [`carrying_refusal`], then `not_canonical` when an accepted address is not
/// written in its canonical text.
pub fn validate_address_text(text: &str, nat64: &[Prefix]) -> Result<Address, Refusal> {
    let a = check_address(text, nat64)?;
    require_canonical_address(text, a)?;
    Ok(a)
}

/// `not_canonical` when `text` is not `a`'s canonical text.
pub fn require_canonical_address(text: &str, a: Address) -> Result<(), Refusal> {
    let canonical = a.canonical_text();
    if canonical != text {
        return Err(refuse(
            codes::NOT_CANONICAL,
            format!("write the address as {canonical}"),
        ));
    }
    Ok(())
}

/// Read an address for a target or an entry: the grammar, then the
/// carrying ranges (3.3.3), with the grant's listed NAT64 prefixes.
pub fn check_address(text: &str, nat64: &[Prefix]) -> Result<Address, Refusal> {
    let a = parse_address(text)?;
    match carrying_refusal(a, nat64) {
        Some(e) => Err(e),
        None => Ok(a),
    }
}

/// Read one address of a `resolutions` name (3.8, round 6 V8): the
/// grammar, the canonical text, and no carrying range. An address in the
/// built-in carrying table, in one of the chain's listed NAT64 prefixes
/// (`nat64`), or with an ISATAP identifier is refused, never accepted and
/// ignored: the gateway writes such an address as the IPv4 address it
/// carries (A16-2). Every failure is `resolutions_invalid`, and the detail
/// gives the reason. Router anycast addresses are kept (V7).
pub fn check_resolution_address(text: &str, nat64: &[Prefix]) -> Result<Address, Refusal> {
    validate_address_text(text, nat64).map_err(|e| {
        refuse(
            codes::RESOLUTIONS_INVALID,
            format!("resolutions address {text:?}: {} ({})", e.detail, e.code),
        )
    })
}

// =============================================================================
// Router anycast addresses (3.3.3, 3.8 step 1, round 6 V7, round 16 F16-2)
// =============================================================================

/// The first interface identifier of RFC 2526's reserved subnet anycast
/// range: `fdff:ffff:ffff:ff80`, the anycast ID 0.
const RFC2526_FIRST: u64 = 0xfdff_ffff_ffff_ff80;
/// The last: `fdff:ffff:ffff:ffff`, the anycast ID 127.
const RFC2526_LAST: u64 = 0xfdff_ffff_ffff_ffff;

/// An IPv6 address that every router of a subnet answers at, so a target
/// there reaches routers the grant may deny by their own addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservedAnycast {
    /// The Subnet-Router anycast address: the interface identifier (the
    /// last 64 bits) is all zeros (RFC 4291 section 2.6.1).
    SubnetRouter,
    /// A reserved subnet anycast address (RFC 2526): the interface
    /// identifier lies in `fdff:ffff:ffff:ff80` to `fdff:ffff:ffff:ffff`,
    /// and `id` is its anycast ID, 0 to 127.
    Reserved {
        /// The anycast ID, the identifier's low 7 bits.
        id: u8,
    },
}

/// The reserved anycast form of an address, if it has one (round 6 V7).
/// Only IPv6 addresses have one. The core reads the last 64 bits as the
/// interface identifier: it cannot see a subnet's real length, so the
/// all-zero address of a subnet longer than /64 is not found (a known
/// limit; the docs tell the client to deny that address with the router).
pub fn reserved_anycast(a: Address) -> Option<ReservedAnycast> {
    let Address::V6(v) = a else {
        return None;
    };
    let iid = v as u64;
    if iid == 0 {
        return Some(ReservedAnycast::SubnetRouter);
    }
    if (RFC2526_FIRST..=RFC2526_LAST).contains(&iid) {
        return Some(ReservedAnycast::Reserved {
            id: (iid & 0x7f) as u8,
        });
    }
    None
}

/// A target parse rule of a decision (3.8 step 1, round 6 V7, round 7 W1,
/// round 16 F16-2): an IPv6 address of a reserved anycast form
/// ([`reserved_anycast`]) is never a target, whatever the grant allows, so
/// it is denied with `address_reserved_anycast`. No allow block lifts the denial, a `/128`
/// that names the address included. The returned refusal's code is the
/// decision reason, and its detail says to test the device at another of
/// its addresses. Addresses in `resolutions` are never checked here: they
/// keep such addresses.
pub fn check_reserved_anycast(a: Address) -> Result<(), Refusal> {
    let Some(kind) = reserved_anycast(a) else {
        return Ok(());
    };
    let what = match kind {
        ReservedAnycast::SubnetRouter => format!(
            "{a} is the Subnet-Router anycast address of its /64 (RFC 4291 section 2.6.1), where \
             every router of that subnet answers"
        ),
        ReservedAnycast::Reserved { id } => format!(
            "{a} is a reserved subnet anycast address (RFC 2526, anycast ID {id}), which routers \
             and other shared services of its subnet answer"
        ),
    };
    Err(refuse(
        codes::REASON_ADDRESS_RESERVED_ANYCAST,
        format!(
            "{what}; it is never a target, whatever the grant allows, so test the device at \
             another of its addresses"
        ),
    ))
}

// =============================================================================
// Prefixes (3.3.4)
// =============================================================================

/// A CIDR block: an address with no host bits set, and a length. The
/// derived order is IPv4 first, then the address, then the length (Z1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    address: Address,
    len: u8,
}

/// Every bit of a `bits`-wide address.
fn all_ones(bits: u8) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

/// The network bits of a `bits`-wide address with prefix length `len`.
fn mask(bits: u8, len: u8) -> u128 {
    let all = all_ones(bits);
    all & !all.checked_shr(u32::from(len)).unwrap_or(0)
}

impl Prefix {
    /// The block, or None when `len` is too long for the family or a host
    /// bit is set.
    pub fn new(address: Address, len: u8) -> Option<Prefix> {
        if len > address.bits() || address.value() & !mask(address.bits(), len) != 0 {
            return None;
        }
        Some(Prefix { address, len })
    }

    /// The `/32` or `/128` holding one address.
    pub fn host(address: Address) -> Prefix {
        Prefix {
            address,
            len: address.bits(),
        }
    }

    fn from_table(t: (u8, u128, u8)) -> Prefix {
        let (family, value, len) = t;
        let address = if family == 4 {
            Address::V4(value as u32)
        } else {
            Address::V6(value)
        };
        Prefix::new(address, len).expect("generated tables hold canonical prefixes")
    }

    /// The network address.
    pub fn address(self) -> Address {
        self.address
    }

    /// The prefix length.
    pub fn length(self) -> u8 {
        self.len
    }

    /// True for IPv4.
    pub fn is_ipv4(self) -> bool {
        self.address.is_ipv4()
    }

    /// The first address's value.
    pub fn first(self) -> u128 {
        self.address.value()
    }

    /// The last address's value. Every address of a block counts, the first
    /// and the last too.
    pub fn last(self) -> u128 {
        let bits = self.address.bits();
        self.first() | (all_ones(bits) & !mask(bits, self.len))
    }

    /// True when the block holds `a`.
    pub fn contains_address(self, a: Address) -> bool {
        a.is_ipv4() == self.is_ipv4() && a.value() & mask(a.bits(), self.len) == self.first()
    }

    /// True when the block holds every address of `other`.
    pub fn contains(self, other: Prefix) -> bool {
        other.is_ipv4() == self.is_ipv4()
            && other.len >= self.len
            && other.first() & mask(other.address.bits(), self.len) == self.first()
    }

    /// True when the blocks share an address. For CIDR blocks that means
    /// one holds the other.
    pub fn overlaps(self, other: Prefix) -> bool {
        self.contains(other) || other.contains(self)
    }

    /// `address/length`, with the canonical address text.
    pub fn canonical_text(self) -> String {
        format!("{}/{}", self.address.canonical_text(), self.len)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_text())
    }
}

/// Read `address/length` (3.3.4): the address by [`parse_address`]; the
/// length in decimal with no leading zero, 0 to 32 or 0 to 128; and no host
/// bits set, which is refused rather than masked because the author may have
/// meant one address.
pub fn parse_prefix(text: &str) -> Result<Prefix, Refusal> {
    let Some((addr_text, len_text)) = text.split_once('/') else {
        return Err(refuse(
            codes::PREFIX_INVALID,
            "a prefix is written address/length, as 203.0.113.0/24",
        ));
    };
    if len_text.contains('/') {
        return Err(refuse(
            codes::PREFIX_INVALID,
            "a prefix has one /, as in 203.0.113.0/24",
        ));
    }
    let address = parse_address(addr_text)?;
    let b = len_text.as_bytes();
    let len: Option<u8> = if b.is_empty()
        || b.len() > 3
        || !b.iter().all(u8::is_ascii_digit)
        || (b.len() > 1 && b[0] == b'0')
    {
        None
    } else {
        len_text
            .parse::<u16>()
            .ok()
            .and_then(|v| u8::try_from(v).ok())
    };
    let len = match len {
        Some(l) if l <= address.bits() => l,
        _ => {
            return Err(refuse(
                codes::PREFIX_LENGTH_INVALID,
                format!(
                    "the length must be a decimal number from 0 to {}, with no leading zero",
                    address.bits()
                ),
            ))
        }
    };
    Prefix::new(address, len).ok_or_else(|| {
        let network = address.with_value(address.value() & mask(address.bits(), len));
        refuse(
            codes::PREFIX_HOST_BITS_SET,
            format!(
                "{text} has host bits set: write {}/{len} for the block, or /{} for the one \
                 address",
                network.canonical_text(),
                address.bits()
            ),
        )
    })
}

/// `not_canonical` when `text` is not `p`'s canonical text.
pub fn require_canonical_prefix(text: &str, p: Prefix) -> Result<(), Refusal> {
    let canonical = p.canonical_text();
    if canonical != text {
        return Err(refuse(
            codes::NOT_CANONICAL,
            format!("write the prefix as {canonical}"),
        ));
    }
    Ok(())
}

/// Read builder shorthand (3.3.2) of the prefix and address families: a
/// string with a `/` is a prefix; any other string is an address, made `/32`
/// or `/128`. A failing string gets its own family's code. A host written
/// with a scheme or a port (`https://edi.partnerco.example`,
/// `edi.partnerco.example:443`) keeps that code, with a detail that says to
/// write the host name alone (round 14 F14-19).
pub fn shorthand_prefix(text: &str) -> Result<Prefix, Refusal> {
    let read = if text.contains('/') {
        parse_prefix(text)
    } else {
        parse_address(text).map(Prefix::host)
    };
    read.map_err(|mut e| {
        if let Some(detail) = super::names::host_with_scheme_or_port_detail(text) {
            e.detail = detail;
        }
        e
    })
}

// =============================================================================
// Ranges that carry an IPv4 address (3.3.3, Z2, Z4)
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Embedding {
    Low32,
    Rfc6052,
    SixToFour,
    Teredo,
}

/// One range of the carrying table, or a NAT64 prefix a grant lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarryingRange {
    /// The range's name in the table (`ipv4_mapped`, `teredo`, ...), or
    /// `listed_nat64` for a prefix the grant lists, or `isatap`.
    pub name: &'static str,
    /// The range.
    pub prefix: Prefix,
    /// The refusal code for an address or prefix in it.
    pub code: &'static str,
    embedding: Embedding,
}

/// The built-in carrying table of 3.3.3, in the record's order. The
/// IPv4-compatible range `::/96` leaves out `::` and `::1`.
pub fn carrying_table() -> Vec<CarryingRange> {
    tables::CARRYING
        .iter()
        .map(|(name, p, code, embedding)| CarryingRange {
            name,
            prefix: Prefix::from_table(*p),
            code: if *code == codes::ADDRESS_IPV4_MAPPED {
                codes::ADDRESS_IPV4_MAPPED
            } else {
                codes::ADDRESS_EMBEDS_IPV4
            },
            embedding: match *embedding {
                "low32" => Embedding::Low32,
                "rfc6052" => Embedding::Rfc6052,
                "6to4" => Embedding::SixToFour,
                _ => Embedding::Teredo,
            },
        })
        .collect()
}

/// The name of a translator prefix the grant lists, among the carrying
/// ranges.
const LISTED_NAT64: &str = "listed_nat64";

fn listed_ranges(nat64: &[Prefix]) -> impl Iterator<Item = CarryingRange> + '_ {
    nat64.iter().map(|p| CarryingRange {
        name: LISTED_NAT64,
        prefix: *p,
        code: codes::ADDRESS_EMBEDS_IPV4,
        embedding: Embedding::Rfc6052,
    })
}

const COMPATIBLE: &str = "ipv4_compatible";

/// The four ISATAP interface-identifier values (RFC 5214), bits 64 to 95.
const ISATAP_IDS: [u32; 4] = [0x0000_5efe, 0x0100_5efe, 0x0200_5efe, 0x0300_5efe];

fn isatap_id(v: u128) -> u32 {
    (v >> 32) as u32
}

/// True when an IPv6 address has an ISATAP interface identifier.
pub fn is_isatap(a: Address) -> bool {
    matches!(a, Address::V6(v) if ISATAP_IDS.contains(&isatap_id(v)))
}

fn range_holds(r: &CarryingRange, a: Address) -> bool {
    r.prefix.contains_address(a) && !(r.name == COMPATIBLE && a.value() < 2)
}

/// The IPv4 address an IPv6 address carries in a range, for the detail.
fn embedded_ipv4(r: &CarryingRange, v: u128) -> String {
    let b = v.to_be_bytes();
    let four = |i: [usize; 4]| dotted(u32::from_be_bytes([b[i[0]], b[i[1]], b[i[2]], b[i[3]]]));
    match r.embedding {
        Embedding::Low32 => four([12, 13, 14, 15]),
        // RFC 6052 section 2.2; byte 8 is the reserved u octet.
        Embedding::Rfc6052 => match r.prefix.length() {
            32 => four([4, 5, 6, 7]),
            40 => four([5, 6, 7, 9]),
            48 => four([6, 7, 9, 10]),
            56 => four([7, 9, 10, 11]),
            64 => four([9, 10, 11, 12]),
            _ => four([12, 13, 14, 15]),
        },
        Embedding::SixToFour => four([2, 3, 4, 5]),
        Embedding::Teredo => format!(
            "{} (server {})",
            dotted(!u32::from_be_bytes([b[12], b[13], b[14], b[15]])),
            four([4, 5, 6, 7])
        ),
    }
}

/// The refusal for an address that carries an IPv4 address (3.3.3): in a
/// range of the built-in table (`address_ipv4_mapped` for the first,
/// `address_embeds_ipv4` for the others), in a NAT64 prefix the grant
/// lists, or with an ISATAP interface identifier. None for any other
/// address. The detail says to write the IPv4 form.
pub fn carrying_refusal(a: Address, nat64: &[Prefix]) -> Option<Refusal> {
    let Address::V6(v) = a else {
        return None;
    };
    let mut ranges = carrying_table();
    ranges.extend(listed_ranges(nat64));
    for r in &ranges {
        if range_holds(r, a) {
            return Some(refuse(
                r.code,
                format!(
                    "this IPv6 address lies in {} ({}) and carries the IPv4 address {}; write \
                     the IPv4 form",
                    r.prefix,
                    r.name,
                    embedded_ipv4(r, v)
                ),
            ));
        }
    }
    if is_isatap(a) {
        return Some(refuse(
            codes::ADDRESS_EMBEDS_IPV4,
            format!(
                "this IPv6 address has an ISATAP interface identifier and carries the IPv4 \
                 address {}; write the IPv4 form",
                dotted(v as u32)
            ),
        ));
    }
    None
}

/// The rules a prefix's role brings (3.3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixRole {
    /// An allow `ipRange` block.
    Allow,
    /// A deny entry's `ipRange`.
    Deny,
    /// The `ipRange` of a criticality entry below the default level. It
    /// widens what runs, so it follows the allow rule.
    CriticalityBelowDefault,
    /// The `ipRange` of a criticality entry at or above the default level,
    /// one that raises. It follows the deny rule (round 6 V18).
    CriticalityAtOrAboveDefault,
    /// A block of an entry's `addresses` (deny-prefix rules, Z3: checked on
    /// the aggregated blocks).
    EntryAddresses,
    /// A prefix of `targets.nat64Prefixes` (Z2), checked against the
    /// built-in table only.
    Nat64,
}

impl PrefixRole {
    /// The roles that widen what runs, and so follow the allow rule: an
    /// allow block and a lowering criticality prefix.
    fn follows_allow_rule(self) -> bool {
        matches!(
            self,
            PrefixRole::Allow | PrefixRole::CriticalityBelowDefault
        )
    }

    fn keeps_strict_supersets(self) -> bool {
        matches!(
            self,
            PrefixRole::Deny | PrefixRole::CriticalityAtOrAboveDefault | PrefixRole::EntryAddresses
        )
    }
}

/// Overlap of a prefix with a carrying range, honouring the IPv4-compatible
/// range's two left-out addresses: (overlaps, the range lies strictly inside
/// the prefix).
fn carrying_overlap(p: Prefix, r: &CarryingRange) -> (bool, bool) {
    if !p.overlaps(r.prefix) {
        return (false, false);
    }
    if r.name == COMPATIBLE {
        // ::/96 less :: and ::1, which make up ::/127.
        let low = Prefix::new(Address::V6(0), 127).expect("::/127");
        if low.contains(p) {
            return (false, false);
        }
        return (true, p.contains(r.prefix));
    }
    (true, p.contains(r.prefix) && p != r.prefix)
}

/// The name of an ISATAP block among the carrying ranges.
const ISATAP: &str = "isatap";

/// The ISATAP blocks a prefix longer than /64 is checked against (Z4): for
/// each of the four identifier values, the /96 in the prefix's /64 whose
/// interface-identifier bits 64 to 95 hold it.
fn isatap_ranges(p: Prefix) -> Vec<CarryingRange> {
    let Address::V6(v) = p.address() else {
        return Vec::new();
    };
    if p.length() <= 64 {
        return Vec::new();
    }
    let net64 = v & !((1u128 << 64) - 1);
    ISATAP_IDS
        .iter()
        .map(|id| CarryingRange {
            name: ISATAP,
            prefix: Prefix::new(Address::V6(net64 | (u128::from(*id) << 32)), 96)
                .expect("an ISATAP /96 has no host bits"),
            code: codes::ADDRESS_EMBEDS_IPV4,
            embedding: Embedding::Low32,
        })
        .collect()
}

/// The carrying-range rule for a prefix in a role (3.3.3, Z2, Z4): a prefix
/// that overlaps a range of the built-in table, a listed NAT64 prefix (not
/// for the NAT64 list itself), or, when longer than /64, an ISATAP block, is
/// refused with the range's code. One exception, for a deny prefix, a block
/// of an entry's `addresses` and a raising criticality prefix (round 6
/// V18): such a prefix is kept when every carrying range it overlaps lies
/// strictly inside it, because it denies those spellings directly. A prefix
/// that strictly contains one range but lies inside another (a nested
/// range) is refused. Prefixes of /64 or shorter always hold ISATAP
/// addresses and are kept. For a set of allow blocks, use
/// [`check_allow_blocks`], which runs the ISATAP test on their union, and
/// for a grant's lowering blocks [`check_lowering_blocks`] (round 12
/// F12-11).
///
/// Round 10 R10-3: the exception covers the built-in table and the ISATAP
/// blocks only, never a translator prefix the grant lists. Every address
/// under a listed prefix reaches a check as the IPv4 address behind it, or
/// is refused, so an IPv6 block that holds part of one is dead there. A
/// deny or raising prefix, an entry's `addresses` block or a mark block that
/// overlaps a listed prefix in any way is refused, and the detail says to
/// carve the translator prefix out and deny or raise the IPv4 addresses
/// behind it. A builder carves an allow block, and since round 12 F12-11 a
/// criticality block below the default, itself
/// ([`carve_translator_prefixes`]).
pub fn check_prefix_carrying(p: Prefix, role: PrefixRole, nat64: &[Prefix]) -> Result<(), Refusal> {
    carrying_check(p, role, nat64, p)
}

/// [`check_prefix_carrying`], with the ISATAP blocks taken from
/// `isatap_of`: the prefix itself, or for an allow block the union block
/// that holds it (round 6 V18).
fn carrying_check(
    p: Prefix,
    role: PrefixRole,
    nat64: &[Prefix],
    isatap_of: Prefix,
) -> Result<(), Refusal> {
    if p.is_ipv4() {
        return Ok(());
    }
    let mut ranges = carrying_table();
    if role != PrefixRole::Nat64 {
        ranges.extend(listed_ranges(nat64));
    }
    ranges.extend(isatap_ranges(isatap_of));
    for r in &ranges {
        let (overlaps, strictly_inside) = carrying_overlap(p, r);
        if !overlaps || (role.keeps_strict_supersets() && strictly_inside && r.name != LISTED_NAT64)
        {
            continue;
        }
        let detail = if r.name == LISTED_NAT64 {
            listed_overlap_detail(p, r.prefix, role, strictly_inside)
        } else if r.name == ISATAP && strictly_inside && role.follows_allow_rule() {
            isatap_detail(p, r.prefix)
        } else {
            format!(
                "{p} overlaps {} ({}), whose addresses carry IPv4 addresses; write the IPv4 \
                 addresses or prefixes instead",
                r.prefix, r.name
            )
        };
        return Err(refuse(r.code, detail));
    }
    Ok(())
}

/// The detail for an allow block or a lowering prefix longer than /64 that
/// holds an ISATAP block (round 12 F12-11, conformance L2): it names the
/// `/96` and the way out, the blocks around it or the `/64` that holds it.
fn isatap_detail(p: Prefix, isatap: Prefix) -> String {
    let net64 = match isatap.address() {
        Address::V6(v) => Prefix::new(Address::V6(v & !((1u128 << 64) - 1)), 64)
            .expect("a /64 with its host bits cleared"),
        Address::V4(_) => isatap,
    };
    format!(
        "{p} holds the ISATAP block {isatap}, whose addresses carry IPv4 addresses and are \
         refused wherever they appear; write the blocks around it, or the /64 that holds it \
         ({net64}), instead"
    )
}

/// The detail for a prefix that overlaps a translator prefix the grant
/// lists (round 10 R10-3). Round 12 F12-11 (conformance L1): a lowering
/// prefix gets its own text, because lowering never reaches those
/// addresses.
fn listed_overlap_detail(p: Prefix, listed: Prefix, role: PrefixRole, holds: bool) -> String {
    let what = format!(
        "{p} overlaps the translator prefix {listed} that the grant lists in nat64Prefixes, and \
         every address under it reaches a check only as the IPv4 address behind it"
    );
    match (role, holds) {
        (PrefixRole::Allow, true) => format!(
            "{what}; a builder carves the translator prefix out of an allow block, so write the \
             blocks around it, and the IPv4 addresses behind it instead"
        ),
        (PrefixRole::CriticalityBelowDefault, true) => format!(
            "{what}; lowering cannot reach these addresses, and a builder carves the translator \
             prefix out of a criticality entry below the default, so write the blocks around \
             the listed prefix, and lower the IPv4 addresses behind it instead"
        ),
        (PrefixRole::CriticalityBelowDefault, false) => format!(
            "{what}; lowering cannot reach these addresses; lower the IPv4 addresses or \
             prefixes behind it instead"
        ),
        (PrefixRole::Allow, false) => {
            format!("{what}; write the IPv4 addresses or prefixes instead")
        }
        _ => format!(
            "{what}; carve the translator prefix out of this block, and deny or raise the IPv4 \
             addresses behind it"
        ),
    }
}

// =============================================================================
// Special ranges (3.3.5)
// =============================================================================

/// A special-range class of 3.3.5. The order is the token's byte order, the
/// canonical order of `targets.acknowledgedRanges`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RangeClass(u8);

impl PartialOrd for RangeClass {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RangeClass {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl RangeClass {
    /// Every class, in the record's table order.
    pub fn all() -> impl Iterator<Item = RangeClass> {
        (0..tables::SPECIAL.len()).map(|i| RangeClass(i as u8))
    }

    /// Read a class token; anything else is `range_class_unknown`. Round 21
    /// (F21-2) made loopback a forbidden range, so `loopback` is no longer a
    /// class, and its detail says that loopback is never allowed.
    pub fn parse(token: &str) -> Result<RangeClass, Refusal> {
        RangeClass::all()
            .find(|c| c.as_str() == token)
            .ok_or_else(|| {
                let detail = if token == "loopback" {
                    String::from(
                        "\"loopback\" is not a special-range class: loopback (127.0.0.0/8 \
                         and ::1/128) is never allowed, because it names the sender's own host",
                    )
                } else {
                    format!("{token:?} is not a special-range class")
                };
                refuse(codes::RANGE_CLASS_UNKNOWN, detail)
            })
    }

    /// The class's token.
    pub fn as_str(self) -> &'static str {
        tables::SPECIAL[self.0 as usize].0
    }

    /// The class's ranges.
    pub fn ranges(self) -> Vec<Prefix> {
        tables::SPECIAL[self.0 as usize]
            .1
            .iter()
            .map(|t| Prefix::from_table(*t))
            .collect()
    }
}

/// Every special class an address lies in, in the record's order. Classes
/// may nest (`benchmarking`'s `2001:2::/48` lies inside `ietf_protocol`'s
/// `2001::/23`), so an address can lie in more than one.
pub fn special_classes_of(a: Address) -> Vec<RangeClass> {
    RangeClass::all()
        .filter(|c| c.ranges().iter().any(|r| r.contains_address(a)))
        .collect()
}

/// The classes an allow block acknowledges by lying wholly inside one of
/// their blocks (round 8 X7): the private ranges of RFC 1918, RFC 6598 and
/// RFC 4193.
pub const SELF_ACKNOWLEDGING_CLASSES: [&str; 3] = ["private_use", "shared_address", "unique_local"];

/// The class an allow block acknowledges itself (round 8 X7): one of
/// [`SELF_ACKNOWLEDGING_CLASSES`] when the block lies wholly inside one of
/// that class's blocks. A block that only partly overlaps a class, and
/// every other class, still needs the client's acknowledgement.
pub fn self_acknowledged_class(block: Prefix) -> Option<RangeClass> {
    RangeClass::all()
        .filter(|c| SELF_ACKNOWLEDGING_CLASSES.contains(&c.as_str()))
        .find(|c| c.ranges().iter().any(|r| r.contains(block)))
}

/// Every special class a prefix overlaps, in the record's order.
pub fn special_classes_overlapping(p: Prefix) -> Vec<RangeClass> {
    RangeClass::all()
        .filter(|c| c.ranges().iter().any(|r| r.overlaps(p)))
        .collect()
}

/// The ranges that are forbidden always: 0.0.0.0/8, 127.0.0.0/8
/// (loopback), 224.0.0.0/4, 240.0.0.0/4, ::/128, ::1/128 (loopback) and
/// ff00::/8.
pub fn forbidden_ranges() -> Vec<Prefix> {
    tables::FORBIDDEN
        .iter()
        .map(|t| Prefix::from_table(*t))
        .collect()
}

/// True when an address lies in a forbidden range.
pub fn is_forbidden(a: Address) -> bool {
    forbidden_ranges().iter().any(|r| r.contains_address(a))
}

/// The documentation ranges, which need no acknowledgement.
pub fn documentation_ranges() -> Vec<Prefix> {
    tables::DOCUMENTATION
        .iter()
        .map(|t| Prefix::from_table(*t))
        .collect()
}

/// SHA-256 of the special-range table's JSON form (`versions.json`).
pub const SPECIAL_RANGES_SHA256: &str = tables::SPECIAL_RANGES_SHA256;
/// The profile the tables belong to.
pub const TABLES_PROFILE: &str = tables::PROFILE;

/// The acknowledged classes that no allow block overlaps. The builder drops
/// them (`dropped_redundant`) and the validator refuses them
/// (`not_canonical`), always (round 5, Y11).
pub fn unused_acknowledgements(
    acknowledged: &[RangeClass],
    allow_blocks: &[Prefix],
) -> Vec<RangeClass> {
    acknowledged
        .iter()
        .copied()
        .filter(|c| {
            let ranges = c.ranges();
            !allow_blocks
                .iter()
                .any(|b| ranges.iter().any(|r| r.overlaps(*b)))
        })
        .collect()
}

// =============================================================================
// Cloud metadata endpoints (3.3.6)
// =============================================================================

/// The cloud metadata table's version. A grant recording a higher version
/// is refused by this core (`cloud_metadata_outdated`, at validation).
pub const CLOUD_METADATA_VERSION: u32 = tables::CLOUD_METADATA_VERSION;
/// SHA-256 of the cloud metadata table's JSON form (`versions.json`).
pub const CLOUD_METADATA_SHA256: &str = tables::CLOUD_METADATA_SHA256;

/// Whether a metadata entry is an address or a host name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataKind {
    /// An address.
    Address,
    /// A host name, with its pinned addresses.
    Name,
}

/// One entry of the cloud metadata table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataEntry {
    /// Address or name.
    pub kind: MetadataKind,
    /// The canonical address text, or the lower-case name.
    pub value: &'static str,
    /// For a name, the addresses the table pins for it.
    pub addresses: &'static [&'static str],
    /// The public source.
    pub source: &'static str,
}

/// Check the metadata table version a grant records (3.11): 0 is
/// `data_version_invalid` (versions count from 1); a version above this
/// core's table is `cloud_metadata_outdated`, because this core could miss
/// an endpoint. A lower or equal version passes, and this core's own
/// entries apply.
pub fn check_cloud_metadata_version(recorded: u64) -> Result<(), Refusal> {
    if recorded == 0 {
        return Err(refuse(
            codes::DATA_VERSION_INVALID,
            "cloudMetadata is the table's version, an integer from 1",
        ));
    }
    if recorded > u64::from(CLOUD_METADATA_VERSION) {
        return Err(refuse(
            codes::CLOUD_METADATA_OUTDATED,
            format!(
                "the grant was built with cloud metadata table {recorded}, newer than this core's \
                 {CLOUD_METADATA_VERSION}; update the core"
            ),
        ));
    }
    Ok(())
}

/// Every entry of the cloud metadata table.
pub fn cloud_metadata() -> impl Iterator<Item = MetadataEntry> {
    tables::CLOUD_METADATA
        .iter()
        .map(|(kind, value, addresses, source)| MetadataEntry {
            kind: if *kind == "name" {
                MetadataKind::Name
            } else {
                MetadataKind::Address
            },
            value,
            addresses,
            source,
        })
}

/// Every metadata address: the address entries and the addresses pinned for
/// names.
pub fn metadata_addresses() -> Vec<Address> {
    let mut out = Vec::new();
    for e in cloud_metadata() {
        let texts: &[&str] = match e.kind {
            MetadataKind::Address => core::slice::from_ref(&e.value),
            MetadataKind::Name => e.addresses,
        };
        for t in texts {
            if let Ok(a) = parse_address(t) {
                out.push(a);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The entry for an address: an address entry, or a name whose pinned
/// addresses hold it.
pub fn metadata_for_address(a: Address) -> Option<MetadataEntry> {
    cloud_metadata().find(|e| {
        let texts: &[&str] = match e.kind {
            MetadataKind::Address => core::slice::from_ref(&e.value),
            MetadataKind::Name => e.addresses,
        };
        texts.iter().any(|t| parse_address(t) == Ok(a))
    })
}

/// The entry for a host name, compared without ASCII case.
pub fn metadata_for_name(name: &str) -> Option<MetadataEntry> {
    cloud_metadata().find(|e| e.kind == MetadataKind::Name && e.value.eq_ignore_ascii_case(name))
}

// =============================================================================
// Allow blocks (3.3.4)
// =============================================================================

/// What the report notes about an allow block that passed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowBlockNotes {
    /// The block holds a metadata address without being one
    /// (`metadata_in_selector`).
    pub metadata_in_selector: bool,
    /// The acknowledged classes the block overlaps
    /// (`special_range_acknowledged`), in the record's order.
    pub acknowledged: Vec<RangeClass>,
}

/// The checks of 3.3.4 for one allow block, in order, the first failure
/// naming the code: forbidden ranges (`address_range_forbidden`), carrying
/// ranges (3.3.3), a block that is exactly a metadata address
/// (`metadata_endpoint_in_scope`), then special classes not acknowledged
/// (`special_range_unacknowledged`). The block stands alone here, so it is
/// its own union for the ISATAP test; for a grant's allow blocks use
/// [`check_allow_blocks`].
pub fn check_allow_block(
    block: Prefix,
    acknowledged: &[RangeClass],
    nat64: &[Prefix],
) -> Result<AllowBlockNotes, Refusal> {
    allow_block_checks(block, block, acknowledged, nat64)
}

/// The checks of 3.3.4 for every allow block of a grant: the aggregated
/// blocks, split by services (Z3), in their canonical order. Each block gets
/// [`check_allow_block`]'s checks in that order, except that the ISATAP test
/// (a block longer than /64 that holds an ISATAP identifier) runs on the
/// union of all the blocks, ignoring services (round 6 V18). So a split by
/// services never creates a refusal: `2001:db8:1:2::/64` stays allowed when
/// its two halves carry different ports. A refusal's path is the failing
/// block's index (`/i`). Returns each block's notes, in order.
///
/// Round 10 R10-3: the union holds the listed translator prefixes too, so a
/// carve ([`carve_translator_prefixes`]) never creates an ISATAP refusal,
/// the same way a split by services never does. The 48 blocks of
/// `2001:db8:a::/48` around a listed `2001:db8:a:64::/96` pass, and their
/// union is the `/48` again. An address with an ISATAP identifier is still
/// refused as a target and in `resolutions`.
pub fn check_allow_blocks(
    blocks: &[Prefix],
    acknowledged: &[RangeClass],
    nat64: &[Prefix],
) -> Result<Vec<AllowBlockNotes>, Refusal> {
    let holders = union_holders(blocks, nat64);
    let mut out = Vec::with_capacity(blocks.len());
    for (i, (b, holder)) in blocks.iter().zip(holders).enumerate() {
        out.push(
            allow_block_checks(*b, holder, acknowledged, nat64)
                .map_err(|e| e.at(&format!("/{i}")))?,
        );
    }
    Ok(out)
}

/// For each block, the block of the union of `blocks` and the listed
/// translator prefixes that holds it: the block the ISATAP test reads.
fn union_holders(blocks: &[Prefix], nat64: &[Prefix]) -> Vec<Prefix> {
    let mut with_listed: Vec<Prefix> = blocks.to_vec();
    with_listed.extend(nat64.iter().copied());
    let union = aggregate(&with_listed);
    blocks
        .iter()
        .map(|b| {
            // The union is sorted and disjoint, so the block that holds b is
            // the last one starting at or before b.
            let k = union.partition_point(|u| u.address() <= b.address());
            k.checked_sub(1)
                .map(|k| union[k])
                .filter(|u| u.contains(*b))
                .expect("the union holds every block")
        })
        .collect()
}

/// The carrying-range rule for the `ipRange` blocks of a grant's
/// criticality entries below the default (3.3.3, 3.3.4, round 12 F12-11):
/// [`check_prefix_carrying`] in the role
/// [`PrefixRole::CriticalityBelowDefault`], except that the ISATAP test
/// runs on the union of these blocks and the listed translator prefixes, as
/// it does for allow blocks. So the pieces a builder carves around a listed
/// prefix pass: the three pieces of `2001:db8:5a::/48` around
/// `2001:db8:5a:64::/96` that hold an ISATAP block are kept, because their
/// union is the `/48` again. A refusal's path is the failing block's index
/// (`/i`).
pub fn check_lowering_blocks(blocks: &[Prefix], nat64: &[Prefix]) -> Result<(), Refusal> {
    let holders = union_holders(blocks, nat64);
    for (i, (b, holder)) in blocks.iter().zip(holders).enumerate() {
        carrying_check(*b, PrefixRole::CriticalityBelowDefault, nat64, holder)
            .map_err(|e| e.at(&format!("/{i}")))?;
    }
    Ok(())
}

fn allow_block_checks(
    block: Prefix,
    union_block: Prefix,
    acknowledged: &[RangeClass],
    nat64: &[Prefix],
) -> Result<AllowBlockNotes, Refusal> {
    if let Some(r) = forbidden_ranges().into_iter().find(|r| r.overlaps(block)) {
        return Err(refuse(
            codes::ADDRESS_RANGE_FORBIDDEN,
            format!("{block} overlaps {r}, which is never allowed"),
        ));
    }
    carrying_check(block, PrefixRole::Allow, nat64, union_block)?;
    let metadata = metadata_addresses();
    if block.length() == block.address().bits() && metadata.contains(&block.address()) {
        return Err(refuse(
            codes::METADATA_ENDPOINT_IN_SCOPE,
            format!(
                "{} is a cloud metadata endpoint, which is never tested",
                block.address()
            ),
        ));
    }
    let mut notes = AllowBlockNotes {
        metadata_in_selector: metadata.iter().any(|a| block.contains_address(*a)),
        acknowledged: Vec::new(),
    };
    for class in special_classes_overlapping(block) {
        if !acknowledged.contains(&class) {
            return Err(refuse(
                codes::SPECIAL_RANGE_UNACKNOWLEDGED,
                format!(
                    "{block} overlaps the {} range; add {} to targets.acknowledgedRanges if you \
                     mean to allow it",
                    class.as_str(),
                    class.as_str()
                ),
            ));
        }
        notes.acknowledged.push(class);
    }
    Ok(notes)
}

// =============================================================================
// NAT64 prefixes (3.3.3, Z2)
// =============================================================================

/// The lengths RFC 6052 allows for a NAT64 prefix.
pub const NAT64_LENGTHS: [u8; 6] = [32, 40, 48, 56, 64, 96];

/// What `"none"` states in `targets.nat64Prefixes` (round 10 R10-3), for
/// the `missing_nat64_prefixes` details.
pub const NONE_MEANS: &str = "\"none\" means no translator prefix beyond the well-known ones in \
                              the built-in table (64:ff9b::/96 and 64:ff9b:1::/48); listing \
                              those is fine, and a builder drops them";
/// The most prefixes `targets.nat64Prefixes` holds, after canonicalization.
pub const MAX_NAT64_PREFIXES: usize = 64;

/// `targets.nat64Prefixes` (a list) as a builder writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nat64Prefixes {
    /// The canonical list: sorted, with no prefix inside another. Empty
    /// when nothing remains, written `"none"`.
    pub prefixes: Vec<Prefix>,
    /// Indexes of the input entries dropped because another entry holds
    /// them, or repeats them, or because they equal a translator range of
    /// the built-in table (`dropped_redundant`).
    pub dropped: Vec<usize>,
}

/// The ranges of the built-in carrying table that are themselves
/// translator prefixes: `64:ff9b::/96` and `64:ff9b:1::/48` (RFC 6052,
/// RFC 8215).
const TABLE_TRANSLATOR_RANGES: [&str; 2] = ["nat64_well_known", "nat64_local_use"];

/// True when `p` is exactly one of the built-in table's translator ranges
/// (round 10 R10-3). Listing one is fine and changes nothing: the table
/// already holds it, so a builder drops it (`dropped_redundant`).
pub fn is_table_translator_range(p: Prefix) -> bool {
    carrying_table()
        .iter()
        .any(|r| TABLE_TRANSLATOR_RANGES.contains(&r.name) && r.prefix == p)
}

/// One NAT64 prefix (3.3.3): the prefix rules of 3.3.4, then IPv6 only,
/// with an RFC 6052 length, overlapping no range of the built-in carrying
/// table and, for a /96, no ISATAP block. Each of those three is
/// `nat64_prefix_invalid`, and the detail names the range.
///
/// Round 10 R10-3: a prefix equal to one of the table's own translator
/// ranges, `64:ff9b::/96` or `64:ff9b:1::/48`, is accepted here
/// ([`is_table_translator_range`]); [`build_nat64_prefixes`] drops it. A
/// sub-prefix of the local-use `/48` still overlaps it and stays
/// `nat64_prefix_invalid`.
pub fn check_nat64_prefix(text: &str) -> Result<Prefix, Refusal> {
    let p = parse_prefix(text)?;
    if p.is_ipv4() || !NAT64_LENGTHS.contains(&p.length()) {
        return Err(refuse(
            codes::NAT64_PREFIX_INVALID,
            "a NAT64 prefix is an IPv6 prefix of length 32, 40, 48, 56, 64 or 96 (RFC 6052)",
        ));
    }
    if is_table_translator_range(p) {
        return Ok(p);
    }
    check_prefix_carrying(p, PrefixRole::Nat64, &[]).map_err(|e| {
        refuse(
            codes::NAT64_PREFIX_INVALID,
            format!(
                "a listed NAT64 prefix must not overlap a built-in carrying range: {}",
                e.detail
            ),
        )
    })?;
    Ok(p)
}

/// Build `targets.nat64Prefixes` from a non-empty list (Z2, Z5): each entry
/// checked (paths `/i`), sorted, and an entry inside another, or repeating
/// it, dropped. An entry equal to one of the table's translator ranges is
/// dropped too (round 10 R10-3), so `["64:ff9b::/96"]` builds an empty list,
/// written `"none"`. More than 64 after that is `list_too_long`.
pub fn build_nat64_prefixes(texts: &[&str]) -> Result<Nat64Prefixes, Refusal> {
    let mut parsed: Vec<(Prefix, usize)> = Vec::with_capacity(texts.len());
    let mut dropped = Vec::new();
    for (i, t) in texts.iter().enumerate() {
        let p = check_nat64_prefix(t).map_err(|e| e.at(&format!("/{i}")))?;
        if is_table_translator_range(p) {
            dropped.push(i);
        } else {
            parsed.push((p, i));
        }
    }
    parsed.sort();
    let mut kept: Vec<Prefix> = Vec::new();
    for (p, i) in parsed {
        // Sorted by address then length, so a holder comes before what it holds.
        // Kept prefixes are disjoint and sorted, so only the last can hold p.
        if kept.last().is_some_and(|k| k.contains(p)) {
            dropped.push(i);
        } else {
            kept.push(p);
        }
    }
    dropped.sort_unstable();
    if kept.len() > MAX_NAT64_PREFIXES {
        return Err(refuse(
            codes::LIST_TOO_LONG,
            format!("at most {MAX_NAT64_PREFIXES} NAT64 prefixes"),
        ));
    }
    Ok(Nat64Prefixes {
        prefixes: kept,
        dropped,
    })
}

/// Validate `targets.nat64Prefixes`: what the builder would refuse is
/// refused with its code; a list the builder would change is
/// `not_canonical`.
pub fn validate_nat64_prefixes(texts: &[&str]) -> Result<Vec<Prefix>, Refusal> {
    let built = build_nat64_prefixes(texts)?;
    let same = built.prefixes.len() == texts.len()
        && built
            .prefixes
            .iter()
            .zip(texts)
            .all(|(p, t)| p.canonical_text() == *t);
    if !same {
        // Round 10 R10-3: name a table translator range, which a builder
        // drops.
        let table = texts
            .iter()
            .filter_map(|t| parse_prefix(t).ok())
            .find(|p| is_table_translator_range(*p));
        let detail = match table {
            Some(p) => format!(
                "{} is a translator range of the built-in table, which a builder drops; {NONE_MEANS}",
                p.canonical_text()
            ),
            None => "NAT64 prefixes are written canonically, sorted, with none inside another".into(),
        };
        return Err(refuse(codes::NOT_CANONICAL, detail));
    }
    Ok(built.prefixes)
}

/// The text of each string in a JSON list, or `wrong_type` at the first
/// item that is not a string.
fn string_items<'a>(list: &'a [Value], what: &str) -> Result<Vec<&'a str>, Refusal> {
    list.iter()
        .enumerate()
        .map(|(i, v)| {
            v.as_str().ok_or_else(|| {
                refuse(codes::WRONG_TYPE, format!("each {what} is a string")).at(&format!("/{i}"))
            })
        })
        .collect()
}

/// Read the `targets.nat64Prefixes` member as a builder does (3.3.3, Z2):
/// `"none"` (an empty result) or a non-empty list of prefixes. An empty
/// list is `missing_nat64_prefixes`, as the record's other required lists
/// are; another string is `nat64_prefix_invalid`. Paths are relative to the
/// member.
pub fn build_nat64_member(value: &Value) -> Result<Nat64Prefixes, Refusal> {
    match value {
        Value::String(s) if s == "none" => Ok(Nat64Prefixes {
            prefixes: Vec::new(),
            dropped: Vec::new(),
        }),
        Value::String(_) => Err(refuse(
            codes::NAT64_PREFIX_INVALID,
            "nat64Prefixes is \"none\" or a list of the client's NAT64 prefixes",
        )),
        Value::Array(list) if list.is_empty() => Err(refuse(
            codes::MISSING_NAT64_PREFIXES,
            format!(
                "write \"none\" when the client has no NAT64 prefix of its own; an empty list is \
                 not allowed. {NONE_MEANS}"
            ),
        )),
        Value::Array(list) => build_nat64_prefixes(&string_items(list, "NAT64 prefix")?),
        _ => Err(refuse(
            codes::WRONG_TYPE,
            "nat64Prefixes is \"none\" or a list of prefixes",
        )),
    }
}

/// Read the `targets.nat64Prefixes` member as the validator does: the
/// builder's codes, and `not_canonical` for a list the builder would change.
pub fn validate_nat64_member(value: &Value) -> Result<Vec<Prefix>, Refusal> {
    match value {
        Value::Array(list) if !list.is_empty() => {
            validate_nat64_prefixes(&string_items(list, "NAT64 prefix")?)
        }
        _ => build_nat64_member(value).map(|b| b.prefixes),
    }
}

// =============================================================================
// An entry's addresses (3.3.10, Z3)
// =============================================================================

/// The most prefixes an entry's `addresses` holds, after aggregation:
/// 4096 (round 15 F15-13), as a mark's `addresses`, so an entry can list a
/// CDN's published blocks. `nat64Prefixes` keeps 64.
pub const MAX_ENTRY_ADDRESSES: usize = 4096;

/// An entry's `addresses` as a builder writes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryAddresses {
    /// The aggregated blocks, sorted (Z1).
    pub blocks: Vec<Prefix>,
    /// The blocks differ from the input (`merged`).
    pub changed: bool,
}

/// Read an entry's `addresses` (3.3.10): a non-empty list of prefixes
/// (`missing_entry_addresses`), each read by [`parse_prefix`] (path `/i`),
/// aggregated within the entry (RFC 4632), at most [`MAX_ENTRY_ADDRESSES`]
/// blocks after that (Z5, round 15 F15-13), and each aggregated block
/// checked by the deny-prefix carrying rule (Z3); a refused block's path
/// names the first input it came from.
pub fn build_entry_addresses(texts: &[&str], nat64: &[Prefix]) -> Result<EntryAddresses, Refusal> {
    if texts.is_empty() {
        return Err(refuse(
            codes::MISSING_ENTRY_ADDRESSES,
            "addresses is a non-empty list of prefixes",
        ));
    }
    let mut parsed: Vec<(Prefix, ())> = Vec::with_capacity(texts.len());
    for (i, t) in texts.iter().enumerate() {
        parsed.push((parse_prefix(t).map_err(|e| e.at(&format!("/{i}")))?, ()));
    }
    let blocks = aggregate_by(&parsed, |_, _| ());
    if blocks.len() > MAX_ENTRY_ADDRESSES {
        return Err(refuse(
            codes::LIST_TOO_LONG,
            format!(
                "at most {MAX_ENTRY_ADDRESSES} prefixes in an entry's addresses, after merging"
            ),
        ));
    }
    for b in &blocks {
        let first = b.sources.first().copied().unwrap_or(0);
        check_prefix_carrying(b.prefix, PrefixRole::EntryAddresses, nat64)
            .map_err(|e| e.at(&format!("/{first}")))?;
    }
    let blocks: Vec<Prefix> = blocks.into_iter().map(|b| b.prefix).collect();
    let changed = blocks.len() != texts.len()
        || blocks
            .iter()
            .zip(texts)
            .any(|(p, t)| p.canonical_text() != *t);
    Ok(EntryAddresses { blocks, changed })
}

/// Validate an entry's `addresses`: the builder's codes, and
/// `not_canonical` for a list the builder would change.
pub fn validate_entry_addresses(texts: &[&str], nat64: &[Prefix]) -> Result<Vec<Prefix>, Refusal> {
    let built = build_entry_addresses(texts, nat64)?;
    if built.changed {
        return Err(refuse(
            codes::NOT_CANONICAL,
            "write the addresses as the smallest set of prefixes that covers them, sorted",
        ));
    }
    Ok(built.blocks)
}

// =============================================================================
// Acknowledged ranges (3.3.5)
// =============================================================================

/// `targets.acknowledgedRanges` as a builder writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcknowledgedRanges {
    /// The classes, sorted by token, each once.
    pub classes: Vec<RangeClass>,
    /// The builder sorted the list or dropped a repeat.
    pub changed: bool,
}

/// Read `targets.acknowledgedRanges`: each token a class
/// (`range_class_unknown`, path `/i`), sorted by token, repeats dropped.
/// Dropping the classes no allow block overlaps is a separate step, after
/// aggregation ([`unused_acknowledgements`]).
pub fn build_acknowledged_ranges(tokens: &[&str]) -> Result<AcknowledgedRanges, Refusal> {
    let mut classes = Vec::with_capacity(tokens.len());
    for (i, t) in tokens.iter().enumerate() {
        classes.push(RangeClass::parse(t).map_err(|e| e.at(&format!("/{i}")))?);
    }
    let mut sorted = classes.clone();
    sorted.sort();
    sorted.dedup();
    let changed = sorted != classes;
    Ok(AcknowledgedRanges {
        classes: sorted,
        changed,
    })
}

/// Validate `targets.acknowledgedRanges`: unknown tokens refused, and a
/// list not sorted or with a repeat `not_canonical`.
pub fn validate_acknowledged_ranges(tokens: &[&str]) -> Result<Vec<RangeClass>, Refusal> {
    let built = build_acknowledged_ranges(tokens)?;
    if built.changed {
        return Err(refuse(
            codes::NOT_CANONICAL,
            "acknowledgedRanges is sorted, with each class once",
        ));
    }
    Ok(built.classes)
}

// =============================================================================
// Aggregation and overlaps (3.3.4, RFC 4632)
// =============================================================================

/// One block of an aggregated set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregatedBlock<S> {
    /// The block.
    pub prefix: Prefix,
    /// The value every address of the block has: the union of the values of
    /// the inputs that hold it.
    pub value: S,
    /// Indexes of the inputs that share an address with the block, sorted.
    pub sources: Vec<usize>,
}

fn family_max(v4: bool) -> u128 {
    if v4 {
        u128::from(u32::MAX)
    } else {
        u128::MAX
    }
}

fn family_address(v4: bool, value: u128) -> Address {
    if v4 {
        Address::V4(value as u32)
    } else {
        Address::V6(value)
    }
}

/// True when the block of `2^k` addresses starting at `lo` ends at or
/// before `hi`.
fn fits(lo: u128, hi: u128, k: u32) -> bool {
    if k >= 128 {
        lo == 0 && hi == u128::MAX
    } else {
        hi - lo >= (1u128 << k) - 1
    }
}

/// The smallest set of CIDR blocks covering exactly `lo..=hi` (unique).
pub fn range_to_blocks(v4: bool, lo: u128, hi: u128) -> Vec<Prefix> {
    let bits: u32 = if v4 { 32 } else { 128 };
    let mut out = Vec::new();
    let mut lo = lo;
    loop {
        let align = if lo == 0 {
            bits
        } else {
            lo.trailing_zeros().min(bits)
        };
        let mut k = align;
        while k > 0 && !fits(lo, hi, k) {
            k -= 1;
        }
        let len = (bits - k) as u8;
        out.push(Prefix::new(family_address(v4, lo), len).expect("aligned block"));
        if k >= 128 {
            break;
        }
        let end = lo + ((1u128 << k) - 1);
        if end >= hi {
            break;
        }
        lo = end + 1;
    }
    out
}

/// Aggregate blocks that carry a value (RFC 4632): every address gets the
/// union of the values of the inputs that hold it; then, for each distinct
/// value, the smallest set of CIDR blocks covering exactly the addresses
/// with that value. The smallest cover is unique, so the result is unique,
/// and its blocks never overlap. The output is sorted (Z1).
///
/// Identical inputs are joined first, so the work is O(n log n) times the
/// nesting depth (at most 33 for IPv4 and 129 for IPv6).
pub fn aggregate_by<S, F>(entries: &[(Prefix, S)], union: F) -> Vec<AggregatedBlock<S>>
where
    S: Clone + PartialEq,
    F: Fn(&S, &S) -> S,
{
    // Join identical prefixes.
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|a, b| entries[*a].0.cmp(&entries[*b].0));
    let mut unique: Vec<(Prefix, S, Vec<usize>)> = Vec::new();
    for i in order {
        let (p, s) = &entries[i];
        match unique.last_mut() {
            Some((q, t, src)) if q == p => {
                *t = union(t, s);
                src.push(i);
            }
            _ => unique.push((*p, s.clone(), vec![i])),
        }
    }
    let mut out = Vec::new();
    for v4 in [true, false] {
        let members: Vec<usize> = (0..unique.len())
            .filter(|i| unique[*i].0.is_ipv4() == v4)
            .collect();
        if members.is_empty() {
            continue;
        }
        let max = family_max(v4);
        let mut points: Vec<u128> = Vec::with_capacity(members.len() * 2);
        for &m in &members {
            let p = unique[m].0;
            points.push(p.first());
            if p.last() < max {
                points.push(p.last() + 1);
            }
        }
        points.sort_unstable();
        points.dedup();
        let mut starts: Vec<usize> = members.clone();
        starts.sort_by_key(|m| unique[*m].0.first());
        let mut ends: Vec<usize> = members
            .iter()
            .copied()
            .filter(|m| unique[*m].0.last() < max)
            .collect();
        ends.sort_by_key(|m| unique[*m].0.last() + 1);
        let (mut si, mut ei) = (0usize, 0usize);
        let mut active: Vec<usize> = Vec::new();
        // Runs of consecutive covered intervals with one value, each with
        // its elementary intervals and their active inputs.
        struct Run<S> {
            lo: u128,
            hi: u128,
            value: S,
            pieces: Vec<(u128, u128, Vec<usize>)>,
        }
        let mut runs: Vec<Run<S>> = Vec::new();
        for (pi, &at) in points.iter().enumerate() {
            while ei < ends.len() && unique[ends[ei]].0.last() + 1 == at {
                let m = ends[ei];
                active.retain(|x| *x != m);
                ei += 1;
            }
            while si < starts.len() && unique[starts[si]].0.first() == at {
                active.push(starts[si]);
                si += 1;
            }
            if active.is_empty() {
                continue;
            }
            let hi = if pi + 1 < points.len() {
                points[pi + 1] - 1
            } else {
                max
            };
            let mut value = unique[active[0]].1.clone();
            for m in &active[1..] {
                value = union(&value, &unique[*m].1);
            }
            match runs.last_mut() {
                Some(run) if run.hi.checked_add(1) == Some(at) && run.value == value => {
                    run.hi = hi;
                    run.pieces.push((at, hi, active.clone()));
                }
                _ => runs.push(Run {
                    lo: at,
                    hi,
                    value,
                    pieces: vec![(at, hi, active.clone())],
                }),
            }
        }
        for run in runs {
            let mut piece = 0usize;
            for block in range_to_blocks(v4, run.lo, run.hi) {
                let (b_lo, b_hi) = (block.first(), block.last());
                while piece < run.pieces.len() && run.pieces[piece].1 < b_lo {
                    piece += 1;
                }
                let mut sources: Vec<usize> = Vec::new();
                let mut j = piece;
                while j < run.pieces.len() && run.pieces[j].0 <= b_hi {
                    for m in &run.pieces[j].2 {
                        sources.extend(unique[*m].2.iter().copied());
                    }
                    j += 1;
                }
                sources.sort_unstable();
                sources.dedup();
                out.push(AggregatedBlock {
                    prefix: block,
                    value: run.value.clone(),
                    sources,
                });
            }
        }
    }
    out.sort_by_key(|b| b.prefix);
    out
}

/// The smallest set of CIDR blocks covering exactly the union of `prefixes`
/// (RFC 4632), sorted.
pub fn aggregate(prefixes: &[Prefix]) -> Vec<Prefix> {
    let entries: Vec<(Prefix, ())> = prefixes.iter().map(|p| (*p, ())).collect();
    aggregate_by(&entries, |_, _| ())
        .into_iter()
        .map(|b| b.prefix)
        .collect()
}

/// One allow block carved around the translator prefixes it strictly holds
/// (round 10 R10-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carve {
    /// The smallest set of CIDR blocks that covers the block less the
    /// listed prefixes, sorted.
    pub pieces: Vec<Prefix>,
    /// The listed prefixes carved out of the block, sorted.
    pub carved: Vec<Prefix>,
}

/// Carve the listed translator prefixes out of an allow block (3.3.3, round
/// 10 R10-3). None when the block strictly holds none of them. A block
/// inside or equal to a listed prefix is not carved: the carrying check
/// refuses it (`address_embeds_ipv4`).
///
/// Otherwise the block becomes the smallest set of CIDR blocks that covers
/// it less every listed prefix it strictly holds, each piece with the
/// block's services. That set is unique and no two of its pieces are
/// siblings, so aggregating it again leaves it as it is: the carved form is
/// the one canonical form. `2001:db8:a::/48` around `2001:db8:a:64::/96`
/// gives 48 pieces, `/49` to `/96`.
pub fn carve_translator_prefixes(block: Prefix, nat64: &[Prefix]) -> Option<Carve> {
    let mut inside: Vec<Prefix> = nat64
        .iter()
        .copied()
        .filter(|n| block.contains(*n) && *n != block)
        .collect();
    if inside.is_empty() {
        return None;
    }
    inside.sort();
    // A listed list never nests, but keep only the outermost to be safe.
    let mut carved: Vec<Prefix> = Vec::with_capacity(inside.len());
    for c in inside {
        if !carved.last().is_some_and(|o: &Prefix| o.contains(c)) {
            carved.push(c);
        }
    }
    let v4 = block.is_ipv4();
    let mut pieces = Vec::new();
    let mut lo = Some(block.first());
    for c in &carved {
        let Some(from) = lo else {
            break;
        };
        if c.first() > from {
            pieces.extend(range_to_blocks(v4, from, c.first() - 1));
        }
        lo = if c.last() >= block.last() {
            None
        } else {
            Some(c.last() + 1)
        };
    }
    if let Some(from) = lo {
        pieces.extend(range_to_blocks(v4, from, block.last()));
    }
    pieces.sort();
    Some(Carve { pieces, carved })
}

/// Round 11 F11-5: an allow selector, as the request writes it, that lies
/// inside or is equal to a listed translator prefix is refused
/// (`address_embeds_ipv4`), even when a selector beside it would aggregate
/// over it. Every address it names reaches a check only as the IPv4 address
/// behind it. So is one that listed prefixes side by side cover whole, such
/// as the `/95` that holds two listed `/96`s: carving would leave nothing of
/// it. A selector that strictly holds a listed prefix is otherwise carved
/// ([`carve_translator_prefixes`]) before the union by services.
pub fn check_written_allow_block(block: Prefix, nat64: &[Prefix]) -> Result<(), Refusal> {
    check_written_block(block, PrefixRole::Allow, nat64)
}

/// [`check_written_allow_block`] for a block a builder carves: an allow
/// selector, or the `ipRange` of a criticality entry below the default
/// (round 12 F12-11), which a builder carves the same way. The detail
/// follows the role.
pub fn check_written_block(
    block: Prefix,
    role: PrefixRole,
    nat64: &[Prefix],
) -> Result<(), Refusal> {
    if let Some(n) = nat64.iter().find(|n| n.contains(block)) {
        return Err(refuse(
            codes::ADDRESS_EMBEDS_IPV4,
            listed_overlap_detail(block, *n, role, false),
        ));
    }
    // Listed prefixes never overlap one another, so they cover the block
    // whole when their sizes add up to its size. Counted without carving, so
    // a selector repeated many times costs little.
    let inside: Vec<Prefix> = nat64
        .iter()
        .copied()
        .filter(|n| block.contains(*n) && *n != block)
        .collect();
    let mut covered: u128 = 0;
    for n in &inside {
        covered = covered
            .saturating_add(n.last() - n.first())
            .saturating_add(1);
    }
    if !inside.is_empty() && covered.checked_sub(1) == Some(block.last() - block.first()) {
        let held: Vec<String> = inside.iter().map(|p| p.canonical_text()).collect();
        let way_out = if role == PrefixRole::CriticalityBelowDefault {
            "lowering cannot reach these addresses; lower the IPv4 addresses or prefixes behind \
             them instead"
        } else {
            "write the IPv4 addresses or prefixes instead"
        };
        return Err(refuse(
            codes::ADDRESS_EMBEDS_IPV4,
            format!(
                "{block} is covered whole by the translator prefixes {} that the grant lists in \
                 nat64Prefixes, and every address under them reaches a check only as the IPv4 \
                 address behind it; {way_out}",
                held.join(" and ")
            ),
        ));
    }
    Ok(())
}

/// The pairs of inputs that share an address, `(i, j)` with `i < j`,
/// sorted, for the report's `overlappingDeny` and `overlappingCriticality`.
/// For CIDR blocks an overlap is a containment, so a sweep with a stack of
/// enclosing blocks finds every pair in O(n log n + pairs).
pub fn overlapping_pairs(prefixes: &[Prefix]) -> Vec<(usize, usize)> {
    let mut order: Vec<usize> = (0..prefixes.len()).collect();
    order.sort_by(|a, b| {
        let (p, q) = (prefixes[*a], prefixes[*b]);
        (!p.is_ipv4(), p.first(), p.length(), *a).cmp(&(!q.is_ipv4(), q.first(), q.length(), *b))
    });
    let mut stack: Vec<usize> = Vec::new();
    let mut pairs = Vec::new();
    for i in order {
        let p = prefixes[i];
        while let Some(&top) = stack.last() {
            if prefixes[top].contains(p) {
                break;
            }
            stack.pop();
        }
        for &s in &stack {
            pairs.push((s.min(i), s.max(i)));
        }
        stack.push(i);
    }
    pairs.sort_unstable();
    pairs
}
