//! Services and protocols on allow selectors (design record 3.3.7 and 3.3.8,
//! with the round-5 changes Y11 and Z5): which protocols and ports an allow
//! `domain` or `ipRange` selector opens.
//!
//! ```json
//! "services": [
//!   {"protocol": "icmp"},
//!   {"protocol": "tcp", "ports": ["22", "8000-8080"]},
//!   {"protocol": "udp", "ports": ["53"]}
//! ]
//! ```
//!
//! Canonical form: one entry per protocol, sorted by protocol; ports sorted
//! by first port, overlapping and adjacent ranges merged, a one-port range
//! written as one number. The shape is RFC 8519's: each entry is a layer-4
//! match with the action "accept".

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::engagement::names::{codes, pointer_token, Refusal};

fn refuse(code: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal::new(code, detail)
}

/// The most port ranges one protocol holds, after canonicalization (3.9,
/// Z5).
pub const MAX_PORT_RANGES: usize = 256;

/// A protocol token (3.3.8). The order is the token's byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// ICMP for IPv4 targets, ICMPv6 for IPv6 targets. No ports.
    Icmp,
    /// TCP, with ports.
    Tcp,
    /// UDP, with ports.
    Udp,
}

impl Protocol {
    /// Every protocol, in canonical order.
    pub const ALL: [Protocol; 3] = [Protocol::Icmp, Protocol::Tcp, Protocol::Udp];

    /// The protocol's token.
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Icmp => "icmp",
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }

    /// Read a protocol token; anything else is `protocol_unknown`.
    pub fn parse(text: &str) -> Result<Protocol, Refusal> {
        Protocol::ALL
            .iter()
            .copied()
            .find(|p| p.as_str() == text)
            .ok_or_else(|| {
                refuse(
                    codes::PROTOCOL_UNKNOWN,
                    format!("{text:?} is not a protocol; use icmp, tcp or udp"),
                )
            })
    }

    /// True for the protocols that carry ports.
    pub fn has_ports(self) -> bool {
        self != Protocol::Icmp
    }
}

/// A range of ports, `first` to `last` inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    /// The first port, 1 to 65535.
    pub first: u16,
    /// The last port, at least `first`.
    pub last: u16,
}

fn port_number(text: &str) -> Option<u16> {
    let b = text.as_bytes();
    if b.is_empty() || b.len() > 5 || !b.iter().all(u8::is_ascii_digit) || b[0] == b'0' {
        return None;
    }
    let v: u32 = text.parse().ok()?;
    u16::try_from(v).ok().filter(|p| *p >= 1)
}

impl PortRange {
    /// Read `"443"` or `"8000-8080"`: decimal, no leading zero, 1 to 65535,
    /// the first below the second. Anything else is `port_invalid`.
    pub fn parse(text: &str) -> Result<PortRange, Refusal> {
        let bad = || {
            refuse(
                codes::PORT_INVALID,
                format!(
                    "{text:?} is not a port: write a number from 1 to 65535, or a range such as \
                     8000-8080 with the first below the second, with no leading zeros"
                ),
            )
        };
        match text.split_once('-') {
            None => {
                let p = port_number(text).ok_or_else(bad)?;
                Ok(PortRange { first: p, last: p })
            }
            Some((a, b)) => {
                let first = port_number(a).ok_or_else(bad)?;
                let last = port_number(b).ok_or_else(bad)?;
                if first >= last {
                    return Err(bad());
                }
                Ok(PortRange { first, last })
            }
        }
    }

    /// The canonical text: `"443"` or `"8000-8080"`.
    pub fn text(self) -> String {
        if self.first == self.last {
            format!("{}", self.first)
        } else {
            format!("{}-{}", self.first, self.last)
        }
    }
}

/// A set of ports, kept canonical: sorted, disjoint, with no two ranges
/// touching.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PortSet {
    ranges: Vec<PortRange>,
}

impl PortSet {
    /// The set of the given ranges, merged.
    pub fn from_ranges<I: IntoIterator<Item = PortRange>>(ranges: I) -> PortSet {
        let mut all: Vec<PortRange> = ranges.into_iter().collect();
        all.sort();
        let mut out: Vec<PortRange> = Vec::with_capacity(all.len());
        for r in all {
            match out.last_mut() {
                Some(last) if u32::from(r.first) <= u32::from(last.last) + 1 => {
                    last.last = last.last.max(r.last);
                }
                _ => out.push(r),
            }
        }
        PortSet { ranges: out }
    }

    /// The canonical ranges.
    pub fn ranges(&self) -> &[PortRange] {
        &self.ranges
    }

    /// True when the set holds no port.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// True when the set holds `port`.
    pub fn contains(&self, port: u16) -> bool {
        self.ranges
            .binary_search_by(|r| {
                if r.last < port {
                    core::cmp::Ordering::Less
                } else if r.first > port {
                    core::cmp::Ordering::Greater
                } else {
                    core::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// Every port of either set.
    pub fn union(&self, other: &PortSet) -> PortSet {
        PortSet::from_ranges(self.ranges.iter().chain(other.ranges.iter()).copied())
    }

    /// The ports of this set that `other` does not hold.
    pub fn difference(&self, other: &PortSet) -> PortSet {
        let mut out = Vec::new();
        let mut j = 0;
        for r in &self.ranges {
            let mut start = u32::from(r.first);
            let end = u32::from(r.last);
            while j < other.ranges.len() && u32::from(other.ranges[j].last) < start {
                j += 1;
            }
            let mut k = j;
            while start <= end {
                match other.ranges.get(k) {
                    Some(o) if u32::from(o.first) <= end => {
                        if u32::from(o.first) > start {
                            out.push(PortRange {
                                first: start as u16,
                                last: (u32::from(o.first) - 1) as u16,
                            });
                        }
                        start = u32::from(o.last) + 1;
                        k += 1;
                    }
                    _ => {
                        out.push(PortRange {
                            first: start as u16,
                            last: end as u16,
                        });
                        break;
                    }
                }
            }
        }
        PortSet { ranges: out }
    }

    /// True when every port of this set is in `other`.
    pub fn is_subset(&self, other: &PortSet) -> bool {
        self.difference(other).is_empty()
    }

    /// The canonical JSON list of port strings.
    pub fn to_json(&self) -> Value {
        Value::Array(
            self.ranges
                .iter()
                .map(|r| Value::String(r.text()))
                .collect(),
        )
    }
}

/// What one allow selector opens: ICMP or not, and TCP and UDP ports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ServiceSet {
    /// ICMP (ICMPv6 for IPv6 targets) is allowed.
    pub icmp: bool,
    /// The TCP ports.
    pub tcp: PortSet,
    /// The UDP ports.
    pub udp: PortSet,
}

impl ServiceSet {
    /// True when a target on `protocol` and `port` passes on service
    /// grounds: ICMP takes no port; TCP and UDP need one the set holds.
    pub fn allows(&self, protocol: Protocol, port: Option<u16>) -> bool {
        match (protocol, port) {
            (Protocol::Icmp, None) => self.icmp,
            (Protocol::Tcp, Some(p)) => self.tcp.contains(p),
            (Protocol::Udp, Some(p)) => self.udp.contains(p),
            _ => false,
        }
    }

    /// True when the set allows a protocol at all.
    pub fn has_protocol(&self, protocol: Protocol) -> bool {
        match protocol {
            Protocol::Icmp => self.icmp,
            Protocol::Tcp => !self.tcp.is_empty(),
            Protocol::Udp => !self.udp.is_empty(),
        }
    }

    /// True when the set allows nothing.
    pub fn is_empty(&self) -> bool {
        !self.icmp && self.tcp.is_empty() && self.udp.is_empty()
    }

    /// Everything either set allows (several matching selectors add up).
    pub fn union(&self, other: &ServiceSet) -> ServiceSet {
        ServiceSet {
            icmp: self.icmp || other.icmp,
            tcp: self.tcp.union(&other.tcp),
            udp: self.udp.union(&other.udp),
        }
    }

    /// What this set allows that `other` does not.
    pub fn difference(&self, other: &ServiceSet) -> ServiceSet {
        ServiceSet {
            icmp: self.icmp && !other.icmp,
            tcp: self.tcp.difference(&other.tcp),
            udp: self.udp.difference(&other.udp),
        }
    }

    /// True when `other` allows everything this set allows.
    pub fn is_subset(&self, other: &ServiceSet) -> bool {
        self.difference(other).is_empty()
    }

    /// The canonical `services` list.
    pub fn to_json(&self) -> Value {
        let mut out = Vec::new();
        if self.icmp {
            out.push(json!({"protocol": "icmp"}));
        }
        if !self.tcp.is_empty() {
            out.push(json!({"protocol": "tcp", "ports": self.tcp.to_json()}));
        }
        if !self.udp.is_empty() {
            out.push(json!({"protocol": "udp", "ports": self.udp.to_json()}));
        }
        Value::Array(out)
    }
}

/// A `services` list a builder read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltServices {
    /// The services.
    pub services: ServiceSet,
    /// The canonical form differs from the input (entries merged or
    /// reordered, ports merged or rewritten).
    pub changed: bool,
}

fn read_entry(
    entry: &Value,
    sink: &mut [Vec<PortRange>; 2],
    icmp: &mut bool,
) -> Result<Protocol, Refusal> {
    let Value::Object(obj) = entry else {
        return Err(refuse(
            codes::WRONG_TYPE,
            "each service is an object such as {\"protocol\": \"tcp\", \"ports\": [\"443\"]}",
        ));
    };
    // Round 19 F19-6: the byte-smallest unknown member, so the answer does
    // not depend on member order (input order with `std`, byte order
    // without it).
    if let Some(k) = obj
        .keys()
        .filter(|k| k.as_str() != "protocol" && k.as_str() != "ports")
        .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()))
    {
        return Err(refuse(
            codes::UNKNOWN_MEMBER,
            format!("a service has only protocol and ports, not {k:?}"),
        )
        .at(&pointer_token(k)));
    }
    let protocol = match obj.get("protocol") {
        // Round 9 R9-4: an absent member of a list entry.
        None => {
            return Err(refuse(
                codes::MISSING_MEMBER,
                "each service names its protocol: icmp, tcp or udp",
            )
            .at("/protocol"))
        }
        Some(Value::String(s)) => Protocol::parse(s).map_err(|e| e.at("/protocol"))?,
        Some(_) => {
            return Err(refuse(codes::WRONG_TYPE, "protocol is a string").at("/protocol"));
        }
    };
    read_ports(protocol, obj, sink, icmp)?;
    Ok(protocol)
}

fn read_ports(
    protocol: Protocol,
    obj: &Map<String, Value>,
    sink: &mut [Vec<PortRange>; 2],
    icmp: &mut bool,
) -> Result<(), Refusal> {
    let ports = obj.get("ports");
    if !protocol.has_ports() {
        if ports.is_some() {
            return Err(refuse(
                codes::PORTS_NOT_APPLICABLE,
                "icmp has no ports; remove the ports member",
            )
            .at("/ports"));
        }
        *icmp = true;
        return Ok(());
    }
    let list = match ports {
        None => {
            return Err(refuse(
                codes::MISSING_PORTS,
                format!("{} needs a non-empty ports list", protocol.as_str()),
            )
            .at("/ports"))
        }
        Some(Value::Array(list)) => list,
        Some(_) => {
            return Err(refuse(codes::WRONG_TYPE, "ports is a list of strings").at("/ports"));
        }
    };
    if list.is_empty() {
        return Err(refuse(
            codes::MISSING_PORTS,
            format!("{} needs a non-empty ports list", protocol.as_str()),
        )
        .at("/ports"));
    }
    let slot = if protocol == Protocol::Tcp { 0 } else { 1 };
    for (k, item) in list.iter().enumerate() {
        let Value::String(text) = item else {
            return Err(refuse(
                codes::WRONG_TYPE,
                "each port is a string, such as \"443\" or \"8000-8080\"",
            )
            .at(&format!("/ports/{k}")));
        };
        sink[slot].push(PortRange::parse(text).map_err(|e| e.at(&format!("/ports/{k}")))?);
    }
    Ok(())
}

/// Read a `services` list as a builder does (3.3.7): a non-empty list
/// (`missing_services`) of entries, each with a known protocol
/// (`protocol_unknown`), TCP and UDP with non-empty `ports`
/// (`missing_ports`), ICMP with none (`ports_not_applicable`), every port
/// valid (`port_invalid`). Entries for one protocol are merged, and ports
/// merged. More than 256 port ranges for one protocol after merging is
/// `list_too_long` (Z5). Paths are relative to the list.
pub fn build_services(value: &Value) -> Result<BuiltServices, Refusal> {
    let Value::Array(entries) = value else {
        return Err(refuse(codes::WRONG_TYPE, "services is a list"));
    };
    if entries.is_empty() {
        return Err(refuse(
            codes::MISSING_SERVICES,
            "an allow selector needs a non-empty services list",
        ));
    }
    let mut sink: [Vec<PortRange>; 2] = [Vec::new(), Vec::new()];
    let mut icmp = false;
    let mut first_index: [Option<usize>; 2] = [None, None];
    for (i, entry) in entries.iter().enumerate() {
        let protocol =
            read_entry(entry, &mut sink, &mut icmp).map_err(|e| e.at(&format!("/{i}")))?;
        let slot = match protocol {
            Protocol::Tcp => Some(0),
            Protocol::Udp => Some(1),
            Protocol::Icmp => None,
        };
        if let Some(s) = slot {
            first_index[s].get_or_insert(i);
        }
    }
    let [tcp_ranges, udp_ranges] = sink;
    let services = ServiceSet {
        icmp,
        tcp: PortSet::from_ranges(tcp_ranges),
        udp: PortSet::from_ranges(udp_ranges),
    };
    for (slot, set) in [(0usize, &services.tcp), (1, &services.udp)] {
        if set.ranges().len() > MAX_PORT_RANGES {
            let i = first_index[slot].unwrap_or(0);
            return Err(refuse(
                codes::LIST_TOO_LONG,
                format!("at most {MAX_PORT_RANGES} port ranges per protocol, after merging"),
            )
            .at(&format!("/{i}/ports")));
        }
    }
    let changed = services.to_json() != *value;
    Ok(BuiltServices { services, changed })
}

/// Read a `services` list as the validator does: what the builder refuses
/// is refused with its code; a list the builder would rewrite is
/// `not_canonical`.
pub fn validate_services(value: &Value) -> Result<ServiceSet, Refusal> {
    let built = build_services(value)?;
    if built.changed {
        return Err(refuse(
            codes::NOT_CANONICAL,
            format!(
                "write the services canonically, one entry per protocol in order, ports sorted \
                 and merged: {}",
                built.services.to_json()
            ),
        ));
    }
    Ok(built.services)
}
