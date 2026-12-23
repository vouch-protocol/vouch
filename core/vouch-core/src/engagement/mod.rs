//! The signed engagement grant: a client's authorization for a security test,
//! as one record that an agent checks before every action.
//!
//! Design: `docs/engagement/adr/001-engagement-grant.md`. Profile 1 covers
//! websites and networks: names, addresses, ports and protocols, time, the
//! deny list, criticality and action classes, sub-grants.

pub mod addresses;
pub mod names;
pub mod record;
pub mod time;

/// Codes, notes or rewrite kinds the code returns before the design record
/// names them (section 4, or 3.4's rewrite kinds). The tests that check
/// every code against the record accept the ones listed here. Keep it
/// empty except while a record change is on its way.
#[cfg(test)]
pub(crate) const PENDING_IN_RECORD: &[&str] = &[];

/// Expand a vector case's `generated` lists (round 15). The vector files
/// store a list of thousands of IPv4 blocks as a rule: each item of
/// `generated` sets the case member at `path`, an RFC 6901 pointer into the
/// case, to `count` prefixes, the i-th (from 0) being `first` with its
/// address raised by i times `stride`. A case without `generated` comes
/// back unchanged.
#[cfg(test)]
pub(crate) fn expand_generated(case: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    let mut out = case.clone();
    let Some(rules) = case.get("generated") else {
        return out;
    };
    for rule in rules.as_array().expect("generated is a list") {
        let path = rule["path"].as_str().expect("path");
        let (address, length) = rule["first"]
            .as_str()
            .and_then(|f| f.split_once('/'))
            .expect("first is an IPv4 prefix");
        let base = u32::from(
            address
                .parse::<std::net::Ipv4Addr>()
                .expect("first's address"),
        );
        let stride = u32::try_from(rule["stride"].as_u64().expect("stride")).unwrap();
        let count = u32::try_from(rule["count"].as_u64().expect("count")).unwrap();
        let blocks: Vec<Value> = (0..count)
            .map(|i| {
                let a = base
                    .checked_add(i.checked_mul(stride).unwrap())
                    .expect("the rule stays inside IPv4");
                Value::String(format!("{}/{length}", std::net::Ipv4Addr::from(a)))
            })
            .collect();
        let (parent, member) = path.rsplit_once('/').expect("path is a pointer");
        let member = member.replace("~1", "/").replace("~0", "~");
        let target = if parent.is_empty() {
            &mut out
        } else {
            out.pointer_mut(parent)
                .unwrap_or_else(|| panic!("no {parent}"))
        };
        target
            .as_object_mut()
            .unwrap_or_else(|| panic!("{parent} is not an object"))
            .insert(member, Value::Array(blocks));
    }
    out
}
