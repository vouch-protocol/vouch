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

/// Codes or notes the code returns before the design record names them in
/// section 4. The tests that check every code against section 4 accept the
/// ones listed here. Keep it empty except while a record change is on its way.
#[cfg(test)]
pub(crate) const PENDING_IN_RECORD: &[&str] = &[];
