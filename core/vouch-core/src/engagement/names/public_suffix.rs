//! Public Suffix List lookups for the engagement grant (design record 3.3.2).
//!
//! "Public suffix" follows the list's algorithm exactly: normal, wildcard and
//! exception rules, both sections, and the implicit `*` rule. The rules come
//! from the pinned, generated table in `public_suffix_table.rs` (MPL-2.0).
//! Names are compared without ASCII case; every rule key is lower case.

#[allow(unused_imports)]
use crate::prelude::*;

use super::public_suffix_table as table;

/// The list's version in its VERSION-line form (`2026-12-21_22-43-22_UTC`).
pub const VERSION: &str = table::VERSION;
/// The pinned commit of the list's repository.
pub const COMMIT: &str = table::COMMIT;
/// SHA-256 of the pinned `public_suffix_list.dat`.
pub const SHA256: &str = table::SHA256;

/// Which part of the list the prevailing rule comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    /// The ICANN section.
    Icann,
    /// The private section: suffixes run by companies, such as shared
    /// hosting.
    Private,
    /// No rule matched, so the implicit `*` rule prevails (a single label).
    Implicit,
}

impl Section {
    /// `"icann"`, `"private"` or `"implicit"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Section::Icann => "icann",
            Section::Private => "private",
            Section::Implicit => "implicit",
        }
    }
}

/// The result of the list's algorithm for one name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prevailing {
    /// How many labels, from the right, the public suffix has.
    pub suffix_labels: usize,
    /// The prevailing rule's section. When two rules with the most labels
    /// match and one is private, this is `Private`.
    pub section: Section,
}

/// Key `i` of the table.
pub(crate) fn key(i: usize) -> &'static str {
    &table::KEYS[table::OFFSETS[i] as usize..table::OFFSETS[i + 1] as usize]
}

/// How many keys the table holds.
#[cfg(test)]
pub(crate) fn key_count() -> usize {
    table::LEN
}

/// The flags of key `i`.
#[cfg(test)]
pub(crate) fn key_flags(i: usize) -> u8 {
    table::FLAGS[i]
}

/// The flags of a lower-case name, or 0 when the table has no such key.
fn flags(name: &str) -> u8 {
    let (mut lo, mut hi) = (0usize, table::LEN);
    let target = name.as_bytes();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match key(mid).as_bytes().cmp(target) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
            core::cmp::Ordering::Equal => return table::FLAGS[mid],
        }
    }
    0
}

/// Where each label of `name` starts.
fn label_starts(name: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (i, b) in name.bytes().enumerate() {
        if b == b'.' {
            starts.push(i + 1);
        }
    }
    starts
}

/// The last `k` labels of `name`.
fn suffix<'a>(name: &'a str, starts: &[usize], k: usize) -> &'a str {
    &name[starts[starts.len() - k]..]
}

/// Keep the rule with the most labels; on a tie, private wins.
fn consider(best: &mut Option<(usize, bool)>, labels: usize, private: bool) {
    *best = match *best {
        Some((k, p)) if k == labels => Some((labels, p || private)),
        Some((k, p)) if k > labels => Some((k, p)),
        _ => Some((labels, private)),
    };
}

fn section_of(private: bool) -> Section {
    if private {
        Section::Private
    } else {
        Section::Icann
    }
}

/// The list's algorithm for `name`, a DNS name with no trailing dot.
pub fn prevailing(name: &str) -> Prevailing {
    let name = name.to_ascii_lowercase();
    let starts = label_starts(&name);
    let n = starts.len();
    let mut best: Option<(usize, bool)> = None;
    let mut exception: Option<(usize, bool)> = None;
    for k in 1..=n {
        let f = flags(suffix(&name, &starts, k));
        if f & table::NORMAL != 0 {
            consider(&mut best, k, f & table::NORMAL_PRIVATE != 0);
        }
        if f & table::WILDCARD != 0 && k < n {
            consider(&mut best, k + 1, f & table::WILDCARD_PRIVATE != 0);
        }
        if f & table::EXCEPTION != 0 {
            // The generator refuses nested exception rules, so at most one
            // matches.
            exception = Some((k, f & table::EXCEPTION_PRIVATE != 0));
        }
    }
    if let Some((k, private)) = exception {
        // An exception rule prevails; the suffix is the rule less its
        // leftmost label.
        return Prevailing {
            suffix_labels: k - 1,
            section: section_of(private),
        };
    }
    match best {
        Some((k, private)) => Prevailing {
            suffix_labels: k,
            section: section_of(private),
        },
        None => Prevailing {
            suffix_labels: 1,
            section: Section::Implicit,
        },
    }
}

/// The public suffix of `name`, as a slice of it.
pub fn public_suffix(name: &str) -> &str {
    let starts = label_starts(name);
    let k = prevailing(name).suffix_labels.min(starts.len());
    suffix(name, &starts, k)
}

/// True when `name` is itself a public suffix.
pub fn is_public_suffix(name: &str) -> bool {
    prevailing(name).suffix_labels == label_starts(name).len()
}

/// The section of the rule that makes `name` a public suffix, or None when
/// it is not one.
pub fn public_suffix_section(name: &str) -> Option<Section> {
    let p = prevailing(name);
    (p.suffix_labels == label_starts(name).len()).then_some(p.section)
}

/// True when a rule of the list (normal, wildcard or exception) sits exactly
/// one label below `name`: `x.name`, `*.name` or `!x.name`.
pub fn rule_one_label_below(name: &str) -> bool {
    flags(&name.to_ascii_lowercase()) & table::ONE_BELOW != 0
}

/// True when a rule of the list sits any number of labels below `name`.
pub fn rule_below(name: &str) -> bool {
    flags(&name.to_ascii_lowercase()) & table::ANY_BELOW != 0
}

/// True when `name` or one of its ancestors is a public suffix by a rule of
/// the private section, so the name belongs to someone other than the client
/// (a shared hosting suffix, for example). A name equal to such a suffix
/// counts (round 5, Z11).
pub fn at_or_under_private_suffix(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let starts = label_starts(&lower);
    (1..=starts.len())
        .any(|k| public_suffix_section(suffix(&lower, &starts, k)) == Some(Section::Private))
}

/// The table's flag bits, for the tests.
#[cfg(test)]
pub(crate) mod bits {
    pub use super::table::{
        EXCEPTION, EXCEPTION_PRIVATE, NORMAL, NORMAL_PRIVATE, WILDCARD, WILDCARD_PRIVATE,
    };
}
