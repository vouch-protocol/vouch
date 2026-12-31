//! An A2A Agent Card: the credential on it, the call it stands for, and
//! whether the one who signed it may speak for the card.
//!
//! An Agent Card is the page where an agent says what it does and at which
//! address to reach it. Its `vouchCredential` member holds a credential over
//! the rest of the card. The guard checks that credential like any other. Three
//! questions come after that: is this the card that was signed, does every
//! program read its addresses the same way, and do they belong to the signer?

use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::authority_state::parse_json_no_duplicates;
use crate::did_web::{parse_did_web, py_space};
use crate::guard::{
    DETAIL_NOT_JSON, DETAIL_NOT_OBJECT, REASON_MISMATCH, REASON_NOT_READABLE,
    REASON_UNTRUSTED_ISSUER,
};
use crate::jcs;
use crate::policy::TrustPolicy;

/// The member of a card that holds its credential.
pub const CARD_FIELD: &str = "vouchCredential";
/// What a card's credential says it does.
pub const CARD_ACTION: &str = "operate";
/// What a card's credential says it acts on.
pub const CARD_RESOURCE: &str = "a2a:agent-card";

/// The details of a refusal for the card itself.
pub const DETAIL_CARD_CHANGED: &str =
    "the card does not match its credential: it was changed after signing, or the credential was \
     signed for another card";
pub const DETAIL_CARD_ADDRESS: &str = "an address in the card is not a plain https address";
pub const DETAIL_CARD_FOREIGN: &str =
    "an address in the card does not belong to the agent that signed it";

/// Why a card is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardProblem {
    /// Not JSON, or JSON that can be read in two ways, such as a member that
    /// is written twice.
    NotJson,
    /// JSON, but not an object.
    NotAnObject,
    /// Not the card its credential was signed for.
    Changed,
    /// An address where the agent is called is not a plain one. This holds the
    /// place in the card, as in `supportedInterfaces[0].url`.
    Address(String),
    /// The signer is fine for the card's own address, or acts under a grant
    /// from a trusted root. The address at this place is not the signer's.
    Foreign(String),
    /// As `Foreign`, but the address is not a plain https address, so nothing
    /// shows whose it is.
    NotHttps(String),
    /// Nothing here says that the signer may speak for this card. With the
    /// place of the first address that is not the signer's, when there is one.
    UntrustedIssuer(Option<String>),
}

impl CardProblem {
    /// The refusal: its reason, its detail and its note. No detail here means
    /// that the detail is the signer's DID, when that can be shown.
    pub fn refusal(&self) -> (&'static str, Option<&'static str>, Option<&str>) {
        match self {
            CardProblem::NotJson => (REASON_NOT_READABLE, Some(DETAIL_NOT_JSON), None),
            CardProblem::NotAnObject => (REASON_NOT_READABLE, Some(DETAIL_NOT_OBJECT), None),
            CardProblem::Changed => (REASON_MISMATCH, Some(DETAIL_CARD_CHANGED), None),
            CardProblem::Address(at) => (REASON_NOT_READABLE, Some(DETAIL_CARD_ADDRESS), Some(at)),
            CardProblem::Foreign(at) => {
                (REASON_UNTRUSTED_ISSUER, Some(DETAIL_CARD_FOREIGN), Some(at))
            }
            CardProblem::NotHttps(at) => {
                (REASON_UNTRUSTED_ISSUER, Some(DETAIL_CARD_ADDRESS), Some(at))
            }
            CardProblem::UntrustedIssuer(at) => (REASON_UNTRUSTED_ISSUER, None, at.as_deref()),
        }
    }
}

/// A card as it was read. One reading serves for every check.
pub struct AgentCard(Map<String, Value>);

impl AgentCard {
    /// Reads the text of a card.
    pub fn read(text: &str) -> Result<Self, CardProblem> {
        match parse_json_no_duplicates(text) {
            Ok(Value::Object(card)) => Ok(AgentCard(card)),
            Ok(_) => Err(CardProblem::NotAnObject),
            Err(_) => Err(CardProblem::NotJson),
        }
    }

    /// The card's credential as text, or None when it has none.
    pub fn credential(&self) -> Option<String> {
        match self.0.get(CARD_FIELD)? {
            Value::Null => None,
            Value::String(text) => Some(text.clone()),
            other => Some(other.to_string()),
        }
    }

    /// The call a card stands for, as `step` takes it. A card is a page that
    /// many read, so its credential is used up only with `single_use`.
    pub fn call(&self, single_use: bool) -> Value {
        json!({
            "action": CARD_ACTION,
            "resource": CARD_RESOURCE,
            "target": self.identity(),
            "consume": single_use,
            "logResource": CARD_RESOURCE,
        })
    }

    /// What the credential must name as its target: the card's address, else
    /// its name.
    pub fn identity(&self) -> &str {
        let name = || text(self.0.get("name"));
        self.url().or_else(name).unwrap_or("a2a:agent")
    }

    /// The digest the credential must carry: of the whole card, but for the
    /// credential itself.
    pub fn digest(&self) -> String {
        let mut signed = self.0.clone();
        signed.shift_remove(CARD_FIELD);
        let digest = Sha256::digest(jcs::canonicalize(&Value::Object(signed)));
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        format!("sha256:{hex}")
    }

    /// Why a card is refused whose credential has passed every other check, or
    /// None. `passport` is what the guard says about that credential.
    ///
    /// A signer that the policy names may sign any card with plain addresses.
    /// Everyone else must own each address in it, as a `did:web` owns its host,
    /// or hold a grant for it that starts at a trusted root.
    pub fn problem(&self, passport: &Value, trust: &TrustPolicy) -> Option<CardProblem> {
        if passport["intent"]["cardDigest"].as_str() != Some(&self.digest()) {
            return Some(CardProblem::Changed);
        }
        let odd = |url: &Value, called| called && !url.as_str().is_some_and(is_plain_address);
        if let Some(place) = self.find(&odd) {
            return Some(CardProblem::Address(place));
        }
        let Some(signer) = passport["issuer"].as_str() else {
            return Some(CardProblem::UntrustedIssuer(None));
        };
        let listed = |all: &[String], did: &str| all.iter().any(|d| d == did);
        let named = listed(&trust.issuers, signer) || trust.key(signer).is_some();
        if named || listed(&trust.roots, signer) {
            return None;
        }
        let chain = passport["delegationChain"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        let root = chain.first().and_then(|grant| grant["issuer"].as_str());
        let counts =
            trust.delegates_accepted() && root.is_some_and(|did| listed(&trust.roots, did));
        let grants = if counts { chain } else { &[] };
        // The first address that is not the signer's, as it is written.
        let found = core::cell::RefCell::new(Value::Null);
        let is_foreign = |url: &Value, _| {
            let foreign = !url.as_str().is_some_and(|url| {
                let granted =
                    !grants.is_empty() && grants.iter().all(|g| covers(&g["intent"], url));
                granted || owns(signer, url)
            });
            if foreign {
                *found.borrow_mut() = url.clone();
            }
            foreign
        };
        match self.find(&is_foreign) {
            None if counts || self.url().is_some() => None,
            None => Some(CardProblem::UntrustedIssuer(None)),
            Some(place) if counts || self.url().is_some_and(|url| owns(signer, url)) => {
                // With no grant, an address that is not https shows nobody's
                // ownership, so it is refused as not plain, as in Python.
                let https = found.borrow().as_str().is_some_and(is_https_address);
                match counts || https {
                    true => Some(CardProblem::Foreign(place)),
                    false => Some(CardProblem::NotHttps(place)),
                }
            }
            Some(place) => Some(CardProblem::UntrustedIssuer(Some(place))),
        }
    }

    /// The address the card speaks for: its `url` (A2A 0.x), else the first one
    /// in its list (A2A 1.0).
    fn url(&self) -> Option<&str> {
        let first = |name| self.0.get(name)?.as_array()?.first();
        let listed = || first("supportedInterfaces").or_else(|| first("supported_interfaces"));
        text(self.0.get("url")).or_else(|| text(listed()?.get("url")))
    }

    /// The place of the first address that `wanted` picks, of all those in the
    /// card where the agent may be called: its `url`, the one of each
    /// interface, and any address in a member A2A does not have. `wanted` gets
    /// the address, and whether A2A has callers read it. An interface that
    /// names no address counts with null.
    fn find(&self, wanted: Wanted) -> Option<String> {
        let mut walk = Walk {
            place: String::new(),
            wanted,
        };
        walk.card(&self.0).then_some(walk.place)
    }
}

type Wanted<'a> = &'a dyn Fn(&Value, bool) -> bool;

/// A walk through a card, up to the first address that is wanted. Each step
/// says whether it was found. Then `place` is where the walk stands.
struct Walk<'a> {
    place: String,
    wanted: Wanted<'a>,
}

impl Walk<'_> {
    /// Takes one step further in, and back when nothing is found there.
    fn at(&mut self, step: &str, look: impl FnOnce(&mut Self) -> bool) -> bool {
        let before = self.place.len();
        self.place.push_str(step);
        let found = look(self);
        if !found {
            self.place.truncate(before);
        }
        found
    }

    fn card(&mut self, card: &Map<String, Value>) -> bool {
        card.iter().any(|(name, value)| {
            self.at(name, |walk| match folded(name).as_str() {
                "url" => !value.is_null() && value != "" && (walk.wanted)(value, true),
                "supportedinterfaces" | "additionalinterfaces" => match value {
                    Value::Null => false,
                    Value::Array(list) => list
                        .iter()
                        .enumerate()
                        .any(|(i, entry)| walk.at(&format!("[{i}]"), |walk| walk.interface(entry))),
                    _ => (walk.wanted)(&Value::Null, true),
                },
                member => walk.others(member, value),
            })
        })
    }

    fn interface(&mut self, entry: &Value) -> bool {
        let mut named = false;
        for (name, value) in entry.as_object().into_iter().flatten() {
            let member = folded(name);
            let is_url = member == "url";
            named |= is_url;
            let look = |walk: &mut Self| match is_url {
                true => (walk.wanted)(value, true),
                false => walk.others(&member, value),
            };
            if self.at(&format!(".{name}"), look) {
                return true;
            }
        }
        !named && self.at(".url", |walk| (walk.wanted)(&Value::Null, true))
    }

    /// The addresses under a member where A2A has none.
    fn others(&mut self, member: &str, value: &Value) -> bool {
        if NOT_CALLED.contains(&member) {
            return false;
        }
        match value {
            Value::Object(inner) => inner.iter().any(|(name, value)| {
                self.at(&format!(".{name}"), |walk| {
                    walk.others(&folded(name), value)
                })
            }),
            Value::Array(list) => list
                .iter()
                .enumerate()
                .any(|(i, value)| self.at(&format!("[{i}]"), |walk| walk.others(member, value))),
            Value::String(text) => is_like_an_address(member, text) && (self.wanted)(value, false),
            _ => false,
        }
    }
}

/// The members whose addresses are not where the agent is called, so they may be
/// anybody's: who runs the agent, its documents, where a caller logs in, which
/// extensions it uses, and text for people. As [`folded`] writes them.
const NOT_CALLED: [&str; 23] = [
    "$schema",
    "@context",
    "authentication",
    "defaultinputmodes",
    "defaultoutputmodes",
    "description",
    "documentationurl",
    "examples",
    "extensions",
    "iconurl",
    "inputmodes",
    "name",
    "outputmodes",
    "preferredtransport",
    "protocolversion",
    "provider",
    "security",
    "securityrequirements",
    "securityschemes",
    "signatures",
    "tags",
    "version",
    "vouchcredential",
];

/// A member's name as the loosest reader takes it. Some do not look at capitals,
/// and some know `supported_interfaces` too.
fn folded(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        match c {
            '_' | '-' => {}
            // The other ways to write plain letters.
            '\u{17f}' => out.push('s'),
            '\u{df}' => out.push_str("ss"),
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
            c => out.push(c),
        }
    }
    out
}

/// Whether a program could take `text` for an address: it starts like one, or
/// it is one word in a member with a name such as `endpoint`.
fn is_like_an_address(member: &str, text: &str) -> bool {
    // What readers of addresses drop.
    let text = text.replace(['\t', '\r', '\n'], "");
    let text = text.trim_matches(|c| c <= ' ');
    let names = ["url", "urls", "uri", "uris", "endpoint", "endpoints"];
    if names.iter().any(|n| member.ends_with(n)) && !text.is_empty() && !text.contains(py_space) {
        return true;
    }
    let slashes = |t: &str| t.chars().take_while(|c| matches!(c, '/' | '\\')).count() >= 2;
    let Some((scheme, rest)) = text.split_once(':') else {
        return slashes(text);
    };
    // Four letters that count as i, k and s when capitals do not matter.
    let letter = |c: char| c.is_ascii_alphabetic() || "\u{130}\u{131}\u{17f}\u{212a}".contains(c);
    let mut letters = scheme.chars();
    let is_scheme = letters.next().is_some_and(letter)
        && letters.all(|c| letter(c) || c.is_ascii_digit() || "+.-".contains(c));
    let known = ["http", "https", "ws", "wss", "grpc", "grpcs"];
    slashes(text)
        || (is_scheme && slashes(rest))
        || (known.contains(&folded(scheme).as_str())
            && rest.starts_with(|c: char| !py_space(c))
            && !scheme.contains(['_', '-']))
}

/// A text that is there and not empty.
fn text(value: Option<&Value>) -> Option<&str> {
    value?.as_str().filter(|t| !t.is_empty())
}

/// Whether the did:web `did` speaks for the address `url`: it is the DID of
/// that host, or of a path on it that the address lies under.
/// `did:web:acme.example:billing` owns `https://acme.example/billing/v1`.
fn owns(did: &str, url: &str) -> bool {
    let (Ok(owner), Some((host, path))) = (parse_did_web(did), read_address(url)) else {
        return false;
    };
    let owner_path: Option<Vec<_>> = owner.segments.iter().map(|s| path_part(s)).collect();
    // The host as the DID writes it, with its port.
    did.split(':').nth(2) == Some(host.as_str())
        && owner_path.is_some_and(|under| path.starts_with(&under))
}

/// Whether a grant's target takes in `url`: it is that address, or a list that
/// has it. A grant with no target covers what the grant before it does.
fn covers(intent: &Value, url: &str) -> bool {
    match intent.as_object().map(|intent| intent.get("target")) {
        None => false,
        Some(None) => true,
        Some(Some(Value::Array(list))) => list.iter().any(|target| target == url),
        Some(Some(target)) => target == url,
    }
}

/// An address cut in parts that every reader cuts the same way.
struct Plain<'a> {
    https: bool,
    host: &'a str,
    port: Option<u16>,
    /// The path and the query. Empty, or from a `/` on.
    rest: &'a str,
}

impl<'a> Plain<'a> {
    /// `https://`, a host, maybe a port, and maybe a path with a query: visible
    /// ASCII only, with no user name, no `#` and no backslash. On this computer
    /// `http://` will do, and so will a host and a port alone, as gRPC takes
    /// them. None for anything else.
    fn read(url: &'a str) -> Option<Self> {
        if !url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\\#".contains(&b))
        {
            return None;
        }
        let (scheme, after) = match url.split_once("://") {
            Some((scheme, after)) => (Some(scheme), after),
            None => (None, url),
        };
        let https = scheme.is_some_and(|s| s.eq_ignore_ascii_case("https"));
        let http = scheme.is_some_and(|s| s.eq_ignore_ascii_case("http"));
        let (place, rest) = after.split_at(after.find('/').unwrap_or(after.len()));
        // The colons in an IPv6 address stand inside of its brackets.
        let name_end = place.find(']').map_or(0, |at| at + 1);
        let (host, port) = match place[name_end..].find(':').map(|at| at + name_end) {
            Some(at) => (&place[..at], Some(port_number(&place[at + 1..])?)),
            None => (place, None),
        };
        let here = host_kind(host)?;
        let bare = scheme.is_none() && port.is_some() && rest.is_empty();
        (https || (here && (http || bare))).then_some(Plain {
            https,
            host,
            port,
            rest,
        })
    }
}

fn port_number(text: &str) -> Option<u16> {
    let digits = text.bytes().all(|b| b.is_ascii_digit());
    (digits && !text.starts_with('0')).then(|| text.parse().ok())?
}

/// Whether a host is this computer. None for one that readers could take for
/// two hosts: it is a name of letters, digits, `.`, `-` and `_`, an IPv4 address
/// in its usual form, or an IPv6 address in brackets.
fn host_kind(host: &str) -> Option<bool> {
    if let Some(inside) = host.strip_prefix('[') {
        let address: Ipv6Addr = inside.strip_suffix(']')?.parse().ok()?;
        return Some(address.is_loopback());
    }
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-_".contains(&b);
    let is_label = |l: &str| (1..64).contains(&l.len()) && l.bytes().all(allowed);
    if host.len() > 253 || !host.split('.').all(is_label) {
        return None;
    }
    let last = host.rsplit('.').next()?.to_ascii_lowercase();
    let is_number = match last.strip_prefix("0x") {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => last.bytes().all(|b| b.is_ascii_digit()),
    };
    if is_number {
        // Some readers take 127.1 and 0x7f.1 for 127.0.0.1.
        let address: Ipv4Addr = host.parse().ok()?;
        return Some(address.is_loopback());
    }
    Some(host.eq_ignore_ascii_case("localhost"))
}

/// Whether every reader takes `url` for the same address.
/// Whether an address is plain (see [`is_plain_address`]) and starts with
/// `https://`: the only kind a did:web speaks for.
fn is_https_address(url: &str) -> bool {
    is_plain_address(url)
        && url
            .get(..8)
            .is_some_and(|start| start.eq_ignore_ascii_case("https://"))
}

fn is_plain_address(url: &str) -> bool {
    Plain::read(url).is_some()
}

/// The host of a plain https address, as a did:web writes it, and the parts of
/// its path, decoded. None when a part could lead to another place.
fn read_address(url: &str) -> Option<(String, Vec<String>)> {
    let url = Plain::read(url).filter(|url| url.https)?;
    let mut host = url.host.to_ascii_lowercase();
    if let Some(port) = url.port.filter(|port| *port != 443) {
        host.push_str(&format!("%3A{port}"));
    }
    let path = url.rest.split('?').next()?;
    let path = path.strip_suffix('/').unwrap_or(path);
    let parts: Option<Vec<_>> = path.split('/').skip(1).map(path_part).collect();
    Some((host, parts?))
}

/// One part of a path, decoded. None when some server could take it for more
/// than one part, or for a way out: a `.` or a `..` (also before a `;`), a
/// slash, a control character, an escape inside an escape, or bytes that are no
/// letter.
fn path_part(part: &str) -> Option<String> {
    let bytes = decoded(part.as_bytes());
    let part = String::from_utf8_lossy(&bytes);
    let read: String = part.chars().map(|c| as_read(c).unwrap_or(c)).collect();
    let name = read.split(';').next()?.trim_matches(py_space);
    let odd = |c: char| c.is_ascii_control() || "/\\%\u{fffd}".contains(c);
    let leads_out = matches!(name, "" | "." | "..") || read.contains(odd);
    (!leads_out).then(|| part.into_owned())
}

/// The plain mark that some programs read in place of `c`.
fn as_read(c: char) -> Option<char> {
    match c {
        '\u{2024}' | '\u{2025}' | '\u{fe30}' | '\u{fe52}' | '\u{ff0e}' => Some('.'),
        '\u{37e}' | '\u{fe14}' | '\u{fe54}' | '\u{ff1b}' => Some(';'),
        '\u{2100}' | '\u{2101}' | '\u{2105}' | '\u{2106}' | '\u{ff0f}' => Some('/'),
        '\u{fe68}' | '\u{ff3c}' => Some('\\'),
        '\u{fe6a}' | '\u{ff05}' => Some('%'),
        _ => None,
    }
}

/// `text` with each `%XX` read as the byte it stands for. A `%` that starts no
/// escape stays.
fn decoded(text: &[u8]) -> Vec<u8> {
    let hex = |at: usize| {
        let digit = char::from(*text.get(at)?).to_digit(16)?;
        u8::try_from(digit).ok()
    };
    let (mut out, mut at) = (Vec::with_capacity(text.len()), 0);
    while at < text.len() {
        let escape = (text[at] == b'%').then(|| Some(hex(at + 1)? * 16 + hex(at + 2)?));
        out.push(escape.flatten().unwrap_or(text[at]));
        at += if escape.flatten().is_some() { 3 } else { 1 };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_address_is_read_in_one_way() {
        for url in [
            "https://a.example",
            "HTTPS://A.Example:443/x?y=//&z=@",
            "https://a_b.example/?x",
            "https://8.8.8.8/",
            "https://[2001:db8::1]:8443/",
            "https://a.example/%zz/../x",
            "http://localhost:3000/x",
            "http://127.0.0.2/",
            "http://[0:0::1]/",
            "LOCALHOST:50051",
            "[::1]:50051",
        ] {
            assert!(is_plain_address(url), "{url}");
        }
        for url in [
            "",
            "a.example",
            "a.example:443",
            "localhost",
            "localhost:1/x",
            "http://a.example/",
            "http://localhost.a.example/",
            "ftp://localhost/",
            "://localhost:1",
            "https:/a.example/",
            "https:///x",
            " https://a.example/",
            "https://a.example/ ",
            "https://a.exa\tmple/",
            "https://a.example\\@b.example/",
            "https://a.example/b\\c",
            "https://a.example/#x",
            "https://a.example?x",
            "https://a.example/caf\u{e9}",
            "https://user@a.example/",
            "https://a.example@b.example/",
            "https://b.example:443@a.example/",
            "https://%61.example/",
            "https://a.example./",
            "https://a..example/",
            "https://a.example:/",
            "https://a.example:0/",
            "https://a.example:0443/",
            "https://a.example:65536/",
            "https://a.example:+443/",
            "https://a.example:443:443/",
            "https://127.1/",
            "https://a.0x7f/",
            "https://127.0.0.01/",
            "https://2130706433/",
            "https://[::1/",
            "https://[::1]x/",
            "https://x[::1]/",
            "https://[127.0.0.1]/",
            "https://::1/",
        ] {
            assert!(!is_plain_address(url), "{url}");
        }
    }

    #[test]
    fn a_text_that_a_program_could_call_is_like_an_address() {
        for (member, text) in [
            ("x", "https://a.example"),
            ("x", " \u{1}HT\ntps:a.example"),
            ("x", "http\u{17f}:a"),
            ("x", "grpc:a"),
            ("x", "a+b.c-1:/\\a"),
            ("x", "\\/a.example"),
            ("mirrorurl", "a.example"),
            ("endpoints", "50051"),
        ] {
            assert!(is_like_an_address(member, text), "{member} {text:?}");
        }
        for (member, text) in [
            ("x", "a.example"),
            ("x", "/a/b"),
            ("x", "http: see below"),
            ("x", "note: //a"),
            ("x", "1a://b"),
            ("x", "see https://a.example"),
            ("url", " "),
            ("url", "not one"),
        ] {
            assert!(!is_like_an_address(member, text), "{member} {text:?}");
        }
    }

    #[test]
    fn a_name_is_folded_as_the_loosest_reader_folds_it() {
        for name in [
            "supportedInterfaces",
            "Supported_Interfaces",
            "\u{17f}UPPORTED-interfaces",
        ] {
            assert_eq!(folded(name), "supportedinterfaces");
        }
        assert_eq!(folded("\u{212a}\u{df}\u{fb01}"), "kssfi");
    }

    #[test]
    fn a_did_owns_its_host_and_what_lies_under_its_path() {
        for (did, url, yes) in [
            ("did:web:a.example", "https://a.example/any/where", true),
            ("did:web:a.example:x", "https://a.example/x", true),
            ("did:web:a.example:x", "https://a.example/x/y?z", true),
            ("did:web:a.example:x", "https://a.example/xy", false),
            ("did:web:a.example:x", "https://a.example/", false),
            ("did:web:a.example:x:y", "https://a.example/x", false),
            ("did:web:a.example%3A8443", "https://a.example:8443/", true),
            ("did:web:a.example", "https://a.example:8443/", false),
            ("did:web:a.example%3A8443", "https://a.example/", false),
            ("did:web:a.example", "https://b.a.example/", false),
            ("did:web:b.a.example", "https://a.example/", false),
            ("did:web:a.example", "https://a.example@b.example/", false),
            ("did:web:a.example", "https://user@a.example/", false),
            ("did:web:a.example", "https://%61.example/", false),
            ("did:web:a.example", "https://a.example./", false),
            ("did:web:a.example:%FF", "https://a.example/%FE", false),
            (
                "did:web:a.example:caf%C3%A9",
                "https://a.example/caf%c3%a9/x",
                true,
            ),
            ("did:web:a.example", "https://a.example/x/..?y", false),
            ("did:web:a.example", "https://a.example/x/%2e%2E/y", false),
            (
                "did:web:a.example",
                "https://a.example/x/%EF%BC%8E./y",
                false,
            ),
            (
                "did:web:a.example",
                "https://a.example/x/%E2%80%A5/y",
                false,
            ),
            ("did:web:a.example", "https://a.example/x%EF%BC%8Fy", false),
            ("did:web:a.example", "https://a.example/x/.%252e/y", false),
            ("did:web:a.example", "https://a.example/x/..;v=1/y", false),
            ("did:web:a.example", "https://a.example/x/%20../y", false),
            ("did:web:a.example", "https://a.example/x%2fy", false),
            ("did:web:a.example", "https://a.example/x%5cy", false),
            ("did:web:a.example", "https://a.example//x", false),
            ("did:web:a.example", "https://a.example/x//", false),
            ("did:web:a.example", "https://a.example/x%00", false),
            ("did:web:a.example", "http://a.example/", false),
            ("did:key:z6Mk", "https://a.example/", false),
            ("did:webvh:x:a.example", "https://a.example/", false),
        ] {
            assert_eq!(owns(did, url), yes, "{did} {url}");
        }
    }
}
