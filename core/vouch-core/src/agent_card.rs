//! An A2A Agent Card: the credential on it, the call it stands for, and
//! whether the one who signed it may speak for the card.
//!
//! An Agent Card is the page where an agent says what it does and at which
//! address to reach it. Its `vouchCredential` member holds a credential over
//! the rest of the card. On a card that declares the extension [`A2A_EXTENSION_URI`]
//! that member sits in the `params` of the declaration, where A2A wants data
//! that is not its own. The guard checks that credential like any other. Three
//! questions come after that: is this the card that was signed, does every
//! program read its addresses the same way, and do they belong to the signer?

use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::authority_state::parse_json_no_duplicates;
use crate::did_web::{parse_did_web, py_space};
use crate::error::Result;
use crate::grant_chain::{py_repr, py_repr_str};
use crate::guard::{
    DETAIL_NOT_JSON, DETAIL_NOT_OBJECT, REASON_MISMATCH, REASON_NOT_READABLE,
    REASON_UNTRUSTED_ISSUER,
};
use crate::jcs;
use crate::mcp_listing::ascii_only;
use crate::payee::nfkc_text;
use crate::payee_letters::DIGITS;
use crate::policy::TrustPolicy;
use crate::py_printable::cut;
use crate::rule_request::{object, refuse, refused, required, short_error, text_member};
use crate::value_match::word;

/// The member of a card that holds its credential.
pub const CARD_FIELD: &str = "vouchCredential";
/// The A2A extension a card declares to hold its credential in the `params` of
/// that declaration. It counts when it is written exactly so.
pub const A2A_EXTENSION_URI: &str =
    "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md";
/// The member of a card that holds the signatures A2A defines. They are made
/// over the credential too, so they come after it: on a card that declares the
/// extension the credential does not cover them.
const SIGNATURES: &str = "signatures";
/// What a card's credential says it does.
pub const CARD_ACTION: &str = "operate";
/// How long the credential of a card that declares the extension lasts when the
/// signer does not say: 30 days, the most that a guard takes.
pub const CARD_VALID_SECONDS: i64 = 30 * 24 * 60 * 60;
/// What a card's credential says it acts on.
pub const CARD_RESOURCE: &str = "a2a:agent-card";

/// The details of a refusal for the card itself.
pub const DETAIL_CARD_CHANGED: &str =
    "the card does not match its credential: it was changed after signing, or the credential was \
     signed for another card";
pub const DETAIL_CARD_ADDRESS: &str = "an address in the card is not a plain https address";
pub const DETAIL_CARD_FOREIGN: &str =
    "an address in the card does not belong to the agent that signed it";
/// The details of a refusal for a card that declares the extension.
pub const DETAIL_CARD_PLACE: &str =
    "the card must list the Vouch Protocol extension once, with its one credential in that \
     entry's params.vouchCredential and none at the top";
pub const DETAIL_CARD_SIGNATURES: &str =
    "the card's signatures are not written the way A2A writes them";

/// Why a card is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardProblem {
    /// Not JSON, or JSON that can be read in two ways, such as a member that
    /// is written twice.
    NotJson,
    /// JSON, but not an object.
    NotAnObject,
    /// It declares the extension twice, or it declares it and has a credential
    /// of its own next to it.
    Misplaced,
    /// It declares the extension, and its `signatures` hold something else than
    /// A2A puts there.
    Signatures,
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
            CardProblem::Misplaced => (REASON_NOT_READABLE, Some(DETAIL_CARD_PLACE), None),
            CardProblem::Signatures => (REASON_NOT_READABLE, Some(DETAIL_CARD_SIGNATURES), None),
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

    fn as_json(&self) -> Value {
        let (reason, detail, note) = self.refusal();
        json!({ "reason": reason, "detail": detail, "note": note })
    }
}

/// A card as it was read. One reading serves for every check.
pub struct AgentCard {
    card: Map<String, Value>,
    /// The entry of `capabilities.extensions` that declares the extension, and
    /// so holds the credential. None: the card itself holds it.
    entry: Option<usize>,
}

impl AgentCard {
    /// Reads the text of a card.
    pub fn read(text: &str) -> core::result::Result<Self, CardProblem> {
        match parse_json_no_duplicates(text) {
            Ok(Value::Object(card)) => {
                let entry = declared(&card)?;
                Ok(AgentCard { card, entry })
            }
            Ok(_) => Err(CardProblem::NotAnObject),
            Err(_) => Err(CardProblem::NotJson),
        }
    }

    /// The card's credential as it stands there.
    fn held(&self) -> Option<&Value> {
        match self.entry {
            None => self.card.get(CARD_FIELD),
            Some(entry) => self.card["capabilities"]["extensions"][entry]["params"].get(CARD_FIELD),
        }
    }

    /// The card's credential as text, or None when it has none.
    pub fn credential(&self) -> Option<String> {
        match self.held()? {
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
        let name = || text(self.card.get("name"));
        let url = self.url().and_then(|found| found.value.as_str());
        url.or_else(name).unwrap_or("a2a:agent")
    }

    /// The digest the credential must carry: of the whole card, but for the
    /// credential itself, and for the signatures of a card that declares the
    /// extension.
    pub fn digest(&self) -> String {
        let mut signed = self.card.clone();
        if let Some(entry) = self.entry {
            signed.shift_remove(SIGNATURES);
            let params = signed["capabilities"]["extensions"][entry].get_mut("params");
            if let Some(params) = params.and_then(Value::as_object_mut) {
                params.shift_remove(CARD_FIELD);
            }
        } else {
            signed.shift_remove(CARD_FIELD);
        }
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
        self.problem_for(passport, &CardTrust::of(trust))
    }

    fn problem_for(&self, passport: &Value, trust: &CardTrust) -> Option<CardProblem> {
        if passport["intent"]["cardDigest"].as_str() != Some(&self.digest()) {
            return Some(CardProblem::Changed);
        }
        if let Some((_, place)) = self.unreadable() {
            return Some(CardProblem::Address(place));
        }
        let Some(signer) = passport["issuer"].as_str() else {
            return Some(CardProblem::UntrustedIssuer(None));
        };
        if trust.names(signer) {
            return None;
        }
        let chain = passport["delegationChain"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        let root = chain.first().and_then(|grant| grant["issuer"].as_str());
        let counts = trust.delegates && root.is_some_and(|did| trust.is_root(did));
        let chain = if counts { chain } else { &[] };
        let grants: Vec<&Value> = chain.iter().map(|grant| &grant["intent"]).collect();
        match self.foreign(signer, &grants) {
            None if counts || self.url().is_some() => None,
            None => Some(CardProblem::UntrustedIssuer(None)),
            Some((found, place)) if counts || self.url().is_some_and(|url| url.is_of(signer)) => {
                // With no grant, an address that is not https shows nobody's
                // ownership, so it is refused as not plain.
                match counts || found.plain().is_some_and(|url| url.can_be_owned) {
                    true => Some(CardProblem::Foreign(place)),
                    false => Some(CardProblem::NotHttps(place)),
                }
            }
            Some((_, place)) => Some(CardProblem::UntrustedIssuer(Some(place))),
        }
    }

    /// The address the card speaks for: its `url` (A2A 0.x), else the first one
    /// in its list (A2A 1.0).
    fn url(&self) -> Option<Found<'_>> {
        let first = |name| self.card.get(name)?.as_array()?.first();
        let listed = || first("supportedInterfaces").or_else(|| first("supported_interfaces"));
        url_of(&self.card).or_else(|| url_of(listed()?.as_object()?))
    }

    /// The first thing callers read that is not a plain address, and its place.
    fn unreadable(&self) -> Option<(Found<'_>, String)> {
        self.find(true, |found| found.plain().is_none())
    }

    /// The first address that does not belong to `signer`, and its place. An
    /// address belongs to a did:web that speaks for it. Under `grants` that
    /// count, one that they all cover belongs to the signer too.
    fn foreign(&self, signer: &str, grants: &[&Value]) -> Option<(Found<'_>, String)> {
        let granted = |url: &str| grants.iter().all(|intent| covers(intent, url));
        self.find(false, |found| {
            let granted = !grants.is_empty() && found.value.as_str().is_some_and(granted);
            !granted && !found.is_of(signer)
        })
    }

    /// The first address that `wanted` picks, and its place, of all those in the
    /// card where the agent may be called: its `url`, the one of each
    /// interface, and any address in a member A2A does not have. With
    /// `called`, only those that A2A has callers read. An interface that
    /// names no address counts with null.
    fn find(&self, called: bool, wanted: impl Fn(&Found) -> bool) -> Option<(Found<'_>, String)> {
        let mut walk = Walk {
            place: String::new(),
            called_only: called,
            wanted: &wanted,
            found: None,
        };
        walk.card(&self.card);
        walk.found.map(|found| (found, walk.place))
    }
}

/// Whom a policy names, as the card checks ask.
struct CardTrust<'a> {
    /// The DIDs whose cards may hold any plain address, next to `roots`.
    named: Vec<&'a str>,
    roots: Vec<&'a str>,
    /// Whether a chain of grants from a root counts.
    delegates: bool,
}

impl<'a> CardTrust<'a> {
    fn of(trust: &'a TrustPolicy) -> Self {
        let kept = trust.keys.iter().map(|(did, _)| did);
        CardTrust {
            named: trust
                .issuers
                .iter()
                .chain(kept)
                .map(String::as_str)
                .collect(),
            roots: trust.roots.iter().map(String::as_str).collect(),
            delegates: trust.delegates_accepted(),
        }
    }

    fn is_root(&self, did: &str) -> bool {
        self.roots.contains(&did)
    }

    fn names(&self, did: &str) -> bool {
        self.named.contains(&did) || self.is_root(did)
    }
}

/// The `url` of a card or an interface, when it is a text and not empty.
fn url_of(holder: &Map<String, Value>) -> Option<Found<'_>> {
    text(holder.get("url"))?;
    Some(Found {
        value: &holder["url"],
        kind: url_kind(holder),
    })
}

/// What kind of address the `url` of a card or an interface is. It is one for
/// gRPC when A2A's own member says so, and none of them says something else.
fn url_kind(holder: &Map<String, Value>) -> Kind {
    let names = [
        "protocolBinding",
        "protocol_binding",
        "transport",
        "preferredTransport",
        "preferred_transport",
    ];
    let mut says = names.iter().filter_map(|name| holder.get(*name)).peekable();
    match says.peek().is_some() && says.all(|binding| binding == "GRPC") {
        true => Kind::Grpc,
        false => Kind::Address,
    }
}

/// The entries of `capabilities.extensions` that declare the extension.
fn declarations(card: &Map<String, Value>) -> Vec<usize> {
    let entries = card.get("capabilities").and_then(|c| c.get("extensions"));
    let entries = entries.and_then(Value::as_array).into_iter().flatten();
    entries
        .enumerate()
        .filter(|(_, entry)| entry.get("uri").is_some_and(|uri| uri == A2A_EXTENSION_URI))
        .map(|(at, _)| at)
        .collect()
}

/// The entry that declares the extension, or None when no entry does. A card
/// that declares it holds one credential, there.
fn declared(card: &Map<String, Value>) -> core::result::Result<Option<usize>, CardProblem> {
    let at = declarations(card);
    let Some(entry) = at.first() else {
        return Ok(None);
    };
    if at.len() > 1 || card.contains_key(CARD_FIELD) {
        return Err(CardProblem::Misplaced);
    }
    if !card.get(SIGNATURES).is_none_or(are_signatures) {
        return Err(CardProblem::Signatures);
    }
    if card.values().any(|value| inexact(value).is_some()) {
        return Err(CardProblem::NotJson);
    }
    // Only an object holds a credential here, and never its text.
    let held = &card["capabilities"]["extensions"][*entry]["params"][CARD_FIELD];
    if !held.is_null() && !held.is_object() {
        return Err(CardProblem::NotAnObject);
    }
    Ok(Some(*entry))
}

/// The first number in `value` that is too large for every program to read it
/// the same: above 2^53 - 1 some keep each digit, and some the nearest number
/// that they can hold.
fn inexact(value: &Value) -> Option<&Value> {
    const LARGEST: f64 = 9_007_199_254_740_991.0;
    match value {
        Value::Number(n) => n
            .as_f64()
            .is_none_or(|n| n.abs() > LARGEST)
            .then_some(value),
        Value::Array(list) => list.iter().find_map(inexact),
        Value::Object(members) => members.values().find_map(inexact),
        _ => None,
    }
}

/// Whether `value` is what A2A has in `signatures`, and no more: a list of
/// objects, each with the texts `protected` and `signature`, and maybe the
/// object `header`. The credential does not cover it, so nothing else may hide
/// there.
fn are_signatures(value: &Value) -> bool {
    let is_one = |one: &Map<String, Value>| {
        one.get("protected").is_some_and(Value::is_string)
            && one.get("signature").is_some_and(Value::is_string)
            && one.iter().all(|(name, value)| match name.as_str() {
                "protected" | "signature" => true,
                "header" => value.is_object(),
                _ => false,
            })
    };
    let all = |list: &Vec<Value>| list.iter().all(|one| one.as_object().is_some_and(is_one));
    value.as_array().is_some_and(all)
}

/// What stands at a place where callers read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Address,
    /// The address of an interface that speaks gRPC, where a host and a port
    /// will do, as A2A writes them.
    Grpc,
    /// A member that must be a list of interfaces, and is not one.
    List,
    /// The tenant of an interface that is not one plain name.
    Tenant,
}

/// One address in a card.
struct Found<'a> {
    value: &'a Value,
    kind: Kind,
}

impl<'a> Found<'a> {
    /// The address, when it is a plain one.
    fn plain(&self) -> Option<Plain<'a>> {
        match self.kind {
            Kind::Address => Plain::read(self.value.as_str()?, false),
            Kind::Grpc => Plain::read(self.value.as_str()?, true),
            Kind::List | Kind::Tenant => None,
        }
    }

    /// Whether the did:web `did` speaks for it.
    fn is_of(&self, did: &str) -> bool {
        self.plain().is_some_and(|url| owns(did, &url))
    }
}

/// A walk through a card, up to the first address that is wanted. Each step
/// says whether it was found. Then `place` is where the walk stands.
struct Walk<'a, 'w> {
    place: String,
    /// Only what A2A has callers read: the `url` and the interfaces.
    called_only: bool,
    wanted: &'w dyn Fn(&Found) -> bool,
    found: Option<Found<'a>>,
}

impl<'a> Walk<'a, '_> {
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

    fn see(&mut self, value: &'a Value, kind: Kind) -> bool {
        let found = Found { value, kind };
        let wanted = (self.wanted)(&found);
        if wanted {
            self.found = Some(found);
        }
        wanted
    }

    fn card(&mut self, card: &'a Map<String, Value>) -> bool {
        card.iter().any(|(name, value)| {
            self.at(name, |walk| match folded(name).as_str() {
                "url" => !value.is_null() && value != "" && walk.see(value, url_kind(card)),
                "supportedinterfaces" | "additionalinterfaces" => match value {
                    Value::Null => false,
                    Value::Array(list) => walk.each(list, |walk, entry| walk.interface(entry)),
                    _ => walk.see(value, Kind::List),
                },
                _ => walk.member(CARD, name, value),
            })
        })
    }

    fn each(
        &mut self,
        list: &'a [Value],
        mut look: impl FnMut(&mut Self, &'a Value) -> bool,
    ) -> bool {
        list.iter()
            .enumerate()
            .any(|(i, value)| self.at(&format!("[{i}]"), |walk| look(walk, value)))
    }

    fn interface(&mut self, entry: &'a Value) -> bool {
        let mut named = false;
        let kind = entry.as_object().map_or(Kind::Address, url_kind);
        for (name, value) in entry.as_object().into_iter().flatten() {
            let member = folded(name);
            named |= member == "url";
            let look = |walk: &mut Self| match member.as_str() {
                "url" => walk.see(value, kind),
                // A client writes it into the path of the address it calls.
                "tenant" => !is_plain_tenant(value) && walk.see(value, Kind::Tenant),
                _ => walk.member(INTERFACE, name, value),
            };
            if self.at(&format!(".{name}"), look) {
                return true;
            }
        }
        !named && self.at(".url", |walk| walk.see(&Value::Null, Kind::Address))
    }

    /// The addresses in one member of an object A2A defines, whose members A2A
    /// gives the `shapes`. A member A2A names there is set aside when it holds
    /// what A2A puts there. Anything else is read at any depth.
    fn member(&mut self, shapes: Shapes, name: &str, value: &'a Value) -> bool {
        if self.called_only {
            return false;
        }
        match (shape_of(shapes, name), value) {
            (Some(Shape::Object(inside)), Value::Object(inner)) => self.members(inside, inner),
            (Some(Shape::Objects(inside)), Value::Array(list)) => {
                self.each(list, |walk, entry| match entry {
                    Value::Object(inner) => walk.members(inside, inner),
                    _ => walk.others(name, entry),
                })
            }
            (Some(shape), value) if shape.holds(value) => false,
            _ => self.others(name, value),
        }
    }

    fn members(&mut self, shapes: Shapes, object: &'a Map<String, Value>) -> bool {
        object.iter().any(|(name, value)| {
            self.at(&format!(".{name}"), |walk| walk.member(shapes, name, value))
        })
    }

    /// The addresses under a member A2A does not define, at any depth.
    fn others(&mut self, name: &str, value: &'a Value) -> bool {
        match value {
            Value::Object(inner) => inner
                .iter()
                .any(|(name, value)| self.at(&format!(".{name}"), |walk| walk.others(name, value))),
            Value::Array(list) => self.each(list, |walk, value| walk.others(name, value)),
            Value::String(text) => is_address(name, text) && self.see(value, Kind::Address),
            _ => false,
        }
    }
}

/// What A2A puts in a member.
#[derive(Clone, Copy)]
enum Shape {
    Text,
    /// A list of texts.
    Texts,
    /// One of the few members that A2A leaves free.
    Any,
    /// An object with these members.
    Object(Shapes),
    /// A list of objects, each one with these members.
    Objects(Shapes),
}

type Shapes = &'static [(&'static str, Shape)];

impl Shape {
    fn holds(self, value: &Value) -> bool {
        match self {
            Shape::Text => value.is_string(),
            Shape::Texts => value
                .as_array()
                .is_some_and(|list| list.iter().all(Value::is_string)),
            Shape::Any => true,
            Shape::Object(_) | Shape::Objects(_) => false,
        }
    }
}

// The members A2A defines whose addresses are not where the agent is called, so
// they may be anybody's: who runs the agent, its documents, where a caller logs
// in, which extensions it uses, and text for people. A member is set aside only
// under the name A2A gives it, in the place A2A defines it, and only when it
// holds what A2A puts there. Anything else in it is read as a member of the
// card's own.

/// The card itself, next to its url and its interfaces.
const CARD: Shapes = &[
    ("$schema", Shape::Text),
    ("@context", Shape::Any),
    ("authentication", Shape::Any),
    (
        "capabilities",
        Shape::Object(&[("extensions", Shape::Objects(EXTENSION))]),
    ),
    ("defaultInputModes", Shape::Texts),
    ("defaultOutputModes", Shape::Texts),
    ("description", Shape::Text),
    ("documentationUrl", Shape::Text),
    ("iconUrl", Shape::Text),
    ("name", Shape::Text),
    ("preferredTransport", Shape::Text),
    ("protocolVersion", Shape::Text),
    // Who runs the agent: its name and its website.
    (
        "provider",
        Shape::Object(&[("organization", Shape::Text), ("url", Shape::Text)]),
    ),
    ("security", Shape::Any),
    ("securityRequirements", Shape::Any),
    ("securitySchemes", Shape::Any),
    (SIGNATURES, Shape::Any),
    ("skills", Shape::Objects(SKILL)),
    ("version", Shape::Text),
    (CARD_FIELD, Shape::Any),
];

/// An extension the agent uses: its URI names it, and it is anybody's.
const EXTENSION: Shapes = &[
    ("description", Shape::Text),
    ("params", Shape::Any),
    ("uri", Shape::Text),
];

/// How an interface is spoken to. A binding may be named by a URI.
const INTERFACE: Shapes = &[
    ("protocolBinding", Shape::Text),
    ("protocolVersion", Shape::Text),
    ("transport", Shape::Text),
];

/// A skill: text and lists of text for people, and who may use it.
const SKILL: Shapes = &[
    ("description", Shape::Text),
    ("examples", Shape::Texts),
    ("id", Shape::Text),
    ("inputModes", Shape::Texts),
    ("name", Shape::Text),
    ("outputModes", Shape::Texts),
    ("security", Shape::Any),
    ("securityRequirements", Shape::Any),
    ("tags", Shape::Texts),
];

/// The shape of the member with this very name, as A2A writes it or in
/// snake_case, as A2A's own Python programs write it. The credential has the
/// one name that the digest leaves out.
fn shape_of(shapes: Shapes, name: &str) -> Option<Shape> {
    let is_named =
        |known: &str| known == name || (known != CARD_FIELD && snake_case(known) == name);
    shapes
        .iter()
        .find(|(known, _)| is_named(known))
        .map(|(_, shape)| *shape)
}

fn snake_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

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

/// Whether a tenant adds one piece to the path, and no more: a name with no
/// slash, backslash, `%`, `;`, `:`, `@`, `?`, `#` or blank, and not `..`. With
/// no `:`, no reader takes its start for a scheme. Null and the empty text say
/// there is no tenant.
fn is_plain_tenant(value: &Value) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._~!$&'()*+,=-".contains(&b);
    match value {
        Value::Null => true,
        Value::String(t) => t.is_empty() || (t.bytes().all(allowed) && !is_dots(t)),
        _ => false,
    }
}

fn is_dots(text: &str) -> bool {
    text.bytes().all(|b| b == b'.')
}

/// Whether text in a member A2A does not define is an address: it starts as one,
/// whatever follows (a reader escapes a blank and calls the host anyway), its
/// first word is a named host and a port, it is a host and a port with nothing
/// after it, or it has no blank and its member's name says it is one.
fn is_address(member: &str, text: &str) -> bool {
    // Unseen marks, tabs and line breaks are dropped anywhere, and blanks at
    // either end, as the loosest readers of addresses drop them.
    let text: String = nfkc_text(text)
        .chars()
        .filter(|c| !is_unseen(*c) && !"\t\r\n".contains(*c))
        .collect();
    let text = text.trim_matches(|c: char| py_space(c) || c.is_control());
    let Some(first) = text.split(py_space).next().filter(|word| !word.is_empty()) else {
        return false;
    };
    let alone = first.len() == text.len();
    starts_as_address(text)
        || match host_before_port(first) {
            Some(Host::Name) => true,
            // Numbers in prose (`1.5:1 is the ratio`) or a time (`12:30`) are no
            // address: a reader takes them only alone.
            Some(Host::Number) if alone => true,
            _ => alone && names_an_address(member),
        }
}

/// The marks that no one sees (Unicode's class Cf), such as a soft hyphen.
fn is_unseen(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
        | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
        | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}

/// The letter as readers take it that do not look at capitals. Two letters
/// count as an `i` to some of them.
fn small(c: char) -> char {
    match c {
        '\u{130}' | '\u{131}' => 'i',
        c => c.to_ascii_lowercase(),
    }
}

/// The scheme that `text` starts with, small, and what follows its `:`.
fn scheme_of(text: &str) -> Option<(String, &str)> {
    let (scheme, rest) = text.split_once(':')?;
    let scheme: String = scheme.chars().map(small).collect();
    let mut letters = scheme.chars();
    let is_scheme = letters.next().is_some_and(|c| c.is_ascii_lowercase())
        && letters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c));
    is_scheme.then_some((scheme, rest))
}

/// Text that starts as an address does, whatever its member is called: a web,
/// WebSocket or gRPC scheme, a gRPC name, any scheme with `//`, or `//` alone.
fn starts_as_address(text: &str) -> bool {
    let slashes = |t: &str| t.chars().take_while(|c| matches!(c, '/' | '\\')).count() >= 2;
    let known = [
        "http", "https", "ws", "wss", "grpc", "grpcs", "dns", "ipv4", "ipv6",
    ];
    slashes(text)
        || scheme_of(text).is_some_and(|(scheme, rest)| {
            let called = known.contains(&scheme.as_str());
            slashes(rest) || (called && rest.starts_with(|c: char| !py_space(c)))
        })
}

/// How a host is written that stands before a port.
enum Host {
    /// A name that ends in a word (`agents.acme.com`), `localhost`, or an IPv6
    /// address in brackets.
    Name,
    /// An IPv4 address in any form a reader takes: `192.0.2.7`, one whole
    /// number (`16843009`) or hex (`0x01010101`).
    Number,
}

/// The host in a word such as `agents.acme.com:443`, as gRPC takes them: maybe a
/// scheme or a user name in front, maybe a path behind.
fn host_before_port(word: &str) -> Option<Host> {
    let after_scheme = scheme_of(word).map(|(_, rest)| rest);
    let starts = [Some(word), after_scheme].into_iter().flatten();
    starts
        .flat_map(|start| {
            let user = |at: &(&str, &str)| !at.0.contains(['/', '\\', '?', '#']);
            let after_user = start.split_once('@').filter(user).map(|(_, rest)| rest);
            [Some(start), after_user].into_iter().flatten()
        })
        .find_map(host_and_port)
}

fn host_and_port(text: &str) -> Option<Host> {
    // The colons in an IPv6 address stand inside of its brackets.
    let bracket = text.starts_with('[').then(|| text.find(']')).flatten();
    let end = bracket.map_or_else(|| text.find(':'), |at| Some(at + 1))?;
    let port = text[end..].strip_prefix(':')?;
    let port = port.split(['/', '\\', '?', '#']).next()?;
    if !(1..=5).contains(&port.len()) || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let host: String = text[..end].chars().map(small).collect();
    if bracket.is_some() {
        return (host.len() > 2).then_some(Host::Name);
    }
    if host == "localhost" || is_host_name(&host) {
        return Some(Host::Name);
    }
    calls_a_computer(&host).then_some(Host::Number)
}

/// Whether a host is a name of two parts or more that ends in a word.
fn is_host_name(host: &str) -> bool {
    let dots = ['.', '\u{3002}'];
    let host = host.strip_suffix(dots).unwrap_or(host);
    let Some(at) = host.rfind(dots) else {
        return false;
    };
    let last = host[at..].trim_start_matches(dots);
    let odd = |c: char| py_space(c) || "/\\?#@:[]".contains(c);
    let mut before = host[..at].split(dots);
    let code = |rest: &str| {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    before.all(|part| !part.is_empty() && !part.contains(odd))
        && (last.strip_prefix("xn--").is_some_and(code)
            || (last.chars().count() > 1 && last.chars().all(is_letter)))
}

fn is_letter(c: char) -> bool {
    // The table lists where a run of digits starts, and where it ends.
    let is_digit = DIGITS.partition_point(|&at| at <= c as u32) % 2 == 1;
    word(c) && c != '_' && !is_digit
}

/// Whether numbers such as `1.5`, `16843009` or `0x7f.1` stand for an IPv4
/// address, as the loosest readers take them, and for one outside 0.0.0.0/8,
/// which calls no other computer.
fn calls_a_computer(host: &str) -> bool {
    let number = |part: &str| {
        let (digits, base) = match (part.strip_prefix("0x"), part.strip_prefix('0')) {
            (Some(""), _) => ("0", 16),
            (Some(hex), _) => (hex, 16),
            (None, Some(octal)) if !octal.is_empty() => (octal, 8),
            _ => (part, 10),
        };
        let plain = digits.len() <= 12 && digits.chars().all(|c| c.is_digit(base));
        plain.then(|| u64::from_str_radix(digits, base).ok())?
    };
    let numbers: Option<Vec<u64>> = host.split('.').map(number).collect();
    let Some((last, before)) = numbers.as_ref().and_then(|all| all.split_last()) else {
        return false;
    };
    if before.len() > 3 || before.iter().any(|n| *n > 255) {
        return false;
    }
    let room = 1u64 << (32 - 8 * before.len());
    let high = before.first().map_or(*last >= 1 << 24, |first| *first > 0);
    *last < room && high
}

/// Whether a member's name ends in the word url, uri or endpoint (`url`,
/// `healthUrl`, `callback_uri`, `ENDPOINTS`): any text there is an address.
fn names_an_address(member: &str) -> bool {
    let letters: Vec<char> = member.trim().chars().collect();
    let ends_in = |letters: &[char], word: &str| {
        let Some(at) = letters.len().checked_sub(word.len()) else {
            return false;
        };
        let (before, end) = letters.split_at(at);
        // Where a new word starts: at the start, after no letter, or at a capital.
        let starts = match before.last() {
            None => true,
            Some(c) if !c.is_ascii_alphabetic() => true,
            Some(c) => {
                end[0].is_ascii_uppercase()
                    && (c.is_ascii_lowercase() || end[1].is_ascii_lowercase())
            }
        };
        starts && end.iter().map(|c| small(*c)).eq(word.chars())
    };
    let one = letters
        .strip_suffix(&['s'])
        .or(letters.strip_suffix(&['S']));
    let is_one = |name| {
        ["url", "uri", "endpoint"]
            .iter()
            .any(|word| ends_in(name, word))
    };
    is_one(&letters) || one.is_some_and(is_one)
}

// ---------------------------------------------------------------------------
// Signing a card
// ---------------------------------------------------------------------------

/// What a credential for this card says, when the card can be signed: the
/// intent, with the digest of the card. `signer` is the DID that is to sign,
/// and `parent` the grant, or the chain of grants, it signs under.
///
/// Every address where the agent is called must be a plain https one, and must
/// belong to the signer. So when its did:web speaks for the `url` or for an
/// interface, it must speak for all of them, and under a grant each address is
/// in the grant's target or the signer's own. A signer whose DID names none
/// of the places to call signs the card as it is, and whoever receives it
/// lists that DID in its policy. The error says what to do.
///
/// Next to the intent it gives how many seconds the credential should last when
/// nobody says it: [`CARD_VALID_SECONDS`] for a card that declares the
/// extension, and None, the signer's own default, for any other card.
pub fn intent_to_sign(
    card: &str,
    signer: &str,
    parent: Option<&Value>,
) -> Result<(Value, Option<i64>)> {
    let (card, entry) = read_to_sign(card)?;
    let card = AgentCard { card, entry };
    if let Some(problem) = card.cannot_sign(signer, parent) {
        return Err(refused(format!("the card cannot be signed: its {problem}")));
    }
    let intent = json!({
        "action": CARD_ACTION,
        "target": card.identity(),
        "resource": CARD_RESOURCE,
        "cardDigest": card.digest(),
    });
    Ok((intent, card.entry.map(|_| CARD_VALID_SECONDS)))
}

/// The card with this credential on it: in the `params` of the extension it
/// declares, else as its own `vouchCredential`. A credential from before is
/// taken off, and so are the `signatures` of a card that declares the
/// extension, since they were made over another credential, or none.
pub fn with_credential(card: &str, credential: Value) -> Result<Value> {
    let (mut card, entry) = read_to_sign(card)?;
    let holder = match entry {
        None => &mut card,
        Some(entry) => params_of(&mut card, entry)?,
    };
    holder.insert(CARD_FIELD.into(), credential);
    Ok(Value::Object(card))
}

/// A card that is to take a new credential, with the entry that declares the
/// extension.
fn read_to_sign(text: &str) -> Result<(Map<String, Value>, Option<usize>)> {
    let mut card = match parse_json_no_duplicates(text) {
        Ok(Value::Object(card)) => card,
        Ok(_) => return refuse("an agent card must be a JSON object"),
        Err(why) => {
            return refuse(format!(
                "the agent card cannot be read: {}",
                short_error(&why)
            ))
        }
    };
    card.shift_remove(CARD_FIELD);
    let at = declarations(&card);
    if at.len() > 1 {
        return refuse(format!(
            "the card cannot be signed: capabilities.extensions lists {A2A_EXTENSION_URI} {} \
             times. Keep one of them",
            at.len()
        ));
    }
    if let Some(entry) = at.first() {
        card.shift_remove(SIGNATURES);
        params_of(&mut card, *entry)?.shift_remove(CARD_FIELD);
        if let Some(number) = card.values().find_map(inexact) {
            return refuse(format!(
                "the card cannot be signed: it holds the number {number}, which is too large \
                 for every program to read it the same. Write it as text"
            ));
        }
    }
    Ok((card, at.first().copied()))
}

/// The `params` of the entry that declares the extension, made when there are
/// none.
fn params_of(card: &mut Map<String, Value>, entry: usize) -> Result<&mut Map<String, Value>> {
    let params = &mut card["capabilities"]["extensions"][entry]["params"];
    if params.is_null() {
        *params = json!({});
    }
    params.as_object_mut().ok_or_else(|| {
        refused(format!(
            "the card cannot be signed: capabilities.extensions[{entry}].params must be an \
             object, because the credential goes in it"
        ))
    })
}

impl AgentCard {
    /// Why `signer` cannot sign this card, or None. It starts with the place in
    /// the card.
    fn cannot_sign(&self, signer: &str, parent: Option<&Value>) -> Option<String> {
        if let Some((found, place)) = self.unreadable() {
            let what = which(found.value, &place);
            return Some(match found.kind {
                Kind::List => format!(
                    "{} is {}. It must be a list of interfaces, each with a url",
                    shown_place(&place),
                    kind_of(found.value)
                ),
                Kind::Tenant => format!(
                    "{what}. Write the tenant as one plain name, with no slash, backslash, '%', \
                     ';', ':', '@', '?', '#' or blank in it"
                ),
                Kind::Grpc => format!(
                    "{what}. Write the address of a gRPC interface as a host and a port, such as \
                     agents.example.com:443, or as a plain https address"
                ),
                Kind::Address => format!(
                    "{what}. Write each address as a plain https address, such as \
                     https://agents.example.com/a2a (http only for localhost)"
                ),
            });
        }
        if self.url().is_none() {
            // Every receiver reads this address, and none takes it for the url
            // the credential is bound to.
            if let Some((found, place)) = self.find(true, |_| true) {
                return Some(format!(
                    "{}, but the card has no url where A2A puts it: 'url', or the 'url' of the \
                     first entry of 'supportedInterfaces'. Spell that member as A2A does",
                    which(found.value, &place)
                ));
            }
        }
        let Some(parent) = parent else {
            self.find(true, |found| found.is_of(signer))?;
            let (found, place) = self.foreign(signer, &[])?;
            let what = which(found.value, &place);
            let way_out = "or sign with a DID that receivers list, such as your organisation's";
            return Some(match found.plain().is_some_and(|url| url.can_be_owned) {
                true => format!(
                    "{what}, which does not belong to {signer}. Every address in a card must \
                     belong to the agent that signs it. Take that address out, {way_out}"
                ),
                false => format!(
                    "{what}, which is not a plain https address, so it cannot be shown to \
                     belong to {signer}. Write it as a plain https address, take it out, {way_out}"
                ),
            });
        };
        let chain = parent
            .as_array()
            .map_or(core::slice::from_ref(parent), Vec::as_slice);
        let intent = |grant: &'_ Value| grant["credentialSubject"]["intent"].is_object();
        if chain.is_empty() || !chain.iter().all(intent) {
            return None; // not a grant: the signer says so
        }
        let grants: Vec<&Value> = chain
            .iter()
            .map(|grant| &grant["credentialSubject"]["intent"])
            .collect();
        let (found, place) = self.foreign(signer, &grants)?;
        Some(format!(
            "{}, which is outside the grant. Ask for a grant whose target lists every address in \
             the card",
            which(found.value, &place)
        ))
    }
}

/// A place in a card and what it says there, on one line of visible ASCII.
fn which(value: &Value, place: &str) -> String {
    let value = cut(&ascii_only(&py_repr(Some(value))), 200);
    format!("{} is {value}", shown_place(place))
}

fn shown_place(place: &str) -> String {
    let quoted = ascii_only(&py_repr_str(place));
    cut(&quoted[1..quoted.len() - 1], 100)
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Object(_) => "an object",
        Value::String(_) => "text",
        Value::Bool(_) => "true or false",
        Value::Number(_) => "a number",
        _ => "not a list",
    }
}

// ---------------------------------------------------------------------------
// The rules as JSON, for the other languages
// ---------------------------------------------------------------------------

/// `{"fn": "readCard", "card": text}` to `{"credential", "target", "digest"}`,
/// or to `{"refusal": {"reason", "detail", "note"}}` for a card that cannot be
/// read. `credential` is null when the card has none.
pub(crate) fn read_card_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "card"])?;
    let card = match AgentCard::read(text_member(members, "card")?) {
        Ok(card) => card,
        Err(problem) => return Ok(json!({ "refusal": problem.as_json() })),
    };
    Ok(json!({
        "credential": card.held().cloned(),
        "target": card.identity(),
        "digest": card.digest(),
    }))
}

/// `{"fn": "cardRefusal", "card": text, "passport": {"issuer", "intent",
/// "delegationChain"}, "trust": {"issuers", "keys", "roots",
/// "delegatesAccepted"}}` to `{"refusal": null}` for a card that is good, else
/// to `{"refusal": {"reason", "detail", "note"}}`. `passport` is of a credential
/// that passed every other check, and `trust` holds DIDs. A null `detail` means
/// that the detail is the signer's DID.
pub(crate) fn card_refusal_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "card", "passport", "trust"])?;
    let trust = object(
        required(members, "trust")?,
        &["issuers", "keys", "roots", "delegatesAccepted"],
    )?;
    let dids = |name: &str| {
        let list = trust.get(name).and_then(Value::as_array);
        let dids: Option<Vec<&str>> = list.and_then(|l| l.iter().map(Value::as_str).collect());
        dids.ok_or_else(|| refused(format!("{name} must be a list of DIDs")))
    };
    let mut named = dids("issuers")?;
    named.extend(dids("keys")?);
    let trust = CardTrust {
        named,
        roots: dids("roots")?,
        delegates: trust.get("delegatesAccepted") == Some(&Value::Bool(true)),
    };
    let problem = AgentCard::read(text_member(members, "card")?)
        .map_or_else(Some, |card| card.problem_for(&members["passport"], &trust));
    Ok(json!({ "refusal": problem.map(|p| p.as_json()) }))
}

/// `{"fn": "signCard", "card": text, "issuer": DID, "parentCredential"?}` to
/// `{"intent", "validSeconds"}`: what a credential for the card says, and how
/// long it lasts when nobody says it ([`intent_to_sign`]).
/// `{"fn": "signedCard", "card": text, "credential"}` to `{"card"}`, the card
/// with that credential on it ([`with_credential`]).
pub(crate) fn sign_card_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "card", "issuer", "parentCredential"])?;
    let parent = members.get("parentCredential").filter(|p| !p.is_null());
    let (card, issuer) = (
        text_member(members, "card")?,
        text_member(members, "issuer")?,
    );
    let (intent, valid_seconds) = intent_to_sign(card, issuer, parent)?;
    Ok(json!({ "intent": intent, "validSeconds": valid_seconds }))
}

pub(crate) fn signed_card_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "card", "credential"])?;
    let credential = required(members, "credential")?.clone();
    Ok(json!({ "card": with_credential(text_member(members, "card")?, credential)? }))
}

/// A text that is there and not empty.
fn text(value: Option<&Value>) -> Option<&str> {
    value?.as_str().filter(|t| !t.is_empty())
}

/// Whether the did:web `did` speaks for an address: it is the DID of
/// that host, or of a path on it that the address lies under.
/// `did:web:acme.example:billing` owns `https://acme.example/billing/v1`. A DID
/// with no path speaks for the whole host. Under a DID with a path, every piece
/// of both paths is a plain name, which every server takes as it is written, so
/// the address stays under that path.
fn owns(did: &str, url: &Plain) -> bool {
    let Ok(owner) = parse_did_web(did) else {
        return false;
    };
    let (host, path) = url.as_did_web();
    let pieces = |encoded: &[&str]| -> Option<Vec<String>> {
        encoded.iter().map(|piece| plain_name(piece)).collect()
    };
    let under: Vec<&str> = owner.segments.iter().map(String::as_str).collect();
    // The host as the DID writes it, with its port.
    url.can_be_owned
        && did.split(':').nth(2) == Some(host.as_str())
        && (under.is_empty()
            || pieces(&under)
                .is_some_and(|under| pieces(&path).is_some_and(|path| path.starts_with(&under))))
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
    /// It is https, or the host and port of a gRPC interface that is not on this
    /// computer: the only kinds that a did:web speaks for.
    can_be_owned: bool,
    host: &'a str,
    port: Option<u16>,
    /// The path and the query. Empty, or from a `/` on.
    rest: &'a str,
}

impl<'a> Plain<'a> {
    /// `https://`, a host, maybe a port, and maybe a path with a query: visible
    /// ASCII only, with no user name, no `#` and no backslash. On this computer
    /// `http://` will do, and so will a host and a port alone, as gRPC takes
    /// them. For a `grpc` interface so will the host and port of any computer.
    /// None for anything else.
    fn read(url: &'a str, grpc: bool) -> Option<Self> {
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
        // A name of one part, as in `dns:443`, is a scheme to some readers.
        let elsewhere = grpc && bare && !here && host.contains(['.', '[']);
        (https || elsewhere || (here && (http || bare))).then_some(Plain {
            can_be_owned: https || elsewhere,
            host,
            port,
            rest,
        })
    }

    /// The host as a did:web writes it, and the pieces of the path, as they are
    /// written.
    fn as_did_web(&self) -> (String, Vec<&'a str>) {
        let mut host = self.host.to_ascii_lowercase();
        if let Some(port) = self.port.filter(|port| *port != 443) {
            host.push_str(&format!("%3A{port}"));
        }
        let path = self.rest.split('?').next().unwrap_or_default();
        let path = path.strip_suffix('/').unwrap_or(path);
        (host, path.split('/').skip(1).collect())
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

/// One piece of a path, decoded, when it is a plain name: ASCII letters,
/// digits, `.`, `_`, `~` and `-`, and not dots alone. RFC 3986 reads an escape of
/// one of these as the character, and no other escape passes.
fn plain_name(piece: &str) -> Option<String> {
    let name = String::from_utf8(decoded(piece.as_bytes())).ok()?;
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._~-".contains(&b);
    (name.bytes().all(allowed) && !is_dots(&name)).then_some(name)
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

    fn is_plain_address(url: &str) -> bool {
        Plain::read(url, false).is_some()
    }

    fn owns(did: &str, url: &str) -> bool {
        Plain::read(url, false).is_some_and(|url| super::owns(did, &url))
    }

    #[test]
    fn a_grpc_interface_may_give_a_host_and_a_port() {
        let of = |did: &str, url: &str| Plain::read(url, true).map(|url| super::owns(did, &url));
        for (did, url, owned) in [
            ("did:web:a.example", "a.example:443", true),
            ("did:web:a.example", "A.Example:443", true),
            ("did:web:a.example%3A50051", "a.example:50051", true),
            ("did:web:a.example", "a.example:50051", false),
            ("did:web:a.example", "b.example:443", false),
            ("did:web:a.example:x", "a.example:443", false),
            ("did:web:a.example", "192.0.2.7:443", false),
            ("did:web:a.example", "[2001:db8::1]:443", false),
            ("did:web:localhost", "localhost:443", false),
            ("did:web:a.example", "https://a.example/x", true),
        ] {
            assert_eq!(of(did, url), Some(owned), "{did} {url}");
        }
        for url in [
            "",
            "a.example",
            "a.example:",
            "a.example:0",
            "a.example:0443",
            "a.example:65536",
            "a.example:443/",
            "a.example:443/x",
            "a.example:443?x",
            "a.example:443#x",
            "me@a.example:443",
            "a.example:443@b.example:443",
            "a.example:443,b.example:443",
            "2001:db8::1:443",
            "[::1]x:443",
            "127.1:443",
            "https:443",
            "dns:443",
            "dns:a.example:443",
            "dns:///a.example:443",
            "grpc://a.example:443",
            "http://a.example:443",
            "a..example:443",
            " a.example:443",
            "b\u{fc}cher.example:443",
        ] {
            assert_eq!(of("did:web:a.example", url), None, "{url}");
        }
        let kind = |interface: Value| url_kind(interface.as_object().unwrap());
        for grpc in [
            json!({"protocolBinding": "GRPC"}),
            json!({"transport": "GRPC", "protocol_binding": "GRPC"}),
            json!({"preferredTransport": "GRPC"}),
        ] {
            assert_eq!(kind(grpc), Kind::Grpc);
        }
        for other in [
            json!({}),
            json!({"protocolBinding": "grpc"}),
            json!({"ProtocolBinding": "GRPC"}),
            json!({"protocolBinding": "GRPC", "transport": "JSONRPC"}),
            json!({"protocolBinding": ["GRPC"]}),
        ] {
            assert_eq!(kind(other), Kind::Address);
        }
    }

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
    fn a_text_that_a_program_could_call_is_an_address() {
        for (member, text) in [
            ("x", "https://a.example"),
            ("x", " \u{1}HT\ntps:a.example"),
            ("x", "http\u{17f}:a"),
            ("x", "grpc:a and more"),
            ("x", "a+b.c-1:/\\a"),
            ("x", "\\/a.example"),
            ("x", "\u{ff0f}/a.example"),
            ("x", "\u{131}pv4:192.0.2.7"),
            ("x", "dns:a.example"),
            ("x", "a.example:443"),
            ("x", "a.example:443 is ours"),
            ("x", "a.exam\u{ad}ple:443"),
            ("x", "a.b\u{fc}cher\u{3002}:50051/x"),
            ("x", "grpc.x:me@a.example.:1"),
            ("x", "me@a.xn--p1ai:443?x"),
            ("x", "LOCALHOST:1"),
            ("x", "[::1]:50051"),
            ("x", "192.0.2.7:80"),
            ("x", "16843009:80"),
            ("x", "0x7f.1:80"),
            ("x", "0300.1:80"),
            ("healthUrl", "a"),
            ("callback_uri", "a"),
            ("ENDPOINTS", "50051"),
            ("HTTPUrl", "a"),
            ("x1url", "a"),
            ("health\u{e9}url", "a"),
        ] {
            assert!(is_address(member, text), "{member} {text:?}");
        }
        for (member, text) in [
            ("x", ""),
            ("x", "a.example"),
            ("x", "/a/b"),
            ("x", "http: see below"),
            ("x", "note: //a"),
            ("x", "1a://b"),
            ("x", "see https://a.example"),
            ("x", "a.example:"),
            ("x", "a.example:123456"),
            ("x", "a.example:44a"),
            ("x", "a..example:443"),
            ("x", "a.e:443"),
            ("x", "a.e1:443"),
            ("x", "example:443"),
            ("x", "[]:443"),
            ("x", "a/b@c.example:443"),
            ("x", "12:30"),
            ("x", "0.1:80"),
            ("x", "300.1:80"),
            ("x", "1.2.3.4.5:80"),
            ("x", "089:80"),
            ("x", "16.5:9 is the ratio"),
            ("url", " "),
            ("url", "not one"),
            ("curl", "a"),
            ("mirrorurl", "a"),
            ("urls_of", "a"),
        ] {
            assert!(!is_address(member, text), "{member} {text:?}");
        }
    }

    #[test]
    fn a_member_is_set_aside_by_its_own_name_only() {
        for (shapes, name) in [
            (CARD, "documentationUrl"),
            (CARD, "documentation_url"),
            (CARD, "vouchCredential"),
            (INTERFACE, "protocol_binding"),
            (SKILL, "tags"),
        ] {
            assert!(shape_of(shapes, name).is_some(), "{name}");
        }
        for (shapes, name) in [
            (CARD, "DocumentationUrl"),
            (CARD, "documentationurl"),
            (CARD, "documentation-url"),
            (CARD, "Signatures"),
            (CARD, "vouch_credential"),
            (CARD, "examples"),
            (EXTENSION, "url"),
        ] {
            assert!(shape_of(shapes, name).is_none(), "{name}");
        }
    }

    #[test]
    fn a_tenant_is_one_plain_name() {
        for tenant in [
            json!(null),
            json!(""),
            json!("t1"),
            json!("a+b=c"),
            json!("..a"),
        ] {
            assert!(is_plain_tenant(&tenant), "{tenant}");
        }
        for tenant in [
            ".",
            "..",
            "a/b",
            "a%2e",
            "a:b",
            "a b",
            "caf\u{e9}",
            "a;b",
            "a@b",
        ] {
            assert!(!is_plain_tenant(&json!(tenant)), "{tenant}");
        }
        assert!(!is_plain_tenant(&json!(5)));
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
            ("did:web:a.example:%2E%2E", "https://a.example/../x", false),
            // A DID with no path speaks for the whole host.
            ("did:web:a.example", "https://a.example/x/..?y", true),
            (
                "did:web:a.example",
                "https://a.example/caf%C3%A9//x%2fy",
                true,
            ),
            // Under a path, every piece is a plain name.
            (
                "did:web:a.example:caf%C3%A9",
                "https://a.example/caf%c3%a9",
                false,
            ),
            (
                "did:web:a.example:x",
                "https://a.example/x/caf%C3%A9",
                false,
            ),
            ("did:web:a.example:x", "https://a.example/x/%2e%2E/y", false),
            (
                "did:web:a.example:x",
                "https://a.example/x/%EF%BC%8E./y",
                false,
            ),
            (
                "did:web:a.example:x",
                "https://a.example/x/y%EF%BC%8Fz",
                false,
            ),
            ("did:web:a.example:x", "https://a.example/x/.%252e/y", false),
            ("did:web:a.example:x", "https://a.example/x/..;v=1/y", false),
            ("did:web:a.example:x", "https://a.example/x/%20../y", false),
            ("did:web:a.example:x", "https://a.example/x/y%2fz", false),
            ("did:web:a.example:x", "https://a.example/x/y%5cz", false),
            ("did:web:a.example:x", "https://a.example/x//y", false),
            ("did:web:a.example:x", "https://a.example/x//", false),
            ("did:web:a.example:x", "https://a.example/x/y%00", false),
            // An escape of a letter, digit, `-`, `.`, `_` or `~` is that
            // character (RFC 3986, 2.3). Any other escape is refused.
            ("did:web:a.example:x", "https://a.example/%78/y", true),
            ("did:web:a.example:x", "https://a.example/x/%7Ey", true),
            ("did:web:a.example:x", "https://a.example/x/b%6Clling", true),
            ("did:web:a.example:x", "https://a.example/x/y%2Fz", false),
            ("did:web:a.example:x", "https://a.example/x/y%3Az", false),
            ("did:web:a.example:x", "https://a.example/x/y%25z", false),
            ("did:web:a.example:x", "https://a.example/x/y%zz", false),
            ("did:web:a.example", "http://a.example/", false),
            ("did:key:z6Mk", "https://a.example/", false),
            ("did:webvh:x:a.example", "https://a.example/", false),
        ] {
            assert_eq!(owns(did, url), yes, "{did} {url}");
        }
    }

    #[test]
    fn a_card_is_signed_where_it_says_the_credential_goes() {
        let owner = "did:web:a.example";
        let old = r#"{"url":"https://a.example/x","vouchCredential":1,"signatures":[]}"#;
        let (intent, lasts) = intent_to_sign(old, owner, None).unwrap();
        assert_eq!(
            (intent["target"].as_str(), lasts),
            (Some("https://a.example/x"), None)
        );
        let signed = with_credential(old, json!({"id": "c"})).unwrap();
        let text = r#"{"url":"https://a.example/x","signatures":[],"vouchCredential":{"id":"c"}}"#;
        assert_eq!(signed.to_string(), text);
        let read = AgentCard::read(text).unwrap();
        assert_eq!(intent["cardDigest"], read.digest().as_str());

        for params in [
            "",
            r#","params":null"#,
            r#","params":{"vouchCredential":1}"#,
        ] {
            let page = format!(
                r#"{{"url":"https://a.example/x","capabilities":{{"extensions":[{{"uri":"{A2A_EXTENSION_URI}"{params}}}]}},"signatures":7,"vouchCredential":1}}"#
            );
            let signed = with_credential(&page, json!({"id": "c"})).unwrap();
            let entry = &signed["capabilities"]["extensions"][0];
            assert_eq!(entry["params"], json!({"vouchCredential": {"id": "c"}}));
            assert!(signed.get("signatures").is_none() && signed.get(CARD_FIELD).is_none());
            let digest = AgentCard::read(&signed.to_string()).unwrap().digest();
            let (intent, lasts) = intent_to_sign(&page, owner, None).unwrap();
            assert_eq!(intent["cardDigest"], digest.as_str());
            assert_eq!(lasts, Some(CARD_VALID_SECONDS));
        }
    }

    #[test]
    fn a_card_that_cannot_be_signed_says_why() {
        let says = |card: Value, parent: Option<Value>| {
            intent_to_sign(&card.to_string(), "did:web:a.example", parent.as_ref())
                .unwrap_err()
                .to_string()
        };
        let own = "https://a.example/";
        for (card, words) in [
            (json!([]), "must be a JSON object"),
            (
                json!({"url": "a.example"}),
                "its url is 'a.example'. Write each",
            ),
            (
                json!({"url": own, "supportedInterfaces": 5}),
                "is a number. It must be a list",
            ),
            (
                json!({"supportedInterfaces": [{"url": own, "tenant": "a/b"}]}),
                "its supportedInterfaces[0].tenant is 'a/b'. Write the tenant as one plain name",
            ),
            (json!({"URL": own}), "Spell that member as A2A does"),
            (
                json!({"url": own, "caf\u{e9}": "https://b.example"}),
                "its caf\\xe9 is 'https://b.example', which does not belong to did:web:a.example",
            ),
            (
                json!({"url": own, "grpc": "b.example:1"}),
                "is not a plain https address, so",
            ),
            (
                json!({"capabilities": {"extensions": [
                    {"uri": A2A_EXTENSION_URI}, {"uri": A2A_EXTENSION_URI}]}}),
                "2 times. Keep one of them",
            ),
            (
                json!({"supportedInterfaces": [{"protocolBinding": "GRPC", "url": "a.example"}]}),
                "Write the address of a gRPC interface as a host and a port",
            ),
            (
                json!({"n": [9007199254740992u64], "capabilities": {"extensions": [
                    {"uri": A2A_EXTENSION_URI}]}}),
                "it holds the number 9007199254740992, which is too large",
            ),
            (
                json!({"capabilities": {"extensions": [{"uri": A2A_EXTENSION_URI, "params": 5}]}}),
                "capabilities.extensions[0].params must be an object",
            ),
        ] {
            let said = says(card, None);
            assert!(said.contains(words), "{said}");
        }
        let grant = json!({"credentialSubject": {"intent": {"target": own}}});
        let card = json!({"url": own, "x": "https://b.example"});
        assert!(says(card.clone(), Some(json!([grant]))).contains("outside the grant"));
        // A key that names no address signs the card as it is.
        assert!(intent_to_sign(&card.to_string(), "did:key:z6Mk", None).is_ok());
        let long = json!({"url": own, ("n".repeat(200_000)): vec!["https://b.example"; 5000]});
        assert!(says(long, None).len() < 700);
    }
}
