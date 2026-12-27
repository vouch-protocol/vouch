//! Sealed envelopes and signed routes.
//!
//! Nothing here connects to anything. You give [`TransportManager`] the
//! transports that do, and it picks the first one that reaches the peer.
//! Every function takes the request's members as a JSON object, with the same
//! names in every Vouch Protocol SDK. `now` is the current time unless you
//! give it.

use serde_json::{json, Value};

use super::media::request;
use super::BoxError;
use crate::error::{CoreError, Result};
use crate::transport_rules::rules_json;

fn run(name: &str, members: Value, needs_now: bool) -> Result<Value> {
    rules_json(&request(name, members, needs_now)?)
}

/// `members`, with each of `defaults` you did not give.
fn with_defaults(mut members: Value, defaults: Value) -> Value {
    if let (Some(members), Value::Object(defaults)) = (members.as_object_mut(), defaults) {
        for (name, value) in defaults {
            members.entry(name).or_insert(value);
        }
    }
    members
}

/// Seal a credential (`from`, `to`, `payload` as JSON text, and as you like
/// `attestations` and `provenance`). The answer has the `wire` text to send.
pub fn build_envelope(members: Value) -> Result<Value> {
    run("envelopeSeal", members, true)
}

/// Why an envelope was not opened.
#[derive(Debug, Clone)]
pub struct EnvelopeRefused {
    /// The reason, as every SDK words it.
    pub reason: String,
    /// The parts do not match the seal they were sent with.
    pub altered: bool,
}

impl std::fmt::Display for EnvelopeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for EnvelopeRefused {}

/// Read an envelope's wire text and check its seal.
pub fn open_envelope(wire: &str) -> std::result::Result<Value, EnvelopeRefused> {
    let refused = |reason: String, altered| EnvelopeRefused { reason, altered };
    let answer = rules_json(&json!({"fn": "envelopeOpen", "wire": wire}))
        .map_err(|why| refused(why.to_string(), false))?;
    match answer["refused"].as_str() {
        Some(reason) => Err(refused(reason.into(), answer["altered"] == true)),
        None => Ok(answer),
    }
}

/// Sign a record of where you can be reached (`seedB64`, `did`, `endpoint`,
/// and as you like `facet`, `ttlSeconds`, `lastSeq`).
pub fn build_route_record(members: Value) -> Result<Value> {
    run(
        "routeBuild",
        with_defaults(members, json!({"lastSeq": 0})),
        true,
    )
}

/// Add a signature made elsewhere to an unsigned route record.
pub fn finish_route_record(members: Value) -> Result<Value> {
    run("routeFinish", members, true)
}

/// Check a route record's signature and end time (`record`).
pub fn verify_route_record(members: Value) -> Result<Value> {
    run("routeVerify", members, true)
}

/// Whether a record you were handed may be used for `did` (`record`, `did`,
/// `facet`, `highestSeq`).
pub fn accept_route_record(members: Value) -> Result<Value> {
    let defaults = json!({"highestSeq": null});
    run("routeAccept", with_defaults(members, defaults), true)
}

/// Whether a lookup service may keep a record it was sent (`record`, `held`,
/// `floor`).
pub fn announce_route(members: Value) -> Result<Value> {
    let defaults = json!({"held": null, "floor": null});
    run("routeAnnounce", with_defaults(members, defaults), true)
}

/// The lowest record number to remember once a held record ends.
pub fn route_floor(members: Value) -> Result<Value> {
    run("routeFloor", members, true)
}

/// The key a lookup service files a DID under.
pub fn route_fingerprint(did: &str) -> Result<String> {
    let answer = run("fingerprint", json!({"did": did}), false)?;
    answer["fingerprint"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| CoreError::Json("the core gave no fingerprint".into()))
}

/// The `udna://` address of a DID's lane.
pub fn udna_address(did: &str, facet: Option<&str>) -> Result<String> {
    let mut members = json!({"did": did});
    if let Some(facet) = facet {
        members["facet"] = json!(facet);
    }
    let answer = run("address", members, false)?;
    answer["address"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| CoreError::Json("the core gave no address".into()))
}

/// The DID and lane of a `udna://` address.
pub fn parse_udna_address(address: &str) -> Result<Value> {
    run("address", json!({"address": address}), false)
}

/// The inbox URL of a `did:web` on its own domain (`inbox` is null and
/// `reason` says why for any other DID).
pub fn inbox_url(did: &str) -> Result<Value> {
    run("inbox", json!({"did": did}), false)
}

/// A failure of one transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// This transport cannot reach the peer: try the next one.
    Unavailable(String),
    /// The envelope no longer matches its seal: stop, send nothing.
    PayloadIntegrity(String),
    /// Any other failure: note it and try the next one.
    Failed(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Unavailable(why) | Self::PayloadIntegrity(why) | Self::Failed(why)) = self;
        f.write_str(why)
    }
}

impl std::error::Error for TransportError {}

/// One way to reach a peer. It is addressed by DID, never by place, and must
/// not change the wire text it is given.
pub trait Transport {
    /// A short lower-case name, such as `http`.
    fn name(&self) -> &str;

    /// A cheap check of whether this transport could reach `did`.
    fn can_route(&self, did: &str) -> bool;

    /// Where to reach `did`, or `None` to try the next transport.
    fn resolve(&self, did: &str) -> std::result::Result<Option<String>, BoxError>;

    /// Send the wire text to the place `resolve` gave, and give the reply.
    fn send(&self, wire: &str, to: &str) -> std::result::Result<Value, BoxError>;
}

/// What a dispatch did.
#[derive(Debug, Clone)]
pub struct DeliveryResult {
    /// The transport that delivered.
    pub transport: String,
    /// Where it sent the envelope.
    pub locator: String,
    /// The envelope's id.
    pub envelope_id: String,
    /// The peer's reply.
    pub response: Value,
    /// Every transport tried, in order.
    pub attempts: Vec<String>,
}

/// Sends an envelope by the first transport that reaches the peer.
pub struct TransportManager {
    transports: Vec<Box<dyn Transport>>,
}

impl TransportManager {
    /// Transports in the order you prefer them. At least one.
    pub fn new(transports: Vec<Box<dyn Transport>>) -> Result<Self> {
        if transports.is_empty() {
            return Err(CoreError::Json(
                "TransportManager requires at least one transport".into(),
            ));
        }
        Ok(Self { transports })
    }

    /// Deliver the envelope `wire` to the peer it names. The seal is checked
    /// first: an altered envelope is never routed.
    pub fn dispatch(&self, wire: &str) -> std::result::Result<DeliveryResult, TransportError> {
        let opened = open_envelope(wire).map_err(|why| match why.altered {
            true => TransportError::PayloadIntegrity(
                "envelope cargo no longer matches the digest it was sealed with".into(),
            ),
            false => TransportError::Failed(why.reason),
        })?;
        let member = |name: &str| opened[name].as_str().unwrap_or_default().to_string();
        let (did, envelope_id) = (member("to"), member("envelopeId"));
        let mut attempts = Vec::new();
        let mut last = None;
        for transport in &self.transports {
            if !transport.can_route(&did) {
                continue;
            }
            let name = transport.name().to_string();
            attempts.push(name.clone());
            let sent = transport.resolve(&did).and_then(|found| match found {
                None => Ok(None),
                Some(to) => transport.send(wire, &to).map(|reply| Some((to, reply))),
            });
            match sent {
                Ok(Some((locator, response))) => {
                    return Ok(DeliveryResult {
                        transport: name,
                        locator,
                        envelope_id,
                        response,
                        attempts,
                    })
                }
                Ok(None) => {}
                Err(why) => match why.downcast::<TransportError>() {
                    Ok(why) if matches!(*why, TransportError::PayloadIntegrity(_)) => {
                        return Err(*why)
                    }
                    Ok(why) => last = Some(why.to_string()),
                    Err(why) => last = Some(format!("{name}: {why}")),
                },
            }
        }
        let tried = match attempts.is_empty() {
            true => "none".to_string(),
            false => attempts.join(", "),
        };
        let detail = last.map(|why| format!(": {why}")).unwrap_or_default();
        Err(TransportError::Failed(format!(
            "no transport could deliver to {did} (tried: {tried}){detail}"
        )))
    }
}
