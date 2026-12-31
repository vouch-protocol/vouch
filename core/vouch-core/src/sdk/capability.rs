//! Limits on a permission, and whether a chain of them allows an action.
//!
//! Each function takes one JSON object and answers with one, the same on
//! every SDK.

use serde_json::{json, Map, Value};

use super::outcomes::{reasoning, request};
use super::second_signature::note_checked;
use crate::error::{CoreError, Result};

/// A permission with limits, passed on to another agent.
pub fn build_capability(params: &Value) -> Result<Value> {
    reasoning("buildCapability", params)
}

/// Why one limit refuses a context, or null.
pub fn evaluate_caveat(params: &Value) -> Result<Value> {
    reasoning("evaluateCaveat", params)
}

/// Every limit of a chain.
pub fn chain_caveats(params: &Value) -> Result<Value> {
    reasoning("chainCaveats", params)
}

/// Whether a chain of limited permissions allows an action: `{"chain",
/// "context", "now"?, "rootIssuer"? or "trustedRoot"?, ...}` to `{"ok",
/// "reason"}`. `key_of` gives an issuer's key (a Multikey, or `None`: a
/// did:key then uses the key it holds). `revoked` says whether a link id or a
/// DID is revoked. A lookup that fails refuses. For an issuer that signs with
/// two keys, `key_of` gives both as JSON text: `{"ed25519": key, "mldsa": "u"
/// Multikey}`.
pub fn verify_capability(
    params: &Value,
    key_of: impl Fn(&str) -> core::result::Result<Option<String>, super::BoxError>,
    revoked: impl Fn(&str) -> core::result::Result<bool, super::BoxError>,
) -> Result<Value> {
    let mut request = request("verifyCapability", params)?;
    if request.contains_key("answers") {
        return Err(CoreError::Json(
            "the request holds a member this function fills in".into(),
        ));
    }
    request
        .entry("now")
        .or_insert_with(|| json!(super::protocol_time(std::time::SystemTime::now())));
    let (mut keys, mut gone) = (Map::new(), Map::new());
    for _ in 0..4 {
        request.insert("answers".into(), json!({"keys": keys, "revoked": gone}));
        let answer =
            crate::reasoning_json::rules_json_text(Value::Object(request.clone()).to_string())?;
        let Some(ask) = answer.get("ask") else {
            note_links(params, &keys, answer["ok"] == true);
            return Ok(answer);
        };
        let listed = |name: &str| {
            let items = ask.get(name).and_then(Value::as_array);
            items.into_iter().flatten().filter_map(Value::as_str)
        };
        for did in listed("keys") {
            let found = match super::guarded(|| key_of(did)) {
                Some(Ok(key)) => json!(key),
                _ => json!(false),
            };
            keys.insert(did.into(), found);
        }
        for id in listed("revoked") {
            let is_revoked = !matches!(super::guarded(|| revoked(id)), Some(Ok(false)));
            gone.insert(id.into(), json!(is_revoked));
        }
    }
    Err(CoreError::Json(
        "the capability check still asks for more after its answers".into(),
    ))
}

/// Say in the log what the check of each link's signatures left open.
fn note_links(params: &Value, keys: &Map<String, Value>, ok: bool) {
    let links = params.get("chain").and_then(Value::as_array);
    for link in links.into_iter().flatten() {
        let link = match link {
            Value::String(text) => crate::authority_state::parse_json_no_duplicates(text).ok(),
            other => Some(other.clone()),
        };
        let Some(link) = link else { continue };
        let key = link["issuer"].as_str().and_then(|did| keys.get(did));
        let pinned = key.and_then(crate::record_proof::pin_keys);
        let key_given = pinned.is_some_and(|(_, mldsa)| mldsa.is_some());
        let asked = params["requirePostQuantum"].as_bool();
        note_checked(&link, ok, key_given, asked);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MULTIKEY: &str = "z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs";

    fn signer() -> Value {
        json!({"did": "did:web:agent.example",
               "verificationMethod": "did:web:agent.example#key-1",
               "created": "2026-01-01T00:00:00Z",
               "seed": "FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=",
               "postQuantum": false})
    }

    fn text(answer: &Value) -> String {
        match &answer["document"] {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        }
    }

    #[test]
    fn a_limited_permission_holds_its_limits() {
        let link = text(
            &build_capability(&json!({"signer": signer(), "to": "did:web:helper.example",
                "attenuation": {"action": ["pay"]},
                "caveats": [{"id": "c1", "type": "value_ceiling",
                             "params": {"field": "amount", "max": 100}}],
                "validFrom": "2026-01-01T00:00:00Z", "now": "2026-01-01T00:00:00Z"}))
            .unwrap(),
        );
        let ask = |link: &str, amount: u32| {
            json!({"chain": [link], "context": {"action": "pay", "amount": amount},
                   "rootIssuer": "did:web:agent.example", "now": "2026-01-01T00:10:00Z",
                   "requirePostQuantum": false})
        };
        let key = |_: &str| Ok(Some(MULTIKEY.to_string()));
        let live = |_: &str| Ok(false);
        let ok = |params: Value| verify_capability(&params, key, live).unwrap()["ok"] == true;
        assert!(ok(ask(&link, 50)));
        assert!(!ok(ask(&link, 101)));
        assert!(!ok(ask(
            &link.replace("helper.example", "thief.example"),
            50
        )));
        let none = verify_capability(&ask(&link, 50), |_| Ok(None), live).unwrap();
        assert_eq!(none["ok"], false);
        let gone = verify_capability(&ask(&link, 50), key, |_| Ok(true)).unwrap();
        assert_eq!(gone["reason"], "capability_revoked");
        let down = verify_capability(&ask(&link, 50), key, |_| Err("down".into())).unwrap();
        assert_eq!(down["ok"], false);
    }
}
