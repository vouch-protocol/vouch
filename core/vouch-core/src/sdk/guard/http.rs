//! Check an HTTP request a server received, before its handler runs.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, OnceLock};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};

use super::{Decision, Guard};
use crate::sdk::BoxError;

/// One HTTP request, as your server received it.
#[derive(Debug, Clone, Default)]
pub struct HttpCall<'a> {
    /// `"GET"`, `"POST"` and so on.
    pub method: &'a str,
    /// `"http"` or `"https"`.
    pub scheme: &'a str,
    /// The path and query as the client sent them, such as `/items?page=2`. A
    /// router that takes a prefix off for a nested one, as axum's `nest` does,
    /// still knows the whole path: pass that one (axum's `OriginalUri`).
    pub target: &'a str,
    /// The path your router matched, decoded, when it may differ from
    /// `target`. It must be the end of the target's path, or the request is
    /// refused.
    pub route_path: Option<&'a str>,
    /// Every header line, in order.
    pub headers: Vec<(String, String)>,
    /// Your server's own host and port, for a request with no `Host` header.
    pub server: Option<(&'a str, u16)>,
    /// The body's bytes, and `Some(b"")` for a request with none. `None` says
    /// that you do not have it: something read it before the guard, or reading
    /// it failed. Then a request whose body matters is refused, and so is a
    /// `GET`, which must come without one.
    pub body: Option<&'a [u8]>,
    /// The client certificate your TLS layer verified, in DER, leaf first.
    /// A guard with [`GuardOptions::peer_certificate`](super::GuardOptions::peer_certificate)
    /// reads the caller's workload from it, and from nothing else.
    pub peer_certificate: Option<&'a [Vec<u8>]>,
}

/// What a route asks for.
#[derive(Debug, Clone)]
pub struct HttpRoute<'a> {
    /// The action a credential must name.
    pub action: &'a str,
    resource: Option<&'a str>,
    /// The route's path parameters, for `resource` and `amount`.
    pub params: BTreeMap<String, String>,
    /// Whether the default resource binds the body.
    pub bind_body: bool,
    /// What the request spends. `"total"` is the path parameter of that name in
    /// `params`, or else a member of the JSON body, or a query parameter on a
    /// GET. To say the place yourself, write `"path:total"`, `"body:total"` or
    /// `"query:total"`. Read it there and nowhere else in the handler.
    pub amount: Option<&'a str>,
    /// Whether the handler never takes the amount from the body. Set it on a
    /// route with its amount in the URL that takes a body the guard cannot look
    /// into, such as an upload. Such a body is refused otherwise. A
    /// plain name is then a path parameter only. With `"body:total"` it changes
    /// nothing.
    pub body_has_no_amount: bool,
    /// Whether a route with a resource of its own, or with `bind_body` off,
    /// takes a credential from the JSON body too, as any other route does. The
    /// guard then reads every body to its end, and refuses one that is not
    /// plain JSON or is over the limit, a body sent with a `GET`, and a request
    /// that uses both places. New in 5.1.0.
    pub body_credential: bool,
    /// The header that carries the credential.
    pub header: &'a str,
    /// The header that carries a LivePass.
    pub live_pass_header: &'a str,
}

impl<'a> HttpRoute<'a> {
    pub fn new(action: &'a str) -> Self {
        HttpRoute {
            action,
            resource: None,
            params: BTreeMap::new(),
            bind_body: true,
            amount: None,
            body_has_no_amount: false,
            body_credential: false,
            header: "Vouch-Credential",
            live_pass_header: "Vouch-Live-Pass",
        }
    }

    /// What the route acts on, such as `"reports"` or `"reports/{name}"`,
    /// filled from `params`. Without it, a credential is for the method, the
    /// URL and, for a method that carries one, the body.
    ///
    /// Fails for a template that could not work, such as `"files/{path...}"`.
    pub fn resource(mut self, template: &'a str) -> Result<Self, BoxError> {
        if let Some(problem) = crate::http_call::route_problem(Some(template), None) {
            return Err(problem.into());
        }
        self.resource = Some(template);
        Ok(self)
    }
}

/// The answer on one request.
#[derive(Debug, Clone)]
pub struct HttpDecision {
    /// Whether the handler may run, and why not.
    pub decision: Decision,
    /// The status to answer with: 200 when allowed, else 401, 403, 413 or 503.
    pub status: u16,
    /// The type of `body`.
    pub content_type: String,
    /// The refusal to send back, as JSON text. Empty when allowed.
    pub body: String,
    /// Whether the guard looked for a credential in the request's body. When it
    /// is false, nobody checked a `vouchProtocol` member there, so do not use
    /// one. New in 5.1.0.
    pub looked_in_body: bool,
}

impl HttpDecision {
    /// Whether the handler may run.
    pub fn allowed(&self) -> bool {
        self.decision.allowed
    }
}

/// Checks HTTP requests with a [`Guard`].
///
/// ```
/// use serde_json::json;
/// use vouch_core::multikey::{encode_ed25519_public, encode_mldsa_public};
/// use vouch_core::sdk::{AgentIdentity, Guard, HttpCall, HttpGuard, HttpRoute, Rules};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let agent = AgentIdentity::create()?;
/// // A did:key names only the Ed25519 key, so the policy pins the ML-DSA key.
/// let mldsa = agent.mldsa_public_key().ok_or("no ML-DSA key")?;
/// let keys = json!({agent.did(): {
///     "ed25519": encode_ed25519_public(&agent.public_key())?,
///     "mldsa": encode_mldsa_public(&mldsa)?,
/// }});
/// let policy = json!({"version": 1, "target": "api", "trust": {"roots": [agent.did()], "keys": keys}});
/// let gate = Guard::new(Rules::from_json(&policy.to_string())?.allow("read", "**")?)?;
/// let http = HttpGuard::new(&gate);
///
/// let credential = agent.sign("read", "api", "GET https://api.example/items")?;
/// let call = HttpCall {
///     method: "GET",
///     scheme: "https",
///     target: "/items",
///     headers: vec![
///         ("Host".into(), "api.example".into()),
///         ("Vouch-Credential".into(), credential),
///     ],
///     body: Some(b""),
///     ..Default::default()
/// };
/// assert!(http.check(&call, &HttpRoute::new("read")).allowed());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct HttpGuard<'g> {
    guard: &'g Guard,
}

/// What a route's owner is told once.
fn say_once(guard: &Guard, text: &str) {
    static SAID: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let said = SAID.get_or_init(Default::default);
    let new = said
        .lock()
        .is_ok_and(|mut s| s.len() < 1000 && s.insert(text.into()));
    if new {
        guard.say(&format!("Vouch Protocol: {text}"));
    }
}

impl<'g> HttpGuard<'g> {
    pub fn new(guard: &'g Guard) -> Self {
        HttpGuard { guard }
    }

    /// Whether `call` may run on `route`.
    pub fn check(&self, call: &HttpCall<'_>, route: &HttpRoute<'_>) -> HttpDecision {
        let seen = json!({
            "action": route.action,
            "resource": "",
            "logResource": format!("{} {}", call.method, call.target.split('?').next().unwrap_or("")),
        });
        let mut looked = false;
        let decision = self.guard.spanned_seen("http", &seen, |shown| {
            let asked = self.ask(call, route)?;
            for advice in asked["advice"].as_array().into_iter().flatten() {
                say_once(self.guard, advice.as_str().unwrap_or_default());
            }
            if asked["next"] == "done" {
                return Decision::read(asked.get("decision"));
            }
            looked = asked["lookedInBody"] == true;
            // The workload comes from the client certificate alone: the core
            // never reads one from the request.
            let mut checked = asked["call"].clone();
            self.guard.read_peer(&mut checked, call.peer_certificate);
            *shown = super::shown_call(&checked);
            let credential = asked["credential"].as_str().unwrap_or_default();
            self.guard.decide(credential, &checked)
        });
        HttpDecision {
            looked_in_body: looked,
            ..self.answer(decision, route.action)
        }
    }

    /// The core's reading of the request.
    fn ask(&self, call: &HttpCall<'_>, route: &HttpRoute<'_>) -> Result<Value, String> {
        let limit = self.guard.policy.read.credential.max_bytes as usize;
        let mut body = json!("unread");
        for _ in 0..2 {
            let params: Map<String, Value> = route
                .params
                .iter()
                .map(|(k, v)| (k.clone(), v.clone().into()))
                .collect();
            let asked = (self.guard.core)(&json!({
                "fn": "httpCall",
                "maxBytes": limit,
                "action": route.action,
                "request": {
                    "method": call.method,
                    "scheme": call.scheme,
                    "target": call.target,
                    "routePath": call.route_path,
                    "headers": call.headers,
                    "server": call.server.map(|(host, port)| json!({"host": host, "port": port})),
                    "body": body,
                },
                "route": {
                    "resource": route.resource,
                    "params": params,
                    "bindBody": route.bind_body,
                    "amount": route.amount,
                    "bodyHasNoAmount": route.body_has_no_amount,
                    "bodyCredential": route.body_credential,
                    "amountLine": "route.amount = Some(\"{}\");",
                    "header": route.header,
                    "livePassHeader": route.live_pass_header,
                },
            }))
            .map_err(|e| format!("the request cannot be read: {e}"))?;
            if asked["next"] != "body" {
                return Ok(asked);
            }
            body = match call.body {
                None => json!("failed"),
                Some(b) if b.len() > limit => json!("tooLarge"),
                Some(b) => json!({ "b64": STANDARD.encode(b) }),
            };
        }
        Err("the core asked for the body twice".into())
    }

    fn answer(&self, decision: Decision, action: &str) -> HttpDecision {
        if decision.allowed {
            return HttpDecision {
                decision,
                status: 200,
                content_type: "application/json".into(),
                body: String::new(),
                looked_in_body: false,
            };
        }
        let answer = (self.guard.core)(&json!({
            "fn": "httpAnswer",
            "decision": {"reason": decision.reason, "detail": decision.detail},
            "action": action,
        }))
        .unwrap_or(Value::Null);
        HttpDecision {
            status: answer["status"].as_u64().map_or(403, |s| s as u16),
            content_type: answer["contentType"]
                .as_str()
                .unwrap_or("application/json")
                .into(),
            body: answer["body"].as_str().unwrap_or_default().into(),
            looked_in_body: false,
            decision,
        }
    }
}
