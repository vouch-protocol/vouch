//! Asks the signing sidecar to sign, so the key stays out of this program.
//!
//! A token goes over https to any host, and over plain http only to a nearby
//! sidecar: this machine, a private or link-local address, or a one-word name
//! whose addresses are all filtered to those. No proxy is used and no redirect
//! is followed. The default sidecar is `http://127.0.0.1:8877`.
//!
//! ```no_run
//! use vouch_core::sdk::sidecar::SidecarClient;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let sidecar = SidecarClient::new();
//! let credential = sidecar.sign(r#"{"action":"read","target":"crm","resource":"customers/7"}"#)?;
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use super::fetch::{exchange, rule, Answer, Network};
use crate::identity_store;

/// The sidecar refused a request, or could not be reached.
#[derive(Debug, Clone)]
pub struct SidecarError {
    /// The HTTP status, or 0 when the sidecar could not be reached.
    pub status: u16,
    /// The sidecar's reason, in its own words.
    pub reason: String,
}

impl SidecarError {
    fn new(reason: impl Into<String>) -> Self {
        SidecarError {
            status: 0,
            reason: reason.into(),
        }
    }

    /// What to do next, or `None`.
    pub fn help(&self) -> Option<&'static str> {
        crate::help::help_for(&self.reason, None)
    }

    /// One fixed word when a grant is the reason, or `None`.
    pub fn code(&self) -> Option<&'static str> {
        crate::help::code_for(&self.reason, None)
    }
}

impl fmt::Display for SidecarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            0 => f.write_str(&self.reason),
            status => write!(f, "sidecar answered {status}: {}", self.reason),
        }
    }
}

impl std::error::Error for SidecarError {}

/// What [`SidecarClient::sign_with`] can also say.
#[derive(Debug, Clone, Default)]
pub struct SidecarSignOptions<'a> {
    /// How long the credential lasts.
    pub valid_seconds: Option<i64>,
    /// The grant, or grant chain (root first), to act under, as JSON text.
    pub parent_credential: Option<&'a str>,
    /// This agent's own score, from 0 to 100.
    pub reputation_score: Option<i64>,
    /// The `credentialStatus` to put in the credential, as JSON text.
    pub credential_status: Option<&'a str>,
    /// Ask for post-quantum signatures too.
    pub post_quantum: bool,
}

/// Talks to one sidecar.
///
/// ```
/// use vouch_core::sdk::SidecarClient;
///
/// // With no sidecar on this port, signing fails with an error.
/// let sidecar = SidecarClient::new().url("http://127.0.0.1:1").timeout_seconds(2.0);
/// assert!(sidecar.sign(r#"{"action":"read","target":"crm","resource":"x"}"#).is_err());
/// ```
pub struct SidecarClient {
    url: String,
    token: Option<Zeroizing<String>>,
    /// The token came from the saved file, so it is for this machine only.
    from_file: bool,
    token_problem: Option<String>,
    timeout_seconds: f64,
    network: Network,
}

impl Default for SidecarClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SidecarClient {
    /// The sidecar `VOUCH_SIDECAR_URL` names, else the one on this machine,
    /// with the token in `VOUCH_SIDECAR_TOKEN`, else the saved token file.
    pub fn new() -> Self {
        let url = std::env::var("VOUCH_SIDECAR_URL")
            .ok()
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8877".into());
        let env_token = std::env::var("VOUCH_SIDECAR_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let mut client = SidecarClient {
            url,
            token: None,
            from_file: false,
            token_problem: None,
            timeout_seconds: 10.0,
            network: Network::new(),
        };
        match env_token {
            Some(token) => client.token = Some(Zeroizing::new(token)),
            None => match saved_token() {
                Ok(Some(token)) => {
                    client.token = Some(token);
                    client.from_file = true;
                }
                Ok(None) => {}
                Err(why) => client.token_problem = Some(why),
            },
        }
        client
    }

    /// Talk to the sidecar at this address.
    pub fn url(mut self, url: &str) -> Self {
        self.url = url.to_string();
        self
    }

    /// Send this bearer token, or none for `""`.
    pub fn token(mut self, token: &str) -> Self {
        let token = token.trim();
        self.token = (!token.is_empty()).then(|| Zeroizing::new(token.to_string()));
        self.from_file = false;
        self.token_problem = None;
        self
    }

    /// Seconds one call may take, from the look-up to the end of the answer
    /// (default 10). A sidecar started with `--consent` waits for a person, so
    /// give it longer.
    pub fn timeout_seconds(mut self, seconds: f64) -> Self {
        self.timeout_seconds = seconds;
        self
    }

    /// Look names up and connect your own way, and give TLS for https.
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Ask the sidecar to sign `intent` (JSON text). Returns the credential,
    /// or the whole grant chain when the intent names a `delegatee`.
    pub fn sign(&self, intent: &str) -> Result<String, SidecarError> {
        self.sign_with(intent, &SidecarSignOptions::default())
    }

    /// [`Self::sign`], and more about it.
    pub fn sign_with(
        &self,
        intent: &str,
        options: &SidecarSignOptions,
    ) -> Result<String, SidecarError> {
        let read = |text: &str, name: &str| {
            crate::authority_state::parse_json_no_duplicates(text)
                .map_err(|_| SidecarError::new(format!("{name} is not valid JSON")))
        };
        let mut body = Map::new();
        body.insert("intent".into(), read(intent, "intent")?);
        if let Some(seconds) = options.valid_seconds {
            body.insert("validSeconds".into(), seconds.into());
        }
        if let Some(parent) = options.parent_credential {
            body.insert(
                "parentCredential".into(),
                read(parent, "parent_credential")?,
            );
        }
        if let Some(score) = options.reputation_score {
            body.insert("reputationScore".into(), score.into());
        }
        if let Some(status) = options.credential_status {
            body.insert(
                "credentialStatus".into(),
                read(status, "credential_status")?,
            );
        }
        let path = if options.post_quantum {
            "/sign/hybrid"
        } else {
            "/sign"
        };
        self.call("POST", path, Some(Value::Object(body)))
    }

    /// Ask the sidecar to sign a piece of text.
    pub fn sign_content(&self, content: &str) -> Result<String, SidecarError> {
        self.call("POST", "/sign/content", Some(json!({ "content": content })))
    }

    /// Readiness, the DID and the last signature time, as JSON text.
    pub fn health(&self) -> Result<String, SidecarError> {
        self.call("GET", "/health", None)
    }

    /// The DID and its verification method, as JSON text.
    pub fn did(&self) -> Result<String, SidecarError> {
        self.call("GET", "/did", None)
    }

    /// The public keys in Multikey form, as JSON text.
    pub fn public_keys(&self) -> Result<String, SidecarError> {
        self.call("GET", "/pubkey", None)
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<String, SidecarError> {
        if let Some(why) = &self.token_problem {
            return Err(SidecarError::new(why.clone()));
        }
        let url = &self.url;
        let unreachable =
            |why: String| SidecarError::new(format!("cannot reach the sidecar at {url}: {why}"));
        let seconds = self.timeout_seconds;
        if !seconds.is_finite() && seconds != f64::INFINITY || seconds < 0.0 {
            return Err(SidecarError::new(
                "timeout is a number of seconds, or infinity for no limit",
            ));
        }
        let at = rule(json!({
            "fn": "sidecarRequest", "url": url, "method": method, "path": path, "body": body,
            "token": self.token.as_deref().map(String::as_str), "savedToken": self.from_file,
        }))
        .map_err(SidecarError::new)?;
        if let Some(why) = at["refusal"].as_str() {
            return Err(SidecarError::new(why));
        }
        let (Some(host), Some(port)) = (at["host"].as_str(), at["port"].as_u64()) else {
            return Err(SidecarError::new("the core gave no address"));
        };
        let port = port as u16;
        // About 31 years stands for no limit.
        let deadline = Instant::now() + Duration::from_secs_f64(seconds.min(1e9));
        let mut found: Vec<IpAddr> = match at["addresses"].as_array() {
            Some(all) => all
                .iter()
                .filter_map(|a| a.as_str().and_then(|a| a.parse().ok()))
                .collect(),
            None => self
                .network
                .addresses(host, port, deadline)
                .map_err(unreachable)?,
        };
        if at["privateOnly"] == true {
            let ips: Vec<String> = found.iter().map(IpAddr::to_string).collect();
            let kept = rule(json!({"fn": "nearbyAddresses", "ips": ips, "host": host}))
                .map_err(SidecarError::new)?;
            if let Some(why) = kept["refusal"].as_str() {
                return Err(SidecarError::new(why));
            }
            found = kept["ips"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str().and_then(|a| a.parse().ok()))
                .collect();
        }
        let bytes = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(at["bytesB64"].as_str().unwrap_or_default())
                .map_err(|e| SidecarError::new(e.to_string()))?,
        );
        let tls = at["tls"] == true;
        let stream = self
            .network
            .open(&found, port, host, tls, deadline)
            .map_err(unreachable)?;
        match exchange(stream, &bytes, "sidecar", deadline).map_err(unreachable)? {
            Answer::Got(text) => match serde_json::from_str::<Value>(&text) {
                Ok(_) => Ok(text),
                Err(_) => Err(unreachable("the answer cannot be read as JSON".into())),
            },
            Answer::Refused {
                why, status: None, ..
            } => Err(unreachable(why)),
            Answer::Refused {
                why,
                status: Some(status),
                ..
            } if !(400..600).contains(&status) => Err(unreachable(why)),
            Answer::Refused {
                mut why,
                status: Some(status),
                ..
            } => {
                if status == 401 && self.token.is_some() && at["tokenSent"] != true {
                    why.push_str(
                        " (the token in ~/.vouch/sidecar-token is sent only to a sidecar on this \
                         machine: pass the token as token or VOUCH_SIDECAR_TOKEN)",
                    );
                }
                Err(SidecarError {
                    status,
                    reason: why,
                })
            }
        }
    }
}

/// The token the sidecar saved, when the file is this user's own.
fn saved_token() -> Result<Option<Zeroizing<String>>, String> {
    let mut answer = identity_store::rules_json_text(json!({"fn": "sidecarToken"}).to_string())
        .map_err(|e| e.to_string())?;
    if let Some(why) = answer["refusal"].as_str() {
        return Err(why.to_string());
    }
    Ok(match answer["token"].take() {
        Value::String(token) => Some(Zeroizing::new(token)),
        _ => None,
    })
}
