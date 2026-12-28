//! The caller's workload, read from the client certificate of its TLS
//! connection, so a [`Guard`](super::Guard) with
//! [`SpiffeBindings`](super::SpiffeBindings) needs no ID from your code.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};

use crate::guard::rules_json;

/// One question the certificate check asks: did this key sign these bytes?
pub struct SignatureCheck<'a> {
    /// `"ecdsa-sha256"`, `"ecdsa-sha384"`, `"ecdsa-sha512"`, `"rsa-sha256"`,
    /// `"rsa-sha384"`, `"rsa-sha512"`, `"rsa-pss-sha256"`, `"rsa-pss-sha384"`
    /// or `"rsa-pss-sha512"`. Ed25519 is checked here and never asked.
    pub algorithm: &'a str,
    /// The signer's public key, as a DER `SubjectPublicKeyInfo`.
    pub public_key: &'a [u8],
    /// What was signed.
    pub message: &'a [u8],
    /// The signature, as the certificate holds it (ECDSA in DER).
    pub signature: &'a [u8],
}

/// Why a certificate names no workload. [`Self::reason`] is a fixed code, the
/// same in every Vouch Protocol SDK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCertificateError(String, Option<String>);

impl PeerCertificateError {
    /// `"svid_unavailable"`, `"svid_malformed"`, `"svid_expired"`,
    /// `"svid_not_yet_valid"`, `"svid_untrusted"` or
    /// `"trust_domain_not_accepted"`; else a setup mistake in plain words.
    pub fn reason(&self) -> &str {
        &self.0
    }

    /// More in plain words, when there is more to say: a signature the
    /// built-in check does not take is named here.
    pub fn detail(&self) -> Option<&str> {
        self.1.as_deref()
    }
}

impl fmt::Display for PeerCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)?;
        match &self.1 {
            Some(detail) => write!(f, ": {detail}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for PeerCertificateError {}

type Verify = Box<dyn Fn(&SignatureCheck<'_>) -> bool + Send + Sync>;

/// Reads the caller's SPIFFE ID from its client certificate. The same rules as
/// `PeerCertificate` in the Python SDK:
///
/// - exactly one URI subject alternative name, a SPIFFE ID with a path;
/// - the leaf is no CA, may sign, and is inside its validity window;
/// - it chains to an authority of the trust domain its own SPIFFE ID names.
///
/// The certificate must come from your TLS layer, which checked that the
/// client holds its key. Never read it from a header.
///
/// Ed25519 signatures, and ECDSA P-256 with SHA-256 (what SPIRE uses by
/// default), are checked here. For RSA or another curve, give
/// [`Self::verify_with`] a function that asks your TLS library; without one,
/// such a certificate is refused, and the refusal names the algorithm. Your
/// function, once given, checks every signature but Ed25519, P-256 too.
///
/// Give the reader to a guard with
/// [`GuardOptions::peer_certificate`](super::GuardOptions::peer_certificate),
/// and set [`Call::peer_certificate`](super::Call) on each call.
pub struct PeerCertificate {
    bundles: Value,
    verify: Option<Verify>,
    /// Trust domain to certificates that signed a leaf before. A resumed TLS
    /// session shows the leaf alone, so these are tried for it.
    kept: Mutex<BTreeMap<String, Vec<String>>>,
    told: Mutex<BTreeSet<String>>,
}

impl fmt::Debug for PeerCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerCertificate").finish_non_exhaustive()
    }
}

impl PeerCertificate {
    /// `bundles` holds, for each trust domain you accept, the PEM text of its
    /// certificate authorities: `[("example.org", bundle_pem)]`.
    pub fn new(bundles: &[(&str, &str)]) -> Result<Self, PeerCertificateError> {
        let mut map = Map::new();
        for (domain, pem) in bundles {
            map.insert(domain.to_string(), json!(pem));
        }
        let bundles = Value::Object(map);
        rules_json(&json!({"fn": "peerId", "bundles": bundles}))
            .map_err(|e| PeerCertificateError(e.to_string(), None))?;
        Ok(PeerCertificate {
            bundles,
            verify: None,
            kept: Mutex::default(),
            told: Mutex::default(),
        })
    }

    /// Check ECDSA and RSA signatures with `verify`, which answers true only
    /// when the key signed the message. It takes the place of the built-in
    /// P-256 check.
    pub fn verify_with(
        mut self,
        verify: impl Fn(&SignatureCheck<'_>) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.verify = Some(Box::new(verify));
        self
    }

    /// The caller's SPIFFE ID. `chain` is what the client showed, in DER, leaf
    /// first.
    pub fn read(&self, chain: &[Vec<u8>]) -> Result<String, PeerCertificateError> {
        self.read_at(chain, SystemTime::now())
    }

    /// [`Self::read`] at a time of your choosing.
    pub fn read_at(
        &self,
        chain: &[Vec<u8>],
        at: SystemTime,
    ) -> Result<String, PeerCertificateError> {
        let failed = |why: &str| PeerCertificateError(why.to_string(), None);
        let now_ms = at
            .duration_since(UNIX_EPOCH)
            .map_err(|_| failed("svid_malformed"))?
            .as_millis() as i64;
        let chain: Vec<String> = chain.iter().map(|c| STANDARD.encode(c)).collect();
        let mut answers: Vec<Value> = Vec::new();
        // One look at what was kept, for the whole read: every round asks
        // the same questions in the same order.
        let domain_kept = self.kept_certificates();
        // The search asks at most 64 signatures, twice over.
        for _ in 0..=128 {
            let answer = rules_json(&json!({
                "fn": "peerId",
                "bundles": self.bundles,
                "chain": chain,
                "nowMs": now_ms,
                "kept": domain_kept,
                "answers": answers,
                "builtIn": self.verify.is_none(),
            }))
            .map_err(|_| failed("svid_malformed"))?;
            if answer["next"] == "verify" {
                answers.push(json!({"question": answer["question"], "yes": self.check(&answer)}));
                continue;
            }
            let Some(id) = answer["spiffeId"].as_str() else {
                return Err(PeerCertificateError(
                    answer["reason"]
                        .as_str()
                        .unwrap_or("svid_untrusted")
                        .to_string(),
                    answer["detail"].as_str().map(str::to_string),
                ));
            };
            self.keep(id, &answer["kept"]);
            return Ok(id.to_string());
        }
        Err(failed("svid_untrusted"))
    }

    /// [`Self::read`], but `None` on any refusal, said once to standard error.
    pub fn read_or_none(&self, chain: &[Vec<u8>]) -> Option<String> {
        self.read_or_none_at(chain, SystemTime::now())
    }

    pub(crate) fn read_or_none_at(&self, chain: &[Vec<u8>], at: SystemTime) -> Option<String> {
        match self.read_at(chain, at) {
            Ok(id) => Some(id),
            Err(why) => {
                let new = self
                    .told
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(why.to_string());
                if new {
                    eprintln!(
                        "Vouch Protocol: a call's client certificate names no workload this \
                         server accepts ({why})"
                    );
                }
                None
            }
        }
    }

    fn check(&self, question: &Value) -> bool {
        let Some(verify) = &self.verify else {
            return false;
        };
        let bytes = |name: &str| STANDARD.decode(question[name].as_str().unwrap_or("")).ok();
        match (
            question["algorithm"].as_str(),
            bytes("publicKey"),
            bytes("message"),
            bytes("signature"),
        ) {
            (Some(algorithm), Some(public_key), Some(message), Some(signature)) => {
                verify(&SignatureCheck {
                    algorithm,
                    public_key: &public_key,
                    message: &message,
                    signature: &signature,
                })
            }
            _ => false,
        }
    }

    fn kept_certificates(&self) -> Vec<String> {
        self.kept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .flatten()
            .cloned()
            .collect()
    }

    /// Remember the certificates that signed a leaf. Each is checked again
    /// whenever it is used.
    fn keep(&self, id: &str, between: &Value) {
        let domain = id
            .trim_start_matches("spiffe://")
            .split('/')
            .next()
            .unwrap_or_default();
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        let list = kept.entry(domain.to_string()).or_default();
        for cert in between.as_array().into_iter().flatten() {
            if let Some(cert) = cert.as_str() {
                if !list.iter().any(|c| c == cert) {
                    list.push(cert.to_string());
                }
            }
        }
        let extra = list.len().saturating_sub(32);
        list.drain(..extra);
    }
}
