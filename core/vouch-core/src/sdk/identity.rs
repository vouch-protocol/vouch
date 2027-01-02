//! `AgentIdentity`: one value that signs and verifies.

use super::telemetry;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use super::replay::{default_replay_store, mark, Marked, ReplayStore};
use super::{amount_json, protocol_time};
use crate::authority_state::parse_json_no_duplicates;
use crate::delegation::KnownGrantKeys;
use crate::error::{CoreError, Result};
use crate::issuance::{
    check_issuer, did_key_mismatch, issue_credential, prepare_signing, IssueRequest,
    DEFAULT_VALID_SECONDS,
};
use crate::keys::{strict_verifying_key, Ed25519KeyPair};
use crate::{decision, did_web, help, identity, identity_store, multikey};

const NOT_VERIFIED: &str = "credential did not verify";
const ALREADY_USED: &str = "this credential was already used";
const STORE_FAILED: &str = "the replay store could not answer";

fn refused(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// Who an agent is: its DID and the key it signs with.
///
/// ```
/// use vouch_core::sdk::AgentIdentity;
///
/// # fn main() -> vouch_core::Result<()> {
/// let agent = AgentIdentity::create()?;
/// let credential = agent.sign("read_customer", "crm", "customers/7")?;
///
/// assert!(agent.verify(&credential).valid);
/// // A credential is good for one use.
/// assert!(!agent.verify(&credential).valid);
/// # Ok(())
/// # }
/// ```
pub struct AgentIdentity {
    did: String,
    key: Key,
    /// The post-quantum keys of a saved identity, as the core's `K` holds
    /// them. Private.
    post_quantum: Map<String, Value>,
    default_expiry_seconds: i64,
    /// Other issuers this one accepts: their Ed25519 keys, and their ML-DSA
    /// keys when given.
    trusted: BTreeMap<String, Vec<u8>>,
    trusted_mldsa: BTreeMap<String, Vec<u8>>,
    store: Arc<dyn ReplayStore>,
    /// The grant chain this identity works under (root first), when it was
    /// made by [`AgentIdentity::helper`] or as a replica.
    pub(super) held: std::sync::Mutex<Option<Value>>,
    /// The job card given once to `helper` or `sign_call` (root first). Those
    /// two use it, and any call that is one for the card. Whatever else this
    /// identity signs stays as it was.
    pub(super) kept_card: std::sync::Mutex<Option<Value>>,
}

/// A function that signs for a key that never enters this program: it gets
/// the 64 bytes to sign and gives back the 64-byte Ed25519 signature.
pub type SignFunction =
    Arc<dyn Fn(&[u8]) -> std::result::Result<Vec<u8>, super::BoxError> + Send + Sync>;

enum Key {
    Here(Ed25519KeyPair),
    Elsewhere {
        public: [u8; 32],
        sign: SignFunction,
    },
}

/// What [`AgentIdentity::sign_with`] can also say.
#[derive(Debug, Clone)]
pub struct SignOptions<'a> {
    /// What the action spends. Needed under a grant that caps spending.
    pub amount: Option<f64>,
    /// How long the credential lasts, in place of the identity's own default.
    pub valid_seconds: Option<i64>,
    /// The grant you sign under: a grant, or a chain from [`grant_chain`].
    /// Left out, it is the grant this identity holds (a helper's), else the
    /// one `VOUCH_GRANT` names, when there is one.
    pub parent_credential: Option<&'a str>,
    /// Add a post-quantum proof for each post-quantum key the identity holds.
    /// On by default; `false` signs with the Ed25519 key alone. It never
    /// makes a key up.
    pub post_quantum: bool,
}

impl Default for SignOptions<'_> {
    fn default() -> Self {
        SignOptions {
            amount: None,
            valid_seconds: None,
            parent_credential: None,
            post_quantum: true,
        }
    }
}

/// How [`AgentIdentity::verify_with`] judges a credential.
#[derive(Debug, Clone)]
pub struct VerifyOptions<'a> {
    /// The DIDs that may start a chain of grants. Left empty, they are this
    /// identity and the issuers it trusts.
    pub trusted_root: Vec<&'a str>,
    /// Refuse a credential, or a grant above it, without a post-quantum proof.
    /// On by default; `false` accepts Ed25519-only credentials from issuers
    /// whose ML-DSA key is not known.
    pub require_post_quantum: bool,
    /// The proofs the credential must carry, by name.
    pub require_suites: Vec<&'a str>,
    /// The resource the credential must be for.
    pub expected_resource: Option<&'a str>,
    /// DID documents you fetched: DID to document.
    pub documents: Option<&'a Value>,
    /// Status lists you fetched: URL to list. A credential that names a list
    /// you did not give is refused.
    pub status_lists: Option<&'a Value>,
}

impl Default for VerifyOptions<'_> {
    fn default() -> Self {
        VerifyOptions {
            trusted_root: Vec::new(),
            require_post_quantum: true,
            require_suites: Vec::new(),
            expected_resource: None,
            documents: None,
            status_lists: None,
        }
    }
}

/// What [`AgentIdentity::delegate_with`] can also say.
#[derive(Debug, Clone)]
pub struct DelegateOptions<'a> {
    /// The most that one action under the grant may spend.
    pub max_spend: Option<f64>,
    /// How long the grant lasts, in place of the identity's own default.
    pub valid_seconds: Option<i64>,
    /// The grant you hold, to pass on a part of it.
    pub parent_credential: Option<&'a str>,
    /// Add a post-quantum proof for each post-quantum key held. On by
    /// default; `false` signs with the Ed25519 key alone.
    pub post_quantum: bool,
}

impl Default for DelegateOptions<'_> {
    fn default() -> Self {
        DelegateOptions {
            max_spend: None,
            valid_seconds: None,
            parent_credential: None,
            post_quantum: true,
        }
    }
}

/// What [`AgentIdentity::sign_agent_card_with`] can also say.
#[derive(Debug, Clone)]
pub struct AgentCardOptions<'a> {
    /// How long the credential lasts. Left out, 30 days for a card that lists
    /// the extension (the most a guard takes by default), and the identity's own default
    /// for any other card.
    pub valid_seconds: Option<i64>,
    /// The grant you sign under: a grant, or a chain from [`grant_chain`]. Left
    /// out, the card is signed under none: the one `VOUCH_GRANT` names is for
    /// calls.
    pub parent_credential: Option<&'a str>,
    /// Add a post-quantum proof for each post-quantum key held. On by
    /// default; `false` signs with the Ed25519 key alone.
    pub post_quantum: bool,
}

impl Default for AgentCardOptions<'_> {
    fn default() -> Self {
        AgentCardOptions {
            valid_seconds: None,
            parent_credential: None,
            post_quantum: true,
        }
    }
}

/// What [`AgentIdentity::verify`] found.
#[must_use]
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct VerifyOutcome {
    /// Whether the credential is good.
    pub valid: bool,
    /// Why not.
    pub reason: Option<String>,
    /// What to do about it, in plain words.
    pub help: Option<&'static str>,
    /// Who signed what, and for how long. Only for a good credential.
    pub passport: Option<Value>,
}

impl VerifyOutcome {
    /// The outcome the core's steps give.
    fn of(outcome: &Value) -> Self {
        if outcome["valid"] == true {
            return VerifyOutcome {
                valid: true,
                reason: None,
                help: None,
                passport: Some(outcome["passport"].clone()),
            };
        }
        VerifyOutcome::refused(outcome["reason"].as_str().unwrap_or(NOT_VERIFIED))
    }

    fn refused(reason: &str) -> Self {
        VerifyOutcome {
            valid: false,
            reason: Some(reason.into()),
            help: help::help_for(reason, None),
            passport: None,
        }
    }
}

impl AgentIdentity {
    /// A new identity with a fresh key, and an ML-DSA-44 key for post-quantum
    /// signing. Its DID holds its Ed25519 public key (did:key); a verifier
    /// pins its ML-DSA key with [`Self::trust`].
    pub fn create() -> Result<Self> {
        let made = identity::rules_json(
            &json!({"fn": "create", "postQuantumSuites": ["mldsa44-jcs-2024"]}),
        )?;
        Self::from_keys(&made["keys"])
    }

    /// A new identity with a fresh key for a domain, such as
    /// `"agent.example.com"`. Publish its public key at that domain.
    pub fn create_for_domain(domain: &str) -> Result<Self> {
        if domain.starts_with("did:") {
            return Err(refused("give the domain alone, such as agent.example.com"));
        }
        let did = did_web::normalize_root(domain)?;
        let mut agent = Self::create()?;
        agent.did = did;
        Ok(agent)
    }

    /// The identity you saved: its DID and the 32 bytes of [`Self::seed`].
    ///
    /// ```
    /// use vouch_core::sdk::AgentIdentity;
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let agent = AgentIdentity::create()?;
    /// let (did, seed) = (agent.did().to_string(), agent.seed()?);
    ///
    /// let same = AgentIdentity::load(&did, &seed)?;
    /// assert_eq!(same.public_key(), agent.public_key());
    /// # Ok(())
    /// # }
    /// ```
    pub fn load(did: &str, seed: &[u8]) -> Result<Self> {
        check_issuer(did)?;
        let key = Ed25519KeyPair::from_seed_slice(seed)?;
        match did_key_mismatch(did, &key.public_key()) {
            Some(problem) => Err(refused(problem)),
            None => Ok(Self::of(did.into(), key)),
        }
    }

    /// The identity this computer saved, the one `vouch init` made: the key
    /// `VOUCH_KEY` names, else the identity `did` (or `VOUCH_DID`) names in
    /// the keystore, else the only one saved there. A locked identity opens
    /// with `VOUCH_KEY_PASSPHRASE`. With several saved and none chosen, this
    /// is an error that says so.
    ///
    /// ```no_run
    /// use vouch_core::sdk::AgentIdentity;
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let agent = AgentIdentity::load_saved(None)?;
    /// println!("{}", agent.did());
    /// # Ok(())
    /// # }
    /// ```
    pub fn load_saved(did: Option<&str>) -> Result<Self> {
        let mut answer = store(json!({"fn": "load", "did": did}))?;
        let keys = answer["keys"].take();
        Self::from_keys(&keys)
    }

    /// From the core's `K`.
    pub(crate) fn from_keys(keys: &Value) -> Result<Self> {
        let text = |name: &str| keys[name].as_str().unwrap_or_default();
        let seed = Zeroizing::new(identity::decode_b64(text("ed25519Seed"), "seed")?.to_vec());
        let mut agent = Self::of(text("did").into(), Ed25519KeyPair::from_seed_slice(&seed)?);
        for name in [
            "mldsaSecretKey",
            "mldsaPublicKey",
            "slhdsa128SecretKey",
            "slhdsa128PublicKey",
            "other",
        ] {
            if let Some(value) = keys.get(name) {
                agent.post_quantum.insert(name.into(), value.clone());
            }
        }
        Ok(agent)
    }

    /// An identity whose Ed25519 key is held elsewhere and never comes here:
    /// a cloud key service, a hardware key, another process. `public_key` is
    /// a Multikey, a JWK or PEM text. `sign` gets the 64 bytes to sign and
    /// gives back the 64-byte signature, which is checked against
    /// `public_key` before the credential is handed out.
    ///
    /// Such an identity signs, delegates and verifies. Its ML-DSA key is not
    /// here, so it signs with the Ed25519 key alone, and only when told to
    /// (`post_quantum: false`). A verifier takes that only when it opts out.
    /// It cannot be saved.
    ///
    /// ```
    /// use vouch_core::keys::Ed25519KeyPair;
    /// use vouch_core::sdk::{AgentIdentity, SignOptions, VerifyOptions};
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let service = Ed25519KeyPair::generate()?; // stands in for a key service
    /// let public_key = service.public_multikey();
    /// let agent = AgentIdentity::from_backend("did:web:shop.example.com", &public_key, move |bytes| {
    ///     Ok(service.sign(bytes).to_vec())
    /// })?;
    /// assert!(agent.sign("pay", "bank", "accounts/7").is_err());
    ///
    /// let classical = SignOptions { post_quantum: false, ..Default::default() };
    /// let credential = agent.sign_with("pay", "bank", "accounts/7", classical)?;
    /// let opt_out = VerifyOptions { require_post_quantum: false, ..Default::default() };
    /// assert!(agent.verify_with(&credential, &opt_out).valid);
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_backend(
        did: &str,
        public_key: &str,
        sign: impl Fn(&[u8]) -> std::result::Result<Vec<u8>, super::BoxError> + Send + Sync + 'static,
    ) -> Result<Self> {
        identity::check_identity_did(did)?;
        let answer = identity::rules_json(&json!({"fn": "publicKey", "text": public_key}))?;
        let raw = identity::decode_b64(
            answer["publicKey"].as_str().unwrap_or_default(),
            "publicKey",
        )?;
        strict_verifying_key(&raw)?;
        if let Some(problem) = did_key_mismatch(did, &raw) {
            return Err(refused(problem));
        }
        let public: [u8; 32] = raw[..]
            .try_into()
            .map_err(|_| refused("publicKey must be 32 bytes"))?;
        Ok(Self::with_key(
            did.into(),
            Key::Elsewhere {
                public,
                sign: Arc::new(sign),
            },
        ))
    }

    /// Save this identity, in `key_dir` or the keystore (`~/.vouch/keys`),
    /// locked with `passphrase` when one is given. With none, the lock is a
    /// random key kept in the OS vault (the macOS Keychain, Windows DPAPI, or
    /// the TPM or Secret Service on Linux), else `VOUCH_KEY_PASSPHRASE`; with
    /// neither, the save is refused. What comes back says where.
    pub fn save(&self, passphrase: Option<&str>, key_dir: Option<&str>) -> Result<String> {
        let Key::Here(key) = &self.key else {
            return Err(refused(format!(
                "the key of {} is held elsewhere, so there is nothing here to save",
                self.did
            )));
        };
        let answer = store(json!({
            "fn": "save",
            "keys": self.keys_json(key),
            "passphrase": passphrase,
            "keyDir": key_dir,
        }))?;
        Ok(answer["location"].as_str().unwrap_or_default().into())
    }

    fn keys_json(&self, key: &Ed25519KeyPair) -> Value {
        let mut keys = self.post_quantum.clone();
        keys.insert("did".into(), self.did.clone().into());
        keys.insert("ed25519Seed".into(), identity::b64(&key.seed()).into());
        keys.insert(
            "ed25519PublicKey".into(),
            identity::b64(&key.public_key()).into(),
        );
        Value::Object(keys)
    }

    fn of(did: String, key: Ed25519KeyPair) -> Self {
        Self::with_key(did, Key::Here(key))
    }

    fn with_key(did: String, key: Key) -> Self {
        AgentIdentity {
            did,
            key,
            post_quantum: Map::new(),
            default_expiry_seconds: DEFAULT_VALID_SECONDS,
            trusted: BTreeMap::new(),
            trusted_mldsa: BTreeMap::new(),
            store: default_replay_store(),
            held: std::sync::Mutex::new(None),
            kept_card: std::sync::Mutex::new(None),
        }
    }

    /// The same identity, with another lifetime for what it signs. Without it,
    /// that is 300 seconds.
    pub fn default_expiry_seconds(mut self, seconds: i64) -> Self {
        self.default_expiry_seconds = seconds;
        self
    }

    /// The same identity, with your own memory of used credentials. Without it,
    /// everything in this program shares [`default_replay_store`].
    pub fn replay_store(mut self, store: impl ReplayStore + 'static) -> Self {
        self.store = Arc::new(store);
        self
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// The ML-DSA key pair this identity holds here, as standard base64
    /// `(secret, public)`, for the core rules that add the ML-DSA proof.
    pub(crate) fn mldsa_key_texts(&self) -> Option<(String, String)> {
        let secret = self.post_quantum.get("mldsaSecretKey")?.as_str()?;
        let public = self.post_quantum.get("mldsaPublicKey")?.as_str()?;
        Some((secret.to_string(), public.to_string()))
    }

    /// The ML-DSA key pair that makes the second signature of `what`. The
    /// error says how to add one, or to sign with one signature by `one`.
    pub(crate) fn record_key(&self, what: &str, one: &str) -> Result<crate::pq::MlDsaKeyPair> {
        let held = match &self.key {
            Key::Here(_) => self.mldsa_key_texts(),
            Key::Elsewhere { .. } => None,
        };
        let (secret, public) = held.ok_or_else(|| {
            refused(&format!(
                "{} has no ML-DSA key here, and {what} has two signatures. Add one: vouch init \
                 --add-post-quantum-key. Or sign with one: {one}",
                self.did
            ))
        })?;
        crate::pq::MlDsaKeyPair::from_bytes(
            &identity::decode_b64(&secret, "mldsaSecretKey")?,
            &identity::decode_b64(&public, "mldsaPublicKey")?,
        )
    }

    /// The ML-DSA public key, of whatever level the identity holds, if it
    /// holds one.
    pub fn mldsa_public_key(&self) -> Option<Vec<u8>> {
        let text = self.post_quantum.get("mldsaPublicKey")?.as_str()?;
        identity::decode_b64(text, "mldsaPublicKey")
            .ok()
            .map(|k| k.to_vec())
    }

    /// [`AgentIdentity::mldsa_public_key`] as a "u" Multikey, the form
    /// [`crate::sdk::SecondSignature::with_key`] takes.
    pub fn public_key_mldsa_multikey(&self) -> Option<String> {
        crate::multikey::encode_mldsa_public(&self.mldsa_public_key()?).ok()
    }

    /// The Ed25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        match &self.key {
            Key::Here(key) => key.public_key(),
            Key::Elsewhere { public, .. } => *public,
        }
    }

    /// The private key. Keep it secret: whoever has it can sign as this agent.
    /// An identity whose key is held elsewhere has none to give.
    pub fn seed(&self) -> Result<[u8; 32]> {
        match &self.key {
            Key::Here(key) => Ok(key.seed()),
            Key::Elsewhere { .. } => Err(refused(format!(
                "the private key of {} is held elsewhere and never comes here",
                self.did
            ))),
        }
    }

    /// Sign one action: what is done, at which service, and on what. What comes
    /// back is a credential, as JSON text.
    pub fn sign(&self, action: &str, target: &str, resource: &str) -> Result<String> {
        self.sign_with(action, target, resource, SignOptions::default())
    }

    /// [`Self::sign`], and more about it.
    ///
    /// ```
    /// use vouch_core::sdk::{AgentIdentity, DelegateOptions, SignOptions};
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let boss = AgentIdentity::create()?;
    /// let helper = AgentIdentity::create()?;
    ///
    /// // The helper may pay from this one account, at most 50 each time.
    /// let grant = boss.delegate_with(
    ///     &helper.agent_line()?, "pay", "bank", "accounts/7",
    ///     DelegateOptions { max_spend: Some(50.0), ..Default::default() },
    /// )?;
    /// let pay = |amount| helper.sign_with(
    ///     "pay", "bank", "accounts/7",
    ///     SignOptions { amount: Some(amount), parent_credential: Some(&grant), ..Default::default() },
    /// );
    ///
    /// assert!(pay(20.0).is_ok());
    /// assert!(pay(80.0).is_err());
    /// # Ok(())
    /// # }
    /// ```
    pub fn sign_with(
        &self,
        action: &str,
        target: &str,
        resource: &str,
        options: SignOptions,
    ) -> Result<String> {
        let mut intent = json!({"action": action, "target": target, "resource": resource});
        if let Some(amount) = options.amount {
            intent["amount"] = spend(amount, "amount")?;
        }
        let parent = self.parent_of(options.parent_credential, resource)?;
        self.issue(intent, options.valid_seconds, parent, options.post_quantum)
    }

    /// Sign an A2A Agent Card. `card` is the card as JSON text, as it will be
    /// served. What comes back is the card with this identity's credential on
    /// it: in the extension [`A2A_EXTENSION_URI`](crate::agent_card::A2A_EXTENSION_URI)
    /// when the card declares it, else as its `vouchCredential`.
    ///
    /// ```
    /// use vouch_core::sdk::AgentIdentity;
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let agent = AgentIdentity::create()?;
    /// let card = r#"{"name": "Billing agent", "url": "https://agents.example.com/a2a"}"#;
    /// let signed = agent.sign_agent_card(card)?;
    /// assert!(signed.contains("vouchCredential"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn sign_agent_card(&self, card: &str) -> Result<String> {
        self.sign_agent_card_with(card, AgentCardOptions::default())
    }

    /// [`Self::sign_agent_card`], and more about it.
    ///
    /// An error says which address in the card is not this identity's, and what
    /// to do ([`intent_to_sign`](crate::agent_card::intent_to_sign)).
    pub fn sign_agent_card_with(&self, card: &str, options: AgentCardOptions) -> Result<String> {
        let parent = options.parent_credential.map(read_grant).transpose()?;
        let (intent, lasts) = crate::agent_card::intent_to_sign(card, &self.did, parent.as_ref())?;
        let valid_seconds = options.valid_seconds.or(lasts);
        let credential = self.issue(intent, valid_seconds, parent, options.post_quantum)?;
        let credential = read(&credential, "the credential")?;
        Ok(crate::agent_card::with_credential(card, credential)?.to_string())
    }

    /// The grant to sign under: the one given, else the job card or grant under
    /// one this identity was made with (a helper's), else the card it keeps when `resource` is on that,
    /// else the one `VOUCH_GRANT` names.
    pub(super) fn parent_of(&self, given: Option<&str>, resource: &str) -> Result<Option<Value>> {
        if let Some(grant) = given {
            return read_grant(grant).map(Some);
        }
        let own = self.held_card();
        if let Some(own) = own.or_else(|| self.kept_for(&json!({ "resource": resource }))) {
            return Ok(Some(own));
        }
        let mut answer = store(json!({"fn": "grant", "did": self.did}))?;
        Ok(Some(answer["parentCredential"].take()).filter(|v| !v.is_null()))
    }

    /// The line this agent hands to whoever gives it permission: its DID and,
    /// for a `did:key`, every post-quantum key it signs with, as public text
    /// (`did:key:z6Mk...=uZg...`). `vouch whoami --keys` prints the same line.
    /// Give it to [`Self::delegate`] as `to`, and a server that trusts the
    /// owner needs to be told nothing about this agent.
    pub fn agent_line(&self) -> Result<String> {
        let held = |name: &str| -> Result<Option<Vec<u8>>> {
            let text = self.post_quantum.get(name).and_then(Value::as_str);
            text.map(|text| Ok(identity::decode_b64(text, name)?.to_vec()))
                .transpose()
        };
        crate::delegatee_keys::write_line(
            &self.did,
            held("mldsaPublicKey")?.as_deref(),
            held("slhdsa128PublicKey")?.as_deref(),
        )
    }

    /// Give another agent a permission: `to` may do this action, at this
    /// service, on this and what is under it. What comes back is a grant. Hand
    /// it over, and `to` signs with it as its `parent_credential`.
    ///
    /// `to` is the agent's line ([`Self::agent_line`]). The grant then names
    /// its post-quantum key, and a server that trusts you takes the agent's
    /// calls with nothing more to set up. A DID alone works too: a server must
    /// then have the agent's ML-DSA key in its policy.
    ///
    /// ```
    /// use vouch_core::sdk::{AgentIdentity, SignOptions};
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let boss = AgentIdentity::create()?;
    /// let helper = AgentIdentity::create()?;
    /// let grant = boss.delegate(&helper.agent_line()?, "read_customer", "crm", "customers")?;
    ///
    /// let under = || SignOptions { parent_credential: Some(&grant), ..Default::default() };
    /// assert!(helper.sign_with("read_customer", "crm", "customers/7", under()).is_ok());
    /// assert!(helper.sign_with("read_customer", "crm", "salaries/7", under()).is_err());
    /// # Ok(())
    /// # }
    /// ```
    pub fn delegate(&self, to: &str, action: &str, target: &str, resource: &str) -> Result<String> {
        self.delegate_with(to, action, target, resource, DelegateOptions::default())
    }

    /// [`Self::delegate`], and more about it. When you pass on a part of a grant
    /// you hold, hand over [`grant_chain`] of the two.
    pub fn delegate_with(
        &self,
        to: &str,
        action: &str,
        target: &str,
        resource: &str,
        options: DelegateOptions,
    ) -> Result<String> {
        if let Some(problem) = crate::grant_chain::grant_resource_problem(resource) {
            return Err(refused(problem));
        }
        let mut intent =
            json!({"action": action, "target": target, "resource": resource, "delegatee": to});
        if let Some(most) = options.max_spend {
            intent["policy"] = json!({"maxSpend": spend(most, "max_spend")?});
        }
        let under_operator = options.parent_credential.is_none();
        let parent = self.parent_of(options.parent_credential, resource)?;
        let made = self.issue(
            intent,
            options.valid_seconds,
            parent.clone(),
            options.post_quantum,
        )?;
        // Under VOUCH_GRANT, or the chain this identity holds, the caller did
        // not name the grant above, so the whole chain comes back.
        match parent.filter(|_| under_operator) {
            Some(parent) => Ok(Value::Array(crate::grant_chain::grant_chain(
                &parent,
                &read(&made, "grant")?,
            )?)
            .to_string()),
            None => Ok(made),
        }
    }

    pub(super) fn issue(
        &self,
        intent: Value,
        valid_seconds: Option<i64>,
        parent_credential: Option<Value>,
        post_quantum: bool,
    ) -> Result<String> {
        self.issue_with_status(intent, valid_seconds, parent_credential, post_quantum, None)
    }

    /// [`Self::issue`] with a W3C `credentialStatus` entry, covered by the
    /// proof.
    pub(super) fn issue_with_status(
        &self,
        intent: Value,
        valid_seconds: Option<i64>,
        parent_credential: Option<Value>,
        post_quantum: bool,
        credential_status: Option<Value>,
    ) -> Result<String> {
        let mut plain = intent.clone();
        if let Value::Object(members) = &mut plain {
            crate::delegatee_keys::split_delegatee(members)?;
        }
        // The rule that signs with both keys reads an agent's line itself.
        let intent = match post_quantum {
            true => intent,
            false => plain.clone(),
        };
        let said = telemetry::enabled().then_some(plain);
        let mut mldsa = BTreeMap::new();
        if let (Some(_), Some(own)) = (&parent_credential, self.mldsa_public_key()) {
            // A grant that names another key for this agent is no use to it.
            mldsa.insert(self.did.clone(), own);
        }
        let request = IssueRequest {
            issuer_did: self.did.clone(),
            intent,
            now: protocol_time(SystemTime::now()),
            valid_seconds: Some(valid_seconds.unwrap_or(self.default_expiry_seconds)),
            parent_credential,
            credential_status,
            known_keys: KnownGrantKeys {
                ed25519: self.keys(),
                mldsa,
                ..Default::default()
            },
            ..Default::default()
        };
        let issued = self.sign_request(request, post_quantum);
        if let Some(intent) = said {
            telemetry::signed(&self.did, intent, issued.as_deref().ok());
        }
        issued
    }

    /// The Ed25519 signature of `message` (64 bytes), for the heartbeat
    /// rules that hand back the bytes to sign.
    pub(crate) fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>> {
        match &self.key {
            Key::Here(key) => Ok(key.sign(message).to_vec()),
            Key::Elsewhere { sign, .. } => super::guarded(|| sign(message))
                .and_then(std::result::Result::ok)
                .ok_or_else(|| refused("the signing backend did not sign")),
        }
    }

    /// A signing function for the same key, for a thread of its own (the
    /// heartbeat timer).
    pub(crate) fn sign_function(&self) -> Result<SignFunction> {
        match &self.key {
            Key::Here(key) => {
                let copy = Ed25519KeyPair::from_seed_slice(&key.seed())?;
                Ok(Arc::new(move |message: &[u8]| {
                    Ok(copy.sign(message).to_vec())
                }))
            }
            Key::Elsewhere { sign, .. } => Ok(sign.clone()),
        }
    }

    fn sign_request(&self, request: IssueRequest, post_quantum: bool) -> Result<String> {
        match &self.key {
            Key::Here(key) if !post_quantum => {
                Ok(issue_credential(&request, &key.seed())?.to_string())
            }
            Key::Here(key) => self.issue_post_quantum(request, key),
            Key::Elsewhere { public, sign } if !post_quantum => {
                let mut prepared = prepare_signing(&request)?;
                let input = identity::decode_b64(
                    prepared["signingInput"].as_str().unwrap_or_default(),
                    "signingInput",
                )?;
                let signature = super::guarded(|| sign(&input))
                    .and_then(std::result::Result::ok)
                    .ok_or_else(|| refused("the signing backend did not sign"))?;
                let answer = identity::rules_json(&json!({
                    "fn": "attach",
                    "prepared": {
                        "credential": prepared["credential"].take(),
                        "proof": prepared["proof"].take(),
                    },
                    "publicKey": identity::b64(public),
                    "signature": identity::b64(&signature),
                }))?;
                Ok(answer["credential"].to_string())
            }
            Key::Elsewhere { .. } => Err(refused(format!(
                "the key of {} is held elsewhere, so this identity signs with the Ed25519 key \
                 alone: a post-quantum proof set needs every key in this process. Sign with \
                 post_quantum: false",
                self.did
            ))),
        }
    }

    fn issue_post_quantum(&self, request: IssueRequest, key: &Ed25519KeyPair) -> Result<String> {
        let ml = self.post_quantum.contains_key("mldsaSecretKey");
        if !ml {
            return Err(refused(format!(
                "{} holds no post-quantum key, so it cannot sign with one",
                self.did
            )));
        }
        let mut sign = request.intent.clone();
        sign["validSeconds"] = json!(request.valid_seconds);
        if let Some(parent) = &request.parent_credential {
            sign["parentCredential"] = parent.clone();
        }
        if let Some(status) = &request.credential_status {
            sign["credentialStatus"] = status.clone();
        }
        let delegatee = sign.get("delegatee").is_some();
        let mut policy = match sign.as_object_mut().and_then(|m| m.remove("policy")) {
            Some(Value::Object(policy)) => policy,
            Some(_) => return Err(refused("a grant's policy must be an object")),
            None => Map::new(),
        };
        if let Some(cap) = policy.remove("maxSpend") {
            sign["maxSpend"] = cap;
        }
        let request = json!({
            "fn": "sign",
            "keys": self.keys_json(key),
            "now": request.now,
            "sign": sign,
            "postQuantum": true,
        });
        // A policy that says more than a spending cap (a job card's) goes
        // through the same sign rule, and is signed as it is.
        let mut answer = if policy.is_empty() {
            identity::rules_json(&request)?
        } else {
            crate::sign_request::sign_json_with_policy(&request, &policy)?
        };
        let mut credential = answer["credential"].take();
        // A grant under a grant comes back as the chain: the grant itself is
        // the last of it.
        if delegatee {
            if let Value::Array(chain) = &mut credential {
                credential = chain.pop().unwrap_or(Value::Null);
            }
        }
        Ok(credential.to_string())
    }

    /// Accept what this DID signs, under this Ed25519 key and, for its
    /// post-quantum proof, this ML-DSA key. A did:key names only its Ed25519
    /// key, so its ML-DSA key is pinned here: without it, its post-quantum
    /// credentials are refused.
    ///
    /// ```
    /// use vouch_core::sdk::AgentIdentity;
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let partner = AgentIdentity::create()?;
    /// let mut server = AgentIdentity::create()?;
    /// let credential = partner.sign("read_customer", "crm", "customers/7")?;
    /// assert!(!server.verify(&credential).valid);
    ///
    /// server.trust(partner.did(), &partner.public_key(), partner.mldsa_public_key().as_deref())?;
    /// assert!(server.verify(&credential).valid);
    /// # Ok(())
    /// # }
    /// ```
    pub fn trust(
        &mut self,
        did: &str,
        public_key: &[u8],
        mldsa_public_key: Option<&[u8]>,
    ) -> Result<()> {
        let did = did_web::normalize_root(did)?;
        strict_verifying_key(public_key)?;
        if let Some(problem) = did_key_mismatch(&did, public_key) {
            return Err(refused(problem));
        }
        if let Some(mldsa) = mldsa_public_key {
            if crate::pq::MlDsaLevel::of_public_len(mldsa.len()).is_none() {
                return Err(refused(
                    "the ML-DSA key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key",
                ));
            }
            self.trusted_mldsa.insert(did.clone(), mldsa.to_vec());
        } else {
            self.trusted_mldsa.remove(&did);
        }
        self.trusted.insert(did, public_key.to_vec());
        Ok(())
    }

    /// The keys this identity knows: its own, and those of who it trusts.
    fn keys(&self) -> BTreeMap<String, Vec<u8>> {
        let mut keys = self.trusted.clone();
        keys.insert(self.did.clone(), self.public_key().to_vec());
        keys
    }

    /// Check a credential from this identity or from one it was told to
    /// [`trust`](Self::trust): its signature, its dates, and that it was not
    /// used before.
    ///
    /// It fetches nothing. A credential that says where to look up whether it
    /// was cancelled is refused: a [`Guard`](super::Guard) can look.
    pub fn verify(&self, credential: &str) -> VerifyOutcome {
        self.checked(credential, &SystemTime::now)
    }

    /// [`Self::verify`], with a chain of grants judged from the roots you
    /// name, and the documents and status lists you fetched. It fetches
    /// nothing itself: what a credential names and you did not give counts as
    /// a fetch that failed.
    ///
    /// ```
    /// use vouch_core::sdk::{AgentIdentity, VerifyOptions};
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let agent = AgentIdentity::create()?;
    /// let credential = agent.sign("read_customer", "crm", "customers/7")?;
    /// let options = VerifyOptions { expected_resource: Some("customers/7"), ..Default::default() };
    /// assert!(agent.verify_with(&credential, &options).valid);
    /// # Ok(())
    /// # }
    /// ```
    pub fn verify_with(&self, credential: &str, options: &VerifyOptions) -> VerifyOutcome {
        self.stepped(credential, options, &SystemTime::now)
    }

    fn stepped(
        &self,
        credential: &str,
        options: &VerifyOptions,
        clock: &dyn Fn() -> SystemTime,
    ) -> VerifyOutcome {
        let mut own = Map::new();
        own.insert("did".into(), self.did.clone().into());
        own.insert(
            "ed25519PublicKey".into(),
            identity::b64(&self.public_key()).into(),
        );
        for name in ["mldsaPublicKey", "slhdsa128PublicKey"] {
            if let Some(value) = self.post_quantum.get(name) {
                own.insert(name.into(), value.clone());
            }
        }
        // The core takes this identity's own DID in `own` only, so an ML-DSA
        // key pinned for it goes there, when it holds none of its own.
        if !own.contains_key("mldsaPublicKey") {
            if let Some(pinned) = self.trusted_mldsa.get(&self.did) {
                own.insert("mldsaPublicKey".into(), identity::b64(pinned).into());
            }
        }
        let trusted: Map<String, Value> = self
            .trusted
            .iter()
            .filter(|(did, _)| **did != self.did)
            .map(|(did, key)| {
                let mut entry = json!({"ed25519": identity::b64(key)});
                if let Some(ml) = self.trusted_mldsa.get(did) {
                    entry["mldsa"] = identity::b64(ml).into();
                }
                (did.clone(), entry)
            })
            .collect();
        let mut request = json!({
            "fn": "verifyStep",
            "credential": credential,
            "now": protocol_time(clock()),
            "own": own,
            "trusted": trusted,
            "checkStatus": true,
            "requirePostQuantum": options.require_post_quantum,
            "can": ["documents", "statusLists"],
        });
        if !options.trusted_root.is_empty() {
            request["trustedRoot"] = json!(options.trusted_root);
        }
        if !options.require_suites.is_empty() {
            request["requireSuites"] = json!(options.require_suites);
        }
        if let Some(resource) = options.expected_resource {
            request["expectedResource"] = resource.into();
        }
        let mut answers = json!({"documents": {}, "statusLists": {}});
        for _ in 0..32 {
            request["answers"] = answers.clone();
            let Ok(reply) = identity::rules_json(&request) else {
                return VerifyOutcome::refused(NOT_VERIFIED);
            };
            match reply["next"].as_str() {
                Some("done") => return VerifyOutcome::of(&reply["outcome"]),
                Some("mark") => {
                    let key = reply["replay"]["key"].as_str().unwrap_or_default();
                    let expires_at = reply["replay"]["expiresAt"].as_f64().unwrap_or(f64::NAN);
                    let which = match mark(&*self.store, key, expires_at, clock) {
                        Marked::First => "ifFirst",
                        Marked::Used => "ifUsed",
                        Marked::Failed => "ifFailed",
                        Marked::Ended => return VerifyOutcome::refused(NOT_VERIFIED),
                    };
                    return VerifyOutcome::of(&reply[which]);
                }
                Some("fetch") => {
                    let Some(wanted) = reply["fetch"].as_object() else {
                        break;
                    };
                    for (kind, names) in wanted {
                        let given = match kind.as_str() {
                            "documents" => options.documents,
                            "statusLists" => options.status_lists,
                            _ => None,
                        };
                        for name in names.as_array().into_iter().flatten() {
                            let Some(name) = name.as_str() else { continue };
                            answers[kind][name] =
                                given.and_then(|g| g.get(name)).cloned().unwrap_or_default();
                        }
                    }
                }
                _ => break,
            }
        }
        VerifyOutcome::refused(NOT_VERIFIED)
    }

    fn checked(&self, credential: &str, clock: &dyn Fn() -> SystemTime) -> VerifyOutcome {
        let outcome = self.decided(credential, clock);
        telemetry::verified(
            outcome.valid,
            outcome.reason.as_deref(),
            outcome.passport.as_ref(),
            credential,
        );
        outcome
    }

    fn decided(&self, credential: &str, clock: &dyn Fn() -> SystemTime) -> VerifyOutcome {
        let keys: serde_json::Map<String, Value> = self
            .keys()
            .into_iter()
            .filter_map(|(did, key)| {
                Some((did, multikey::encode_ed25519_public(&key).ok()?.into()))
            })
            .collect();
        // A key pinned for this identity's own DID counts too: its own key,
        // when it holds one, comes first.
        let mut mldsa_keys: serde_json::Map<String, Value> = self
            .trusted_mldsa
            .iter()
            .filter_map(|(did, key)| {
                Some((did.clone(), multikey::encode_mldsa_public(key).ok()?.into()))
            })
            .collect();
        if let Some(own) = self.mldsa_public_key() {
            if let Ok(text) = multikey::encode_mldsa_public(&own) {
                mldsa_keys.insert(self.did.clone(), text.into());
            }
        }
        let answer = decision::decide_json(&json!({
            "credential": credential,
            "now": protocol_time(clock()),
            "trustedKeys": keys,
            "mldsaKeys": mldsa_keys,
            "requireTrustedIssuer": true,
            // No policy names anybody beside the trusted keys above.
            "callersByName": [],
        }));
        let Ok(answer) = answer else {
            return VerifyOutcome::refused(NOT_VERIFIED);
        };
        if answer["valid"] != true {
            return VerifyOutcome::refused(answer["reason"].as_str().unwrap_or(NOT_VERIFIED));
        }
        // One that lasts longer than half a day is a badge, shown many times.
        if answer["replay"]["singleUse"] != false {
            let key = answer["replay"]["key"].as_str().unwrap_or_default();
            let expires_at = answer["replay"]["expiresAt"].as_f64().unwrap_or(f64::NAN);
            match mark(&*self.store, key, expires_at, clock) {
                Marked::First => {}
                Marked::Used => return VerifyOutcome::refused(ALREADY_USED),
                Marked::Failed => return VerifyOutcome::refused(STORE_FAILED),
                Marked::Ended => return VerifyOutcome::refused(NOT_VERIFIED),
            }
        }
        VerifyOutcome {
            valid: true,
            reason: None,
            help: None,
            passport: Some(answer["passport"].clone()),
        }
    }
}

/// Shows the DID, and never the key.
impl AgentIdentity {
    /// The chain this identity holds, root first, or None.
    pub(super) fn held(&self) -> Option<Value> {
        self.held.lock().map(|h| h.clone()).unwrap_or(None)
    }

    /// Hold `chain` (root first) from now on.
    pub(super) fn hold(&self, chain: Value) {
        if let Ok(mut held) = self.held.lock() {
            *held = Some(chain);
        }
    }
}

impl std::fmt::Debug for AgentIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentIdentity")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

/// The chain to hand over with a grant you made under another one: `parent` is
/// the grant (or the chain) you hold, `grant` the one you made.
///
/// ```
/// use vouch_core::sdk::{grant_chain, AgentIdentity, DelegateOptions, SignOptions};
///
/// # fn main() -> vouch_core::Result<()> {
/// let (boss, manager, helper) =
///     (AgentIdentity::create()?, AgentIdentity::create()?, AgentIdentity::create()?);
/// let held = boss.delegate(manager.did(), "read", "files", "reports")?;
///
/// let part = manager.delegate_with(
///     helper.did(), "read", "files", "reports/2026",
///     DelegateOptions { parent_credential: Some(&held), ..Default::default() },
/// )?;
/// let chain = grant_chain(&held, &part)?; // hand this to the helper
///
/// helper.sign_with(
///     "read", "files", "reports/2026/may",
///     SignOptions { parent_credential: Some(&chain), ..Default::default() },
/// )?;
/// # Ok(())
/// # }
/// ```
pub fn grant_chain(parent: &str, grant: &str) -> Result<String> {
    let chain = crate::grant_chain::grant_chain(&read(parent, "parent")?, &read(grant, "grant")?)?;
    Ok(Value::Array(chain).to_string())
}

/// The host rules: the keystore, `VOUCH_KEY` and `VOUCH_GRANT`.
fn store(request: Value) -> Result<Value> {
    let answer = identity_store::rules_json_text(request.to_string())?;
    match answer["refusal"].as_str() {
        Some(said) => Err(refused(said)),
        None => Ok(answer),
    }
}

/// A grant is a credential or a chain: `null` is no grant, and is refused
/// rather than read as "no parent".
fn read_grant(grant: &str) -> Result<Value> {
    let grant = read(grant, "parent_credential")?;
    if !(grant.is_object() || grant.is_array()) {
        return Err(refused(
            "parent_credential is not a grant or a chain of grants",
        ));
    }
    Ok(grant)
}

fn read(text: &str, name: &str) -> Result<Value> {
    parse_json_no_duplicates(text).map_err(|_| refused(format!("{name} is not valid JSON")))
}

fn spend(amount: f64, name: &str) -> Result<Value> {
    amount_json(amount)
        .filter(|_| amount >= 0.0)
        .ok_or_else(|| {
            refused(format!(
                "{name} must be a number from 0 to 9007199254740991"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdk::{BoxError, MemoryReplayStore};
    use std::time::Duration;

    fn alone() -> AgentIdentity {
        let identity = AgentIdentity::create().unwrap();
        identity.replay_store(MemoryReplayStore::new())
    }

    fn signed(identity: &AgentIdentity) -> String {
        identity.sign("read", "files", "reports/7").unwrap()
    }

    /// Signed with the Ed25519 key alone.
    fn classical(identity: &AgentIdentity) -> String {
        let options = SignOptions {
            post_quantum: false,
            ..Default::default()
        };
        identity
            .sign_with("read", "files", "reports/7", options)
            .unwrap()
    }

    /// Ed25519-only credentials accepted.
    fn classical_ok() -> VerifyOptions<'static> {
        VerifyOptions {
            require_post_quantum: false,
            ..Default::default()
        }
    }

    fn why(outcome: VerifyOutcome) -> String {
        assert!(!outcome.valid);
        assert!(outcome.passport.is_none());
        outcome.reason.unwrap()
    }

    #[test]
    fn its_own_credential_is_good_once() {
        let me = alone();
        let credential = signed(&me);
        let outcome = me.verify(&credential);
        assert!(outcome.valid, "{outcome:?}");
        assert_eq!(outcome.passport.unwrap()["issuer"], me.did());
        let again = me.verify(&credential);
        assert!(again.help.is_some());
        assert_eq!(why(again), ALREADY_USED);
    }

    #[test]
    fn a_stranger_is_refused_until_it_is_trusted() {
        let (mut me, other) = (alone(), alone());
        assert!(!me.verify(&signed(&other)).valid);
        let ml = other.mldsa_public_key();
        assert!(me
            .trust(other.did(), &me.public_key(), ml.as_deref())
            .is_err());
        assert!(me.trust(other.did(), &[1, 2, 3], ml.as_deref()).is_err());
        assert!(me
            .trust("not a did", &other.public_key(), ml.as_deref())
            .is_err());
        assert!(me
            .trust(other.did(), &other.public_key(), Some(&[1, 2, 3]))
            .is_err());
        // Pinned with its Ed25519 key alone, its post-quantum credential has
        // no key to check its ML-DSA proof with.
        me.trust(other.did(), &other.public_key(), None).unwrap();
        assert!(!me.verify(&signed(&other)).valid);
        me.trust(other.did(), &other.public_key(), ml.as_deref())
            .unwrap();
        assert!(me.verify(&signed(&other)).valid);
    }

    #[test]
    fn a_key_pinned_for_the_own_did_requires_its_proof() {
        // An identity with the Ed25519 key alone.
        let made = alone();
        let mut me = AgentIdentity::load(made.did(), &made.seed().unwrap())
            .unwrap()
            .replay_store(MemoryReplayStore::new());
        assert!(me.mldsa_public_key().is_none());
        assert!(me.verify_with(&classical(&me), &classical_ok()).valid);
        // An ML-DSA key pinned for its own DID counts: the Ed25519 proof alone
        // is refused, under require_post_quantum false too.
        let pinned = alone().mldsa_public_key().unwrap();
        me.trust(&me.did().to_string(), &me.public_key(), Some(&pinned))
            .unwrap();
        assert!(!me.verify_with(&classical(&me), &classical_ok()).valid);
        // An identity with an ML-DSA key of its own checks with that key.
        let mut both = alone();
        both.trust(&both.did().to_string(), &both.public_key(), Some(&pinned))
            .unwrap();
        assert!(both.verify(&signed(&both)).valid);
        assert!(
            both.verify_with(&signed(&both), &VerifyOptions::default())
                .valid
        );
    }

    #[test]
    fn a_name_someone_else_signs_with_is_refused() {
        let mut me = alone();
        let shop = AgentIdentity::create_for_domain("shop.example.com").unwrap();
        assert_eq!(shop.did(), "did:web:shop.example.com");
        me.trust(
            shop.did(),
            &shop.public_key(),
            shop.mldsa_public_key().as_deref(),
        )
        .unwrap();
        assert!(me.verify(&signed(&shop)).valid);
        let fake = AgentIdentity::load(shop.did(), &[7; 32]).unwrap();
        // A key loaded alone holds no post-quantum key: it signs only when
        // told to sign with the Ed25519 key alone.
        assert!(fake.sign("read", "files", "reports/7").is_err());
        assert!(!me.verify(&classical(&fake)).valid);
        // Nobody can put another key in place of its own.
        me.trust("shop.example.com", &fake.public_key(), None)
            .unwrap();
        assert!(!shop.verify(&classical(&fake)).valid);
        let own = AgentIdentity::load(shop.did(), &shop.seed().unwrap()).unwrap();
        let mut own = own.replay_store(MemoryReplayStore::new());
        own.trust(shop.did(), &fake.public_key(), None).unwrap();
        assert!(!own.verify_with(&classical(&fake), &classical_ok()).valid);
        assert!(own.verify_with(&classical(&shop), &classical_ok()).valid);
        // The default verifier refuses an Ed25519-only credential.
        assert!(!own.verify(&classical(&shop)).valid);
    }

    #[test]
    fn what_was_changed_is_refused() {
        let me = alone();
        let credential = signed(&me);
        for changed in [
            credential.replace("reports/7", "salaries/7"),
            credential.replace("read", "delete"),
            credential.replacen('{', "{\"extra\":1,", 1),
            // A name given twice.
            credential.replacen('{', "{\"issuer\":\"did:web:a.example\",", 1),
            credential[..credential.len() - 1].to_string(),
            String::new(),
            "null".into(),
            "[]".into(),
            "[".repeat(100_000),
        ] {
            assert!(!me.verify(&changed).valid, "{changed:.80}");
        }
        assert!(me.verify(&credential).valid);
    }

    #[test]
    fn a_credential_counts_only_between_its_dates() {
        let me = alone().default_expiry_seconds(60);
        let credential = signed(&me);
        let later = |seconds| move || SystemTime::now() + Duration::from_secs(seconds);
        let before = || SystemTime::now() - Duration::from_secs(600);
        assert!(!me.checked(&credential, &later(600)).valid);
        assert!(!me.checked(&credential, &before).valid);
        assert!(me.checked(&credential, &later(30)).valid);
        assert!(alone()
            .default_expiry_seconds(0)
            .sign("a", "b", "c")
            .is_err());
    }

    #[test]
    fn a_used_credential_gets_no_second_yes_when_it_ends_meanwhile() {
        let me = alone().default_expiry_seconds(60);
        let credential = signed(&me);
        assert!(me.verify(&credential).valid);
        // The first look at the clock is in time, and the next ones are not.
        let looks = std::cell::Cell::new(0);
        let clock = || {
            looks.set(looks.get() + 1);
            SystemTime::now() + Duration::from_secs(if looks.get() == 1 { 0 } else { 600 })
        };
        assert_eq!(why(me.checked(&credential, &clock)), NOT_VERIFIED);
    }

    #[test]
    fn a_store_that_cannot_say_refuses() {
        struct Broken;
        impl ReplayStore for Broken {
            fn check_and_mark(
                &self,
                _: &str,
                _: f64,
                _: f64,
            ) -> std::result::Result<bool, BoxError> {
                Err("no answer".into())
            }
        }
        let me = alone().replay_store(Broken);
        assert_eq!(why(me.verify(&signed(&me))), STORE_FAILED);
    }

    #[test]
    fn a_status_entry_nobody_looked_at_refuses() {
        // Loaded from the seed alone, it holds no ML-DSA key: the opt-out can
        // then take its Ed25519-only credential.
        let full = alone();
        let me = AgentIdentity::load(full.did(), &full.seed().unwrap())
            .unwrap()
            .replay_store(MemoryReplayStore::new());
        let request = IssueRequest {
            issuer_did: me.did().into(),
            intent: json!({"action": "read", "target": "files", "resource": "reports/7"}),
            now: protocol_time(SystemTime::now()),
            credential_status: Some(json!({
                "id": "https://status.example.com/1#5",
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListIndex": "5",
                "statusListCredential": "https://status.example.com/1",
            })),
            ..Default::default()
        };
        let credential = issue_credential(&request, &me.seed().unwrap())
            .unwrap()
            .to_string();
        // Ed25519 alone: the default verifier refuses it for that first.
        assert_eq!(
            why(me.verify(&credential)),
            "a post-quantum proof is required"
        );
        let options = VerifyOptions {
            require_post_quantum: false,
            ..Default::default()
        };
        assert_eq!(
            why(me.verify_with(&credential, &options)),
            "status_unavailable"
        );
        // Its full self knows its own ML-DSA key, so it wants that proof
        // even on the opt-out.
        assert_eq!(
            why(full.verify_with(&credential, &options)),
            "a post-quantum proof is required"
        );
    }

    #[test]
    fn a_saved_identity_is_the_same_one() {
        let me = alone();
        let same = AgentIdentity::load(me.did(), &me.seed().unwrap()).unwrap();
        assert_eq!(same.did(), me.did());
        assert_eq!(same.public_key(), me.public_key());
        // Loaded from the seed alone it holds no ML-DSA key. What it signs
        // with Ed25519 alone its full self refuses, even when told to accept
        // Ed25519-only credentials: it knows its own ML-DSA key.
        assert!(same.mldsa_public_key().is_none());
        assert!(!me.verify_with(&classical(&same), &classical_ok()).valid);
        assert!(AgentIdentity::load(me.did(), &[7; 32]).is_err());
        assert!(AgentIdentity::load(me.did(), &[7; 31]).is_err());
        assert!(AgentIdentity::load("", &me.seed().unwrap()).is_err());
        assert!(AgentIdentity::load("shop.example.com", &me.seed().unwrap()).is_err());
        for domain in [
            "",
            "did:web:a.example",
            "https://a.example",
            "10.0.0.1",
            "a b",
        ] {
            assert!(
                AgentIdentity::create_for_domain(domain).is_err(),
                "{domain}"
            );
        }
    }

    #[test]
    fn the_key_is_never_printed() {
        let me = AgentIdentity::load("did:web:a.example", &[7; 32]).unwrap();
        assert_eq!(
            format!("{me:?}"),
            r#"AgentIdentity { did: "did:web:a.example", .. }"#
        );
    }

    #[test]
    fn a_grant_only_gets_smaller() {
        let (boss, helper) = (alone(), alone());
        let grant = boss
            .delegate(helper.did(), "read", "files", "reports")
            .unwrap();
        let under = |identity: &AgentIdentity, action, target, resource, grant: &str| {
            let options = SignOptions {
                parent_credential: Some(grant),
                ..Default::default()
            };
            identity.sign_with(action, target, resource, options)
        };
        let signed = under(&helper, "read", "files", "reports/7", &grant).unwrap();
        for (action, target, resource) in [
            ("write", "files", "reports/7"),
            ("read", "mail", "reports/7"),
            ("read", "files", "salaries/7"),
        ] {
            assert!(under(&helper, action, target, resource, &grant).is_err());
        }
        // Someone else's grant, a changed one, and no grant at all.
        assert!(under(&alone(), "read", "files", "reports/7", &grant).is_err());
        let changed = grant.replace("reports", "salaries");
        assert!(under(&helper, "read", "files", "salaries/7", &changed).is_err());
        for text in ["", "{}", "[]", "null", "{\"a\":1,\"a\":2}"] {
            assert!(under(&helper, "read", "files", "reports/7", text).is_err());
        }

        // The boss accepts it once it trusts the helper, and then only once.
        let mut boss = boss;
        assert!(!boss.verify(&signed).valid);
        boss.trust(
            helper.did(),
            &helper.public_key(),
            helper.mldsa_public_key().as_deref(),
        )
        .unwrap();
        assert!(boss.verify(&signed).valid);
        assert!(!boss.verify(&signed).valid);
    }

    #[test]
    fn a_grant_needs_someone_it_is_for() {
        let boss = alone();
        assert!(boss.delegate("", "read", "files", "reports").is_err());
        assert!(boss
            .delegate("the helper", "read", "files", "reports")
            .is_err());
    }

    #[test]
    fn an_amount_is_a_plain_number_and_stays_under_the_cap() {
        let (boss, helper) = (alone(), alone());
        for amount in [-1.0, f64::NAN, f64::INFINITY, 1e300] {
            let sign = SignOptions {
                amount: Some(amount),
                ..Default::default()
            };
            assert!(boss.sign_with("pay", "bank", "accounts/7", sign).is_err());
            let cap = DelegateOptions {
                max_spend: Some(amount),
                ..Default::default()
            };
            assert!(boss
                .delegate_with(helper.did(), "pay", "bank", "accounts/7", cap)
                .is_err());
        }
        let cap = DelegateOptions {
            max_spend: Some(50.0),
            ..Default::default()
        };
        let grant = boss
            .delegate_with(helper.did(), "pay", "bank", "accounts/7", cap)
            .unwrap();
        let pay = |amount| {
            let options = SignOptions {
                amount,
                parent_credential: Some(&grant),
                ..Default::default()
            };
            helper.sign_with("pay", "bank", "accounts/7", options)
        };
        assert!(pay(Some(50.0)).unwrap().contains("\"amount\":50"));
        assert!(pay(Some(0.5)).is_ok());
        assert!(pay(Some(50.01)).is_err());
        assert!(pay(None).is_err());
    }

    #[test]
    fn a_chain_is_the_grants_in_order() {
        let (boss, manager, helper) = (alone(), alone(), alone());
        let held = boss
            .delegate(manager.did(), "read", "files", "reports")
            .unwrap();
        let part = manager
            .delegate_with(
                helper.did(),
                "read",
                "files",
                "reports/2026",
                DelegateOptions {
                    parent_credential: Some(&held),
                    ..Default::default()
                },
            )
            .unwrap();
        let chain = grant_chain(&held, &part).unwrap();
        let sign = |grant: &str, resource| {
            let options = SignOptions {
                parent_credential: Some(grant),
                ..Default::default()
            };
            helper.sign_with("read", "files", resource, options)
        };
        assert!(sign(&chain, "reports/2026/may").is_ok());
        assert!(sign(&chain, "reports/2025/may").is_err());
        assert!(grant_chain(&part, &held).is_err());
        assert!(grant_chain(&held, "not json").is_err());
    }
}
