//! `AgentIdentity`: one value that signs and verifies.

use super::telemetry;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{json, Value};

use super::replay::{default_replay_store, mark, Marked, ReplayStore};
use super::{amount_json, protocol_time};
use crate::authority_state::parse_json_no_duplicates;
use crate::delegation::KnownGrantKeys;
use crate::error::{CoreError, Result};
use crate::issuance::{
    check_issuer, did_key_mismatch, issue_credential, IssueRequest, DEFAULT_VALID_SECONDS,
};
use crate::keys::{strict_verifying_key, Ed25519KeyPair};
use crate::{decision, did_web, help, multikey};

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
    key: Ed25519KeyPair,
    default_expiry_seconds: i64,
    /// Other issuers this one accepts, and their Ed25519 keys.
    trusted: BTreeMap<String, Vec<u8>>,
    store: Arc<dyn ReplayStore>,
}

/// What [`AgentIdentity::sign_with`] can also say.
#[derive(Debug, Clone, Default)]
pub struct SignOptions<'a> {
    /// What the action spends. Needed under a grant that caps spending.
    pub amount: Option<f64>,
    /// How long the credential lasts, in place of the identity's own default.
    pub valid_seconds: Option<i64>,
    /// The grant you sign under: a grant, or a chain from [`grant_chain`].
    pub parent_credential: Option<&'a str>,
}

/// What [`AgentIdentity::delegate_with`] can also say.
#[derive(Debug, Clone, Default)]
pub struct DelegateOptions<'a> {
    /// The most that one action under the grant may spend.
    pub max_spend: Option<f64>,
    /// How long the grant lasts, in place of the identity's own default.
    pub valid_seconds: Option<i64>,
    /// The grant you hold, to pass on a part of it.
    pub parent_credential: Option<&'a str>,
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
    /// A new identity with a fresh key. Its DID holds its public key (did:key),
    /// so nothing has to be published.
    pub fn create() -> Result<Self> {
        let key = Ed25519KeyPair::generate()?;
        Ok(Self::of(key.did_key(), key))
    }

    /// A new identity with a fresh key for a domain, such as
    /// `"agent.example.com"`. Publish its public key at that domain.
    pub fn create_for_domain(domain: &str) -> Result<Self> {
        if domain.starts_with("did:") {
            return Err(refused("give the domain alone, such as agent.example.com"));
        }
        let did = did_web::normalize_root(domain)?;
        Ok(Self::of(did, Ed25519KeyPair::generate()?))
    }

    /// The identity you saved: its DID and the 32 bytes of [`Self::seed`].
    ///
    /// ```
    /// use vouch_core::sdk::AgentIdentity;
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let agent = AgentIdentity::create()?;
    /// let (did, seed) = (agent.did().to_string(), agent.seed());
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

    fn of(did: String, key: Ed25519KeyPair) -> Self {
        AgentIdentity {
            did,
            key,
            default_expiry_seconds: DEFAULT_VALID_SECONDS,
            trusted: BTreeMap::new(),
            store: default_replay_store(),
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

    /// The Ed25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.key.public_key()
    }

    /// The private key. Keep it secret: whoever has it can sign as this agent.
    pub fn seed(&self) -> [u8; 32] {
        self.key.seed()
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
    ///     helper.did(), "pay", "bank", "accounts/7",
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
        self.issue(intent, options.valid_seconds, options.parent_credential)
    }

    /// Give another agent a permission: `to` may do this action, at this
    /// service, on this and what is under it. What comes back is a grant. Hand
    /// it over, and `to` signs with it as its `parent_credential`.
    ///
    /// ```
    /// use vouch_core::sdk::{AgentIdentity, SignOptions};
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let boss = AgentIdentity::create()?;
    /// let helper = AgentIdentity::create()?;
    /// let grant = boss.delegate(helper.did(), "read_customer", "crm", "customers")?;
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
        let mut intent =
            json!({"action": action, "target": target, "resource": resource, "delegatee": to});
        if let Some(most) = options.max_spend {
            intent["policy"] = json!({"maxSpend": spend(most, "max_spend")?});
        }
        self.issue(intent, options.valid_seconds, options.parent_credential)
    }

    fn issue(
        &self,
        intent: Value,
        valid_seconds: Option<i64>,
        parent_credential: Option<&str>,
    ) -> Result<String> {
        let said = telemetry::enabled().then(|| intent.clone());
        let request = IssueRequest {
            issuer_did: self.did.clone(),
            intent,
            now: protocol_time(SystemTime::now()),
            valid_seconds: Some(valid_seconds.unwrap_or(self.default_expiry_seconds)),
            parent_credential: parent_credential
                .map(|grant| read(grant, "parent_credential"))
                .transpose()?,
            known_keys: KnownGrantKeys {
                ed25519: self.keys(),
                ..Default::default()
            },
            ..Default::default()
        };
        let issued = issue_credential(&request, &self.key.seed()).map(|c| c.to_string());
        if let Some(intent) = said {
            telemetry::signed(&self.did, intent, issued.as_deref().ok());
        }
        issued
    }

    /// Accept what this DID signs, under this Ed25519 key.
    pub fn trust(&mut self, did: &str, public_key: &[u8]) -> Result<()> {
        let did = did_web::normalize_root(did)?;
        strict_verifying_key(public_key)?;
        if let Some(problem) = did_key_mismatch(&did, public_key) {
            return Err(refused(problem));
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
        let answer = decision::decide_json(&json!({
            "credential": credential,
            "now": protocol_time(clock()),
            "trustedKeys": keys,
            "requireTrustedIssuer": true,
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
        assert_eq!(outcome.passport.unwrap()["iss"], me.did());
        let again = me.verify(&credential);
        assert!(again.help.is_some());
        assert_eq!(why(again), ALREADY_USED);
    }

    #[test]
    fn a_stranger_is_refused_until_it_is_trusted() {
        let (mut me, other) = (alone(), alone());
        assert!(!me.verify(&signed(&other)).valid);
        assert!(me.trust(other.did(), &me.public_key()).is_err());
        assert!(me.trust(other.did(), &[1, 2, 3]).is_err());
        assert!(me.trust("not a did", &other.public_key()).is_err());
        me.trust(other.did(), &other.public_key()).unwrap();
        assert!(me.verify(&signed(&other)).valid);
    }

    #[test]
    fn a_name_someone_else_signs_with_is_refused() {
        let mut me = alone();
        let shop = AgentIdentity::create_for_domain("shop.example.com").unwrap();
        assert_eq!(shop.did(), "did:web:shop.example.com");
        me.trust(shop.did(), &shop.public_key()).unwrap();
        assert!(me.verify(&signed(&shop)).valid);
        let fake = AgentIdentity::load(shop.did(), &[7; 32]).unwrap();
        assert!(!me.verify(&signed(&fake)).valid);
        // Nobody can put another key in place of its own.
        me.trust("shop.example.com", &fake.public_key()).unwrap();
        assert!(!shop.verify(&signed(&fake)).valid);
        let own = AgentIdentity::load(shop.did(), &shop.seed()).unwrap();
        let mut own = own.replay_store(MemoryReplayStore::new());
        own.trust(shop.did(), &fake.public_key()).unwrap();
        assert!(!own.verify(&signed(&fake)).valid);
        assert!(own.verify(&signed(&shop)).valid);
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
        let me = alone();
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
        let credential = issue_credential(&request, &me.seed()).unwrap().to_string();
        assert_eq!(why(me.verify(&credential)), "status_unavailable");
    }

    #[test]
    fn a_saved_identity_is_the_same_one() {
        let me = alone();
        let same = AgentIdentity::load(me.did(), &me.seed()).unwrap();
        assert_eq!(same.did(), me.did());
        assert!(me.verify(&signed(&same)).valid);
        assert!(AgentIdentity::load(me.did(), &[7; 32]).is_err());
        assert!(AgentIdentity::load(me.did(), &[7; 31]).is_err());
        assert!(AgentIdentity::load("", &me.seed()).is_err());
        assert!(AgentIdentity::load("shop.example.com", &me.seed()).is_err());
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
        boss.trust(helper.did(), &helper.public_key()).unwrap();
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
