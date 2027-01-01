//! `BudgetVerifier`: check a payment and count it.
//!
//! A budget credential caps what an agent may spend per payment, day, month
//! and payee. The person with the money signs it, and whoever takes the
//! payment checks it and counts what was spent in a
//! [`LimitStore`]. Every amount is decimal text,
//! such as `"49.90"`.
//!
//! ```
//! use vouch_core::sdk::budget::{
//!     build_budget_credential, BudgetVerifier, NewBudget, Payment,
//! };
//! use vouch_core::sdk::limits::MemoryLimitStore;
//! use vouch_core::sdk::{AgentIdentity, SecondSignature};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let (boss, agent) = (AgentIdentity::create()?, AgentIdentity::create()?);
//! let budget = NewBudget {
//!     daily: Some("100"),
//!     ..NewBudget::new(agent.did(), "USD")
//! };
//! let credential = build_budget_credential(&boss, &budget, None)?;
//! let key = vouch_core::multikey::encode_ed25519_public(&boss.public_key())?;
//! let second = boss.public_key_mldsa_multikey().ok_or("no ML-DSA key")?;
//! let verifier = BudgetVerifier::new(&credential, &key, agent.did())
//!     .second_signature(SecondSignature::with_key(&second))
//!     .store(MemoryLimitStore::new());
//!
//! assert!(verifier.check_and_record(&Payment::new("60", "USD"))?.allowed);
//! let second = verifier.check_and_record(&Payment::new("60", "USD"))?;
//! assert_eq!(second.reasons, ["over_daily"]);
//! # Ok(())
//! # }
//! ```
//!
//! New in 5.0.0.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{json, Map, Value};

use super::limits::{
    allowed, default_limit_store, must_allow, reasons_of, rule, run, taken, time_text, with_proofs,
    LimitStore, RecordSigner,
};
use super::second_signature::{note, SecondSignature};
use crate::error::Result;

/// The limits of a new budget. Each limit is decimal text, and only the ones
/// given are enforced.
#[derive(Debug, Clone, Default)]
pub struct NewBudget<'a> {
    /// The agent that may spend.
    pub subject_did: &'a str,
    pub currency: &'a str,
    pub per_transaction: Option<&'a str>,
    pub daily: Option<&'a str>,
    pub monthly: Option<&'a str>,
    /// A cap for each payee named here. Anyone else can be paid up to the
    /// other limits, so set `daily` too.
    pub per_counterparty: BTreeMap<&'a str, &'a str>,
    /// What it may be spent on. Empty: `payments`.
    pub scope: Vec<&'a str>,
    /// How long it lasts. One day when left out.
    pub valid_seconds: Option<i64>,
}

impl<'a> NewBudget<'a> {
    pub fn new(subject_did: &'a str, currency: &'a str) -> Self {
        NewBudget {
            subject_did,
            currency,
            ..NewBudget::default()
        }
    }
}

/// A budget credential signed by `issuer`, as JSON text.
/// It carries both signatures. [`OneSignature`](super::limits::OneSignature) signs with
/// the Ed25519 key alone.
pub fn build_budget_credential(
    issuer: &dyn RecordSigner,
    budget: &NewBudget,
    now: Option<SystemTime>,
) -> Result<String> {
    let mut request = json!({
        "fn": "budget.build",
        "issuer": issuer.did(),
        "subjectDid": budget.subject_did,
        "currency": budget.currency,
        "now": time_text(now)?,
    });
    for (name, limit) in [
        ("perTransaction", budget.per_transaction),
        ("daily", budget.daily),
        ("monthly", budget.monthly),
    ] {
        if let Some(limit) = limit {
            request[name] = json!(limit);
        }
    }
    if !budget.per_counterparty.is_empty() {
        request["perCounterparty"] = json!(budget.per_counterparty);
    }
    if !budget.scope.is_empty() {
        request["scope"] = json!(budget.scope);
    }
    if let Some(seconds) = budget.valid_seconds {
        request["validSeconds"] = json!(seconds);
    }
    let unsigned = taken(rule(&request)?, "credential")?;
    Ok(with_proofs(issuer, unsigned, now)?.to_string())
}

/// One payment.
#[derive(Debug, Clone, Copy)]
pub struct Payment<'a> {
    /// Decimal text, such as `"49.90"`.
    pub amount: &'a str,
    /// Who is paid.
    pub counterparty: Option<&'a str>,
    pub currency: Option<&'a str>,
    /// What the payment is for. Left out: `payments`.
    pub scope: Option<&'a str>,
    /// When. Left out: now.
    pub now: Option<SystemTime>,
}

impl<'a> Payment<'a> {
    /// A check needs the currency, and it must be the budget's.
    pub fn new(amount: &'a str, currency: &'a str) -> Self {
        Payment {
            amount,
            counterparty: None,
            currency: Some(currency),
            scope: None,
            now: None,
        }
    }

    fn json(&self, names: &[(&str, Option<&str>)]) -> Value {
        let mut out = Map::new();
        out.insert("amount".into(), json!(self.amount));
        for (name, value) in names {
            if let Some(value) = value {
                out.insert((*name).into(), json!(value));
            }
        }
        Value::Object(out)
    }
}

/// Whether a payment is within the budget.
#[must_use]
#[derive(Debug, Clone, PartialEq)]
pub struct BudgetVerdict {
    pub allowed: bool,
    /// Why not, as codes such as `over_daily`.
    pub reasons: Vec<String>,
    /// The figures behind the first limit that was passed.
    pub numbers: Option<Value>,
}

impl BudgetVerdict {
    /// Say in the log what to do about a budget refused for its second
    /// signature.
    fn noted(&self, credential: &str) {
        if let Ok(credential) = crate::authority_state::parse_json_no_duplicates(credential) {
            let why = self.reasons.join(", ");
            let why = (!self.allowed).then_some(why.as_str());
            note(&credential, why);
        }
    }

    fn read(answer: Value) -> Result<Self> {
        Ok(BudgetVerdict {
            allowed: allowed(&answer),
            reasons: reasons_of(&answer)?,
            numbers: Some(answer["numbers"].clone()).filter(|n| !n.is_null()),
        })
    }
}

/// Checks payments against one budget credential, and counts them.
#[derive(Clone)]
pub struct BudgetVerifier {
    credential: String,
    public_key: String,
    mldsa_public_key: Option<String>,
    require_post_quantum: Option<bool>,
    agent_did: String,
    issuer_did: Option<String>,
    store: Arc<dyn LimitStore>,
}

impl BudgetVerifier {
    /// `credential` is the budget as JSON text, and `public_key` the issuer's
    /// key, as a Multikey or a JWK. Totals go in the store that everything in
    /// this program shares, until you give one with [`Self::store`].
    pub fn new(credential: &str, public_key: &str, agent_did: &str) -> Self {
        BudgetVerifier {
            credential: credential.into(),
            public_key: public_key.into(),
            mldsa_public_key: None,
            require_post_quantum: None,
            agent_did: agent_did.into(),
            issuer_did: None,
            store: default_limit_store(),
        }
    }

    /// Keep the totals in your own store.
    pub fn store(mut self, store: impl LimitStore + 'static) -> Self {
        self.store = Arc::new(store);
        self
    }

    /// The issuer you looked the key up for. A credential from any other is
    /// refused.
    pub fn issuer_did(mut self, did: &str) -> Self {
        self.issuer_did = Some(did.into());
        self
    }

    /// The issuer's ML-DSA key, or what else to ask of the budget's second
    /// signature.
    pub fn second_signature(mut self, second: SecondSignature) -> Self {
        self.mldsa_public_key = second.mldsa_public_key.map(str::to_owned);
        self.require_post_quantum = second.require_post_quantum;
        self
    }

    fn request(&self, name: &str, now: Option<SystemTime>) -> Result<Value> {
        let mut request = json!({
            "fn": name,
            "credential": self.credential,
            "publicKey": self.public_key,
            "mldsaPublicKey": self.mldsa_public_key,
            "requirePostQuantum": self.require_post_quantum,
            "agentDid": self.agent_did,
            "now": time_text(now)?,
        });
        if let Some(issuer) = &self.issuer_did {
            request["issuerDid"] = json!(issuer);
        }
        Ok(request)
    }

    fn judged(&self, name: &str, payment: &Payment) -> Result<BudgetVerdict> {
        let mut request = self.request(name, payment.now)?;
        request["payment"] = payment.json(&[
            ("counterparty", payment.counterparty),
            ("currency", payment.currency),
            ("scope", payment.scope),
        ]);
        let verdict = BudgetVerdict::read(run(&*self.store, request)?)?;
        verdict.noted(&self.credential);
        Ok(verdict)
    }

    /// Whether a payment would be allowed. Nothing is counted: use
    /// [`Self::check_and_record`] for real spending.
    pub fn check_payment(&self, payment: &Payment) -> Result<BudgetVerdict> {
        self.judged("budget.check", payment)
    }

    /// Check a payment and count it, in one step.
    pub fn check_and_record(&self, payment: &Payment) -> Result<BudgetVerdict> {
        self.judged("budget.spend", payment)
    }

    /// Count a payment that was already made. Its `currency` and `scope` are
    /// not read. An error holds the reasons it was not counted.
    pub fn record_payment(&self, payment: &Payment) -> Result<()> {
        let mut request = self.request("budget.record", payment.now)?;
        request["payment"] = payment.json(&[("counterparty", payment.counterparty)]);
        must_allow(&run(&*self.store, request)?)
    }

    /// Start the totals again at zero. For the person who runs the verifier,
    /// after a wrong clock or a record that cannot be read.
    pub fn reset_totals(&self, now: Option<SystemTime>) -> Result<()> {
        let request = self.request("budget.reset", now)?;
        must_allow(&run(&*self.store, request)?)
    }
}

/// Whether one payment that a mandate states is within the limits alone.
/// Nothing is read from a store or counted. `mandate` is `{"amount",
/// "currency", "payee"?, "counterparty"?, "payer"?, "agent"?}`.
pub fn verify_mandate_within_budget(
    credential: &str,
    mandate: &Value,
    budget_public_key: &str,
    agent_did: &str,
    now: Option<SystemTime>,
    scope: Option<&str>,
) -> Result<BudgetVerdict> {
    let second = SecondSignature::default();
    verify_mandate_within_budget_with(
        credential,
        mandate,
        budget_public_key,
        agent_did,
        now,
        scope,
        second,
    )
}

/// [`verify_mandate_within_budget`] with what is asked of the budget's second
/// signature.
pub fn verify_mandate_within_budget_with(
    credential: &str,
    mandate: &Value,
    budget_public_key: &str,
    agent_did: &str,
    now: Option<SystemTime>,
    scope: Option<&str>,
    second: SecondSignature,
) -> Result<BudgetVerdict> {
    let mut request = json!({
        "fn": "budget.mandate",
        "credential": credential,
        "mandate": mandate,
        "publicKey": budget_public_key,
        "agentDid": agent_did,
        "now": time_text(now)?,
    });
    second.put_in(&mut request);
    if let Some(scope) = scope {
        request["scope"] = json!(scope);
    }
    let verdict = BudgetVerdict::read(rule(&request)?)?;
    verdict.noted(credential);
    Ok(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdk::limits::{FileLimitStore, MemoryLimitStore};
    use crate::sdk::{AgentIdentity, BoxError};

    fn now_of(text: &str) -> SystemTime {
        let ns = crate::time::parse_protocol_time_ns(text).unwrap();
        SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(ns as u64)
    }

    struct Down;

    impl LimitStore for Down {
        fn read(&self, _: &str) -> std::result::Result<Option<String>, BoxError> {
            Err("down".into())
        }

        fn swap(
            &self,
            _: &str,
            _: Option<&str>,
            _: &str,
            _: Option<f64>,
        ) -> std::result::Result<bool, BoxError> {
            Err("down".into())
        }
    }

    #[test]
    fn the_shared_budget_vectors_hold() {
        let vector: Value =
            serde_json::from_str(include_str!("../../../../test-vectors/limits/budget.json"))
                .unwrap();
        let agent = vector["agentDid"].as_str().unwrap();
        for scenario in vector["scenarios"].as_array().unwrap() {
            let store = Arc::new(MemoryLimitStore::new());
            let key = scenario["publicKey"].to_string();
            let key = scenario["publicKey"].as_str().unwrap_or(&key);
            let mut verifiers = BTreeMap::new();
            for (at, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
                let text = |name: &str| step[name].as_str();
                let credential = step["credential"].as_u64().unwrap_or(0);
                let which = (credential, step["verifier"].as_u64().unwrap_or(0));
                let verifier = verifiers.entry(which).or_insert_with(|| {
                    let credential = scenario["credentials"][credential as usize].to_string();
                    BudgetVerifier::new(&credential, key, agent)
                        .store(store.clone())
                        .second_signature(SecondSignature::ed25519_alone())
                });
                let now = text("now").map(now_of);
                let payment = Payment {
                    amount: text("amount").unwrap_or(""),
                    counterparty: text("counterparty"),
                    currency: text("currency"),
                    scope: text("scope"),
                    now,
                };
                let (allowed, reasons) = match text("op").unwrap() {
                    "spend" => verdict(verifier.check_and_record(&payment)),
                    "check" => verdict(verifier.check_payment(&payment)),
                    "record" => done(verifier.record_payment(&payment)),
                    "reset" => done(verifier.reset_totals(now)),
                    other => panic!("unknown op {other}"),
                };
                let name = format!("{}, step {at}", scenario["name"]);
                assert_eq!(json!(allowed), step["allowed"], "{name}: {reasons:?}");
                if step["reasons"].is_array() {
                    assert_eq!(json!(reasons), step["reasons"], "{name}");
                }
            }
        }
    }

    fn verdict(answer: Result<BudgetVerdict>) -> (bool, Vec<String>) {
        let verdict = answer.unwrap();
        (verdict.allowed, verdict.reasons)
    }

    fn done(answer: Result<()>) -> (bool, Vec<String>) {
        match answer {
            Ok(()) => (true, Vec::new()),
            Err(crate::error::CoreError::Json(said)) => {
                (false, said.split(", ").map(str::to_owned).collect())
            }
            Err(other) => panic!("{other}"),
        }
    }

    /// A budget with both signatures, its issuer's two keys and the agent.
    fn budget(daily: &str) -> (String, [String; 2], String) {
        let boss = AgentIdentity::create().unwrap();
        let agent = AgentIdentity::create().unwrap();
        let budget = NewBudget {
            daily: Some(daily),
            ..NewBudget::new(agent.did(), "USD")
        };
        let credential = build_budget_credential(&boss, &budget, None).unwrap();
        let key = crate::multikey::encode_ed25519_public(&boss.public_key()).unwrap();
        let mldsa = boss.public_key_mldsa_multikey().unwrap();
        (credential, [key, mldsa], agent.did().to_string())
    }

    fn verifier(credential: &str, key: &[String; 2], agent: &str) -> BudgetVerifier {
        BudgetVerifier::new(credential, &key[0], agent)
            .second_signature(SecondSignature::with_key(&key[1]))
    }

    #[test]
    fn a_total_survives_a_restart_in_a_file_and_a_broken_file_refuses() {
        let path = crate::sdk::limits::test_limit_file("limits");
        let (credential, key, agent) = budget("100");
        let open = || verifier(&credential, &key, &agent).store(FileLimitStore::new(&path));
        let pay = Payment::new("60", "USD");
        assert!(open().check_and_record(&pay).unwrap().allowed);
        let again = open().check_and_record(&pay).unwrap();
        assert_eq!(again.reasons, ["over_daily"]);

        std::fs::write(&path, "not a limit file").unwrap();
        let broken = open().check_and_record(&Payment::new("1", "USD")).unwrap();
        assert_eq!(broken.reasons, ["limit_store_unavailable"]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Another program holds the folder: a change waits as long as it was
    /// told, then fails and writes nothing.
    #[test]
    fn a_file_store_waits_as_long_as_it_is_told() {
        use crate::sdk::limits::LimitStore;
        let path = crate::sdk::limits::test_limit_file("waits");
        let folder = path.parent().unwrap().to_path_buf();
        assert!(FileLimitStore::new(&path)
            .with_wait_seconds(-1.0)
            .swap("k", None, "one", None)
            .is_err());
        let quick = FileLimitStore::new(&path).with_wait_seconds(0.2);
        assert!(quick.swap("k", None, "one", None).unwrap());
        let held = folder.join(crate::revoked_file::LOCK_NAME);
        std::fs::write(&held, "held").unwrap();
        let started = std::time::Instant::now();
        assert!(quick.swap("k", Some("one"), "two", None).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        std::fs::remove_file(&held).unwrap();
        assert!(quick.swap("k", Some("one"), "two", None).unwrap());
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_store_that_fails_refuses() {
        let (credential, key, agent) = budget("100");
        let verifier = verifier(&credential, &key, &agent).store(Down);
        for verdict in [
            verifier.check_payment(&Payment::new("1", "USD")).unwrap(),
            verifier
                .check_and_record(&Payment::new("1", "USD"))
                .unwrap(),
        ] {
            assert!(!verdict.allowed);
            assert_eq!(verdict.reasons, ["limit_store_unavailable"]);
        }
        assert!(verifier.record_payment(&Payment::new("1", "USD")).is_err());
        assert!(verifier.reset_totals(None).is_err());
    }

    #[test]
    fn payments_at_once_never_pass_the_limit_together() {
        let (credential, key, agent) = budget("100");
        let verifier = verifier(&credential, &key, &agent).store(MemoryLimitStore::new());
        let yes: usize = std::thread::scope(|scope| {
            let all: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        let verdict = verifier
                            .check_and_record(&Payment::new("30", "USD"))
                            .unwrap();
                        usize::from(verdict.allowed)
                    })
                })
                .collect();
            all.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert!((1..=3).contains(&yes), "{yes}");
    }

    #[test]
    fn a_full_memory_store_refuses_and_keeps_what_it_has() {
        let store = MemoryLimitStore::with_capacity(1);
        assert!(store.swap("a", None, "1", None).unwrap());
        assert!(store.swap("b", None, "1", None).is_err());
        assert!(!store.swap("a", None, "2", None).unwrap());
        assert!(store.swap("a", Some("1"), "2", None).unwrap());
        assert_eq!(store.read("a").unwrap().as_deref(), Some("2"));
    }

    #[test]
    fn a_mandate_is_judged_against_the_limits() {
        let (credential, key, agent) = budget("100");
        let judge = |amount: &str| {
            let mandate = json!({"amount": amount, "currency": "USD"});
            let second = SecondSignature::with_key(&key[1]);
            verify_mandate_within_budget_with(
                &credential,
                &mandate,
                &key[0],
                &agent,
                None,
                None,
                second,
            )
            .unwrap()
        };
        assert!(judge("10").allowed);
        assert!(!judge("101").allowed);
    }
}
