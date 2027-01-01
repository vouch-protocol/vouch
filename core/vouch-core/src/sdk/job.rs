//! Job cards in one line each: a helper under the card the agent holds
//! ([`AgentIdentity::helper`]), one call signed under it
//! ([`AgentIdentity::sign_call`]), and the guard's matching check
//! ([`Guard::check_call`]). The rules are the core's (`job.callIntent`,
//! `job.readCall`), the same in every language.

use serde_json::{json, Value};

use super::guard::Before;
use super::{AgentIdentity, Call, Decision, Guard};
use crate::authority_state::parse_json_no_duplicates;
use crate::error::{CoreError, Result};

/// What [`AgentIdentity::helper`] can also say.
#[derive(Debug, Clone)]
pub struct HelperOptions<'a> {
    /// The job card (or the chain down to this agent's grant) to make the
    /// helper under. Left out, it is the chain this identity was made with,
    /// else the grant `VOUCH_GRANT` names.
    pub parent_credential: Option<&'a str>,
    /// Sign the helper's grant with both keys, Ed25519 and ML-DSA (the
    /// default). The grant names the helper's own ML-DSA key, so no guard has
    /// to be told of it. False signs the grant with Ed25519 alone and names no
    /// key. Such a helper's calls need false too, and a guard whose policy sets
    /// `requirePostQuantum` to false.
    pub post_quantum: bool,
}

impl Default for HelperOptions<'_> {
    fn default() -> Self {
        HelperOptions {
            parent_credential: None,
            post_quantum: true,
        }
    }
}

/// What [`AgentIdentity::sign_call`] can also say.
#[derive(Debug, Clone)]
pub struct SignCallOptions<'a> {
    /// The guard's target. Left out, it is the card's.
    pub target: Option<&'a str>,
    /// As for [`HelperOptions::parent_credential`].
    pub parent_credential: Option<&'a str>,
    /// Sign the call with both keys, Ed25519 and ML-DSA (the default). False
    /// signs with the Ed25519 key alone, for a guard whose policy sets
    /// `requirePostQuantum` to false and a card or grant that names no key.
    pub post_quantum: bool,
}

impl Default for SignCallOptions<'_> {
    fn default() -> Self {
        SignCallOptions {
            target: None,
            parent_credential: None,
            post_quantum: true,
        }
    }
}

/// What else came with a call that [`Guard::check_call`] decides, as
/// [`Call`] has it. The action, the resource and the arguments come from the
/// signed call alone.
#[derive(Debug, Clone, Default)]
pub struct CheckCallOptions {
    /// The service, when it is not the one the policy names.
    pub target: Option<String>,
    /// `"routine"`, `"sensitive"` or `"critical"`, in place of the rule's.
    pub tier: Option<String>,
    /// What the call really spends. The credential must state the same.
    pub amount: Option<f64>,
    /// The live pass that came with the call, or a list of them.
    pub live_pass: Option<Value>,
    /// The session proof that came with the call, for a card counted at a
    /// vitals service.
    pub session_proof: Option<Value>,
    /// The caller's workload, as your server read it from its mTLS certificate.
    pub peer_spiffe_id: Option<String>,
    /// A `VouchSpiffeBinding` that came with the call.
    pub spiffe_binding: Option<Value>,
    /// The client certificate the caller's TLS connection showed, in DER,
    /// leaf first, for a guard that reads certificates
    /// ([`super::GuardOptions::peer_certificate`]).
    pub peer_certificate: Option<Vec<Vec<u8>>>,
    /// As [`Call::callers_by_name`].
    pub callers_by_name: Vec<String>,
}

fn refused(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

impl AgentIdentity {
    /// The whole chain this identity works under, root first.
    pub(super) fn held_chain(&self, given: Option<&str>) -> Result<Vec<Value>> {
        let held = match given {
            Some(text) => Some(
                parse_json_no_duplicates(text)
                    .map_err(|_| refused("parent_credential is not valid JSON"))?,
            ),
            None => match self.held().or_else(|| self.kept_card()) {
                Some(chain) => Some(chain),
                None => self.parent_of(None, "")?,
            },
        };
        match held {
            Some(Value::Array(chain)) if !chain.is_empty() => Ok(chain),
            Some(grant @ Value::Object(_)) => Ok(vec![grant]),
            _ => Err(refused(
                "this agent holds no job card. Give the card the owner signed for it once, as \
                 parent_credential, or run it under: vouch job",
            )),
        }
    }

    /// The chain this identity was made with, when that is under a job card. A
    /// replica's grant under no card is used only when it is given.
    pub(super) fn held_card(&self) -> Option<Value> {
        self.held()
            .filter(|chain| crate::job::held_card_id(chain).is_some())
    }

    /// The card this identity was given once, or None.
    pub(super) fn kept_card(&self) -> Option<Value> {
        self.kept_card.lock().map(|c| c.clone()).unwrap_or(None)
    }

    /// The card this identity was given once, when `call` is one for it.
    pub(super) fn kept_for(&self, call: &Value) -> Option<Value> {
        self.kept_card()
            .filter(|card| crate::job::for_kept_card(card, call))
    }

    /// After a call that worked with a card given once, the identity keeps
    /// it, so its next `helper` or `sign_call` needs none. The first one
    /// stays. A call that is not one for the card is signed without it.
    fn keep(&self, chain: &Value, given: Option<&str>) {
        if given.is_none() || !chain.is_array() {
            return;
        }
        if let Ok(mut card) = self.kept_card.lock() {
            card.get_or_insert_with(|| chain.clone());
        }
    }

    /// Make a helper: a new identity with a grant from this agent for
    /// `actions`, under the job card this agent holds. Its calls count
    /// against the card's limits with the whole family's.
    ///
    /// Errors: this agent holds no grant, or the actions are not ones it may
    /// hand on.
    pub fn helper(&self, actions: &[&str], options: HelperOptions) -> Result<AgentIdentity> {
        if actions.is_empty() || actions.iter().any(|a| a.is_empty()) {
            return Err(refused("actions must be a list of tool names"));
        }
        let chain = self.held_chain(options.parent_credential)?;
        let own = &chain[chain.len() - 1]["credentialSubject"]["intent"];
        let mut names: Vec<&str> = actions.to_vec();
        names.sort_unstable();
        names.dedup();
        let made = AgentIdentity::create()?;
        let to = match options.post_quantum {
            true => made.agent_line()?,
            false => made.did().to_string(),
        };
        let intent = json!({
            "action": names,
            "target": own["target"],
            "resource": own["resource"],
            "delegatee": to,
        });
        let chain = Value::Array(chain);
        let grant = self.issue(intent, None, Some(chain.clone()), options.post_quantum)?;
        let grant: Value = parse_json_no_duplicates(&grant)?;
        made.hold(Value::Array(crate::grant_chain::grant_chain(
            &chain, &grant,
        )?));
        self.keep(&chain, options.parent_credential);
        Ok(made)
    }

    /// Sign one tool call under the job card this agent holds. What comes
    /// back is the signed call, `{"action", "arguments", "credential"}` as
    /// JSON text: send it to the tool's server, which checks it with
    /// [`Guard::check_call`] and runs the tool with exactly these arguments.
    ///
    /// Errors: this agent holds no job card, the action is not on the card
    /// or not in this agent's grant, or the arguments are not an object a
    /// card can take.
    pub fn sign_call(
        &self,
        action: &str,
        arguments: &Value,
        options: SignCallOptions,
    ) -> Result<String> {
        let chain = self.held_chain(options.parent_credential)?;
        let made = crate::job::call_intent(&chain, action, arguments, options.target)
            .map_err(|e| refused(format!("cannot sign '{action}': {e}")))?;
        let chain = Value::Array(chain);
        let intent = made["intent"].clone();
        let credential = self.issue(intent, None, Some(chain), options.post_quantum)?;
        let credential: Value = parse_json_no_duplicates(&credential)?;
        if let Some(given) = options.parent_credential {
            if let Ok(chain) = parse_json_no_duplicates(given) {
                let chain = match chain {
                    grant @ Value::Object(_) => Value::Array(vec![grant]),
                    other => other,
                };
                self.keep(&chain, Some(given));
            }
        }
        Ok(json!({"action": action, "arguments": arguments, "credential": credential}).to_string())
    }
}

impl Guard {
    /// Decide one call signed with [`AgentIdentity::sign_call`]: the same
    /// decision as [`Guard::check`]. `with` is what else came with the call,
    /// such as the live pass; `CheckCallOptions::default()` for nothing. Run
    /// the tool with exactly the request's `arguments`. Never panics.
    pub fn check_call(&self, request: &str, with: CheckCallOptions) -> Decision {
        self.check_call_after(request, with, Before::default())
    }

    /// [`Self::check_call`], for a call that another guard of the same tool let
    /// through a moment ago with this very credential.
    pub(super) fn check_call_after(
        &self,
        request: &str,
        with: CheckCallOptions,
        before: Before,
    ) -> Decision {
        let signed = parse_json_no_duplicates(request).unwrap_or(Value::Null);
        let read = crate::job::read_call(&signed);
        if let Some(refusal) = read.get("refusal") {
            let reason = refusal["reason"].as_str().unwrap_or_default();
            return Decision::denied(reason, refusal["detail"].as_str(), None);
        }
        let asked = &read["call"];
        let mut call = Call::new(
            asked["action"].as_str().unwrap_or_default(),
            asked["resource"].as_str().unwrap_or_default(),
        );
        call.target = with.target;
        call.tier = with.tier;
        call.amount = with.amount;
        call.live_pass = with.live_pass;
        call.session_proof = with.session_proof;
        call.peer_spiffe_id = with.peer_spiffe_id;
        call.spiffe_binding = with.spiffe_binding;
        call.peer_certificate = with.peer_certificate;
        call.callers_by_name = with.callers_by_name;
        call.arguments = Some(asked["arguments"].clone());
        self.check_after(&read["credential"].to_string(), &call, before)
    }
}

#[cfg(test)]
mod tests {
    use super::super::JobStore;
    use super::*;

    // Most of these tests are about the card and the count, with one signature
    // by choice, so their guards opt out.
    fn call_ed25519() -> SignCallOptions<'static> {
        SignCallOptions {
            post_quantum: false,
            ..Default::default()
        }
    }

    fn helper_ed25519() -> HelperOptions<'static> {
        HelperOptions {
            post_quantum: false,
            ..Default::default()
        }
    }

    /// The owner's card for `lead`, with both proofs, naming the owner's
    /// ML-DSA key; and the guard's pin of both of the owner's keys.
    fn dual_card(owner: &AgentIdentity, lead: &AgentIdentity, store: &str) -> (String, Value) {
        let mldsa =
            crate::multikey::encode_mldsa_public(&owner.mldsa_public_key().unwrap()).unwrap();
        let ed25519 = crate::multikey::encode_ed25519_public(&owner.public_key()).unwrap();
        let body = json!({"title": "Look up customers", "endsIn": 3600,
                          "lines": [{"action": "crm_lookup", "different": "customer_id", "max": 20}]});
        let ids = crate::job::new_ids().unwrap();
        let issued = crate::job::issue_signed_by(
            &body,
            ids["cardId"].as_str().unwrap(),
            store,
            &super::super::protocol_time(std::time::SystemTime::now()),
            owner.did(),
            &lead.agent_line().unwrap(),
            "shop",
            Some(&mldsa),
        )
        .unwrap();
        let card = owner
            .issue(issued["intent"].clone(), Some(3600), None, true)
            .unwrap();
        (card, json!({"ed25519": ed25519, "mldsa": mldsa}))
    }

    /// A job card signed with both proofs goes by the same sign rule as any
    /// grant: one that breaks it is refused, and the card it signs carries
    /// the job as it is.
    #[test]
    fn a_post_quantum_card_goes_by_the_sign_rule() {
        let owner = AgentIdentity::create().unwrap();
        let lead = AgentIdentity::create().unwrap();
        let store = super::super::MemoryJobStore::new().unwrap();
        let ids = crate::job::new_ids().unwrap();
        let body = json!({"title": "Look up customers", "endsIn": 3600,
                          "lines": [{"action": "crm_lookup", "max": 20}]});
        let issued = crate::job::issue_signed_by(
            &body,
            ids["cardId"].as_str().unwrap(),
            &super::super::JobStore::store_id(&store),
            &super::super::protocol_time(std::time::SystemTime::now()),
            owner.did(),
            lead.did(),
            "shop",
            None,
        )
        .unwrap();
        let intent = issued["intent"].clone();
        let card: Value =
            parse_json_no_duplicates(&owner.issue(intent.clone(), Some(3600), None, true).unwrap())
                .unwrap();
        assert_eq!(
            card["credentialSubject"]["intent"]["policy"],
            intent["policy"]
        );
        assert_eq!(card["proof"].as_array().map(Vec::len), Some(2));
        let broken = |name: &str, value: Value| {
            let mut intent = intent.clone();
            intent[name] = value;
            owner
                .issue(intent, Some(3600), None, true)
                .unwrap_err()
                .to_string()
        };
        assert!(broken("replicaOf", json!(lead.did())).contains("replicaOf must be the DID"));
        assert!(broken("amount", json!(5)).contains("amount is what an action spends"));
        let mut capped = intent.clone();
        capped["policy"]["maxSpend"] = json!(-1);
        assert!(owner
            .issue(capped, Some(3600), None, true)
            .unwrap_err()
            .to_string()
            .contains("max_spend must be a finite number"));
    }

    /// With no options set and only the owner pinned, the calls of the lead, a
    /// helper and a helper's helper carry both signatures and work. A call or
    /// a grant with one is refused, and the log says what to do.
    #[test]
    fn both_signatures_by_default_with_only_the_owner_pinned() {
        let owner = AgentIdentity::create().unwrap();
        let lead = AgentIdentity::create().unwrap();
        let store: std::sync::Arc<dyn super::super::JobStore> =
            std::sync::Arc::new(super::super::MemoryJobStore::new().unwrap());
        let (card, pin) = dual_card(&owner, &lead, &store.store_id());
        let policy = super::super::Policy::from_json(
            &json!({
                "version": 1, "target": "shop",
                "trust": {"roots": [owner.did()], "keys": {owner.did(): pin}},
                "checks": {"revocation": false},
                "rules": [{"did": "*", "allow": [
                    {"action": "crm_lookup", "resource": "job:*/*"},
                ]}],
            })
            .to_string(),
        )
        .unwrap();
        let options = super::super::GuardOptions::new()
            .replay_store(super::super::MemoryReplayStore::new())
            .job_store(store.clone());
        let guard = Guard::with_options(policy, options).unwrap();
        let call = |agent: &AgentIdentity, options: SignCallOptions| {
            let request = agent
                .sign_call("crm_lookup", &json!({"customer_id": "C1"}), options)
                .unwrap();
            let read: Value = serde_json::from_str(&request).unwrap();
            let proofs = read["credential"]["proof"].as_array().map(Vec::len);
            let decision = guard.check_call(&request, CheckCallOptions::default());
            (proofs, decision)
        };
        let under = HelperOptions {
            parent_credential: Some(&card),
            ..Default::default()
        };
        let helper = lead.helper(&["crm_lookup"], under.clone()).unwrap();
        let below = helper
            .helper(&["crm_lookup"], HelperOptions::default())
            .unwrap();
        for agent in [&lead, &helper, &below] {
            let (proofs, decision) = call(agent, SignCallOptions::default());
            assert_eq!(proofs, Some(2));
            assert!(decision.allowed, "{decision:?}");
            assert_eq!(decision.note, None);
        }
        let one = crate::guard::NOTE_ONE_SIGNATURE;
        let (_, refused) = call(&helper, call_ed25519());
        assert!(!refused.allowed);
        let note = refused.note.unwrap_or_default();
        assert!(note.starts_with(&format!("{one} the call")), "{note}");
        let old = HelperOptions {
            post_quantum: false,
            ..under
        };
        let old = lead.helper(&["crm_lookup"], old).unwrap();
        let (_, refused) = call(&old, SignCallOptions::default());
        assert!(!refused.allowed);
        let note = refused.note.unwrap_or_default();
        assert!(note.starts_with(&format!("{one} a grant")), "{note}");
    }

    #[test]
    fn a_helper_signs_a_call_under_the_card_in_one_line_each() {
        let owner = AgentIdentity::create().unwrap();
        let lead = AgentIdentity::create().unwrap();
        let body = json!({"title": "Look up customers", "endsIn": 3600,
                          "lines": [{"action": "crm_lookup", "different": "customer_id", "max": 20}]});
        let issued = crate::job::issue(
            &body,
            "4Ld6nMnFzTpTqYz8uY1yLJ",
            "st_9QmAqGjPA3PbbJ1ZcDw5Hr",
            &super::super::protocol_time(std::time::SystemTime::now()),
            owner.did(),
            lead.did(),
            "shop",
        )
        .unwrap();
        let card = owner
            .issue(issued["intent"].clone(), Some(3600), None, false)
            .unwrap();
        let under = HelperOptions {
            parent_credential: Some(&card),
            post_quantum: false,
        };
        let helper = lead.helper(&["crm_lookup"], under).unwrap();
        let request = helper
            .sign_call("crm_lookup", &json!({"customer_id": "C1"}), call_ed25519())
            .unwrap();
        let read: Value = serde_json::from_str(&request).unwrap();
        assert_eq!(read["arguments"]["customer_id"], "C1");
        let grand = helper.helper(&["crm_lookup"], helper_ed25519()).unwrap();
        assert!(grand
            .sign_call("crm_lookup", &json!({"customer_id": "C2"}), call_ed25519())
            .is_ok());
        // Wider than its grant, off the card, another target: refused.
        assert!(helper.helper(&["send_email"], helper_ed25519()).is_err());
        assert!(helper
            .sign_call("send_email", &json!({}), call_ed25519())
            .is_err());
        let other = SignCallOptions {
            target: Some("prod"),
            ..call_ed25519()
        };
        assert!(helper
            .sign_call("crm_lookup", &json!({"customer_id": "C1"}), other)
            .is_err());
        assert!(owner
            .sign_call("crm_lookup", &json!({}), call_ed25519())
            .is_err());
        // The guard reads it; this guard cannot count a card, so it says so.
        let policy = super::super::Policy::from_json(
            &json!({
                "version": 1, "target": "shop", "trust": {"roots": [owner.did()]},
                "credential": {"requirePostQuantum": false},
                "rules": [{"did": "*", "allow": [{"action": "crm_lookup", "resource": "job:*/*"}]}],
            })
            .to_string(),
        )
        .unwrap();
        let guard = Guard::new(policy).unwrap();
        let decision = guard.check_call(&request, CheckCallOptions::default());
        assert!(!decision.allowed);
        let tampered = request.replace("\"C1\"", "\"C2\"");
        assert_eq!(
            guard
                .check_call(&tampered, CheckCallOptions::default())
                .detail
                .as_deref(),
            Some("intent.resource does not match these arguments")
        );
        assert_eq!(
            guard
                .check_call("not json", CheckCallOptions::default())
                .reason
                .as_deref(),
            Some("credential does not match request")
        );
        // What came with the call reaches the check: with a tier that needs a
        // live session, no pass and a pass that is not one are refused apart.
        let vitals = AgentIdentity::create().unwrap();
        let session = super::super::Policy::from_json(
            &json!({
                "version": 1, "target": "shop", "trust": {"roots": [owner.did()]},
                "credential": {"requirePostQuantum": false},
                "rules": [{"did": "*", "allow": [{"action": "crm_lookup", "resource": "job:*/*"}]}],
                "freshness": {"defaultTier": "sensitive",
                              "tiers": {"sensitive": {"requireSession": true}}},
                "heartbeat": {"vitals": [vitals.did()]},
            })
            .to_string(),
        )
        .unwrap();
        let guard = Guard::new(session).unwrap();
        let bare = guard.check_call(&request, CheckCallOptions::default());
        assert_eq!(
            bare.detail.as_deref(),
            Some("no live pass came with the call")
        );
        let with = CheckCallOptions {
            live_pass: Some(json!({"type": ["VerifiableCredential"]})),
            ..Default::default()
        };
        let passed = guard.check_call(&request, with);
        assert!(!passed.allowed);
        assert_ne!(
            passed.detail.as_deref(),
            Some("no live pass came with the call")
        );
    }

    /// A card for `lead`, counted at `store`, with Ram's story's lines.
    fn story_card(owner: &AgentIdentity, lead: &AgentIdentity, store: &str) -> String {
        let body = json!({"title": "Look up 20 customers, email Asha, deploy", "endsIn": 3600,
        "lines": [
            {"action": "crm_lookup", "different": "customer_id", "max": 20},
            {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
            {"action": "deploy", "ask": true},
            {"action": "run_tests"},
        ]});
        let ids = crate::job::new_ids().unwrap();
        let issued = crate::job::issue(
            &body,
            ids["cardId"].as_str().unwrap(),
            store,
            &super::super::protocol_time(std::time::SystemTime::now()),
            owner.did(),
            lead.did(),
            "shop",
        )
        .unwrap();
        owner
            .issue(issued["intent"].clone(), Some(3600), None, false)
            .unwrap()
    }

    fn story_guard(
        owner: &AgentIdentity,
        store: std::sync::Arc<dyn super::super::JobStore>,
    ) -> Guard {
        let policy = super::super::Policy::from_json(
            &json!({
                "version": 1, "target": "shop", "trust": {"roots": [owner.did()]},
                "credential": {"requirePostQuantum": false},
                "checks": {"revocation": false},
                "rules": [{"did": "*", "allow": [
                    {"action": "crm_lookup", "resource": "job:*/*"},
                    {"action": "send_email", "resource": "job:*/*"},
                    {"action": "deploy", "resource": "job:*/*"},
                    {"action": "run_tests", "resource": "job:*/*"},
                ]}],
            })
            .to_string(),
        )
        .unwrap();
        let options = super::super::GuardOptions::new()
            .replay_store(super::super::MemoryReplayStore::new())
            .job_store(store);
        Guard::with_options(policy, options).unwrap()
    }

    #[test]
    fn twenty_helpers_print_nothing_of_their_own_and_your_log_gets_every_line() {
        let owner = AgentIdentity::create().unwrap();
        let lead = AgentIdentity::create().unwrap();
        let store: std::sync::Arc<dyn super::super::JobStore> =
            std::sync::Arc::new(super::super::MemoryJobStore::new().unwrap());
        let card = story_card(&owner, &lead, &store.store_id());
        let under = HelperOptions {
            parent_credential: Some(&card),
            post_quantum: false,
        };
        let helpers: Vec<AgentIdentity> = (0..20)
            .map(|_| lead.helper(&["send_email"], under.clone()).unwrap())
            .collect();
        // The Rust guard logs only to a log function of your own: it prints
        // no line of its own for each helper, and your log gets every line.
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let kept = lines.clone();
        let policy = super::super::Policy::from_json(
            &json!({
                "version": 1, "target": "shop", "trust": {"roots": [owner.did()]},
                "credential": {"requirePostQuantum": false},
                "checks": {"revocation": false},
                "rules": [{"did": "*", "allow": [{"action": "send_email", "resource": "job:*/*"}]}],
            })
            .to_string(),
        )
        .unwrap();
        let options = super::super::GuardOptions::new()
            .replay_store(super::super::MemoryReplayStore::new())
            .job_store(store)
            .log(move |line| kept.lock().unwrap().push(line.to_string()));
        let guard = Guard::with_options(policy, options).unwrap();
        let allowed = helpers
            .iter()
            .filter(|h| {
                let request = h
                    .sign_call(
                        "send_email",
                        &json!({"to": "asha@acme.com"}),
                        call_ed25519(),
                    )
                    .unwrap();
                guard
                    .check_call(&request, CheckCallOptions::default())
                    .allowed
            })
            .count();
        assert_eq!(allowed, 1);
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 20);
        assert_eq!(lines.iter().filter(|l| l.starts_with("DENY ")).count(), 19);
        assert!(!lines.iter().any(|l| l.contains("minted identity")));
    }

    #[test]
    fn the_guard_counts_the_story_in_one_shared_store() {
        let owner = AgentIdentity::create().unwrap();
        let lead = AgentIdentity::create().unwrap();
        let store: std::sync::Arc<dyn super::super::JobStore> =
            std::sync::Arc::new(super::super::MemoryJobStore::new().unwrap());
        let card = story_card(&owner, &lead, &store.store_id());
        let first = HelperOptions {
            parent_credential: Some(&card),
            post_quantum: false,
        };
        let helpers: Vec<AgentIdentity> = (0..20)
            .map(|n| {
                let under = if n == 0 {
                    first.clone()
                } else {
                    helper_ed25519()
                };
                lead.helper(&["crm_lookup", "send_email", "run_tests"], under)
                    .unwrap()
            })
            .collect();
        // Three guards, as on three servers of one program, share the store.
        let guards: Vec<Guard> = (0..3).map(|_| story_guard(&owner, store.clone())).collect();
        let check = |n: usize, agent: &AgentIdentity, action: &str, args: Value| {
            let request = agent.sign_call(action, &args, call_ed25519()).unwrap();
            guards[n % 3].check_call(&request, CheckCallOptions::default())
        };
        let looked: Vec<Decision> = (0..100)
            .map(|n| {
                check(
                    n,
                    &helpers[n % 20],
                    "crm_lookup",
                    json!({"customer_id": format!("C{n}")}),
                )
            })
            .collect();
        assert_eq!(looked.iter().filter(|d| d.allowed).count(), 20);
        let refused: std::collections::BTreeSet<_> = looked
            .iter()
            .filter(|d| !d.allowed)
            .map(|d| d.code.clone().unwrap_or_default())
            .collect();
        assert_eq!(
            refused.into_iter().collect::<Vec<_>>(),
            vec!["job_full".to_string()]
        );
        // The same customer again takes no new slot, and is allowed.
        assert!(check(0, &helpers[3], "crm_lookup", json!({"customer_id": "C7"})).allowed);
        let emails = (0..20)
            .filter(|&n| {
                check(n, &helpers[n], "send_email", json!({"to": "asha@acme.com"})).allowed
            })
            .count();
        assert_eq!(emails, 1);
        // A free line goes on, and an email to anyone else is refused (it
        // may already be refused at signing, which is fine too).
        assert!(check(1, &helpers[1], "run_tests", json!({})).allowed);
        let other = helpers[2].sign_call(
            "send_email",
            &json!({"to": "eve@evil.example"}),
            call_ed25519(),
        );
        if let Ok(request) = other {
            assert!(
                !guards[0]
                    .check_call(&request, CheckCallOptions::default())
                    .allowed
            );
        }
        // A deploy waits for one yes.
        let asked = check(0, &lead, "deploy", json!({"env": "prod"}));
        assert_eq!(asked.code.as_deref(), Some("job_ask"));
    }

    /// A store that cannot answer.
    struct Broken;

    impl super::super::JobStore for Broken {
        fn store_id(&self) -> String {
            "st_9QmAqGjPA3PbbJ1ZcDw5Hr".into()
        }
        fn take(&self, _: &Value, _: &Value, _: &str) -> std::result::Result<Value, String> {
            Err("offline".into())
        }
        fn free(&self, _: &Value) -> std::result::Result<Value, String> {
            Err("offline".into())
        }
    }

    #[test]
    fn a_store_that_cannot_answer_refuses_every_call_under_the_card() {
        let owner = AgentIdentity::create().unwrap();
        let lead = AgentIdentity::create().unwrap();
        let card = story_card(&owner, &lead, &Broken.store_id());
        let guard = story_guard(&owner, std::sync::Arc::new(Broken));
        let under = SignCallOptions {
            parent_credential: Some(&card),
            ..call_ed25519()
        };
        for (action, args) in [
            ("crm_lookup", json!({"customer_id": "C1"})),
            ("run_tests", json!({})),
        ] {
            let request = lead.sign_call(action, &args, under.clone()).unwrap();
            let decision = guard.check_call(&request, CheckCallOptions::default());
            assert!(!decision.allowed, "{action}");
        }
    }

    #[test]
    fn a_call_counted_at_another_store_is_refused() {
        let owner = AgentIdentity::create().unwrap();
        let lead = AgentIdentity::create().unwrap();
        let mine = super::super::MemoryJobStore::new().unwrap();
        let card = story_card(&owner, &lead, &mine.store_id());
        let elsewhere = std::sync::Arc::new(super::super::MemoryJobStore::new().unwrap());
        let guard = story_guard(&owner, elsewhere);
        let under = SignCallOptions {
            parent_credential: Some(&card),
            ..call_ed25519()
        };
        let request = lead
            .sign_call("crm_lookup", &json!({"customer_id": "C1"}), under)
            .unwrap();
        assert!(
            !guard
                .check_call(&request, CheckCallOptions::default())
                .allowed
        );
    }
}
