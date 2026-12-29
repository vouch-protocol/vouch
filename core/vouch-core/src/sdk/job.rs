//! Job cards in one line each: a helper under the card the agent holds
//! ([`AgentIdentity::helper`]), one call signed under it
//! ([`AgentIdentity::sign_call`]), and the guard's matching check
//! ([`Guard::check_call`]). The rules are the core's (`job.callIntent`,
//! `job.readCall`), the same in every language.

use serde_json::{json, Value};

use super::{AgentIdentity, Call, Decision, Guard};
use crate::authority_state::parse_json_no_duplicates;
use crate::error::{CoreError, Result};

/// What [`AgentIdentity::helper`] can also say.
#[derive(Debug, Clone, Default)]
pub struct HelperOptions<'a> {
    /// The job card (or the chain down to this agent's grant) to make the
    /// helper under. Left out, it is the chain this identity was made with,
    /// else the grant `VOUCH_GRANT` names.
    pub parent_credential: Option<&'a str>,
}

/// What [`AgentIdentity::sign_call`] can also say.
#[derive(Debug, Clone, Default)]
pub struct SignCallOptions<'a> {
    /// The guard's target. Left out, it is the card's.
    pub target: Option<&'a str>,
    /// As for [`HelperOptions::parent_credential`].
    pub parent_credential: Option<&'a str>,
}

fn refused(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

impl AgentIdentity {
    /// The whole chain this identity works under, root first.
    fn held_chain(&self, given: Option<&str>) -> Result<Vec<Value>> {
        let held = match given {
            Some(text) => Some(
                parse_json_no_duplicates(text)
                    .map_err(|_| refused("parent_credential is not valid JSON"))?,
            ),
            None => match &self.held {
                Some(chain) => Some(chain.clone()),
                None => self.parent_of(None)?,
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
        let mut made = AgentIdentity::create()?;
        let intent = json!({
            "action": names,
            "target": own["target"],
            "resource": own["resource"],
            "delegatee": made.did(),
        });
        let chain = Value::Array(chain);
        let grant = self.issue(intent, None, Some(chain.clone()), false)?;
        let grant: Value = parse_json_no_duplicates(&grant)?;
        made.held = Some(Value::Array(crate::grant_chain::grant_chain(
            &chain, &grant,
        )?));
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
        let credential = self.issue(
            made["intent"].clone(),
            None,
            Some(Value::Array(chain)),
            false,
        )?;
        let credential: Value = parse_json_no_duplicates(&credential)?;
        Ok(json!({"action": action, "arguments": arguments, "credential": credential}).to_string())
    }
}

impl Guard {
    /// Decide one call signed with [`AgentIdentity::sign_call`]: the same
    /// decision as [`Guard::check`]. Run the tool with exactly the request's
    /// `arguments`. Never panics.
    pub fn check_call(&self, request: &str) -> Decision {
        let signed = parse_json_no_duplicates(request).unwrap_or(Value::Null);
        let read = crate::job::read_call(&signed);
        if let Some(refusal) = read.get("refusal") {
            let reason = refusal["reason"].as_str().unwrap_or_default();
            return Decision::denied(reason, refusal["detail"].as_str(), None);
        }
        let asked = &read["call"];
        let call = Call::new(
            asked["action"].as_str().unwrap_or_default(),
            asked["resource"].as_str().unwrap_or_default(),
        );
        self.check(&read["credential"].to_string(), &call)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        };
        let helper = lead.helper(&["crm_lookup"], under).unwrap();
        let request = helper
            .sign_call(
                "crm_lookup",
                &json!({"customer_id": "C1"}),
                SignCallOptions::default(),
            )
            .unwrap();
        let read: Value = serde_json::from_str(&request).unwrap();
        assert_eq!(read["arguments"]["customer_id"], "C1");
        let grand = helper
            .helper(&["crm_lookup"], HelperOptions::default())
            .unwrap();
        assert!(grand
            .sign_call(
                "crm_lookup",
                &json!({"customer_id": "C2"}),
                SignCallOptions::default()
            )
            .is_ok());
        // Wider than its grant, off the card, another target: refused.
        assert!(helper
            .helper(&["send_email"], HelperOptions::default())
            .is_err());
        assert!(helper
            .sign_call("send_email", &json!({}), SignCallOptions::default())
            .is_err());
        let other = SignCallOptions {
            target: Some("prod"),
            ..Default::default()
        };
        assert!(helper
            .sign_call("crm_lookup", &json!({"customer_id": "C1"}), other)
            .is_err());
        assert!(owner
            .sign_call("crm_lookup", &json!({}), SignCallOptions::default())
            .is_err());
        // The guard reads it; this guard cannot count a card, so it says so.
        let policy = super::super::Policy::from_json(
            &json!({
                "version": 1, "target": "shop", "trust": {"roots": [owner.did()]},
                "rules": [{"did": "*", "allow": [{"action": "crm_lookup", "resource": "job:*/*"}]}],
            })
            .to_string(),
        )
        .unwrap();
        let guard = Guard::new(policy).unwrap();
        let decision = guard.check_call(&request);
        assert!(!decision.allowed);
        let tampered = request.replace("\"C1\"", "\"C2\"");
        assert_eq!(
            guard.check_call(&tampered).detail.as_deref(),
            Some("intent.resource does not match these arguments")
        );
        assert_eq!(
            guard.check_call("not json").reason.as_deref(),
            Some("credential does not match request")
        );
    }
}
