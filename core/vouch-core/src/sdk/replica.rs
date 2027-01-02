//! Replica identities: one DID per running copy of an agent.
//!
//! The port of Python's `vouch.delegation.replica.issue_replica_identity`.
//! Two running copies of one agent cannot both hold a live session under one
//! DID. So each copy gets a DID of its own, and the parent signs it a replica
//! grant: an ordinary grant that names the replica as its delegatee and
//! carries `replicaOf` (the parent's DID). Every verifier refuses a chain
//! that goes on past a replica grant (`replica_chain_too_long`), so a replica
//! cannot hand its authority on.

use serde_json::{json, Value};

use super::identity::AgentIdentity;
use crate::error::{CoreError, Result};
use crate::grant_chain::REPLICA_OF;

/// How long a replica grant lasts when nothing is said: one day.
pub const DEFAULT_REPLICA_SECONDS: i64 = 86_400;

/// What a replica grant can also say.
pub struct ReplicaOptions<'a> {
    /// The replica's identity; a fresh did:key identity when None.
    pub replica: Option<AgentIdentity>,
    /// How long the grant lasts, in seconds (default one day).
    pub valid_seconds: Option<i64>,
    /// A status list entry (JSON text), so the parent can revoke the grant
    /// later.
    pub credential_status: Option<&'a str>,
    /// Sign the grant with both proofs, Ed25519 and ML-DSA (the default).
    /// False signs it with the Ed25519 proof alone.
    pub post_quantum: bool,
}

impl Default for ReplicaOptions<'_> {
    fn default() -> Self {
        ReplicaOptions {
            replica: None,
            valid_seconds: None,
            credential_status: None,
            post_quantum: true,
        }
    }
}

impl AgentIdentity {
    /// Make a replica identity of this agent, and the grant it acts under.
    /// The replica may do this action, at this service, on this resource and
    /// what is under it: no more than this agent may. It signs with the grant
    /// as its `parent_credential`.
    ///
    /// The grant is signed by this identity alone, never under the grant
    /// `VOUCH_GRANT` names.
    ///
    /// ```
    /// use vouch_core::sdk::{AgentIdentity, ReplicaOptions, SignOptions};
    ///
    /// # fn main() -> vouch_core::Result<()> {
    /// let agent = AgentIdentity::create()?;
    /// let (copy, grant) =
    ///     agent.issue_replica("read", "crm", "customers", ReplicaOptions::default())?;
    /// assert_ne!(copy.did(), agent.did());
    ///
    /// let under = || SignOptions { parent_credential: Some(&grant), ..Default::default() };
    /// assert!(copy.sign_with("read", "crm", "customers/7", under()).is_ok());
    /// // A replica cannot hand its grant on.
    /// let other = AgentIdentity::create()?;
    /// let pass_on = vouch_core::sdk::DelegateOptions { parent_credential: Some(&grant), ..Default::default() };
    /// assert!(copy.delegate_with(other.did(), "read", "crm", "customers", pass_on).is_err());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Errors: the replica has this identity's own DID, the status entry is
    /// not a JSON object or list, or the core refuses to sign.
    pub fn issue_replica(
        &self,
        action: &str,
        target: &str,
        resource: &str,
        options: ReplicaOptions<'_>,
    ) -> Result<(AgentIdentity, String)> {
        let replica = match options.replica {
            Some(replica) => replica,
            None => AgentIdentity::create()?,
        };
        if replica.did() == self.did() {
            return Err(CoreError::Json("a replica needs a DID of its own".into()));
        }
        let credential_status = match options.credential_status {
            None => None,
            Some(text) => match crate::authority_state::parse_json_no_duplicates(text)? {
                v @ (Value::Object(_) | Value::Array(_)) => Some(v),
                _ => {
                    return Err(CoreError::Json(
                        "credentialStatus must be an object, or a list of them".into(),
                    ))
                }
            },
        };
        // The grant names the replica's post-quantum keys, so no server has to
        // be told of a copy made a moment ago.
        let to = match options.post_quantum {
            true => replica.agent_line()?,
            false => replica.did().to_string(),
        };
        let intent = json!({
            "action": action,
            "target": target,
            "resource": resource,
            "delegatee": to,
            REPLICA_OF: self.did(),
        });
        // An identity made by `helper`, or one that keeps a job card, signs the
        // replica grant under it, so the replica works under the same card.
        let own = self.held().or_else(|| self.kept_card());
        let grant = self.issue_with_status(
            intent,
            Some(options.valid_seconds.unwrap_or(DEFAULT_REPLICA_SECONDS)),
            own.clone(),
            options.post_quantum,
            credential_status,
        )?;
        let made: Value = crate::authority_state::parse_json_no_duplicates(&grant)?;
        // Under a chain the whole chain comes back, root first, as in Python.
        let (held, grant) = match &own {
            Some(chain) => {
                let whole = Value::Array(crate::grant_chain::grant_chain(chain, &made)?);
                let text = whole.to_string();
                (whole, text)
            }
            None => (Value::Array(vec![made]), grant),
        };
        replica.hold(held);
        Ok((replica, grant))
    }
}
