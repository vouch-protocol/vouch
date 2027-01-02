//! Fleet chains: credentials presented one by one, root first.
//!
//! A port of `vouch.fleet.verify_delegated_chain` (Python is the reference).
//! A root identity grants a device's DID a scope; the device signs its own
//! actions (or sub-grants) with its own key. A verifier is handed the chain as
//! separate credentials, `[root_grant, ...sub_grants, leaf_action]`, and checks
//! it back to a trusted root:
//!
//! 1. before any credential is verified or any key is looked up, from the
//!    credentials' fields alone: every credential is a JSON object (else
//!    `"credential {i} is not a JSON object"`), then the verifier budget (the
//!    credentials encoded together at most
//!    [`crate::attenuation::MAX_CHAIN_BYTES`], and no more grants above the
//!    leaf than `max_depth` when set; else `"verifier_budget_exceeded"` with
//!    `limit` `"size"` or `"depth"`), then the presented-chain
//!    binding rule ([`crate::grant_chain::presented_chain_problem`]: binding
//!    fields of the right shape, credential 0 a root grant, and every later
//!    credential that carries a digest or a non-empty `delegationChain` bound
//!    to the credential before it; else `"credential {i}: {code}"`);
//! 2. for every credential, in order: it names an issuer, the first issuer is a
//!    trusted root, it verifies (proof, window, and any embedded delegation
//!    chain, with the fleet's trusted roots as that chain's trusted starting
//!    points and their keys resolving its grants), its status when it carries
//!    one, and neither its issuer nor its id is revoked;
//! 3. for every adjacent pair: the parent names a delegatee, the delegatee is
//!    not revoked, the child is issued by it, the child is no broader than the
//!    effective capability so far (the same `capability_view` / `inherit` /
//!    `non_expansion` rules as embedded chains, time left out), and the child's
//!    window sits inside the parent's;
//!    once every credential verified, no two different principals (the
//!    issuers and the leaf's delegatee) hold the same Ed25519 key (else
//!    `"credential {last}: delegation_cycle"`);
//! 4. the leaf's intent meets the caller's exact `require_action`,
//!    `require_target` and `require_resource`.
//!
//! Each refusal carries the code of the check that made it, set there and
//! never read back from the reason text, so a long value inside the reason
//! never hides it. The core verifies every credential before it walks the
//! links, and the reference checks each link before it verifies the credential
//! below it. So a chain with two faults, such as a leaf signed by a stranger
//! that has also expired, can get a different reason and code here than in the
//! reference. A chain with one fault gets the same in both.
//!
//! Refusal texts match the reference byte for byte. Three differences follow
//! from the core being stateless and offline:
//!
//! * revocation is a list of revoked identifiers (device DIDs, credential ids),
//!   not a callback; [`revocation_candidates`] lists every identifier the check
//!   asks about, so a caller with a callback can build the list first;
//! * keys come from the trusted-roots map, then from a `did:key` issuer; there
//!   is no `did:web` resolution (put such keys in the map);
//! * a credential (or an embedded grant) that carries `credentialStatus` is
//!   checked against the status lists the caller supplies; with none supplied it
//!   is refused, as the reference refuses it offline. `check_status: false`
//!   skips the status check, as `check_status=False` does in the reference.
//!
//! The leaf is returned so the caller can mark it in its replay store; the core
//! keeps no replay state.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::attenuation;
use crate::credentials;
use crate::decision;
use crate::delegatee_keys::{self, NamedKeys};
use crate::delegation::{self, ChainOptions};
use crate::grant_chain::{self, py_repr, py_repr_str, truthy};
use crate::help;
use crate::status_list;
use crate::time::parse_protocol_time_ns;

/// How a fleet chain is verified.
#[derive(Debug, Clone, Copy)]
pub struct FleetOptions<'a> {
    /// The accepted roots: DID to Ed25519 public key. The first credential's
    /// issuer must be here. Its DIDs are the trusted starting points of any
    /// embedded delegation chain, and its keys resolve later issuers and
    /// embedded grants before a `did:key` is decoded.
    pub trusted_root: &'a BTreeMap<String, Vec<u8>>,
    /// Revoked identifiers: device DIDs and credential ids. A chain whose
    /// issuer, credential id or delegatee is listed is refused.
    pub revoked: &'a [String],
    /// The current instant (protocol time).
    pub now_iso: &'a str,
    /// The allowed clock drift, 0 to 120 seconds.
    pub clock_skew_seconds: i64,
    /// An exact `intent.action` the leaf must carry.
    pub require_action: Option<&'a str>,
    /// An exact `intent.target` the leaf must carry.
    pub require_target: Option<&'a str>,
    /// An exact `intent.resource` the leaf must carry.
    pub require_resource: Option<&'a str>,
    /// Check the `credentialStatus` of every credential and embedded grant
    /// that carries one (the reference's default).
    pub check_status: bool,
    /// The status lists the caller fetched, keyed by `statusListCredential`
    /// URL. `None` refuses any credential that carries a status entry while
    /// `check_status` is on.
    pub status_lists: Option<&'a Map<String, Value>>,
    /// An explicit depth budget: the most grants the chain may hold before
    /// its leaf. `None` means no depth limit (there is no default one). The
    /// size budget ([`attenuation::MAX_CHAIN_BYTES`]) always holds.
    pub max_depth: Option<usize>,
    /// ML-DSA public keys by DID: the issuers whose ML-DSA key you pinned. A
    /// did:key names only its Ed25519 key, so a post-quantum credential or
    /// grant needs its issuer's ML-DSA key here. A credential whose issuer
    /// has a key here must carry a valid ML-DSA proof under it, even with
    /// `require_post_quantum` off.
    pub mldsa_keys: Option<&'a BTreeMap<String, Vec<u8>>>,
    /// Refuse a credential, or a grant embedded in one, that carries no
    /// post-quantum proof. Every SDK sets it by default; `false` accepts
    /// Ed25519-only chains from issuers whose ML-DSA key is not known.
    pub require_post_quantum: bool,
}

/// The outcome of verifying a fleet chain.
#[derive(Debug, Clone, PartialEq)]
pub struct FleetResult {
    /// True only when every check passes.
    pub ok: bool,
    /// The first check that failed.
    pub reason: Option<String>,
    /// The leaf credential: on success, and when only the leaf policy failed.
    pub leaf: Option<Value>,
    /// The root issuer, on success.
    pub root_did: Option<String>,
    /// The verifier budget limit reached ("size" or "depth"), when the
    /// reason is `verifier_budget_exceeded`.
    pub limit: Option<&'static str>,
    /// One fixed word for the refusal ([`crate::help::REFUSAL_CODES`]), the
    /// same in every language, such as `scope_exceeds_parent`. It can say more
    /// than `reason` does, so it is for the server's own code and log. `None`
    /// when the chain verified, or when the refusal has no code. Read `ok` to
    /// decide, never the code.
    pub code: Option<&'static str>,
    /// Who said which post-quantum key is the leaf signer's, when the caller
    /// has it from a grant alone: the DID that signed that grant. `None` when
    /// the caller knows the key itself, or the leaf carries no post-quantum
    /// proof.
    pub key_named_by: Option<String>,
}

const MALFORMED: Option<&str> = Some("malformed_delegation");
const REVOKED: Option<&str> = Some("delegation_revoked");
const WIDER: Option<&str> = Some("scope_exceeds_parent");

impl FleetResult {
    /// A refusal whose code is read from its reason: only for a reason that
    /// holds no value from a credential, so the text stays short.
    fn fail(reason: String) -> Self {
        let code = help::code_for(&reason, None);
        Self::refused(reason, code)
    }

    /// A refusal with the code of the check that made it.
    fn refused(reason: String, code: Option<&'static str>) -> Self {
        FleetResult {
            ok: false,
            code,
            reason: Some(reason),
            leaf: None,
            root_did: None,
            limit: None,
            key_named_by: None,
        }
    }

    /// The result as JSON: `{"ok", "reason", "leaf", "rootDid"}`, `"limit"`
    /// when a verifier budget was reached, `"code"` on a refusal that has
    /// one, and `"keyNamedBy"` when a grant alone names the leaf signer's
    /// post-quantum key.
    pub fn to_json(&self) -> Value {
        crate::nesting::deep_guard!(Value::Null; self);
        let mut out = json!({
            "ok": self.ok,
            "reason": self.reason,
            "leaf": self.leaf,
            "rootDid": self.root_did,
        });
        if let Some(limit) = self.limit {
            out["limit"] = json!(limit);
        }
        if let (false, Some(code)) = (self.ok, self.code) {
            out["code"] = json!(code);
        }
        if let Some(by) = &self.key_named_by {
            out["keyNamedBy"] = json!(by);
        }
        out
    }
}

/// The issuer the reference reads (`_issuer_of`): the `issuer` string, the
/// first entry of an issuer list, or the `id` of an issuer object.
fn issuer_of(cred: &Value) -> Option<String> {
    let issuer = match cred.get("issuer") {
        Some(Value::Array(items)) => items.first(),
        Some(Value::Object(o)) => o.get("id"),
        other => other,
    };
    issuer
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn intent_of(cred: &Value) -> Option<&Map<String, Value>> {
    cred.get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(Value::as_object)
}

/// The proof is a proof set, which needs a post-quantum key. (One proof
/// object is an eddsa-jcs-2022 proof or it is refused: the earlier composite
/// proof is no longer read.)
fn post_quantum_proof(cred: &Value) -> bool {
    matches!(cred.get("proof"), Some(Value::Array(_)))
}

/// The grants of a credential's embedded delegation chain.
fn embedded_grants(cred: &Value) -> Vec<&Value> {
    cred.get("credentialSubject")
        .and_then(|s| s.get("delegationChain"))
        .and_then(Value::as_array)
        .map(|links| {
            links
                .iter()
                .filter_map(|l| l.get("parentCredential").filter(|g| g.is_object()))
                .collect()
        })
        .unwrap_or_default()
}

/// The status of a credential and of every grant in its embedded chain, each
/// against a list signed by that credential's issuer. True when acceptable.
fn status_ok(cred: &Value, cred_key: &[u8], opts: &FleetOptions) -> bool {
    let mut checked: Vec<(&Value, Option<Vec<u8>>)> = vec![(cred, Some(cred_key.to_vec()))];
    for grant in embedded_grants(cred) {
        let key = issuer_of(grant).and_then(|i| opts.trusted_root.get(&i).cloned());
        checked.push((grant, key));
    }
    for (c, key) in checked {
        if c.get("credentialStatus").is_none() {
            continue;
        }
        let Some(lists) = opts.status_lists else {
            // Offline means no fetch: a status that cannot be read is not a
            // good status.
            return false;
        };
        match status_list::check_credential_status(
            c,
            lists,
            key.as_deref(),
            None,
            opts.now_iso,
            opts.clock_skew_seconds,
        ) {
            Ok(r) if r.ok => {}
            _ => return false,
        }
    }
    true
}

/// The code of a credential of the chain that did not verify, read from the
/// verifier's own reason for the same credential, keys, clock and settings
/// ([`decision::decide`]). The refusal itself is already made: no answer from
/// the verifier, or one that accepts, gives no code and changes nothing.
fn verification_code(
    cred: &Value,
    given: Option<&Vec<u8>>,
    role: credentials::SubjectRole,
    named: &NamedKeys,
    opts: &FleetOptions,
) -> Option<&'static str> {
    let entry = |key: &Vec<u8>| decision::KeyEntry::Ed25519(key.clone());
    let mut input = decision::DecisionInput::new(cred.clone(), opts.now_iso);
    input.clock_skew_seconds = opts.clock_skew_seconds;
    input.require_post_quantum = opts.require_post_quantum;
    input.mldsa_keys = opts.mldsa_keys.cloned().unwrap_or_default();
    for (did, keys) in named {
        if let Some(key) = &keys.mldsa {
            let kept = input.mldsa_keys.entry(did.clone());
            kept.or_insert_with(|| key.clone());
        }
        if let Some(key) = &keys.slhdsa128 {
            input.slhdsa128_keys.insert(did.clone(), key.clone());
        }
    }
    input.public_key = given.map(entry);
    input.trusted_root = Some(decision::TrustedRoot {
        dids: opts.trusted_root.keys().cloned().collect(),
        keys: opts
            .trusted_root
            .iter()
            .map(|(did, key)| (did.clone(), entry(key)))
            .collect(),
    });
    // The rule on names is applied where the keys are collected.
    input.callers_by_name = Some(Vec::new());
    input.check_status = opts.check_status;
    input.status_lists = opts.status_lists.cloned().unwrap_or_default();
    input.max_depth = opts.max_depth;
    input.credential_role = role;
    let reason = decision::decide(&input).ok()?.reason?;
    code_in_chain(&reason, role)
}

/// The code of `reason` for a credential of the chain: a grant above the leaf
/// has a grant's code, the leaf a plain credential's.
fn code_in_chain(reason: &str, role: credentials::SubjectRole) -> Option<&'static str> {
    if role == credentials::SubjectRole::Grant {
        help::grant_code_for(reason)
    } else {
        help::code_for(reason, None)
    }
}

/// The refusal when the verified grant `parent` (link `i`, issued by
/// `parent_issuer`) does not hand authority to `child_issuer`, or `None` when
/// it does.
fn link_problem(
    i: usize,
    parent: &Value,
    parent_issuer: &str,
    child_issuer: &str,
    is_revoked: &dyn Fn(&str) -> bool,
) -> Option<FleetResult> {
    let delegatee = intent_of(parent).and_then(|it| it.get("delegatee"));
    if !truthy(delegatee) {
        return Some(FleetResult::refused(
            format!(
                "link {i} (grant by {}) names no delegatee",
                py_repr_str(parent_issuer)
            ),
            MALFORMED,
        ));
    }
    if delegatee.and_then(Value::as_str).is_some_and(is_revoked) {
        return Some(FleetResult::refused(
            format!("link {i}: delegatee {} is revoked", py_repr(delegatee)),
            REVOKED,
        ));
    }
    if delegatee.and_then(Value::as_str) != Some(child_issuer) {
        return Some(FleetResult::refused(
            format!(
                "link {i}: child issuer {} is not the delegatee {} the parent authorized",
                py_repr_str(child_issuer),
                py_repr(delegatee)
            ),
            Some("subject_issuer_mismatch"),
        ));
    }
    None
}

/// True if the child's validity window sits inside the parent's.
fn window_within(child: &Value, parent: &Value) -> bool {
    let t = |c: &Value, k: &str| {
        c.get(k)
            .and_then(Value::as_str)
            .and_then(|s| parse_protocol_time_ns(s).ok())
    };
    match (
        t(child, "validFrom"),
        t(child, "validUntil"),
        t(parent, "validFrom"),
        t(parent, "validUntil"),
    ) {
        (Some(cf), Some(cu), Some(pf), Some(pu)) => cf >= pf && cu <= pu,
        _ => false,
    }
}

/// Every identifier the revocation check asks about, in the order it asks:
/// each credential's issuer and id, and each credential's delegatee. A caller
/// with a revocation callback passes the ones it reports as revoked.
///
/// In a `no_std` build a credential nested past
/// [`crate::nesting::NO_STD_MAX_NESTING`] adds no candidates, and the others
/// still do. That is safe because the chain check
/// ([`verify_delegated_chain`]) refuses such a credential outright, so an
/// empty or short list never lets it through.
pub fn revocation_candidates(credentials: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: Option<String>| {
        if let Some(s) = s.filter(|s| !s.is_empty()) {
            if !out.contains(&s) {
                out.push(s);
            }
        }
    };
    for cred in credentials {
        if crate::nesting::too_deep_here(cred) {
            continue;
        }
        push(issuer_of(cred));
        push(cred.get("id").and_then(Value::as_str).map(String::from));
    }
    for cred in credentials {
        if crate::nesting::too_deep_here(cred) {
            continue;
        }
        push(
            intent_of(cred)
                .and_then(|i| i.get("delegatee"))
                .and_then(Value::as_str)
                .map(String::from),
        );
    }
    out
}

/// Verify a fleet chain: credentials presented one by one, root grant first,
/// leaf action last. See the module documentation for every check, in order.
pub fn verify_delegated_chain(credentials: &[Value], opts: &FleetOptions) -> FleetResult {
    crate::nesting::deep_guard!(FleetResult::fail(crate::nesting::TOO_DEEP.into()); credentials, opts);
    if credentials.is_empty() {
        return FleetResult::refused("empty chain".into(), MALFORMED);
    }
    for (index, cred) in credentials.iter().enumerate() {
        if !cred.is_object() {
            return FleetResult::refused(
                format!("credential {index} is not a JSON object"),
                MALFORMED,
            );
        }
    }
    // The verifier's budget, before anything else is checked: the chain's
    // encoded size, and the depth budget when the caller set one (the grants
    // above the leaf).
    let grants = credentials.len() - 1;
    let limit = if opts.max_depth.is_some_and(|max| grants > max) {
        Some("depth")
    } else if credentials
        .iter()
        .map(attenuation::encoded_size)
        .try_fold(2usize, |total, size| {
            let total = total.saturating_add(size).saturating_add(1);
            (total <= attenuation::MAX_CHAIN_BYTES + 1).then_some(total)
        })
        .is_none()
    {
        Some("size")
    } else {
        None
    };
    if let Some(limit) = limit {
        let mut out = FleetResult::refused(
            crate::decision::REASON_BUDGET.into(),
            Some("verifier_budget_exceeded"),
        );
        out.limit = Some(limit);
        return out;
    }
    // Every credential is bound to the one above it: checked from the
    // credentials alone, before any key is looked up.
    if let Some((index, code)) = grant_chain::presented_chain_problem(credentials) {
        return FleetResult::fail(format!("credential {index}: {code}"));
    }
    let is_revoked = |id: &str| opts.revoked.iter().any(|r| r == id);
    let is_revoked: &dyn Fn(&str) -> bool = &is_revoked;
    let root_dids: Vec<String> = opts.trusted_root.keys().cloned().collect();
    // The embedded delegation chain starts at the fleet's root, so the fleet's
    // trusted roots are the chain's trusted starting points.
    let chain_opts = ChainOptions {
        trusted_root: Some(&root_dids),
        grant_keys: Some(opts.trusted_root),
        mldsa_keys: opts.mldsa_keys,
        require_pq: opts.require_post_quantum,
        max_depth: opts.max_depth,
        ..Default::default()
    };
    // Each issuer with the key its credential was checked with, and the
    // leaf's delegatee: two different principals with one key are one
    // signer under two names.
    let mut principal_keys: Vec<(String, Option<Vec<u8>>)> = Vec::new();
    // The post-quantum keys each verified grant names for the next signer.
    let mut named = NamedKeys::new();

    let mut issuers: Vec<String> = Vec::with_capacity(credentials.len());
    for (index, cred) in credentials.iter().enumerate() {
        let Some(issuer) = issuer_of(cred) else {
            return FleetResult::refused(format!("credential {index} has no issuer"), MALFORMED);
        };
        // The root anchor must be explicitly trusted. Later links resolve
        // their key from the trusted roots if present, otherwise by DID.
        let given = opts.trusted_root.get(&issuer);
        if index == 0 && given.is_none() {
            return FleetResult::refused(
                format!(
                    "root issuer {} is not in trusted_root",
                    py_repr_str(&issuer)
                ),
                Some("untrusted_principal"),
            );
        }
        let key = match given {
            Some(k) => Some(k.clone()),
            None => crate::keys::did_key_to_ed25519(&issuer).ok(),
        };
        // Every credential before the leaf is a grant the next one is
        // checked against; the leaf is the credential presented to act on.
        let role = if index + 1 < credentials.len() {
            credentials::SubjectRole::Grant
        } else {
            credentials::SubjectRole::Leaf
        };
        let failed = || FleetResult {
            code: verification_code(cred, given, role, &named, opts),
            ..FleetResult::fail(format!("credential {index} failed verification"))
        };
        let Some(key) = key else {
            return failed();
        };
        let by_grant = named.get(&issuer).cloned().unwrap_or_default();
        let mldsa = opts
            .mldsa_keys
            .and_then(|keys| keys.get(&issuer))
            .or(by_grant.mldsa.as_ref());
        let verdict = credentials::verify_with_keys_required(
            cred,
            &key,
            mldsa.map(Vec::as_slice),
            opts.require_post_quantum,
            opts.now_iso,
            opts.clock_skew_seconds,
            &ChainOptions {
                credential_role: role,
                slhdsa128_key: by_grant.slhdsa128.as_deref(),
                ..chain_opts
            },
        );
        match verdict {
            Ok((r, _)) if r.is_valid() => {}
            Ok((r, _)) => {
                // A post-quantum proof with only an Ed25519 key given for its
                // issuer: the reference raises MissingMLDSAKeyError, once
                // the key is a usable Ed25519 key (an unusable one fails first).
                if given.is_some()
                    && mldsa.is_none()
                    && crate::keys::strict_verifying_key(&key).is_ok()
                    && r.time_valid
                    && !r.proof_valid
                    && post_quantum_proof(cred)
                {
                    return FleetResult {
                        code: code_in_chain(decision::MISSING_MLDSA_KEY, role),
                        ..FleetResult::fail(format!("credential {index} needs an ML-DSA key"))
                    };
                }
                return failed();
            }
            Err(_) => return failed(),
        }
        if opts.check_status && !status_ok(cred, &key, opts) {
            return failed();
        }

        // Revocation: a revoked issuer (device or root) or a revoked specific
        // credential breaks the chain.
        if is_revoked(&issuer) {
            return FleetResult::refused(
                format!(
                    "credential {index} issuer {} is revoked",
                    py_repr_str(&issuer)
                ),
                REVOKED,
            );
        }
        if let Some(id) = cred.get("id").filter(|v| truthy(Some(v))) {
            if id.as_str().is_some_and(is_revoked) {
                let shown = id
                    .as_str()
                    .map(String::from)
                    .unwrap_or_else(|| id.to_string());
                return FleetResult::refused(
                    format!("credential {index} ({shown}) is revoked"),
                    REVOKED,
                );
            }
        }
        if role == credentials::SubjectRole::Grant {
            // Every proof of a set has verified, each with a key that was
            // here before this credential was read. An Ed25519 key given for
            // an agent names it: further down than the root's own grant, its
            // post-quantum key must be given too.
            let delegatee = grant_chain::delegatee_of(cred).unwrap_or_default();
            let by_name =
                index > 0 && opts.require_post_quantum && opts.trusted_root.contains_key(delegatee);
            let noted = delegatee_keys::note_verified(
                &mut named,
                cred,
                opts.require_post_quantum,
                by_name,
                opts.mldsa_keys,
                None,
            );
            if let Err(reason) = noted {
                return FleetResult {
                    code: code_in_chain(reason, role),
                    ..FleetResult::fail(format!("credential {index}: {reason}"))
                };
            }
        }
        principal_keys.push((issuer.clone(), Some(key.clone())));
        issuers.push(issuer);
    }
    if let Some(delegatee) = credentials
        .last()
        .and_then(grant_chain::delegatee_of)
        .map(String::from)
    {
        let key = opts
            .trusted_root
            .get(&delegatee)
            .cloned()
            .or_else(|| crate::keys::did_key_to_ed25519(&delegatee).ok());
        principal_keys.push((delegatee, key));
    }
    if grant_chain::principals_share_key(&principal_keys) {
        return FleetResult::fail(format!(
            "credential {}: {}",
            credentials.len() - 1,
            grant_chain::REASON_DELEGATION_CYCLE
        ));
    }

    // Walk parent -> child links, comparing each child against its parent's
    // effective capability (dimensions a grant omits are inherited).
    let mut effective = delegation::capability_view(&credentials[0], false);
    for i in 0..credentials.len() - 1 {
        let (parent, child) = (&credentials[i], &credentials[i + 1]);
        let parent_intent = intent_of(parent);
        if let Some(refused) = link_problem(i, parent, &issuers[i], &issuers[i + 1], is_revoked) {
            return refused;
        }

        let child_view = delegation::capability_view(child, false);
        let dimension = attenuation::non_expansion(&effective, &child_view);
        effective = attenuation::inherit(&effective, &child_view);
        if let Err(dim) = dimension {
            let name = dim.as_str();
            let granted = parent_intent.and_then(|it| it.get(name));
            let asked = intent_of(child).and_then(|it| it.get(name));
            return FleetResult::refused(
                format!(
                    "link {i}: {name} {} is not within the granted {}",
                    py_repr(asked),
                    py_repr(granted)
                ),
                WIDER,
            );
        }

        if !window_within(child, parent) {
            return FleetResult::refused(
                format!("link {i}: child validity is outside the grant window"),
                WIDER,
            );
        }
    }

    let leaf = &credentials[credentials.len() - 1];
    let leaf_intent = intent_of(leaf);
    for (field, expected) in [
        ("action", opts.require_action),
        ("target", opts.require_target),
        ("resource", opts.require_resource),
    ] {
        let Some(expected) = expected else { continue };
        if leaf_intent
            .and_then(|it| it.get(field))
            .and_then(Value::as_str)
            != Some(expected)
        {
            return FleetResult {
                leaf: Some(leaf.clone()),
                ..FleetResult::fail(format!("leaf intent.{field} != {}", py_repr_str(expected)))
            };
        }
    }

    let signer = issuers.last().map(String::as_str).unwrap_or_default();
    let given = opts
        .mldsa_keys
        .is_some_and(|keys| keys.contains_key(signer));
    let by_grant = named
        .get(signer)
        .filter(|_| !given && post_quantum_proof(leaf));
    FleetResult {
        key_named_by: by_grant.map(|keys| keys.by.clone()),
        ok: true,
        reason: None,
        leaf: Some(leaf.clone()),
        root_did: Some(issuers[0].clone()),
        limit: None,
        code: None,
    }
}

// What the no_std depth guard checks in the JSON these types carry.
crate::nesting::nested_fields!(FleetOptions<'_>; status_lists);
crate::nesting::nested_fields!(FleetResult; leaf);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{sign_sub_grant, sign_vouch_credential, BuildCredentialOptions};
    use crate::data_integrity::BuildProofOptions;
    use crate::hybrid;
    use crate::keys::Ed25519KeyPair;

    const NOW: &str = "2026-11-10T12:00:00Z";
    const FROM: &str = "2026-11-10T00:00:00Z";
    const UNTIL: &str = "2026-11-11T00:00:00Z";

    struct Who {
        seed: [u8; 32],
        did: String,
    }

    fn key_party(n: u8) -> Who {
        let seed = [n; 32];
        Who {
            seed,
            did: Ed25519KeyPair::from_seed(&seed).did_key(),
        }
    }

    fn web_party(n: u8, host: &str) -> Who {
        Who {
            seed: [n; 32],
            did: format!("did:web:{host}"),
        }
    }

    fn public(w: &Who) -> Vec<u8> {
        Ed25519KeyPair::from_seed(&w.seed).public_key().to_vec()
    }

    fn intent(action: &str, target: &str, resource: &str, extra: Value) -> Value {
        let mut i = json!({"action": action, "target": target, "resource": resource});
        for (k, v) in extra.as_object().unwrap() {
            i[k] = v.clone();
        }
        i
    }

    fn opts(
        who: &Who,
        intent: Value,
        id: &str,
        window: (&str, &str),
        chain: Option<Vec<Value>>,
    ) -> BuildCredentialOptions {
        BuildCredentialOptions {
            issuer_did: who.did.clone(),
            credential_id: id.into(),
            intent,
            valid_from: window.0.into(),
            valid_until: window.1.into(),
            reputation_score: None,
            delegation_chain: chain.map(Value::Array),
            credential_status: None,
        }
    }

    fn proof(who: &Who) -> BuildProofOptions {
        BuildProofOptions::new(format!("{}#key-1", who.did), FROM)
    }

    fn sign(who: &Who, intent: Value, id: &str) -> Value {
        sign_vouch_credential(
            &opts(who, intent, id, (FROM, UNTIL), None),
            &who.seed,
            &proof(who),
        )
        .unwrap()
    }

    fn sign_window(who: &Who, intent: Value, id: &str, window: (&str, &str)) -> Value {
        sign_vouch_credential(&opts(who, intent, id, window, None), &who.seed, &proof(who)).unwrap()
    }

    fn roots(ws: &[&Who]) -> BTreeMap<String, Vec<u8>> {
        ws.iter().map(|w| (w.did.clone(), public(w))).collect()
    }

    fn check(
        creds: &[Value],
        roots: &BTreeMap<String, Vec<u8>>,
        revoked: &[String],
    ) -> FleetResult {
        verify_delegated_chain(
            creds,
            &FleetOptions {
                trusted_root: roots,
                revoked,
                now_iso: NOW,
                clock_skew_seconds: 30,
                require_action: None,
                require_target: None,
                require_resource: None,
                check_status: true,
                status_lists: None,
                max_depth: None,
                mldsa_keys: None,
                require_post_quantum: false,
            },
        )
    }

    fn reason(r: FleetResult) -> String {
        assert!(!r.ok);
        r.reason.unwrap()
    }

    /// root (did:web, key in the map) grants read on calendar/team to device.
    struct Fleet {
        root: Who,
        device: Who,
        impostor: Who,
        grant: Value,
    }

    fn fleet() -> Fleet {
        let (root, device, impostor) =
            (web_party(31, "root.example"), key_party(32), key_party(33));
        let grant = sign(
            &root,
            intent(
                "read",
                "calendar",
                "https://cal.example/team",
                json!({"delegatee": device.did, "rate": {"limit": 10, "window": "PT1H"}}),
            ),
            "urn:uuid:00000000-0000-4000-8000-000000000001",
        );
        Fleet {
            root,
            device,
            impostor,
            grant,
        }
    }

    fn leaf_by(
        f: &Fleet,
        who: &Who,
        action: &str,
        target: &str,
        resource: &str,
        extra: Value,
    ) -> Value {
        let _ = f;
        sign(
            who,
            intent(action, target, resource, extra),
            "urn:uuid:00000000-0000-4000-8000-000000000002",
        )
    }

    #[test]
    fn a_narrowing_chain_verifies_and_returns_the_leaf() {
        let f = fleet();
        let leaf = leaf_by(
            &f,
            &f.device,
            "read",
            "calendar",
            "https://cal.example/team/1",
            json!({}),
        );
        let r = check(&[f.grant.clone(), leaf.clone()], &roots(&[&f.root]), &[]);
        assert!(r.ok, "{:?}", r.reason);
        assert_eq!(r.root_did.as_deref(), Some("did:web:root.example"));
        assert_eq!(r.leaf, Some(leaf));
        assert_eq!(r.reason, None);
        assert_eq!(r.to_json()["ok"], json!(true));
    }

    #[test]
    fn widening_steps_are_refused_with_the_reference_text() {
        let f = fleet();
        let roots = roots(&[&f.root]);
        let cases = [
            (
                leaf_by(&f, &f.device, "write", "calendar", "https://cal.example/team", json!({})),
                "link 0: action 'write' is not within the granted 'read'",
            ),
            (
                leaf_by(&f, &f.device, "read", "mail", "https://cal.example/team", json!({})),
                "link 0: target 'mail' is not within the granted 'calendar'",
            ),
            (
                leaf_by(&f, &f.device, "read", "calendar", "https://cal.example/other", json!({})),
                "link 0: resource 'https://cal.example/other' is not within the granted 'https://cal.example/team'",
            ),
            (
                leaf_by(
                    &f,
                    &f.device,
                    "read",
                    "calendar",
                    "https://cal.example/team",
                    json!({"rate": {"limit": 100, "window": "PT1H"}}),
                ),
                "link 0: rate {'limit': 100, 'window': 'PT1H'} is not within the granted {'limit': 10, 'window': 'PT1H'}",
            ),
            (
                // A float is quoted the way Python's repr writes it.
                leaf_by(
                    &f,
                    &f.device,
                    "read",
                    "calendar",
                    "https://cal.example/team",
                    json!({"rate": {"limit": 2.5e-05, "window": "PT1H"}}),
                ),
                "link 0: rate {'limit': 2.5e-05, 'window': 'PT1H'} is not within the granted {'limit': 10, 'window': 'PT1H'}",
            ),
            (
                leaf_by(&f, &f.device, "read", "calendar", "https://cal.example/team", json!({"rate": null})),
                "link 0: rate None is not within the granted {'limit': 10, 'window': 'PT1H'}",
            ),
            (
                leaf_by(&f, &f.device, "read", "calendar", "https://cal.example/../x", json!({})),
                "link 0: resource 'https://cal.example/../x' is not within the granted 'https://cal.example/team'",
            ),
        ];
        for (leaf, want) in cases {
            assert_eq!(reason(check(&[f.grant.clone(), leaf], &roots, &[])), want);
        }
        // A list of actions is a set: one outside the grant is refused.
        let mut body = crate::credentials::build_vouch_credential(&opts(
            &f.device,
            intent("read", "calendar", "https://cal.example/team", json!({})),
            "urn:uuid:00000000-0000-4000-8000-000000000003",
            (FROM, UNTIL),
            None,
        ))
        .unwrap();
        body["credentialSubject"]["intent"]["action"] = json!(["read", "delete"]);
        let both_actions =
            crate::data_integrity::sign(&body, &f.device.seed, &proof(&f.device)).unwrap();
        assert_eq!(
            reason(check(&[f.grant.clone(), both_actions], &roots, &[])),
            "link 0: action ['read', 'delete'] is not within the granted 'read'"
        );
    }

    #[test]
    fn the_issuer_is_a_string_the_first_of_a_list_or_an_object_id() {
        // The reference's _issuer_of, shape by shape.
        for (issuer, expected) in [
            (json!("did:web:a"), Some("did:web:a")),
            (json!(["did:web:a", "did:web:b"]), Some("did:web:a")),
            (json!({"id": "did:web:a", "name": "x"}), Some("did:web:a")),
            (json!([]), None),
            (json!([{"id": "did:web:a"}]), None),
            (json!([""]), None),
            (json!([["did:web:a"]]), None),
            (json!([5]), None),
            (json!({"id": 5}), None),
            (json!({"id": ""}), None),
            (json!({"id": ["did:web:a"]}), None),
            (json!({}), None),
            (json!(""), None),
            (json!(5), None),
            (json!(true), None),
            (Value::Null, None),
        ] {
            let cred = json!({ "issuer": issuer });
            assert_eq!(issuer_of(&cred).as_deref(), expected, "{issuer}");
        }
        assert_eq!(issuer_of(&json!({})), None);
        // Anything that is no issuer is refused by name, wherever it sits.
        let f = fleet();
        let roots = roots(&[&f.root]);
        let good = leaf_by(
            &f,
            &f.device,
            "read",
            "calendar",
            "https://cal.example/team",
            json!({}),
        );
        for issuer in [json!(5), json!({"id": 5}), json!([]), json!({}), json!("")] {
            let mut grant = f.grant.clone();
            grant["issuer"] = issuer.clone();
            assert_eq!(
                reason(check(&[grant, good.clone()], &roots, &[])),
                "credential 0 has no issuer",
                "{issuer}"
            );
            let mut leaf = good.clone();
            leaf["issuer"] = issuer.clone();
            assert_eq!(
                reason(check(&[f.grant.clone(), leaf], &roots, &[])),
                "credential 1 has no issuer",
                "{issuer}"
            );
        }
    }

    #[test]
    fn omitted_dimensions_are_inherited_down_the_chain() {
        // The device passes a sub-grant on without a rate; the helper's action
        // asks for more than the root's rate.
        let f = fleet();
        let helper = key_party(34);
        let sub_intent = intent(
            "read",
            "calendar",
            "https://cal.example/team",
            json!({"delegatee": helper.did}),
        );
        let sub = sign_sub_grant(
            &opts(
                &f.device,
                sub_intent,
                "urn:uuid:00000000-0000-4000-8000-000000000004",
                (FROM, UNTIL),
                None,
            ),
            &grant_chain::grant_digest(&f.grant).unwrap(),
            &f.device.seed,
            &proof(&f.device),
        )
        .unwrap();
        let ok_leaf = sign(
            &helper,
            intent("read", "calendar", "https://cal.example/team", json!({})),
            "urn:uuid:00000000-0000-4000-8000-000000000005",
        );
        let roots = roots(&[&f.root]);
        let r = check(&[f.grant.clone(), sub.clone(), ok_leaf], &roots, &[]);
        assert!(r.ok, "{:?}", r.reason);
        let greedy = sign(
            &helper,
            intent(
                "read",
                "calendar",
                "https://cal.example/team",
                json!({"rate": {"limit": 11, "window": "PT1H"}}),
            ),
            "urn:uuid:00000000-0000-4000-8000-000000000006",
        );
        assert_eq!(
            reason(check(&[f.grant.clone(), sub.clone(), greedy], &roots, &[])),
            "link 1: rate {'limit': 11, 'window': 'PT1H'} is not within the granted None"
        );
        // A sub-grant presented under the wrong grant fails the binding rule first.
        let other = sign(
            &f.root,
            intent(
                "read",
                "calendar",
                "https://cal.example/team",
                json!({"delegatee": f.device.did}),
            ),
            "urn:uuid:00000000-0000-4000-8000-000000000007",
        );
        let leaf = sign(
            &helper,
            intent("read", "calendar", "https://cal.example/team", json!({})),
            "urn:uuid:00000000-0000-4000-8000-000000000008",
        );
        assert_eq!(
            reason(check(&[other, sub, leaf], &roots, &[])),
            "credential 1: delegation_parent_mismatch"
        );
    }

    #[test]
    fn the_walk_checks_delegatees_revocation_and_windows() {
        let f = fleet();
        let roots = roots(&[&f.root]);
        let good = leaf_by(
            &f,
            &f.device,
            "read",
            "calendar",
            "https://cal.example/team",
            json!({}),
        );
        let by_impostor = leaf_by(
            &f,
            &f.impostor,
            "read",
            "calendar",
            "https://cal.example/team",
            json!({}),
        );
        assert_eq!(
            reason(check(&[f.grant.clone(), by_impostor.clone()], &roots, &[])),
            format!(
                "link 0: child issuer '{}' is not the delegatee '{}' the parent authorized",
                f.impostor.did, f.device.did
            )
        );
        // A revoked device, a revoked credential, a revoked delegatee, a revoked root.
        assert_eq!(
            reason(check(
                &[f.grant.clone(), good.clone()],
                &roots,
                core::slice::from_ref(&f.device.did)
            )),
            format!("credential 1 issuer '{}' is revoked", f.device.did)
        );
        let leaf_id = good["id"].as_str().unwrap().to_string();
        assert_eq!(
            reason(check(
                &[f.grant.clone(), good.clone()],
                &roots,
                core::slice::from_ref(&leaf_id)
            )),
            format!("credential 1 ({leaf_id}) is revoked")
        );
        assert_eq!(
            reason(check(
                &[f.grant.clone(), by_impostor],
                &roots,
                core::slice::from_ref(&f.device.did)
            )),
            format!("link 0: delegatee '{}' is revoked", f.device.did)
        );
        assert_eq!(
            reason(check(
                &[f.grant.clone(), good.clone()],
                &roots,
                core::slice::from_ref(&f.root.did)
            )),
            "credential 0 issuer 'did:web:root.example' is revoked"
        );
        // A leaf that outlives its grant, or starts before it.
        let late = sign_window(
            &f.device,
            intent("read", "calendar", "https://cal.example/team", json!({})),
            "urn:uuid:00000000-0000-4000-8000-000000000009",
            (FROM, "2026-11-12T00:00:00Z"),
        );
        let early = sign_window(
            &f.device,
            intent("read", "calendar", "https://cal.example/team", json!({})),
            "urn:uuid:00000000-0000-4000-8000-000000000010",
            ("2026-11-09T00:00:00Z", UNTIL),
        );
        for leaf in [late, early] {
            assert_eq!(
                reason(check(&[f.grant.clone(), leaf], &roots, &[])),
                "link 0: child validity is outside the grant window"
            );
        }
        // A grant that names no delegatee.
        let no_delegatee = sign(
            &f.root,
            intent("read", "calendar", "https://cal.example/team", json!({})),
            "urn:uuid:00000000-0000-4000-8000-000000000011",
        );
        assert_eq!(
            reason(check(&[no_delegatee, good], &roots, &[])),
            "link 0 (grant by 'did:web:root.example') names no delegatee"
        );
    }

    #[test]
    fn trust_identity_and_proofs_come_first() {
        let f = fleet();
        let roots = roots(&[&f.root]);
        let good = leaf_by(
            &f,
            &f.device,
            "read",
            "calendar",
            "https://cal.example/team",
            json!({}),
        );
        assert_eq!(reason(check(&[], &roots, &[])), "empty chain");
        assert_eq!(
            reason(check(
                &[f.grant.clone(), good.clone()],
                &BTreeMap::new(),
                &[]
            )),
            "root issuer 'did:web:root.example' is not in trusted_root"
        );
        // The root's key is the map's: a wrong one fails verification.
        let mut wrong = BTreeMap::new();
        wrong.insert(f.root.did.clone(), vec![7u8; 32]);
        assert_eq!(
            reason(check(&[f.grant.clone(), good.clone()], &wrong, &[])),
            "credential 0 failed verification"
        );
        let mut no_issuer = good.clone();
        no_issuer.as_object_mut().unwrap().remove("issuer");
        assert_eq!(
            reason(check(&[f.grant.clone(), no_issuer], &roots, &[])),
            "credential 1 has no issuer"
        );
        let mut tampered = good.clone();
        tampered["credentialSubject"]["intent"]["resource"] = json!("https://cal.example/team/2");
        assert_eq!(
            reason(check(&[f.grant.clone(), tampered], &roots, &[])),
            "credential 1 failed verification"
        );
        // A did:web device that is not in the map cannot be resolved offline.
        let web_device = web_party(35, "device.example");
        let web_grant = sign(
            &f.root,
            intent(
                "read",
                "calendar",
                "https://cal.example/team",
                json!({"delegatee": web_device.did}),
            ),
            "urn:uuid:00000000-0000-4000-8000-000000000012",
        );
        let web_leaf = leaf_by(
            &f,
            &web_device,
            "read",
            "calendar",
            "https://cal.example/team",
            json!({}),
        );
        assert_eq!(
            reason(check(&[web_grant.clone(), web_leaf.clone()], &roots, &[])),
            "credential 1 failed verification"
        );
        let both = super::tests::roots(&[&f.root, &web_device]);
        assert!(check(&[web_grant, web_leaf], &both, &[]).ok);
        // The binding rule runs before the trust check.
        let sub = sign_sub_grant(
            &opts(
                &f.device,
                intent(
                    "read",
                    "calendar",
                    "https://cal.example/team",
                    json!({"delegatee": f.impostor.did}),
                ),
                "urn:uuid:00000000-0000-4000-8000-000000000013",
                (FROM, UNTIL),
                None,
            ),
            &grant_chain::grant_digest(&f.grant).unwrap(),
            &f.device.seed,
            &proof(&f.device),
        )
        .unwrap();
        assert_eq!(
            reason(check(&[sub], &BTreeMap::new(), &[])),
            "credential 0: delegation_parent_mismatch"
        );
    }

    #[test]
    fn shape_and_binding_come_before_any_key() {
        let f = fleet();
        let roots = roots(&[&f.root]);
        let none = BTreeMap::new();
        let good = leaf_by(
            &f,
            &f.device,
            "read",
            "calendar",
            "https://cal.example/team",
            json!({}),
        );
        // A credential that is not a JSON object, wherever it sits, and before
        // the trust check.
        for (position, value) in [
            (0, json!(f.grant.to_string())),
            (1, Value::Null),
            (1, json!(["x"])),
            (2, json!(7)),
        ] {
            let mut creds = vec![f.grant.clone(), good.clone(), good.clone()];
            creds[position] = value;
            for r in [&roots, &none] {
                assert_eq!(
                    reason(check(&creds, r, &[])),
                    format!("credential {position} is not a JSON object")
                );
            }
        }
        // That check runs over every credential before the binding rule.
        let named = json!({"issuer": f.device.did,
                           "credentialSubject": {"parentGrantDigest": "uEiA"}});
        assert_eq!(
            reason(check(&[named, json!("x")], &roots, &[])),
            "credential 1 is not a JSON object"
        );
        // An older nested sub-grant made under another root's grant: refused
        // from its fields, with no key looked up (the roots are empty).
        let other = sign(
            &f.impostor,
            intent(
                "read",
                "calendar",
                "https://cal.example/team",
                json!({"delegatee": f.device.did}),
            ),
            "urn:uuid:00000000-0000-4000-8000-000000000020",
        );
        let link = |grant: &Value| {
            json!({"issuer": grant["issuer"], "subject": f.device.did,
                   "parentCredential": grant})
        };
        let nested = json!({"issuer": f.device.did, "credentialSubject": {
            "intent": {"action": "read", "delegatee": f.impostor.did},
            "delegationChain": [link(&other)]}});
        assert_eq!(
            reason(check(
                &[f.grant.clone(), nested.clone(), good.clone()],
                &none,
                &[]
            )),
            "credential 1: delegation_parent_mismatch"
        );
        // An action that embeds a chain ending somewhere else.
        let elsewhere = json!({"issuer": f.device.did, "credentialSubject": {
            "intent": {"action": "read"}, "delegationChain": [link(&other)]}});
        assert_eq!(
            reason(check(&[f.grant.clone(), elsewhere], &none, &[])),
            "credential 1: delegation_parent_mismatch"
        );
        // Binding fields of the wrong shape.
        for subject in [
            json!({"delegationChain": null}),
            json!({"delegationChain": {}}),
            json!({"parentGrantDigest": null}),
            json!({"parentGrantDigest": grant_chain::grant_digest(&f.grant).unwrap(),
                   "delegationChain": [link(&f.grant)]}),
        ] {
            let sub = json!({"issuer": f.device.did, "credentialSubject": subject});
            assert_eq!(
                reason(check(&[f.grant.clone(), sub, good.clone()], &none, &[])),
                "credential 1: malformed_delegation"
            );
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_post_quantum_root_grant_needs_its_mldsa_key() {
        let f = fleet();
        let ml = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let body = crate::credentials::build_vouch_credential(&opts(
            &f.root,
            intent(
                "read",
                "calendar",
                "https://cal.example/team",
                json!({"delegatee": f.device.did}),
            ),
            "urn:uuid:00000000-0000-4000-8000-000000000014",
            (FROM, UNTIL),
            None,
        ))
        .unwrap();
        let dual = hybrid::sign_dual(
            &body,
            &f.root.seed,
            &ml,
            &format!("{}#key-1", f.root.did),
            &format!("{}#mldsa", f.root.did),
            FROM,
        )
        .unwrap();
        let good = leaf_by(
            &f,
            &f.device,
            "read",
            "calendar",
            "https://cal.example/team",
            json!({}),
        );
        assert_eq!(
            reason(check(
                &[dual.clone(), good.clone()],
                &roots(&[&f.root]),
                &[]
            )),
            "credential 0 needs an ML-DSA key"
        );
        // A trusted key that is not a usable Ed25519 key fails first, as in
        // the reference.
        let mut short = roots(&[&f.root]);
        for key in short.values_mut() {
            key.truncate(31);
        }
        assert_eq!(
            reason(check(&[dual, good], &short, &[])),
            "credential 0 failed verification"
        );
    }

    #[test]
    fn leaf_policy_and_status() {
        let f = fleet();
        let roots = roots(&[&f.root]);
        let good = leaf_by(
            &f,
            &f.device,
            "read",
            "calendar",
            "https://cal.example/team/1",
            json!({}),
        );
        let creds = [f.grant.clone(), good.clone()];
        let with = |action: Option<&str>, target: Option<&str>, resource: Option<&str>| {
            verify_delegated_chain(
                &creds,
                &FleetOptions {
                    trusted_root: &roots,
                    revoked: &[],
                    now_iso: NOW,
                    clock_skew_seconds: 30,
                    require_action: action,
                    require_target: target,
                    require_resource: resource,
                    check_status: true,
                    status_lists: None,
                    max_depth: None,
                    mldsa_keys: None,
                    require_post_quantum: false,
                },
            )
        };
        assert!(
            with(
                Some("read"),
                Some("calendar"),
                Some("https://cal.example/team/1")
            )
            .ok
        );
        for (r, want) in [
            (
                with(Some("write"), None, None),
                "leaf intent.action != 'write'",
            ),
            (
                with(None, Some("mail"), None),
                "leaf intent.target != 'mail'",
            ),
            (
                with(None, None, Some("https://cal.example/team")),
                "leaf intent.resource != 'https://cal.example/team'",
            ),
        ] {
            assert!(!r.ok);
            assert_eq!(r.leaf.as_ref(), Some(&good));
            assert_eq!(r.root_did, None);
            assert_eq!(r.reason.as_deref(), Some(want));
        }
        // A grant that carries a status entry: refused with no status lists
        // (offline), accepted when the status check is turned off.
        let status = json!({"id": "https://status.example/1#5", "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation", "statusListIndex": "5",
            "statusListCredential": "https://status.example/1"});
        let mut o = opts(
            &f.root,
            intent(
                "read",
                "calendar",
                "https://cal.example/team",
                json!({"delegatee": f.device.did}),
            ),
            "urn:uuid:00000000-0000-4000-8000-000000000015",
            (FROM, UNTIL),
            None,
        );
        o.credential_status = Some(status);
        let with_status = sign_vouch_credential(&o, &f.root.seed, &proof(&f.root)).unwrap();
        let creds = [with_status, good];
        let base = FleetOptions {
            trusted_root: &roots,
            revoked: &[],
            now_iso: NOW,
            clock_skew_seconds: 30,
            require_action: None,
            require_target: None,
            require_resource: None,
            check_status: true,
            status_lists: None,
            max_depth: None,
            mldsa_keys: None,
            require_post_quantum: false,
        };
        assert_eq!(
            verify_delegated_chain(&creds, &base).reason.as_deref(),
            Some("credential 0 failed verification")
        );
        let empty = Map::new();
        let listed = FleetOptions {
            status_lists: Some(&empty),
            ..base
        };
        assert_eq!(
            verify_delegated_chain(&creds, &listed).reason.as_deref(),
            Some("credential 0 failed verification")
        );
        let unchecked = FleetOptions {
            check_status: false,
            ..base
        };
        assert!(verify_delegated_chain(&creds, &unchecked).ok);
    }

    #[test]
    fn embedded_chains_start_at_the_fleet_roots() {
        // A leaf that carries the chain above it (signed under the grant)
        // verifies with the fleet's root as its trusted start and the map's
        // key for the did:web root grant.
        let f = fleet();
        let leaf_intent = intent("read", "calendar", "https://cal.example/team", json!({}));
        let links =
            grant_chain::check_grant_chain(core::slice::from_ref(&f.grant), &leaf_intent).unwrap();
        let leaf = sign_vouch_credential(
            &opts(
                &f.device,
                leaf_intent,
                "urn:uuid:00000000-0000-4000-8000-000000000016",
                (FROM, UNTIL),
                Some(links),
            ),
            &f.device.seed,
            &proof(&f.device),
        )
        .unwrap();
        assert!(check(&[f.grant.clone(), leaf.clone()], &roots(&[&f.root]), &[]).ok);
        // A different fleet root is not this chain's start.
        let other = web_party(36, "other.example");
        let mut two = roots(&[&f.root]);
        two.insert(other.did.clone(), public(&other));
        assert!(check(&[f.grant.clone(), leaf.clone()], &two, &[]).ok);
        let mut wrong_key = roots(&[&f.root]);
        wrong_key.insert(f.root.did.clone(), public(&other));
        assert_eq!(
            reason(check(&[f.grant.clone(), leaf], &wrong_key, &[])),
            "credential 0 failed verification"
        );
    }

    #[test]
    fn revocation_candidates_cover_every_identifier_asked_about() {
        let f = fleet();
        let good = leaf_by(
            &f,
            &f.device,
            "read",
            "calendar",
            "https://cal.example/team",
            json!({}),
        );
        assert_eq!(
            revocation_candidates(&[f.grant.clone(), good]),
            vec![
                "did:web:root.example".to_string(),
                "urn:uuid:00000000-0000-4000-8000-000000000001".to_string(),
                f.device.did.clone(),
                "urn:uuid:00000000-0000-4000-8000-000000000002".to_string(),
            ]
        );
        assert!(
            revocation_candidates(&[json!("x"), json!({"issuer": ["did:web:a"]})])
                .contains(&"did:web:a".to_string())
        );
    }
}
