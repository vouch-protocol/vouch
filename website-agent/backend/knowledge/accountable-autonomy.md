# Accountable Autonomy Reference

Identity and delegation prove who acted and under what authority. They do not,
on their own, bound what an already-authorized agent may do, slow down an
irreversible action, prove why the agent acted, or make the record public. The
accountable-autonomy runtime adds five Python SDK modules that do, each an
ordinary `eddsa-jcs-2022` Verifiable Credential so it verifies across the
language SDKs.

## Reasoned Action Proofs (`vouch.reasoning`)

The agent states *why* before it acts, ties each reason to a real artifact by its
hash, and escrows the justification before executing. An auditor can then prove
the reasoning was neither fabricated (each anchor must resolve and hash-match) nor
rewritten after the fact (the justification must recompute to the committed
digest), and that it was committed before execution.

```python
from vouch import Signer, generate_identity
from vouch.reasoning import (
    build_justification, evidence_anchor, sign_reasoned_action,
    verify_reasoned_action, verify_justification, LocalEscrow, justification_digest,
)

k = generate_identity("agent.example.com"); agent = Signer(private_key=k.private_key_jwk, did=k.did)
intent = {"action": "delete", "target": "/tmp/cache", "resource": "/tmp/cache/*"}
just = build_justification(intent, [evidence_anchor("user asked", ref="msg:1", evidence={"text": "clean /tmp"})])
cred = sign_reasoned_action(agent, intent=intent, justification=just)
ok, subject = verify_reasoned_action(cred, k.public_key_jwk)
good, reason = verify_justification(just, subject, resolver={"msg:1": {"text": "clean /tmp"}}.get)
```

Structured reasons: `justification_digest_mismatch`, `evidence_unresolved`,
`evidence_hash_mismatch`, `escrow_after_execution`.

## Proof of Deliberation (`vouch.deliberation`)

A reversible action runs instantly. An irreversible one (wire funds, delete
without backup, publish, actuate) must commit and broadcast a signed intent with
a challenge window and a set of authorized objectors, wait out the window, and
survive any veto before a verifier accepts the execute credential. The agent
cannot shorten the window (the verifier checks the elapse) and cannot clear its
own veto (the veto authority is a separate DID).

```python
from vouch.deliberation import (
    commit_intent, execute, veto_intent, check_execution, CLASS_IRREVERSIBLE_FINANCIAL,
)

intent = commit_intent(agent, intent={"action": "transfer_funds", "target": "acct:v1", "resource": "usd:5000"},
                       reversibility_class=CLASS_IRREVERSIBLE_FINANCIAL, min_seconds=900,
                       veto_authorities=["did:web:controller"])
ex = execute(agent, intent_credential=intent)  # only accepted once the window has elapsed
reason = check_execution(ex, intent, k.public_key_jwk)   # None, or challenge_window_not_elapsed / vetoed
```

Structured reasons: `challenge_window_not_elapsed`, `vetoed`, `intent_mismatch`,
`unauthorized_executor`.

## Executable Caveats (`vouch.caveats`)

Delegation narrows static fields (action, target, resource, time, rate). Caveats
add live conditions ("only for shipped orders", "under the lifetime spend",
"business hours") attached to a delegation link. Caveats accumulate down the
chain, no descendant can drop an ancestor's caveat (the verifier requires the
chain to root at the grantor), and every verifier must evaluate every accumulated
caveat. A standard caveat library evaluates identically across languages; a
custom module-hash caveat is the escape hatch.

```python
from vouch.caveats import build_capability, verify_capability, flag_true, value_ceiling

link1 = build_capability(ceo, to=mgr.get_did(), attenuation={"action": "refund"},
                         caveats=[flag_true("shipped-only", field="shipped")])
link2 = build_capability(mgr, to=agent.get_did(), attenuation={"action": "refund", "resource": "usd:<=200"},
                         caveats=[value_ceiling("under-200", field="amount", limit=200)], parent=link1)
context = {"action": "refund", "resource": "usd:<=200", "shipped": True, "amount": 120}
reason = verify_capability([link1, link2], keys.get, context, root_issuer=ceo.get_did())
# None (allowed); with "action": "charge" -> "outside_capability:action"
```

Each link carries a validity window (`valid_seconds`, one hour by default), and a
child link is kept inside its parent's window. `verify_capability` checks that each link
was issued by the delegatee its parent names, that its attenuation stays within what its
ancestors granted (a dimension a link leaves out is inherited, and one written as `null`
is refused), and that it is current. It accepts a `revoked=` oracle (a set of ids or a
callable) for link ids and DIDs.

It also checks the action itself. The context must name every `action`, `target`
and `resource` the chain constrains (`context_missing:<dimension>` otherwise), and
each one must sit inside the chain's effective attenuation. The chain needs a
trusted starting point, `root_issuer=` or `trusted_roots=`, and its first link
must be issued by it. A descendant's caveat is kept even when it reuses an ancestor's id or
has no id, so every accumulated caveat is evaluated. A malformed link or caveat is
refused with a reason, never an exception.

Structured reasons: `caveat_denied:<id>`, `outside_capability:<dimension>`,
`context_missing:<dimension>`, `caveat_malformed`, `capability_malformed`, `unrooted_capability`, `broken_chain`,
`verifier_budget_exceeded` (only when the caller sets `max_caveats`).

## Inference Provenance (`vouch.provenance`)

Binds an output to a fingerprint of the model weights and a Merkle root over the
context it was grounded in, plus the sampler settings. An auditor can re-fetch
the sources to reproduce the context root (catching a fabricated or substituted
context) and re-run the model on the same seed to byte-compare the output.

```python
from vouch.provenance import sign_inference_provenance, verify_context, check_replay, weights_hash

cred = sign_inference_provenance(agent, output={"action": "approve_refund"},
                                 model_weights_hash=weights_hash(b"...weights..."),
                                 context_chunks=[{"source": "policy://refunds", "text": "..."}],
                                 sampler={"seed": 42, "temperature": 0.0})
ok, subject = verify_inference_provenance(cred, k.public_key_jwk)
good, reason = verify_context([{"source": "policy://refunds", "text": "..."}], subject)  # context_root_mismatch on tamper
```

Structured reasons: `context_root_mismatch`, `output_mismatch`, `weights_mismatch`.

## Action Transparency (`vouch.transparency`)

Consequential actions are submitted to an append-only RFC 6962 Merkle log that
signs its size and root as a Signed Tree Head. A verifier can demand an inclusion
proof that an action is in the log; a monitor can demand a consistency proof that
an older tree head is a strict prefix of a newer one, so the log cannot silently
omit an action or rewrite history, and comparing tree heads across observers
catches a split view.

```python
from vouch.transparency import TransparencyLog, sign_tree_head, check_inclusion, check_consistency

log = TransparencyLog()
i = log.append({"agent": "did:web:a", "action": "transfer_funds", "amount": "usd:5000"})
sth = sign_tree_head(log_operator, log)
reason = check_inclusion({"agent": "did:web:a", "action": "transfer_funds", "amount": "usd:5000"},
                         i, sth, log.inclusion_proof(i), log_public_key=log_keys.public_key_jwk)
```

Structured reasons: `inclusion_failed`, `consistency_failed`, `tree_shrank`,
`invalid_signed_tree_head`.

## How they compose

None of these verify an agent's mind. Together they make harm irrational and
unhidable even for a misaligned agent: it must state a reason on the record
(reasoning), wait out a window a human can veto (deliberation), stay inside an
authority that cannot be broadened (caveats), against a decision that is
reproducible (provenance), in front of a public append-only log (transparency).

## Event-Triggered Intent Recheck (`vouch.reasoning` / `vouch.intent_recheck`)

A heartbeat proves an agent is still running. It does not prove the agent still
means to do what it is about to do. A session renews on a fixed interval, so
there is a window between two heartbeats where nothing is re-checked, and someone
who knows the interval could line up a sensitive action to land in that gap,
riding on an intent that was locked in earlier. Event-triggered intent recheck
(the secondary seal) closes this: when a sensitive action is about to run, the
agent locks its current intent again at that moment and signs it, rather than
leaning on the last heartbeat's assurance.

The agent's own `sealedAt` is only its word, so at the high and critical tiers
(3 and 4 on the 0 to 4 scale) the seal must be witnessed: an escrow receipt,
signed by an escrow the verifier trusts, that names the agent and the committed
digest. The seal time is the receipt's verified `depositedAt`. A verifier
checks, in order:

1. There is an escrow receipt (`intent_seal_missing:tier=<n>` if not), it
   verifies with the escrow's key (`escrow_receipt_invalid`), and it names the
   credential's issuer (`escrow_agent_mismatch`).
2. `sealedAt` is no later than `depositedAt`, and `depositedAt` is no later
   than the action's `validFrom`.
3. `depositedAt` is not later than the verifier's own time plus the skew
   (`intent_seal_future`), and `validFrom` is within the verifier's time plus
   or minus the skew (`intent_execution_not_current`).
4. `depositedAt` comes after the most recent heartbeat and is recent enough for
   the tier, or the seal is refused with `intent_seal_stale` (or
   `intent_seal_expired`).

```python
from vouch.intent_recheck import reseal_intent, verify_intent_freshness, TIER_HIGH
from vouch.reasoning import LocalEscrow

escrow = LocalEscrow(escrow_signer)   # the witness the verifier trusts
cred = reseal_intent(agent_signer, intent=intent, anchors=[anchor],
                     commitment_level=TIER_HIGH, escrow=escrow)

reason = verify_intent_freshness(cred, TIER_HIGH, last_pulse,
                                 escrow_public_key=escrow_public_key)
# None when fresh, else a stable reason such as "intent_seal_missing:tier=3"
```

`now=` and `clock_skew_seconds=` (0 to 120) set the verifier's clock. This
checks the escrow receipt; `vouch.reasoning.check_reasoned_action` checks the
agent's own proof. Routine, low-consequence actions are unaffected. The
recheck reuses `eddsa-jcs-2022` signing and composes with the Reasoned Action
Proofs and the Heartbeat Protocol, adding no new cryptography. It is the
adversarial mirror of authority freshness: authority freshness asks whether the
grant is still current, the secondary seal asks whether the intent is still
current.

It ships in the Python SDK, the Go sidecar (`VerifyIntentFreshness`, which
takes the escrow key, the verifier's time and the skew), and the core (Rust and
WASM), with shared cross-language interop vectors. The MCP server's
`check_intent_freshness` tool runs the same check.
