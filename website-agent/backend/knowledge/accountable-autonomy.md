# Accountable Autonomy Reference

Identity and delegation prove who acted and under what authority. On their own,
they don't:

- limit what an agent that's already authorized may do
- slow down an action that can't be undone
- prove why the agent acted
- make the record public

The accountable-autonomy runtime adds five Python SDK modules that do. Each one
produces a Verifiable Credential that verifies across the language SDKs.
Reasoned actions and escrow receipts carry two signatures by default, Ed25519
and ML-DSA-44 (two separate proofs), and a check refuses one with Ed25519
alone. Pass the signer's ML-DSA key to the check (`mldsa_public_key=`, and
`escrow_mldsa_public_key=` for the escrow). To accept an Ed25519-only record,
pass `require_post_quantum=False`; a known ML-DSA key still needs its proof.
To sign with Ed25519 alone, pass `post_quantum=False`.

## Reasoned Action Proofs (`vouch.profiles.reasoning`)

Use this when you want an agent to say why before it acts, in a way an auditor
can check later.

1. The agent states its reason.
2. It ties each reason to a real artifact (a message, a file, a record) by its
   hash.
3. It escrows the justification (hands a copy to a third party) before it acts.

An auditor can then prove four things:

- the reasoning wasn't made up: each anchor must resolve and its hash must match
- it wasn't rewritten later: the justification must recompute to the committed
  digest
- it is for this action: the justification must name the same intent as the
  credential (checked when signing too)
- it was committed before the action ran

```python
from vouch import Signer, generate_identity
from vouch.profiles.reasoning import (
    build_justification, evidence_anchor, sign_reasoned_action,
    verify_reasoned_action, verify_justification, LocalEscrow, justification_digest,
)

k = generate_identity("agent.example.com"); agent = Signer.from_keypair(k)
intent = {"action": "delete", "target": "/tmp/cache", "resource": "/tmp/cache/*"}
just = build_justification(intent, [evidence_anchor("user asked", ref="msg:1", evidence={"text": "clean /tmp"})])
cred = sign_reasoned_action(agent, intent=intent, justification=just)  # Ed25519 and ML-DSA
ok, subject = verify_reasoned_action(cred, k.public_key_jwk, mldsa_public_key=agent.public_key_mldsa_multikey())
good, reason = verify_justification(just, subject, resolver={"msg:1": {"text": "clean /tmp"}}.get)
```

Structured reasons: `justification_digest_mismatch`,
`justification_intent_mismatch`, `evidence_unresolved`, `evidence_hash_mismatch`,
`escrow_after_execution`.

## Proof of Deliberation (`vouch.profiles.reasoning.deliberation`)

Use this to make an agent pause before an action it can't take back.

A reversible action runs at once. An irreversible one (wire funds, delete
without backup, publish, actuate) has to go through these steps before a
verifier accepts the execute credential:

1. Commit and broadcast a signed intent, with a challenge window and a set of
   people or services allowed to object.
2. Wait out the window.
3. Survive any veto.

The verifier decides, on its own clock. It refuses a closing time that is later
than that clock, a risky action with no wait, an announcement whose signature
does not verify, and an execution that names another announcement. A veto is
signed by the person who may object, with their own key, so the agent cannot
make one up. A veto counts for the exact action it was signed for (every member
the same). It counts from anybody you gave a key for in `veto_public_keys`, even
when the agent announces that exact action again without that person.

The class is the agent's word. Pass your own rule for that kind of action as
`min_class`, and a safer-looking class is refused (`class_below_minimum`).

A witness says when the wait began. The wait starts at the witness, or at the
opening time the agent wrote when that is later. Give one of these:

- `seen_at`: when you first saw the announcement, from your own records. Keep it
  under `announcement_digest(intent)`.
- `escrow_receipt` and `escrow_public_key`: an escrow's receipt for that digest.
- `log_receipt` and `log_public_key`: a transparency log's receipt for the
  announcement.

A witness is needed by default. An action that is risky, or that sets a wait,
and comes with none of them is refused (`window_not_witnessed`). Pass
`require_witness=False` to count the wait from the opening time the agent wrote
instead. The escrow or log must be run by somebody other than the agent. An
escrow receipt fixes only the time the announcement existed: the escrow takes a
digest, so send the announcement itself to the people who may object.

With a witness, the wait must be over on your own clock, and the closing time
the agent wrote must be a full wait after the start too. A witness always comes
a little after the announcement, so an agent that closes exactly one wait after
its own opening time is refused: it executes again a little later. No clock
skew shortens the wait.

Pass `other_intents` with the announcements you kept, and the exact same action
announced again with less care is refused. A kept announcement whose wait or
people cannot be read counts as taking more care. `verify_execution` gives no
reason: call `check_execution` to see it.

```python
from vouch.profiles.reasoning.deliberation import (
    commit_intent, execute, veto_intent, check_execution, CLASS_IRREVERSIBLE_FINANCIAL,
)

intent = commit_intent(agent, intent={"action": "transfer_funds", "target": "acct:v1", "resource": "usd:5000"},
                       reversibility_class=CLASS_IRREVERSIBLE_FINANCIAL, min_seconds=900,
                       veto_authorities=["did:web:controller"])
ex = execute(agent, intent_credential=intent)  # only accepted once the window has elapsed
reason = check_execution(ex, intent, agent,
                         seen_at=first_seen,        # your own record of the announcement
                         vetoes=vetoes, veto_public_keys={"did:web:controller": controller},  # its signer, identity or DID document
                         min_class=CLASS_IRREVERSIBLE_FINANCIAL)  # your rule for transfers
# None, or challenge_window_not_elapsed / vetoed
```

If you pass an `escrow_receipt` to `check_execution`, pass the escrow's
ML-DSA key too, as `escrow_mldsa_public_key=` (TypeScript
`escrowMldsaPublicKey`). The receipt needs both signatures. A receipt with the
Ed25519 signature alone is taken only with `require_post_quantum=False`
(TypeScript `requirePostQuantum: false`) and no escrow ML-DSA key.

Structured reasons: `challenge_window_not_elapsed`, `closed_in_future`,
`window_missing`, `window_not_witnessed`, `class_below_minimum`, `vetoed`,
`veto_not_checked:issuer=<did>` (a veto names that person and the key you gave
does not verify it: you gave none, it names another key, or it was changed,
its type or decision too.
Fetch their current key. If it still does not verify, leave it out of
`vetoes`. A veto with a proof set counts when its Ed25519 proof verifies), `intent_not_checked`, `intent_mismatch`, `intent_weakened`,
`other_intent_not_checked` (the agent's key you gave does not verify a kept
announcement, for example one made before the agent changed its key), `unauthorized_executor`.

## Executable Caveats (`vouch.profiles.reasoning.caveats`)

Use this when a grant needs live conditions, beyond fixed limits.

Delegation narrows fixed fields: action, target, resource, time, rate. Caveats add
conditions checked at the moment of the action, such as "only for shipped
orders", "under the lifetime spend" or "business hours". They're attached to a
delegation link.

- Caveats add up down the chain.
- No later link can drop an earlier link's caveat. The verifier requires the
  chain to start at the grantor.
- Every verifier must check every caveat collected along the chain.

A standard caveat library gives the same answer in every language. A custom
module-hash caveat is the escape hatch for anything else.

```python
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.reasoning.caveats import build_capability, verify_capability, flag_true, value_ceiling

ceo, mgr, worker = (Signer.from_keypair(generate_did_key_identity()) for _ in range(3))
keys = {s.get_did(): s for s in (ceo, mgr, worker)}   # each signer holds both of its keys

link1 = build_capability(ceo, to=mgr.get_did(), attenuation={"action": "refund"},
                         caveats=[flag_true("shipped-only", field="shipped")])
link2 = build_capability(mgr, to=worker.get_did(), attenuation={"action": "refund", "resource": "usd:<=200"},
                         caveats=[value_ceiling("under-200", field="amount", limit=200)], parent=link1)
context = {"action": "refund", "resource": "usd:<=200", "shipped": True, "amount": 120}
reason = verify_capability([link1, link2], keys.get, context, root_issuer=ceo.get_did())
# None (allowed); with "action": "charge" -> "outside_capability:action"
```

Each link carries a validity window (`valid_seconds`, one hour by default). A
child link is kept inside its parent's window.

`verify_capability` checks that each link:

- was issued by the delegatee its parent names
- stays within what earlier links granted (its attenuation). A dimension a link
  leaves out is inherited. One written as `null` is refused.
- is current

It accepts a `revoked=` oracle (a set of ids or a callable) for link ids and
DIDs.

It also checks the action itself:

- The context must name every `action`, `target` and `resource` the chain limits
  (`context_missing:<dimension>` otherwise).
- Each one must sit inside the chain's effective attenuation.
- The chain needs a trusted starting point, `root_issuer=` or `trusted_root=`,
  and its first link must be issued by it.
- A later link's caveat is kept even when it reuses an earlier caveat's id or has
  no id, so every collected caveat is checked.
- A malformed link or caveat is refused with a reason, never an exception.

Structured reasons: `caveat_denied:<id>`, `outside_capability:<dimension>`,
`context_missing:<dimension>`, `caveat_malformed`, `capability_malformed`, `unrooted_capability`, `broken_chain`,
`verifier_budget_exceeded` (only when the caller sets `max_caveats`).

## Inference Provenance (`vouch.profiles.media.provenance`)

Use this to record exactly how a model produced an output, so an auditor can
reproduce it.

It ties an output to three things:

- a fingerprint of the model weights
- a Merkle root (one hash that stands for a whole list) over the context the
  answer was based on
- the sampler settings

An auditor can then:

- re-fetch the sources and rebuild the context root. This catches made-up or
  swapped context.
- re-run the model on the same seed and compare the output byte for byte.

```python
from vouch.profiles.media.provenance import (
    sign_inference_provenance, verify_inference_provenance, verify_context, check_replay, weights_hash,
)

cred = sign_inference_provenance(agent, output={"action": "approve_refund"},
                                 model_weights_hash=weights_hash(b"...weights..."),
                                 context_chunks=[{"source": "policy://refunds", "text": "..."}],
                                 sampler={"seed": 42, "temperature": 0.0})
ok, subject = verify_inference_provenance(cred, agent)
good, reason = verify_context([{"source": "policy://refunds", "text": "..."}], subject)  # context_root_mismatch on tamper
```

Structured reasons: `context_root_mismatch`, `output_mismatch`, `weights_mismatch`.

## Action Transparency (`vouch.accountability.transparency`)

Use this to put important actions on a public record that can't be quietly
edited.

Actions go into an append-only RFC 6962 Merkle log. The log signs its size and
root as a Signed Tree Head (a signed snapshot of the whole log).

- A verifier can ask for an inclusion proof: proof that an action is in the log.
- A monitor can ask for a consistency proof: proof that an older tree head is a
  strict prefix of a newer one.

So the log can't silently leave out an action or rewrite history. And comparing
tree heads across observers catches a log that shows different people different
versions.

```python
from vouch.accountability.transparency import TransparencyLog, sign_tree_head, check_inclusion, check_consistency

log_operator = Signer.from_keypair(generate_did_key_identity())
log = TransparencyLog()
i = log.append({"agent": "did:web:a", "action": "transfer_funds", "amount": "usd:5000"})
sth = sign_tree_head(log_operator, log, log_id="https://log.example.com/actions")   # each log has its own name
reason = check_inclusion({"agent": "did:web:a", "action": "transfer_funds", "amount": "usd:5000"},
                         i, sth, log.inclusion_proof(i), log_public_key=log_operator)
```

Structured reasons: `inclusion_failed`, `consistency_failed`, `tree_shrank`,
`invalid_signed_tree_head`, `sth_mismatch`, `log_public_key_required`,
`post_quantum_required` (the head has one signature), `mldsa_key_missing` (give
the log's ML-DSA key too).

Always pass `log_public_key`, the log's key as you know it. It is what says that
this log signed the tree head. For a `did:key` log, the key in its DID is used
when you pass none. For any other log, such as a `did:web`, a check with no key
is never a yes: it answers `log_public_key_required` once everything else
holds. `check_consistency` answers `sth_mismatch` when the two heads
name another issuer or another `logId`. Write a whole number past 64 bits in a
log entry as text.

## How they compose

None of these read an agent's mind. Together they make what an agent did hard
to hide, even for an agent that's gone wrong. It must:

1. state a reason on the record (reasoning)
2. wait out a window a human can veto (deliberation)
3. stay inside an authority that can't be widened (caveats)
4. against a decision that can be reproduced (provenance)
5. in front of a public append-only log (transparency)

## Event-Triggered Intent Recheck (`vouch.profiles.reasoning` / `vouch.heartbeat.intent`)

Use this for sensitive actions, so the agent confirms its intent at the moment it
acts.

**The problem.** A heartbeat proves an agent is still running. It doesn't prove
the agent still means to do what it's about to do. A session renews on a fixed
interval, so there's a gap between two heartbeats where nothing is re-checked.
Someone who knows the interval could time a sensitive action to land in that gap,
riding on an intent that was locked in earlier.

**The fix.** Event-triggered intent recheck (the secondary seal) closes the gap.
When a sensitive action is about to run, the agent locks its current intent again
at that moment and signs it. It doesn't lean on the last heartbeat.

**Why a witness is needed.** The agent's own `sealedAt` is only its word. So at
the high and critical tiers (3 and 4 on the 0 to 4 scale), the seal must be
witnessed. The witness is an escrow receipt, signed by an escrow the verifier
trusts, that names the agent and the committed digest. The seal time is the
receipt's verified `depositedAt`.

A verifier checks, in order:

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
from datetime import datetime, timedelta, timezone
from vouch import Signer
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.reasoning import reseal_intent, LocalEscrow, evidence_anchor
from vouch.heartbeat.intent import verify_intent_freshness, TIER_HIGH

agent = Signer.from_keypair(generate_did_key_identity())
escrow_signer = Signer.from_keypair(generate_did_key_identity())   # the witness the verifier trusts
escrow = LocalEscrow(escrow_signer)

intent = {"action": "transfer_funds", "target": "account:9911", "resource": "/v1/xfer"}
anchor = evidence_anchor("user asked", ref="msg:1",
                         evidence={"text": "move $500 to savings"}, anchor_type="user_message")

last_pulse = (datetime.now(timezone.utc) - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")  # the last heartbeat time, as a string ending in Z

cred = reseal_intent(agent, intent=intent, anchors=[anchor],
                     commitment_level=TIER_HIGH, escrow=escrow)

reason = verify_intent_freshness(cred, TIER_HIGH, last_pulse,
                                 escrow_public_key=escrow_signer.get_public_key_multikey())
# reason is None when fresh, else a stable reason such as "intent_seal_missing:tier=3"
```

`now=` and `clock_skew_seconds=` (0 to 120) set the verifier's clock.

This checks the escrow receipt. `vouch.profiles.reasoning.check_reasoned_action`
checks the agent's own proof.

A guard makes the same check on a tier where the policy file sets
`freshness.tiers.<tier>.intentSealMaxAge`. No tier asks for a seal unless the
policy sets one. Give the guard the escrow's public key (`escrow_key` in Python,
`escrowKey` in TypeScript, `WithGuardEscrowKey` in Go), and optionally the time of
the last heartbeat. A call without a fresh, witnessed seal is refused with
`intent not fresh`.

Routine, low-consequence actions aren't affected. The recheck reuses
`eddsa-jcs-2022` signing and works with the Reasoned Action Proofs and the
Heartbeat Protocol. It adds no new cryptography.

It's the mirror image of authority freshness. Authority freshness asks whether
the grant is still current. The secondary seal asks whether the intent is still
current.

It ships in:

- the Python SDK
- the Go sidecar (`VerifyIntentFreshness`, which takes the escrow key, the
  verifier's time and the skew)
- the core (Rust and WASM), with shared cross-language interop vectors

The MCP server's `check_intent_freshness` tool runs the same check.

## Ask for a fresh sealed intent on sensitive calls

`freshness.tiers.<tier>.intentSealMaxAge` in the policy says how recent the sealed intent of a call must be. A guard then refuses a call with `intent not fresh` unless its credential carries a recent receipt from your escrow, signed with the key you gave the guard: `escrow_key` in Python, `escrowKey` in TypeScript, `WithGuardEscrowKey` in Go. The receipt must also be newer than the last heartbeat when the guard is told of one (`last_pulse`, `lastPulse`). A guard with no escrow key refuses every call on such a tier. No tier asks for a seal unless the policy sets one.
