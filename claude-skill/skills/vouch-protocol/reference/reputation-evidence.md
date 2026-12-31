# Evidence-Backed Reputation Reference

Reputation in Vouch Protocol is a score you can check yourself. It's built from
signed receipts about what an agent actually did, and it's tied to the agent's
DID (its public identity).

You'd use it when you need to decide whether to work with an agent you don't
know yet, and you don't want to take a server's word for its score.

Here's how it works. Each receipt is signed and tied to one interaction. A
public function, which always gives the same answer for the same input, turns
the receipts into a score. So a consumer trusts the signatures and the math,
never a number some server has stored. Given the same receipts and the same
function version, everyone computes the same score.

It ships in the Python SDK as the package `vouch.profiles.reputation`, with
these modules: `receipts`, `aggregate`, `ledger`, `policy`, `portability` and
`disputes`.

This is separate from the older `vouch.profiles.reputation.engine`, which keeps
a score an operator can change at will. Lead with the evidence-backed path.

## The signals (objective-first)

Each input is a signed Verifiable Credential (a signed statement) about an
agent DID. Each one is tied to an `interactionId`, so it points at one real
interaction.

There are four kinds:

- `StateReceipt`: the relying party (the service the agent acted on) signs the
  result of an action, such as success or failure, or whether the SLA was met.
  The agent can't withhold it. Objective.
- `OutcomeAttestationCredential`: a settled verdict from commit-before-outcome
  (from `vouch.accountability.outcomes`). Objective.
- `PenaltyReceipt`: a vitals service or authority records a violation. Negative.
- `ReviewCredential`: a human rater's rating across several dimensions, bound to
  proof that the interaction happened. Subjective, so it gets low weight.

Each receipt is turned into signals on four dimensions (`reliability`,
`performance`, `compliance`, `satisfaction`). Each signal is a number in
[-1, 1].

## The aggregation function

This is the math that turns signals into a score. It's deterministic (same
input, same output) and versioned.

1. Each signal counts toward its dimension with this weight:
   `type_weight(source) * decay(age) * issuer_weight(issuer)`. So the kind of
   receipt, its age and who issued it all matter.
2. A dimension score is the baseline plus the weighted-mean signal value,
   scaled across the span and clamped to [0, 100].
3. The composite score is the mean of the dimensions, weighted by how much
   evidence (support) each one has.

```python
from vouch.profiles.reputation.aggregate import aggregate_receipts

score = aggregate_receipts(receipts, agent="did:web:agent.example.com")
print(score.composite, score.dimensions)
```

Each signed receipt counts once. A receipt is ignored if its issuer and `id`
were already counted, or if its content (the receipt without its proof) was
already counted. So sending a receipt twice changes nothing.

## The ledger and a signed snapshot

The ledger stores receipts and can hand out a signed snapshot of the score.

```python
from vouch.profiles.reputation.ledger import ReputationLedger, verify_reputation_credential

# identities: DID -> what holds both keys of each issuer: its signer, its
# identity or its DID document
ledger = ReputationLedger(resolver=identities.get)
ledger.append(state_receipt)   # verifies both signatures; False for a receipt it already holds
snapshot = ledger.snapshot(registry_signer, agent_did)   # a signed ReputationCredential
```

The ledger keeps receipts in a Merkle log (an append-only log where you can
prove a given entry is in it). So a consumer can be handed the receipts plus
inclusion proofs and recompute the score, instead of trusting the snapshot's
number.

## Policy gate, portability, disputes

Three things you can do with a score:

- **Policy gate:** decide whether a score is good enough for the stakes.
- **Portability:** prove a score passes a threshold without showing the score.
- **Disputes:** challenge a receipt, and drop it if the dispute is upheld.

```python
from vouch.profiles.reputation.policy import evaluate_reputation, policy_for_stakes
decision = evaluate_reputation(
    snapshot, policy_for_stakes("high"), subject=agent_did, public_key=registry_signer
)
# subject is required: a snapshot about any other DID is refused

from vouch.profiles.reputation.portability import build_reputation_proof
proof = build_reputation_proof(registry_signer, agent_did, score,
    predicates=[{"path": "composite", "op": ">=", "value": 75}], audience=verifier_did)
# proves the threshold without revealing the score

from vouch.profiles.reputation.disputes import build_dispute, build_dispute_resolution
ledger.apply_resolution(resolution, arbiter_signer)   # an upheld dispute drops the receipt it names
```

An upheld dispute that names a receipt's digest is remembered. So the receipt
stays out even if it reaches the ledger after the resolution.
`apply_resolution` returns True only when it matched a receipt the ledger
already held.

A dispute also names what the receipt says: its issuer, its agent, its type
and the interaction it rates. So a copy the issuer signs again under a new id
or date stays out too, even in a ledger that never held the first one.
Another issuer's receipt about the same interaction still counts.

## When a proof or a snapshot counts

A signed threshold proof or snapshot counts only between its dates, `validFrom`
and `validUntil`. Too early or too late, `verify_reputation_proof` and
`verify_reputation_credential` refuse it and return `(False, None)`. One with no
`validUntil` has no end, so give `valid_seconds` when you build one.

Both checks take two new options:

- `at=` checks the dates at another moment (an aware datetime), such as the day
  you got a snapshot you kept as a record. The default is now.
- `clock_skew_seconds=` says how far the issuer's clock may differ from yours, a
  whole number from 0 to 120. The default is 30, as elsewhere in the SDK.

`evaluate_reputation` gives a snapshot the same 30 seconds, so the two checks
agree.

`registry_signer` stands for both keys of the registry. To check from outside,
give its two public keys: `registry_pub, mldsa_public_key=registry_mldsa`.

```python
from vouch.profiles.reputation.ledger import verify_reputation_credential
from vouch.profiles.reputation.portability import verify_reputation_proof

ok, assertions = verify_reputation_proof(proof, registry_signer, audience=verifier_did)
ok, subject = verify_reputation_credential(snapshot, registry_signer)
ok, subject = verify_reputation_credential(snapshot, registry_signer, at=received_at)
```

## Where it sits

Reviews and ratings are subjective, belong at the application level, and are
easy to game. The objective receipts (relying-party state, settled outcomes)
carry the score.

Demo: `python examples/reputation_demo.py`.

The hosted registry and a public `GET /v1/reputation/{did}` API are a separate
commercial layer. The formats, the aggregation function and a self-hostable
ledger are open.
