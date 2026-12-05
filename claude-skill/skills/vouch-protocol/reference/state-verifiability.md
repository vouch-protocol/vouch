# State Verifiability Reference

The State Verifiability layer answers: "Is this agent still behaving
correctly RIGHT NOW, after we let it through the door?" Built on top of
the credential layer; uses the SessionVoucher credential format.

These composable modules ship in the Python SDK:

- `vouch.heartbeat.trust` - decay computation and trust thresholds
- `vouch.status.authority` - authority state as an input to freshness
- `vouch.heartbeat.behavioral` - per-interval signal collection
- `vouch.heartbeat.canary` - commit/reveal chain (silent-failure detection)
- `vouch.crypto.merkle` - Merkle tree primitives
- `vouch.heartbeat.session`, `.scheduler`, `.validator` - the renewal protocol: `HeartbeatSession`, `HeartbeatScheduler`, `HeartbeatValidator`
- `vouch.heartbeat.voucher` - checking a SessionVoucher, from one validator or a quorum
- `vouch.heartbeat.quorum` - M-of-N validator federation
- `vouch.heartbeat.lineage` - session lineage and proofs of a copied key

`HeartbeatSession`, `HeartbeatScheduler`, `HeartbeatValidator`, `verify_session_voucher` and `evaluate_trust` are also importable from `vouch` itself. A guard (`vouch.Guard`) applies all of this from the policy file: see "Freshness is part of the policy" below.

TypeScript and Go ports are work-in-progress; data formats are
cross-language but the runtime orchestration is Python-only today.
`vouch.status.authority` is the exception: it ships in the Rust core
and in Python, TypeScript, and Go.

## Trust Entropy decay

A SessionVoucher carries `initialTrust` and `decayLambda`; the agent's
effective trust decays exponentially over time:

```
trust(t) = initialTrust * exp(-decayLambda * (now - issuedAt_seconds))
```

```python
from vouch.heartbeat.trust import (
    compute_trust_at, check_trust_threshold,
    TRUST_THRESHOLD_HIGH_STAKES,    # 0.9
    TRUST_THRESHOLD_MEDIUM_STAKES,  # 0.75
    TRUST_THRESHOLD_LOW_STAKES,     # 0.5
)
from datetime import datetime, timezone

# session_voucher: a SessionVoucher a validator issued for this agent
trust = compute_trust_at(session_voucher, at_time=datetime.now(timezone.utc))

if check_trust_threshold(session_voucher, TRUST_THRESHOLD_HIGH_STAKES):
    allow_financial_transaction()
elif check_trust_threshold(session_voucher, TRUST_THRESHOLD_MEDIUM_STAKES):
    allow_phi_read()
elif check_trust_threshold(session_voucher, TRUST_THRESHOLD_LOW_STAKES):
    allow_status_query()
else:
    reject_action()
```

`half_life_seconds(decay_lambda)` returns `ln(2) / decay_lambda`. Set
heartbeat intervals less than the half-life so renewal stays ahead of
decay.

## Authority Freshness

Time-decay answers "how long ago was this trust established". That is
necessary but not sufficient for a treasury or trading agent, whose
mandate can be suspended seconds after a perfectly valid SessionVoucher
was issued. The voucher's decayed trust is still well above threshold,
and the revocation cache may not refresh for minutes. Authority
Freshness closes that window by treating a change in authority state as
a first-class input to freshness:

```
freshness(action) = f(elapsed_time, authority_state_version, consequence)
```

An authority publishes a signed `AuthorityState` credential carrying
`authorityEpoch`, a counter that only goes up, and a `status`. Any
authority-relevant transition (a fraud signal, a suspended mandate, an
exposure breach, an incident) bumps the epoch. The state is about one
agent (its subject is the agent's DID). The agent carries it beside each
heartbeat, and the heartbeat signs its digest. A validator that trusts the
authority (a DID bound to one key) verifies it and records its digest,
epoch, status and issuer in the SessionVoucher, all four, never an epoch
the agent reports on its own. A state counts only when it verifies under
the key of the DID it names as its issuer. The verifier checks the state
attached to the call itself (`authority_state=`, `trusted_authorities=`),
and passes the highest epoch it has verified as
`last_seen_authority_epoch`.

The collapse rule: for an action whose consequence tier requires
state-freshness, a voucher whose `authorityEpoch` is lower than the
highest epoch the verifier has verified for that authority is rejected,
even when its time-decay trust still passes. Epochs are whole numbers from
0 to 2^53 - 1.

`status` is one of `active`, `suspended`, `incident`,
`exposure_breached`, or `revoked`. `active` is the only value under
which a state-freshness action may proceed.

### Consequence tiers

The tiers are the same `routine` / `sensitive` / `critical` vocabulary
already used for bounded-staleness revocation, so a deployment carries
one consequence vocabulary rather than two.

| Tier | Behavior |
|---|---|
| `routine` | Time-decay only. Authority Freshness adds nothing. |
| `sensitive` | The epoch-collapse rule, enforced locally. |
| `critical` | The epoch-collapse rule and a live M-of-N co-sign, read at action time. |

`routine` and `sensitive` are enforced locally. The epoch comparison is
a comparison of two integers the verifier already holds, so there is no
network call at action time.

`critical` is the tier that needs a live quorum. When the acceptable
window is near zero a cached epoch is not good enough, because the
authority could have changed state between the last refresh and this
action. So the verifier requires a co-sign from an M-of-N quorum
(`vouch.identity.threshold`, FROST over Ed25519), produced at action time and
bound to the action by a nonce. The aggregate is a standard Ed25519
signature, so a verifier checks it with the ordinary verifier and needs
no threshold-signing code of its own.

### Using it

The gate is part of the guard engine. The authority signs its state, the
verifier verifies it, and the guard decides. The tier is a section of the
policy file (`freshness.tiers`), and the call names the tier it is made under.
Each tier sets a trust threshold, whether a live session is required
(`requireSession`) and what the authority check demands
(`authority.enforceEpoch`, `authority.requireLiveCosign`). The validators you
trust go in `heartbeat.trustedValidators`, with `heartbeat.quorum` for how many
must agree. What the verifier knows about the authority right now comes from an
authority source you give the guard: a function that returns `AuthorityFacts`
(`last_seen_epoch`, `current_status`, or the attached `state` with
`trusted_authorities`).

```python
from vouch import Agent, Signer, Guard, Call, HeartbeatSession, HeartbeatValidator, generate_identity
from vouch.guard import AuthorityFacts
from vouch.credential import sign_session_voucher
from vouch.status.authority import sign_authority_state, verify_authority_state

agent = Agent(persist=False)
validator_key = Signer.from_keypair(generate_identity())
authority = Signer.from_keypair(generate_identity())

# The authority issues the agent's state at epoch 5. The agent carries it in its
# heartbeats; the validator trusts the authority and records it in the voucher.
state5 = sign_authority_state(authority, authority_epoch=5, subject_did=agent.did)
validator = HeartbeatValidator(validator_did=validator_key.did,
                               trusted_authorities=[authority.did])
session = HeartbeatSession(
    subject_did=agent.did, signer=agent.signer, audience=validator_key.did, authority_state=state5
)
result = validator.validate(session.build_request().to_dict())
voucher = sign_session_voucher(result.session_voucher, validator_key)

# The authority has since moved to epoch 6. The verifier verifies that state itself.
state6 = sign_authority_state(authority, authority_epoch=6, subject_did=agent.did)
ok, passport = verify_authority_state(state6, trusted_authorities=[authority.did])

RESOURCE = "https://pay.example.com/transfer"
policy = {
    "version": 1,
    "target": "invoice:42",
    "trust": {"issuers": [agent.did]},
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": RESOURCE}]}],
    "heartbeat": {"trustedValidators": [validator_key.did]},
}

def authority_now(issuer, voucher):
    # What this verifier knows right now, from the state it verified.
    return AuthorityFacts(last_seen_epoch=passport.authority_epoch,
                          current_status=passport.status)

guard = Guard(policy, authority_source=authority_now)
credential = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
decision = guard.check(
    credential,
    Call(action="transfer", resource=RESOURCE, tier="sensitive", session_voucher=voucher),
)

print(decision.allowed)   # False: the voucher records epoch 5, the verifier has seen 6
print(decision.reason)    # authority not fresh
print(decision.note)      # authority_epoch_stale:seen=6,voucher=5
print(decision.detail)

# The attached form: the state travels with the call and must match the voucher.
guard2 = Guard(policy, authority_source=lambda issuer, v: AuthorityFacts(
    state=state5, trusted_authorities=[authority.did], last_seen_epoch=6))
c2 = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
d2 = guard2.check(c2, Call(action="transfer", resource=RESOURCE, tier="sensitive", session_voucher=voucher))
print(d2.allowed, d2.reason, d2.note)
guard3 = Guard(policy, authority_source=lambda issuer, v: AuthorityFacts(
    state=state5, trusted_authorities=[authority.did], last_seen_epoch=5))
c3 = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
d3 = guard3.check(c3, Call(action="transfer", resource=RESOURCE, tier="sensitive", session_voucher=voucher))
print(d3.allowed, d3.reason)
```

The same credential passes a guard once. A second check of it is refused with
`credential already used`. Sign a fresh credential for each call.

When the verified state's status is not `active`, the check fails with
`authority_status_not_active:status=suspended` (or the status it has).
`verify_authority_state` checks that the proof was made by the authority named
as the issuer, for the assertion purpose, and that the status and epoch are
well formed. Every language binding applies the same checks.

The guard also verifies the voucher's proof (against the trusted validators),
its validity window, and that its subject is the caller before it uses the
voucher's trust value. The threshold follows the tier unless the policy
changes it: 0.5 for `routine`, 0.75 for `sensitive`, 0.9 for `critical`. The
default tier is `routine`. To require a live session on a tier, set
`"freshness": {"tiers": {"sensitive": {"requireSession": true}}}`: a call that
carries no voucher is then refused with `no live session`, and a voucher whose
trust has decayed below the tier's `trustThreshold` with
`trust below threshold`.

Reason codes in the note are identical across every language binding, so an
audit log reads the same whichever SDK produced it. An absent epoch renders as
`?` and the check fails closed, for example
`authority_epoch_unknown:voucher=?,seen=9`. Every reason code is pinned
by the shared interop vector at `test-vectors/authority-state/`.

Implemented in the Rust core and in Python, TypeScript, Go, and WASM,
signed with `eddsa-jcs-2022` like every other credential. In every binding,
`verify` binds the proof to the issuer and the assertion purpose, and epochs
are whole numbers from 0 to 2^53 - 1. Go's `EvaluateAuthorityFreshness` takes
the current status as a `*string` (nil when unknown) and returns the verdict
with an error, Rust's `evaluate_authority_freshness` returns a `Result`, and
the TypeScript function throws a `RangeError`, the WASM
`evaluateAuthorityFreshness` throws, and the Python function raises
`ValueError`, each on an epoch outside that range. A guard does not raise: a
voucher epoch outside the range is refused with `authority not fresh` and the
note `authority_epoch_unknown`.

### Freshness is part of the policy

How fresh a caller's authority must be is the `freshness` section of
`vouch-policy.json`: per tier, a trust threshold (`trustThreshold`), whether a
live session is required (`requireSession`), whether the authority's epoch is
enforced (`authority.enforceEpoch`), whether a live co-sign is needed
(`authority.requireLiveCosign`), and how old a status list may be
(`statusMaxAge`). `freshness.defaultTier` sets the tier a call gets when it
names none, and `freshness.authorityEpochMaxStep` limits how far one state may
jump the epoch. The trusted validators are `heartbeat.trustedValidators`.
Refusals use the fixed reasons `no live session`, `trust below threshold` and
`authority not fresh` (all in `vouch.guard.REASONS`), and a note says which
check failed.

## Behavioral Attestation

Per-interval signal collection. Agent records signals as it runs; on
each heartbeat the collector produces a `behavioralDigest`:

```python
from vouch.heartbeat.behavioral import BehavioralCollector, ewma_drift_scorer

collector = BehavioralCollector(intent_drift_scorer=ewma_drift_scorer(alpha=0.3))

# During the interval
collector.record_api_call("https://api.example.com/orders", tokens=120)
collector.record_api_call("https://api.example.com/users", tokens=50, drift=0.1)
collector.record_resource_access("order:42")

# At heartbeat time
digest = collector.digest()
# {
#     "apiCalls": 2,
#     "tokensConsumed": 170,
#     "resourcesAccessed": ["order:42"],
#     "intentDriftScore": 0.1
# }
collector.reset()  # start fresh for next interval
```

Three reference drift scorers:

- `mean_drift_scorer` (default): arithmetic mean of samples
- `max_drift_scorer`: most cautious, highest sample wins
- `ewma_drift_scorer(alpha)`: exponential weighted moving average, recent samples weighted

Resource list capped at `DEFAULT_MAX_RESOURCES` (64) to prevent unbounded
growth. Beyond the cap, counts remain accurate in `apiCalls` but
individual URIs aren't enumerated.

## Session lineage

Each new session names the one it follows. The first heartbeat of a session
(its opening) carries `"predecessor": {"session": "<previous session id>"}`
inside the signed body. `start_new_session` sets it for you. An agent's very
first session names `"genesis"`, and only an agent whose lineage store was
made together with its key (`AgentLineageStore(did, create=True)`) sends
that. A session with no lineage store names nothing. `vouch init` (and `vouch agent enroll`) create that lineage file together with the key, so the agent's first session starts at genesis. A validator keeps one
chain head per agent: the session it opened last.

- A validator that has never seen the agent takes any predecessor.
- Sending an opening again is a resend, never a conflict.
- A new session that names the head supersedes it: the old session is refused
  from then on (`session_superseded`). The scheduler reports that
  (`HeartbeatSessionSuperseded`) and opens a new session naming its own last
  one.
- A lapsed head may be followed, since a lapse is no sign of a copy
  (`--lapse-requires-reset` asks for an operator's reset first).
- A session that names something else, `"genesis"` included, is refused
  (`predecessor_mismatch`), unless it carries the earlier openings
  (`lineage`, up to 4) that link the head to it. A session that names nothing
  is refused in enforce mode (`lineage_required`). Both answers carry the head
  (`lineage_head`: its session and its signed opening). The scheduler sends
  the earlier openings along, on every resend too, so a validator that missed
  some sessions catches up.

Two openings signed with the agent's key that name the same session, in two
different sessions, prove the key is held twice. The validator freezes the
agent for that key (`agent_frozen`) and shows both openings as a proof. Anyone
can check it with `vouch.heartbeat.lineage.verify_equivocation_proof(proof, public_key)`,
and a guard whose authority source returns `AuthorityFacts(equivocations=[proof])`
refuses that agent on every tier (`authority not fresh`, note `agent_equivocated`). Two
heartbeats of one session never count: the next interval, a copy without its
audience and a resend are all fine. Two openings that both name `"genesis"`
never count either, because that is what an honest agent sends when it starts
again without its lineage file. A freeze never runs out. Rotate the key, and
have the operator name the new one with `POST /reset`. Every frozen key stays
frozen, and a reset that names one is refused (`new_key_is_frozen`). The
scheduler checks a freeze before it acts on it (`HeartbeatAgentFrozen.verdict`):
`key_copy_proven`, `lineage_bug` (both openings are its own),
`key_copy_or_lineage_lost` (the proof holds, but the agent keeps no record of
the openings it signed: a copied key, or a lost lineage file) or `unproven`.

Keep the lineage folder (`lineage/` in the key store) with the key, on a disk
that outlives restarts, and pass `lineage_store=AgentLineageStore(did)` (from `vouch.heartbeat.lineage`). The
opening is written there before it is sent, an unconfirmed one is sent again
after a restart, and only one process may hold the lineage of a DID. An agent
that loses its file is not frozen for it. Its next session names nothing, the
validator answers with its head, and the scheduler opens a session that
follows that head. (`session.follow(session_id)` with the head from
`GET /lineage/{did}` does the same by hand.) When the head's opening is signed
with the agent's key but is not one the agent signed, the scheduler raises
`HeartbeatKeyCopySuspected` instead: another holder of the key got to that
validator first, so rotate the key.

`--session-lineage` is `report` by default in this release: the validator
records heads and reports what it would refuse (`warnings` in the answer),
refusing nothing. Switch to `enforce` once your agents keep a lineage store.
Each running copy of an agent needs a DID of its own:
`vouch.delegation.replica.issue_replica_identity(parent, ...)` makes one with a grant it
cannot hand on. A quorum catches a key held twice only when its threshold is
more than half of its members.

## Canary Commitments

Commit/reveal chain. Every heartbeat commits to a fresh secret hash. The
next heartbeat reveals the prior secret. A heartbeat that does not reveal
the secret committed in the last accepted one is refused, and the chain
stays broken until the session is reset (`CanaryVerifier.reset`, or
`reset_session` on the validator). A later heartbeat with the right
reveal does not repair it.

The chain is kept per session. A heartbeat that never arrives is caught by
the validator's missed-interval limit (`heartbeat.validator.maxMissed`), which lapses the
session. A heartbeat that arrives with the wrong reveal is caught by the
chain.

Each heartbeat also repeats the reveals of the two heartbeats before it
(`canaryEarlierReveals`; `HeartbeatSession(earlier_reveals=...)` sets how
many, up to 16). They were already in earlier heartbeats, so this gives
nothing new away. A validator that missed a heartbeat, because it was down
or the send to it failed, checks the chain with them at the next heartbeat
and counts the skipped intervals as missed. Missing more than `maxMissed` (`heartbeat.validator`) still lapses
the session.

Set `earlier_reveals` at least as high as the validator's `maxMissed` (`heartbeat.validator`)
(its `GET /healthz` shows it as `max_missed`). If a validator missed more
heartbeats than the agent sends earlier reveals, it cannot check the chain,
so it lapses the session (`missed_heartbeats_unverifiable`).

Two different heartbeats for one interval break the chain too. An agent
resends a heartbeat with the same content. The scheduler may sign a resend
again without its audience, and that still counts as the same heartbeat.
So a second heartbeat with other content for the interval a validator
accepted last means two chains in one session: a second copy of the agent's
key is sending heartbeats. A heartbeat for an older interval that is dated
after the newest one the validator accepted breaks the chain as well. An
agent never dates a heartbeat before one it already sent, and only a holder
of its key can date one, so this catches a copy that fell behind, such as a
machine restored from an older snapshot. Any other older heartbeat, a replay
included, is refused only as out of order (`stale_interval_index`).

A validator that holds a chain broken answers with the heartbeats that broke
it (`evidence`: the one it accepted last and the one that conflicted with
it, each kept when it is 4 KiB or less). The scheduler checks them. It raises
`HeartbeatChainBroken` only when one of them verifies under the agent's own
key and is a heartbeat the agent never signed. An answer it cannot check
that way raises a plain `HeartbeatError` that names the validator.

```python
from vouch.heartbeat.canary import CanaryChain, CanaryVerifier

chain = CanaryChain()
verifier = CanaryVerifier()

first = chain.next_heartbeat()
verifier.observe(first.commitment, first.reveal)    # True: no reveal on the first interval

second = chain.next_heartbeat()
verifier.observe(second.commitment, second.reveal)  # True: it reveals the first secret

chain.next_heartbeat()                              # built but never sent
fourth = chain.next_heartbeat()
verifier.observe(fourth.commitment, fourth.reveal)  # False: it reveals a secret nobody saw committed
verifier.observe(fourth.commitment, fourth.reveal)  # False: the chain stays broken
```

Secrets are 32 random bytes. Commitments are SHA-256 of the secret,
multibase base64url encoded. A validator keeps one short string per
session. With the default in-memory store, a validator restart starts
every chain again from the agent's next heartbeat.

## Merkle trees

RFC 6962 domain-separated Merkle tree for `actionMerkleRoot` in
heartbeats, and as a primitive for selective disclosure:

```python
from vouch.crypto.merkle import MerkleTree, compute_action_merkle_root, verify_inclusion

# Build a tree
tree = MerkleTree(leaves=[b"action_1", b"action_2", b"action_3"])
root = tree.root_multibase()

# Inclusion proof for one leaf
proof = tree.proof(leaf_index=1)
# proof.leaf_index = 1
# proof.steps = [ProofStep(sibling, is_right), ...]

# Verify
ok = verify_inclusion(leaf=b"action_2", proof=proof, root=tree.root())
```

An unpaired node at the end of a level is promoted to the next level
unchanged (the RFC 6962 tree shape), so a list of leaves and the same list
with its last leaf repeated have different roots. `root_from_leaf_hashes`
computes a root from leaf hashes directly, which is how a validator checks a
heartbeat's `actionMerkleRoot`.

Domain separation: leaves hashed with `0x00` prefix, internal nodes
with `0x01` prefix. Prevents the classic second-preimage attack where
an internal node hash is fed back as a "leaf."

## Heartbeat Protocol

A heartbeat is the agent's own signed report: it shows the agent is
running, in sequence, and holding the canary chain. It proves liveness and
sequence. The behavioral digest and the action list in it are what the
agent chose to report.

The first snippet runs the whole loop in one process: the agent builds a
heartbeat, a validator accepts it, and the validator signs the voucher.

```python
from vouch import Signer, HeartbeatSession, HeartbeatValidator
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_session_voucher
from vouch.heartbeat.voucher import verify_session_voucher
from vouch.heartbeat.trust import compute_trust_at

agent = Signer.from_keypair(generate_did_key_identity())
validator_key = Signer.from_keypair(generate_did_key_identity())

validator = HeartbeatValidator(validator_did=validator_key.did)
session = HeartbeatSession(
    subject_did=agent.did,
    signer=agent,                    # the agent signs every heartbeat
    audience=validator_key.did,      # the validator this heartbeat is meant for
    authority_state=None,            # optional: the signed AuthorityState its authority issued
)
session.record_action(b"submit_claim:HC-001")
session.collector.record_api_call("https://api.example.com/orders", tokens=120)

result = validator.validate(session.build_request().to_dict())
result.ok                            # True
voucher = sign_session_voucher(result.session_voucher, validator_key)

verify_session_voucher(voucher, validator_key.did)   # (True, 'voucher_ok')
compute_trust_at(voucher)                            # about 0.99 just after issue
```

`validator.validate` returns an unsigned SessionVoucher. The validator
signs it with `sign_session_voucher`. `vouch validator` does that for you.
A verifier checks the voucher with `verify_session_voucher` and the
validator's key before it trusts the trust value. The key can be given as
the validator's did:key DID, as above.

Send each built heartbeat before building the next one. If a send fails,
or the answer is lost, send `session.retry_request()` instead of a new
heartbeat. It resends the same heartbeat with a fresh time, and the canary
chain stays intact. The validator answers a resend with the voucher dated
from the first acceptance. It answers each resend once: an exact copy of a
resend is a replay and is refused. A new heartbeat is never dated before the
one sent last.

Resend at the next tick, not in a tight loop. Each resend is dated at least
a second after the one before, so quick resends date the heartbeat ahead of
the clock, and a quorum member refuses a heartbeat dated more than 2 seconds
ahead of its own.

Over HTTP, the agent posts `request.to_dict()` to `POST /heartbeat`. The
answer is `{"ok": true, "session_voucher": {...}, "reasons": []}`. A
heartbeat the validator refuses gets a 4xx answer with the reasons in the
same shape (422 refused, 400 unreadable, 403 revoked agent or a Host it
does not serve, 415 not `application/json`, 503 revocation could not be
checked). `raise_for_status()` therefore raises, and the scheduler resends.
The scheduler still reads the reasons in a refusal it gets that way (httpx
and requests keep the answer on the error).

```python
import asyncio
import httpx
from vouch import Signer, HeartbeatSession, HeartbeatScheduler
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.heartbeat.voucher import verify_session_voucher

URL = "http://127.0.0.1:8088"
validator_did = httpx.get(URL + "/healthz").json()["validator"]
agent = Signer.from_keypair(generate_did_key_identity())
session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=validator_did)

async def submit(request):
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(URL + "/heartbeat", json=request.to_dict())
        resp.raise_for_status()
        return resp.json()           # {"ok": true, "session_voucher": {...}, "reasons": []}

async def main():
    scheduler = HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit)
    scheduler.start()
    await asyncio.sleep(5)           # ... the agent does its work ...
    voucher = scheduler.latest_voucher
    print(verify_session_voucher(voucher, validator_did))   # (True, 'voucher_ok')
    await scheduler.stop()

asyncio.run(main())
```

The scheduler keeps the voucher from the latest accepted heartbeat in
`scheduler.latest_voucher`. After a failed send it resends the same
heartbeat at the next tick, so one lost heartbeat does not break the chain.
If signing fails (a remote signer that times out), the chain stays where it
was, and the next tick builds the same interval again.

The scheduler also names the validator for you. When the session has no
`audience`, it checks the first voucher it gets back: the voucher must name
this agent, and its proof must verify under the key of the one validator
that issued it. Then it names that validator in every heartbeat after it
(`learn_audience=False` turns this off). A did:key validator is named
after its first answer, because its key comes from its DID. A `did:web`
validator is named only when you pass `voucher_key_resolver=`, a function
from the validator's DID to its key. Without it, set `audience` yourself. If
that validator later refuses a heartbeat with `audience_mismatch`, the
scheduler drops the name and sends the same heartbeat again at the next
tick, signed with no audience, so the canary chain stays whole. A validator
refuses a heartbeat that does not name it (`heartbeat.validator.requireAudience`
in the policy file is on by default), so a copy of a heartbeat meant for one
validator buys nothing from another. For a quorum, set
`audience` to the list of validators yourself.

A session that misses more than `max_missed_intervals` lapses, and a broken
canary chain latches the session. Either way the session stays refused until
an operator resets it (`validator.reset_session(did, session_id)`, or
`POST /reset` on `vouch validator`), however long the agent keeps resending.
The one exception is an agent the operator has not listed (`heartbeat.validator.agents`, or the
store's `exempt`): its latch is let go a day after it happened, or sooner
when such latches fill their share of the room (see the session limits).

A lapse is caught only while the validator still keeps the session. A
session that stays quiet past the idle time (10 intervals, 10 minutes with
the defaults) ends instead: the validator drops it, and the agent's next
heartbeat starts a new session with a fresh chain.

`HeartbeatValidator` checks the schema, the agent's signature, the audience,
the request time, the action Merkle root against the leaf hashes, the
behavioral digest structure, the canary chain and interval-index order.

A verifier refuses a self-issued voucher: the voucher's issuer must differ
from its subject, and its proof must not verify under the agent's own key,
whatever DID the proof names. A guard compares the key the
caller's credential verifies under; `verify_session_voucher` takes it as
`subject_public_key` (a did:key subject's key is read from its DID).

A guard reads the voucher from the call (`Call(session_voucher=...)`) and checks
it against the validators your policy trusts (`heartbeat.trustedValidators`, with
`heartbeat.quorum` for how many must agree). A tier with `requireSession` set
refuses a call that carries no voucher: `no live session`, note `voucher_missing`.

### Authority state in a voucher

A voucher records authority state only from a signed AuthorityState the
validator checked itself. The agent carries the state beside each heartbeat
(`HeartbeatSession(authority_state=...)`), and the heartbeat signs its
digest (`authorityStateDigest`), so the state cannot be swapped on the way.
The validator trusts a list of authorities, each a DID bound to one key
(`trusted_authorities=`, or `--trusted-authority DID=KEY` on
`vouch validator`). The voucher then carries `authorityStateDigest`,
`authorityEpoch`, `authorityStatus` and `authorityIssuer`, all four, and
ends no later than the state does.

The validator keeps the highest epoch it verified for each issuer and agent,
also while the agent is quiet, and refuses an older state
(`authority_state_stale`). Once it has seen a state for an agent, it refuses
a heartbeat with none or an expired one (`authority_state_missing`). Anyone
can hand it a newer state with `POST /authority-state`; a held state that is
not active refuses the agent's vouchers. `POST /reset` with
`{"did": ..., "authority_issuer": "*"}` clears the records (logged).

A heartbeat may still carry `authorityEpoch`, the agent's own claim. It never
goes into a voucher, and a voucher with `authorityEpoch` alone (from an older
validator) counts as carrying no epoch. Epochs are whole numbers from 0 to
2^53 - 1.

A verifier checks the state attached to the call itself: its guard's authority
source returns `AuthorityFacts(state=state, trusted_authorities=[...])`. It never
takes an epoch from a voucher. The guard refuses with `authority not fresh` and a
note such as `authority_state_missing`, `authority_state_digest_mismatch` or
`authority_issuer_untrusted`.

## Running a validator service

You do not have to write the web handler yourself. `vouch validator` runs one validator as a service (it needs `pip install "vouch-protocol[validator]"`). Its settings live in the policy file, in the `heartbeat.validator` section. Save this as `vouch-policy.json`:

```json
{
  "version": 1,
  "heartbeat": {
    "validator": { "agents": ["did:web:agent.example.com"] }
  }
}
```

Then start it (it finds `./vouch-policy.json` on its own, or pass `--policy FILE`):

```bash
vouch validator --create-identity
```

The agent does the calling: at every interval it sends a signed heartbeat (`POST /heartbeat`), and the validator answers with a short-lived SessionVoucher signed by the validator's own key. Validators do not poll agents.

These are the command-line flags:

| Flag | Default | Notes |
|---|---|---|
| `--policy <FILE>` | `VOUCH_POLICY`, else `./vouch-policy.json` | The policy file. `vouch policy check` tells you if it is right |
| `--did` | the only saved identity | Picks the validator's own identity from the keystore, as the sidecar does |
| `--key <file>` | the keystore | Uses a key file instead (the one Multikey format, see "Pointing a service at a key" in Managing DIDs and Keys) |
| `--create-identity` | off | Makes a did:key identity, only when the keystore holds no identity file at all. It is saved locked when `VOUCH_KEY_PASSPHRASE` is set |
| `--dev` | off | Uses a throwaway key. Needs `--did`, as in `--dev --did did:web:localhost` |
| `--host` | 127.0.0.1 | Address to listen on. Also `VOUCH_VALIDATOR_HOST`. On this machine only, the validator answers requests whose Host names this machine |
| `--port` | 8088 | HTTP listen port. Also `VOUCH_VALIDATOR_PORT` |
| `--data-dir <DIR>` | `~/.vouch/validator` | Where revocations, session lineage (chain heads, freezes and their proofs) and authority records are saved. Each validator needs its own: a folder another running validator holds, one other users can change or that belongs to another user, or one the validator cannot write to is refused at start. Keep it on a local disk: the folder lock does not hold on a network share, and a folder that cannot be locked at all is refused with its own reason. The owner and permission checks run on POSIX systems (Linux, macOS) only. Also `VOUCH_VALIDATOR_DATA_DIR` |
| `--trusted-authority <DID=KEY>` | none | An authority whose AuthorityState the validator takes, as DID=Multikey, or a did:key DID alone. Repeat for each. Give every quorum member the same list |
| `--max-authority-state-seconds` | 3600 | The longest lifetime of an AuthorityState the validator takes |
| `--session-lineage` | report | `off`, `report` or `enforce` (see Session lineage below). `report` records and reports, refusing nothing |
| `--lapse-requires-reset` | off | Refuse a new session that follows a lapsed one until `POST /reset` clears the lapsed session |

The policy file's `heartbeat.validator` section holds the rest:

| Setting | Default | Notes |
|---|---|---|
| `agents` | none | The agents the validator accepts, as `did:key` or `did:web` DIDs. Write a `did:web` host that is not plain ASCII in its punycode form (`xn--...`). A `did:web` agent's key is fetched from its DID document over HTTPS only when that agent is listed. With none listed, the validator accepts `did:key` agents only, and on an address other machines can reach it refuses to start unless `acceptAnyDidKey` is true |
| `acceptAnyDidKey` | false | Accept heartbeats from any did:key agent, also on an address other machines can reach |
| `interval` | 60s | How often the agent is expected to send a heartbeat |
| `maxMissed` | 2 | Intervals that may be missed before a session lapses. Agents set `earlier_reveals` at least this high |
| `voucherValidity` | 2m | How long each SessionVoucher lasts. Must be at least `interval` |
| `requireAudience` | true | Refuse a heartbeat that does not name this validator in its signed `audience` field. A heartbeat that names another validator is always refused. The scheduler names a did:key validator after its first answer, and any other validator only with `voucher_key_resolver` |
| `quorumMembers` | none | Quorum mode: all the validators of the quorum, this one included (see Validator Quorum below) |
| `initialTrust`, `decayLambda` | 1.0, 0.01 | The trust a fresh voucher starts at and how fast it decays |
| `maxTtl`, `scope`, `maxRequestAge`, `requireActionLeafHashes` | | Further limits on vouchers and requests (see the policy JSON Schema) |

The policy's `network.allowedHosts` lists the Host names the validator serves, for example the public name a TLS proxy passes on.

A locked identity opens only with `VOUCH_KEY_PASSPHRASE`. The validator never
prompts for a passphrase.

The validator speaks plain HTTP. Put a TLS proxy in front of it for any network
use, and name the proxy's public host in `network.allowedHosts`.

Other endpoints: `GET /sessions/{did}/{session_id}`,
`GET /vouchers/{did}/{session_id}`, `GET /healthz` (it names the validator's
own DID and shows `max_missed` and `session_lineage`), `GET /lineage/{did}`
(the agent's chain head here, for an agent that lost its lineage file),
`GET /equivocations/{did}` (the proofs that froze an agent: they publish two
signed heartbeats of the agent) and `POST /authority-state` (a newer
AuthorityState from anyone, 8 KiB at most, rate limited). `POST /revoke` works only when `VOUCH_VALIDATOR_REVOKE_TOKEN` is set,
and the caller sends `Authorization: Bearer <token>`. A revocation that holds
but could not be saved in the data directory answers 503 with
`revoked_not_saved`: fix the folder and revoke again. `POST /reset` takes the
same token and `{"did": ..., "session_id": ...}`, and clears that session, a
lapse or a broken chain included; the agent's next heartbeat starts a fresh
chain. With `{"did": ..., "new_key": <Multikey>}` it records a key rotation
after a freeze: openings signed with the new key start a new chain, and the
old key stays frozen. Once a voucher has expired, the session has lapsed, its canary chain
broke or the DID was revoked, `GET /sessions/...` reports `has_active_voucher`
as false (with `lapsed` or `canary_broken`), and `GET /vouchers/...` answers
404. The two GET endpoints need no credential, so keep the validator on a
network you trust if session status is sensitive.

The validator keeps its limits small. Request bodies can be up to 1 MiB, with at
most 10,000 action leaf hashes. Each agent can hold at most 100 sessions. An
idle session is kept for at least 10 intervals, and long enough that an old
heartbeat cannot be replayed into it, then forgotten (10 minutes with the
defaults). A lapsed or broken session is never forgotten that way. For a listed
agent it waits for `POST /reset`. For an agent that is not listed it is let go a
day after it latched, or sooner when such latches fill their share (below).

An open validator (`acceptAnyDidKey`) shares its room. Each did:key agent
that is not listed may hold 10 sessions, and when the validator is full, a new
session takes the place of the oldest quiet session of an unlisted agent (one
quiet long enough to lapse). Lapsed or broken sessions of unlisted agents may
take at most a quarter of the room: when that share is full, the oldest of them
is let go first. A listed agent's latch is never let go that way, so letting
sessions lapse cannot fill the validator. Listed agents are never locked out.
Anyone who makes enough did:keys can still crowd out other unlisted agents by
keeping their sessions busy, for as long as they keep at it. Name your agents
in `heartbeat.validator.agents` wherever you can.

### What a restart does

Sessions are kept in memory. After a restart the validator has no session
state, so the next heartbeat from each agent is accepted as the start of a
fresh session and its canary chain begins again from that heartbeat.
Revocations made with `POST /revoke` are saved in the data directory
(`revocations.json`) and are enforced again after a restart. Each validator
keeps its own sessions and its own revocations. Replicas do not share them, so
send a revocation to every replica. Give each validator its own data directory:
one that another running validator holds is refused at start.

### Local trial

Give the validator and the agent separate home folders, so they do not share
one keystore:

```bash
pip install "vouch-protocol[validator]"
mkdir -p ~/trial/validator ~/trial/agent
cd ~/trial/validator
echo '{"version": 1, "heartbeat": {"validator": {"acceptAnyDidKey": true}}}' > vouch-policy.json
HOME=~/trial/validator vouch validator --create-identity
```

Run the agent from the HTTP snippet above in a second terminal, with
`HOME=~/trial/agent python agent.py`. That agent makes a did:key identity in
code, so nothing is hosted. A did:key agent works with no DID document. A
`did:web:localhost` agent never resolves on one machine, so use did:key for a
trial. `acceptAnyDidKey` lets any did:key agent in. To accept one agent
only, list its did:key in `heartbeat.validator.agents` instead. `--dev` runs with a throwaway validator
key and needs a DID: `vouch validator --dev --did did:web:localhost`.

There is a container image, `ghcr.io/vouch-protocol/heartbeat`. It keeps
its key in `/data` and runs as a non-root user. Mount your policy file beside it:

```bash
docker run -p 8088:8088 -v vouch-heartbeat:/data \
  -v "$PWD/vouch-policy.json:/data/vouch-policy.json:ro" \
  ghcr.io/vouch-protocol/heartbeat:latest \
  --host 0.0.0.0 --create-identity --policy /data/vouch-policy.json
```

The `vouch-heartbeat.yaml` that `vouch onboard` writes is a Kubernetes Service
and StatefulSet: one validator per pod, each with its own key on its own volume
and its own address (`vouch-heartbeat-0.vouch-heartbeat:8088`, and so on). For
the Regulated tier it runs three validators, and each returns its own voucher. A
verifier can require current vouchers from at least 2 of the 3, checking each one
with `vouch.heartbeat.voucher.verify_session_voucher` and that validator's key. Each
validator's DID is on its `GET /healthz`, and for a did:key validator the DID is
the key, so `verify_session_voucher(voucher, validator_did)` is enough. One
voucher that several validators co-signed is checked with
`verify_session_voucher_quorum` (see Validator Quorum below). Started in quorum
mode (`heartbeat.validator.quorumMembers` naming all three), the three issue the same
voucher, so the copies they sign combine into one quorum check.

## Validator Quorum (M-of-N)

A single validator is a single point of failure. A regulated deployment uses
several validators with different responsibilities. Each approving validator
signs the voucher with its own key, and the verifier counts a validator only
when its own proof verifies.

```python
from vouch import Signer, HeartbeatSession, HeartbeatValidator
from vouch.heartbeat.quorum import (HeartbeatQuorum, QuorumValidator,
                                    ROLE_POLICY, ROLE_BEHAVIORAL, ROLE_BUDGET)
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_session_voucher
from vouch.heartbeat.voucher import verify_session_voucher_quorum

agent = Signer.from_keypair(generate_did_key_identity())
keys = {r: Signer.from_keypair(generate_did_key_identity()) for r in ("policy", "behavioral", "budget")}

def make(role):
    return HeartbeatValidator(validator_did=keys[role].did)

quorum = HeartbeatQuorum(
    validators=[
        QuorumValidator(validator=make("policy"), role=ROLE_POLICY),
        QuorumValidator(validator=make("behavioral"), role=ROLE_BEHAVIORAL),
        QuorumValidator(validator=make("budget"), role=ROLE_BUDGET),
    ],
    threshold=2,  # 2-of-3
)

session = HeartbeatSession(subject_did=agent.did, signer=agent,
                           audience=[k.did for k in keys.values()])
result = quorum.validate(session.build_request().to_dict())
result.ok                      # True; result.session_voucher lists all approving DIDs as issuers

voucher = result.session_voucher
for k in keys.values():        # each validator adds its own proof
    voucher = sign_session_voucher(voucher, k, co_sign=True)

expected = [k.did for k in keys.values()]            # the validators you trust: did:key DIDs
verify_session_voucher_quorum(voucher, expected, 2)  # (True, 'voucher_ok')
```

`verify_session_voucher_quorum(voucher, validators, threshold)` returns
`(True, 'voucher_ok')` when at least `threshold` of the expected validators
signed. With fewer it returns `voucher_quorum_not_met:1<2`. One key counts for
one validator only. A guard makes the same check from the policy: list the validators in
`heartbeat.trustedValidators` and set `heartbeat.quorum` to the number that must agree.

### Validators run apart (quorum mode)

`HeartbeatQuorum` runs every validator in one process. When each validator
runs on its own, under its own operator and key, use quorum mode. Give every
validator the same list of quorum members and the same settings. Each one then
builds the very same voucher for a heartbeat on its own: the `id` comes from
the heartbeat's content and the member list, `validFrom` is the heartbeat's
`issued_at`, and the issuer is the whole list. Each signs its copy with its own
key, and the verifier combines the copies. Nothing passes between the
validators.

```python
from vouch import Signer, HeartbeatSession, HeartbeatValidator
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_session_voucher
from vouch.heartbeat.voucher import verify_session_voucher_quorum

agent, a, b, c = (Signer.from_keypair(generate_did_key_identity()) for _ in range(4))
members = [a.did, b.did, c.did]
va = HeartbeatValidator(validator_did=a.did, quorum_members=members)   # run by operator A
vc = HeartbeatValidator(validator_did=c.did, quorum_members=members)   # run by operator C

session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
heartbeat = session.build_request().to_dict()       # sent to every validator
copies = [sign_session_voucher(va.validate(heartbeat).session_voucher, a),
          sign_session_voucher(vc.validate(heartbeat).session_voucher, c)]

verify_session_voucher_quorum(copies, members, 2)   # (True, 'voucher_ok'): 2 of 3
```

With `vouch validator`, start each one with the same policy file: `heartbeat.validator.quorumMembers` names all the members, and `interval`, `maxMissed` and `voucherValidity` match. Its
`GET /healthz` lists the members. Copies that differ (validators set up
differently, or one that saw the first send of a heartbeat and another that
only saw a resend) are refused with `voucher_copies_differ`; the next heartbeat
agrees again. Each member refuses a heartbeat dated more than 2 seconds after
its own clock, or more than 15 seconds before it, because the heartbeat's time
becomes the voucher's start (a resend carries a fresh time). Keep
the clocks of the agents and the validators in sync. Upgrade every member of a
quorum together, so they all read a heartbeat the same way.

The agent sends every heartbeat to every member. With the scheduler, the
callback does the sending and returns one answer per member, in the same
order every time, with an exception standing for a member it could not reach.
Return a refusal's body too (a 4xx answer with `"ok": false`), so the
scheduler sees its reasons, and raise on any other error answer. An answer
counts as an acceptance only when it carries a voucher, and anything else
(an error page, say) counts as no answer from that member:

```python
URLS = ["https://a.example", "https://b.example", "https://c.example"]

async def submit(request):
    async with httpx.AsyncClient(timeout=5.0) as client:
        async def one(url):
            resp = await client.post(url + "/heartbeat", json=request.to_dict())
            body = resp.json()
            if resp.status_code >= 400 and not (isinstance(body, dict) and body.get("ok") is False):
                resp.raise_for_status()   # not a validator's answer
            return body                   # a voucher, or a refusal with its reasons
        return await asyncio.gather(*(one(u) for u in URLS), return_exceptions=True)
```

The scheduler moves on to a new heartbeat when at least one member accepted,
and resends only when none did. Set `quorum_threshold` to the number of
copies your verifiers ask for (the default is a majority, 2 of 3): when fewer
members accept a heartbeat, `beat_once` raises `HeartbeatQuorumNotMet`. A
member that missed a heartbeat takes the next one, with the earlier reveals
it carries (see Canary Commitments). When a member answers that the session
lapsed, the scheduler starts a new session, and its next heartbeat opens it
at every member. It does the same when one member has refused more than
`max_missed_intervals` heartbeats in a row (default 2). Out-of-order and
broken-chain answers do not count toward that.

A broken chain is different. It means a second copy of the agent's key is
sending heartbeats in this session, so the scheduler never hides it behind a
new session. When a member's answer shows a heartbeat signed with the
agent's key that the agent never signed, it raises `HeartbeatChainBroken`
(and calls `on_failure`) at once. A broken-chain answer it cannot check that
way raises a plain `HeartbeatError` naming the member, when the same member
says so on two heartbeats in a row, or at once when the members still
accepting are fewer than `quorum_threshold`. A member that answers
`stale_interval_index` on two heartbeats in a row holds a later heartbeat of
this session than the one sent: another copy of the key is ahead of this
one, or this copy was restored from an older snapshot. That is reported the
same way. A member that gave no answer in between keeps what it said last.
Find out which copy is genuine before you start a new session.
`restart_on_broken_chain=True` starts a new session instead, if you want
that. `scheduler.latest_vouchers` holds the copies from the latest accepted
heartbeat, ready for `verify_session_voucher_quorum`.

Trust parameter aggregation across approving validators (configurable):

- `initial_trust`: minimum (most cautious, default)
- `decay_lambda`: maximum (fastest decay, default)
- `scope`: intersection (only allow capabilities ALL approvers grant)

Custom aggregation via `QuorumPolicy`:

```python
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumPolicy

def avg(values):
    return sum(values) / len(values)

policy = QuorumPolicy(initial_trust_aggregator=avg)
quorum = HeartbeatQuorum(validators=[...], threshold=2, policy=policy)
```

Weighted voting:

```python
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumValidator

v1 = QuorumValidator(validator=senior, weight=2.0)
v2 = QuorumValidator(validator=junior, weight=1.0)
quorum = HeartbeatQuorum(validators=[v1, v2], threshold=2)
# senior alone meets threshold 2; junior alone doesn't
```

## Pluggable storage

`HeartbeatStoreInterface` keeps per-session state: a JSON-serializable
dict with the last commitment, whether a reveal is expected and the last
interval. The default `MemoryHeartbeatStore` keeps sessions in the
validator's memory. It drops idle sessions and caps how many it keeps. A
lapsed or broken session is never dropped for being idle. For an agent in the
store's `exempt` list it is kept until `reset_session` deletes it. The latches
of other agents share a quarter of the room (`max_unlisted_latched`), the
oldest going first, and each is let go a day after it latched
(`unlisted_latch_seconds`). Session keys are the JSON array
`[subject_did, session_id]`. Older versions wrote `did::session_id` keys: such
a key moves to the new form the first time its session is used, when it can be
read only one way.

```python
from vouch import HeartbeatValidator
from vouch.heartbeat.validator import MemoryHeartbeatStore, HeartbeatStoreInterface

# Default: in-memory. Session state starts empty after a restart.
validator = HeartbeatValidator(validator_did="did:web:validator.example.com")

# A store of your own keeps state across restarts.
class MyHeartbeatStore(HeartbeatStoreInterface):
    def get(self, key): ...
    def put(self, key, state): ...
    def delete(self, key): ...
    def known_sessions(self): ...

validator = HeartbeatValidator(validator_did="did:web:validator.example.com",
                               store=MyHeartbeatStore())
```

`vouch validator` uses the in-memory store.

## Threshold guidance

A voucher clears a threshold for `ln(initial_trust / threshold) / decay_lambda`
seconds after it is issued. The reference defaults are `initial_trust` 1.0 and
`decay_lambda` 0.01 per second, with a 60 second interval and a 2 minute
voucher. With those defaults a fresh voucher clears:

| Operation type | Threshold | Window with the defaults |
|---|---|---|
| Financial transfer, code deploy | 0.9 (high-stakes) | 10.5 seconds |
| PHI read, customer data access | 0.75 (medium) | 28.8 seconds |
| Status query, idle activity | 0.5 (low) | 69.3 seconds |

Gate an action on the voucher's age at the moment of the action. For actions at
the higher thresholds, shorten the heartbeat interval or lower `decay_lambda`
(`HeartbeatValidator(decay_lambda=0.002)` gives about 144 seconds at 0.75 and 53
seconds at 0.9). `vouch validator` runs with the defaults and has no decay flag.
These are reference values. Tune them to your risk model.

## What's NOT here

The Python implementation is the reference. TypeScript and Go ports
of the runtime modules are still work in progress (the data formats
are cross-language; only the orchestration is Python-only today).

There are no ready-made persistence backends (Redis, Postgres, Kafka, S3)
for `HeartbeatStoreInterface`: implement the interface over the store you use.

SessionVouchers, heartbeats and AuthorityState credentials carry an
Ed25519 proof.

## Common patterns

### "I want my agent to renew its credential every minute"
Run `HeartbeatScheduler` with `interval_seconds=60`. Submit each
heartbeat to the validator's `/heartbeat` endpoint. The scheduler keeps the
latest SessionVoucher in `scheduler.latest_voucher`, and the agent uses it
with outgoing action credentials.

### "I want multiple validators to agree before issuing a SessionVoucher"
Use `HeartbeatQuorum` with N validators and threshold M. Each validator
checks the heartbeat independently; the SessionVoucher's issuer field
lists the approving DIDs. Each approving validator adds its own proof, and
the verifier checks the count with `verify_session_voucher_quorum`.

### "I want trust to drop fast for misbehaving agents"
Set a high `decay_lambda`. Half-life of 30 seconds: `decay_lambda =
ln(2) / 30 ≈ 0.0231`. After 30 seconds the agent has 50% trust; after
60 seconds, 25%; after 90 seconds, 12.5%. Only frequent renewal keeps
the agent operational.

### "I want a missed heartbeat to stop renewals"
Set `max_missed_intervals` (`heartbeat.validator.maxMissed`). When an agent goes quiet for
more intervals than that, its session lapses and the validator issues no
new SessionVoucher until the session is reset. The existing voucher
expires on its own at `validUntil`. A heartbeat that arrives with the
wrong canary reveal breaks the chain, and the validator refuses it and
every later heartbeat of that session until the session is reset.

## Common errors

- **`canary_chain_broken`**: the heartbeat revealed a secret the validator
  never saw committed, it was a second heartbeat with other content for the
  interval the validator accepted last, or it was for an older interval but
  dated after the newest one accepted. Either way two chains are being sent
  in one session: a second copy of the agent's key is sending heartbeats.
  The chain stays broken until the session is reset. The answer carries the
  heartbeats that broke it, and the scheduler raises `HeartbeatChainBroken`
  when one of them is signed with the agent's key but was never signed by
  the agent (else a plain `HeartbeatError`). After a failed send, resend
  with `session.retry_request()` and the chain stays intact.
- **`missed_heartbeats_unverifiable`**: the validator missed more
  heartbeats than the heartbeat carried earlier reveals for, so it could not
  check the chain and lapsed the session. Set `earlier_reveals` at least as
  high as the validator's `maxMissed` (`heartbeat.validator`).
- **`stale_interval_index`**: heartbeat's `interval_index` <= last seen.
  Usually a replayed heartbeat, or a resend sent again unchanged. Validator
  rejects. A quorum member that answers it on two heartbeats in a row is
  reported by the scheduler: another copy of the key is ahead of this one.
- **`session_lapsed`**: the session missed more than `maxMissed` (`heartbeat.validator`)
  intervals. It stays refused until `POST /reset` (or `reset_session`).
- **`voucher_missing`**: the verifier asked for a voucher and the call
  carried none.
- **`voucher_self_issued`**: the voucher names its own subject as issuer, or
  its proof verifies under the agent's own key.
- **`behavioral_digest_invalid`**: malformed digest. Validate against
  the schema before sending.
- **`schema_invalid`**: heartbeat request shape doesn't match §11.3.
  Check `HeartbeatRequest.from_dict` validation.
- **`authority_epoch_stale:seen=N,voucher=M`**: the voucher was minted
  under an older authority epoch than the one in the verified AuthorityState.
  The agent carries the newer state in its next heartbeat.
- **`authority_state_missing`**: no valid AuthorityState where one is
  needed: none attached to the call (or it does not verify or names another
  agent), or a heartbeat without one (or with an expired one) after the
  validator has seen one for the agent.
- **`authority_state_digest_mismatch`**: the state attached is not the one
  the voucher (or the heartbeat's signed `authorityStateDigest`) names.
- **`authority_issuer_untrusted`**: the state's issuer is not a trusted
  authority, or the state does not verify under that issuer's own key.
- **`session_superseded`**: a newer session of the agent followed this
  one. The scheduler reports it and opens a new session naming it.
- **`predecessor_mismatch`** / **`lineage_required`**: the new session does
  not follow the validator's chain head for the agent. The answer carries the
  head. The scheduler sends its earlier openings along so the validator can
  catch up, follows the head when it keeps no record of its own chain, or
  raises `HeartbeatKeyCopySuspected` when the head's opening is one it never
  signed.
- **`agent_frozen`**: the agent's key opened two sessions after the same
  one. The answer carries the proof; rotate the key.
- **`authority_epoch_unknown:voucher=?,seen=N`**: an epoch is missing on
  one side (or the voucher's epoch is outside 0 to 2^53 - 1), so the check
  fails closed. Confirm the voucher carries
  `authorityEpoch` and that the verifier passed the epoch of a verified
  AuthorityState as `last_seen_authority_epoch`.
- **`authority_status_not_active:status=suspended`**: the authority's
  current status is something other than `active`.
- **`live_cosign_required:tier=critical`**: a `critical` action needs a
  live M-of-N co-sign read at action time; none was supplied or it did
  not verify.
