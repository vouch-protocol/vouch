# State Verifiability Reference

State Verifiability answers one question: is this agent still running and allowed
to act right now, after we let it in?

A signed credential proves who the agent is at the door. This layer keeps
checking after that. The agent sends a regular signed check-in, called a
heartbeat. A vitals service (a service you run or trust, with an identity of
its own) checks the agent's vital signs in each heartbeat and hands back a
short-lived live pass: a signed note that says "this agent checked in just now,
is still alive and is still itself". Trust in that pass fades over time, so the
agent has to keep checking in.

Think of a visitor badge that must be stamped again at the front desk every
minute. The desk is the vitals service, and the stamp is the live pass. The
guard at each door only looks at the badge.

A missed heartbeat cuts an agent off only where the guard requires a live pass.

## The short way (release 5.0.0 or later)

```python
from vouch import AgentIdentity, Call, Vitals

agent = AgentIdentity(persist=False)
# The vitals service has an identity of its own, and knows the agent's two keys.
vitals = Vitals(AgentIdentity(persist=False), agent_keys=[agent])

live_pass = vitals.check(agent.heartbeat(to=vitals.did))
call = Call(action="pay", resource="accounts/7", live_pass=live_pass)

# For an agent that keeps running: a timer, and the latest pass. Pin the
# vitals service's DID (the did:key `vouch vitals` prints when it starts):
# the service is never asked who it is.
agent.start_heartbeats(to="https://vitals.example.com", vitals_did="did:key:z6Mk...", every=60)
call = Call(action="pay", resource="accounts/7", live_pass=agent.live_pass)
agent.stop_heartbeats()
```

- `agent.heartbeat(to=...)` makes and signs the next heartbeat. The agent keeps
  one session, so each heartbeat follows the one before it. Name several
  vitals services at once with `to=[did_a, did_b]`. `retry=True` resends the last one.
- `vitals.check(...)` returns the signed live pass, or raises
  `HeartbeatRefused` with the reason in plain words (`e.reasons` holds the codes).
- A vitals service refuses a heartbeat from its own DID or its own key
  (`subject_is_vitals`), and `agent.heartbeat(to=agent.did)` is refused too:
  an agent can never vouch for itself.
- `HeartbeatSession(agent)` takes the agent alone. A signer of another DID is
  refused with: "This heartbeat session is for <agent DID>, but the signer given
  is <other DID>. A heartbeat must be signed by the agent it reports on. Pass the
  agent alone: HeartbeatSession(agent)."
- A guard's policy names the vitals services it trusts:
  `"heartbeat": {"vitals": ["did:web:vitals.example.com"]}`. The settings of a
  vitals service you run go in `heartbeat.vitalsService`, and `vouch vitals`
  runs one.
- The live pass travels in `Call(live_pass=...)`, the `Vouch-Live-Pass` HTTP
  header, or the MCP `_meta` key `com.vouch-protocol/live-pass`.

| | Vitals service | Guard |
|---|---|---|
| It asks | "Are you still alive, and still you?" | "May you do this?" |
| Where it runs | Beside the agent's owner, or as a shared service (`vouch vitals`) | At the door of the tool, server or database |
| What comes in | A heartbeat, every minute or so | One call, with its signed credential |
| What goes out | A live pass, good for about 2 minutes | Allowed, or refused with a reason |

It's built on top of the credential layer and uses the LivePass credential
format.

These modules ship in the Python SDK. You can use them on their own or together:

- `vouch.heartbeat.trust` - decay computation and trust thresholds
- `vouch.status.authority` - authority state as an input to freshness
- `vouch.heartbeat.behavioral` - per-interval signal collection
- `vouch.heartbeat.canary` - commit/reveal chain (silent-failure detection)
- `vouch.crypto.merkle` - Merkle tree primitives
- `vouch.heartbeat.session`, `.scheduler`, `.vitals` - the renewal protocol: `HeartbeatSession`, `HeartbeatScheduler`, `HeartbeatVitals`
- `vouch.heartbeat.live_pass` - checking a LivePass, from one vitals service or a quorum
- `vouch.heartbeat.quorum` - M-of-N vitals service federation
- `vouch.heartbeat.lineage` - session lineage and proofs of a copied key

`HeartbeatSession`, `HeartbeatScheduler`, `HeartbeatVitals`,
`verify_live_pass` and `evaluate_trust` can also be imported from `vouch`
itself. A guard (`vouch.Guard`) applies all of this from the policy file: see
"Freshness is part of the policy" below.

The heartbeat runtime (sending heartbeats and running a vitals service) is in
Python, TypeScript, Go, Rust, C++, .NET, Java and Swift: `agent.heartbeat`, `agent.start_heartbeats`,
`Vitals(identity).check`, `HeartbeatSession` and `CanaryChain`, named in each
language's style (see `language-sdks.md`). All eight run the same rules from the
Rust core and give the same refusals, and all eight check what it produces,
such as live passes.
`vouch.status.authority` is the exception: it ships in the Rust core and in
Python, TypeScript and Go.

### Two signatures, and the keys that check them

Heartbeats, job pass requests, live passes, session proofs, count answers and
reports of refused tries carry two signatures by default, Ed25519 and ML-DSA.
Both are checked. The checker must already know the second key. It never takes
it from the message.

| Who checks | What | Where the second key comes from |
|---|---|---|
| The vitals service | An agent's heartbeats, pass requests and reports | `Vitals(identity, agent_keys=[agent])`, `vouch vitals --mldsa-key DID=KEY`, the policy's `trust.keys`, or the agent's DID document |
| A guard | Live passes and job passes | `trust.keys` in its policy, for each service in `heartbeat.vitals` |
| A guard that counts at a vitals service | Count answers, and the passes of that service | The job card, when its owner made it with `vitals_did="DID=KEY"` and the guard pins both of the owner's keys. Or `VitalsJobStore.of(url, card, mldsa_key="u...")`, or `trust.keys` |
| An owner | The answers to a stop, a yes or a read | The job card, when it names the key. Or `vouch revoke CARD --vitals URL --vitals-did DID=KEY` |
| The agent | The signed note that it was paused | `agent.start_heartbeats(..., vitals_keys={DID: "u..."})` |

To name one more agent by its line (`vouch whoami --keys`), in every language:

| Language | Name an agent | Sign with one key |
|---|---|---|
| Python | `Vitals(identity, agent_keys=[agent])` | `post_quantum=False` |
| TypeScript | `vitals.trustAgent(agent)` | `postQuantum: false` |
| Go | `vitals.TrustAgent(line)` | `PostQuantum: signer.Bool(false)` |
| Rust | `vitals.trust_agent(did, &mldsa_key)` | `agent.open_heartbeats_with(&[did], false)` |
| C++ | `vitals.trust_agent(line)` | `post_quantum = false` |
| .NET | `vitals.TrustAgent(line)` | `postQuantum: false` |
| Java | `vitals.trustAgent(line)` | `postQuantum` as `false` |
| Swift | `try vitals.trustAgent(line)` | `postQuantum: false` |

`vouch whoami --mldsa-key` prints an agent's key. `vouch vitals` prints its own
when it starts, as `"keys": "DID=KEY"`, ready to paste.

- `mldsa_key_missing` means the checker has no key for the second signature.
  The message says where to put it.
- `post_quantum_required` means the message has one signature.
- Each session has its own ML-DSA key, made in memory. The opening heartbeat and
  the job pass name it as `sessionMldsaKey`, beside `sessionKey`.

**Release 5.0.0 on one side.** It signs once, and it can't read two signatures.
Until both sides are upgraded, say so on the newer side:

- Newer agent, 5.0.0 service: `agent.start_heartbeats(..., post_quantum=False)`.
- 5.0.0 agent, newer service: `vouch vitals --no-require-post-quantum`.
- 5.0.0 guards, newer service: `vouch vitals --no-post-quantum-passes`.
- Newer guard, 5.0.0 service: `VitalsJobStore.of(..., require_post_quantum=False)`,
  and `credential.requirePostQuantum: false` in the policy for its live passes.

**Sizes.** A plain opening heartbeat is about 4.4 KB (it was 0.9 KB), a live pass
4.6 KB, a job pass 6.5 KB and a session proof 3.8 KB. A call
under a job card comes to about 26 KB with its job pass and its session proof.
Send all three in the JSON body, in `vouchProtocol`, and no header limit applies.
To keep them in headers, raise the limit: `--max-http-header-size=65536` for
Node.js, `--h11-max-incomplete-event-size 65536` for uvicorn, and
`large_client_header_buffers 4 64k;` in nginx. MCP has no such limit.

## Trust Entropy decay

A LivePass's trust fades over time, so an old live pass counts for less than
a fresh one.

The live pass carries `initialTrust` (where trust starts) and `decayLambda` (how
fast it fades). The agent's effective trust drops exponentially:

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

# live_pass: a LivePass a vitals service issued for this agent
trust = compute_trust_at(live_pass, at_time=datetime.now(timezone.utc))

if check_trust_threshold(live_pass, TRUST_THRESHOLD_HIGH_STAKES):
    allow_financial_transaction()
elif check_trust_threshold(live_pass, TRUST_THRESHOLD_MEDIUM_STAKES):
    allow_phi_read()
elif check_trust_threshold(live_pass, TRUST_THRESHOLD_LOW_STAKES):
    allow_status_query()
else:
    reject_action()
```

`half_life_seconds(decay_lambda)` returns `ln(2) / decay_lambda`. Set heartbeat
intervals shorter than the half-life, so renewal stays ahead of decay.

## Authority Freshness

Use this when an agent's permission can be pulled at any moment, and you need to
notice right away.

**The problem.** Time decay tells you how long ago trust was set up. That's not
enough for a treasury or trading agent. Its mandate can be suspended seconds
after a perfectly good LivePass was issued. The live pass's trust is still
well above the threshold, and the revocation cache may not refresh for minutes.

**The fix.** Authority Freshness closes that gap. It treats a change in the
agent's authority as a direct input to freshness:

```
freshness(action) = f(elapsed_time, authority_state_version, consequence)
```

**How it works.**

1. An authority (whoever grants the agent its mandate) publishes a signed
   `AuthorityState` credential. It carries `authorityEpoch`, a counter that only
   goes up, and a `status`.
2. Any change that matters (a fraud signal, a suspended mandate, an exposure
   breach, an incident) bumps the epoch.
3. The state is about one agent. Its subject is the agent's DID.
4. The agent carries the state beside each heartbeat, and the heartbeat signs its
   digest.
5. A vitals service that trusts the authority (a DID bound to one key) verifies the
   state. It records the state's digest, epoch, status and issuer in the
   LivePass, all four. It never uses an epoch the agent reports on its own.

A state counts only when it verifies under the key of the DID it names as its
issuer.

The verifier checks the state attached to the call itself (`authority_state=`,
`trusted_authorities=`). It passes the highest epoch it has verified as
`last_seen_authority_epoch`.

**The collapse rule.** Some actions need fresh authority, depending on their
consequence tier. For those, a live pass whose `authorityEpoch` is lower than the
highest epoch the verifier has verified for that authority is rejected. That
holds even when its time-decay trust still passes. Epochs are whole numbers from
0 to 2^53 - 1.

This applies to sensitive and critical actions, where the guard requires a live pass
and has the new counter from the authority.

`status` is one of `active`, `suspended`, `incident`, `exposure_breached` or
`revoked`. `active` is the only value under which a state-freshness action may go
ahead.

### Consequence tiers

The tiers use the same `routine` / `sensitive` / `critical` words already used
for bounded-staleness revocation. So a deployment has one set of consequence
words, not two.

| Tier | Behavior |
|---|---|
| `routine` | Time-decay only. Authority Freshness adds nothing. |
| `sensitive` | The epoch-collapse rule, enforced locally. |
| `critical` | The epoch-collapse rule and a live M-of-N co-sign, read at action time. |

`routine` and `sensitive` are enforced locally. The epoch check compares two
whole numbers the verifier already holds, so there's no network call at action
time.

`critical` is the tier that needs a live quorum. When the acceptable delay is near
zero, a cached epoch isn't good enough. The authority could have changed state
between the last refresh and this action.

So the verifier requires a co-sign from an M-of-N quorum
(`vouch.identity.threshold`, FROST over Ed25519). It's made at action time and
tied to the action by a nonce (a one-time number). The combined result is a
standard Ed25519 signature. A verifier checks it with the ordinary verifier and
needs no threshold-signing code of its own.

**Making and checking a co-sign.** The group signs its epoch and status together with the verifier's nonce. The check passes only when the nonce matches, the co-sign is at most 30 seconds old (the default), the group's key signed it and the status is `active`. Refusals include `cosign_nonce_mismatch`, `cosign_stale` and `cosign_malformed`. Every language has both halves: Python `build_live_authority_cosign` / `verify_live_authority_cosign`, TypeScript `buildLiveAuthorityCosign` / `verifyLiveAuthorityCosign`, Go `signer.BuildLiveAuthorityCosign` / `signer.VerifyLiveAuthorityCosign`, Rust `authority_state::build_live_cosign` / `authority_state::verify_live_cosign`, C++ `vouch::build_live_authority_cosign` / `vouch::verify_live_authority_cosign`, .NET `LiveCosign.Build` / `LiveCosign.Verify`, Java and Swift `LiveCosign.build` / `LiveCosign.verify`. You pass your own signing function, so the group key can be a 2-of-3 threshold key.

### Using it

The check is part of the guard engine:

1. The authority signs its state.
2. The verifier verifies it.
3. The guard decides.

**The policy.** The tier is a section of the policy file (`freshness.tiers`), and
the call names the tier it's made under. Each tier sets:

- a trust threshold
- whether a live session is required (`requireSession`)
- what the authority check demands (`authority.enforceEpoch`,
  `authority.requireLiveCosign`)

The vitals services you trust go in `heartbeat.vitals`, with
`heartbeat.quorum` for how many must agree.

**The authority source.** What the verifier knows about the authority right now
comes from an authority source you give the guard. That's a function that returns
`AuthorityFacts` (`last_seen_epoch`, `current_status`, or the attached `state`
with `trusted_authorities`).


```python
from vouch import AgentIdentity, Signer, Guard, Call, HeartbeatSession, HeartbeatVitals, generate_identity
from vouch.guard import AuthorityFacts
from vouch.credential import sign_live_pass
from vouch.status.authority import sign_authority_state, verify_authority_state

agent = AgentIdentity(persist=False)
vitals_key = Signer.from_keypair(generate_identity())
authority = Signer.from_keypair(generate_identity())

# The authority issues the agent's state at epoch 5. The agent carries it in its
# heartbeats; the vitals service trusts the authority and records it in the live pass.
state5 = sign_authority_state(authority, authority_epoch=5, subject_did=agent.did)
# Pin both keys of the authority you trust.
authorities = {authority.did: {
    "ed25519": authority.get_public_key_multikey(),
    "mldsa": authority.public_key_mldsa_multikey(),
}}
vitals = HeartbeatVitals(
    vitals_did=vitals_key.did, agent_keys=[agent], trusted_authorities=authorities
)
session = HeartbeatSession(
    subject_did=agent.did, signer=agent.signer, audience=vitals_key.did, authority_state=state5
)
result = vitals.validate(session.build_request().to_dict())
live_pass = sign_live_pass(result.live_pass, vitals_key)

# The authority has since moved to epoch 6. The verifier verifies that state itself.
state6 = sign_authority_state(authority, authority_epoch=6, subject_did=agent.did)
ok, passport = verify_authority_state(state6, trusted_authorities=authorities)

RESOURCE = "https://pay.example.com/transfer"
policy = {
    "version": 1,
    "target": "invoice:42",
    "trust": {
        "issuers": [agent.did],
        # A did:key name holds one key of the two, so pin both, for the vitals service too.
        "keys": {agent.did: {"ed25519": agent.signer.get_public_key_multikey(),
                             "mldsa": agent.signer.public_key_mldsa_multikey()},
                 vitals_key.did: {"ed25519": vitals_key.get_public_key_multikey(),
                                  "mldsa": vitals_key.public_key_mldsa_multikey()}},
    },
    "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": RESOURCE}]}],
    "heartbeat": {"vitals": [vitals_key.did]},
}

def authority_now(issuer, live_pass):
    # What this verifier knows right now, from the state it verified.
    return AuthorityFacts(last_seen_epoch=passport.authority_epoch,
                          current_status=passport.status)

guard = Guard(policy, authority_source=authority_now)
credential = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
decision = guard.check(
    credential,
    Call(action="transfer", resource=RESOURCE, tier="sensitive", live_pass=live_pass),
)

print(decision.allowed)   # False: the live pass records epoch 5, the verifier has seen 6
print(decision.reason)    # authority not fresh
print(decision.note)      # authority_epoch_stale:seen=6,live_pass=5
print(decision.detail)

# The attached form: the state travels with the call and must match the live pass.
guard2 = Guard(policy, authority_source=lambda issuer, v: AuthorityFacts(
    state=state5, trusted_authorities=authorities, last_seen_epoch=6))
c2 = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
d2 = guard2.check(c2, Call(action="transfer", resource=RESOURCE, tier="sensitive", live_pass=live_pass))
print(d2.allowed, d2.reason, d2.note)
guard3 = Guard(policy, authority_source=lambda issuer, v: AuthorityFacts(
    state=state5, trusted_authorities=authorities, last_seen_epoch=5))
c3 = agent.sign(action="transfer", target="invoice:42", resource=RESOURCE)
d3 = guard3.check(c3, Call(action="transfer", resource=RESOURCE, tier="sensitive", live_pass=live_pass))
print(d3.allowed, d3.reason)
```

`AgentIdentity` holds an identity and signs with it.

The same credential passes a guard once. A second check of it is refused with
`credential already used`. Sign a fresh credential for each call.

**What gets checked.**

- When the verified state's status isn't `active`, the check fails with
  `authority_status_not_active:status=suspended` (or whatever status it has).
  A status that is not a short lowercase word shows as `status=other`.
- `verify_authority_state` checks that the proof was made by the authority named
  as the issuer, for the assertion purpose, and that the status and epoch are
  well formed. Every language binding applies the same checks.
- Before it uses the live pass's trust value, the guard also verifies the live pass's
  proof (against the trusted vitals services), its validity window, and that its
  subject is the caller.

**Thresholds.** The threshold follows the tier unless the policy changes it: 0.5
for `routine`, 0.75 for `sensitive`, 0.9 for `critical`. The default tier is
`routine`.

A guard whose policy names a vitals service (`heartbeat.vitals`) requires a
live session on every tier. A tier that should take calls with no live pass
says `"requireSession": false`, and the guard names those tiers at start-up.
With no vitals service named, set it per tier:
`"freshness": {"tiers": {"sensitive": {"requireSession": true}}}`. Then:

- a call that carries no live pass is refused with `no live session`
- a live pass whose trust has faded below the tier's `trustThreshold` is refused
  with `trust below threshold`

**Reason codes.** The reason codes in the note are the same in every language
binding, so an audit log reads the same whichever SDK wrote it. A missing epoch
shows as `?`, and the check fails closed (refuses when unsure), for example
`authority_epoch_unknown:live_pass=?,seen=9`. Every reason code is pinned by the
shared interop vector at `test-vectors/authority-state/`.

**Where it runs.** It's in the Rust core and in Python, TypeScript, Go and WASM,
signed with `eddsa-jcs-2022` like every other credential. In every binding,
`verify` ties the proof to the issuer and the assertion purpose, and epochs are
whole numbers from 0 to 2^53 - 1.

On an epoch outside that range:

- Go's `EvaluateAuthorityFreshness` takes the current status as a `*string` (nil
  when unknown) and returns the verdict with an error.
- Rust's `evaluate_authority_freshness` returns a `Result`.
- The TypeScript function throws a `RangeError`.
- The WASM `evaluateAuthorityFreshness` throws.
- The Python function raises `ValueError`.

A guard doesn't raise. A live pass epoch outside the range is refused with
`authority not fresh` and the note `authority_epoch_unknown`.

### Freshness is part of the policy

How fresh a caller's authority must be is set in the `freshness` section of
`vouch-policy.json`. Per tier, it holds:

- a trust threshold (`trustThreshold`)
- whether a live session is required (`requireSession`)
- whether the authority's epoch is enforced (`authority.enforceEpoch`)
- whether a live co-sign is needed (`authority.requireLiveCosign`)
- how old a status list may be (`statusMaxAge`)

`freshness.defaultTier` sets the tier a call gets when it names none.
`freshness.authorityEpochMaxStep` limits how far one state may jump the epoch.
The trusted vitals services are `heartbeat.vitals`.

Refusals use the fixed reasons `no live session`, `trust below threshold` and
`authority not fresh` (all in `vouch.guard.REASONS`). A note says which check
failed.

## Behavioral Attestation

This records what the agent did in each interval, so each heartbeat carries a
short summary.

The agent records signals as it runs. At each heartbeat, the collector produces a
`behavioralDigest`:

```python
from vouch.heartbeat.behavioral import BehavioralCollector

collector = BehavioralCollector()

# During the interval
collector.record_api_call("https://api.example.com/orders", tokens=120)
collector.record_api_call("https://api.example.com/users", tokens=50)
collector.record_resource_access("order:42")

# At heartbeat time
digest = collector.digest()
# {
#     "apiCalls": 2,
#     "tokensConsumed": 170,
#     "resourcesAccessed": ["order:42"],
#     "lastCallAt": "2026-04-26T09:59:41Z"
# }
collector.reset()  # start fresh for next interval
```

The digest holds facts only: how many calls, how many tokens, which resources,
and when the last call was. The vitals service shows them and never decides with
them. There is no drift score any more: a score the agent gives itself can't
warn you about that agent, so a heartbeat that still sends `intentDriftScore`
is refused.

The resource list is capped at `DEFAULT_MAX_RESOURCES` (64), so it can't grow
without limit. Beyond the cap, `apiCalls` still counts correctly, but individual
URIs aren't listed.

## Session lineage

Session lineage links each of an agent's sessions to the one before it. That
lets a vitals service spot a copied key: two machines with the same key each start a
new session after the same old one.

**How sessions link.**

- Each new session names the one it follows. The first heartbeat of a session
  (its opening) carries `"predecessor": {"session": "<previous session id>"}`
  inside the signed body. `start_new_session` sets it for you.
- An agent's very first session names `"genesis"`. Only an agent whose lineage
  store was made together with its key (`AgentLineageStore(did, create=True)`)
  sends that.
- A session with no lineage store names nothing.
- `vouch init` (and `vouch agent enroll`) create that lineage file together with
  the key, so the agent's first session starts at genesis.

A vitals service keeps one chain head per agent: the session it opened last.

**How a vitals service treats a new session.**

- A vitals service that has never seen the agent takes any predecessor.
- Sending an opening again is a resend, never a conflict.
- A new session that names the head replaces it. The old session is refused from
  then on (`session_superseded`). The scheduler reports that
  (`HeartbeatSessionSuperseded`) and opens a new session naming its own last one.
- A lapsed head may be followed, since a lapse is no sign of a copy.
  (`--lapse-requires-reset` asks for an operator's reset first.)
- A session that names something else, `"genesis"` included, is refused
  (`predecessor_mismatch`). The exception is when it carries the earlier openings
  (`lineage`, up to 4) that link the head to it.
- A session that names nothing is refused in enforce mode (`lineage_required`).
- Both answers carry the head (`lineageHead`: its session and its signed
  opening). The scheduler sends the earlier openings along, on every resend too,
  so a vitals service that missed some sessions catches up.

**Proof of a copied key.** Two openings signed with the agent's key, in two
different sessions, that name the same earlier session prove the key is held
twice.

- The vitals service freezes the agent for that key (`agent_frozen`) and shows both
  openings as a proof.
- Anyone can check it with
  `vouch.heartbeat.lineage.verify_equivocation_proof(proof, public_key, mldsa_public_key=second_key)`.
- A guard whose authority source returns `AuthorityFacts(equivocations=[proof])`
  refuses that agent on every tier (`authority not fresh`, note
  `agent_equivocated`).

**Very long openings.** An opening of up to 12,288 bytes is kept whole, and one
with both signatures is about 4,400. A longer one is still accepted, and the log
names the agent and the size.

- For an agent on the operator's list, it is kept whole.
- For any other agent, only its size is kept. A second opening after the same
  session still freezes the agent. The proof then holds the second opening
  alone, so other services can't check it for themselves.

An honest agent never sends a first opening this long. When one comes, the
answer's `warnings` says so, as `opening_too_long:` and the size in bytes.

**Room for agents that aren't listed.** A vitals service remembers about 7,700 of
them when their openings carry both signatures (32 MiB of openings). Past that it
forgets the one it heard from longest ago. List the agents you rely on: a listed
agent is never forgotten.

**What doesn't count.** Two heartbeats of one session never count. The next
interval, a copy without its audience and a resend are all fine. Two openings
that both name `"genesis"` never count either. That's what an honest agent sends
when it starts again without its lineage file.

**After a freeze.** A freeze never runs out. Rotate the key, and have the
operator name the new one with `POST /reset`. Every frozen key stays frozen, and a
reset that names one is refused (`new_key_is_frozen`).

The scheduler checks a freeze before it acts on it (`HeartbeatAgentFrozen.verdict`):

- `key_copy_proven`
- `lineage_bug` (both openings are its own)
- `key_copy_or_lineage_lost` (the proof holds, but the agent keeps no record of
  the openings it signed: a copied key, or a lost lineage file)
- `unproven`

**Keeping the lineage file.** Keep the lineage folder (`lineage/` in the key
store) with the key, on a disk that survives restarts. Pass
`lineage_store=AgentLineageStore(did)` (from `vouch.heartbeat.lineage`).

- The opening is written there before it's sent.
- An unconfirmed opening is sent again after a restart.
- Only one process may hold the lineage of a DID.

**If the file is lost.** An agent that loses its file isn't frozen for it:

1. Its next session names nothing.
2. The vitals service answers with its head.
3. The scheduler opens a session that follows that head.

(`session.follow(session_id)` with the head from `GET /lineage/{did}` does the
same by hand.)

When the head's opening is signed with the agent's key but isn't one the agent
signed, the scheduler raises `HeartbeatKeyCopySuspected` instead. Another holder
of the key got to that vitals service first, so rotate the key.

**Modes.** `--session-lineage` is `report` by default in this release. The
vitals service records heads and reports what it would refuse (`warnings` in the
answer), but refuses nothing. Switch to `enforce` once your agents keep a lineage
store.

Each running copy of an agent needs a DID of its own.
`vouch.delegation.replica.issue_replica_identity(parent, ...)` makes one, with a
grant it can't hand on.

A quorum catches a key held twice only when its threshold is more than half of
its members.

## Canary Commitments

Canary commitments catch an agent that's been copied or has silently gone wrong.
Each heartbeat has to prove it follows the one before.

**How it works.** It's a commit/reveal chain:

1. Every heartbeat commits to a fresh secret, by including its hash.
2. The next heartbeat reveals that secret.
3. A heartbeat that doesn't reveal the secret committed in the last accepted one
   is refused.

The chain then stays broken until the session is reset (`CanaryVerifier.reset`,
or `reset_session` on the vitals service). A later heartbeat with the right reveal
doesn't repair it.

The chain is kept per session.

- A heartbeat that never arrives is caught by the vitals service's missed-interval
  limit (`heartbeat.vitalsService.maxMissed`), which lapses the session.
- A heartbeat that arrives with the wrong reveal is caught by the chain.

**Earlier reveals.** Each heartbeat also repeats the reveals of the two heartbeats
before it (`canaryEarlierReveals`; `HeartbeatSession(earlier_reveals=...)` sets
how many, up to 16). They were already in earlier heartbeats, so this gives
nothing new away.

A vitals service that missed a heartbeat, because it was down or the send to it
failed, checks the chain with them at the next heartbeat. It counts the skipped
intervals as missed. Missing more than `maxMissed` (`heartbeat.vitalsService`) still
lapses the session.

Set `earlier_reveals` at least as high as the vitals service's `maxMissed`
(`heartbeat.vitalsService`). Its `GET /healthz` shows it as `max_missed`. If a
vitals service missed more heartbeats than the agent sends earlier reveals, it can't
check the chain, so it lapses the session (`missed_heartbeats_unverifiable`).

**Two heartbeats for one interval.** These break the chain too.

- An agent resends a heartbeat with the same content. The scheduler may sign a
  resend again without its audience, and that still counts as the same
  heartbeat.
- So a second heartbeat with other content, for the interval a vitals service accepted
  last, means two chains in one session. A second copy of the agent's key is
  sending heartbeats.
- A heartbeat for an older interval that is dated after the newest one the
  vitals service accepted breaks the chain as well. An agent never dates a heartbeat
  before one it already sent, and only a holder of its key can date one. So this
  catches a copy that fell behind, such as a machine restored from an older
  snapshot.
- Any other older heartbeat, a replay included, is refused only as out of order
  (`stale_interval_index`).

**Evidence.** A vitals service that holds a chain broken answers with the heartbeats
that broke it (`evidence`: the one it accepted last and the one that conflicted
with it, each kept when it's 4 KiB or less).

The scheduler checks them. It raises `HeartbeatChainBroken` only when one of them
verifies under the agent's own key and is a heartbeat the agent never signed. An
answer it can't check that way raises a plain `HeartbeatError` that names the
vitals service.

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

Secrets are 32 random bytes. Commitments are the SHA-256 of the secret, multibase
base64url encoded. A vitals service keeps one short string per session. With the
default in-memory store, a vitals service restart starts every chain again from the
agent's next heartbeat.

## Merkle trees

A Merkle tree turns a list of items into one short hash (the root). You can then
prove one item is in the list without showing the rest.

Vouch Protocol uses an RFC 6962 domain-separated Merkle tree for
`actionMerkleRoot` in heartbeats, and as a building block for selective
disclosure:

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
ok = verify_inclusion(leaf=b"action_2", proof=proof, root=tree.root(), tree_size=len(tree))
```

The check covers the leaf's position too. Pass `tree_size` whenever you know it:
it settles the position exactly.

An unpaired node at the end of a level moves up to the next level unchanged (the
RFC 6962 tree shape). So a list of leaves, and the same list with its last leaf
repeated, have different roots.

`root_from_leaf_hashes` computes a root from leaf hashes directly. That's how a
vitals service checks a heartbeat's `actionMerkleRoot`.

Domain separation: leaves are hashed with a `0x00` prefix, internal nodes with a
`0x01` prefix. That stops the classic second-preimage attack, where an internal
node hash is fed back in as a "leaf".

## Heartbeat Protocol

A heartbeat is the agent's own signed report. It shows the agent is running, in
sequence, and holding the canary chain. So it proves liveness and sequence. The
behavioral digest and the action list in it are what the agent chose to report.

The first snippet runs the whole loop in one process:

1. the agent builds a heartbeat
2. a vitals service accepts it
3. the vitals service signs the live pass

```python
from vouch import Signer, HeartbeatSession, HeartbeatVitals
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_live_pass
from vouch.heartbeat.live_pass import verify_live_pass
from vouch.heartbeat.trust import compute_trust_at

agent = Signer.from_keypair(generate_did_key_identity())
vitals_key = Signer.from_keypair(generate_did_key_identity())

vitals = HeartbeatVitals(vitals_did=vitals_key.did, agent_keys=[agent])
session = HeartbeatSession(
    subject_did=agent.did,
    signer=agent,                    # the agent signs every heartbeat
    audience=vitals_key.did,      # the vitals service this heartbeat is meant for
    authority_state=None,            # optional: the signed AuthorityState its authority issued
)
session.record_action(b"submit_claim:HC-001")
session.collector.record_api_call("https://api.example.com/orders", tokens=120)

result = vitals.validate(session.build_request().to_dict())
result.ok                            # True
live_pass = sign_live_pass(result.live_pass, vitals_key)

verify_live_pass(live_pass, vitals_key)       # (True, 'live_pass_ok')
compute_trust_at(live_pass)                            # about 0.99 just after issue
```

`vitals.validate` returns an unsigned LivePass. The vitals service signs it
with `sign_live_pass`. `vouch vitals` does that for you.

A verifier checks the live pass with `verify_live_pass` and the vitals service's
key before it trusts the trust value. The key can be given as the vitals service's
did:key DID, as above.

**Resending.** Send each heartbeat you build before building the next one.

- If a send fails, or the answer is lost, send `session.retry_request()` instead
  of a new heartbeat. It resends the same heartbeat with a fresh time, and the
  canary chain stays intact.
- The vitals service answers a resend with the live pass dated from the first
  acceptance.
- It answers each resend once. An exact copy of a resend is a replay and is
  refused.
- A new heartbeat is never dated before the one sent last.

Resend at the next tick, not in a tight loop. Each resend is dated at least a
second after the one before. So quick resends date the heartbeat ahead of the
clock, and a quorum member refuses a heartbeat dated more than 2 seconds ahead of
its own.

**Over HTTP.** The agent posts `request.to_dict()` to `POST /heartbeat`. The
answer is `{"ok": true, "livePass": {...}, "reasons": []}`.

A heartbeat the vitals service refuses gets a 4xx answer with the reasons in the same
shape:

- 422 refused
- 400 unreadable
- 403 revoked agent, or a Host it doesn't serve
- 415 not `application/json`
- 503 revocation couldn't be checked

So `raise_for_status()` raises, and the scheduler resends. The scheduler still
reads the reasons in a refusal it gets that way (httpx and requests keep the
answer on the error).

```python
import asyncio
import httpx
from vouch import Signer, HeartbeatSession, HeartbeatScheduler
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.heartbeat.live_pass import verify_live_pass

URL = "http://127.0.0.1:8088"
# The two values `vouch vitals` prints when it starts: its DID and its ML-DSA key.
vitals_did, vitals_mldsa = "did:key:z6Mk...", "u..."
agent = Signer.from_keypair(generate_did_key_identity())
session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=vitals_did)

async def submit(request):
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(URL + "/heartbeat", json=request.to_dict())
        resp.raise_for_status()
        return resp.json()           # {"ok": true, "livePass": {...}, "reasons": []}

async def main():
    scheduler = HeartbeatScheduler(session=session, interval_seconds=60, submit_callback=submit)
    scheduler.start()
    await asyncio.sleep(5)           # ... the agent does its work ...
    live_pass = scheduler.latest_live_pass
    ok = verify_live_pass(live_pass, vitals_did, mldsa_public_key=vitals_mldsa)
    print(ok)                        # (True, 'live_pass_ok')
    await scheduler.stop()

asyncio.run(main())
```

**What the scheduler does.** It keeps the live pass from the latest accepted
heartbeat in `scheduler.latest_live_pass`.

- After a failed send, it resends the same heartbeat at the next tick. So one
  lost heartbeat doesn't break the chain.
- If signing fails (a remote signer that times out), the chain stays where it
  was, and the next tick builds the same interval again.
- After a pause it recovers by itself. Say the computer slept, and the vitals service
  answers that the session lapsed. The scheduler then starts a new session that
  follows the lapsed one, and the next heartbeat opens it and gets a live pass.
- One heartbeat reports up to 10,000 actions. The rest go into the next one.
  Actions that wait are kept as short hashes, and none is dropped. Past 40,000
  waiting, the session logs a warning: record fewer actions, or send heartbeats
  more often.

**One process, one session.** Make the session in the process that sends the
heartbeats. If your program forks, make a new `HeartbeatSession` in the child: the
parent's session refuses to work there, and the error says what to do. When both
processes go on, give the child an identity of its own
(`vouch.delegation.replica.issue_replica_identity`).

**Naming the vitals service.** The scheduler also names the vitals service for you. When
the session has no `audience`:

1. It checks the first live pass it gets back. The live pass must name this agent,
   and its proof must verify under the key of the one vitals service that issued it.
2. Then it names that vitals service in every heartbeat after it
   (`learn_audience=False` turns this off).

- A did:key vitals service is named after its first answer, because its key comes
  from its DID.
- A `did:web` vitals service is named only when you pass `live_pass_key_resolver=`, a
  function from the vitals service's DID to its key. Without it, set `audience`
  yourself.
- If that vitals service later refuses a heartbeat with `audience_mismatch`, the
  scheduler drops the name. It sends the same heartbeat again at the next tick,
  signed with no audience, so the canary chain stays whole.
- A vitals service refuses a heartbeat that doesn't name it
  (`heartbeat.vitalsService.requireAudience` in the policy file is on by default). So
  a copy of a heartbeat meant for one vitals service gets nothing from another.
- For a quorum, set `audience` to the list of vitals services yourself.

**Lapses and broken chains.** A session that misses more than
`max_missed_intervals` lapses, and a broken canary chain latches the session
(locks it in the refused state). Either way, the session stays refused until an
operator resets it (`vitals.reset_session(did, session_id)`, or `POST /reset`
on `vouch vitals`), however long the agent keeps resending.

The one exception is an agent the operator hasn't listed
(`heartbeat.vitalsService.agents`, or the store's `exempt`). Its latch is let go a day
after it happened, or sooner when such latches fill their share of the room (see
the session limits).

A lapse doesn't stop the agent. The scheduler goes on in a new session that names
the lapsed one. A broken chain is reported to you instead, because it means a
second copy of the key is running.

A lapse is caught only while the vitals service still keeps the session. A session
that stays quiet past the idle time (10 intervals, 10 minutes with the defaults)
ends instead. The vitals service drops it, and the agent's next heartbeat starts a new
session with a fresh chain.

**What `HeartbeatVitals` checks:**

- the schema
- the agent's signature
- the audience
- the request time
- the action Merkle root against the leaf hashes
- the behavioral digest structure
- the canary chain
- interval-index order

**Self-issued live passes.** A verifier refuses a self-issued live pass. The live pass's
issuer must differ from its subject, and its proof must not verify under the
agent's own key, whatever DID the proof names. A guard compares the key the
caller's credential verifies under. `verify_live_pass` takes it as
`subject_public_key` (a did:key subject's key is read from its DID).

**In a guard.** A guard reads the live pass from the call
(`Call(live_pass=...)`). It checks it against the vitals services your policy
trusts (`heartbeat.vitals`, with `heartbeat.quorum` for how many must
agree). A tier with `requireSession` set refuses a call that carries no live pass:
`no live session`, note `live_pass_missing`. Naming a vitals service in
`heartbeat.vitals` turns this on for every tier, unless a tier says
`"requireSession": false`.

### Authority state in a live pass

A live pass records authority state only from a signed AuthorityState the
vitals service checked itself.

**How it gets there.**

1. The agent carries the state beside each heartbeat
   (`HeartbeatSession(authority_state=...)`).
2. The heartbeat signs its digest (`authorityStateDigest`), so the state can't be
   swapped on the way.
3. The vitals service trusts a list of authorities, each a DID bound to its two keys
   (`trusted_authorities=`, or `--trusted-authority DID=KEY` on
   `vouch vitals`).
4. The live pass then carries `authorityStateDigest`, `authorityEpoch`,
   `authorityStatus` and `authorityIssuer`, all four. It ends no later than the
   state does.

**What the vitals service remembers.** It keeps the highest epoch it verified for each
issuer and agent, also while the agent is quiet.

- It refuses an older state (`authority_state_stale`).
- Once it has seen a state for an agent, it refuses a heartbeat with none or an
  expired one (`authority_state_missing`).
- Anyone can hand it a newer state with `POST /authority-state`. A held state
  that isn't active refuses the agent's live passes.
- `POST /reset` with `{"did": ..., "authority_issuer": "*"}` clears the records
  (logged).

**The agent's own claim.** A heartbeat may still carry `authorityEpoch`, the
agent's own claim. It never goes into a live pass. A live pass with `authorityEpoch`
alone (from an older vitals service) counts as carrying no epoch. Epochs are whole
numbers from 0 to 2^53 - 1.

**On the verifier's side.** A verifier checks the state attached to the call
itself: its guard's authority source returns
`AuthorityFacts(state=state, trusted_authorities=[...])`. It never takes an epoch
from a live pass. The guard refuses with `authority not fresh` and a note such as
`authority_state_missing`, `authority_state_digest_mismatch` or
`authority_issuer_untrusted`.

## Running a vitals service

You don't have to write the web handler yourself. `vouch vitals` runs one
vitals service as a service. It needs `pip install "vouch-protocol[vitals]"`.

**1. Write the settings.** They live in the policy file, in the
`heartbeat.vitalsService` section. Save this as `vouch-policy.json`:

```json
{
  "version": 1,
  "heartbeat": {
    "vitalsService": { "agents": ["did:web:agent.example.com"] }
  }
}
```

**2. Start it.** It finds `./vouch-policy.json` on its own, or pass
`--policy FILE`:

```bash
vouch vitals --create-identity
```

The agent does the calling. At every interval it sends a signed heartbeat
(`POST /heartbeat`). The vitals service answers with a short-lived LivePass
signed by the vitals service's own key. Vitals services don't poll agents.

These are the command-line flags:

| Flag | Default | Notes |
|---|---|---|
| `--policy <FILE>` | `VOUCH_POLICY`, else `./vouch-policy.json` | The policy file. `vouch policy check` tells you if it is right |
| `--did` | the only saved identity | Picks the vitals service's own identity from the keystore, as the sidecar does |
| `--key <file>` | the keystore | Uses a key file instead (the one Multikey format, see "Pointing a service at a key" in Managing DIDs and Keys) |
| `--create-identity` | off | Makes a did:key identity, only when the keystore holds no identity file at all. Its lock is kept in the OS vault, or `VOUCH_KEY_PASSPHRASE` locks it when that is set |
| `--no-passphrase` | off | With `--create-identity`, keeps the new key with no lock at all, for a container with no OS vault. The heartbeat image sets it for you. `VOUCH_KEY_PASSPHRASE` still locks it when set |
| `--dev` | off | Uses a throwaway key. Needs `--did`, as in `--dev --did did:web:localhost` |
| `--host` | 127.0.0.1 | Address to listen on. Also `VOUCH_VITALS_HOST`. On this machine only, the vitals service answers requests whose Host names this machine |
| `--port` | 8088 | HTTP listen port. Also `VOUCH_VITALS_PORT` |
| `--data-dir <DIR>` | `~/.vouch/vitals` | Where revocations, session lineage (chain heads, freezes and their proofs) and authority records are saved. Each vitals service needs its own: a folder another running vitals service holds, one other users can change or that belongs to another user, or one the vitals service cannot write to is refused at start. Keep it on a local disk: the folder lock does not hold on a network share, and a folder that cannot be locked at all is refused with its own reason. The owner and permission checks run on POSIX systems (Linux, macOS) only. Also `VOUCH_VITALS_DATA_DIR` |
| `--trusted-authority <DID=KEY>` | none | An authority whose AuthorityState the vitals service takes, as DID=Multikey, or a did:key DID alone. Repeat for each. Give every quorum member the same list |
| `--max-authority-state-seconds` | 3600 | The longest lifetime of an AuthorityState the vitals service takes |
| `--session-lineage` | report | `off`, `report` or `enforce` (see Session lineage below). `report` records and reports, refusing nothing |
| `--lapse-requires-reset` | off | Refuse a new session that follows a lapsed one until `POST /reset` clears the lapsed session |

The policy file's `heartbeat.vitalsService` section holds the rest:

| Setting | Default | Notes |
|---|---|---|
| `agents` | none | The agents the vitals service accepts, as `did:key` or `did:web` DIDs. Write a `did:web` host that is not plain ASCII in its punycode form (`xn--...`). A `did:web` agent's key is fetched from its DID document over HTTPS only when that agent is listed. With none listed, the vitals service accepts `did:key` agents only, and on an address other machines can reach it refuses to start unless `acceptAnyDidKey` is true |
| `acceptAnyDidKey` | false | Accept heartbeats from any did:key agent, also on an address other machines can reach |
| `interval` | 60s | How often the agent is expected to send a heartbeat |
| `maxMissed` | 2 | Intervals that may be missed before a session lapses. Agents set `earlier_reveals` at least this high |
| `livePassValidity` | 2m | How long each LivePass lasts. Must be at least `interval` |
| `requireAudience` | true | Refuse a heartbeat that does not name this vitals service in its signed `audience` field. A heartbeat that names another vitals service is always refused. The scheduler names a did:key vitals service after its first answer, and any other vitals service only with `live_pass_key_resolver` |
| `quorumMembers` | none | Quorum mode: all the vitals services of the quorum, this one included (see Vitals service Quorum below) |
| `initialTrust`, `decayLambda` | 1.0, 0.01 | The trust a fresh live pass starts at and how fast it decays |
| `maxTtl`, `scope`, `maxRequestAge`, `requireActionLeafHashes` | | Further limits on live passes and requests (see the policy JSON Schema) |

The policy's `network.allowedHosts` lists the Host names the vitals service serves,
for example the public name a TLS proxy passes on.

A locked identity opens only with `VOUCH_KEY_PASSPHRASE`. The vitals service never
asks for a passphrase.

The vitals service speaks plain HTTP. Put a TLS proxy in front of it for any network
use, and name the proxy's public host in `network.allowedHosts`.

**Other endpoints:**

- `GET /sessions/{did}/{session_id}`
- `GET /live-passes/{did}/{session_id}`
- `GET /healthz`: names the vitals service's own DID and shows `max_missed` and
  `session_lineage`
- `GET /lineage/{did}`: the agent's chain head here, for an agent that lost its
  lineage file
- `GET /equivocations/{did}`: the proofs that froze an agent (they publish two
  signed heartbeats of the agent)
- `POST /authority-state`: a newer AuthorityState from anyone, 8 KiB at most,
  rate limited
- `POST /revoke`: works only when `VOUCH_VITALS_REVOKE_TOKEN` is set, and the
  caller sends `Authorization: Bearer <token>`. A revocation that holds but
  couldn't be saved in the data directory answers 503 with `revoked_not_saved`.
  Fix the folder and revoke again.
- `POST /reset`: takes the same token and `{"did": ..., "session_id": ...}`. It
  clears that session, a lapse or a broken chain included. The agent's next
  heartbeat starts a fresh chain. With `{"did": ..., "new_key": <Multikey>}` it
  records a key rotation after a freeze: openings signed with the new key start a
  new chain, and the old key stays frozen.

Once a live pass has expired, the session has lapsed, its canary chain broke or the
DID was revoked:

- `GET /sessions/...` reports `has_active_live_pass` as false (with `lapsed` or
  `canary_broken`)
- `GET /live-passes/...` answers 404

The two GET endpoints need no credential. So keep the vitals service on a network you
trust if session status is sensitive.

**Limits.** The vitals service keeps its limits small.

- Request bodies can be up to 1 MiB, with at most 10,000 action leaf hashes.
- Each agent can hold at most 100 sessions.
- An idle session is kept for at least 10 intervals, and long enough that an old
  heartbeat can't be replayed into it, then forgotten (10 minutes with the
  defaults).
- A lapsed or broken session is never forgotten that way. For a listed agent it
  waits for `POST /reset`. For an agent that isn't listed, it's let go a day after
  it latched, or sooner when such latches fill their share (below).
- With `--lapse-requires-reset` (and `--session-lineage enforce`), a session
  that stays quiet for too long counts as lapsed, even with no late heartbeat,
  and stays lapsed until `POST /reset`, for every agent. A restart doesn't
  clear it. A session that was still beating when the vitals service restarted
  goes on as before.
- When the room for agents you didn't list is full of lapsed sessions, new
  agents you didn't list are turned away (`too_many_sessions`), and the
  vitals service says so in its log. Agents you listed are never turned away. Clear
  one session with `POST /reset {"did": ..., "session_id": ...}`, or every
  lapsed session of unlisted agents at once with
  `POST /reset {"unlisted_lapsed": true}`. To avoid it, list the agents you
  trust in `heartbeat.vitalsService.agents`.

**Open vitals services.** An open vitals service (`acceptAnyDidKey`) shares its room.

- Each did:key agent that isn't listed may hold 10 sessions.
- When the vitals service is full, a new session takes the place of the oldest quiet
  session of an unlisted agent (one quiet long enough to lapse).
- Lapsed or broken sessions of unlisted agents may take at most a quarter of the
  room. When that share is full, the oldest of them is let go first.
- A listed agent's latch is never let go that way, so letting sessions lapse
  can't fill the vitals service. Listed agents are never locked out.

Anyone who makes enough did:keys can still crowd out other unlisted agents by
keeping their sessions busy, for as long as they keep at it. Name your agents in
`heartbeat.vitalsService.agents` wherever you can.

### What a restart does

Sessions are kept in memory. After a restart the vitals service has no session state.
So the next heartbeat from each agent is accepted as the start of a fresh
session, and its canary chain begins again from that heartbeat.

Revocations made with `POST /revoke` are saved in the data directory
(`revocations.json`) and are enforced again after a restart.

Each vitals service keeps its own sessions and its own revocations. Replicas don't
share them, so send a revocation to every replica. Give each vitals service its own
data directory: one that another running vitals service holds is refused at start.
The second one stops before it writes anything, and its message names the running
one's pid. A vitals service that was killed or crashed never blocks the next start.

### Local trial

Give the vitals service and the agent separate home folders, so they don't share one
keystore:

```bash
pip install "vouch-protocol[vitals]"
mkdir -p ~/trial/vitals ~/trial/agent
cd ~/trial/vitals
echo '{"version": 1, "heartbeat": {"vitalsService": {"acceptAnyDidKey": true}}}' > vouch-policy.json
HOME=~/trial/vitals vouch vitals --create-identity
```

Run the agent from the HTTP snippet above in a second terminal, with
`HOME=~/trial/agent python agent.py`.

- That agent makes a did:key identity in code, so nothing is hosted. A did:key
  agent works with no DID document.
- A `did:web:localhost` agent never resolves on one machine, so use did:key for a
  trial.
- `acceptAnyDidKey` lets any did:key agent in. To accept one agent only, list its
  did:key in `heartbeat.vitalsService.agents` instead.
- `--dev` runs with a throwaway vitals service key and needs a DID:
  `vouch vitals --dev --did did:web:localhost`.

**Container image.** There's a container image, `ghcr.io/vouch-protocol/heartbeat`.
It keeps its key in `/data`. Run it in the folder that holds your policy file. It
runs as you, so that it can read your policy, and keeps its key in the folder
`vitals`:

```bash
mkdir -p vitals && docker run -p 8088:8088 --user "$(id -u):$(id -g)" \
  -v "$PWD/vitals:/data" -v "$PWD:/policy:ro" \
  ghcr.io/vouch-protocol/heartbeat:latest \
  --host 0.0.0.0 --create-identity --policy /policy/vouch-policy.json
```

A container has no OS vault, so the image keeps that key with no lock (it passes `--no-passphrase` for you), readable only by the user it runs as. Keep `/data` on a volume only that user can read. To lock the key, pass a passphrase from your secret store as `VOUCH_KEY_PASSPHRASE`, the same one on every start. To bring your own key, mount its file and pass `--key <file>` in place of `--create-identity`.

**Kubernetes.** The `vouch-heartbeat.yaml` that `vouch onboard` writes is a
Kubernetes Service and StatefulSet. It runs one vitals service per pod, each with its
own key on its own volume and its own address
(`vouch-heartbeat-0.vouch-heartbeat:8088`, and so on).

For the Regulated tier it runs three vitals services, and each returns its own
live pass.

- A verifier can require current live passes from at least 2 of the 3. It checks
  each one with `vouch.heartbeat.live_pass.verify_live_pass` and that
  vitals service's key.
- Each vitals service prints its DID and its ML-DSA key when it starts. Check its live
  passes with both: `verify_live_pass(live_pass, vitals_did, mldsa_public_key=vitals_mldsa)`.
- One live pass that several vitals services co-signed is checked with
  `verify_live_pass_quorum` (see Vitals service Quorum below).
- Started in quorum mode (`heartbeat.vitalsService.quorumMembers` naming all three),
  the three issue the same live pass. So the copies they sign combine into one
  quorum check.

## Vitals service Quorum (M-of-N)

Use a quorum when one vitals service shouldn't be able to decide alone. With a single
vitals service, if it fails or is wrong, nothing catches it.

A regulated deployment uses several vitals services with different jobs. Each
approving vitals service signs the live pass with its own key. The verifier counts a
vitals service only when its own proof verifies.

```python
from vouch import Signer, HeartbeatSession, HeartbeatVitals
from vouch.heartbeat.quorum import (HeartbeatQuorum, QuorumVitals,
                                    ROLE_POLICY, ROLE_BEHAVIORAL, ROLE_BUDGET)
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_live_pass
from vouch.heartbeat.live_pass import verify_live_pass_quorum

agent = Signer.from_keypair(generate_did_key_identity())
keys = {r: Signer.from_keypair(generate_did_key_identity()) for r in ("policy", "behavioral", "budget")}

def make(role):
    return HeartbeatVitals(vitals_did=keys[role].did, agent_keys=[agent])

quorum = HeartbeatQuorum(
    vitals_services=[
        QuorumVitals(vitals=make("policy"), role=ROLE_POLICY),
        QuorumVitals(vitals=make("behavioral"), role=ROLE_BEHAVIORAL),
        QuorumVitals(vitals=make("budget"), role=ROLE_BUDGET),
    ],
    threshold=2,  # 2-of-3
)

session = HeartbeatSession(subject_did=agent.did, signer=agent,
                           audience=[k.did for k in keys.values()])
result = quorum.validate(session.build_request().to_dict())
result.ok                      # True; result.live_pass lists all approving DIDs as issuers

live_pass = result.live_pass
for k in keys.values():        # each vitals service adds its own proof
    live_pass = sign_live_pass(live_pass, k, co_sign=True)

expected = [k.did for k in keys.values()]            # the vitals_services you trust: did:key DIDs
verify_live_pass_quorum(live_pass, expected, 2)  # (True, 'live_pass_ok')
```

`verify_live_pass_quorum(live_pass, vitals, threshold)` returns
`(True, 'live_pass_ok')` when at least `threshold` of the expected vitals services
signed. With fewer it returns `live_pass_quorum_not_met:1<2`. One key counts for
one vitals service only.

A guard makes the same check from the policy. List the vitals services in
`heartbeat.vitals`, and set `heartbeat.quorum` to the number that must
agree.

### Vitals services run apart (quorum mode)

`HeartbeatQuorum` runs every vitals service in one process. When each vitals service runs
on its own, under its own operator and key, use quorum mode.

**How it works.** Give every vitals service the same list of quorum members and the
same settings. Each one then builds the very same live pass for a heartbeat on its
own:

- the `id` comes from the heartbeat's content and the member list
- `validFrom` is the heartbeat's `issued_at`
- the issuer is the whole list

Each signs its copy with its own key, and the verifier combines the copies.
Nothing passes between the vitals services.

```python
from vouch import Signer, HeartbeatSession, HeartbeatVitals
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.credential import sign_live_pass
from vouch.heartbeat.live_pass import verify_live_pass_quorum

agent, a, b, c = (Signer.from_keypair(generate_did_key_identity()) for _ in range(4))
members = [a.did, b.did, c.did]
va = HeartbeatVitals(vitals_did=a.did, agent_keys=[agent], quorum_members=members)   # run by operator A
vc = HeartbeatVitals(vitals_did=c.did, agent_keys=[agent], quorum_members=members)   # run by operator C

session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
heartbeat = session.build_request().to_dict()       # sent to every vitals service
copies = [sign_live_pass(va.validate(heartbeat).live_pass, a),
          sign_live_pass(vc.validate(heartbeat).live_pass, c)]

trusted = {s.did: s for s in (a, b, c)}       # each service, with both its keys
verify_live_pass_quorum(copies, trusted, 2)   # (True, 'live_pass_ok'): 2 of 3
```

**With `vouch vitals`.** Start each one with the same policy file:
`heartbeat.vitalsService.quorumMembers` names all the members, and `interval`,
`maxMissed` and `livePassValidity` match. Its `GET /healthz` lists the members.

- Copies that differ are refused with `live_pass_copies_differ`. That happens when
  vitals services are set up differently, or when one saw the first send of a
  heartbeat and another only saw a resend. The next heartbeat agrees again.
- Each member refuses a heartbeat dated more than 2 seconds after its own clock,
  or more than 15 seconds before it. That's because the heartbeat's time becomes
  the live pass's start (a resend carries a fresh time). Keep the clocks of the
  agents and the vitals services in sync.
- Upgrade every member of a quorum together, so they all read a heartbeat the
  same way.

**Sending to every member.** The agent sends every heartbeat to every member.
With the scheduler, the callback does the sending and returns one answer per
member:

- in the same order every time
- with an exception standing for a member it couldn't reach
- with a refusal's body too (a 4xx answer with `"ok": false`), so the scheduler
  sees its reasons
- raising on any other error answer

An answer counts as an acceptance only when it carries a live pass. Anything else
(an error page, say) counts as no answer from that member:

```python
URLS = ["https://a.example", "https://b.example", "https://c.example"]

async def submit(request):
    async with httpx.AsyncClient(timeout=5.0) as client:
        async def one(url):
            resp = await client.post(url + "/heartbeat", json=request.to_dict())
            body = resp.json()
            if resp.status_code >= 400 and not (isinstance(body, dict) and body.get("ok") is False):
                resp.raise_for_status()   # not a vitals service's answer
            return body                   # a live pass, or a refusal with its reasons
        return await asyncio.gather(*(one(u) for u in URLS), return_exceptions=True)
```

**How the scheduler moves on.**

- It moves on to a new heartbeat when at least one member accepted, and resends
  only when none did.
- Set `quorum_threshold` to the number of copies your verifiers ask for (the
  default is a majority, 2 of 3). When fewer members accept a heartbeat,
  `beat_once` raises `HeartbeatQuorumNotMet`.
- A member that missed a heartbeat takes the next one, with the earlier reveals
  it carries (see Canary Commitments).
- When a member answers that the session lapsed, the scheduler starts a new
  session, and its next heartbeat opens it at every member. One vitals service on its
  own works the same way.
- It does the same when one member has refused more than `max_missed_intervals`
  heartbeats in a row (default 2). Out-of-order and broken-chain answers don't
  count toward that.

**Broken chains in a quorum.** A broken chain is different. It means a second
copy of the agent's key is sending heartbeats in this session. So the scheduler
never hides it behind a new session.

- When a member's answer shows a heartbeat signed with the agent's key that the
  agent never signed, it raises `HeartbeatChainBroken` (and calls `on_failure`)
  at once.
- A broken-chain answer it can't check that way raises a plain `HeartbeatError`
  naming the member. That happens when the same member says so on two heartbeats
  in a row, or at once when the members still accepting are fewer than
  `quorum_threshold`.
- A member that answers `stale_interval_index` on two heartbeats in a row holds a
  later heartbeat of this session than the one sent. Another copy of the key is
  ahead of this one, or this copy was restored from an older snapshot. That's
  reported the same way.
- A member that gave no answer in between keeps what it said last.

Find out which copy is genuine before you start a new session.
`restart_on_broken_chain=True` starts a new session instead, if you want that.

`scheduler.latest_live_passes` holds the copies from the latest accepted heartbeat,
ready for `verify_live_pass_quorum`.

**Combining trust settings.** How the trust settings of the approving vitals services
are combined (you can change this):

- `initial_trust`: minimum (most cautious, default)
- `decay_lambda`: maximum (fastest decay, default)
- `scope`: intersection (only allow capabilities ALL approvers grant)

Custom combining via `QuorumPolicy`:

```python
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumPolicy

def avg(values):
    return sum(values) / len(values)

policy = QuorumPolicy(initial_trust_aggregator=avg)
quorum = HeartbeatQuorum(vitals_services=[...], threshold=2, policy=policy)
```

Weighted voting:

```python
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumVitals

v1 = QuorumVitals(vitals=senior, weight=2.0)
v2 = QuorumVitals(vitals=junior, weight=1.0)
quorum = HeartbeatQuorum(vitals_services=[v1, v2], threshold=2)
# senior alone meets threshold 2; junior alone doesn't
```

## Pluggable storage

Use this when you want session state to survive a vitals service restart.

`HeartbeatStoreInterface` keeps per-session state: a JSON-serializable dict with
the last commitment, whether a reveal is expected, and the last interval.

**The default store.** `MemoryHeartbeatStore` keeps sessions in the vitals service's
memory. It drops idle sessions and caps how many it keeps.

- A lapsed or broken session is never dropped for being idle.
- For an agent in the store's `exempt` list, it's kept until `reset_session`
  deletes it.
- The latches of other agents share a quarter of the room
  (`max_unlisted_latched`), the oldest going first. Each is let go a day after it
  latched (`unlisted_latch_seconds`).
- A vitals service with `lapse_requires_reset` in enforce mode doesn't rely on the
  store for this: a session quiet past its lapse time, or one it holds
  nothing for, counts as lapsed until `reset_session`.

**Session keys.** Session keys are the JSON array `[subject_did, session_id]`.
Older versions wrote `did::session_id` keys. Such a key moves to the new form the
first time its session is used, when it can be read only one way.

```python
from vouch import HeartbeatVitals
from vouch.heartbeat.vitals import MemoryHeartbeatStore, HeartbeatStoreInterface

# Default: in-memory. Session state starts empty after a restart.
vitals = HeartbeatVitals(vitals_did="did:web:vitals.example.com")

# A store of your own keeps state across restarts.
class MyHeartbeatStore(HeartbeatStoreInterface):
    def get(self, key): ...
    def put(self, key, state): ...
    def delete(self, key): ...
    def known_sessions(self): ...

vitals = HeartbeatVitals(vitals_did="did:web:vitals.example.com",
                               store=MyHeartbeatStore())
```

`vouch vitals` uses the in-memory store.

## Threshold guidance

This tells you how long a fresh live pass stays good enough for each kind of
action.

A live pass clears a threshold for `ln(initial_trust / threshold) / decay_lambda`
seconds after it's issued. The reference defaults are `initial_trust` 1.0 and
`decay_lambda` 0.01 per second, with a 60 second interval and a 2 minute live pass.

With those defaults, a fresh live pass clears:

| Operation type | Threshold | Window with the defaults |
|---|---|---|
| Financial transfer, code deploy | 0.9 (high-stakes) | 10.5 seconds |
| PHI read, customer data access | 0.75 (medium) | 28.8 seconds |
| Status query, idle activity | 0.5 (low) | 69.3 seconds |

Check the live pass's age at the moment of the action.

For actions at the higher thresholds, shorten the heartbeat interval or lower
`decay_lambda`. For example, `HeartbeatVitals(decay_lambda=0.002)` gives about
144 seconds at 0.75 and 53 seconds at 0.9.

`vouch vitals` runs with the defaults and has no decay flag. These are
reference values. Tune them to your own risk.

## What's NOT here

The Python implementation is the reference. The heartbeat runtime runs in
Python, TypeScript, Go, Rust, C++, .NET, Java and Swift, and the data formats it produces
work in every language.

There are no ready-made persistence backends (Redis, Postgres, Kafka, S3) for
`HeartbeatStoreInterface`. Implement the interface over the store you use.

LivePasses, heartbeats and AuthorityState credentials carry an Ed25519
proof.

## Common patterns

### "I want my agent to renew its credential every minute"

Run `HeartbeatScheduler` with `interval_seconds=60`. Submit each heartbeat to the
vitals service's `/heartbeat` endpoint. The scheduler keeps the latest LivePass
in `scheduler.latest_live_pass`, and the agent uses it with outgoing action
credentials.

### "I want multiple vitals services to agree before issuing a LivePass"

Use `HeartbeatQuorum` with N vitals services and threshold M. Each vitals service checks
the heartbeat on its own. The LivePass's issuer field lists the approving
DIDs. Each approving vitals service adds its own proof, and the verifier checks the
count with `verify_live_pass_quorum`.

### "I want trust to drop fast for misbehaving agents"

Set a high `decay_lambda`. For a half-life of 30 seconds:
`decay_lambda = ln(2) / 30 ≈ 0.0231`.

- After 30 seconds the agent has 50% trust.
- After 60 seconds, 25%.
- After 90 seconds, 12.5%.

Only frequent renewal keeps the agent working.

### "I want a missed heartbeat to stop renewals"

Set `max_missed_intervals` (`heartbeat.vitalsService.maxMissed`).

- When an agent goes quiet for more intervals than that, its session lapses. The
  vitals service issues no new LivePass until the session is reset.
- The existing live pass expires on its own at `validUntil`. This applies where
  the guard requires a live pass.
- A heartbeat that arrives with the wrong canary reveal breaks the chain. The
  vitals service refuses it, and every later heartbeat of that session, until the
  session is reset.

## Common errors

- **`canary_chain_broken`**: one of these happened:
  - the heartbeat revealed a secret the vitals service never saw committed
  - it was a second heartbeat with other content for the interval the vitals service
    accepted last
  - it was for an older interval but dated after the newest one accepted

  Either way, two chains are being sent in one session: a second copy of the
  agent's key is sending heartbeats. The chain stays broken until the session is
  reset. The answer carries the heartbeats that broke it. The scheduler raises
  `HeartbeatChainBroken` when one of them is signed with the agent's key but was
  never signed by the agent (else a plain `HeartbeatError`). After a failed send,
  resend with `session.retry_request()` and the chain stays intact.
- **`missed_heartbeats_unverifiable`**: the vitals service missed more heartbeats than
  the heartbeat carried earlier reveals for. So it couldn't check the chain and
  lapsed the session. Set `earlier_reveals` at least as high as the vitals service's
  `maxMissed` (`heartbeat.vitalsService`). With `--lapse-requires-reset` it refuses
  the heartbeat and leaves the session as it was.
- **`interval_index_ahead_of_clock`**: with `--lapse-requires-reset`, the
  heartbeat's `interval_index` skips more intervals than have passed on the
  vitals service's clock. It's refused and the session goes on. Send one heartbeat
  per interval, numbered in order.
- **`stale_interval_index`**: the heartbeat's `interval_index` <= last seen.
  Usually a replayed heartbeat, or a resend sent again unchanged. The vitals service
  rejects it. A quorum member that answers it on two heartbeats in a row is
  reported by the scheduler: another copy of the key is ahead of this one.
- **`session_lapsed`**: the session missed more than `maxMissed`
  (`heartbeat.vitalsService`) intervals. It stays refused until `POST /reset` (or
  `reset_session`). The scheduler goes on in a new session by itself.
- **`audience_missing`**: the heartbeat names no vitals service, and this one takes only
  heartbeats that name it. Set `audience` on the session to the vitals service's DID
  (`GET /healthz` shows it). The answer from `vouch vitals` lists the names to
  use.
- **`signature_invalid`**: the heartbeat's proof doesn't verify under the agent's
  key, or it names the key in another way than the agent publishes it. A did:key
  agent's key is named `did:key:<key>#<key>` or `did:key:<key>#key-1`. The SDK's
  signers do this for you.
- **`live_pass_missing`**: the verifier asked for a live pass and the call carried
  none.
- **`live_pass_self_issued`**: the live pass names its own subject as issuer, or its
  proof verifies under the agent's own key.
- **`behavioral_digest_invalid`**: malformed digest. Check it against the schema
  before sending.
- **`schema_invalid`**: the heartbeat request shape doesn't match §11.3. Check
  `HeartbeatRequest.from_dict` validation. A session's first heartbeat carries no
  canary reveal, and only the first one names the session it follows.
  `HeartbeatSession` already builds it this way.
- **`authority_epoch_stale:seen=N,live_pass=M`**: the live pass was minted under an
  older authority epoch than the one in the verified AuthorityState. The agent
  carries the newer state in its next heartbeat.
- **`authority_state_missing`**: no valid AuthorityState where one is needed.
  Either none is attached to the call (or it doesn't verify, or names another
  agent), or a heartbeat came without one (or with an expired one) after the
  vitals service has seen one for the agent.
- **`authority_state_digest_mismatch`**: the state attached isn't the one the
  live pass (or the heartbeat's signed `authorityStateDigest`) names.
- **`authority_issuer_untrusted`**: the state's issuer isn't a trusted authority,
  or the state doesn't verify under that issuer's own key.
- **`authority_revoked`**: this server stopped that authority (`vouch revoke`).
- **`session_superseded`**: a newer session of the agent followed this one. The
  scheduler reports it and opens a new session naming it.
- **`predecessor_mismatch`** / **`lineage_required`**: the new session doesn't
  follow the vitals service's chain head for the agent. The answer carries the head.
  The scheduler then does one of three things: it sends its earlier openings
  along so the vitals service can catch up, it follows the head when it keeps no
  record of its own chain, or it raises `HeartbeatKeyCopySuspected` when the
  head's opening is one it never signed.
- **`agent_frozen`**: the agent's key opened two sessions after the same one. The
  answer carries the proof. Rotate the key.
- **`authority_epoch_unknown:live_pass=?,seen=N`**: an epoch is missing on one side
  (or the live pass's epoch is outside 0 to 2^53 - 1), so the check fails closed.
  Confirm the live pass carries `authorityEpoch`, and that the verifier passed the
  epoch of a verified AuthorityState as `last_seen_authority_epoch`.
- **`authority_status_not_active:status=suspended`**: the authority's current
  status is something other than `active`. A status that is not a short
  lowercase word shows as `status=other`.
- **`live_cosign_required:tier=critical`**: a `critical` action needs a live M-of-N
  co-sign read at action time. None was supplied, or it didn't verify.
