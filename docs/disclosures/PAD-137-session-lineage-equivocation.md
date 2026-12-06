# PAD-137: Heartbeat Session Lineage and Equivocation Proofs for AI Agents

**Identifier:** PAD-137  
**Title:** How an AI Agent's Heartbeat Sessions Can Form a Signed Chain, How Two Sessions That Follow the Same One Become a Proof Anyone Can Check That the Agent's Key Is Held Twice, and How an Agent's Authority State Can Travel by Reference  
**Publication Date:** December 4, 2026  
**Prior Art Effective Date:** December 4, 2026  
**Status:** Public Disclosure (Defensive Publication)  
**Category:** AI Safety / Agent Identity / Continuous Trust / Key Compromise Detection /
Verifiable Evidence  
**Author:** Ramprasad Anandam Gaddam  
**License:** CC0 1.0 Universal (public domain dedication)  
**Related:** PAD-016 (Continuous Trust Maintenance via Dynamic Credential Renewal, "The Heartbeat Protocol", with its canary commitments), PAD-082 (Fork Detection for a Portable Agent Identity via Embodiment Time-Overlap)  

---

## In plain words

An agent that sends heartbeats stays trusted while it keeps checking in, but a copy of its key on a second machine can start a fresh session of its own and look just as healthy. With this method, the first heartbeat of every session names the session before it, inside the part the agent signs. Think of a night watchman's logbook: two signed entries that both say "following shift 41" but name different shifts mean two people are signing as him. Two such openings under the same key are a proof anyone can check with the agent's public key alone, and the validator freezes that agent and key until the key is replaced. Resends and later heartbeats in one session never count, so an honest agent is not frozen by mistake. Separately, the agent's standing comes only from a credential its authority signed, which the heartbeat refers to by its fingerprint, so the agent never vouches for itself.

*Added on December 7, 2026 to make this disclosure easier to read. The disclosure below is unchanged and keeps its original publication date.*

## 1. Abstract

An AI agent that sends heartbeats stays trusted only while it keeps checking in. That part
works. But two things still slip through.

The first is a copy. Say someone copies an agent's key file to a second machine. The copy
starts a fresh session of its own, with a new session number, and gets a voucher straight
away. Now two programs speak as one agent, and both look healthy.

The second is a claim an agent makes about itself. Say the heartbeat carries the agent's
"authority epoch", a counter that says how current its mandate is, and the validator copies
that number into the voucher. Then the agent is the source of its own standing. It should
never be.

A picture helps with the first one. Think of a night watchman who signs a logbook at the
start of every shift. Each entry says which shift it follows: "shift 42, following shift
41". If the book ever holds two signed entries that both say "following shift 41", and they
name two different shifts, then two people are signing as the watchman. The two entries
side by side are the proof. Anyone who knows his signature can check it.

I describe three methods that work together.

1. **A session chain.** The first heartbeat of every session names the session it follows,
   inside the part the agent signs. A validator keeps one chain head per agent: the session
   it accepted last. A new session must follow the head.
2. **An equivocation proof.** Two opening heartbeats from the same agent, signed with the
   same key, that name the same earlier session but start different sessions, prove that
   the key is held twice. The validator freezes the agent for that key and publishes the
   two heartbeats. Anyone can check them with the agent's public key and nothing else.
3. **Authority state by reference.** The agent's authority signs a short credential that
   states the agent's epoch and status. The heartbeat signs only a digest of it and carries
   the credential beside the signed part. The validator checks it under the issuer's own
   key and copies the epoch into the voucher only from that checked credential. A verifier
   later checks the same credential itself.

Key points:

- **Only openings count.** Two heartbeats of one session never form a proof. A resend, a
  resend with a new date or without its audience, and the next interval are all ordinary.
  So an honest agent that resends after a lost answer is never frozen.
- **A newer session takes over.** When an opening names the live head, the old session is
  stopped and told so. If the old one was the real agent, it raises an alarm and starts a
  new session of its own. That second start is what turns a quiet copy into a proof.
- **A gap is no crime.** A session that lapsed may be followed. Lapsing is not evidence of
  a copy.
- **The freeze is narrow and lasting.** It covers one agent and one key. It never runs out.
  Only moving the agent to a new key clears it, and the old key stays frozen.
- **Running copies on purpose is allowed.** Each copy gets its own identity, delegated from
  the parent by a grant that cannot be passed on.
- **An agent's epoch is never taken on its word.** It counts only from a credential that
  verifies under the key of the issuer it names.

---

## 2. Problem Statement

### 2.1 A copied agent gets a clean start

In the Heartbeat Protocol (PAD-016), an agent sends a small signed report at a fixed
interval. A validator checks each one and answers with a short-lived voucher. Other
services trust the agent while its vouchers are fresh.

Inside one session, the canary chain of PAD-016 catches two senders. Each heartbeat reveals
a secret committed in the one before, so a second sender in the same session breaks the
chain.

But a copy does not have to join the session. It can start its own. A new session has a
new random session id and no history, so the validator has nothing to compare it against.
It accepts the opening and issues a voucher.

### 2.2 Two copies can both stay live

Once each copy has its own session, both keep sending heartbeats and both keep getting
vouchers. Nothing in either session looks wrong. The operator never hears about it.

### 2.3 "There is a copy" is an accusation, and accusations need proof

A validator could refuse an agent because something looked odd. But then the agent, its
operator and every service relying on it would have to take the validator's word. A
mistaken refusal and a real copy would look the same from outside.

What is needed is evidence that the agent's own key produced, that anyone can check, and
that an honest agent cannot produce by accident.

### 2.4 The agent named its own authority epoch

An authority, such as the company that runs a trading agent, can suspend the agent's
mandate. It signals this by raising an epoch counter. Verifiers refuse vouchers issued
under an older epoch.

If the heartbeat carries an epoch the agent chooses, and the validator copies it into the
voucher, a compromised agent can report a high epoch and get vouchers that look current.

---

## 3. Solution (The Invention)

### 3.1 Parts the methods share

**People and programs.**

- An *agent* is an AI program that acts on someone's behalf.
- The *operator* is the person or company that runs the agent.
- A *validator* is a service that receives the agent's heartbeats and answers with
  vouchers. A deployment can have one validator or several.
- A *verifier* is anyone who checks the agent's credentials and vouchers, such as a service
  the agent calls.
- An *authority* is the party whose mandate the agent acts under. It signs the agent's
  authority state.

**Terms.**

- A *key* is the agent's signing key. Its public half lets anyone check the agent's
  signatures.
- A *DID*, a decentralized identifier, is a text name for the agent that leads to its
  public key. A `did:key` DID holds the public key inside the name itself.
- A *heartbeat* is a small report the agent signs and sends at each interval. It names the
  agent, the session id, the interval number, the time it was made, and what the agent
  reports for that interval.
- A *session* is a run of heartbeats under one *session id*, a random value the agent picks
  when the session starts.
- An *opening* is the first heartbeat of a session, interval number zero.
- A *voucher* is the validator's signed answer to a heartbeat. It says the agent was
  checked and stays good for a short time.
- A session *lapses* when the agent misses too many intervals. A session is *latched* when
  the validator refuses it from then on, until the operator resets it.
- *JCS* is the JSON Canonicalization Scheme. It writes a JSON object in one fixed form, so
  that the same content always gives the same bytes.
- A *digest* is a short fingerprint of some bytes, made with SHA-256. A *content digest* of
  a heartbeat is the digest of its JCS form without its signature and without the time it
  was made.
- A *sidecar field* is a field that rides along with a signed message but sits outside the
  part that is signed.
- An *authority state* is a credential signed by an authority. It names the agent as its
  subject and states the agent's *epoch* (a whole number that only goes up) and *status*
  (`active`, `suspended`, `incident`, `exposure_breached` or `revoked`). It has a start and
  an end time.

### 3.2 Method 1: the session chain

**What the agent signs.** Every opening carries a field called `predecessor` inside its
signed body. It takes one of two forms:

- `"genesis"`, for the agent's very first session;
- `{"session": "<previous session id>"}`, naming the session the agent ran before this
  one.

The predecessor is always a session id. It is never a voucher digest, because an agent
may lose a voucher in transit and still know which session it ran.

Only openings carry a predecessor. Later heartbeats of the session do not need it, since
the session id already ties them to the opening.

**What the validator keeps.** For each agent DID, the validator keeps:

- the *chain head*: the session id it last accepted an opening for, the key that signed
  it, and the opening itself;
- the *successions*: for each of the last eight predecessors it has seen for this agent,
  which session followed it, under which key, and that opening;
- any *freeze*, with its proof (section 3.5).

An opening is kept as JCS text when it is at most 4 KiB.

**The steps, in order.** Steps 1 and 2 run for every heartbeat.

1. The validator finds the key the heartbeat is signed with. If this agent is frozen for
   this key, it refuses with `agent_frozen` and shows the proof.
2. If it holds the session and that session was superseded, it refuses with
   `session_superseded`.

The rest run only for the first heartbeat the validator sees of a session it does not
hold yet. Later heartbeats of a session it holds go through the ordinary session checks
instead.

3. If the heartbeat is not an opening but carries its own session's opening beside it as a
   lineage link (section 3.4), it takes the predecessor from that signed opening.
4. **First use.** If it has no head for this DID, it accepts any predecessor. It records
   the session as the head, and records the succession when there is a predecessor.
5. **Resend.** If the session id equals the head's session id, this is a resend of the
   same opening. It is never a mismatch and never a conflict.
6. **No predecessor.** If the heartbeat names no predecessor and a head exists, the
   session is refused with `lineage_required` in enforce mode (section 3.10).
7. **Conflict.** If the validator already recorded a different session that followed the
   same predecessor session, under the same key, it has two openings that prove a copy. It
   goes to Method 2. Two openings that both name `"genesis"` are never a conflict (see
   section 3.5).
8. **Following the head.** If the predecessor names the head, the opening is accepted. The
   new session becomes the head. If the head session was still live, it is superseded
   (section 3.3).
9. **Following a lapse.** If the head session had lapsed or its canary chain broke, the
   opening that names it is accepted the same way. A validator may be set to ask for an
   operator's reset first (`lapse_requires_reset`, off by default). Then the opening is
   refused with `predecessor_lapsed`.
10. **Anything else.** If the predecessor names some other session, or names `"genesis"`
    while the validator holds a head, the opening is refused with `predecessor_mismatch`,
    unless lineage links connect the head to it (section 3.4). The refusal carries the
    head and its signed opening, so the agent can tell its own head from another key
    holder's (section 3.7).

When the heartbeat is accepted, the validator writes the new head and successions to disk
before it answers (section 3.9).

### 3.3 Supersession and its alarm

There can be one live session per agent DID at a validator. When an accepted opening names
a live head, the head session is marked superseded. Every later heartbeat of that session
is refused with `session_superseded`. The mark stays.

The agent that receives `session_superseded` does not restart quietly. Its scheduler
reports the event to the operator. Then it opens a new session that names its own last
session as its predecessor.

Here is why that matters. Say a copy opened session B after the real agent's session A.
Session A is now superseded. The real agent reports it, and opens session C after A. But
the validator already recorded B as the session that followed A, under the same key. So C
and B are two openings that follow A. That is an equivocation proof. The copy is caught by
the real agent's normal reaction, with no special detector.

An honest restart works the other way. The agent opens B after A from its own lineage file
(section 3.8). Its old session A, if anything of it was still running, is superseded, and
nothing else follows A.

### 3.4 Lineage links for failover and lag

A validator may miss sessions. It may have been down, or the agent may have failed over to
another validator and come back. Then its head is older than the agent's latest session,
and a correct opening names a predecessor the validator has never heard of.

To bridge that, a heartbeat may carry up to four earlier openings in a sidecar field called
`lineage`. Each one is a full signed opening, at most 4 KiB, and outside the heartbeat's
own signed body. Each is signed on its own, so it needs no extra cover.

The validator checks each link:

- it is a well-formed opening of this agent DID;
- its signature names this DID and verifies under the key the current heartbeat was signed
  with.

Then it walks from its head, link by link. A link whose predecessor is the head leads to
that link's session, and so on, up to four steps. If the walk reaches the session the new
opening names, the path is accepted. Every step of the path is checked for a conflict
(step 7 of section 3.2) before anything is recorded. Then each step is recorded as a
succession and the new session becomes the head.

The agent sends lineage links when a validator answers with a lineage refusal, and keeps
sending them until an opening is accepted. A later heartbeat may also carry the opening of
its own session for a validator that missed that opening.

### 3.5 Method 2: the equivocation proof

**The rule.** Two heartbeats form an equivocation when all of this holds:

1. both are openings (both carry a predecessor);
2. both name the same agent DID as their subject;
3. both are signed with the same key, for the agent's assertion purpose, by a method of
   that DID;
4. both name the same predecessor;
5. their session ids differ;
6. the shared predecessor is a session id, not `"genesis"`.

**Why two `"genesis"` openings never count.** An honest agent that starts again without
its lineage file opens a new first session. Two such restarts give two openings that both
name `"genesis"`, and neither agent did anything wrong. So the rule ignores them. A real
second holder of the key is still caught at the next step: its next session follows
another session, and the real agent's next session follows the same one.

**Why two heartbeats of one session never count.** One session can produce many heartbeats
that look different and are all honest:

- a resend of the same heartbeat, after an answer was lost;
- a resend signed again with a new date;
- a resend signed again without its audience, the field that names the validator;
- the next interval.

Each of these has the same session id. So the rule ignores them. Trouble inside one
session is the canary chain's job, and it has its own rules. The equivocation rule looks
only at the step from one session to the next. An honest agent starts each session once,
from one place, so it never produces two different sessions after the same one.

**The proof format.**

```json
{
  "type": "VouchHeartbeatEquivocation",
  "agent": "<agent DID>",
  "heartbeats": [<first opening>, <second opening>]
}
```

Each heartbeat appears with its sidecar fields removed, exactly as it was signed.

**What the validator does.** In enforce mode, when step 7 of section 3.2 finds a conflict,
the validator:

1. builds the proof from the recorded opening and the new one;
2. freezes the agent DID for that key, and writes the freeze and proof to disk;
3. refuses the heartbeat with `agent_frozen`, with the proof in the answer body;
4. refuses every later heartbeat of the DID signed with that key, in every session, with
   `agent_frozen` and the proof;
5. publishes the proof at `GET /equivocations/{did}`.

The proof holds two signed heartbeats as they arrived, and publishing it publishes them.

### 3.6 Checking a proof as a third party

Anyone holding the proof and the agent's public key can check it. No validator is needed,
and no trust in one. The check runs in this order and stops at the first failure:

1. The proof's type is `VouchHeartbeatEquivocation`. It names an agent. It holds exactly
   two heartbeats.
2. The public key is usable. A `did:key` is read from the DID itself.
3. For each heartbeat, with its sidecar fields removed:
   1. it is a well-formed heartbeat;
   2. its subject is the agent the proof names;
   3. its signature names a method of that agent's DID and has the purpose
      `assertionMethod`;
   4. its signature verifies under the public key;
   5. it carries a predecessor, so it is an opening.
4. The two predecessors are the same, and they are not `"genesis"`.
5. The two session ids differ.

If every step passes, the key signed two openings that follow the same session. The
answer is "equivocation proven". Each failure has its own reason, such as
`proof_signature_invalid`, `proof_not_an_opening`, `proof_predecessors_differ`,
`proof_genesis_openings` or `proof_same_session`.

A verifier that holds a valid proof refuses calls from that agent (`agent_equivocated`).
It also refuses a call when a proof holds for any DID in the caller's delegation chain,
each checked under that DID's own key. A verifier looks at the proofs for the DIDs
involved first, and checks at most 16 of them for one call. A proof that names a DID in
the chain whose key the verifier does not know is refused as `equivocation_key_unknown`,
never skipped.

### 3.7 The freeze, and how it clears

**Scope.** A freeze covers one agent DID and one key. A DID can have several frozen keys,
each with its own proof. A freeze never runs out on its own.

**Clearing.** Only a key rotation clears it. The operator moves the agent to a new key and
tells the validator with a reset that names the new key. The validator then drops the
agent's chain head, so openings signed with the new key start a new lineage. The old key
stays frozen, and a reset that names a frozen key as the new key is refused
(`new_key_is_frozen`). A new DID also starts clean. An authority's new state does not clear a
freeze: a proof is about the key, and only a new key answers it.

**What the agent does with a freeze.** An agent that is told it is frozen checks the proof
before it acts. It keeps the digests of the last 64 openings it signed (each a content
digest without the date, the audience or the sidecar fields). It reads the proof three
ways:

- **Key copy proven**: the proof holds, and at least one of its openings is one this agent
  never signed. Someone else holds the key.
- **Lineage bug**: the proof holds, and both openings are this agent's own. It lost track
  of its own chain.
- **Unproven**: the proof does not hold, or names another agent.

The agent does not restart into a new session after a freeze. It reports the reading.

The agent also reads a `predecessor_mismatch` answer. The answer carries the validator's
head and its signed opening. If that opening is signed under the agent's own key and the
agent never signed it, the scheduler stops and raises `HeartbeatKeyCopySuspected`. If the
opening is one the agent did sign, it follows that head.

### 3.8 Durability on the agent's side

An honest agent must never sign two different sessions after the same one. A crash at the
wrong moment could make it do that. So the agent keeps its lineage on disk.

**The lineage file.** One file per agent DID, in a `lineage` folder inside the agent's key
store. It holds:

- the chain head: the session the agent opened last;
- the pending opening: the opening it sent last, until a validator confirms it;
- the last few openings, to send along as lineage links;
- the digests of the openings it signed (section 3.7).

**The steps, in order, for each new session.**

1. The agent builds and signs the opening, naming its current head as the predecessor.
2. It writes the new head and the opening, marked pending, to a temporary file, flushes it
   to disk, and renames it over the lineage file.
3. Only then does it send the opening.
4. When a validator accepts the opening, it marks it confirmed.

**After a restart.** If the file holds a pending opening, the agent sends that exact
opening again before anything else. To the validator this is a resend (step 5 of section
3.2), never a second session after the same predecessor.

**One lock per identity.** The agent takes an exclusive lock on the lineage file of its DID
when it starts. A second process with the same DID on the same machine is refused at
start: two processes with one key would fork the chain.

**Where it starts.** The file is made when the identity is made (`vouch init`, or
`vouch agent enroll`), and its first session starts at `"genesis"`. A file that is missing
for an identity that already ran means the history is unknown. It is never read as a
fresh start.

**A cold start.** An agent that lost its lineage file can ask a validator for its head with
`GET /lineage/{did}` and follow that. This is the validator's word, and an agent that still
has its own file uses the file.

### 3.9 Durability on the validator's side

A validator that forgot a head could accept a copy as a first use. So the lineage records
are kept on disk.

- The heads, the successions, the freezes with their proofs, and the authority records of
  Method 3 go into one journal file in the validator's data folder. Each change is
  appended and flushed to disk before the validator answers the heartbeat.
- A torn last line, from power lost mid-write, is cut off when the journal is read back. A
  damaged line anywhere else stops the validator from starting, so it never runs on a
  journal it cannot trust.
- When the journal grows to several times its live content, it is rewritten as a snapshot
  through a temporary file and a rename.
- Freezes never expire.
- The heads of agents the validator is configured to serve are never dropped.
- The heads of other agents are kept in a least-recently-used set with its own cap
  (20,000 in the reference). Dropping one is a lineage reset for that agent: its next
  session is a first use.
- Freezes of agents the validator does not list share a separate cap (5,000 in the
  reference), oldest out first.
- Idle sessions end, and their heads stay. The next session names them.

Several validators can serve one agent. Each keeps its own chain head.

### 3.10 Rollout modes

A validator runs session lineage in one of three modes:

- **off**: lineage is ignored.
- **report**: the default. The validator records heads and successions and accepts every
  heartbeat. When enforce mode would have refused one, it says so in a `warnings` list in
  its answer. It keeps no freeze and no supersede mark in this mode, because an agent
  restarted without its lineage file looks the same as a copy. Openings without a
  predecessor are accepted.
- **enforce**: every rule above applies. A new session without a predecessor is refused
  with `lineage_required`.

This lets an operator turn the mechanism on, watch the warnings, and switch to enforce
once every agent sends predecessors.

### 3.11 Replicas: running copies on purpose

One chain per DID means one live session per DID. Some deployments want several copies of
an agent running at once, for load or for availability. Each copy then gets its own
identity.

1. The parent agent makes a new identity for the replica, or takes one it is given. It must
   have its own DID.
2. The parent signs a *replica grant*. It is an ordinary delegation grant. It names the
   replica as the delegatee, carries a `replicaOf` field naming the parent, and limits what
   the replica may do to no more than the parent may. It has an end time, and may carry a
   status entry so the parent can revoke it.
3. The replica signs its credentials under that grant. Every credential it signs carries
   the one link from parent to replica.
4. Each replica runs its own heartbeat sessions and its own session chain under its own
   DID.

Verifiers apply two rules:

- **No re-delegation.** A delegation chain that goes on past a replica grant is refused
  (`replica_chain_too_long`). A replica cannot hand its authority on.
- **Proofs follow the chain.** An equivocation proof against the replica, or against the
  parent, refuses the replica's calls.

On a proof against a replica, the parent revokes that replica's grant.

This is software only. A replica key can be copied like any other key, and a copy of it is
caught the same way, by its sessions.

### 3.12 Method 3: authority state by reference

**What the agent sends.**

1. The authority signs an authority state for the agent. The agent holds it.
2. The agent computes the state's digest:
   `"u" + base64url_without_padding(0x12 0x20 || SHA-256(JCS(state without its proof)))`.
   This is a multibase, multihash form of SHA-256, the same encoding used for delegation
   grant digests. A state given as JSON text is parsed with duplicate keys refused, so that
   every reader sees the same credential.
3. The heartbeat signs the digest as `authorityStateDigest`, inside its signed body.
4. The state itself rides beside the heartbeat as the sidecar field `authorityState`, at
   most 8 KiB. It is left out of the heartbeat's signature input and out of its content
   digests.
5. When the authority issues a newer state, the agent carries the new one from its next
   heartbeat on.

The agent may still send its own `authorityEpoch` field for older validators. A validator
that uses this method never records it.

**What the validator is configured with.** A list of trusted authorities. Each is a DID
paired with one key, or a `did:key` DID alone, whose key is in the name. A `did:key` given
a different key is refused at setup. It also has a longest accepted state lifetime (one
hour in the reference).

**The validator's steps, in order.**

1. If the heartbeat signs a digest but carries no state, the validator looks for a state
   with that digest that someone pushed to it earlier (below).
2. If there is still no state: when the heartbeat signed a digest, or the validator already
   holds a state for this agent, it refuses with `authority_state_missing`. Otherwise the
   heartbeat goes on with no authority, and the voucher carries no epoch.
3. If a state is carried but no digest is signed, it refuses with
   `authority_state_digest_mismatch`.
4. It recomputes the digest of the carried state. If it differs from the signed one, it
   refuses with `authority_state_digest_mismatch`.
5. It checks the state's size against 8 KiB of JCS.
6. It reads the issuer the state names. If that issuer is not a trusted authority, it
   refuses with `authority_issuer_untrusted`.
7. It verifies the state's signature under the key trusted for that issuer, and nothing
   else. A `did:key` issuer verifies only under the key its DID holds. It checks the time
   window. An expired state is `authority_state_missing`. Any other failure is
   `authority_state_invalid`.
8. The state's subject must be the agent that signed the heartbeat
   (`authority_state_subject_mismatch`).
9. The state's lifetime must be within the configured cap
   (`authority_state_lifetime_too_long`).
10. If the validator holds a higher epoch for this issuer and this agent, it refuses with
    `authority_state_stale`.
11. If any held state for this agent is not active and is not replaced by this one (same
    issuer, epoch at least as high), it refuses with `authority_status_not_active`.
12. If this state is not active, it refuses with `authority_status_not_active`.
13. If the agent also sent its own epoch and it differs from the state's, it refuses with
    `authority_epoch_mismatch`.

**What the validator records.** For each pair of issuer and subject, the validator keeps the
highest epoch it has verified, with the state's digest, status and end time. It keeps the
record on disk, in the journal of section 3.9. It is never forgotten when the agent goes
idle. Only an operator's reset clears it, and the reset is logged.

**What goes into the voucher.** Four fields, all taken from the verified state:
`authorityStateDigest`, `authorityEpoch`, `authorityStatus` and `authorityIssuer`. They
appear all together or not at all. The voucher also carries `sessionId`. Its end time is
the earlier of the validator's own window and the state's end time.

**A newer state from anyone.** Anyone may push a newer state to the validator at
`POST /authority-state`. The body is at most 8 KiB, duplicate keys are refused, and pushes
are rate limited. A pushed state is kept only when it passes the size, issuer, signature, time window and
lifetime checks, and its epoch is not below the one held for its issuer and subject. Once a
state that is not active is held, the agent's vouchers are refused. A heartbeat may then
refer to a pushed state by its digest alone.

**The verifier's side.** A verifier with its own list of trusted authorities never learns
an epoch from a voucher. For each call:

1. It reads the voucher's four authority fields. If some are present and some are not, the
   voucher is malformed (`voucher_malformed`). A lone `authorityEpoch` with none of the
   others is an agent's own claim, and counts as no epoch.
2. It takes the authority state attached to the call. For an action whose tier needs
   fresh authority, with no state attached, it refuses with `authority_state_missing`.
3. If the state's issuer is not one it trusts, it refuses with
   `authority_issuer_untrusted`.
4. It verifies the state under that issuer's key, with its time window. The subject must
   be the caller. Otherwise it refuses with `authority_state_missing`.
5. It computes the state's digest. The voucher's `authorityStateDigest` and
   `authorityIssuer` must match it. Otherwise it refuses with
   `authority_state_digest_mismatch`.
6. It then uses the state's epoch and status in the freshness rule: for a sensitive
   action, a voucher under an epoch older than the highest epoch the verifier has verified
   itself is refused.

The three reasons `authority_state_missing`, `authority_state_digest_mismatch` and
`authority_issuer_untrusted` are the same text in every language binding.

### 3.13 How the three fit together

The session chain says which session is the agent's current one. The equivocation proof
turns a fork in that chain into evidence. Authority state by reference makes sure that the
voucher for the current session states the agent's standing from its authority, and never
from the agent.

They share the same heartbeat. The opening signs its predecessor and the authority digest
in one body. The lineage links and the authority state ride beside it as sidecars. The
validator's journal keeps heads, freezes and authority records together, and flushes them
before each answer.

### 3.14 Variations

**Verifier-side overlap check.** Vouchers carry `sessionId`. A verifier that sees vouchers
from several validators can notice two sessions of one agent that are live at the same
time, in the spirit of PAD-082's time-overlap rule, and flag them.

**Sharing proofs.** Validators, verifiers and registries may pass equivocation proofs to
each other. Since a proof checks with the agent's public key alone, the receiver does not
need to trust the sender.

**Other chain links.** The predecessor could name the previous session by a digest of its
opening, or carry both the id and a digest. The rule stays the same: two different
sessions after the same predecessor, under one key.

**Longer or shorter link windows.** The number of lineage links, the number of successions
kept per agent, and the caps on heads and freezes are tuning choices.

**A stricter lapse policy.** A deployment may require an operator's reset after every
lapse, or after a lapse longer than some time.

**Other uses of authority by reference.** The same pattern, sign a digest and carry the
credential beside the signed body, can bring any issuer-signed state into a voucher: a
risk rating, a compliance status or a spending limit.

**Other transports.** The heartbeat, the proof and the authority state are JSON. They can
travel over HTTP, a message queue or a local socket.

---

## 4. Prior Art Differentiation

A lot here builds on known ideas, and I do not claim them:

- **Double-signing detection in blockchain validator sets.** In proof-of-stake systems,
  two signed votes or blocks from one validator key for the same height and round are
  evidence anyone can check. The validator is then penalized ("slashed"). The shape of the
  evidence, two conflicting signed statements under one key, is the same shape as mine.
- **Conflicting entries in certificate transparency.** Public logs of certificates let
  monitors spot two certificates for one name, and two signed log views that cannot both
  be true. Again, signed statements that conflict are the evidence.
- **Hash-linked records**, where each entry names the one before, in logs, ledgers and the
  heartbeat chain of PAD-016.
- **Refresh token rotation with reuse detection**, where reuse of an old token revokes the
  whole family of tokens.
- **One active login per account**, where a new login ends the old one.
- **Trust on first use**, where the first key seen for a name is remembered.
- **Rollback protection with version counters**, where a client keeps the highest version
  it has seen and refuses an older one.
- **Write-ahead logging, fsync before acknowledging, and file locks.**
- **Delegated credentials with limits**, and marking a grant as not to be passed on.
- **Content-addressed references**, where a document is named by its digest.
- **PAD-016**, the Heartbeat Protocol, whose canary chain catches two senders inside one
  session.
- **PAD-082**, which finds a forked agent identity when two embodiment credentials place it
  in two robot bodies at overlapping times.

What I describe as different:

- **The chain is between sessions of an AI agent's heartbeats, and the agent signs it.**
  Each opening names the previous session id inside its signed body.
- **Equivocation is defined on openings only.** Two openings, same subject, same key, same
  predecessor, different session ids. Two heartbeats of one session never count, so
  resends, re-dated resends, audience changes and the next interval never freeze an honest
  agent.
- **Supersession is turned into detection.** A newer session stops the live one, the
  stopped agent raises an alarm and opens its own next session, and that next session
  completes the proof against a copy.
- **A lapse may be followed.** Missing heartbeats is not treated as evidence.
- **Lineage links** let a validator that missed sessions catch up from signed openings,
  with every step checked for a conflict.
- **A freeze scoped to the pair of DID and key**, never expiring, cleared only by key
  rotation, with the old key frozen for good.
- **An agent reads the proof against its own signing history**, and tells a copied key
  from its own lost track.
- **Agent-side write-ahead of the opening**, resend of an unconfirmed opening after a
  restart, and one lineage lock per identity.
- **Replicas as separate delegated identities** with grants that cannot be passed on, and
  proofs that apply along the delegation chain.
- **Rollout in three modes**, where report mode keeps no freeze.
- **Authority state by reference.** The heartbeat signs the digest of an issuer-signed
  state and carries the state as an unsigned sidecar. The validator verifies it under the
  key of the issuer it names, keeps the highest epoch per issuer and subject, and puts four
  authority fields into the voucher all together or not at all. The verifier checks the
  attached state itself and never learns an epoch from the voucher.

---

## 5. Technical Implementation

The open implementation of Vouch Protocol has a reference version of all three methods in
Python.

**Modules.**

- `vouch/heartbeat/lineage.py`: the session chain rules (`LineageRegistry`), the agent's lineage file
  (`AgentLineageStore`), the proof (`build_equivocation_proof`,
  `verify_equivocation_proof`, `proof_applies_to`) and the agent's reading of a freeze
  (`freeze_verdict`).
- `vouch/delegation/replica.py`: `issue_replica_identity` and the rule that refuses a chain past a
  replica grant.
- `vouch/status/authority.py`: `authority_state_digest`, `parse_authority_state_text`,
  `trusted_authority_keys`, and `verify_authority_state` with `trusted_authorities=` and
  `issuer_did=`.
- `vouch/heartbeat/session.py`, `scheduler.py` and `validator.py`: the heartbeat fields (`predecessor`, `authorityStateDigest`, and
  the sidecars `authorityState` and `lineage`), the validator's checks, and the scheduler's
  handling of `session_superseded` and `agent_frozen`.
- `vouch/guard`: the guard engine. A guard checks the attached authority state against
  `trusted_authorities`, takes equivocation proofs and their keys with the authority's
  facts (`AuthorityFacts`), and refuses an agent whose key is proven held twice.

**Validator service.**

- `GET /equivocations/{did}`: the proofs that froze an agent.
- `GET /lineage/{did}`: the agent's chain head, for a cold start.
- `POST /authority-state`: push a newer authority state.
- `POST /reset` with `new_key`: the key rotation that clears a freeze.
- `POST /reset` with `authority_issuer` (one DID, or `*`): drop authority records, logged.

**Command-line options of `vouch validator`.** `--trusted-authority DID=KEY` (or a
`did:key` alone), `--max-authority-state-seconds`, `--session-lineage off|report|enforce`
and `--lapse-requires-reset`.

**Refusal reasons.** `predecessor_mismatch`, `predecessor_lapsed`, `lineage_required`,
`agent_frozen`, `session_superseded`, `agent_equivocated`, `equivocation_key_unknown`,
`new_key_is_frozen`, `proof_genesis_openings`, `replica_chain_too_long`,
`authority_state_missing`, `authority_state_digest_mismatch`,
`authority_issuer_untrusted`, `authority_state_invalid`,
`authority_state_subject_mismatch`, `authority_state_lifetime_too_long`,
`authority_state_stale`, `authority_status_not_active`, `authority_epoch_mismatch` and
`voucher_malformed`.

**Test vectors.** `test-vectors/heartbeat-equivocation` holds one valid proof (two
sessions after one session) and eight that must fail: two sessions after genesis, the
same session's next interval, a resend that differs only in its audience, a re-dated
resend, a heartbeat signed by another key, different predecessors, a heartbeat that is not
an opening, and another subject. `test-vectors/authority-state` holds digest cases and
issuer-binding cases, including a state signed by a different trusted authority than the
one it names. Other language bindings can check themselves against these.

**Signatures.** Heartbeats and authority states use Ed25519 keys and `eddsa-jcs-2022` Data
Integrity proofs.

---

## 6. Claims Summary

Section 3 is the full disclosure. This section restates its main points in the same words.

**Method 1: the session chain**

1. The opening of each heartbeat session of an AI agent carries a `predecessor` field
   inside its signed body. It is `"genesis"` for the agent's first session, or the id of
   the session the agent ran before.
2. A validator keeps one chain head per agent DID: the session it last accepted an opening
   for, the key that signed it, and the opening. It also keeps, for recent predecessors,
   which session followed each one under which key.
3. A validator that has no head for a DID accepts any predecessor and records it.
4. An opening for the head's own session is a resend, and never a mismatch or a conflict.
5. An opening that names the head is accepted and becomes the new head.
6. An opening that names a live head supersedes it. The superseded session is refused from
   then on with `session_superseded`.
7. The agent told `session_superseded` reports it and opens a new session that names its
   own last session. If a copy already followed that session, the two openings form an
   equivocation proof.
8. A lapsed head may be followed. A validator may optionally require an operator's reset
   first (`predecessor_lapsed`).
9. An opening that names any other predecessor is refused with `predecessor_mismatch`,
   unless lineage links connect the head to it.
10. A heartbeat may carry up to four earlier signed openings as lineage links, outside its
    signed body. The validator checks each under the agent's DID and the current key,
    walks from its head to the named predecessor, and checks each step for a conflict
    before recording it.
11. A later heartbeat of a session may carry that session's own opening, for a validator
    that missed it.

**Method 2: the equivocation proof**

12. Two heartbeats form an equivocation when both are openings, name the same subject, are
    signed with the same key by a method of that DID for assertion, name the same
    predecessor session, and have different session ids. Two openings that both name
    `"genesis"` do not form one.
13. Two heartbeats of one session never form an equivocation: not a resend, a re-dated
    resend, a resend without its audience, or the next interval.
14. The proof is a JSON object with type `VouchHeartbeatEquivocation`, the agent DID and
    the two openings without their sidecar fields.
15. Anyone can check the proof with the agent's public key alone, in a fixed order: format,
    key, then for each heartbeat its shape, subject, signature method and purpose,
    signature and opening status, then same predecessor, then different session ids.
16. In enforce mode the validator freezes the agent for that key, refuses every heartbeat
    of the DID under that key with `agent_frozen` and the proof, and publishes the proof.
17. A verifier holding a valid proof refuses calls from that agent, and from any caller
    whose delegation chain contains a DID the proof holds for, each checked under its own
    key.
18. A freeze covers one pair of DID and key. It never expires. It is cleared only by a key
    rotation that names the new key, or by a new DID. The old key stays frozen. An
    authority's new state does not clear it.
19. An agent told it is frozen checks the proof against the digests of the openings it
    signed. It reads it as a copied key, its own lineage bug, or unproven, and reports it
    without restarting.

**Durability**

20. Before sending an opening, the agent writes the new head and the opening, marked
    pending, to its lineage file and flushes it to disk.
21. After a restart, the agent first sends any pending opening again, which the validator
    treats as a resend.
22. The agent holds one exclusive lock per DID on its lineage file. A second process with
    the same DID is refused at start.
23. An agent without its lineage file may ask a validator for its head.
24. The validator writes heads, successions, freezes with proofs, and authority records to
    a journal and flushes it before answering. Freezes never expire. Heads of listed agents
    are never dropped. Dropping the head of an unlisted agent is a lineage reset for it.
25. Several validators can serve one agent, and each keeps its own chain head.

**Replicas**

26. A copy of an agent that runs on purpose gets its own DID and a replica grant from the
    parent: a delegation grant naming the replica, marked `replicaOf` the parent, scoped no
    wider than the parent, with an end time and optionally a status entry for revocation.
27. Verifiers refuse a delegation chain that continues past a replica grant.
28. An equivocation proof against the replica or the parent refuses the replica's calls.
    The parent revokes a replica's grant on a proof against it.

**Rollout**

29. A validator runs session lineage in mode off, report or enforce. Report mode accepts
    every heartbeat, lists what enforce would refuse as warnings, and keeps no freeze and
    no supersede mark. Enforce mode refuses a new session without a predecessor with
    `lineage_required`.

**Method 3: authority state by reference**

30. A heartbeat signs the digest of an authority state as `authorityStateDigest` and
    carries the state as an unsigned sidecar, left out of the signature input and the
    content digests.
31. The digest is SHA-256 over the JCS form of the state without its proof, written in
    multibase multihash form. State text with duplicate keys is refused.
32. A validator is configured with trusted authorities, each a DID bound to one key. A
    state verifies only under the key trusted for the issuer it names. A `did:key` issuer
    verifies only under its own key.
33. The validator checks, in order: a pushed state by digest when none is carried; a
    missing state; a missing or differing signed digest; size; trusted issuer; signature
    and time window; subject; lifetime cap; stale epoch; a held state that is not active;
    this state not active; and an agent epoch that disagrees.
34. The validator keeps the highest verified epoch per issuer and subject, on disk, through
    idle periods, until an operator's logged reset.
35. Once a state has been seen for an agent, a heartbeat with none, or with an expired one,
    is refused with `authority_state_missing`.
36. Anyone may push a newer state to the validator. A held state that is not active refuses
    the agent's vouchers.
37. The voucher carries `authorityStateDigest`, `authorityEpoch`, `authorityStatus` and
    `authorityIssuer`, all from the verified state, all together or none. Its end time is
    no later than the state's.
38. The agent's own epoch is never recorded or put in a voucher.
39. A verifier refuses a voucher with some but not all four fields, and treats a lone
    `authorityEpoch` as no epoch.
40. A verifier checks the authority state attached to a call itself: trusted issuer,
    signature under that issuer's key, time window, subject equal to the caller, and a
    digest and issuer equal to the voucher's. Only then does it use the state's epoch and
    status. It never learns an epoch from a voucher.

**Together**

41. The opening signs its predecessor and its authority digest in one body. The lineage
    links and the authority state ride beside it. The validator keeps heads, freezes and
    authority records in one journal, written before each answer.

---

## Prior Art Declaration

I publish this document as a defensive disclosure to establish prior art as of the date
above. The methods are released under CC0 1.0 Universal and may be freely implemented. The
aim is to prevent patenting by any party, and to keep the methods available to the open
Vouch Protocol ecosystem and to the wider AI safety and agent identity communities.
