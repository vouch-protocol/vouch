# Pacing Profile Reference

The Pacing Profile lets one party prove it kept to an agreed pace of autonomous
system development. The other party can't see inside, so the proof has to stand
on signed records and checks anyone can run.

Picture two labs that agree to slow down together. Each wants proof the other
really did. The Pacing Profile is a set of verification tools for that.

- It lives in `vouch.profiles.pacing`. Every part of it is in every language since 5.0.0.
- The design document is `docs/pacing-profile.md` in the repository.
- The disclosures are PAD-125 to PAD-135.

Install it with `pip install "vouch-protocol[pacing]"`.

Every record is an ordinary Vouch Protocol credential, signed over
JCS-canonicalized JSON. So a pacing record verifies the same way as any other
credential. It needs no new proof type.

**Two signatures, new in 5.1.0.** A pacing record can carry an ML-DSA signature
beside its Ed25519 one, as credentials do since 5.0.0. ML-DSA is made to hold up
against quantum computers.

- **Signing.** A record gets one Ed25519 signature unless you ask for two. Pass
  `post_quantum=True` for both. The signer needs an ML-DSA key.
- **Checking.** Give each signer's ML-DSA key with `mldsa_keys={did: key}`, next to
  the Ed25519 key you already pass. Then both signatures must be good. A signer
  prints the key with `vouch whoami --mldsa-key`.
- **With no ML-DSA key.** A record with one signature is checked as in 5.0.0, and
  the log says so once for each signer. A record with two signatures is refused
  with `mldsa_key_missing`, because one of them can't be checked.
- **Always both.** `require_post_quantum=True` refuses every record with one
  signature, with `post_quantum_required`.
- **Records made with 5.0.0** have one signature and still work.
- **Other languages.** TypeScript and the core take `postQuantum`, `mldsaKeys` and
  `requirePostQuantum`, and Go takes `PostQuantum`, `MLDSAKeys` and
  `RequirePostQuantum`. C++, .NET, Java and Swift take the keys as JSON, such as
  `{"mldsaKeys": {"did:web:lab.example": "u..."}}`. In Rust, use
  `WithPostQuantum(&signer)` to sign and `PostQuantumCheck` to check.

The signed head of a public log can have both signatures too. Give `TrustedLog` the
log's `mldsa_public_key`, and it needs both.

Import from the package: `from vouch.profiles.pacing import ...`. Shared names:
`PacingError`, `PACING_CONTEXT_V1`.

## Order needs a trusted log

Several checks depend on which of two records came first. For example:

- a red line policy before the measurement it governs
- a disclosure commitment before its round closes
- a pre-registration before its challenge window

A signer can't prove order by writing a number into its own record. It could
write any number. So these checks use a log the verifier trusts: an append-only
list where each entry gets a fixed position.

**Naming the log.** The verifier names the log by its public key and its log
identifier, and holds a current Signed Tree Head of its own (a signed snapshot of
the log's size and contents): `TrustedLog(public_key=..., log_id=..., head=...)`.

- The identifier is required. One key can sign heads for several logs, and an
  index in one log says nothing about order in another. So
  `sign_tree_head(log_signer, log, log_id=...)` needs it too.
- The head is required too. Without it a check refuses with
  `trusted_head_missing`. A head of size 0 pins nothing, so a check against it
  refuses with `trusted_head_empty`.

**Evidence for each record.** Each record comes with its index in the log, a
Signed Tree Head from that log, and an inclusion proof:
`log_evidence(log, index, tree_head)`. The evidence is always for the exact bytes
that were logged.

- Every evidence head must be consistent with the verifier's head and no larger
  than it.
- Every proven index must sit below the verifier's head.

That way a log that forked its history, before or after the verifier's head,
can't place one record in each branch. Pass `trusted_head=` to `log_evidence` to
attach the consistency proof.

**Where a record sits.** A record's place in the log comes from its signed form,
never from the credential `id` its signer chose.

- Its position key (`position_key(record)`, also `evidence_key`) is the SHA-256 of
  its canonical JSON with its proof kept, after removing a proof `@context` that
  equals the document's.
- A proof may carry that `@context` or leave it out without changing what was
  signed. So those two forms share one place.
- An unsigned draft of the record, or the same content signed again, has a place
  of its own. Logging a draft early never gives the signed record an earlier
  place.
- Anyone can append a record again, so it can sit at several indexes. It counts
  at the first one. An evidence map may hold a list of evidence for one record,
  and the lowest proven index wins.
- `scan_evidence(log, entries, tree_head)` builds the map from the verifier's own
  read of the log, keyed by position, and keeps each record's first index.

**Which records are the same.** Every form that gives a record its place also
counts as that record. The checks that count policies, commitments and device
records read a proof `@context` equal to the document's as absent before they
verify (`signed_form`). Whether two records are the same record is decided by
content: the record without its proof (`content_key`).

The check then compares the proven indexes, and the result's `ordering` is
`"proven"`. A pacing record shown with a proof `@context` is refused, since
Vouch Protocol never writes one there.

**Checks that read a whole range.** Some checks must see every entry in a range.
They take the verifier's own scan of the log instead: `log_entries`, every entry
from index 0 up to the verifier's head.

- The scan must hash to that head's root. Otherwise the check fails with
  `log_scan_mismatch`, or `log_scan_not_supplied` without a scan.
- `read_log(trusted, entries)` builds that `LogScan`.
- The red line check and sampled restraint read it.
- The verifier must hold every entry in full. An entry held only by its digest,
  or a JSON object logged as text that isn't canonical, could be any record. The
  scan marks it as opaque, and a check that needs that part of the log refuses
  with `log_scan_incomplete`.

**Without a trusted log**, an ordering check refuses with `ordering_not_proven`.
A verifier who accepts the signers' own numbers passes
`allow_asserted_ordering=True`. The result's `ordering` is then `"asserted"`, so
the weaker basis stays visible.

## What each module answers

Each module answers one question that a shared pace needs and that no party can
settle on its own word.

| Module | PAD | Question | Main names |
|---|---|---|---|
| `census`, `restraint` | 125 | Did anyone exceed a compute ceiling? | `build_census`, `enroll_device`, `decommission_device`, `chain_census`, `work_record`, `workload_commitment`, `attest_restraint`, `verify_restraint`, `new_sample_seed`, `seed_commitment`, `seed_reveal`, `sample_seed_for`, `sample_workloads`, `build_openings`, `register_proof_backend`, `Census`, `PeriodAccounting` |
| `recursion` | 126 | How many autonomous steps sit between this artifact and a human decision? | `AuthorshipGraph`, `authorship_credential`, `human_review`, `step_credential`, `check_step`, `max_human_distance` |
| `prereg` | 127 | What was this step meant to do, and how will it be judged? | `register_step`, `registration_digest`, `object_to_step`, `issue_execution`, `check_admission`, `publish_results`, `check_results` |
| `custody` | 128 | Does the operator's compute account agree with the provider's? | `compute_mandate`, `allocation_receipt`, `declared_ledger`, `provider_aggregate`, `reconcile`, `AdmissionController`, `Divergence` |
| `pace` | 129 | How does a multilateral body slow things down without stopping them? | `pace_epoch`, `endorse_epoch`, `verify_epoch`, `select_epoch`, `effective_lambda`, `effective_standing`, `half_life_seconds`, `permits`, `permitted_classes`, `QuorumPolicy` |
| `fuse` | 130 | How long must the world have to look at a capability step? | `required_steps`, `derive_seed`, `advancement_credential`, `check_advancement`, `stage_unlock`, `CheckpointedHashChain`, `SequentialFunction` |
| `redline` | 131 | Were the safety thresholds fixed before the results were known? | `Threshold`, `commit_policy`, `publish_policy`, `measurement_record`, `open_threshold`, `verify_open`, `check_ordering`, `verify_amendment_chain`, `PolicyCommitment` |
| `oversight` | 132 | Did oversight scale with capability? | `oversight_receipt`, `accumulate`, `authorize_step`, `check_ratio`, `verify_authorization`, `NonceLedger`, `Accumulation` |
| `load_auth` | 133 | May these exact parameters still be run? | `canonical_tensor_digest`, `derive_weight_identifier`, `identifier_for`, `load_authorization`, `endorse_authorization`, `runtime_attestation`, `check_load`, `attenuate_envelope`, `is_attenuation`, `LoadDecision` |
| `dissent` | 134 | Can someone establish they raised a concern without paying the cost today? | `concern_object`, `seal_concern`, `unseal_concern`, `escrow_keypair`, `register_concern`, `subject_tag`, `evaluate_release`, `verify_release`, `LivenessChain`, `Registration` |
| `disclosure` | 135 | How do rivals compare measurements when neither goes first? | `open_round`, `commit_measurement`, `reveal_measurement`, `collect_round`, `closure_record`, `evaluate_predicate`, `RoundState` |

## How each one works

### census and restraint

This proves no one went over a compute ceiling, without showing every workload.

**The census.** Accelerators (the chips that do the compute) are enrolled with
hardware-rooted device credentials. The enrolled set is committed as a census
with a published count.

**Per-period records.** Each device signs a record for each period. The record
carries a commitment to how much work it did: an additively homomorphic
commitment (Pedersen, over a 2048-bit MODP group). In plain words, it's a sealed
number that can be added to other sealed numbers without opening them. Each
amount is a whole number below 2^53.

**The attestation.** The operator publishes an attestation of two things:

- no single workload is above the ceiling
- the period total is within quota

Every enrolled device must give a record or be covered by a signed decommission
record. So leaving work out means leaving a device out, and a missing device
fails the period.

**Three ways to check.** `verify_restraint` is one entry point for three
disclosure modes:

- open the totals
- open a sample
- hand a range proof to a backend registered with `register_proof_backend`.
  In the other languages, `verifyRestraint` gives back a `proofCheck`. Run your
  range-proof checker on its `proof` and `params`, then call again with
  `proofResults` set to `{ [key]: answer }`. An answer counts only for that
  proof and those numbers.

**How the sample seed works.** The sample comes from a one-time seed the operator
couldn't know while it was still choosing its workloads and which records to log.
In order:

1. The verifier picks a fresh random seed for each period (`new_sample_seed`, 32
   random bytes) and keeps it to itself. A seed that isn't unpadded base64url of
   at least 32 bytes is refused.
2. Before the period's first record, the verifier appends a commitment to its
   trusted log: `seed_commitment(seed, period=...)`, which holds the period and a
   hash of the seed.
3. When the period is over, the verifier fixes the head that closes it. It checks
   that every census device has its record or absence below that head.
4. Only then does it reveal the seed, by appending a reveal entry to the same log:
   `seed_reveal(seed, period=...)`.
5. The operator samples from `sample_seed_for(seed, period=..., period_root=...)`.

**What the check does.** This call builds the period's records from the
verifier's own scan of the log, so the period root is the verifier's:

`verify_restraint(..., sample_seed=seed, log=..., log_entries=..., device_public_keys=...)`

- A second, different record for one device is refused
  (`duplicate_device_record`). Records are compared by content, so the same
  record logged twice counts once.
- The commitment must sit below the period's first record
  (`sample_seed_not_committed`, `sample_seed_committed_late`).
- The same seed must not have been committed for an earlier period in the log
  (`sample_seed_reused`).
- The reveal entry must be in the log (`sample_seed_reveal_not_logged`).
- Every record and absence of the period must sit below it
  (`record_after_seed_reveal`).

Then it draws the sample again. A record logged once the seed was public never
counts.

- A verifier seed without the scan is refused (`sample_seed_not_bound`).
- A seed fixed in the policy is refused (`sample_seed_static`), because the
  operator knows it after the first period it's revealed for.

This holds while the verifier keeps its side: a new random seed every period, a
scan that holds every entry in full (`log_scan_incomplete` otherwise), the period
checked complete before the reveal, and the seed revealed only through the reveal
entry.

**The verifier's terms.** The verifier states its own terms with a
`RestraintPolicy`:

- the modes it accepts
- the smallest sample as a count (`min_sample_size`)
- the smallest sample as a share of the period's workloads
  (`min_sample_fraction`). The default is every workload, so splitting the work
  into many small workloads doesn't shrink what's opened.
- the largest ceiling and quota it will accept (`max_ceiling`, `max_quota`)
- the proof backends it trusts (`allowed_backends`)

With no verifier seed, a sampled attestation is refused
(`sample_seed_not_supplied`), unless the policy sets `allow_operator_seed=True`.
The result then reports its seed basis as operator-chosen.

`allowed_backends` is empty by default, so an external proof is refused until the
verifier names a backend it trusts. The period total is always opened against the
quota.

`chain_census` takes the `period` the new census is for, so every decommission
must name that period.

### recursion

This counts how many automatic steps sit between an artifact and a human
decision.

- Each artifact entering a pipeline carries a signed authorship credential.
- Human distance is the smallest number of authorization hops to a credential
  signed by a key of an attested human presence class.
- It never goes down along a derivation. A derived artifact has at least its
  parent's distance plus one.
- A step runs only when the largest distance across its inputs is at or below a
  declared bound.

The author and custody classes are the signer's own claims. Lowering the bound
forces more human signatures into the loop.

### prereg

This fixes what a step is meant to do, and how it will be judged, before it runs.

1. One commitment fixes the step's configuration and its evaluation plan together,
   before the step runs.
2. A mandatory challenge window follows. Named authorities may object.
3. Before admitting the workload, the scheduler recomputes the configuration
   digest from the workload actually submitted.

Objections, executions and results bind to `registration_digest`: the
registration's content without its proof. So an objection holds against every
form of the registration.

### custody

This checks that the operator's compute account agrees with the provider's.

- A workload is admitted only against a signed mandate.
- The provider countersigns an allocation receipt.
- The operator's declared ledger and the provider's totals are reconciled into
  typed divergences: an unbacked declaration, an undeclared allocation, a
  magnitude mismatch, an envelope breach. Each one names both entries and both
  signers.

`reconcile` takes the mandate with `mandate_public_key`. So the mandate is
verified and bound to the ledger and the receipts, and each provider's own
sub-envelope is checked.

### pace

This lets a group of parties slow things down without stopping them.

- A quorum of distinct holder DIDs, taken from the verifier's own policy, endorses
  a pace epoch. The epoch carries a continuous decay rate.
- Raising the rate shortens the half-life of every outstanding grant at once. No
  grant is revoked, and nothing has to be delivered to the grant holders.
- Thresholds by consequence class mean the highest-consequence operations stop
  first.
- Epochs only move forward.
- A verifier that hasn't seen a current epoch applies the more cautious of the
  last known rate and a declared default.

### fuse

This sets how long the world gets to look at a capability step before it can be
acted on.

- The required wait grows with the measured increment over a committed reference
  point.
- The wait is proven by a sequential delay function. It has to be worked through
  one step at a time, so more parallel compute doesn't shorten it.
- The seed combines the shared log root with the step's registration digest, so
  it can't be worked out ahead of time.
- The increment is the operator's own figure, unless the verifier passes the one
  it expects.

The shipped function is `CheckpointedHashChain`. `SequentialFunction` is the
protocol to implement for a different delay function.

### redline

This proves the safety thresholds were fixed before the results were known.

**Committing.** Each threshold is committed under its own blinding value into a
counted tree. The root is appended to a log before measurement. Order is decided
by log index, proven against the verifier's trusted log (see "Order needs a
trusted log").

**Amending.** An amendment is a new commitment that names the one it replaces. So
a threshold relaxed after a result shows up as a dated amendment.

**Checking order.** With a trusted log, `check_ordering` reads the verifier's own
scan (`log_entries`):

- The policy and the measurement are placed at their first index in it.
- Every entry between them is read from it.
- An entry before the measurement that the verifier holds only by its digest, or
  as JSON text that isn't canonical, could be a policy or an earlier copy of the
  measurement. The check refuses with `log_scan_incomplete`.
- Any policy signed with one of the operator's keys in that range, under whatever
  issuer DID, makes it refuse with `policy_superseded_before_measurement`.

Pass every key that is valid for the operator's DID over the period as
`operator_public_keys` (`operator_public_key` is the one-key shorthand). Pass
`operator_did=` to require the shown policy to be issued under the DID the
verifier expects (`policy_operator_mismatch`).

Without a log and under `allow_asserted_ordering=True`, it reads the signers' own
indexes from a `policy_history` list instead.

**Opening one threshold.** `open_threshold` reveals one threshold while the rest
stay closed and the count stays published.

### oversight

This proves oversight grew along with capability.

- Oversight work is recorded as signed receipts that name the digests of the
  artifacts examined.
- Receipts are weighted by work class and by how independent the performer is.
- A step is authorized only when the oversight built up stands in at least a
  committed ratio to the step's compute.
- Receipts are used up by nonce (a one-time number), so the same work can't
  support two steps. `authorize_step` takes the same `ledger` that `accumulate`
  used and debits it. A receipt that appears again counts once.
- Per-class floors stop the cheapest class from meeting the ratio alone.

The work class and the independence label are the performer's own labels.

`verify_authorization` re-checks a published authorization against the ratio in
force. Each figure (`oversightMeasure`, `computeMeasure`, `requiredRatio`) and
the expected ratio must be a plain number, finite and zero or more. Anything
else is refused with `oversight_ratio_not_met`: text (even "5.0" or digits from
another script), a boolean, null, NaN, an infinity or a negative number. Since
5.1.0 a figure that is left out is refused the same way, and a record that does
not reach its own `classFloors` is refused with `class_floor_not_met`.

Pass `expected_step` (new in 5.1.0) to say which step you mean. A permission for
another step is refused with `wrong_step`.

### load_auth

This checks whether these exact model parameters may still be run.

1. An identifier is derived from the canonical tensor digest, so the parameters
   name themselves.
2. A quorum authorizes that identifier within an envelope, from an anchor time, at
   a decay rate.
3. A runtime derives the identifier from what it's about to load and calls
   `check_load`. It calls it again while the parameters stay loaded.

A modified checkpoint gets a different identifier, and the authorization doesn't
carry over.

### dissent

This lets someone prove they raised a concern, without paying the cost of going
public today.

1. A concern is canonicalized and sealed to an escrow with X25519 and AES-GCM.
2. It's registered as a blinded commitment. The log entry reveals no content,
   subject or author.
3. It's released on a declared condition. One condition is a lapse in the
   author's own liveness chain, for which `concern_object` takes
   `max_gap_seconds`.

A separately blinded subject tag lets independent registrations on the same
subject be counted. That count can be a release condition.

### disclosure

This lets rivals compare measurements when neither wants to go first.

1. A signed round descriptor fixes the participants, the schema, the predicate
   and a closing log index.
2. Commitments land before that index, proven against the verifier's trusted log.
3. The round closes when that log passes the index. Only then do reveals begin.

Everyone sees the close the same way, so no coordinator or clock is needed. A
named participant with no in-round commitment is listed in a signed closure
record.

**Copies and duplicates.**

- Each commitment covers the participant's DID and the descriptor digest. So a
  rival's commitment can't be copied from the log and opened later.
- A participant with several commitments is disqualified (`duplicate_commitment`),
  and its reveal doesn't count.
- A copied commitment opens only for the participant whose DID it covers, so the
  copy is ignored (`copied_commitment`). The copier counts as not having
  committed. The participant that opens the value keeps it wherever the copy sits
  in the log.
- Evidence is keyed by `evidence_key`, the record's signed form. So an unsigned
  draft logged before the close never places a commitment in the round, and two
  forms of one signed commitment are one commitment.

Pass every commitment read from the log to `collect_round`. One that's left out
can't disqualify anyone.

### Restarts, threads and shared places

**Keep state over a restart.** These objects live in memory. Save their state
and pass it back when your service starts again:

- `AdmissionController`: save `tally` and `admitted`, so the custody total
  carries on.
- `NonceLedger`: save `remaining` and `consumed`, so a spent receipt stays
  spent.
- `LivenessChain`: save `commitment` and `last_seen`. A new chain has had no
  sign of life yet, so it cannot lapse. To count the author's silence from the
  registration, start it with `LivenessChain(last_seen=registered_at)`.

Saved state of the wrong shape, or totals that do not add up, are refused with a
`PacingError`.

In the other languages the same state goes in and comes back out of each call.
`admitWorkload` takes and returns `tally` and `admitted`,
`authorizeOversightStep` returns the new oversight `ledger`, and
`livenessChain` gives a `chain` with its `commitment` and `lastSeen`. Save what
comes back and pass it to the next call.

**Threads may share one `AdmissionController` or one `NonceLedger`.** Every
admission is counted. `authorize_step` checks the ratio and the class floors and
spends the receipts in one go. If another step spent part of the same receipts
in between, a step that the rest no longer covers is refused, and nothing is
spent.

**The pace in force is the same in any order.** When several pace records carry
one epoch number, `select_epoch` takes the faster rate for each class. Run
`verify_epoch` on every record first. Pass the record it gave you last time as
`last_accepted`, and it stays in force until a higher number replaces it.

**A grant counts from its start.** `effective_standing` is 0.0 before
`anchored_at`. `check_load` refuses a load before `anchoredAt` with the reason
`not_yet_anchored`.

**A sign of life is dated by your own clock.** Give `pulse` the time your
service got it. A time with no timezone, or one more than two minutes ahead of
your clock, is refused with a `PacingError`, and the chain stays as it was.

**Equal values share a place.** When several participants share the highest
value, `evaluate_predicate` gives `None` as the result and names them all in
`tied`.

`human_distance` measures a chain of artifacts of any length.

## How they compose

Here's how the pieces fit around one step:

1. The step registers its configuration and evaluation plan (`prereg`).
2. The recursion bound limits how far its inputs stand from a human decision
   (`recursion`).
3. The oversight ratio ties its compute to attested review of those same artifacts
   (`oversight`).
4. The red line policy that judges its results was committed before the results
   existed (`redline`).
5. The fuse sets how long the world has before the result may be acted on
   (`fuse`).
6. The census and the provider ledger account for what it used (`census`,
   `custody`).
7. The pace epoch in force decides how much standing any of it has when it runs
   (`pace`, `load_auth`).

`tests/test_pacing.py` runs the whole path in one scenario.

## Minimal example: commit red lines before the results

This runs against the real API. In order:

1. The operator commits two thresholds and logs the commitment.
2. An evaluator logs a result later.
3. The verifier trusts the log by its key, opens one threshold, and checks that
   the policy came before the result.

```python
from vouch import Signer, generate_identity
from vouch.accountability.transparency import TransparencyLog, sign_tree_head
from vouch.profiles.pacing import (
    Threshold, commit_policy, publish_policy, open_threshold, verify_open,
    measurement_record, check_ordering, TrustedLog,
)

def principal(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer.from_keypair(kp)

operator_kp, operator = principal("operator.example.com")
evaluator_kp, evaluator = principal("evaluator.example.org")
log_kp, log_signer = principal("log.example.net")   # the append-only log the verifier trusts
LOG_ID = "https://log.example.net/pacing"           # the name every tree head of that log carries
log, entries = TransparencyLog(), []                # the log, and the records it holds in order

def append(record):
    entries.append(record)
    return log.append(record)

policy = commit_policy([
    Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt"),
    Threshold("autonomy", "autonomy-days", ">=", 30.0, "narrow"),
])
published = publish_policy(operator, policy)
append(published)                                   # the operator logs the commitment first

result = measurement_record(
    evaluator, measurement="cyber-uplift", value=0.52, subject_of_measurement="model-x",
)
append(result)                                      # the evaluator logs the result later

head = sign_tree_head(log_signer, log, log_id=LOG_ID)   # the log signs its current state
trusted = TrustedLog(public_key=log_kp.public_key_jwk, log_id=LOG_ID, head=head)

reveal = open_threshold(policy, "cyber")
print(verify_open(reveal, published, operator_kp.public_key_jwk))   # [] means it verifies
reasons = check_ordering(
    published, result, operator_kp.public_key_jwk, evaluator_kp.public_key_jwk,
    log=trusted,
    log_entries=entries,                            # the verifier's own read of the log, checked against the head
    operator_did=operator.get_did(),                # the operator the verifier expects
)
print(reasons, reasons.ordering)                    # [] proven
```

It prints `[]` and then `[] proven`. The verify functions return a list of
failure reasons. An empty list means the check passed. The `ordering` on the
result says how the order was established.

## Step-by-step guide

There's a full walkthrough of every pacing check, in the order a lab, an auditor
and a regulator would run them, with real output:
https://github.com/vouch-protocol/vouch/blob/main/docs/guides/pacing-profile-guide.md.
The script behind it is examples/pacing/pacing_walkthrough.py.

## Notes for answering

- Pace records and load permission (`paceEpoch`, `PaceKeeper`, `checkLoad` and
  the rest) are in every language since 5.0.0.
- So is the device census (`enrollCensusDevice`, `decommissionCensusDevice`,
  `buildCensus`, `chainCensus`, `censusDeviceDids`), each in the language's own
  style. A record that was changed, signed by another key, or given twice is
  refused, and the reason says which.
- The other checks are in every language too, new in 5.0.0: ordering
  (`provePosition`), the pipeline bound (`checkPipelineStep`), the sequential
  delay (`checkAdvancement`), sealed concerns (`registerConcern`), registered
  steps (`decideStepAdmission`), safety lines (`checkRedlineOrdering`), two sided
  disclosure (`collectDisclosureRound`), oversight (`authorizeOversightStep`),
  compute custody (`admitWorkload`) and proof of restraint (`attestRestraint`).
  Each uses the language's own style and the same refusal words as Python. A
  function that makes a signed record takes your signer.
- To see three of the checks run, point people to the pacing demo,
  https://vouch-protocol.org/demos/pacing/. It shows a wait before a step up in
  capability, safety thresholds fixed before testing, and enough human review
  behind a step, all in the browser through `limitsRules` in the WebAssembly
  core (from 5.0.0). The script behind it is
  examples/demos/pacing.py.
- The MCP signer checks the same three (new in 5.1.0): `pacing_check_advancement`,
  `pacing_verify_threshold` and `pacing_verify_oversight`. Each trusts the keys
  the caller supplies: the Ed25519 key, and the ML-DSA key if there is one. `pacing_verify_oversight` needs the
  signed reviews and the reviewers' keys. It checks them and adds the hours again.
  With `operator_figures_only=True` it checks only the operator's own figures, and
  the answer says so.
- These are verification tools. The checks run wherever a verifier chooses to run
  them.
- Ordering checks need a trusted log with the verifier's own head, or the explicit
  `allow_asserted_ordering=True`, which marks the ordering as asserted. The red
  line check and sampled restraint also need the verifier's own scan of that log
  (`log_entries`).
- Records are told apart by their content (the credential without its proof). So
  a second form or a resend of one signed record is the same record. Their place
  in the log comes from their signed form, so an unsigned draft never gives a
  record an earlier place.
- A verifier must hold every log entry in full. A scan with an entry held only by
  its digest refuses with `log_scan_incomplete` where that entry matters.
- Device keys and hardware attestations in a census are carried and signed.
  Whether every real device is enrolled rests on checking that evidence elsewhere.
  Author classes, custody classes and oversight work classes are the signer's own
  labels.
- The `SequentialFunction` slot and the `register_proof_backend` registry are the
  extension points for a different delay function and for range proofs.
- Where to read more: `docs/pacing-profile.md` and PAD-125 to PAD-135 in
  `docs/disclosures/`.
