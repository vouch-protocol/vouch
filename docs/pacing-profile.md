# The Pacing Profile

**Status:** Draft specification (design)
**Applies to:** `vouch.profiles.pacing` (`census`, `restraint`, `recursion`, `prereg`, `custody`, `pace`, `fuse`, `redline`, `oversight`, `load_auth`, `dissent`, `disclosure`)
**Disclosures:** PAD-125 to PAD-135

## 1. Problem

A commitment to move at a particular pace is, today, a sentence in a document.
There is no artifact behind it. A party that slowed down cannot demonstrate it,
a party that did not cannot be shown to have carried on, and so every
participant's restraint is conditional on believing everyone else's. That is the
shape of a coordination problem that verification solves and rhetoric does not.

The technical question underneath it is narrow and stateable: how does a
mutually distrustful party prove it held to a limit, to another party that
cannot be allowed to see inside? Arms control answered a version of this with
safeguards and remote monitoring, which made restraint observable and therefore
survivable. There is no equivalent instrument for compute or for autonomous
development, and the absence is what keeps the conversation at the level of
declarations.

The second observation is what makes this a Vouch Protocol problem rather than
an adjacent one. Recursive self-improvement is not a single opaque event. It
runs through agents that read, write code, launch jobs, score results, and feed
the outcome back. Every step in that loop is an action taken under some
authority, which is the exact unit this protocol already signs, delegates,
budgets, and logs. The weights cannot be inspected. The loop can.

## 2. What each module answers

Each module answers one question that a coordinated pace requires and that no
party can settle on its own word.

**`census` and `restraint` (PAD-125): did anyone exceed a ceiling?** Accelerators
are enrolled with hardware-rooted device credentials, and the enrolled set is
committed as a census with published cardinality. Every device emits a signed
per-period record carrying an additively homomorphic commitment to its magnitude,
and the operator publishes an attestation of two predicates: no single workload
above the ceiling, and the period total within quota.

The property that matters is completeness rather than integrity. A signed report
over the workloads a party chose to disclose says nothing about the ones it
omitted. Here every enrolled device must contribute a record or be covered by a
signed decommission record, so omitting work requires omitting a device, and a
missing device fails the period. Absence becomes a dated event with an author.

Three disclosure modes verify through one entry point: open the aggregates, open
a sample, or hand a range proof to a registered backend. The homomorphic
commitments are Pedersen commitments over a 2048-bit MODP group, so per-workload
aggregates combine without opening the individual records. Each magnitude is a
whole number below 2^53.

The sample has to come from a seed the operator could not know while it was
still choosing its workloads and which records to log, or it could keep choosing
until the sample misses the one that matters. So the verifier picks a fresh seed
for every period (`new_sample_seed`, 32 random bytes) and keeps it to itself.
The seed must be random: its hash is public, so a seed someone can guess can be
found offline. A seed that is not unpadded base64url of at least 32 bytes is
refused. Before the period's first record, the verifier appends a commitment to
its trusted log (`seed_commitment(seed, period=...)`, which names the period and
a hash of the seed). When the period is over, the verifier fixes the head that
closes it and checks that every census device has its record or absence below
that head. Only then does it reveal the seed, and it reveals it by appending a
reveal entry to the same log (`seed_reveal(seed, period=...)`). The operator
samples from `sample_seed_for(seed, period=..., period_root=...)`.

`verify_restraint(..., sample_seed=seed, log=..., log_entries=...,
device_public_keys=...)` reads the verifier's own scan of the log: every entry
from index 0 up to the verifier's head, which must hash to that head's root
(`log_scan_mismatch` otherwise). It builds the period's records from the scan, so
the period root is the verifier's and not the operator's, and a second, different
record for one device is refused (`duplicate_device_record`). Records are
compared by their content, without the proof, so the same record logged twice
counts once. It then checks that the commitment sits below the period's first
record (`sample_seed_not_committed`, `sample_seed_committed_late`), that the same
seed was not committed for an earlier period in the log (`sample_seed_reused`),
that the reveal entry is in the log (`sample_seed_reveal_not_logged`), and that
every record and absence of the period sits below it
(`record_after_seed_reveal`), and draws the sample again. A record logged once
the seed was public could have been picked to suit the sample, so it never
counts. A verifier seed without the scan is refused
(`sample_seed_not_bound`). So is a seed fixed in the verifier's policy
(`sample_seed_static`): it is the same every period, so the operator knows it
after the first period it is revealed for.

This holds as long as the verifier keeps its side of it: a new random seed every
period, a scan that holds every log entry in full, the period checked complete
before the reveal, and the seed revealed only through the reveal entry. An entry
the scan holds only by its digest, or as JSON text that is not canonical, could
be a record the operator kept out of view, so the check refuses with
`log_scan_incomplete`. A seed reused in a log the verifier does not scan is not
caught.

The verifier states its own terms in a `RestraintPolicy`: the modes it accepts,
the smallest sample as a count (`min_sample_size`) and as a share of the period's
workloads (`min_sample_fraction`), the largest ceiling and quota it will accept
(`max_ceiling`, `max_quota`), and the proof backends it trusts
(`allowed_backends`). The share is 1 by default, so a sample opens every workload
until the verifier chooses a smaller share, and splitting the work into many small
workloads never shrinks what is opened. A verifier that accepts a share of one
half accepts that a single workload over the ceiling escapes a given period about
half the time. With no verifier seed, a sampled attestation is refused
(`sample_seed_not_supplied`) unless the policy sets `allow_operator_seed=True`.
The list of backends is empty by default, so an external proof is refused until
the verifier names a backend it trusts. The period total is always opened against
the quota.

**`recursion` (PAD-126): how far is this artifact from a human decision?** Every
artifact entering a pipeline carries a signed authorship credential. Human
distance is the minimum number of authorization hops to a credential signed by a
key of an attested human presence class. Derivation is non-decreasing, so an
artifact derived from another inherits at least its parent's distance plus one,
and repackaging does not reset it. A step runs only when the maximum distance
across its inputs is at or below a declared bound.

The bound is the control. Lowering it forces more human authorization edges into
the loop, and since each edge is a real signature over an exact digest by a key
under human custody, lowering it lengthens the loop by construction rather than
by policy.

**`prereg` (PAD-127): what was this step meant to do, and how was it going to be
judged?** One commitment fixes the configuration and the evaluation plan
together, before the step runs. A mandatory challenge window follows,
externally named authorities may object, and the scheduler recomputes the
configuration digest from the workload actually submitted before admitting it.
Fixing the evaluation plan before results exist is pre-registration, borrowed
from experimental practice and enforced by a digest rather than by convention.

**`custody` (PAD-128): does the operator's account agree with the provider's?** A
workload is admitted only against a signed mandate, and the provider that admits
it countersigns an allocation receipt. Two books kept by parties with different
interests are then reconciled into typed divergences: an unbacked declaration, an
undeclared allocation, a magnitude mismatch, an envelope breach. Each names both
entries and both signers, so it is attributable on its face.

**`pace` (PAD-129): how does a multilateral body slow things without stopping
them?** A quorum of distinct holder DIDs, taken from the verifier's own policy, endorses a pace epoch
carrying a continuous decay rate. Verifiers already evaluate authority as a
decaying function of time since anchoring; the epoch sets the rate. Raising it
shortens the half-life of every outstanding grant at once, so contraction reaches
grants the signer has never seen and needs no delivery to any of them. Thresholds
by consequence class mean the highest-consequence operations stop first.

The quorum endorses a state record with no subject, so its authority is confined
to modifying evaluation and does not extend to issuing or withholding identity.
Epochs are monotonic, and a verifier that has not seen a current epoch applies
the more conservative of the last known rate and a declared default, so silence
contracts authority instead of preserving it.

**`fuse` (PAD-130): how long must the world have to look at a capability step?**
The required interval is a monotone function of the measured increment over a
committed reference point, evidenced by a sequential delay function. Evaluation
is serial, so more parallel compute does not shorten it, which makes this the one
rate limit that does not get cheaper as the constrained party grows. The seed
combines the shared log root with the step's own registration digest, so it does
not exist before registration and cannot be precomputed, and every participant
seeds from the same log.

The shipped function is a checkpointed hash chain: strictly serial to evaluate,
segment-wise independent to verify. The `SequentialFunction` protocol is the
substitution point for a succinct verifiable delay function.

**`redline` (PAD-131): were the thresholds fixed before the results?** Each
threshold is committed under its own blinding value into a counted tree, and the
root is appended to a log before measurement. Priority rests on a log index the
verifier proves against a log it trusts, rather than on a number or a timestamp
the signer writes. (See "Order needs a trusted log" below.) Amendment stays possible through a
superseding commitment that names the prior one, so a threshold relaxed after a
result is visible as a dated amendment ordered after that result. Selective
reveal opens one threshold while the rest stay closed and the count stays
published.

**`oversight` (PAD-132): did oversight scale with capability?** Oversight work is
recorded as signed receipts naming the digests of the artifacts examined, weighted
by work class and by the performer's independence, and accumulated per period. A
step is authorized only when that measure stands in at least a committed ratio to
the step's compute measure. Receipts are consumed by nonce with partial
consumption, so the same work cannot support two steps, and per-class floors stop
the predicate being satisfied entirely from the cheapest class.

**`load_auth` (PAD-133): may these exact parameters still be run?** An identifier
is derived from the canonical tensor digest, so the parameters name themselves. A
quorum authorizes that identifier within an envelope, from an anchor time, at a
decay rate. A conforming runtime derives the identifier from what it is about to
load and re-checks while the parameters stay resident, attenuating the envelope
under the non-expansion rule as standing falls. A modified checkpoint yields a
different identifier, so authorizations do not transfer to it.

**`dissent` (PAD-134): can someone establish that they raised a concern without
paying the cost of raising it today?** The concern is canonicalized, sealed to an
escrow with X25519 and AES-GCM, and registered as a blinded commitment whose log
entry discloses neither content, subject, nor author. Release happens on a
declared condition, including a lapse in the author's own liveness chain. A
separately blinded subject tag lets independent registrations over the same
subject be counted, and that count can itself be a release condition, so
corroboration becomes available without any author going first.

**`disclosure` (PAD-135): how do rivals compare measurements when neither will go
first?** A signed round descriptor fixes the participants, schema, predicate, and
a closing log index. Commitments land before the index, proven against a log the
verifier trusts. The round closes when that log passes it, and only then does the reveal phase begin. Closure is a fact every
participant observes identically, so no coordinator is needed and no clock enters
the trust base. Each commitment covers the participant's DID and the descriptor
digest, so a rival cannot copy a commitment from the log and open it later. A
participant with several commitments is disqualified. A copied commitment opens
only for the participant whose DID it covers, so the copy is ignored: the copier
counts as not having committed, and the participant who opens it keeps its
place, wherever the copy sits in the log. The verifier passes every commitment
it read from the log to `collect_round`, in whatever form it was logged, since a
commitment it leaves out cannot disqualify anyone. A named participant with no in-round commitment is enumerated in
a signed closure record, so declining to take part carries information. The
ordinal variant commits differences against a descriptor-fixed reference, so
standing is established without levels.

## 3. Order needs a trusted log

Several checks turn on which of two records came first: a red line policy before
the measurement it governs, a disclosure commitment before its round closes, and a
pre-registration before its challenge window. A log index that a signer writes
into its own record shows nothing, because the signer can write any number.

So these checks take a log the verifier trusts. The verifier names the log by its
public key and its log identifier, and holds a current Signed Tree Head of its own
(`TrustedLog(public_key=..., log_id=..., head=...)`). The identifier is required,
because one key can sign heads for several logs, and an index in one log says
nothing about order in another. For the same reason `sign_tree_head` takes the
identifier as a required argument. The head is required too, and a check without
it refuses with `trusted_head_missing`. A head of size 0 pins nothing, so a check
against it refuses with `trusted_head_empty`. Every evidence head must be
consistent with the verifier's head and no larger than it, and every proven index
must sit below it, so a log that forked its history, before or after the
verifier's head, cannot place one record in each branch.

A record's place in the log comes from its signed form, never the credential
`id` its signer chose. Its position key (`position_key(record)`, also
`evidence_key`) is the SHA-256 of its canonical JSON with its proof kept, after
removing a proof `@context` that equals the document's. A proof may carry that
`@context` or leave it out without changing what was signed, so those two forms
share one place. An unsigned draft of a record, or the same content signed
again, has a place of its own, so logging a draft early never gives the signed
record an earlier place. Anyone can append a record again, so it can sit at
several indexes, and its place is the first of them. Which records are the same
record is still decided by content, the record without its proof
(`content_key`).

Every form that gives a record its place also counts as that record: the checks
that count operator policies, disclosure commitments and device records read a
proof `@context` equal to the document's as absent before they verify
(`signed_form`). Each record comes with evidence: its index in the log, a Signed
Tree Head from that log, and an inclusion proof (`log_evidence`), always for the
exact bytes that were logged. `scan_evidence` builds the evidence map from the
verifier's own read of the log, keyed by position, and keeps each record's first
index. The check compares the proven indexes, and the result's `ordering` is
`proven`. A pacing record shown with a proof `@context` is refused, since Vouch
Protocol never writes one there.

For a red line, `check_ordering(..., log=..., log_entries=...)` reads the
verifier's own scan of the log: every entry from index 0 up to the verifier's
head, which must hash to that head's root (`log_scan_mismatch` otherwise, and
`log_scan_not_supplied` without it). The policy and the measurement are placed at
their first index in the scan, and every entry between them is read from the
scan. The scan is only as good as what the verifier can read, so it must hold
every entry of the log in full. An entry before the measurement that it holds
only by its digest, or as JSON text that is not canonical, could be a policy or
an earlier copy of the measurement, and the check refuses with
`log_scan_incomplete`. Any policy signed with one of the operator's
keys in that range supersedes the shown one, whatever DID it names as its issuer,
and the check refuses with `policy_superseded_before_measurement`. Pass every key
that is valid for the operator's DID over the period as `operator_public_keys`;
`operator_public_key` is the one-key shorthand. Passing `operator_did` also
requires the shown policy to be issued under that DID
(`policy_operator_mismatch`). Without a trusted log and under
`allow_asserted_ordering`, the check reads the signers' own indexes from a
`policy_history` list instead.

Without a trusted log, an ordering check refuses with `ordering_not_proven`. A
verifier who accepts the signers' own numbers passes `allow_asserted_ordering=True`,
and the result's `ordering` is `asserted`.

Other inputs the verifier supplies: `chain_census(period=...)` names the period
the new census is for, `reconcile(mandate_public_key=...)` verifies the mandate
that binds the two books, `authorize_step(ledger=...)` debits the same ledger
`accumulate` used, and `concern_object(max_gap_seconds=...)` sets how long the
author's liveness chain may go quiet. The fuse increment is the operator's own
figure unless the verifier passes the one it expects. Author, custody and
oversight work classes are the signer's own labels.

## 4. Composition

The modules compose, and the composition is where the profile earns its keep. A
step registers its configuration and evaluation plan; the recursion ceiling bounds
how far its inputs stand from a human decision; the oversight ratio couples its
compute to attested review of those same artifacts; the red line policy that
judges its results was committed before the results existed; the sequential fuse
sets how long the world has before the result may be acted on; the census and the
provider ledger independently account for what it consumed; and the pace epoch in
force decides how much standing any of it still has by the time it runs.

`tests/test_pacing.py` exercises that whole path in one scenario, and each
mechanism separately against the attack its disclosure says it must resist.

## 5. What this does not do

Cryptography cannot verify a party that never enrols, so the first-mover problem
stays a political one. Device-level accounting depends on a hardware attestation
supply chain that no protocol controls. The range-proof mode is an extension
point with a registry, not a shipped proving system, and the two shipped modes
disclose aggregates rather than nothing. The sequential function shipped here is
a hash chain, whose verification cost is proportional to its evaluation cost even
though the segments are independent; a succinct verifiable delay function belongs
in that slot for large intervals. And completeness, meaning that the disclosed
population really is the whole population, is the hard part of the whole design:
everything else is comparatively easy.

## 6. Reference

```python
from vouch.profiles.pacing import (
    build_census, work_record, attest_restraint, verify_restraint,
    AuthorshipGraph, step_credential, check_step,
    register_step, issue_execution, check_admission,
    compute_mandate, AdmissionController, reconcile,
    pace_epoch, endorse_epoch, verify_epoch, effective_standing, permitted_classes,
    advancement_credential, check_advancement,
    commit_policy, publish_policy, open_threshold, verify_open,
    oversight_receipt, accumulate, check_ratio,
    identifier_for, load_authorization, check_load,
    concern_object, register_concern, evaluate_release,
    open_round, commit_measurement, collect_round, evaluate_predicate,
    TrustedLog, LogScan, read_log, log_evidence, scan_evidence, evidence_key,
    position_key, content_key, signed_form,
    new_sample_seed, seed_commitment, seed_reveal, sample_seed_for,
)
```

### Signatures

Every record carries an `eddsa-jcs-2022` proof. With `post_quantum=True` the signer
adds an `mldsa44-jcs-2024` proof over the same content (new in 5.1.0). A check takes
the ML-DSA key of each signer in `mldsa_keys={did: key}`, and then both proofs must
be good. With no ML-DSA key for a signer:

- a record with one proof is checked by that proof, as in 5.0.0, and the log says so
  once for each signer;
- a record with both proofs is refused with `mldsa_key_missing`, because one of them
  can't be checked.

`require_post_quantum=True` refuses every record with one proof
(`post_quantum_required`). `require_post_quantum=False` lets the Ed25519 proof decide
when no ML-DSA key is given. A `TrustedLog` takes the log's `mldsa_public_key` the
same way, for the signed head.

### Running it as a service

**Keep state over a restart.** These objects live in memory. Save their state and pass it back when your service starts again:

- `AdmissionController`: save `tally` and `admitted`, so the custody total carries on.
- `NonceLedger`: save `remaining` and `consumed`, so a spent receipt stays spent.
- `LivenessChain`: save `commitment` and `last_seen`. A new chain has had no sign of life yet, so it cannot lapse. To count the author's silence from the registration, start it with `LivenessChain(last_seen=registered_at)`.

Saved state of the wrong shape, or totals that do not add up, are refused with a `PacingError`.

**Threads may share one `AdmissionController` or one `NonceLedger`.** Every admission is counted. `authorize_step` checks the ratio and the class floors and spends the receipts in one go. If another step spent part of the same receipts in between, a step that the rest no longer covers is refused, and nothing is spent.

**The pace in force is the same in any order.** When several pace records carry one epoch number, `select_epoch` takes the faster rate for each class. Run `verify_epoch` on every record first. Pass the record it gave you last time as `last_accepted`, and it stays in force until a higher number replaces it.

**A grant counts from its start.** `effective_standing` is 0.0 before `anchored_at`. `check_load` refuses a load before `anchoredAt` with the reason `not_yet_anchored`.

**A sign of life is dated by your own clock.** Give `pulse` the time your service got it. A time with no timezone, or one more than two minutes ahead of your clock, is refused with a `PacingError`, and the chain stays as it was.

**Equal values share a place.** When several participants share the highest value, `evaluate_predicate` gives `None` as the result and names them all in `tied`.

`human_distance` measures a chain of artifacts of any length.
