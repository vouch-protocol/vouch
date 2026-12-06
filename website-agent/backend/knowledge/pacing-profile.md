# Pacing Profile Reference

The Pacing Profile is a set of verification primitives for proving that a party held to an agreed pace of autonomous system development, to another party that cannot see inside. It lives in `vouch.profiles.pacing` (Python only). The design document is `docs/pacing-profile.md` in the repository; the disclosures are PAD-125 to PAD-135.

Install it with `pip install "vouch-protocol[pacing]"`.

Every record is an ordinary Vouch Protocol credential with an `eddsa-jcs-2022` Data Integrity proof over JCS-canonicalized JSON. A pacing artifact verifies through the same path as any other credential and needs no new proof type.

Import from the package: `from vouch.profiles.pacing import ...`. Shared names: `PacingError`, `PACING_CONTEXT_V1`.

## Order needs a trusted log

Several checks turn on which of two records came first: a red line policy before the measurement it governs, a disclosure commitment before its round closes, a pre-registration before its challenge window. A log index a signer writes into its own record shows nothing, because the signer can write any number. So these checks take a log the verifier trusts. The verifier names the log by its public key and its log identifier, and holds a current Signed Tree Head of its own (`TrustedLog(public_key=..., log_id=..., head=...)`). The identifier is required, because one key can sign heads for several logs and an index in one log says nothing about order in another, so `sign_tree_head(log_signer, log, log_id=...)` needs it too. The head is required as well: without it a check refuses with `trusted_head_missing`, and a head of size 0 pins nothing, so a check against it refuses with `trusted_head_empty`. Each record comes with evidence: its index in the log, a Signed Tree Head from that log, and an inclusion proof (`log_evidence(log, index, tree_head)`), always for the exact bytes that were logged. Every evidence head must be consistent with the verifier's head and no larger than it, and every proven index must sit below it, so a log that forked its history, before or after the verifier's head, cannot place one record in each branch (pass `trusted_head=` to `log_evidence` to attach the consistency proof). A record's place in the log comes from its signed form, never from the credential `id` its signer chose. Its position key (`position_key(record)`, also `evidence_key`) is the SHA-256 of its canonical JSON with its proof kept, after removing a proof `@context` that equals the document's. A proof may carry that `@context` or leave it out without changing what was signed, so those two forms share one place, while an unsigned draft of the record, or the same content signed again, has a place of its own: logging a draft early never gives the signed record an earlier place. Anyone can append a record again, so it can sit at several indexes, and it counts at the first of them: an evidence map may hold a list of evidence for one record and the lowest proven index wins. `scan_evidence(log, entries, tree_head)` builds the map from the verifier's own read of the log, keyed by position, and keeps each record's first index. Every form that gives a record its place also counts as that record: the checks that count policies, commitments and device records read a proof `@context` equal to the document's as absent before they verify (`signed_form`). Which records are the same record is decided by content, the record without its proof (`content_key`). The check then compares the proven indexes, and the result's `ordering` is `"proven"`. A pacing record shown with a proof `@context` is refused, since Vouch Protocol never writes one there.

A check that must see every entry in a range takes the verifier's own scan of the log instead: `log_entries`, every entry from index 0 up to the verifier's head, which must hash to that head's root (`log_scan_mismatch` otherwise, `log_scan_not_supplied` without it). `read_log(trusted, entries)` builds that `LogScan`. The red line check and sampled restraint read it. The verifier must hold every entry in full: an entry held only by its digest, or a JSON object logged as text that is not canonical, could be any record, so the scan marks it as opaque, and a check that needs that part of the log refuses with `log_scan_incomplete`.

Without a trusted log, an ordering check refuses with `ordering_not_proven`. A verifier who accepts the signers' own numbers passes `allow_asserted_ordering=True`, and the result's `ordering` is `"asserted"`, so the weaker basis stays visible.

## What each module answers

Each module answers one question that a coordinated pace needs and that no party can settle on its own word.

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

**census and restraint.** Accelerators are enrolled with hardware-rooted device credentials, and the enrolled set is committed as a census with a published cardinality. Each device emits a signed per-period record carrying an additively homomorphic commitment (Pedersen, over a 2048-bit MODP group) to its magnitude. Each magnitude is a whole number below 2^53. The operator publishes an attestation of two predicates: no single workload above the ceiling, and the period total within quota. Every enrolled device must contribute a record or be covered by a signed decommission record, so leaving work out means leaving a device out, and a missing device fails the period. `verify_restraint` is one entry point for three disclosure modes: open the aggregates, open a sample, or hand a range proof to a backend registered with `register_proof_backend`. The sample comes from a one-time seed the operator could not know while it was still choosing its workloads and which records to log. The verifier picks a fresh random seed for each period (`new_sample_seed`, 32 random bytes; a seed that is not unpadded base64url of at least 32 bytes is refused) and keeps it to itself. Before the period's first record it appends a commitment to its trusted log (`seed_commitment(seed, period=...)`: the period and a hash of the seed). When the period is over it fixes the head that closes it and checks that every census device has its record or absence below that head. Only then does it reveal the seed, by appending a reveal entry to the same log (`seed_reveal(seed, period=...)`). The operator samples from `sample_seed_for(seed, period=..., period_root=...)`. `verify_restraint(..., sample_seed=seed, log=..., log_entries=..., device_public_keys=...)` builds the period's records from the verifier's own scan of the log, so the period root is the verifier's, and a second, different record for one device is refused (`duplicate_device_record`); records are compared by their content, so the same record logged twice counts once. It checks that the commitment sits below the period's first record (`sample_seed_not_committed`, `sample_seed_committed_late`), that the same seed was not committed for an earlier period in the log (`sample_seed_reused`), that the reveal entry is in the log (`sample_seed_reveal_not_logged`), and that every record and absence of the period sits below it (`record_after_seed_reveal`), then draws the sample again. A record logged once the seed was public never counts. A verifier seed without the scan is refused (`sample_seed_not_bound`), and so is a seed fixed in the policy (`sample_seed_static`), because the operator knows it after the first period it is revealed for. This holds while the verifier keeps its side: a new random seed every period, a scan that holds every entry in full (`log_scan_incomplete` otherwise), the period checked complete before the reveal, and the seed revealed only through the reveal entry. The verifier states its own terms with a `RestraintPolicy`: the modes it accepts, the smallest sample as a count (`min_sample_size`) and as a share of the period's workloads (`min_sample_fraction`, every workload by default, so splitting the work into many small workloads does not shrink what is opened), the largest ceiling and quota it will accept (`max_ceiling`, `max_quota`), and the proof backends it trusts (`allowed_backends`). With no verifier seed, a sampled attestation is refused (`sample_seed_not_supplied`) unless the policy sets `allow_operator_seed=True`, and the result then reports its seed basis as operator-chosen. `allowed_backends` is empty by default, so an external proof is refused until the verifier names a backend it trusts. The period total is always opened against the quota. `chain_census` takes the `period` the new census is for, so every decommission must name that period.

**recursion.** Each artifact entering a pipeline carries a signed authorship credential. Human distance is the minimum number of authorization hops to a credential signed by a key of an attested human presence class. It never decreases down a derivation: a derived artifact has at least its parent's distance plus one. A step runs only when the maximum distance across its inputs is at or below a declared bound. The author and custody classes are the signer's own claims. Lowering the bound forces more human signatures into the loop.

**prereg.** One commitment fixes the step's configuration and its evaluation plan together, before the step runs. A mandatory challenge window follows, named authorities may object, and the scheduler recomputes the configuration digest from the workload actually submitted before admitting it. Objections, executions and results bind to `registration_digest`, the registration's content without its proof, so an objection holds against every form of the registration.

**custody.** A workload is admitted only against a signed mandate, and the provider countersigns an allocation receipt. The operator's declared ledger and the provider's aggregate are reconciled into typed divergences (an unbacked declaration, an undeclared allocation, a magnitude mismatch, an envelope breach). Each names both entries and both signers. `reconcile` takes the mandate with `mandate_public_key`, so the mandate is verified and bound to the ledger and the receipts, and each provider's own sub-envelope is checked.

**pace.** A quorum of distinct holder DIDs, taken from the verifier's own policy, endorses a pace epoch carrying a continuous decay rate. Raising the rate shortens the half-life of every outstanding grant at once, without revoking any and without delivering anything to the grant holders. Thresholds by consequence class mean the highest-consequence operations stop first. Epochs are monotonic. A verifier that has not seen a current epoch applies the more conservative of the last known rate and a declared default.

**fuse.** The required interval grows with the measured increment over a committed reference point, evidenced by a sequential delay function. Evaluation is serial, so parallel compute does not shorten it. The seed combines the shared log root with the step's registration digest, so it cannot be precomputed. The increment is the operator's own figure unless the verifier passes the one it expects. The shipped function is `CheckpointedHashChain`. `SequentialFunction` is the protocol to implement for a different delay function.

**redline.** Each threshold is committed under its own blinding value into a counted tree, and the root is appended to a log before measurement. Order is decided by log index proven against the verifier's trusted log (see "Order needs a trusted log"). An amendment is a superseding commitment that names the prior one, so a threshold relaxed after a result shows as a dated amendment. With a trusted log, `check_ordering` reads the verifier's own scan (`log_entries`): the policy and the measurement are placed at their first index in it, and every entry between them is read from it. An entry before the measurement that the verifier holds only by its digest, or as JSON text that is not canonical, could be a policy or an earlier copy of the measurement, so the check refuses with `log_scan_incomplete`. Any policy signed with one of the operator's keys in that range, under whatever issuer DID, makes it refuse with `policy_superseded_before_measurement`. Pass every key that is valid for the operator's DID over the period as `operator_public_keys` (`operator_public_key` is the one-key shorthand). Pass `operator_did=` to require the shown policy to be issued under the DID the verifier expects (`policy_operator_mismatch`). Without a log and under `allow_asserted_ordering=True`, it reads the signers' own indexes from a `policy_history` list instead. `open_threshold` reveals one threshold while the rest stay closed and the count stays published.

**oversight.** Oversight work is recorded as signed receipts naming the digests of the artifacts examined, weighted by work class and by the performer's independence. A step is authorized only when accumulated oversight stands in at least a committed ratio to the step's compute. Receipts are consumed by nonce, so the same work cannot support two steps: `authorize_step` takes the same `ledger` that `accumulate` used and debits it, and a receipt that appears again counts once. Per-class floors stop the cheapest class from satisfying the ratio alone. The work class and the independence label are the performer's own labels.

**load_auth.** An identifier is derived from the canonical tensor digest, so the parameters name themselves. A quorum authorizes that identifier within an envelope, from an anchor time, at a decay rate. A runtime derives the identifier from what it is about to load and calls `check_load` again while the parameters stay resident. A modified checkpoint gets a different identifier and the authorization does not transfer.

**dissent.** A concern is canonicalized, sealed to an escrow with X25519 and AES-GCM, and registered as a blinded commitment. The log entry reveals no content, subject, or author. Release happens on a declared condition, including a lapse in the author's own liveness chain, for which `concern_object` takes `max_gap_seconds`. A separately blinded subject tag lets independent registrations on the same subject be counted, and that count can be a release condition.

**disclosure.** A signed round descriptor fixes participants, schema, predicate, and a closing log index. Commitments land before that index, proven against the verifier's trusted log. The round closes when that log passes it, and only then do reveals begin. Closure is observed identically by everyone, so no coordinator or clock is needed. A named participant with no in-round commitment is listed in a signed closure record. Each commitment covers the participant's DID and the descriptor digest, so a rival's commitment cannot be copied from the log and opened later. A participant with several commitments is disqualified (`duplicate_commitment`) and its reveal does not count. A copied commitment opens only for the participant whose DID it covers, so the copy is ignored (`copied_commitment`): the copier counts as not having committed, and the participant that opens the value keeps it wherever the copy sits in the log. Evidence is keyed by `evidence_key`, the record's signed form, so an unsigned draft logged before the close never places a commitment in the round, and two forms of one signed commitment are one commitment. Pass every commitment read from the log to `collect_round`: one that is left out cannot disqualify anyone.

## How they compose

A step registers its configuration and evaluation plan (`prereg`). The recursion bound limits how far its inputs stand from a human decision (`recursion`). The oversight ratio ties its compute to attested review of those same artifacts (`oversight`). The red line policy that judges its results was committed before the results existed (`redline`). The fuse sets how long the world has before the result may be acted on (`fuse`). The census and the provider ledger account for what it consumed (`census`, `custody`). The pace epoch in force decides how much standing any of it has when it runs (`pace`, `load_auth`). `tests/test_pacing.py` exercises the whole path in one scenario.

## Minimal example: commit red lines before the results

This runs against the real API. The operator commits two thresholds and logs the commitment. An evaluator logs a result later. The verifier trusts the log by its key, opens one threshold, and checks that the policy came before the result.

```python
from vouch import Signer, generate_identity
from vouch.accountability.transparency import TransparencyLog, sign_tree_head
from vouch.profiles.pacing import (
    Threshold, commit_policy, publish_policy, open_threshold, verify_open,
    measurement_record, check_ordering, TrustedLog,
)

def principal(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)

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

It prints `[]` and then `[] proven`. The verify functions return a list of failure reasons. An empty list means the check passed. The `ordering` on the result says how the order was established.

## Step-by-step guide

A full walkthrough of every pacing check, in the order a lab, an auditor and a regulator would run them, with real output: https://github.com/vouch-protocol/vouch/blob/main/docs/guides/pacing-profile-guide.md. The script behind it is examples/pacing/pacing_walkthrough.py.

## Notes for answering

- It is Python only (`vouch.profiles.pacing`). There is no TypeScript, Go, or WASM surface for it.
- These are verification primitives: the checks run wherever a verifier chooses to run them.
- Ordering checks need a trusted log with the verifier's own head, or the explicit `allow_asserted_ordering=True`, which marks the ordering as asserted. The red line check and sampled restraint also need the verifier's own scan of that log (`log_entries`).
- Records are told apart by their content (the credential without its proof), so a second form or a resend of one signed record is the same record. Their place in the log comes from their signed form, so an unsigned draft never gives a record an earlier place.
- A verifier must hold every log entry in full; a scan with an entry held only by its digest refuses with `log_scan_incomplete` where that entry matters.
- Device keys and hardware attestations in a census are carried and signed. Whether every real device is enrolled rests on checking that evidence elsewhere. Author classes, custody classes and oversight work classes are the signer's own labels.
- The `SequentialFunction` slot and the `register_proof_backend` registry are the extension points for a different delay function and for range proofs.
- Where to read more: `docs/pacing-profile.md` and PAD-125 to PAD-135 in `docs/disclosures/`.
