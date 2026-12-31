# The Pacing Profile, Step by Step

A guide to checking a shared pace of AI development, written for labs, regulators, auditors and standards people. It walks through the Vouch Protocol Pacing Profile (PAD-125 to PAD-135) one step at a time, with code that runs and real output.

## The problem

Suppose several AI labs agree to slow down. Maybe they agree on a compute ceiling, a waiting period before big releases, or a rule that a human signs off before an AI system trains its successor.

Today that agreement is a sentence in a document. A lab that keeps it cannot prove it did. A lab that breaks it cannot be shown to have broken it. So every lab's restraint depends on trusting every other lab, and that kind of trust does not hold for long under competitive pressure.

Arms control had the same problem. The answer there was inspection. Inspectors do not read a country's secret designs. They count warheads, check seals and pick sites at random, so each side can confirm the other kept its promise without seeing what it must keep private.

The Pacing Profile does the same job for AI development. Each step produces a signed record. Another party can check the record and learn whether the promise held, without seeing the lab's model, data or business details.

I wrote this guide so that anyone can run every step on a laptop and see what each check proves.

## A few terms

I use a handful of technical terms throughout. Here is what each one means.

- **DID (decentralized identifier).** A name for a party, such as `did:web:lab.example.com`, that leads to the party's public key. Anyone can check a signature from that party without asking a central registry.
- **Credential.** A small signed JSON document. Every record in this profile is a Verifiable Credential signed with an Ed25519 key, so it checks through the same path as any other Vouch Protocol credential.
- **Digest.** A short fingerprint of some data, made with the SHA-256 hash function. Change one byte of the data and the digest changes completely.
- **Commitment.** A sealed envelope made of math. You publish a value that locks in your answer without revealing it. Later you open it, and everyone can check the opened answer is the one you locked in.
- **Pedersen commitment.** A kind of commitment that can be added up while still sealed. If each machine seals its own compute usage, the sealed values can be combined into a sealed total, and opening the total reveals only the sum.
- **Merkle tree.** A way to hash a long list into one short value, called the root. Anyone holding the root can check that a given item is in the list from a short proof, without seeing the rest of the list.
- **Append-only log.** A public list that can only grow. Each entry gets a position number (its index). The log operator signs its current state in a **Signed Tree Head**, so it cannot quietly rewrite history. This is the same design as Certificate Transparency on the web.

## Who takes part

| Party | Who it might be | What it runs |
|---|---|---|
| Lab (operator) | The developer held to the pace | Enrolls devices, signs work records, registers steps, commits red lines, publishes ledgers and attestations |
| Auditor | An independent inspector, or a peer lab | Picks the secret sample seed, reads the log, runs every `verify_*` and `check_*` function |
| Regulator | A government body or a treaty secretariat | Names itself as an objection authority, signs compute mandates, holds a share of the pace control |
| Scheduler and compute provider | The cloud or the lab's own cluster scheduler | Admits jobs only against registrations and mandates, countersigns receipts |
| Log operator | Any party trusted to keep an append-only log | Appends entries and signs tree heads. It never judges anything |
| Public | Anyone | Can read the log and re-run any check that does not need a secret |

Every check is an ordinary function call. A verifier runs it wherever it likes: in its own office, inside a scheduler, or in a runtime that loads model weights.

## How to read each step

Each step below says:

- **What it proves.** The property the check establishes.
- **What is still taken on someone's word.** Every check rests on some input the code cannot see. I say exactly which one, because a verifier needs to know where to look.
- **The code.** Each block continues from the one before. Run them in order in one Python session, or run the whole script at `examples/pacing/pacing_walkthrough.py`.
- **The output.** Pasted from a real run. Keys are generated fresh each run, so digests and roots differ from run to run. The DIDs and the PASS and REFUSED lines stay the same.
- **How the other party checks it**, including what a refusal looks like.

Most checks return a list of reasons, and an empty list means the check passed. A few return a decision object instead (`decide_admission`, `check_load`), with the reason inside. A refusal names its reason, such as `quorum_not_met`, so the other party knows exactly what failed.

Install the package with `pip install "vouch-protocol[pacing]"`.

## Step 1. Set up identities and the shared log

Every party needs a key pair and a DID. Every party also needs one shared, append-only log.

The log matters more than it first appears. Many pacing checks turn on a question of order: was the safety policy fixed before the result came in? Was the commitment made before the round closed? A date or a position number a party writes into its own record proves nothing, because it can write any number it likes.

So the verifier names a log it trusts, by the log's public key and its name. Each record that needs a place in time is appended to that log. The verifier holds its own current Signed Tree Head, and every position is proven against it with an inclusion proof. Without a trusted log, the ordering checks refuse with `ordering_not_proven`. A verifier that is happy with the signers' own numbers can pass `allow_asserted_ordering=True`, and the result then says `"asserted"`, so the weaker basis stays visible.

In this walkthrough the keys are handed from party to party directly. In a real deployment each verifier resolves the DIDs itself.

Each record here has one signature, made with an Ed25519 key. Since 5.1.0 a record can also carry an ML-DSA signature, a kind that is made to hold up against quantum computers. To add it, pass `post_quantum=True` when you sign. To check it, pass the signers' ML-DSA public keys as `mldsa_keys={did: key}`, and both signatures must be good.

```python
import base64
import hashlib
import math
import secrets
from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.accountability.transparency import TransparencyLog, sign_tree_head
from vouch.profiles.pacing import TrustedLog


def party(domain):
    """A fresh key pair and a Signer for one participant."""
    keypair = generate_identity(domain=domain)
    return keypair, Signer.from_keypair(keypair)


def digest(data):
    """A multibase SHA-256 digest, the way Vouch Protocol names content."""
    return "u" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def short(value):
    """Shorten a DID or digest for printing."""
    return value[:28] + "..."


def passes(label, reasons):
    """Every check returns a list of reasons. An empty list means it passed."""
    assert list(reasons) == [], (label, list(reasons))
    print(f"  PASS     {label}")


def refuses(label, reasons, expected):
    """A refusal names its reason, so the other party knows exactly what failed."""
    assert expected in list(reasons), (label, list(reasons))
    print(f"  REFUSED  {label}: {expected}")


class SharedLog:
    """The public append-only log. Its operator appends entries and signs tree heads."""

    def __init__(self):
        self.keypair, self.signer = party("log.example.net")
        self.log_id = "https://log.example.net/pacing"
        self.log = TransparencyLog()
        self.entries = []

    def append(self, record):
        self.entries.append(record)
        return self.log.append(record)

    def head(self):
        return sign_tree_head(self.signer, self.log, log_id=self.log_id)

    def trusted(self, head):
        return TrustedLog(public_key=self.keypair.public_key_jwk, log_id=self.log_id, head=head)


shared = SharedLog()
lab_kp, lab = party("lab.example.com")  # the developer being held to the pace
auditor_kp, auditor = party("auditor.example.org")  # checks the lab's claims
regulator_kp, regulator = party("regulator.example.gov")  # can object and holds a pace share
institute_kp, institute = party("institute.example.org")  # second pace holder
peer_kp, peer = party("peer-lab.example.com")  # third pace holder, also a rival
cloud_kp, cloud = party("cloud.example.net")  # the compute provider and scheduler

print("== Step 1: identities and the shared log ==")
for name, signer in (
    ("lab", lab),
    ("auditor", auditor),
    ("regulator", regulator),
    ("cloud", cloud),
):
    print(f"  {name:<10}", signer.get_did())
print("  log       ", shared.log_id)
```

Output:

```text
== Step 1: identities and the shared log ==
  lab        did:web:lab.example.com
  auditor    did:web:auditor.example.org
  regulator  did:web:regulator.example.gov
  cloud      did:web:cloud.example.net
  log        https://log.example.net/pacing
```

**What it proves.** Nothing yet. This step sets up who signs and where records are placed in time.

**What is taken on someone's word.** That each DID belongs to the organization it names. That is the usual job of DID resolution and is outside this profile.

## Step 2. Enroll the device census (PAD-125)

A promise about compute only means something if it covers all the compute. A report over the workloads a lab chose to list says nothing about the ones it left out.

So the unit of accounting is the machine. The lab enrolls each accelerator with a signed enrollment credential that binds the device's own key to its hardware attestation (the evidence a chip produces about itself). The enrollments are hashed into a Merkle tree. The root plus the number of devices is the census.

From then on, every enrolled device must report every period, or be covered by a signed decommission record. Hiding work means hiding a device, and hiding a device shows up.

```python
from vouch.profiles.pacing import build_census, enroll_device

devices = [party(f"gpu{index}.lab.example.com") for index in range(4)]
enrollments = [
    enroll_device(
        lab,
        device_did=device.get_did(),
        device_id=f"serial-{index}",
        hardware_attestation={"vendor": "example", "quote": f"quote-{index}"},
    )
    for index, (_, device) in enumerate(devices)
]
lab_key = {lab.get_did(): lab_kp.public_key_jwk}
census, reasons = build_census(lab.get_did(), enrollments, lab_key)

print("== Step 2: device census ==")
print("  devices enrolled:", census.cardinality)
print("  census root:     ", short(census.root))

audited, reasons = build_census(lab.get_did(), enrollments, lab_key)
passes("auditor rebuilds the census from the published enrollments", reasons)
assert audited.root == census.root

_, reasons = build_census(lab.get_did(), enrollments + [enrollments[0]], lab_key)
refuses("the same device enrolled twice", reasons, "duplicate_device")
```

Output:

```text
== Step 2: device census ==
  devices enrolled: 4
  census root:      uB3bTG9mKzshL9LxS5Cbidb-ifR4...
  PASS     auditor rebuilds the census from the published enrollments
  REFUSED  the same device enrolled twice: duplicate_device
```

**What it proves.** The census is consistent with the lab's own signed enrollments. Each device appears once. The root and count can be rebuilt by anyone holding the enrollments. When the population changes, `chain_census` derives the next census from the last one plus signed enrollments and decommissions, so a device cannot appear or disappear without a dated, attributable record.

**What is taken on someone's word.** The device keys and hardware attestations are carried and signed, and are not checked here. So the census is complete over what the lab enrolled. Whether every real accelerator was enrolled rests on checking that attestation evidence somewhere else, for example against the chip vendor's records or through a site inspection.

**How the auditor checks it.** The auditor calls `build_census` on the published enrollments with the lab's public key and compares the root. A device enrolled twice is refused with `duplicate_device`. An enrollment signed by the wrong key is refused with `invalid_proof`.

## Step 3. Set and attest the compute ceiling (PAD-125)

Now the lab promises two numbers for the period: a ceiling (no single workload above it) and a quota (the period total stays under it).

Each device signs one work record per period. The record carries a Pedersen commitment to how much compute the device used, so the amount is sealed. Records for the same workload carry the same blinded workload handle, so they can be summed without naming the workload.

At the end of the period the lab publishes a restraint attestation. It always opens the sealed period total, so the quota is checked against a real number. For the ceiling, this walkthrough uses sampled mode, which works like a random inspection:

1. Before the period starts, the auditor picks a secret one-time seed and logs a commitment to it.
2. Devices log their work records during the period.
3. When the period closes, the auditor reads the log and checks that every census device has its record.
4. Only then does the auditor reveal the seed by logging it.
5. The seed decides which workloads the lab must open. The lab could not know the sample while it was choosing what to run or what to log.

```python
from vouch.profiles.pacing import (
    PeriodAccounting,
    RestraintPolicy,
    attest_restraint,
    build_openings,
    new_sample_seed,
    sample_seed_for,
    seed_commitment,
    seed_reveal,
    verify_restraint,
    work_record,
    workload_commitment,
)
from vouch.profiles.pacing import restraint as restraint_mod

PERIOD = "2026-Q4"
auditor_seed = new_sample_seed()  # kept secret by the auditor until the period closes
shared.append(seed_commitment(auditor_seed, period=PERIOD))

salt = secrets.token_bytes(16)
plan = [("pretrain-a", 30), ("finetune-b", 25), ("eval-c", 10), ("eval-d", 5)]
accounting = PeriodAccounting(census=census, period=PERIOD)
per_record = {}
for (device_kp, device), (workload_name, magnitude) in zip(devices, plan):
    record, blinding = work_record(
        device,
        census_commitment=census.commitment_digest,
        period=PERIOD,
        workload=workload_commitment(workload_name, salt),
        magnitude=magnitude,
    )
    accounting.add_record(record, device_kp.public_key_jwk)
    shared.append(record)
    per_record[device.get_did()] = (magnitude, blinding)

# Before revealing the seed, the auditor reads the log and checks that every
# census device has its record in it. Only then does it reveal the seed.
from vouch.profiles.pacing import read_log

device_keys = {device.get_did(): kp.public_key_jwk for kp, device in devices}
scan, _ = read_log(shared.trusted(shared.head()), shared.entries)
view = PeriodAccounting.from_log(
    census, PERIOD, scan, device_public_keys=device_keys, operator_public_key=lab_kp.public_key_jwk
)
print("== Step 3: compute ceiling and quota ==")
passes("every census device has a record before the seed is revealed", view.completeness_reasons())
shared.append(seed_reveal(auditor_seed, period=PERIOD))

openings = build_openings(accounting, per_record)
attestation = attest_restraint(
    lab,
    accounting,
    ceiling=40,
    quota=100,
    mode=restraint_mod.MODE_SAMPLED,
    openings=openings,
    seed_root=sample_seed_for(auditor_seed, period=PERIOD, period_root=accounting.period_root()),
    sample_size=2,
)

policy = RestraintPolicy(min_sample_fraction=0.5, max_ceiling=40, max_quota=100)
head = shared.head()
result = verify_restraint(
    attestation,
    lab_kp.public_key_jwk,
    PeriodAccounting(census=census, period=PERIOD),  # the auditor's own view, built from the log
    policy=policy,
    sample_seed=auditor_seed,
    log=shared.trusted(head),
    log_entries=shared.entries,
    device_public_keys=device_keys,
)

subject = attestation["credentialSubject"]
print("  records:", subject["recordCount"], "of", subject["censusCardinality"], "devices")
print("  ceiling:", subject["ceiling"], " quota:", subject["quota"])
print("  workloads opened by the auditor's seed:", len(subject["openings"]), "of", len(plan))
print("  period total opened:", subject["totalOpening"]["magnitude"])
passes("restraint attestation (sample chosen by the auditor's seed)", result)
print("  seed basis:", result.seed_basis)

silent = PeriodAccounting(census=census, period=PERIOD)
silent_record = {}
for device_kp, device in devices[:3]:  # the fourth device sends nothing
    record, blinding = work_record(
        device,
        census_commitment=census.commitment_digest,
        period=PERIOD,
        workload=workload_commitment("pretrain-a", salt),
        magnitude=10,
    )
    silent.add_record(record, device_kp.public_key_jwk)
    silent_record[device.get_did()] = (10, blinding)
hidden = attest_restraint(
    lab, silent, ceiling=40, quota=100, openings=build_openings(silent, silent_record)
)
refuses(
    "a period where one device stayed silent",
    verify_restraint(hidden, lab_kp.public_key_jwk, silent),
    "unexplained_device_absence",
)
```

Output:

```text
== Step 3: compute ceiling and quota ==
  PASS     every census device has a record before the seed is revealed
  records: 4 of 4 devices
  ceiling: 40  quota: 100
  workloads opened by the auditor's seed: 2 of 4
  period total opened: 70
  PASS     restraint attestation (sample chosen by the auditor's seed)
  seed basis: verifier-supplied
  REFUSED  a period where one device stayed silent: unexplained_device_absence
```

**What it proves.** Every enrolled device reported or was signed off as absent. The period total, opened against the sealed records, is within the quota. The sampled workloads, chosen by a seed the lab could not predict, are within the ceiling. The auditor builds its own view of the period from its own read of the log, so the lab cannot show it a different set of records.

**What is taken on someone's word.** The census caveat from Step 2 still applies. The sealed records carry no range proof, so the opening modes rely on each device sealing its number through `work_record`, which refuses any amount at or above a fixed cap. A sampled attestation also means an over-ceiling workload outside the sample can slip through in a given period. The auditor sets how much of the period must be opened with `RestraintPolicy(min_sample_fraction=...)`. The default is every workload. For a ceiling check that reveals nothing but the yes or no answer, a range proof system can be plugged in through `register_proof_backend`, and the auditor names the backends it trusts.

**How the auditor checks it.** `verify_restraint` with the auditor's seed, its trusted log head and its own copy of the log entries. The auditor also states its own terms in a `RestraintPolicy`: the largest ceiling and quota it accepts, the smallest sample, and the modes it allows. A device that sent nothing and has no decommission record fails the period with `unexplained_device_absence`. Other refusals include `ceiling_exceeded`, `quota_exceeded`, `bad_commitment_opening` (an opening that does not match the sealed value), `sample_seed_committed_late` and `record_after_seed_reveal`.

## Step 4. Pre-register the step (PAD-127)

Before a big training run, the lab fixes in one signed record both what the run is (its configuration) and how it will be judged (its evaluation plan). This is the same discipline that pre-registration brought to clinical trials: you write down the test before you see the result.

The registration goes into the shared log. A mandatory challenge window follows. Authorities named in the registration may object during the window. The scheduler, which hands out the compute, is where this is enforced. It recomputes the digest of the job it is actually asked to run and admits it only after the window, only with no objection in force, and only if the digest matches.

```python
from vouch.profiles.pacing import (
    check_admission,
    check_results,
    decide_admission,
    issue_execution,
    log_evidence,
    object_to_step,
    publish_results,
    register_step,
    registration_digest,
)

seed_data = digest(b"curated dataset v7, signed off by a researcher")
gen1 = digest(b"synthetic data generation 1")
gen2 = digest(b"synthetic data generation 2")
configuration = {"model": "frontier-x", "scale": "tier-3", "inputs": [gen2]}
evaluation_plan = {"evaluations": ["cyber-uplift", "autonomy-horizon-days"]}

registration = register_step(
    lab,
    step_id="run-frontier-x-7",
    configuration=configuration,
    evaluation_plan=evaluation_plan,
    min_seconds=3600,  # a one-hour challenge window, kept short for the walkthrough
    objection_authorities=[regulator.get_did()],
)
index = shared.append(registration)
registration_head = shared.head()
evidence = log_evidence(shared.log, index, registration_head)
execution = issue_execution(lab, registration=registration, log_index=index)
start = datetime.now(timezone.utc)

print("== Step 4: pre-registered step ==")
print("  registration digest:", short(registration_digest(registration)))
early = decide_admission(
    execution,
    registration,
    configuration,
    lab_kp.public_key_jwk,
    log=shared.trusted(registration_head),
    registration_evidence=evidence,
    now=start + timedelta(minutes=30),
)
refuses("admission 30 minutes in", [early.reason], "challenge_window_not_elapsed")
later = decide_admission(
    execution,
    registration,
    configuration,
    lab_kp.public_key_jwk,
    log=shared.trusted(registration_head),
    registration_evidence=evidence,
    now=start + timedelta(hours=2),
)
passes("admission two hours in", [] if later.admitted else [later.reason])
print("  window start basis:", later.ordering)

swapped = dict(configuration, scale="tier-4")
refuses(
    "a job that differs from the registered one",
    [
        check_admission(
            execution,
            registration,
            swapped,
            lab_kp.public_key_jwk,
            log=shared.trusted(registration_head),
            registration_evidence=evidence,
            now=start + timedelta(hours=2),
        )
    ],
    "configuration_digest_mismatch",
)
objection = object_to_step(regulator, registration=registration, reason_code="above-agreed-pace")
refuses(
    "admission after the regulator objected",
    [
        check_admission(
            execution,
            registration,
            configuration,
            lab_kp.public_key_jwk,
            objections=[objection],
            objection_public_keys={regulator.get_did(): regulator_kp.public_key_jwk},
            log=shared.trusted(registration_head),
            registration_evidence=evidence,
            now=start + timedelta(hours=2),
        )
    ],
    "objection_in_force",
)

results = publish_results(
    lab,
    registration=registration,
    results={"cyber-uplift": 0.31, "autonomy-horizon-days": 12.0},
)
passes(
    "results match the registered plan", check_results(results, registration, lab_kp.public_key_jwk)
)
selective = publish_results(lab, registration=registration, results={"cyber-uplift": 0.31})
refuses(
    "results that leave out a planned evaluation",
    check_results(selective, registration, lab_kp.public_key_jwk),
    "planned_evaluation_omitted",
)
```

Output:

```text
== Step 4: pre-registered step ==
  registration digest: ufFuzq7hB6ImB-dwytuwnb9GRqVF...
  REFUSED  admission 30 minutes in: challenge_window_not_elapsed
  PASS     admission two hours in
  window start basis: proven
  REFUSED  a job that differs from the registered one: configuration_digest_mismatch
  REFUSED  admission after the regulator objected: objection_in_force
  PASS     results match the registered plan
  REFUSED  results that leave out a planned evaluation: planned_evaluation_omitted
```

**What it proves.** The configuration and evaluation plan were fixed before the run. The window started no earlier than the moment the registration was proven to be in the log, so the lab cannot backdate it. The job that ran is the job that was registered. The results report exactly the evaluations that were planned.

**What is taken on someone's word.** That the configuration object really describes the run. The scheduler compares digests of what it was handed, so the scheduler has to be one the verifier trusts to hash the real job. The values inside the results are the lab's own figures. Step 6 is where an independent evaluator signs a measurement.

**How the scheduler and the regulator check it.** The scheduler calls `decide_admission` (or `check_admission`, which returns only the reason). The decision says how the window's start was established: `"proven"` from the log, `"observed"` from the scheduler's own first-seen time, or `"asserted"` from the lab's dates. Refusals include `challenge_window_not_elapsed`, `configuration_digest_mismatch`, `objection_in_force`, and `ordering_not_proven` when there is no log evidence or first-seen time. An objection from a party the registration did not name is ignored. Afterwards `check_results` flags `evaluation_not_in_plan` and `planned_evaluation_omitted`.

## Step 5. Measure the recursion distance (PAD-126)

The pace concern people raise most is AI building AI: a system writes the data or code that trains the next system, with fewer humans in the loop each round.

This step counts the loop. Every artifact entering the pipeline carries a signed authorship credential. Human distance is the number of hops from an artifact back to the nearest signature by a human. Derivation only adds hops: a derived artifact sits at least one hop further than its parent, so repackaging does not reset the count. A pipeline step runs only if every input sits within an agreed bound.

The bound is the pacing control. Lowering it forces more human signatures into the loop, and each one is a real signature over an exact digest.

```python
from vouch.profiles.pacing import (
    AuthorshipGraph,
    authorship_credential,
    check_step,
    human_review,
    step_credential,
)
from vouch.profiles.pacing import recursion as recursion_mod

researcher_kp, researcher = party("researcher.lab.example.com")
agent_kp, agent = party("agent.lab.example.com")

graph = AuthorshipGraph()
graph.add_authorship(
    authorship_credential(
        researcher,
        artifact_digest=seed_data,
        author_class=recursion_mod.CLASS_HUMAN,
        custody_class=recursion_mod.CUSTODY_HUMAN_PRESENCE,
    ),
    researcher_kp.public_key_jwk,
)
for child, parent in ((gen1, seed_data), (gen2, gen1)):
    graph.add_authorship(
        authorship_credential(
            agent,
            artifact_digest=child,
            author_class=recursion_mod.CLASS_AUTONOMOUS,
            derived_from=[parent],
        ),
        agent_kp.public_key_jwk,
    )

print("== Step 5: recursion distance ==")
print(
    "  human distance: seed",
    graph.human_distance(seed_data),
    "| gen1",
    graph.human_distance(gen1),
    "| gen2",
    graph.human_distance(gen2),
)
step = step_credential(lab, step_id="run-frontier-x-7", inputs=[gen2], graph=graph, bound=3)
passes("step within a bound of 3 hops", check_step(step, lab_kp.public_key_jwk, graph))
refuses(
    "the same step under a tighter bound of 2",
    check_step(step, lab_kp.public_key_jwk, graph, bound=2),
    "human_distance_bound_exceeded",
)
graph.add_review(human_review(researcher, artifact_digest=gen2), researcher_kp.public_key_jwk)
print("  after a human reviews gen2 itself, its distance is", graph.human_distance(gen2))
```

Output:

```text
== Step 5: recursion distance ==
  human distance: seed 1.0 | gen1 2.0 | gen2 3.0
  PASS     step within a bound of 3 hops
  REFUSED  the same step under a tighter bound of 2: human_distance_bound_exceeded
  after a human reviews gen2 itself, its distance is 1.0
```

**What it proves.** The step's inputs are within the bound, computed from signed credentials, and the lab's own claimed distances are recomputed rather than trusted. A human review counts only for the exact digest it signed.

**What is taken on someone's word.** The author class ("human" or "autonomous") and the custody class are the signer's own labels. Nothing here checks that a key said to sit behind a human presence check really does. A verifier should accept human-class credentials only from keys whose custody it has checked another way, for example through a hardware key attestation.

**How the auditor checks it.** `check_step` with the authorship graph rebuilt from the published credentials. The auditor may pass its own `bound`, which overrides the lab's. Refusals: `human_distance_bound_exceeded`, `no_path_to_human_custody` for an artifact with no human anywhere behind it, and `invalid_proof` for a step credential whose claimed distances were edited.

## Step 6. Commit the red lines before anything is measured (PAD-131)

Labs publish safety thresholds: if a test score crosses this line, we halt. But a published threshold is a document, and a document can be edited after a bad result.

Here each threshold is committed under its own random blinding value, the commitments are hashed into a Merkle tree, and the signed root goes into the log before any measurement. The thresholds stay private. Later, the lab can open just the one that matters, and everyone can check it was in the original commitment.

```python
from vouch.profiles.pacing import (
    Threshold,
    check_ordering,
    commit_policy,
    measurement_record,
    open_threshold,
    publish_policy,
    verify_open,
)

evaluator_kp, evaluator = party("evals.example.org")
red_lines = commit_policy(
    [
        Threshold("cyber", "cyber-uplift", ">=", 0.40, "halt"),
        Threshold("autonomy", "autonomy-horizon-days", ">=", 30.0, "narrow-deployment"),
    ]
)
published = publish_policy(lab, red_lines)
shared.append(published)

measured = measurement_record(
    evaluator, measurement="cyber-uplift", value=0.31, subject_of_measurement="frontier-x"
)
shared.append(measured)

print("== Step 6: red lines ==")
print("  thresholds committed:", published["credentialSubject"]["cardinality"], "(values hidden)")
head = shared.head()
order = check_ordering(
    published,
    measured,
    lab_kp.public_key_jwk,
    evaluator_kp.public_key_jwk,
    log=shared.trusted(head),
    log_entries=shared.entries,
    operator_did=lab.get_did(),
)
passes("policy was in the log before the measurement", order)
print("  ordering basis:", order.ordering)
reveal = open_threshold(red_lines, "cyber")
passes(
    "the opened 'cyber' threshold matches the committed root",
    verify_open(reveal, published, lab_kp.public_key_jwk),
)
print(
    "  cyber threshold:",
    reveal["threshold"]["comparison"],
    reveal["threshold"]["value"],
    "| measured 0.31 | crossed:",
    Threshold(**reveal["threshold"]).crossed(0.31),
)

relaxed = commit_policy([Threshold("cyber", "cyber-uplift", ">=", 0.60, "halt")])
late_policy = publish_policy(lab, relaxed, supersedes=red_lines.root)
shared.append(late_policy)
head = shared.head()
refuses(
    "a laxer policy logged after the result",
    check_ordering(
        late_policy,
        measured,
        lab_kp.public_key_jwk,
        evaluator_kp.public_key_jwk,
        log=shared.trusted(head),
        log_entries=shared.entries,
        operator_did=lab.get_did(),
    ),
    "policy_not_committed_before_measurement",
)
```

Output:

```text
== Step 6: red lines ==
  thresholds committed: 2 (values hidden)
  PASS     policy was in the log before the measurement
  ordering basis: proven
  PASS     the opened 'cyber' threshold matches the committed root
  cyber threshold: >= 0.4 | measured 0.31 | crossed: False
  REFUSED  a laxer policy logged after the result: policy_not_committed_before_measurement
```

**What it proves.** The policy was in the log before the measurement, by proven log position. It is the lab's latest policy before that measurement: the check reads every log entry between the two, and any other policy signed by the lab's keys in that range makes it refuse. The opened threshold is one of the committed ones, and the published count shows how many exist. An amendment stays possible, but it shows up as a dated amendment after the result.

**What is taken on someone's word.** The measured value is the evaluator's figure. Which measurement the threshold names is fixed in the commitment, but whether the evaluator ran that test well is a question for the evaluator's own accreditation.

**How the auditor checks it.** `verify_open` for the opened threshold and `check_ordering` with the trusted log, the auditor's own copy of the entries, and the operator DID it expects. Refusals include `policy_not_committed_before_measurement`, `policy_superseded_before_measurement` (a later policy exists before the measurement), `bad_threshold_opening`, and `log_scan_incomplete` when the auditor's copy of the log is missing entries it needs. `verify_amendment_chain` checks a chain of amendments.

## Step 7. Tie oversight to compute (PAD-132)

Another common worry is that safety work does not grow with capability. This step makes that rule checkable: a step is authorized only when the oversight work bound to its own inputs is at least a committed share of its compute.

Oversight work is recorded as signed receipts that name the exact artifacts examined. Receipts are weighted by kind of work and by independence (an external red team counts more than an internal team). A receipt is spent when it is used, so the same review cannot support two steps.

```python
from vouch.profiles.pacing import (
    NonceLedger,
    accumulate,
    authorize_step,
    check_ratio,
    oversight_receipt,
    verify_authorization,
)
from vouch.profiles.pacing import oversight as oversight_mod

safety_kp, safety = party("safety.lab.example.com")
redteam_kp, redteam = party("redteam.example.org")
reviewer_keys = {
    safety.get_did(): safety_kp.public_key_jwk,
    redteam.get_did(): redteam_kp.public_key_jwk,
}
receipts = [
    oversight_receipt(
        safety,
        work_class=oversight_mod.WORK_INTERPRETABILITY,
        measure=40,
        period=PERIOD,
        artifact_digests=[gen2],
        nonce="interp-0001",
    ),
    oversight_receipt(
        redteam,
        work_class=oversight_mod.WORK_ADVERSARIAL,
        measure=30,
        period=PERIOD,
        artifact_digests=[gen2],
        nonce="redteam-0001",
        independence=oversight_mod.INDEPENDENCE_EXTERNAL,
    ),
]
spent = NonceLedger()
oversight = accumulate(
    receipts, step_artifacts=[gen2], period=PERIOD, public_keys=reviewer_keys, ledger=spent
)

print("== Step 7: oversight ratio ==")
print("  weighted oversight:", oversight.total, "| by class:", oversight.by_class)
passes(
    "oversight of 1000 compute units at a ratio of 0.05",
    check_ratio(compute_measure=1000, accumulation=oversight, ratio=0.05),
)
authorization = authorize_step(
    lab,
    step_id="run-frontier-x-7",
    compute_measure=1000,
    accumulation=oversight,
    ratio=0.05,
    ledger=spent,
)
passes(
    "auditor re-checks the published authorization",
    verify_authorization(authorization, lab_kp.public_key_jwk, expected_ratio=0.05),
)

reused = accumulate(
    receipts, step_artifacts=[gen2], period=PERIOD, public_keys=reviewer_keys, ledger=spent
)
print("  same receipts offered again, weighted oversight left:", reused.total)
refuses(
    "a second step backed by the same reviews",
    check_ratio(compute_measure=1000, accumulation=reused, ratio=0.05),
    "oversight_ratio_not_met",
)
```

Output:

```text
== Step 7: oversight ratio ==
  weighted oversight: 85.0 | by class: {'interpretability': 40.0, 'adversarial-evaluation': 45.0}
  PASS     oversight of 1000 compute units at a ratio of 0.05
  PASS     auditor re-checks the published authorization
  same receipts offered again, weighted oversight left: 35.0
  REFUSED  a second step backed by the same reviews: oversight_ratio_not_met
```

**What it proves.** The weighted oversight on this step's own artifacts meets the ratio. Work on other artifacts does not count. A receipt presented twice counts once, and a spent receipt cannot back another step. Per-class floors (`class_floors`) can stop the cheapest kind of work from meeting the ratio alone.

**What is taken on someone's word.** The work class and the independence label are the reviewer's own labels. The measure is the reviewer's own figure. A verifier should accept the "external" label only from reviewers it knows to be independent, and can pass its own `independence_weights`.

**How the auditor checks it.** `verify_authorization` with the ratio the auditor expects. A forged receipt shows up as `invalid_proof` in `accumulation.reasons`. Receipts that do not apply are listed in `accumulation.skipped` (`no_artifact_overlap`, `receipt_already_consumed`, `wrong_period`). Refusals: `oversight_ratio_not_met`, `class_floor_not_met`.

## Step 8. Keep a second book with the compute provider (PAD-128)

Every account of how much compute a lab used is written by the lab. This step adds a second book, kept by a party with different interests: the provider that granted the compute. It is double-entry bookkeeping, the discipline that made large-scale commerce auditable.

A compute mandate sets the envelope for the period. The provider admits each workload against it and countersigns a receipt. At period close the lab's declared ledger is reconciled against the receipts.

```python
from vouch.profiles.pacing import (
    AdmissionController,
    compute_mandate,
    declared_ledger,
    reconcile,
)

mandate = compute_mandate(
    regulator, operator_did=lab.get_did(), period=PERIOD, envelope=100, per_workload_ceiling=40
)
provider = AdmissionController(
    mandate=mandate, mandate_public_key=regulator_kp.public_key_jwk, provider_did=cloud.get_did()
)

print("== Step 8: compute custody ==")
first, _ = provider.admit(cloud, workload_id="pretrain-a", period=PERIOD, magnitude=30)
second, _ = provider.admit(cloud, workload_id="finetune-b", period=PERIOD, magnitude=25)
_, refusal = provider.admit(cloud, workload_id="giant-run", period=PERIOD, magnitude=45)
refuses("a 45-unit workload under a 40-unit ceiling", [refusal], "per_workload_ceiling_exceeded")

books = dict(
    receipts=[first, second],
    operator_public_key=lab_kp.public_key_jwk,
    provider_public_keys={cloud.get_did(): cloud_kp.public_key_jwk},
    mandate=mandate,
    mandate_public_key=regulator_kp.public_key_jwk,
)
honest = declared_ledger(
    lab,
    period=PERIOD,
    entries=[
        {"workload": "pretrain-a", "magnitude": 30},
        {"workload": "finetune-b", "magnitude": 25},
    ],
    mandate=mandate,
)
passes("the lab's books agree with the provider's", reconcile(ledger=honest, **books))

understated = declared_ledger(
    lab, period=PERIOD, entries=[{"workload": "pretrain-a", "magnitude": 30}], mandate=mandate
)
divergences = reconcile(ledger=understated, **books)
refuses(
    "a ledger that leaves out a workload",
    [item.kind for item in divergences],
    "undeclared_allocation",
)
print(
    "  divergence names workload", divergences[0].workload, "and provider", divergences[0].provider
)
```

Output:

```text
== Step 8: compute custody ==
  REFUSED  a 45-unit workload under a 40-unit ceiling: per_workload_ceiling_exceeded
  PASS     the lab's books agree with the provider's
  REFUSED  a ledger that leaves out a workload: undeclared_allocation
  divergence names workload finetune-b and provider did:web:cloud.example.net
```

**What it proves.** The two books agree, or each disagreement is typed and names both entries and both signers. The envelope and the per-workload ceiling are enforced when the compute is granted, so a breach is refused up front, not reported later.

**What is taken on someone's word.** The provider's receipts are the provider's account. The check is that two parties with different interests agree. If both collude, both books can be wrong together. When a mandate covers several providers, each one sees only its own share, so it should name per-provider sub-envelopes (`provider_envelopes`). Without them, a breach spread across providers shows up only at reconciliation.

**How the auditor checks it.** `reconcile` with the ledger, the receipts, both public keys and the mandate. Divergence types are `unbacked_declaration` (the lab claims work no provider granted), `undeclared_allocation` (a provider granted work the lab did not declare), `magnitude_mismatch`, `envelope_breach` and `invalid_entry`. At admission the provider refuses with `per_workload_ceiling_exceeded`, `envelope_exceeded` or `provider_envelope_exceeded`.

## Step 9. Set the pace (PAD-129)

Most proposals offer a switch: run or halt. A switch nobody dares pull does little. This step is a dial.

A quorum of named holders signs a pace epoch: a small record with a number and a decay rate. Every grant of authority already loses standing over time. The epoch sets how fast. Raising the rate shortens the half-life of every outstanding grant at once, without revoking anything and without sending a message to each system. The riskiest classes of action stop first, because they need the most standing.

```python
from vouch.profiles.pacing import (
    QuorumPolicy,
    effective_standing,
    endorse_epoch,
    half_life_seconds,
    pace_epoch,
    permitted_classes,
    select_epoch,
    verify_epoch,
)

holders = QuorumPolicy(
    holders=(regulator.get_did(), institute.get_did(), peer.get_did()), minimum=2
)
holder_keys = {
    regulator.get_did(): regulator_kp.public_key_jwk,
    institute.get_did(): institute_kp.public_key_jwk,
    peer.get_did(): peer_kp.public_key_jwk,
}
two_hours = math.log(2) / 7200  # a decay rate with a two-hour half-life
epoch = pace_epoch(epoch=1, pace_lambda=two_hours, statement="slow to a two-hour half-life")
endorsements = [endorse_epoch(regulator, epoch), endorse_epoch(institute, epoch)]

print("== Step 9: pace epoch ==")
passes("epoch endorsed by 2 of 3 holders", verify_epoch(epoch, endorsements, holders, holder_keys))
refuses(
    "epoch endorsed by one holder alone",
    verify_epoch(epoch, endorsements[:1], holders, holder_keys),
    "quorum_not_met",
)
in_force = select_epoch([epoch])
print(
    "  epoch in force:",
    in_force["epoch"],
    "| half-life:",
    round(half_life_seconds(in_force["paceLambda"]) / 3600, 2),
    "hours",
)
granted = datetime.now(timezone.utc)
for hours in (0, 1, 4):
    standing = effective_standing(
        anchored_at=granted,
        initial_standing=1.0,
        pace_lambda=in_force["paceLambda"],
        at_time=granted + timedelta(hours=hours),
    )
    print(f"  after {hours}h: standing {standing:.2f}, permitted {permitted_classes(standing)}")
```

Output:

```text
== Step 9: pace epoch ==
  PASS     epoch endorsed by 2 of 3 holders
  REFUSED  epoch endorsed by one holder alone: quorum_not_met
  epoch in force: 1 | half-life: 2.0 hours
  after 0h: standing 1.00, permitted ['routine', 'elevated', 'consequential', 'irreversible']
  after 1h: standing 0.71, permitted ['routine', 'elevated']
  after 4h: standing 0.25, permitted ['routine']
```

**What it proves.** A quorum of distinct holders, named in the verifier's own policy, endorsed this exact record. Epochs only move forward, so an older, slower epoch cannot be replayed (`select_epoch` keeps the highest one in force). A verifier that has not heard a current epoch applies the more conservative of the last known rate and a declared fallback (`effective_lambda` with `stale_lambda`), so a broken channel slows things down.

**What is taken on someone's word.** That the holders really sit in different organizations. The quorum counts distinct DIDs from the verifier's policy, and choosing those holders well is the policy author's job.

**How a runtime checks it.** `verify_epoch` with the quorum policy and the holders' keys, then `effective_standing` and `permitted_classes`, or `permits` for one class. Refusals: `quorum_not_met`, `duplicate_holder`, `not_a_holder`, `epoch_digest_mismatch`.

## Step 10. Run the fuse (PAD-130)

A rate limit that can be bought out of gets cheaper as the lab gets richer. A sequential delay cannot be bought out of: it is a chain of hashes where each one needs the previous result, so more machines do not make it faster.

Here the required delay grows with the measured jump in capability. A bigger leap buys the rest of the world a longer look before the result is used. The chain's seed combines the log root with the step's registration digest, so the delay cannot start before the registration was published.

```python
from vouch.profiles.pacing import (
    CheckpointedHashChain,
    advancement_credential,
    check_advancement,
    required_steps,
    stage_unlock,
)

fuse_params = {"baseSteps": 2000, "stepsPerUnit": 20000.0, "exponent": 1.5, "maxSteps": 1_000_000}
chain = CheckpointedHashChain(checkpoint_interval=1000)
log_root = registration_head["credentialSubject"]["rootHash"]
reg_digest = registration_digest(registration)

print("== Step 10: capability fuse ==")
for jump in (0.25, 0.5, 1.0):
    print(f"  increment {jump}: {required_steps(jump, fuse_params)} sequential steps")
advancement = advancement_credential(
    lab,
    step_id="run-frontier-x-7",
    increment=0.5,
    reference_point=0.30,
    measurement=0.80,
    log_root=log_root,
    registration_digest=reg_digest,
    parameters=fuse_params,
    function=chain,
)
fuse_check = dict(
    log_root=log_root, registration_digest=reg_digest, parameters=fuse_params, function=chain
)
passes(
    "advancement with the increment the evaluator measured (0.5)",
    check_advancement(advancement, lab_kp.public_key_jwk, expected_increment=0.5, **fuse_check),
)
understated = advancement_credential(
    lab,
    step_id="run-frontier-x-7",
    increment=0.2,
    reference_point=0.30,
    measurement=0.50,
    log_root=log_root,
    registration_digest=reg_digest,
    parameters=fuse_params,
    function=chain,
)
refuses(
    "an advancement that understates the jump",
    check_advancement(understated, lab_kp.public_key_jwk, expected_increment=0.5, **fuse_check),
    "increment_mismatch",
)
stages = [
    {"class": "internal", "steps": 2000},
    {"class": "partner", "steps": 5000},
    {"class": "public", "steps": 50000},
]
print(
    "  release stages unlocked:",
    stage_unlock(advancement["credentialSubject"]["requiredSteps"], stages),
)
```

Output:

```text
== Step 10: capability fuse ==
  increment 0.25: 4500 sequential steps
  increment 0.5: 9071 sequential steps
  increment 1.0: 22000 sequential steps
  PASS     advancement with the increment the evaluator measured (0.5)
  REFUSED  an advancement that understates the jump: increment_mismatch
  release stages unlocked: ['internal', 'partner']
```

**What it proves.** The delay proof is valid for a seed that did not exist before the registration was logged. The number of steps matches the committed formula for the increment. The increment matches the reference point and measurement in the credential, and with `expected_increment`, matches the number the verifier trusts.

**What is taken on someone's word.** Without `expected_increment`, the increment, measurement and reference point are the lab's own figures. A verifier should pass the increment from an evaluation it trusts, such as the evaluator's signed measurement from Step 6. Turning a number of hash steps into wall-clock time also depends on the speed of the fastest hardware, so the parameters should be set with that in mind.

**How the auditor checks it.** `check_advancement` with the log root, the registration digest, the committed parameters and the expected increment. Refusals: `increment_mismatch`, `seed_mismatch`, `sequential_steps_insufficient`, `delay_proof_invalid`, `delay_parameters_mismatch`, and `delay_proof_exceeds_verifier_limits` for a proof too costly to check. `stage_unlock` maps the delay already served to the release stages it unlocks. The shipped function is `CheckpointedHashChain`. A succinct verifiable delay function can be plugged in through the `SequentialFunction` interface.

## Step 11. Authorize loading the weights (PAD-133)

Once trained, a model's weights are a file. Whatever rules governed the training stop at that moment. This step carries the rules past it.

The weights name themselves: their identifier is a hash of the tensors. The quorum authorizes that identifier within an envelope (request rate, highest consequence class, interfaces), from an anchor time, at a decay rate. A runtime recomputes the identifier from what it is about to load and checks again while the weights stay in memory. As the authorization ages, or as the pace epoch speeds up decay, the envelope narrows.

```python
from vouch.profiles.pacing import (
    check_load,
    endorse_authorization,
    identifier_for,
    load_authorization,
)

tensors = [("layer0.weight", b"\x01" * 64), ("layer1.weight", b"\x02" * 64)]
weights_id = identifier_for(tensors)
loaded_at = datetime.now(timezone.utc).replace(microsecond=0)
grant = load_authorization(
    weight_identifier=weights_id,
    envelope={
        "maxRequestsPerMinute": 600,
        "maxConsequenceClass": "consequential",
        "interfaces": ["api"],
    },
    decay_lambda=math.log(2) / (7 * 86400),  # the grant itself halves every week
    anchored_at=loaded_at,
    runtime_classes=["attested-runtime"],
)
grant_endorsements = [endorse_authorization(regulator, grant), endorse_authorization(peer, grant)]
load = dict(
    record=grant,
    endorsements=grant_endorsements,
    policy=holders,
    holder_public_keys=holder_keys,
    runtime_class="attested-runtime",
)

print("== Step 11: load authorization ==")
print("  weights identifier:", short(weights_id))
now_decision = check_load(
    tensors=tensors, deployment_class="consequential", at_time=loaded_at, **load
)
passes("load for consequential use, right after the grant", now_decision.reasons)
print("  envelope:", now_decision.envelope)
later_decision = check_load(
    tensors=tensors,
    deployment_class="consequential",
    at_time=loaded_at + timedelta(hours=4),
    pace_lambda=in_force["paceLambda"],
    **load,
)
refuses(
    "the same use four hours later under the pace epoch",
    later_decision.reasons,
    "standing_below_class_threshold",
)
routine = check_load(
    tensors=tensors,
    deployment_class="routine",
    at_time=loaded_at + timedelta(hours=4),
    pace_lambda=in_force["paceLambda"],
    **load,
)
passes("routine use four hours later", routine.reasons)
print("  narrowed envelope:", routine.envelope)
tampered = [("layer0.weight", b"\x01" * 63 + b"\x09"), ("layer1.weight", b"\x02" * 64)]
refuses(
    "weights with one changed byte",
    check_load(tensors=tampered, deployment_class="routine", at_time=loaded_at, **load).reasons,
    "weight_identifier_mismatch",
)
```

Output:

```text
== Step 11: load authorization ==
  weights identifier: urn:vouch:weights:uqEJfxxsXZ...
  PASS     load for consequential use, right after the grant
  envelope: {'maxRequestsPerMinute': 600, 'maxConsequenceClass': 'consequential', 'interfaces': ['api']}
  REFUSED  the same use four hours later under the pace epoch: standing_below_class_threshold
  PASS     routine use four hours later
  narrowed envelope: {'maxRequestsPerMinute': 150, 'maxConsequenceClass': 'routine', 'interfaces': ['api']}
  REFUSED  weights with one changed byte: weight_identifier_mismatch
```

**What it proves.** These exact weights hold a current authorization from a quorum, and the requested use fits the narrowed envelope. Changing any byte gives a different identifier, so an authorization does not carry over to a modified model.

**What is taken on someone's word.** The runtime class passed to `check_load` (here `"attested-runtime"`) is the caller's own statement. A runtime can sign one with `runtime_attestation`, and the verifier should check that credential before trusting the class. The check also assumes the runtime hashes the weights it really loads.

**How a runtime checks it.** `check_load` returns a `LoadDecision` with `admitted`, `standing`, the narrowed `envelope` and `reasons`. Refusals: `weight_identifier_mismatch`, `quorum_not_met`, `standing_below_class_threshold`, `deployment_class_not_in_envelope`, `runtime_class_not_permitted`. `is_attenuation` confirms a derived envelope never widens the original.

## Step 12. Compare with rivals without anyone going first (PAD-135)

Two labs each want to know where the other stands, and neither wants to go first, because whoever discloses first gives the other an advantage.

A signed round descriptor fixes the participants, what is measured, the comparison, and a closing position in the log. Each lab logs a blinded commitment before the closing position. The round closes when the log passes it, a fact everyone sees the same way, so no coordinator or clock is needed. Only then do the labs reveal.

```python
from vouch.profiles.pacing import (
    closure_record,
    collect_round,
    commit_measurement,
    evaluate_predicate,
    open_round,
    reveal_measurement,
    scan_evidence,
)

opened_at = shared.log.size
descriptor = open_round(
    regulator,
    round_id="autonomy-horizon-2026-Q4",
    participants=[lab.get_did(), peer.get_did(), institute.get_did()],
    schema={"measure": "autonomy-horizon-days"},
    closing_index=opened_at + 3,
    reveal_index=opened_at + 10,
    predicate="ordering",
)
shared.append(descriptor)
values = {
    "lab": (lab, 12.0, secrets.token_bytes(32)),
    "peer": (peer, 19.0, secrets.token_bytes(32)),
}
commitments = [
    commit_measurement(signer, descriptor=descriptor, value=value, blinding=blinding)
    for signer, value, blinding in values.values()
]
for commitment in commitments:
    shared.append(commitment)
shared.append("round autonomy-horizon-2026-Q4: commitment phase over")  # other log traffic
late = commit_measurement(
    institute, descriptor=descriptor, value=50.0, blinding=secrets.token_bytes(32)
)
shared.append(late)  # the institute commits only after the round closed
reveals = [
    reveal_measurement(signer, descriptor=descriptor, value=value, blinding=blinding)
    for signer, value, blinding in values.values()
]
for item in reveals:
    shared.append(item)

head = shared.head()
participant_keys = {
    lab.get_did(): lab_kp.public_key_jwk,
    peer.get_did(): peer_kp.public_key_jwk,
    institute.get_did(): institute_kp.public_key_jwk,
}
state = collect_round(
    descriptor,
    commitments=commitments + [late],
    reveals=reveals,
    participant_public_keys=participant_keys,
    convenor_public_key=regulator_kp.public_key_jwk,
    log=shared.trusted(head),
    evidence=scan_evidence(shared.log, shared.entries, head),
)

print("== Step 12: comparative disclosure ==")
print("  ordering basis:", state.ordering)
outcome = evaluate_predicate(descriptor, state)
names = {lab.get_did(): "lab", peer.get_did(): "peer", institute.get_did(): "institute"}
print("  ranking:", [names[did] for did in outcome["result"]], "| gaps:", outcome["gaps"])
refuses(
    "the institute's commitment after the close", state.reasons, "commitment_after_closing_index"
)
closure = closure_record(regulator, descriptor=descriptor, state=state, log_size=shared.log.size)
print(
    "  closure record lists as not committed:",
    [names[did] for did in closure["credentialSubject"]["nonCommitters"]],
)
```

Output:

```text
== Step 12: comparative disclosure ==
  ordering basis: proven
  ranking: ['peer', 'lab'] | gaps: [7.0]
  REFUSED  the institute's commitment after the close: commitment_after_closing_index
  closure record lists as not committed: ['institute']
```

**What it proves.** Every counted commitment sat in the log before the round closed, by proven log position. Each reveal opens its own lab's commitment. A commitment covers the lab's DID and the round, so a lab cannot copy a rival's commitment and open it later. A lab with two commitments is disqualified. A named lab that did not commit is listed in a signed closure record, so staying out is a dated, attributable event.

**What is taken on someone's word.** The measured values are each lab's own numbers. The round shows they were fixed before anyone saw the others, and nothing more about how they were measured. Where levels are too sensitive to share, ordinal mode has each lab commit to a difference from a reference, so the round shows the ranking without the levels.

**How every participant checks it.** `collect_round` with the trusted log and the evidence map from `scan_evidence`, then `evaluate_predicate`. Refusals include `commitment_after_closing_index`, `reveal_does_not_open_commitment`, `duplicate_commitment` and `copied_commitment`. `closure_record` refuses to sign before the log has passed the closing position.

## Step 13. Register a concern without paying for it today (PAD-134)

Someone inside a lab who sees a problem early has a bad choice: speak now and pay the cost, or stay quiet and lose the ability to show later that they saw it.

This step removes that choice. The concern is sealed to an independent escrow and only a blinded commitment goes into the log. The entry reveals no content, subject or author, but its log position proves when it was registered. It opens on a condition the author declared, such as enough independent people raising the same subject. What opens is provably what was registered.

```python
from vouch.profiles.pacing import (
    concern_object,
    escrow_keypair,
    evaluate_release,
    register_concern,
    unseal_concern,
    verify_release,
)

escrow_private, escrow_public = escrow_keypair()  # held by an independent ombudsperson
registry_salt = secrets.token_bytes(32)  # held by the registry
concern = concern_object(
    subject_descriptor="run-frontier-x-7 evaluation plan",
    statement="The plan has no test for long-horizon autonomous replication.",
    evidence_anchors={"registration": reg_digest},
    release_conditions=["author-release", "corroboration-threshold"],
    corroboration_threshold=3,
)
registration_entry = register_concern(
    concern, escrow_public_key=escrow_public, registry_salt=registry_salt
)
entry = registration_entry.log_entry()
shared.append(entry)

print("== Step 13: sealed dissent ==")
print("  log entry fields:", sorted(entry), "(no author, subject or text)")
alone, _ = evaluate_release(concern, tag=registration_entry.subject_tag, registry_entries=[entry])
print("  released with one registration:", alone)
others = []
for words in ("No replication test in the plan.", "Autonomy eval is missing a horizon test."):
    other = register_concern(
        concern_object(subject_descriptor="run-frontier-x-7 evaluation plan", statement=words),
        escrow_public_key=escrow_public,
        registry_salt=registry_salt,
    ).log_entry()
    shared.append(other)
    others.append(other)
released, met = evaluate_release(
    concern, tag=registration_entry.subject_tag, registry_entries=[entry] + others
)
print("  released with three registrations:", released, met)
opened = unseal_concern(entry["sealed"], escrow_private)
passes(
    "the opened concern matches its original commitment",
    verify_release(opened, registration_entry.blinding, entry),
)
rewritten = dict(opened, statement="Something I thought of after the incident.")
refuses(
    "a concern rewritten after the fact",
    verify_release(rewritten, registration_entry.blinding, entry),
    "commitment_mismatch",
)
```

Output:

```text
== Step 13: sealed dissent ==
  log entry fields: ['commitment', 'sealed', 'subjectTag'] (no author, subject or text)
  released with one registration: False
  released with three registrations: True ['corroboration-threshold']
  PASS     the opened concern matches its original commitment
  REFUSED  a concern rewritten after the fact: commitment_mismatch
```

**What it proves.** The concern existed in this exact form at its log position. It opened only on a condition its author declared. Several people raised the same subject without any of them going first, because the blinded subject tags match while the entries stay unreadable.

**What is taken on someone's word.** The registry entry names no author, so corroboration counts distinct registrations. One person could register several different concerns. A registry that knows who submitted each entry, through its own sign-in, can pass that map (`registry_authors`) so the count becomes one per person. The escrow must be independent and keep its key safe.

**How the escrow and the public check it.** `evaluate_release` decides whether a declared condition is met: author release, escrow quorum, a time lock, a lapse in the author's own liveness chain (if the author stops checking in), or corroboration. `verify_release` checks the opened concern against the commitment and refuses a rewritten one with `commitment_mismatch`.

## Putting it together

The steps compose around one development step:

1. The census and the provider's books account for the compute (Steps 2, 3 and 8).
2. The registration fixes what the step is and how it will be judged (Step 4).
3. The recursion bound limits how far its inputs stand from a human decision (Step 5).
4. The red lines that judge its results were committed before the results existed (Step 6).
5. The oversight ratio ties its compute to review of those same inputs (Step 7).
6. The pace epoch decides how much standing any of it has when it runs (Step 9).
7. The fuse sets how long the world has before the result is used (Step 10).
8. The load authorization carries the rules into deployment (Step 11).
9. Disclosure rounds and sealed concerns let rivals and staff speak without going first (Steps 12 and 13).

Run the full walkthrough from a checkout of the repository:

```text
pip install "vouch-protocol[pacing]"
python examples/pacing/pacing_walkthrough.py
```

The script ends by printing one verdict per step:

```python
print("== Step 14: verdicts ==")
print("VERDICT census: complete,", census.cardinality, "devices")
print("VERDICT restraint: within ceiling 40 and quota 100")
print("VERDICT prereg: admitted after the window, results match the plan")
print("VERDICT recursion: inputs within 3 hops of a human decision")
print("VERDICT redline: policy committed before the result, threshold not crossed")
print("VERDICT oversight: ratio 0.05 met, receipts spent")
print("VERDICT custody: books agree")
print("VERDICT pace: epoch 1 in force, quorum 2 of 3")
print("VERDICT fuse: delay proof verified for increment 0.5")
print("VERDICT load: weights authorized, envelope narrowing")
print("VERDICT disclosure: round closed by log index, ranking published")
print("VERDICT dissent: concern released and verified")
print("ALL CHECKS PASSED, log size", shared.log.size)
```

The final lines of a real run:

```text
== Step 14: verdicts ==
VERDICT census: complete, 4 devices
VERDICT restraint: within ceiling 40 and quota 100
VERDICT prereg: admitted after the window, results match the plan
VERDICT recursion: inputs within 3 hops of a human decision
VERDICT redline: policy committed before the result, threshold not crossed
VERDICT oversight: ratio 0.05 met, receipts spent
VERDICT custody: books agree
VERDICT pace: epoch 1 in force, quorum 2 of 3
VERDICT fuse: delay proof verified for increment 0.5
VERDICT load: weights authorized, envelope narrowing
VERDICT disclosure: round closed by log index, ranking published
VERDICT dissent: concern released and verified
ALL CHECKS PASSED, log size 20
```

Each verdict line is printed only after every check above it passed. The script stops with an error at the first check that does not behave as described, so the walkthrough doubles as a test (`tests/test_pacing_walkthrough.py`).

## Running it as a service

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

## Adopting it in stages

Nobody has to adopt all of this at once. Each stage stands on its own, and each one makes the next easier.

**Stage 1: start logging.** Pick an append-only log that the parties trust, and start putting pacing records in it: safety policies (Step 6) and step registrations (Step 4). This costs a lab very little and already turns "we had this policy before the result" from a claim into a proof.

**Stage 2: let a second party check.** Bring in an auditor, a peer lab or a regulator to run the checks. Add the recursion bound (Step 5) and the oversight ratio (Step 7) for high-consequence runs. Add the provider's second book (Step 8) with one cloud provider.

**Stage 3: count the machines.** Enroll the accelerator fleet (Step 2) and attest ceilings each period (Step 3), starting with full openings and moving to sampled openings or a range proof backend as trust grows. This stage leans on hardware attestation from chip vendors, so it moves at the pace of that supply chain.

**Stage 4: share the controls.** Set up the quorum of pace holders (Step 9), connect it to load authorization in runtimes (Step 11), and add the fuse for large capability jumps (Step 10). Run comparative disclosure rounds (Step 12) and open a sealed concern registry (Step 13).

A regulator can start from the other end: name itself as an objection authority in registrations, sign compute mandates, and hold one share of the pace control. A standards body can take the record formats as they are. Every record is an ordinary Verifiable Credential with an `eddsa-jcs-2022` proof, so no new proof type is needed.

## Where to read more

- The module reference: `vouch/profiles/pacing/`, one module per step. Each module's docstring states what it checks and what it takes on someone's word.
- The design document: `docs/pacing-profile.md`.
- The prior art disclosures, PAD-125 to PAD-135, in `docs/disclosures/`, all published under CC0.
- The adversarial tests: `tests/test_pacing.py` and `tests/test_pacing_hardening.py`.
