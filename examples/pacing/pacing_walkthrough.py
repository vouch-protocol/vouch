# Step 1. Set up identities and the shared log.
#
# Every party gets its own key pair and a DID (a decentralized identifier: a
# name that carries its own public key). Every party also reads one shared,
# append-only log. The auditor trusts that log by its public key and its name.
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
        return TrustedLog(
            public_key=self.keypair.public_key_jwk,
            mldsa_public_key=self.signer.public_key_mldsa_multikey(),
            log_id=self.log_id,
            head=head,
        )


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

# Step 2. Enroll the device census.
#
# The lab enrolls each accelerator with a signed enrollment credential. The set
# of enrollments is hashed into a Merkle tree, and the root plus the count is
# the census. The auditor rebuilds the census from the same published
# enrollments and gets the same root.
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

# Step 3. Set and attest the compute ceiling for a period.
#
# Before the period starts, the auditor picks a secret one-time seed and logs a
# commitment to it. Each device then signs a work record carrying a Pedersen
# commitment to how much it ran. After the period closes, the auditor reveals
# the seed, and the seed decides which workloads the lab must open.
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

# Step 4. Pre-register the step.
#
# Before a big training run, the lab fixes in one signed record both what the
# run is (its configuration) and how it will be judged (its evaluation plan).
# The record goes into the shared log. A challenge window follows, and named
# authorities may object. The scheduler admits the run only after the window,
# and only if the submitted job matches the registered configuration.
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

# Step 5. Measure the recursion distance to the nearest human decision.
#
# Every artifact carries a signed authorship credential. A human signed the
# seed dataset. An AI agent derived two generations of synthetic data from it.
# Each derivation adds one hop. The step may run only if every input sits
# within the agreed number of hops from a human decision.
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

# Step 6. Commit the red lines before anything is measured.
#
# The lab commits each safety threshold under its own random blinding value,
# hashes them into a Merkle tree, and logs the signed root. Nobody can read the
# thresholds yet. Later an evaluator logs a result. The auditor checks that the
# policy was in the log first, and the lab opens just the threshold that matters.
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

# Step 7. Tie oversight to compute.
#
# Safety work is recorded as signed receipts that name the exact artifacts
# examined. A step is authorized only when the weighted oversight bound to its
# own inputs is at least a committed share of its compute. Each receipt is
# spent when used, so the same review cannot back two steps.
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

# Step 8. Keep a second book with the compute provider.
#
# The regulator signs a compute mandate for the period. The cloud provider
# admits each workload against it and countersigns a receipt. At period close
# the lab's own ledger is reconciled against the provider's receipts.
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

# Step 9. Set the pace.
#
# A quorum of named holders signs a pace epoch: a small record with a decay
# rate. Every grant's standing decays at that rate, so raising it slows
# everything at once without revoking anything. The riskiest classes of action
# stop first.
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

# Step 10. Run the fuse.
#
# The bigger the measured jump in capability, the longer the wait before the
# result may be used. The wait is a sequential hash chain seeded from the log
# root and the step's registration, so it cannot start early and cannot be sped
# up with more machines.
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

# Step 11. Authorize loading the weights.
#
# The trained weights name themselves: their identifier is derived from a hash
# of the tensors. The pace holders authorize that identifier within an
# envelope. A runtime recomputes the identifier before loading and re-checks
# while the weights stay in memory, so the envelope narrows over time.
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

# Step 12. Compare with rivals without anyone going first.
#
# The regulator opens a round in the log. Each lab logs a blinded commitment
# to its number before the closing index. Only after the log passes that index
# do the labs reveal. Nobody can wait to see the other's number first.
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

# Step 13. Register a concern without paying for it today.
#
# A staff member seals a concern to an independent escrow and logs only a
# blinded commitment. The log entry reveals nothing. If two more people raise
# the same subject, the corroboration threshold is met and the concern opens.
# What opens is provably what was registered.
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

# Step 14. Putting it together.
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
