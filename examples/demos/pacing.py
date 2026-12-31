"""A lab proves three pacing rules to someone who cannot see inside it:
a step up in capability waited long enough, a safety threshold was fixed before
testing, and enough human review stands behind a step."""

import copy
import secrets

from vouch import Signer, generate_identity
from vouch.profiles.pacing import fuse, oversight, redline


mldsa_keys = {}  # everyone's second public key (ML-DSA), by DID


def throwaway(name):
    """A throwaway identity, kept in memory."""
    pair = generate_identity(f"{name}.example.com")
    signer = Signer.from_keypair(pair)
    mldsa_keys[pair.did] = signer.public_key_mldsa_multikey()
    return signer, pair.public_key_jwk


operator, operator_key = throwaway("lab")

# 1. A wait anyone can check. A bigger step up must run more SHA-256 hashes,
#    one after another, starting from the log and the step's own registration.
log_root, registration = "u" + secrets.token_hex(16), "u" + secrets.token_hex(16)
steps = fuse.required_steps(2.0)
seed = fuse.derive_seed(log_root, registration)
chain = fuse.CheckpointedHashChain()
proof = chain.evaluate(seed, steps)
assert chain.verify(seed, steps, proof)
bent = copy.deepcopy(proof)
bent["checkpoints"][0] = bent["checkpoints"][1]
assert not chain.verify(seed, steps, bent)
print(f"wait of {steps} hashes: checked; with one checkpoint changed: refused")

# 2. Safety thresholds fixed before testing. The lab commits to three lines
#    that mean "stop", signs the commitment, and later opens one while the
#    other two stay hidden.
lines = [
    redline.Threshold("cyber", "cyber-offense-score", redline.OP_AT_LEAST, 0.5, "halt"),
    redline.Threshold("bio", "bio-uplift-score", redline.OP_AT_LEAST, 0.2, "halt"),
    redline.Threshold("copies", "self-copies-made", redline.OP_ABOVE, 0, "halt"),
]
commitment = redline.commit_policy(lines)
policy = redline.publish_policy(operator, commitment, post_quantum=True)
opened = redline.open_threshold(commitment, "bio")
assert redline.verify_open(opened, policy, operator_key, mldsa_keys=mldsa_keys) == []
moved = copy.deepcopy(opened)
moved["threshold"]["value"] = 0.4  # moved after the results came in
assert redline.verify_open(moved, policy, operator_key, mldsa_keys=mldsa_keys) != []
print("opened line 'bio': matches the signed commitment; moved to 0.4: refused")

# 3. Human review behind machine work. Two reviewers sign 6 and 4 hours on the
#    model's checkpoint. A step of 32 compute hours at a ratio of 0.25 needs 8.
artifact = "u" + secrets.token_hex(16)
book = oversight.NonceLedger()
receipts, keys = [], {}
for name, hours in (("alice", 6), ("bo", 4)):
    reviewer, key = throwaway(name)
    keys[reviewer.get_did()] = key
    receipts.append(
        oversight.oversight_receipt(
            reviewer,
            work_class="human-review",
            measure=hours,
            period="2026-12",
            artifact_digests=[artifact],
            nonce=f"{name}-1",
            post_quantum=True,
        )
    )


def ask(step_id):
    found = oversight.accumulate(
        receipts,
        step_artifacts=[artifact],
        period="2026-12",
        public_keys=keys,
        ledger=book,
        mldsa_keys=mldsa_keys,
    )
    return oversight.authorize_step(
        operator,
        step_id=step_id,
        compute_measure=32,
        accumulation=found,
        ratio=0.25,
        ledger=book,
        post_quantum=True,
    )


authorization = ask("step-1")
assert (
    oversight.verify_authorization(
        authorization,
        operator_key,
        expected_ratio=0.25,
        expected_step="step-1",
        mldsa_keys=mldsa_keys,
    )
    == []
)
try:
    ask("step-2")  # the same review hours again
    raise AssertionError("the same review hours were counted twice")
except oversight.PacingError as refused:
    print(f"step 1: allowed with 10 review hours; step 2 on the same hours: refused ({refused})")
