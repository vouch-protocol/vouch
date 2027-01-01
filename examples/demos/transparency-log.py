"""Important actions go into an append-only log that signs its size and root.
Anyone can ask for proof that an action is in the log, and a monitor can check
that the log never rewrote an entry it already committed to."""

from vouch import Signer, generate_identity
from vouch.accountability.transparency import (
    TransparencyLog,
    check_consistency,
    check_inclusion,
    sign_tree_head,
)

log_kp = generate_identity(domain="log.example.com")
log_signer = Signer.from_keypair(log_kp)
# The log signs with two keys, and whoever checks it has both public keys.
log_keys = {
    "log_public_key": log_kp.public_key_jwk,
    "log_mldsa_public_key": log_signer.public_key_mldsa_multikey(),
}

actions = [
    {"action": "transfer_funds", "resource": "usd:5000"},
    {"action": "publish", "resource": "blog"},
    {"action": "delete", "resource": "db:staging-3"},
]

# 1. The log records three actions and signs a tree head: its size and root.
log = TransparencyLog()
for a in actions:
    log.append(a)
head = sign_tree_head(log_signer, log, log_id=log_kp.did)

# 2. A verifier asks for proof that action #0 is in the log.
why = check_inclusion(actions[0], 0, head, log.inclusion_proof(0), **log_keys)
assert why is None
print("action #0 is in the log: verified")

# 3. Someone claims an action that was never logged, reusing #0's proof.
never_logged = {"action": "exfiltrate", "resource": "customer-db"}
why = check_inclusion(never_logged, 0, head, log.inclusion_proof(0), **log_keys)
assert why is not None
print(f"action that was never logged: caught ({why})")

# 4. The log grows. A monitor checks the new head extends the old one.
refund = {"action": "refund", "resource": "usd:120"}
log.append(refund)
new_head = sign_tree_head(log_signer, log, log_id=log_kp.did)
why = check_consistency(head, new_head, log.consistency_proof(3), **log_keys)
assert why is None
print("new tree head extends the old one: verified")

# 5. A dishonest log rewrites entry #0 ($5,000 becomes $50) and signs a new head.
forged = TransparencyLog()
forged.append({"action": "transfer_funds", "resource": "usd:50"})
for a in actions[1:] + [refund]:
    forged.append(a)
forged_head = sign_tree_head(log_signer, forged, log_id=log_kp.did)
why = check_consistency(head, forged_head, forged.consistency_proof(3), **log_keys)
assert why is not None
print(f"log rewrote an old entry: caught ({why})")
