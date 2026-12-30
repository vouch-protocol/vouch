"""A heartbeat proves an agent is alive. It does not prove the agent still
means what it meant earlier. For a high-stakes transfer, the verifier wants
the intent sealed again after the last heartbeat pulse."""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.heartbeat.intent import TIER_HIGH, reference_requirement, verify_intent_freshness
from vouch.profiles.reasoning import (
    LocalEscrow,
    build_justification,
    evidence_anchor,
    justification_digest,
    reseal_intent,
    sign_reasoned_action,
)

agent_kp = generate_identity(domain="agent.example.com")
agent = Signer.from_keypair(agent_kp)  # signs with Ed25519 and ML-DSA
escrow_kp = generate_identity(domain="escrow.example.com")
escrow_signer = Signer.from_keypair(escrow_kp)
escrow = LocalEscrow(escrow_signer)

intent = {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"}
reasons = [evidence_anchor("invoice 42 is due", ref="inv:42", evidence={"invoice": 42})]

# The transfer runs now. The last heartbeat pulse was 20 seconds ago.
now = datetime.now(timezone.utc)
last_pulse = (now - timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ")


def check(label, action, expect_ok):
    """The verifier: the seal must come after the last pulse and be under 300 seconds old."""
    why = verify_intent_freshness(
        action,
        TIER_HIGH,
        last_pulse,
        reference_requirement(TIER_HIGH),
        escrow_public_key=escrow_kp.public_key_jwk,
        escrow_mldsa_public_key=escrow_signer.public_key_mldsa_multikey(),
        now=now,
    )
    assert (why is None) == expect_ok, why
    print(f"{label}: {'verified' if why is None else 'refused (' + why + ')'}")


# 1. The agent reuses a seal it made 80 seconds ago, before the last pulse.
earlier = now - timedelta(seconds=80)
justification = build_justification(intent, reasons)
receipt = escrow.deposit(
    agent_did=agent.get_did(),
    committed_digest=justification_digest(justification),
    deposited_at=earlier,
)
reused = sign_reasoned_action(
    agent,
    intent=intent,
    justification=justification,
    escrow_receipt=receipt,
    sealed_at=earlier,
    valid_from=now,
)
check("reused the earlier seal", reused, expect_ok=False)

# 2. The agent seals its intent again, right as the transfer runs.
resealed = reseal_intent(agent, intent=intent, anchors=reasons, escrow=escrow, now=now)
check("resealed now", resealed, expect_ok=True)
