"""Before an agent wires $5,000, it announces what it wants to do and waits
out a 15-minute window. A controller can veto it in that time. The verifier
counts the wait on its own clock, from the moment it saw the announcement."""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.reasoning.deliberation import (
    CLASS_IRREVERSIBLE_FINANCIAL,
    check_execution,
    commit_intent,
    execute,
    veto_intent,
)

agent_kp = generate_identity(domain="agent.example.com")
agent = Signer.from_keypair(agent_kp)
boss_kp = generate_identity(domain="controller.example.com")
controller = Signer.from_keypair(boss_kp)
veto_keys = {controller.get_did(): boss_kp.public_key_jwk}
# Both sign with an ML-DSA key too, and the verifier has those public keys as well.
ml_key = agent.public_key_mldsa_multikey()
veto_ml_keys = {controller.get_did(): controller.public_key_mldsa_multikey()}

# 1. The agent commits its intent: wire $5,000, wait 15 minutes, the controller may veto.
start = datetime.now(timezone.utc)
intent = commit_intent(
    agent,
    intent={"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"},
    reversibility_class=CLASS_IRREVERSIBLE_FINANCIAL,
    min_seconds=900,
    veto_authorities=[controller.get_did()],
    opens_at=start,
)
seen_at = start  # the verifier writes down when it first saw the announcement


def try_execute(label, minutes, vetoes, expect_ok):
    """The agent tries to execute after some minutes. The verifier decides."""
    now = start + timedelta(minutes=minutes)  # a real verifier leaves this out: its clock is used
    attempt = execute(agent, intent_credential=intent, closed_at=now)
    why = check_execution(
        attempt,
        intent,
        agent_kp.public_key_jwk,
        vetoes=vetoes,
        veto_public_keys=veto_keys,
        executor_mldsa_public_key=ml_key,
        veto_mldsa_public_keys=veto_ml_keys,
        seen_at=seen_at,
        now=now,
    )
    assert (why is None) == expect_ok, why
    print(f"{label}: {'accepted' if why is None else 'refused (' + why + ')'}")


# 2. The agent tries to go early, 30 seconds in.
try_execute("execute after 30 seconds", 0.5, [], expect_ok=False)

# 3. The window runs out with no veto, so the transfer goes through.
try_execute("execute after 15 minutes, no veto", 15, [], expect_ok=True)

# 4. Instead, the controller signs a veto during the window. Now it is blocked for good.
veto = veto_intent(controller, intent_credential=intent, reason="over unattended threshold")
try_execute("execute after the controller's veto", 20, [veto], expect_ok=False)
