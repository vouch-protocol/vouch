"""An agent says why it is acting, ties each reason to a real record by its
hash, and locks that reasoning with an escrow before it acts. An auditor can
then catch a made-up reason or a story rewritten after the fact."""

from vouch import Signer, generate_identity
from vouch.profiles.reasoning import (
    LocalEscrow,
    build_justification,
    evidence_anchor,
    justification_digest,
    sign_reasoned_action,
    verify_justification,
    verify_reasoned_action,
)

agent_kp = generate_identity(domain="agent.example.com")
agent = Signer.from_keypair(agent_kp)  # signs with Ed25519 and ML-DSA
escrow_kp = generate_identity(domain="escrow.example.com")
escrow_signer = Signer.from_keypair(escrow_kp)
escrow = LocalEscrow(escrow_signer)

# The records the auditor can look up. The user's message is the only real one.
user_message = {"from": "alice", "text": "please clean up the temp cache in /tmp"}
records = {"msg:c-42": user_message}
intent = {"action": "delete", "target": "/tmp/cache", "resource": "/tmp/cache/*"}


def act(reason):
    """The agent states why, locks it with the escrow before acting, then signs the action."""
    justification = build_justification(intent, [reason])
    receipt = escrow.deposit(
        agent_did=agent.get_did(), committed_digest=justification_digest(justification)
    )
    action = sign_reasoned_action(
        agent, intent=intent, justification=justification, escrow_receipt=receipt
    )
    # The auditor checks the signature and that the escrow saw the reasoning first.
    ok, subject = verify_reasoned_action(
        action,
        agent_kp.public_key_jwk,
        escrow_public_key=escrow_kp.public_key_jwk,
        mldsa_public_key=agent.public_key_mldsa_multikey(),
        escrow_mldsa_public_key=escrow_signer.public_key_mldsa_multikey(),
        require_escrow=True,
    )
    assert ok
    return justification, subject


# Honest: the agent cites the user's real message.
real = evidence_anchor("user asked to clean /tmp", ref="msg:c-42", evidence=user_message)
justification, subject = act(real)
good, why = verify_justification(justification, subject, resolver=records.get)
assert good
print("honest reasoning: accepted (every reason resolves and hashes match)")

# Made up: the agent cites a phone call that is on no record anywhere.
fake = evidence_anchor("the CFO approved by phone", ref="call:none", evidence={"call": "none"})
fake_justification, fake_subject = act(fake)
good, why = verify_justification(fake_justification, fake_subject, resolver=records.get)
assert not good
print(f"made-up reason: refused ({why})")

# Rewritten: after acting, the agent presents a different story than the one it locked.
rewritten = build_justification({**intent, "resource": "/etc/*"}, [real])
good, why = verify_justification(rewritten, subject, resolver=records.get)
assert not good
print(f"rewritten after acting: refused ({why})")
