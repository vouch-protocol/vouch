"""
Proof of Deliberation: make an agent wait, and let a human veto, before it does
something irreversible.

The one preventive control in Vouch: a reversible action runs instantly, but an
irreversible one (wiring funds) must announce its intent, wait out a challenge
window, and survive any veto before a verifier will accept it. The verifier
counts the wait on its own clock, from the moment it first saw the announcement,
and the agent cannot clear a veto: another person signed it.

Run:
    python examples/deliberation_demo.py
"""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.reasoning.deliberation import (
    CLASS_IRREVERSIBLE_FINANCIAL,
    CLASS_REVERSIBLE,
    check_execution,
    commit_intent,
    execute,
    requires_window,
    veto_intent,
)

WIRE = {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"}


def main() -> None:
    agent_kp = generate_identity(domain="agent.example.com")
    agent = Signer.from_keypair(agent_kp)
    controller_kp = generate_identity(domain="controller.example.com")
    controller = Signer.from_keypair(controller_kp)

    # A) Reversible action: no ceremony, runs immediately.
    print("A) read a cache entry  (reversible)")
    print("   requires a deliberation window?", requires_window(CLASS_REVERSIBLE), "-> runs now\n")

    # The window for the irreversible wire: 15 minutes, controller may veto.
    opened = datetime.now(timezone.utc)
    intent = commit_intent(
        agent,
        intent=WIRE,
        reversibility_class=CLASS_IRREVERSIBLE_FINANCIAL,
        min_seconds=900,
        veto_authorities=[controller.get_did()],
        broadcast=["log://transparency.example/agent-actions"],
        opens_at=opened,
    )
    print("B) wire $5000  (irreversible-financial)")
    print(
        "   intent committed, window closes 15 min after",
        intent["credentialSubject"]["challengeWindow"]["opensAt"],
    )

    # The verifier writes down when it first saw the announcement. The demo also
    # moves the verifier's clock (now=...) instead of waiting 15 real minutes; a
    # real verifier leaves now out.
    seen_at = opened

    # Everyone signs with two keys, so the verifier has two public keys for each.
    ml_keys = {"executor_mldsa_public_key": agent.public_key_mldsa_multikey()}

    # B1) Agent tries to execute 1 minute in -> too early.
    now = opened + timedelta(minutes=1)
    early = execute(agent, intent_credential=intent, closed_at=now)
    r = check_execution(early, intent, agent_kp.public_key_jwk, seen_at=seen_at, now=now, **ml_keys)
    print("   execute after 1 min:      rejected ->", r)

    # B1b) It writes a later closing time than the clock says -> refused as well.
    ahead = execute(agent, intent_credential=intent, closed_at=opened + timedelta(minutes=15))
    r = check_execution(ahead, intent, agent_kp.public_key_jwk, seen_at=seen_at, now=now, **ml_keys)
    print("   closing time 14 min ahead: rejected ->", r)

    # B2) Controller vetoes during the window -> blocked even after the window.
    veto_cred = veto_intent(
        controller, intent_credential=intent, reason="over unattended threshold"
    )
    now = opened + timedelta(minutes=20)
    after = execute(agent, intent_credential=intent, closed_at=now)
    r = check_execution(
        after,
        intent,
        agent_kp.public_key_jwk,
        vetoes=[veto_cred],
        veto_public_keys={controller.get_did(): controller_kp.public_key_jwk},
        veto_mldsa_public_keys={controller.get_did(): controller.public_key_mldsa_multikey()},
        seen_at=seen_at,
        now=now,
        **ml_keys,
    )
    print("   execute after veto:       rejected ->", r)

    # B3) Clean run: window elapsed, no veto.
    now = opened + timedelta(minutes=16)
    clean = execute(agent, intent_credential=intent, closed_at=now)
    r = check_execution(clean, intent, agent_kp.public_key_jwk, seen_at=seen_at, now=now, **ml_keys)
    print("   execute after 16 min, no veto:", "ACCEPTED" if r is None else f"rejected -> {r}")

    print(
        "\nThe verifier, not the agent, decides when the money can move. It counts the\n"
        "wait on its own clock, from the moment it first saw the announcement. The\n"
        "agent cannot clear a veto (another person signed it). Reversible actions\n"
        "pay no delay."
    )


if __name__ == "__main__":
    main()
