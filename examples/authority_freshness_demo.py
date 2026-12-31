"""
Authority Freshness: a state change collapses the window to now.

Time-decay trust answers how long ago trust was established. That is not enough
for a treasury agent whose mandate can be suspended seconds after a valid
credential is issued. An authority publishes a signed state carrying a counter
that only goes up. Once a verifier has seen a newer counter, the same time-valid
live pass minted under the old one is refused for a high-consequence
action, even though its decayed trust still passes.

Run:
    python examples/authority_freshness_demo.py
"""

from vouch import Signer, generate_identity
from vouch.status.authority import (
    STATUS_SUSPENDED,
    evaluate_authority_freshness,
    sign_authority_state,
    verify_authority_state,
)
from vouch.status.list import (
    CONSEQUENCE_CRITICAL,
    CONSEQUENCE_ROUTINE,
    CONSEQUENCE_SENSITIVE,
)
from vouch.guard import AuthorityFacts, Call, Guard
from vouch.replay import MemoryReplayStore
from vouch.policy import Policy
from vouch.heartbeat.trust import compute_trust_at
from vouch.credential import build_live_pass, sign_live_pass

INTENT = {
    "action": "transfer_funds",
    "target": "vendor-1",
    "resource": "https://bank.example.com/transfers",
}


def pin(signer):
    """Both public keys of a signer, as a policy pins them: the Ed25519 key, and
    the ML-DSA key that checks its post-quantum proofs."""
    return {
        "ed25519": signer.get_public_key_multikey(),
        "mldsa": signer.public_key_mldsa_multikey(),
    }


def check_call(credential, live_pass, vitals, tier, threshold, last_seen_epoch, agent_key):
    """The bank's guard: the agent and the vitals service's key are pinned, a
    live pass must come with the call, and the authority state is checked for
    the tier (keys pinned, so nothing is fetched). The bank knows the live pass was minted under epoch 5."""
    agent = credential["issuer"]
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": INTENT["target"],
            "trust": {"keys": {agent: agent_key, vitals.did: pin(vitals)}},
            "checks": {"revocation": False},
            "freshness": {"tiers": {tier: {"requireSession": True, "trustThreshold": threshold}}},
            "heartbeat": {"vitals": [vitals.did]},
            "rules": [{"did": agent, "allow": [{"action": "*", "resource": "**"}]}],
        },
        env={},
    )
    facts = AuthorityFacts(last_seen_epoch=last_seen_epoch, live_pass_epoch=5)
    guard = Guard(policy, replay_store=MemoryReplayStore(), authority_source=lambda iss, v: facts)
    call = Call(INTENT["action"], INTENT["resource"], tier=tier, live_pass=live_pass)
    return guard.check(credential, call)


def main() -> None:
    treasury = generate_identity(domain="treasury.example.com")
    agent = generate_identity(domain="agent.example.com")
    # from_keypair gives each signer both keys: Ed25519 and ML-DSA (post-quantum).
    signer = Signer.from_keypair(agent)
    credential = signer.sign(intent=INTENT, valid_seconds=300)

    # The agent holds a live pass minted under authority epoch 5. It stays
    # time-valid for the whole demo; only the authority's state moves.
    # The live pass is signed by the vitals service that issued it; the verifier
    # checks that proof before it trusts the decayed trust value.
    vitals_id = generate_identity(domain="vitals.example.com")
    vitals = Signer.from_keypair(vitals_id)
    live_pass = sign_live_pass(
        build_live_pass(
            subject_did=agent.did,
            vitals_dids=[vitals.did],
            decay_lambda=0.001,
            initial_trust=1.0,
            max_ttl_seconds=3600,
            scope=["agent_actions"],
            valid_seconds=300,
            authority_epoch=5,
        ),
        vitals,
    )
    print("live pass minted under authorityEpoch 5, time-valid throughout")

    # Nothing has happened yet. The verifier has seen epoch 5 too.
    v = check_call(
        credential,
        live_pass,
        vitals,
        CONSEQUENCE_SENSITIVE,
        0.9,
        5,
        pin(signer),
    )
    print(f"\nbefore the fraud signal, transfer accepted? {'yes' if v.allowed else 'no'}")
    print(f"  decayed trust {compute_trust_at(live_pass):.4f} · {v.note or 'authority fresh'}")

    # A fraud signal fires. The treasury publishes a suspended state, which
    # bumps the counter to 6, and signs it with its own key.
    treasury_signer = Signer.from_keypair(treasury)
    suspended = sign_authority_state(treasury_signer, 6, status=STATUS_SUSPENDED)
    ok, passport = verify_authority_state(
        suspended,
        treasury.public_key_jwk,
        mldsa_public_key=treasury_signer.public_key_mldsa_multikey(),
    )
    print(
        f"\nauthority publishes epoch {passport.authority_epoch} · {passport.status} (verified: {ok})"
    )

    # The SAME live pass, still time-valid, is now refused for the transfer.
    v = check_call(
        credential,
        live_pass,
        vitals,
        CONSEQUENCE_SENSITIVE,
        0.9,
        passport.authority_epoch,
        pin(signer),
    )
    print(f"\nafter the fraud signal, transfer accepted? {'yes' if v.allowed else 'no'}")
    print(f"  decayed trust {compute_trust_at(live_pass):.4f} still passes")
    print(f"  refused by the state gate: {v.note}")

    # A routine read is unaffected: it never depended on authority state.
    v = check_call(
        credential,
        live_pass,
        vitals,
        CONSEQUENCE_ROUTINE,
        0.5,
        passport.authority_epoch,
        pin(signer),
    )
    print(f"\na routine read still accepted? {'yes' if v.allowed else 'no'} (time-decay only)")

    # The top tier does not trust a cached counter at all. It requires a live
    # quorum co-sign read at the moment of the action.
    verdict = evaluate_authority_freshness(
        tier=CONSEQUENCE_CRITICAL,
        live_pass_epoch=5,
        last_seen_epoch=5,
        live_cosign_ok=None,
    )
    print(f"\ncritical action without a live co-sign: {verdict.reason}")
    verdict = evaluate_authority_freshness(
        tier=CONSEQUENCE_CRITICAL,
        live_pass_epoch=5,
        last_seen_epoch=5,
        live_cosign_ok=True,
    )
    print(f"critical action with a live co-sign:    allowed ({verdict.allow})")


if __name__ == "__main__":
    main()
