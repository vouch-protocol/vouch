"""A treasury agent's live pass stays valid on time alone, but a fraud signal
suspends its mandate. The verifier refuses the same live pass once it has seen
the newer authority state."""

from vouch import Signer, generate_identity
from vouch.identity.threshold import ThresholdSigner, generate_key
from vouch.status.authority import (
    STATUS_ACTIVE,
    STATUS_SUSPENDED,
    build_live_authority_cosign,
    evaluate_authority_freshness,
    sign_authority_state,
    verify_authority_state,
    verify_live_authority_cosign,
)

# The treasury is the authority. The agent's live pass was minted under epoch 5,
# and it stays time-valid the whole way through.
kp = generate_identity(domain="treasury.example.com")
treasury = Signer.from_keypair(kp)
quorum = generate_key(min_signers=2, max_signers=3)  # three custodians, any two can sign
LIVE_PASS_EPOCH = 5


def publish(epoch, status):
    """The treasury signs its current state with both keys, and the verifier checks both."""
    state = sign_authority_state(treasury, epoch, status=status)
    ml_key = treasury.public_key_mldsa_multikey()
    ok, passport = verify_authority_state(
        state, kp.public_key_jwk, issuer_did=kp.did, mldsa_public_key=ml_key
    )
    assert ok
    return passport


def live_cosign(passport):
    """Two of the three custodians sign the treasury's state right now, for this one action."""
    signer = ThresholdSigner(shares=quorum.shares[:2], group_public_key=quorum.group_public_key)
    cosign = build_live_authority_cosign(
        authority_did=kp.did,
        authority_epoch=passport.authority_epoch,
        status=passport.status,
        sign=signer.sign,
        nonce="action-1",
    )
    key = quorum.group_public_key.public_key_jwk
    return verify_live_authority_cosign(cosign, key, expected_nonce="action-1").ok


def check(label, tier, passport, expect):
    """Sensitive: compare epochs locally. Critical: also require a live co-sign."""
    v = evaluate_authority_freshness(
        tier=tier,
        live_pass_epoch=LIVE_PASS_EPOCH,
        last_seen_epoch=passport.authority_epoch,
        current_status=passport.status if tier == "critical" else None,
        live_cosign_ok=live_cosign(passport) if tier == "critical" else None,
    )
    assert v.allow == expect, v.reason
    print(f"{label}: {'accepted' if v.allow else 'refused'} ({v.reason})")


# Before anything happens, the verifier has seen epoch 5.
active = publish(5, STATUS_ACTIVE)
check("sensitive transfer, mandate active", "sensitive", active, expect=True)
check("critical transfer, mandate active", "critical", active, expect=True)

# A fraud signal fires. The treasury suspends the mandate, which bumps the epoch to 6.
suspended = publish(6, STATUS_SUSPENDED)
check("sensitive transfer, after the fraud signal", "sensitive", suspended, expect=False)
check("critical transfer, after the fraud signal", "critical", suspended, expect=False)
