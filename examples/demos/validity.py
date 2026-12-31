"""A signed credential lasts as long as the agent asks, and no longer.
A verifier refuses it once its time is up, and editing the end time breaks it."""

import copy
from datetime import datetime, timedelta, timezone

import vouch

agent = vouch.generate_identity()  # a throwaway identity, kept in memory
mldsa_key = agent.mldsa_keypair()[0]  # its post-quantum public key
now = datetime.now(timezone.utc)
intent = {"action": "pay", "target": "billing-api", "resource": "invoices/42"}


def check(label, credential, minutes_later=0, policy=None, expect=True):
    """A verifier checks the credential at a time we pick. Each check here is
    a fresh look, so we turn off the memory that refuses a second use."""
    at = now + timedelta(minutes=minutes_later)
    result = vouch.verify(
        credential,
        agent.public_key_jwk,
        mldsa_public_key=mldsa_key,  # for the second, post-quantum proof
        now=at,
        policy=policy,
        replay_store=False,
    )
    assert result.valid == expect, result.reason
    print(f"{label}: {'accepted' if result.valid else 'refused (' + result.reason + ')'}")


# The agent names no length, so it gets the default of 5 minutes.
short = vouch.sign(agent, intent)
check("default 5 minutes, checked right away", short)
check("default 5 minutes, checked 20 minutes later", short, 20, expect=False)

# The agent asks for 30 minutes.
longer = vouch.sign(agent, intent, valid_seconds=30 * 60)
check("30 minutes, checked 20 minutes later", longer, 20)
check("30 minutes, checked 3 hours later", longer, 180, expect=False)

# A verifier can set its own ceiling: here, nothing that lasts over 1 hour.
ceiling = {"version": 1, "credential": {"maxLifetime": "1h"}, "trust": {"roots": [agent.did]}}
two_hours = vouch.sign(agent, intent, valid_seconds=2 * 3600)
check("2 hours, verifier with a 1 hour ceiling", two_hours, policy=ceiling, expect=False)

# Someone stretches the end time by hand. Without the key, the signature breaks.
stretched = copy.deepcopy(short)
stretched["validUntil"] = "2099-01-01T00:00:00Z"
check("end time edited to 2099", stretched, expect=False)
