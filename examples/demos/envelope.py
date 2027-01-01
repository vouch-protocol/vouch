"""A CEO lets a manager issue refunds, but only for shipped orders. The manager
passes that on to a refund agent, adding a $200 limit and business hours. Every
rule travels with the grant, and the agent cannot drop the CEO's rule."""

from vouch import Signer, generate_identity
from vouch.profiles.reasoning.caveats import (
    build_capability,
    flag_true,
    time_window,
    value_ceiling,
    verify_capability,
)

# Three throwaway identities, and the public keys the verifier knows them by.
ids = {
    name: generate_identity(domain=f"{name}.example.com") for name in ("ceo", "manager", "agent")
}
people = {name: Signer.from_keypair(kp) for name, kp in ids.items()}
keys = {kp.did: kp.public_key_jwk for kp in ids.values()}
ml_keys = {who.get_did(): who.public_key_mldsa_multikey() for who in people.values()}
refunds = {"action": "refund", "target": "store"}

# The CEO lets the manager refund, but only for shipped orders.
ceo_grant = build_capability(
    people["ceo"],
    to=people["manager"].get_did(),
    attenuation=refunds,
    caveats=[flag_true("shipped-only", field="shipped")],
)
# The manager passes it on to the agent and adds two more rules.
manager_grant = build_capability(
    people["manager"],
    to=people["agent"].get_did(),
    attenuation=refunds,
    caveats=[
        value_ceiling("amount<=200", field="amount", limit=200),
        time_window("business-hours", start=9, end=17),
    ],
    parent=ceo_grant,
)


def refund(label, chain, amount, hour, shipped, expect_ok):
    """The verifier checks every rule on the chain, offline, with no policy server."""
    why = verify_capability(
        chain,
        keys.get,
        {**refunds, "amount": amount, "hour": hour, "shipped": shipped},
        root_issuer=people["ceo"].get_did(),
        mldsa_key_resolver=ml_keys.get,
    )
    assert (why is None) == expect_ok, why
    print(f"{label}: {'allowed' if why is None else 'refused (' + why + ')'}")


full = [ceo_grant, manager_grant]
refund("$120 refund, shipped, 11:00", full, 120, 11, True, expect_ok=True)
refund("$120 refund, not shipped", full, 120, 11, False, expect_ok=False)
refund("$500 refund", full, 500, 11, True, expect_ok=False)
refund("$120 refund at 22:00", full, 120, 22, True, expect_ok=False)

# The agent hides the CEO's grant to shed the shipped-only rule. The chain no longer starts at the CEO.
refund("agent hides the CEO's rule", [manager_grant], 120, 11, False, expect_ok=False)
