"""
The AI assistant in the car: delegated authority, budgets and signed requests.

The owner lets the car's AI assistant pay for charging, parking and tolls, within
a budget. The AI assistant passes a narrower right to a parking-booking agent,
and every condition the owner set travels down with it. Each request the
AI assistant sends is signed, so the charging network knows exactly who asked.

Run it:  python examples/autonomous_vehicles/12_in_car_assistant.py
"""

import vouch
from vouch import Signer, generate_identity
from vouch.profiles import budgets
from vouch.profiles.reasoning.caveats import (
    build_capability,
    time_window,
    value_ceiling,
    verify_capability,
)


def did_web(domain: str):
    kp = generate_identity(domain=domain)
    return kp, Signer.from_keypair(kp)  # with its ML-DSA key, for the second proof


def main() -> None:
    owner_kp, owner = did_web("owner.example")
    car_kp, assistant = did_web("assistant.car-0001.example")
    park_kp, parking_agent = did_web("parking-agent.example")
    keys = {
        owner.did: owner_kp.public_key_jwk,
        assistant.did: car_kp.public_key_jwk,
        parking_agent.did: park_kp.public_key_jwk,
    }
    # Each one signs with two keys, so a verifier has two public keys for each.
    ml_keys = {
        who.did: who.public_key_mldsa_multikey() for who in (owner, assistant, parking_agent)
    }

    # 1. A budget for the AI assistant: 60 per payment, 120 a day, three uses only.
    budget = budgets.build_budget_credential(
        owner,
        subject_did=assistant.did,
        currency="EUR",
        per_transaction=60.0,
        daily=120.0,
        scope=["charging", "parking", "tolls"],
    )
    wallet = budgets.BudgetVerifier(
        budget,
        public_key=owner_kp.public_key_jwk,
        mldsa_public_key=ml_keys[owner.did],
        agent_did=assistant.did,
    )
    charger = "did:web:charging-network.example"
    for label, amount, scope in (
        ("charge at the motorway hub", 38.0, "charging"),
        ("toll for the bridge", 7.5, "tolls"),
        ("a 90 EUR fast-charge package", 90.0, "charging"),
        ("in-car movie rental", 9.0, "entertainment"),
        ("second charge the same day", 45.0, "charging"),
        ("third charge the same day", 40.0, "charging"),
    ):
        v = wallet.check_and_record(amount, counterparty=charger, currency="EUR", scope=scope)
        print(f"1. {label}:", "allowed" if v.allowed else f"refused ({', '.join(v.reasons)})")

    # 2. Delegation down a chain: owner -> AI assistant -> parking agent.
    link1 = build_capability(
        owner,
        to=assistant.did,
        attenuation={"action": "book-parking", "target": "city-centre"},
        caveats=[value_ceiling("under-25", field="amount", limit=25)],
    )
    link2 = build_capability(
        assistant,
        to=parking_agent.did,
        attenuation={"action": "book-parking", "target": "city-centre", "resource": "garage-north"},
        caveats=[time_window("daytime", start=7, end=20)],
        parent=link1,
    )
    chain = [link1, link2]
    scope = {"action": "book-parking", "target": "city-centre", "resource": "garage-north"}

    def check(label, ctx, used_chain=chain):
        r = verify_capability(
            used_chain,
            keys.get,
            {**scope, **ctx},
            root_issuer=owner.did,
            mldsa_key_resolver=ml_keys.get,
        )
        print(f"2. {label}:", "allowed" if r is None else f"refused ({r})")

    check("book 18 EUR at 10:00", {"amount": 18, "hour": 10})
    check("book 40 EUR at 10:00", {"amount": 40, "hour": 10})
    check("book 18 EUR at 23:00", {"amount": 18, "hour": 23})
    check("drop the owner's link to escape its cap", {"amount": 40, "hour": 10}, [link2])

    # 3. Every request the AI assistant sends is a signed intent.
    request = assistant.sign(
        {
            "action": "reserve-charger",
            "target": "charging-network.example",
            "resource": "https://charging-network.example/sites/hub-12/bay/3",
            "arrivalEta": "2026-12-06T18:40:00Z",
        }
    )
    # The charging network has both of the AI assistant's public keys.
    ml_key = assistant.public_key_mldsa_multikey()
    ok, passport = vouch.verify(request, public_key=car_kp.public_key_jwk, mldsa_public_key=ml_key)
    print("3. charging network verifies the request:", ok, "| action:", passport.intent["action"])
    request["credentialSubject"]["intent"]["resource"] = (
        "https://charging-network.example/sites/hub-12/bay/1"
    )
    ok, _ = vouch.verify(request, public_key=car_kp.public_key_jwk, mldsa_public_key=ml_key)
    print("   request with the bay changed in transit:", ok)


if __name__ == "__main__":
    main()
