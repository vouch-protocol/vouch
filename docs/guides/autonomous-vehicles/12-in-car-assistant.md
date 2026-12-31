# The in-car AI assistant

"Find me a charger on the way and book parking near the theatre."

The AI assistant in the car is about to spend the owner's money, talk to a charging network it has never met, and maybe hand part of the job to a parking-booking agent.

How much may it spend? On what? Can the parking agent quietly do more than the owner allowed? And when the charging network gets a request, how does it know the request really came from this car's AI assistant?

This guide shows a signed budget, a delegation chain whose conditions cannot be dropped, and signed requests.

## Words used here

- **Budget credential**: a signed grant from the owner to the AI assistant with spending limits per payment, per day, per month or per payee, and a list of uses it may be spent on.
- **Budget verifier**: the check that runs where payments pass (for example the owner's wallet service). It records each allowed payment so daily and monthly limits add up.
- **Capability chain**: a chain of signed grants where each link names the next holder, may only narrow action, target and resource, and may add conditions (caveats) that every later verifier must check.
- **Caveat**: a condition that travels with the grant, such as a value ceiling or a time window.
- **Signed intent**: a credential the AI assistant signs for one request: an action, a target and a resource.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Budget | The owner | The wallet or payment service, before money moves |
| Capability chain | The owner, then the AI assistant | The parking operator |
| Each request | The AI assistant | The charging network |

## Step by step

```python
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
    return kp, Signer.from_keypair(kp)
```

**1. Give the AI assistant a budget.** `check_and_record` refuses a payment over any limit, or for a use the budget does not list, and records the ones it allows, atomically. Every reason is returned.

```python
owner_kp, owner = did_web("owner.example")
car_kp, assistant = did_web("assistant.car-0001.example")
park_kp, parking_agent = did_web("parking-agent.example")
keys = {
    owner.did: owner_kp.public_key_jwk,
    assistant.did: car_kp.public_key_jwk,
    parking_agent.did: park_kp.public_key_jwk,
}
# Each of them signs with two keys. This is the second one, ML-DSA.
mldsa_keys = {s.did: s.public_key_mldsa_multikey() for s in (owner, assistant, parking_agent)}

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
    mldsa_public_key=mldsa_keys[owner.did],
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
```

**2. Pass a narrower right down a chain.** The owner caps parking at 25 EUR. The AI assistant passes the right to a parking agent, narrows it to one garage and adds a daytime window. `verify_capability` checks the whole chain from the owner, and every caveat along it.

```python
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
        mldsa_key_resolver=mldsa_keys.get,
    )
    print(f"2. {label}:", "allowed" if r is None else f"refused ({r})")

check("book 18 EUR at 10:00", {"amount": 18, "hour": 10})
check("book 40 EUR at 10:00", {"amount": 40, "hour": 10})
check("book 18 EUR at 23:00", {"amount": 18, "hour": 23})
check("drop the owner's link to escape its cap", {"amount": 40, "hour": 10}, [link2])
```

**3. Sign every request.** The charging network verifies the AI assistant's signature and reads exactly what was asked.

```python
# 3. Every request the AI assistant sends is a signed intent.
request = assistant.sign(
    {
        "action": "reserve-charger",
        "target": "charging-network.example",
        "resource": "https://charging-network.example/sites/hub-12/bay/3",
        "arrivalEta": "2026-12-06T18:40:00Z",
    }
)
# The network holds both of the assistant's public keys.
ml_key = assistant.public_key_mldsa()
ok, passport = vouch.verify(request, public_key=car_kp.public_key_jwk, mldsa_public_key=ml_key)
print("3. charging network verifies the request:", ok, "| action:", passport.intent["action"])
request["credentialSubject"]["intent"]["resource"] = (
    "https://charging-network.example/sites/hub-12/bay/1"
)
ok, _ = vouch.verify(request, public_key=car_kp.public_key_jwk, mldsa_public_key=ml_key)
print("   request with the bay changed in transit:", ok)
```

## How a forgery is refused

- **Spending on something the owner did not list**: refused with `scope_not_granted`.
- **Going over a limit**: refused with the limit and the running total.
- **Dropping the owner's link to escape its cap**: refused with `unrooted_capability`, because the chain must start at the owner.
- **Breaking a caveat**: refused with the caveat's id.
- **A request changed in transit**: the signature breaks.

## Run it

```bash
python examples/autonomous_vehicles/12_in_car_assistant.py
```

```text
1. charge at the motorway hub: allowed
1. toll for the bridge: allowed
1. a 90 EUR fast-charge package: refused (over_per_transaction:90.0>60.0, over_daily:45.5+90.0>120.0)
1. in-car movie rental: refused (scope_not_granted:entertainment)
1. second charge the same day: allowed
1. third charge the same day: refused (over_daily:90.5+40.0>120.0)
2. book 18 EUR at 10:00: allowed
2. book 40 EUR at 10:00: refused (caveat_denied:under-25)
2. book 18 EUR at 23:00: refused (caveat_denied:daytime)
2. drop the owner's link to escape its cap: refused (unrooted_capability)
3. charging network verifies the request: True | action: reserve-charger
   request with the bay changed in transit: False
```

## Good to know

- Run the budget verifier where every payment passes, so daily and monthly totals cover all payees.
- A limit for one payee limits that payee only, so set a daily limit too. To keep the totals over a restart, give the verifier `store=FileLimitStore("/var/lib/assistant/limits.json")` (from `vouch.limit_store`), with the file's full path.
- The verifier supplies context values such as `hour` from its own clock and its own records, never from the request.
- `vouch.delegate` and `vouch.sign_intent` give the same narrowing for agent tool calls, and `vouch.AuditTrail` keeps a hash-chained record of what the AI assistant did, checked against a signed head.
- The AI assistant has its own DID, separate from the car's driving identity, so a verifier can always tell a request from the AI assistant apart from a driving decision.

Back to the [index](README.md).
