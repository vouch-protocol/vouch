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

{{code:12_in_car_assistant.py|import vouch|def main}}

**1. Give the AI assistant a budget.** `check_and_record` refuses a payment over any limit, or for a use the budget does not list, and records the ones it allows, atomically. Every reason is returned.

{{code:12_in_car_assistant.py|owner_kp, owner|# 2. Delegation}}

**2. Pass a narrower right down a chain.** The owner caps parking at 25 EUR. The AI assistant passes the right to a parking agent, narrows it to one garage and adds a daytime window. `verify_capability` checks the whole chain from the owner, and every caveat along it.

{{code:12_in_car_assistant.py|# 2. Delegation|# 3. Every request}}

**3. Sign every request.** The charging network verifies the AI assistant's signature and reads exactly what was asked.

{{code:12_in_car_assistant.py|# 3. Every request|if __name__}}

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

{{output:12_in_car_assistant.py}}

## Good to know

- Run the budget verifier where every payment passes, so daily and monthly totals cover all payees.
- A limit for one payee limits that payee only, so set a daily limit too. To keep the totals over a restart, give the verifier `store=FileLimitStore("/var/lib/assistant/limits.json")` (from `vouch.limit_store`), with the file's full path.
- The verifier supplies context values such as `hour` from its own clock and its own records, never from the request.
- `vouch.delegate` and `vouch.sign_intent` give the same narrowing for agent tool calls, and `vouch.AuditTrail` keeps a hash-chained record of what the AI assistant did, checked against a signed head.
- The AI assistant has its own DID, separate from the car's driving identity, so a verifier can always tell a request from the AI assistant apart from a driving decision.

Back to the [index](README.md).
