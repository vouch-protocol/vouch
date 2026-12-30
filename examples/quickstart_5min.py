"""Vouch Protocol in 5 minutes: sign, verify, and give a helper a job card.

Before you run it:

    pip install vouch-protocol
    vouch init

Then:

    python examples/quickstart_5min.py

It opens the identity ``vouch init`` saved and does four things:

1. Signs a credential. It carries two signatures: Ed25519, and ML-DSA,
   which is built to hold up against quantum computers.
2. Checks the credential.
3. Turns one prompt into a job card for a helper: 3 customer lookups.
4. Puts a guard in front of the tools, then lets the helper try. Three
   lookups go through. The 4th lookup, and a delete the prompt never
   asked for, are refused.

Nothing leaves your computer. The guard and the count live in this script.
"""

from vouch import AgentIdentity, Guard
from vouch.job import MemoryJobStore
from vouch.policy import Rules

# The identity `vouch init` saved.
me = AgentIdentity.load()
print("Me:", me.did)

# Step 3: sign. Two signatures by default.
credential = me.sign(action="read", target="crm", resource="customers/7")
print("Signatures:", ", ".join(proof["cryptosuite"] for proof in credential["proof"]))

# Step 4: verify.
ok, passport = me.verify(credential)
print("Valid:", ok, "| signed by me:", passport.issuer == me.did)

# Step 5: one prompt becomes a job card for a helper.
helper = AgentIdentity(persist=False)
tools = [
    {"name": "look_up_customer", "arguments": ["customer_id"]},
    {"name": "delete_customer", "arguments": ["customer_id"]},
]
store = MemoryJobStore()  # the card's count, kept in memory


def say_yes(screen, body):
    print(screen)
    return True  # in your app, ask the person here


card = me.job_card(
    "Look up 3 customers",
    to=helper.did,
    tools=tools,
    target="crm",
    store=store,
    approve=say_yes,
)

# Step 6: a guard in front of the tools. It trusts cards you sign.
rules = Rules(target="crm", roots=[me.did]).trust_key(me)
for tool in tools:
    rules = rules.allow(tool["name"], resource="job:*/*")
guard = Guard(rules, job_store=store, audit=False)


def ask(action, **arguments):
    request = helper.sign_call(action, parent_credential=card, **arguments)
    decision = guard.check_call(request)
    return "ALLOWED" if decision.allowed else "REFUSED: " + (decision.help or decision.reason)


for number in range(1, 5):
    print(f"Look up customer {number}:", ask("look_up_customer", customer_id=f"C{number}"))
print("Delete customer 1:", ask("delete_customer", customer_id="C1"))
