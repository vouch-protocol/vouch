#!/usr/bin/env python3
"""
04_delegation.py - One-line principal -> agent delegation.

A human (or a supervisor agent) grants a worker agent narrow authority, and the
worker's every signed action is automatically chained under that grant. The
protocol enforces that a worker can only *narrow* the granted authority, never
widen it (Specification §9.3).

Two calls do the whole thing:

    grant = vouch.delegate(action=..., target=..., resource=..., signer=principal)
    tools = sign_tools([...], parent_credential=grant, action=..., target=..., resource="invoices/{invoice_id}")

Run:
    pip install vouch-protocol
    python 04_delegation.py
"""

import os

import vouch
from vouch import (
    Signer,
    Verifier,
    current_credential,
    delegate,
    generate_identity,
    sign_tools as sign_tools,
)
from vouch.keys import keyfile

# --- Principal: a human/supervisor with their own identity --------------------
# generate_identity makes both keys: Ed25519 and ML-DSA (post-quantum), and
# from_keypair hands both to the signer.
principal = generate_identity(domain="alice.example.com")
principal_signer = Signer.from_keypair(principal)

# --- Worker agent: identity resolved automatically from the environment -------
# VOUCH_KEY holds the agent's key file text, so the signer gets both its keys.
agent = generate_identity(domain="billing-agent.example.com")
os.environ["VOUCH_KEY"] = keyfile.dumps(keyfile.from_key_pair(agent))
os.environ["VOUCH_DID"] = agent.did

# 1) The principal delegates narrow authority in ONE call.
grant = delegate(
    action="charge",
    target="api.payments.example.com",
    resource="invoices",  # the agent may act only within "invoices"
    to=agent.did,
    signer=principal_signer,
)
print(f"Grant issued by {grant['issuer']}")
print(f"  granting: {grant['credentialSubject']['intent']}")


# 2) The agent's tools are chained under the grant in ONE call.
def charge_invoice(invoice_id: str, amount: float) -> str:
    return f"charged {amount} on {invoice_id}"


# The action and target restate the grant; the resource template fills in the
# invoice_id argument ("invoices/42") and so narrows the grant. A call outside
# the grant is not run: it raises SigningRefusedError.
tools = sign_tools(
    [charge_invoice],
    parent_credential=grant,
    action="charge",
    target="api.payments.example.com",
    resource="invoices/{invoice_id}",
)

# When the agent acts, the signed credential carries the full delegation chain.
tools[0](invoice_id="42", amount=99.0)
cred = current_credential()
chain = cred["credentialSubject"]["delegationChain"]
print("\nAgent acted. Its credential carries a delegation chain:")
print(f"  {chain[0]['issuer']}  ->  {chain[0]['subject']}")

# The verifier pins the principal as the trusted root of the chain. It also
# knows the ML-DSA key of each signer, to check the post-quantum proofs. (Left
# out, it would read them from each did:web DID document.)
mldsa_keys = {
    principal.did: principal.key_for("ML-DSA").public_key,
    agent.did: agent.key_for("ML-DSA").public_key,
}
ok, passport = Verifier.verify(
    cred,
    agent.public_key_jwk,
    trusted_root={principal.did: principal.public_key_jwk},
    mldsa_key_resolver=mldsa_keys.get,
)
print(f"\nVerifies: {ok} | agent intent: {passport.intent['resource']}")
print("The verifier can see the action was authorized by the principal,")
print("and that the agent stayed within the 'invoices' grant.")
