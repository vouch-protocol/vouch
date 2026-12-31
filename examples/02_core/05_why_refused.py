#!/usr/bin/env python3
"""
05_why_refused.py - Why a check said no, grant lifetimes and rule exceptions

A refusal says which check failed, so you can fix the right thing. This
example shows three of them:

- a credential checked after it ran out, with the end time it was signed with;
- a grant that lasts longer than the server accepts (credential.maxGrantLifetime);
- a call that a rule's except list leaves out.

Run: python 05_why_refused.py
"""

from datetime import datetime, timedelta, timezone

import vouch
from vouch.guard import Call, Guard
from vouch.policy import Rules

boss = vouch.AgentIdentity(persist=False)
helper = vouch.AgentIdentity(persist=False)

# 1. A credential checked one hour after it was made. It lasts five minutes.
credential = boss.sign(action="read", target="crm", resource="customers/7")
later = datetime.now(timezone.utc) + timedelta(hours=1)
# Both of the boss's public keys: Ed25519, and ML-DSA for the post-quantum proof.
boss_mldsa_key = boss.signer.public_key_mldsa_multikey()
outcome = vouch.verify(credential, boss.public_key_jwk, mldsa_public_key=boss_mldsa_key, now=later)
print(f"Too late:      {outcome.reason}, it ended at {outcome.window_time}")

# 2. The server takes grants of one day at most, and keeps VIP customers out.
# A did:key names only its Ed25519 key, so the server pins both keys of the boss
# (trust_key). The boss's grant names the helper's keys, so the server needs
# nothing for the helper.
rules = Rules(target="crm", roots=[boss.did], credential={"maxGrantLifetime": "1d"})
rules = rules.trust_key(boss)
rules = rules.allow("read", resource="customers/**", **{"except": ["customers/vip/**"]})
gate = Guard(rules)

week = boss.delegate(
    to=helper, action="read", target="crm", resource="customers", valid_seconds=7 * 86400
)
credential = helper.sign(
    action="read", target="crm", resource="customers/7", parent_credential=week
)
no = gate.check(credential, Call(action="read", resource="customers/7"))
print(f"Week grant:    {no.reason} ({no.detail})")

# 3. A one-hour grant passes, except for what the rule leaves out.
hour = boss.delegate(
    to=helper, action="read", target="crm", resource="customers", valid_seconds=3600
)
credential = helper.sign(
    action="read", target="crm", resource="customers/7", parent_credential=hour
)
yes = gate.check(credential, Call(action="read", resource="customers/7"))
print(f"Hour grant:    allowed={yes.allowed}")

vip = helper.sign(action="read", target="crm", resource="customers/vip/1", parent_credential=hour)
no = gate.check(vip, Call(action="read", resource="customers/vip/1"))
print(f"VIP customer:  {no.reason}")

assert outcome.window_time is not None and not no.allowed and yes.allowed
print("ALL CHECKS PASSED")
