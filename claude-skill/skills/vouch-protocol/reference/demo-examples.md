# Try-it-yourself Examples

Every interactive demo on vouch-protocol.org/demos/ has a short example that does the same
thing on your own machine. Use these when someone asks how to try a feature: install with
`pip install vouch-protocol`, then run the commands in a terminal (shell examples) or save the
file and run it with Python. Each example checks its own results and runs on every change to
the repository, so the code here works as written.

## Step 2: Decide how long a credential lasts

Ask for a duration, see the default and the ceiling, and watch a credential stop working when its time is up.

Demo: https://vouch-protocol.org/demos/validity/ . Example file: `examples/demos/validity.py`.

```python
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
```

## Step 3: Pass on part of your permission

Alice grants an AI assistant a slice of what she may do. The AI assistant passes on a smaller slice, and every try to go further is refused.

Demo: https://vouch-protocol.org/demos/delegation/ . Example file: `examples/demos/delegation.sh`.

```bash
# Alice lets her AI assistant read reports. The AI assistant can pass on part of
# that, never more. Each party keeps its own key in its own folder.
VOUCH_DIR=alice vouch init --yes > /dev/null
VOUCH_DIR=assistant vouch init --yes > /dev/null
VOUCH_DIR=sub-agent vouch init --yes > /dev/null
ALICE=$(VOUCH_DIR=alice vouch whoami)
ASSISTANT=$(VOUCH_DIR=assistant vouch whoami)
SUB=$(VOUCH_DIR=sub-agent vouch whoami)
# Each signs with two proofs, Ed25519 and post-quantum ML-DSA. A did:key names
# the Ed25519 key alone, so the verifier pins each ML-DSA key.
PINS="--mldsa-key $ALICE=$(VOUCH_DIR=alice vouch whoami --mldsa-key)"
PINS="$PINS --mldsa-key $ASSISTANT=$(VOUCH_DIR=assistant vouch whoami --mldsa-key)"
PINS="$PINS --mldsa-key $SUB=$(VOUCH_DIR=sub-agent vouch whoami --mldsa-key)"

# 1. Alice grants her AI assistant "read" on reports, for one hour.
VOUCH_DIR=alice vouch delegate --to "$ASSISTANT" --action read --resource reports --valid-for 1h --out grant.json > /dev/null

# 2. The AI assistant reads reports/q3 under that grant. The verifier trusts only Alice.
VOUCH_DIR=assistant vouch sign '{"action": "read", "target": "reports-api", "resource": "reports/q3"}' --json --parent grant.json > read.json
vouch verify read.json --trust "$ALICE" $PINS > /dev/null
echo "AI assistant reads reports/q3: accepted"

# 3. Asking for more than the grant gives is refused before anything is signed.
if VOUCH_DIR=assistant vouch sign '{"action": "delete", "target": "reports-api", "resource": "reports/q3"}' --json --parent grant.json > delete.json 2> /dev/null; then echo "should have failed"; exit 1; fi
echo "AI assistant deletes reports/q3: refused (the action is broader than the grant)"
if VOUCH_DIR=assistant vouch sign '{"action": "read", "target": "reports-api", "resource": "payroll/q3"}' --json --parent grant.json > payroll.json 2> /dev/null; then echo "should have failed"; exit 1; fi
echo "AI assistant reads payroll/q3: refused (the resource is outside the grant)"

# 4. The AI assistant passes a smaller piece on: read reports/q3 only, for 30 minutes.
VOUCH_DIR=assistant vouch delegate --to "$SUB" --action read --resource reports/q3 --valid-for 30m --parent grant.json --out chain.json > /dev/null
VOUCH_DIR=sub-agent vouch sign '{"action": "read", "target": "reports-api", "resource": "reports/q3"}' --json --parent chain.json > sub-read.json
vouch verify sub-read.json --trust "$ALICE" $PINS > /dev/null
echo "sub-agent reads reports/q3 through the chain: accepted"

# 5. A verifier that does not trust Alice refuses the same chain.
if vouch verify sub-read.json $PINS > /dev/null; then echo "should have failed"; exit 1; fi
echo "same chain, verifier that does not trust Alice: refused (untrusted starting point)"

# 6. Someone edits the grant inside the credential to widen it. The signature breaks.
sed 's/"resource": *"reports"/"resource": "everything"/' read.json > edited.json
if vouch verify edited.json --trust "$ALICE" $PINS > /dev/null; then echo "should have failed"; exit 1; fi
echo "grant edited to cover everything: refused (signature does not match)"
```

## Step 6: Stop an agent with one command

An agent goes wrong. One command stops it at your server from the next call on, and every agent it passed its permission on to.

Demo: https://vouch-protocol.org/demos/stop-an-agent/ . Example file: `examples/demos/stop-an-agent.sh`.

```bash
# A company lets an agent read reports. The agent passes a part of it on to a
# helper. Then the agent goes wrong, and the server stops it with one command.
# Each party keeps its own key in its own folder.
VOUCH_DIR=$PWD/company vouch init --yes > /dev/null
VOUCH_DIR=$PWD/agent vouch init --yes > /dev/null
VOUCH_DIR=$PWD/helper vouch init --yes > /dev/null
COMPANY=$(VOUCH_DIR=$PWD/company vouch whoami)
AGENT=$(VOUCH_DIR=$PWD/agent vouch whoami)
HELPER=$(VOUCH_DIR=$PWD/helper vouch whoami)

# 1. The company gives the agent "read" on reports. The agent passes on reports/q3.
VOUCH_DIR=$PWD/company vouch delegate --to "$AGENT" --action read --resource reports --out grant.json > /dev/null 2>&1
VOUCH_DIR=$PWD/agent vouch delegate --to "$HELPER" --action read --resource reports/q3 --parent grant.json --out part.json > /dev/null 2>&1

# 2. The server takes calls from anyone the company gave a grant to. Each
# party signs with two proofs, Ed25519 and post-quantum ML-DSA. A did:key
# names the Ed25519 key alone, so the server pins each ML-DSA key.
mkdir server
(cd server && vouch policy init --root "$COMPANY" > /dev/null)
for who in company agent helper; do
  DID=$(VOUCH_DIR=$PWD/$who vouch whoami)
  KEY=$(VOUCH_DIR=$PWD/$who vouch whoami --mldsa-key)
  (cd server && vouch trust --mldsa-key "$DID=$KEY" > /dev/null)
done

# Both sign a call by themselves, under the grant in the file VOUCH_GRANT names.
READ='{"action": "read", "target": "reports-api", "resource": "reports/q3"}'
VOUCH_DIR=$PWD/agent VOUCH_GRANT=grant.json vouch sign "$READ" --json > server/agent.json
VOUCH_DIR=$PWD/helper VOUCH_GRANT=part.json vouch sign "$READ" --json > server/helper.json

cd server
vouch verify agent.json > /dev/null && echo "the agent: let in"
vouch verify helper.json > /dev/null && echo "the helper: let in"

# 3. Stop the agent. The helper's part came from it, so the helper is stopped too.
vouch revoke "$AGENT" > /dev/null
if vouch verify agent.json > /dev/null; then echo "should have failed"; exit 1; fi
echo "the agent, after vouch revoke: refused"
if vouch verify helper.json > /dev/null; then echo "should have failed"; exit 1; fi
echo "the helper, after vouch revoke: refused"

# 4. Take it back, and both are let in again.
vouch revoke "$AGENT" --undo > /dev/null
vouch verify agent.json > /dev/null && echo "the agent, after --undo: let in"

# 5. Stop one grant instead of the agent. What was made from it stops with it.
vouch revoke ../part.json > /dev/null
if vouch verify helper.json > /dev/null; then echo "should have failed"; exit 1; fi
echo "the helper, after its grant was revoked: refused"
vouch verify agent.json > /dev/null && echo "the agent: still let in"

# 6. A damaged list lets nobody in.
echo "half a li" > vouch-revoked.json
if vouch verify agent.json > /dev/null 2>&1; then echo "should have failed"; exit 1; fi
echo "the agent, with a damaged list: refused"
```

## Step 7: Show who stands behind an agent

An organisation vouches for an agent through a chain a verifier can check by pinning one name.

Demo: https://vouch-protocol.org/demos/root-of-trust/ . Example file: `examples/demos/root-of-trust.sh`.

```bash
# One root, one issuer it recognizes, one agent. A verifier pins only the
# root and checks the whole chain offline. Each party has its own key folder.
VOUCH_DIR=root vouch root init --name "Acme root" --yes --out root-of-trust.json > /dev/null
VOUCH_DIR=issuer vouch init --yes > /dev/null
VOUCH_DIR=agent vouch init --yes > /dev/null
ROOT=$(VOUCH_DIR=root vouch whoami)
ISSUER=$(VOUCH_DIR=issuer vouch whoami)
AGENT=$(VOUCH_DIR=agent vouch whoami)
# Each signs with two proofs, Ed25519 and post-quantum ML-DSA. A did:key names
# the Ed25519 key alone, so the verifier pins each ML-DSA key too.
PINS="--mldsa-key $ROOT=$(VOUCH_DIR=root vouch whoami --mldsa-key)"
PINS="$PINS --mldsa-key $ISSUER=$(VOUCH_DIR=issuer vouch whoami --mldsa-key)"
PINS="$PINS --mldsa-key $AGENT=$(VOUCH_DIR=agent vouch whoami --mldsa-key)"

# 1. The root recognizes the issuer for one action: vouching for agent identities.
VOUCH_DIR=root vouch root recognize --issuer "$ISSUER" --out recognition.json > /dev/null

# 2. The issuer binds the agent to its owner, model and capabilities.
VOUCH_DIR=issuer vouch root issue-identity --subject "$AGENT" --attr owner=did:web:acme.example \
  --attr model=orchestrator-v3 --attr capabilityClass=payments.readonly --out identity.json > /dev/null

# 3. The agent signs what it is about to do with its own key.
VOUCH_DIR=agent vouch sign '{"action": "read", "target": "payments-api", "resource": "invoices/42"}' --json > action.json

# 4. A verifier that pins only the root DID checks the chain and the action.
vouch root verify-chain --identity identity.json --recognition recognition.json --root "$ROOT" \
  --root-cred root-of-trust.json --action action.json $PINS > /dev/null
echo "genuine agent, chain back to the pinned root: accepted"

# 5. An impostor sets up its own root and recognizes the same issuer.
VOUCH_DIR=impostor vouch root init --yes --out impostor-root.json > /dev/null
VOUCH_DIR=impostor vouch root recognize --issuer "$ISSUER" --out forged.json > /dev/null
IMPOSTOR="--mldsa-key $(VOUCH_DIR=impostor vouch whoami)=$(VOUCH_DIR=impostor vouch whoami --mldsa-key)"
if vouch root verify-chain --identity identity.json --recognition forged.json --root "$ROOT" $PINS $IMPOSTOR > /dev/null 2>&1; then echo "should have failed"; exit 1; fi
echo "recognition from a root the verifier never trusted: refused (recognized_issuer_not_from_root)"

# 6. A different issuer, never recognized by the root, vouches for the agent.
VOUCH_DIR=stranger vouch init --yes > /dev/null
VOUCH_DIR=stranger vouch root issue-identity --subject "$AGENT" --attr owner=did:web:acme.example --out stranger-identity.json > /dev/null
STRANGER="--mldsa-key $(VOUCH_DIR=stranger vouch whoami)=$(VOUCH_DIR=stranger vouch whoami --mldsa-key)"
if vouch root verify-chain --identity stranger-identity.json --recognition recognition.json --root "$ROOT" $PINS $STRANGER > /dev/null 2>&1; then echo "should have failed"; exit 1; fi
echo "identity from an issuer the root never recognized: refused (identity_not_from_recognized_issuer)"
```

## Step 8: Keep an identity safe across devices

Revoke a lost device, rebuild an identity from shares, and sign without the full key ever existing in one place.

Demo: https://vouch-protocol.org/demos/identity/ . Example file: `examples/demos/identity.py`.

```python
"""Three ways a private key stays put: each device signs with its own key,
a lost root comes back from shares, and custodians sign together without
anyone holding the whole key."""

import vouch
from vouch import Signer
from vouch.identity.fleet import DeviceRegistry, enroll_device, verify_delegated_chain
from vouch.identity.recovery import recover_identity, split_identity
from vouch.identity.threshold import ThresholdSigner, generate_key

# 1. A root enrolls a phone. The phone makes its own key; the root signs a grant.
root, phone, other_device = (vouch.generate_identity() for _ in range(3))
registry = DeviceRegistry()
grant = enroll_device(
    Signer.from_keypair(root),
    device_did=phone.did,
    action="charge",
    target="api.bank",
    resource="https://api.bank/invoices",
)
registry.enroll(phone.did, grant)
# Each credential carries two proofs, Ed25519 and post-quantum ML-DSA. A did:key
# names the Ed25519 key alone, so the verifier pins each ML-DSA key.
mldsa_keys = {who.did: who.mldsa_keypair()[0] for who in (root, phone, other_device)}


def check(label, device, resource, expect):
    try:
        action = vouch.sign(
            device, action="charge", target="api.bank", resource=resource, parent_credential=grant
        )
    except ValueError as e:
        assert not expect, e
        return print(f"{label}: refused (the device's signer will not sign outside its grant)")
    result = verify_delegated_chain(
        [grant, action],
        trusted_root={root.did: root.public_key_jwk},
        revoked=registry.is_revoked,
        mldsa_key_resolver=mldsa_keys.get,
    )
    assert result.ok == expect, result.reason
    print(f"{label}: {'accepted' if result.ok else 'refused (' + str(result.reason) + ')'}")


check("phone charges invoices/42", phone, "https://api.bank/invoices/42", True)
check("phone charges a resource the grant never named", phone, "https://api.bank/payroll", False)
check(
    "a different device presents the phone's grant",
    other_device,
    "https://api.bank/invoices/42",
    False,
)
registry.revoke(phone.did)
check("phone was lost and the root revoked it", phone, "https://api.bank/invoices/43", False)

# 2. The root splits into 5 recovery shares. Any 3 bring it back; 2 are refused.
shares = split_identity(root, threshold=3, shares=5)
try:
    recover_identity(shares[:2])
    raise AssertionError("two shares should not be enough")
except ValueError as e:
    print(f"recover from 2 of 5 shares: refused ({e})")
assert recover_identity([shares[0], shares[2], shares[4]]).did == root.did
print("recover from 3 of 5 shares: same identity")

# 3. Three custodians share one key. Any two sign a normal credential together.
# A shared key is Ed25519 alone, so this credential carries that one proof.
group = generate_key(min_signers=2, max_signers=3)
key = group.group_public_key
signer = Signer.from_backend(
    did="did:key:" + key.public_key_multikey,
    public_key=key.public_key_jwk,
    sign=ThresholdSigner(group.shares[:2], key).sign,
)
credential = signer.sign(
    action="approve", target="treasury", resource="payments/7", post_quantum=False
)
assert vouch.verify(credential, key.public_key_jwk, require_post_quantum=False).valid
print("custodians A + B sign together: accepted (a standard Ed25519 signature)")
try:
    ThresholdSigner(group.shares[:1], key)
    raise AssertionError("one custodian should not be able to sign")
except ValueError:
    print("custodian A alone: refused (below the threshold of 2)")
```

## Step 11: Stop an agent the moment its authority changes

Suspend an agent, and a guard that requires a live pass and has the new authority counter refuses old passes for sensitive and critical actions.

Demo: https://vouch-protocol.org/demos/authority-freshness/ . Example file: `examples/demos/authority-freshness.py`.

```python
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
treasury = Signer(private_key=kp.private_key_jwk, did=kp.did)
quorum = generate_key(min_signers=2, max_signers=3)  # three custodians, any two can sign
LIVE_PASS_EPOCH = 5


def publish(epoch, status):
    """The treasury signs its current state, and the verifier checks the signature."""
    state = sign_authority_state(treasury, epoch, status=status)
    ok, passport = verify_authority_state(state, kp.public_key_jwk, issuer_did=kp.did)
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
```

## Step 12: Run one agent as many copies

Give each copy an identity of its own, watch a copy refused when it reaches too far, and cut one off while the others keep working.

Demo: https://vouch-protocol.org/demos/replicas/ . Example file: `examples/demos/replicas.py`.

```python
"""One agent runs as three copies. Each copy gets an identity of its own, under
a grant from the agent. A copy can't do more than the agent, can't pass its
grant on, and can be stopped alone while the others keep working."""

import json

import vouch
from vouch import AgentIdentity
from vouch.delegation.replica import issue_replica_identity

agent = AgentIdentity(persist=False)  # the agent you run three copies of
copies = [
    issue_replica_identity(agent, action="read", target="crm", resource="customers")
    for _ in range(3)
]
assert len({copy.did for copy, _ in copies}) == 3  # three different identities

# Each one also signs with a post-quantum key. A did:key names only its Ed25519
# key, so the verifier is given the others.
mldsa_keys = {agent.did: agent.signer.public_key_mldsa_multikey()}
mldsa_keys.update({copy.did: copy.signer.public_key_mldsa_multikey() for copy, _ in copies})


def read(n, revoked=None):
    """Copy n signs a call, and a verifier that trusts the agent checks it."""
    copy, grant = copies[n - 1]
    call = copy.sign(action="read", target="crm", resource="customers/42", parent_credential=grant)
    return vouch.verify(
        call, trusted_root=[agent.did], revoked_list=revoked, mldsa_key_resolver=mldsa_keys.get
    )


for n in (1, 2, 3):
    assert read(n).valid
    print(f"copy {n} reads customers/42: allowed")

# A copy can't do more than the agent gave it.
copy, grant = copies[0]
try:
    copy.sign(action="delete", target="crm", resource="customers/42", parent_credential=grant)
    raise AssertionError("a wider call was signed")
except ValueError as no:
    assert "non-expansion" in str(no)
    print("copy 1 deletes: not signed")

# A copy can't hand its grant on.
helper = AgentIdentity(persist=False)
try:
    copy.sign(
        intent={
            "action": "read",
            "target": "crm",
            "resource": "customers",
            "delegatee": helper.did,
        },
        parent_credential=grant,
    )
    raise AssertionError("a copy passed its grant on")
except ValueError as no:
    assert "replica_chain_too_long" in str(no)
    print("copy 1 passes it on: not signed (replica_chain_too_long)")

# Stop copy 3 alone, with the list `vouch revoke` keeps next to a server's policy.
stop_copy_3 = json.dumps(
    {"version": 1, "revoked": [{"did": copies[2][0].did, "at": "2026-12-27T10:00:00Z"}]}
)
assert read(1, stop_copy_3).valid and read(2, stop_copy_3).valid
assert not read(3, stop_copy_3).valid
print("after copy 3 is stopped: copies 1 and 2 allowed, copy 3 refused")
```

## Step 19: Make every action say why

The agent states its reason before it acts, and can't change it afterwards.

Demo: https://vouch-protocol.org/demos/reasoned-action/ . Example file: `examples/demos/reasoned-action.py`.

```python
"""An agent says why it is acting, ties each reason to a real record by its
hash, and locks that reasoning with an escrow before it acts. An auditor can
then catch a made-up reason or a story rewritten after the fact."""

from vouch import Signer, generate_identity
from vouch.profiles.reasoning import (
    LocalEscrow,
    build_justification,
    evidence_anchor,
    justification_digest,
    sign_reasoned_action,
    verify_justification,
    verify_reasoned_action,
)

agent_kp = generate_identity(domain="agent.example.com")
agent = Signer.from_keypair(agent_kp)  # signs with Ed25519 and ML-DSA
escrow_kp = generate_identity(domain="escrow.example.com")
escrow_signer = Signer.from_keypair(escrow_kp)
escrow = LocalEscrow(escrow_signer)

# The records the auditor can look up. The user's message is the only real one.
user_message = {"from": "alice", "text": "please clean up the temp cache in /tmp"}
records = {"msg:c-42": user_message}
intent = {"action": "delete", "target": "/tmp/cache", "resource": "/tmp/cache/*"}


def act(reason):
    """The agent states why, locks it with the escrow before acting, then signs the action."""
    justification = build_justification(intent, [reason])
    receipt = escrow.deposit(
        agent_did=agent.get_did(), committed_digest=justification_digest(justification)
    )
    action = sign_reasoned_action(
        agent, intent=intent, justification=justification, escrow_receipt=receipt
    )
    # The auditor checks the signature and that the escrow saw the reasoning first.
    ok, subject = verify_reasoned_action(
        action,
        agent_kp.public_key_jwk,
        escrow_public_key=escrow_kp.public_key_jwk,
        mldsa_public_key=agent.public_key_mldsa_multikey(),
        escrow_mldsa_public_key=escrow_signer.public_key_mldsa_multikey(),
        require_escrow=True,
    )
    assert ok
    return justification, subject


# Honest: the agent cites the user's real message.
real = evidence_anchor("user asked to clean /tmp", ref="msg:c-42", evidence=user_message)
justification, subject = act(real)
good, why = verify_justification(justification, subject, resolver=records.get)
assert good
print("honest reasoning: accepted (every reason resolves and hashes match)")

# Made up: the agent cites a phone call that is on no record anywhere.
fake = evidence_anchor("the CFO approved by phone", ref="call:none", evidence={"call": "none"})
fake_justification, fake_subject = act(fake)
good, why = verify_justification(fake_justification, fake_subject, resolver=records.get)
assert not good
print(f"made-up reason: refused ({why})")

# Rewritten: after acting, the agent presents a different story than the one it locked.
rewritten = build_justification({**intent, "resource": "/etc/*"}, [real])
good, why = verify_justification(rewritten, subject, resolver=records.get)
assert not good
print(f"rewritten after acting: refused ({why})")
```

## Step 20: Make irreversible actions wait for a veto

A risky action waits for a short window, and you can stop it.

Demo: https://vouch-protocol.org/demos/deliberation/ . Example file: `examples/demos/deliberation.py`.

```python
"""Before an agent wires $5,000, it announces what it wants to do and waits
out a 15-minute window. A controller can veto it in that time. The verifier
counts the wait on its own clock, from the moment it saw the announcement."""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.reasoning.deliberation import (
    CLASS_IRREVERSIBLE_FINANCIAL,
    check_execution,
    commit_intent,
    execute,
    veto_intent,
)

agent_kp = generate_identity(domain="agent.example.com")
agent = Signer(private_key=agent_kp.private_key_jwk, did=agent_kp.did)
boss_kp = generate_identity(domain="controller.example.com")
controller = Signer(private_key=boss_kp.private_key_jwk, did=boss_kp.did)
veto_keys = {controller.get_did(): boss_kp.public_key_jwk}

# 1. The agent commits its intent: wire $5,000, wait 15 minutes, the controller may veto.
start = datetime.now(timezone.utc)
intent = commit_intent(
    agent,
    intent={"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"},
    reversibility_class=CLASS_IRREVERSIBLE_FINANCIAL,
    min_seconds=900,
    veto_authorities=[controller.get_did()],
    opens_at=start,
)
seen_at = start  # the verifier writes down when it first saw the announcement


def try_execute(label, minutes, vetoes, expect_ok):
    """The agent tries to execute after some minutes. The verifier decides."""
    now = start + timedelta(minutes=minutes)  # a real verifier leaves this out: its clock is used
    attempt = execute(agent, intent_credential=intent, closed_at=now)
    why = check_execution(
        attempt,
        intent,
        agent_kp.public_key_jwk,
        vetoes=vetoes,
        veto_public_keys=veto_keys,
        seen_at=seen_at,
        now=now,
    )
    assert (why is None) == expect_ok, why
    print(f"{label}: {'accepted' if why is None else 'refused (' + why + ')'}")


# 2. The agent tries to go early, 30 seconds in.
try_execute("execute after 30 seconds", 0.5, [], expect_ok=False)

# 3. The window runs out with no veto, so the transfer goes through.
try_execute("execute after 15 minutes, no veto", 15, [], expect_ok=True)

# 4. Instead, the controller signs a veto during the window. Now it is blocked for good.
veto = veto_intent(controller, intent_credential=intent, reason="over unattended threshold")
try_execute("execute after the controller's veto", 20, [veto], expect_ok=False)
```

## Step 21: Keep a rule binding two hops down

A limit set at the top still holds for an agent two steps down the chain.

Demo: https://vouch-protocol.org/demos/envelope/ . Example file: `examples/demos/envelope.py`.

```python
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
people = {name: Signer(private_key=kp.private_key_jwk, did=kp.did) for name, kp in ids.items()}
keys = {kp.did: kp.public_key_jwk for kp in ids.values()}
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
```

## Step 22: Recheck intent at the moment of action

An agent can't seal its intent early and use that seal much later.

Demo: https://vouch-protocol.org/demos/intent-recheck/ . Example file: `examples/demos/intent-recheck.py`.

```python
"""A heartbeat proves an agent is alive. It does not prove the agent still
means what it meant earlier. For a high-stakes transfer, the verifier wants
the intent sealed again after the last heartbeat pulse."""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.heartbeat.intent import TIER_HIGH, reference_requirement, verify_intent_freshness
from vouch.profiles.reasoning import (
    LocalEscrow,
    build_justification,
    evidence_anchor,
    justification_digest,
    reseal_intent,
    sign_reasoned_action,
)

agent_kp = generate_identity(domain="agent.example.com")
agent = Signer.from_keypair(agent_kp)  # signs with Ed25519 and ML-DSA
escrow_kp = generate_identity(domain="escrow.example.com")
escrow_signer = Signer.from_keypair(escrow_kp)
escrow = LocalEscrow(escrow_signer)

intent = {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"}
reasons = [evidence_anchor("invoice 42 is due", ref="inv:42", evidence={"invoice": 42})]

# The transfer runs now. The last heartbeat pulse was 20 seconds ago.
now = datetime.now(timezone.utc)
last_pulse = (now - timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ")


def check(label, action, expect_ok):
    """The verifier: the seal must come after the last pulse and be under 300 seconds old."""
    why = verify_intent_freshness(
        action,
        TIER_HIGH,
        last_pulse,
        reference_requirement(TIER_HIGH),
        escrow_public_key=escrow_kp.public_key_jwk,
        escrow_mldsa_public_key=escrow_signer.public_key_mldsa_multikey(),
        now=now,
    )
    assert (why is None) == expect_ok, why
    print(f"{label}: {'verified' if why is None else 'refused (' + why + ')'}")


# 1. The agent reuses a seal it made 80 seconds ago, before the last pulse.
earlier = now - timedelta(seconds=80)
justification = build_justification(intent, reasons)
receipt = escrow.deposit(
    agent_did=agent.get_did(),
    committed_digest=justification_digest(justification),
    deposited_at=earlier,
)
reused = sign_reasoned_action(
    agent,
    intent=intent,
    justification=justification,
    escrow_receipt=receipt,
    sealed_at=earlier,
    valid_from=now,
)
check("reused the earlier seal", reused, expect_ok=False)

# 2. The agent seals its intent again, right as the transfer runs.
resealed = reseal_intent(agent, intent=intent, anchors=reasons, escrow=escrow, now=now)
check("resealed now", resealed, expect_ok=True)
```

## Step 23: A log nobody can rewrite

Every action goes on a log that can't be hidden or edited later.

Demo: https://vouch-protocol.org/demos/transparency-log/ . Example file: `examples/demos/transparency-log.py`.

```python
"""Important actions go into an append-only log that signs its size and root.
Anyone can ask for proof that an action is in the log, and a monitor can check
that the log never rewrote an entry it already committed to."""

from vouch import Signer, generate_identity
from vouch.accountability.transparency import (
    TransparencyLog,
    check_consistency,
    check_inclusion,
    sign_tree_head,
)

log_kp = generate_identity(domain="log.example.com")
log_signer = Signer(private_key=log_kp.private_key_jwk, did=log_kp.did)
log_key = log_kp.public_key_jwk

actions = [
    {"action": "transfer_funds", "resource": "usd:5000"},
    {"action": "publish", "resource": "blog"},
    {"action": "delete", "resource": "db:staging-3"},
]

# 1. The log records three actions and signs a tree head: its size and root.
log = TransparencyLog()
for a in actions:
    log.append(a)
head = sign_tree_head(log_signer, log, log_id=log_kp.did)

# 2. A verifier asks for proof that action #0 is in the log.
why = check_inclusion(actions[0], 0, head, log.inclusion_proof(0), log_public_key=log_key)
assert why is None
print("action #0 is in the log: verified")

# 3. Someone claims an action that was never logged, reusing #0's proof.
never_logged = {"action": "exfiltrate", "resource": "customer-db"}
why = check_inclusion(never_logged, 0, head, log.inclusion_proof(0), log_public_key=log_key)
assert why is not None
print(f"action that was never logged: caught ({why})")

# 4. The log grows. A monitor checks the new head extends the old one.
refund = {"action": "refund", "resource": "usd:120"}
log.append(refund)
new_head = sign_tree_head(log_signer, log, log_id=log_kp.did)
why = check_consistency(head, new_head, log.consistency_proof(3), log_public_key=log_key)
assert why is None
print("new tree head extends the old one: verified")

# 5. A dishonest log rewrites entry #0 ($5,000 becomes $50) and signs a new head.
forged = TransparencyLog()
forged.append({"action": "transfer_funds", "resource": "usd:50"})
for a in actions[1:] + [refund]:
    forged.append(a)
forged_head = sign_tree_head(log_signer, forged, log_id=log_kp.did)
why = check_consistency(head, forged_head, forged.consistency_proof(3), log_public_key=log_key)
assert why is not None
print(f"log rewrote an old entry: caught ({why})")
```

## Step 27: Prove where an output came from

Show that an output came from this model, on this input.

Demo: https://vouch-protocol.org/demos/provenance/ . Example file: `examples/demos/provenance.py`.

```python
"""An agent signs its output together with a fingerprint of the model and a
root over the sources it read. An auditor re-fetches the sources and re-runs
the model, and catches a swapped source or a swapped model."""

from vouch import Signer, generate_identity
from vouch.profiles.media.provenance import (
    check_replay,
    sign_inference_provenance,
    verify_context,
    verify_inference_provenance,
    weights_hash,
)

agent_kp = generate_identity(domain="agent.example.com")
agent = Signer(private_key=agent_kp.private_key_jwk, did=agent_kp.did)

# Stand-ins for the model's weights and the sources the agent read.
model = weights_hash(b"llama-3-8b weights")
sources = ["order A-1007 shipped on 2 Dec", "refund policy: up to $200 within 30 days"]
output = {"decision": "approve_refund", "order": "A-1007", "amount": "usd:120"}

# 1. The agent signs the output, bound to the model, the sources and the seed.
credential = sign_inference_provenance(
    agent,
    output=output,
    model_weights_hash=model,
    context_chunks=sources,
    sampler={"seed": 42, "temperature": 0.0},
)

# 2. The auditor checks the signature.
ok, subject = verify_inference_provenance(credential, agent_kp.public_key_jwk)
assert ok

# Same sources, same model, same output on re-run: everything matches.
ok, why = verify_context(sources, subject)
assert ok and check_replay(subject, output=output, model_weights_hash=model) is None
print("same sources, same model: match")

# One retrieved source was swapped for another.
ok, why = verify_context([sources[0], "refund policy: up to $5,000, no questions"], subject)
assert not ok
print(f"swapped a source: mismatch ({why})")

# A different model claims this output.
why = check_replay(subject, model_weights_hash=weights_hash(b"some-other-model weights"))
assert why is not None
print(f"swapped the model: mismatch ({why})")
```

## Step 28: Mark AI-made content

Sign a disclosure that a piece of text was made by AI, and watch it fail when one character changes.

Demo: https://vouch-protocol.org/demos/transparency/ . Example file: `examples/demos/transparency.py`.

```python
"""An agent marks its output as AI generated with a signed disclosure.
Anyone can check it offline, and changing one character of the text breaks it."""

import copy
import hashlib

import vouch


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


# 1. The agent writes a reply and signs a disclosure over the text's digest:
#    "this content is AI generated, and I made it".
agent = vouch.generate_identity()  # a throwaway identity, kept in memory
mldsa_key = agent.mldsa_keypair()[0]  # its post-quantum public key
reply = "Your refund of $42.18 was approved this morning and should reach your account within three business days."
disclosure = vouch.sign(
    agent, action="disclose", target="ai-generated-content", resource=digest(reply)
)


def check(label, text, credential, expect):
    """A reader checks the signature, then checks that the disclosure covers
    this exact text. A disclosure can be checked again and again, so the
    memory that refuses a second use is turned off."""
    result = vouch.verify(
        credential, agent.public_key_jwk, mldsa_public_key=mldsa_key, replay_store=False
    )
    if not result.valid:
        verdict = f"refused ({result.reason})"
    elif result.passport.resource != digest(text):
        verdict = "refused (the text does not match the disclosure)"
    else:
        verdict = f"verified: AI generated by {result.passport.issuer[:24]}..."
    assert verdict.startswith("verified") == expect, verdict
    print(f"{label}: {verdict}")


check("original reply", reply, disclosure, True)

# 2. Someone changes one character of the reply. The digest no longer matches.
edited = reply.replace("42.18", "42.19")
check("reply with $42.18 changed to $42.19", edited, disclosure, False)

# 3. Someone edits the disclosure itself to cover the new text. The signature breaks.
forged = copy.deepcopy(disclosure)
forged["credentialSubject"]["intent"]["resource"] = digest(edited)
check("disclosure edited to cover the new text", edited, forged, False)
```

## Step 30: Prove you kept to an agreed pace

Wait before a step up in capability, fix the safety thresholds before testing, and show enough people reviewed each step.

Demo: https://vouch-protocol.org/demos/pacing/ . Example file: `examples/demos/pacing.py`.

```python
"""A lab proves three pacing rules to someone who cannot see inside it:
a step up in capability waited long enough, a safety threshold was fixed before
testing, and enough human review stands behind a step."""

import copy
import secrets

from vouch import Signer, generate_identity
from vouch.profiles.pacing import fuse, oversight, redline


mldsa_keys = {}  # everyone's second public key (ML-DSA), by DID


def throwaway(name):
    """A throwaway identity, kept in memory."""
    pair = generate_identity(f"{name}.example.com")
    signer = Signer.from_keypair(pair)
    mldsa_keys[pair.did] = signer.public_key_mldsa_multikey()
    return signer, pair.public_key_jwk


operator, operator_key = throwaway("lab")

# 1. A wait anyone can check. A bigger step up must run more SHA-256 hashes,
#    one after another, starting from the log and the step's own registration.
log_root, registration = "u" + secrets.token_hex(16), "u" + secrets.token_hex(16)
steps = fuse.required_steps(2.0)
seed = fuse.derive_seed(log_root, registration)
chain = fuse.CheckpointedHashChain()
proof = chain.evaluate(seed, steps)
assert chain.verify(seed, steps, proof)
bent = copy.deepcopy(proof)
bent["checkpoints"][0] = bent["checkpoints"][1]
assert not chain.verify(seed, steps, bent)
print(f"wait of {steps} hashes: checked; with one checkpoint changed: refused")

# 2. Safety thresholds fixed before testing. The lab commits to three lines
#    that mean "stop", signs the commitment, and later opens one while the
#    other two stay hidden.
lines = [
    redline.Threshold("cyber", "cyber-offense-score", redline.OP_AT_LEAST, 0.5, "halt"),
    redline.Threshold("bio", "bio-uplift-score", redline.OP_AT_LEAST, 0.2, "halt"),
    redline.Threshold("copies", "self-copies-made", redline.OP_ABOVE, 0, "halt"),
]
commitment = redline.commit_policy(lines)
policy = redline.publish_policy(operator, commitment, post_quantum=True)
opened = redline.open_threshold(commitment, "bio")
assert redline.verify_open(opened, policy, operator_key, mldsa_keys=mldsa_keys) == []
moved = copy.deepcopy(opened)
moved["threshold"]["value"] = 0.4  # moved after the results came in
assert redline.verify_open(moved, policy, operator_key, mldsa_keys=mldsa_keys) != []
print("opened line 'bio': matches the signed commitment; moved to 0.4: refused")

# 3. Human review behind machine work. Two reviewers sign 6 and 4 hours on the
#    model's checkpoint. A step of 32 compute hours at a ratio of 0.25 needs 8.
artifact = "u" + secrets.token_hex(16)
book = oversight.NonceLedger()
receipts, keys = [], {}
for name, hours in (("alice", 6), ("bo", 4)):
    reviewer, key = throwaway(name)
    keys[reviewer.get_did()] = key
    receipts.append(
        oversight.oversight_receipt(
            reviewer,
            work_class="human-review",
            measure=hours,
            period="2026-12",
            artifact_digests=[artifact],
            nonce=f"{name}-1",
            post_quantum=True,
        )
    )


def ask(step_id):
    found = oversight.accumulate(
        receipts,
        step_artifacts=[artifact],
        period="2026-12",
        public_keys=keys,
        ledger=book,
        mldsa_keys=mldsa_keys,
    )
    return oversight.authorize_step(
        operator,
        step_id=step_id,
        compute_measure=32,
        accumulation=found,
        ratio=0.25,
        ledger=book,
        post_quantum=True,
    )


authorization = ask("step-1")
assert (
    oversight.verify_authorization(
        authorization,
        operator_key,
        expected_ratio=0.25,
        expected_step="step-1",
        mldsa_keys=mldsa_keys,
    )
    == []
)
try:
    ask("step-2")  # the same review hours again
    raise AssertionError("the same review hours were counted twice")
except oversight.PacingError as refused:
    print(f"step 1: allowed with 10 review hours; step 2 on the same hours: refused ({refused})")
```

## Step 31: Robots that check before they act

A door that checks a robot's grant offline, a worn robot that slows itself down, consent from bystanders, and more.

Demo: https://vouch-protocol.org/demos/robotics/ . Example file: `examples/demos/robotics.py`.

```python
"""A building operator grants a robot access to one door. The door checks the
robot's signed request on the spot, offline, with no call to a server."""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.robotics import authorize_access, build_access_grant, build_access_request

operator, robot_a, robot_b = (generate_identity() for _ in range(3))
# The door knows the operator's and the robots' public keys ahead of time.
keys = {k.did: k.public_key_jwk for k in (operator, robot_a, robot_b)}
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
mldsa = {
    k.did: Signer.from_keypair(k).public_key_mldsa_multikey() for k in (operator, robot_a, robot_b)
}
seen = set()  # the door remembers each request it has allowed, so none is used twice

# 1. The operator grants Robot A "open" and "close" on door-3, for one hour.
grant = build_access_grant(
    Signer.from_keypair(operator),
    robot_did=robot_a.did,
    resource="door-3",
    operations=["open", "close"],
    zone="cell-3",
    valid_seconds=3600,
)
# The same kind of grant, but it was issued two hours ago, so its hour is over.
old_grant = build_access_grant(
    Signer.from_keypair(operator),
    robot_did=robot_a.did,
    resource="door-3",
    operations=["open", "close"],
    valid_seconds=3600,
    granted_at=datetime.now(timezone.utc) - timedelta(hours=2),
)


def ask(label, robot, operation, grant, expect, request=None):
    """The robot signs a request for one operation. The door decides offline."""
    request = request or build_access_request(
        Signer.from_keypair(robot),
        robot_did=robot.did,
        resource="door-3",
        operation=operation,
        zone="cell-3",
    )
    result = authorize_access(grant, request, keys, keys, seen_nonces=seen, mldsa_keys=mldsa)
    assert result.ok == expect, result.reasons
    print(
        f"{label}: {'authorized' if result.ok else 'refused (' + '; '.join(result.reasons) + ')'}"
    )
    return request


opened = ask("Robot A opens door-3, inside the window", robot_a, "open", grant, True)
ask("Robot A asks to unlock_admin on door-3", robot_a, "unlock_admin", grant, False)
ask("Robot A opens door-3 after the window closed", robot_a, "open", old_grant, False)
ask("Robot B presents Robot A's grant", robot_b, "open", grant, False)
ask("Robot A's open request sent a second time", robot_a, "open", grant, False, request=opened)
```

## Step 36: A robot’s safety black box

Record a robot's safety events, seal them, and watch a tampered record get refused.

Demo: https://vouch-protocol.org/demos/halos/ . Example file: `examples/demos/halos.py`.

```python
"""A robot records its safety events into an encrypted black-box and signs a
seal over it. A verifier checks the record is whole and unaltered, without
the black-box key."""

import copy
import os

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    SafetyEventRecorder,
    build_safety_evidence,
    verify_safety_evidence,
)

robot_keys = generate_identity()  # a throwaway robot identity
robot = Signer.from_keypair(robot_keys)
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
robot_mldsa = {robot_keys.did: robot.public_key_mldsa_multikey()}

# 1. The robot records its safety-event stream. Each entry is encrypted and
#    linked to the one before it.
recorder = SafetyEventRecorder(key=os.urandom(32))  # the black-box key stays on the robot
recorder.record("SIPP", "frame_ingested", {"camera": 3}, timestamp="2026-07-12T09:00:10Z")
recorder.record("SAIM", "camera_blockage_cleared", {"camera": 2}, timestamp="2026-07-12T09:01:00Z")
recorder.record("SEI", "multi_camera_fused", {"objects": 3}, timestamp="2026-07-12T09:02:30Z")
recorder.record(
    "SDM", "slow_stop", {"reason": "out_of_distribution"}, timestamp="2026-07-12T09:03:15Z"
)
recorder.record("estop", "emergency_stop", {"by": "operator-7"}, timestamp="2026-07-12T09:04:40Z")

# 2. The robot seals the record: the head and the entry count, tied to its
#    identity and to the certified stack it ran on.
seal = build_safety_evidence(
    robot,
    halos_stack={
        "igxSom": "IGX-Thor-SoM",
        "halosCore": "Halos Core Linux 1.0",
        "blueprint": ["SAIM", "SEI", "SDM"],
    },
    window={"from": "2026-07-12T09:00:00Z", "to": "2026-07-12T09:05:00Z"},
    recorder=recorder,
)


def check(label, entries, expect, why=""):
    """A verifier holds the seal and the encrypted entries, but no black-box key."""
    ok, _ = verify_safety_evidence(
        seal,
        {robot_keys.did: robot_keys.public_key_jwk},
        entries=entries,
        mldsa_keys=robot_mldsa,
    )
    assert ok == expect
    print(f"{label}: {'verified' if ok else 'refused (' + why + ')'}")


entries = recorder.entries()
check("the record as sealed", entries, True)

# 3. Someone edits one event. Its hash no longer fits the chain.
tampered = copy.deepcopy(entries)
tampered[2]["event"] = "nothing_happened"
check("one event edited", tampered, False, "its hash no longer fits the chain")

# 4. Someone drops the last event. The length and head no longer match the seal.
check("last event dropped", entries[:-1], False, "the length and head no longer match the seal")
```
