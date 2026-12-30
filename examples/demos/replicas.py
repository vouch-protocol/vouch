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
