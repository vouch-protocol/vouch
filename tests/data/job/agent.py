import json
import os
import sys
from vouch import Guard, sign_tools
from vouch.guard import require, Refused
from vouch.policy import Rules
from vouch.job import FileJobStore
from vouch.job._rules import jobs_folder

card = json.load(open(os.environ["VOUCH_GRANT"]))
owner = card["issuer"] if isinstance(card["issuer"], str) else card["issuer"]["id"]
# The agent is a did:key that `vouch job` made just now, and a did:key names
# only its Ed25519 key, so no guard can know its ML-DSA key. Its calls are
# signed with Ed25519 alone. The guard keeps the post-quantum default and
# pins the owner with both keys: its Ed25519 key is in its did:key, and its
# ML-DSA key is the one `vouch whoami --mldsa-key` prints (the test hands it
# over in JOB_OWNER_MLDSA_KEY). Under that owner's card, with both proofs,
# the agent's Ed25519 calls are then let through.
owner_mldsa = os.environ.get("JOB_OWNER_MLDSA_KEY")
if owner_mldsa:
    rules = Rules(target="acme-dev", roots=[owner]).trust_key(
        owner, owner[len("did:key:") :], owner_mldsa
    )
else:
    # An owner with an Ed25519 key alone signs its card with that proof
    # alone, so this guard opts out of the post-quantum checks.
    rules = Rules(target="acme-dev", roots=[owner], credential={"requirePostQuantum": False})
for a in ("crm_lookup", "send_email", "deploy"):
    rules = rules.allow(a, resource="job:*/*")
# Count at the store the card names, in the jobs folder `vouch job` made
# ($VOUCH_DIR/jobs, a temporary folder in the tests).
store_id = card["credentialSubject"]["intent"]["policy"]["job"]["countedAt"]["store"]
store = FileJobStore(store_id, folder=os.path.join(jobs_folder(), store_id))
guard = Guard(rules, audit=False, job_store=store)  # the test leaves nothing in the repo

from vouch import current_credential


# The tool side: each tool runs only when the guard allows the call.
@require(guard, action="crm_lookup")
def _crm_lookup(customer_id: str) -> str:
    return "found " + customer_id


@require(guard, action="send_email")
def _send_email(to: str, body: str = "") -> str:
    return "sent to " + to


@require(guard, action="deploy")
def _deploy(env: str) -> str:
    return "deployed " + env


# The agent side: each call is signed, and its credential goes with it.
def crm_lookup(customer_id: str) -> str:
    return _crm_lookup(customer_id=customer_id, credential=current_credential())


def send_email(to: str, body: str = "") -> str:
    return _send_email(to=to, body=body, credential=current_credential())


def deploy(env: str) -> str:
    return _deploy(env=env, credential=current_credential())


# Ed25519 alone: no guard knows this fresh agent's ML-DSA key (see above).
crm_lookup, send_email, deploy = sign_tools([crm_lookup, send_email, deploy], post_quantum=False)
for c in ["C1", "C2", "C3"]:
    try:
        print(crm_lookup(customer_id=c))
    except Exception as e:
        print("REFUSED", type(e).__name__, getattr(getattr(e, "decision", None), "detail", e))
for call in [
    lambda: send_email(to="asha@acme.com", body="Done."),
    lambda: send_email(to="asha@acme.com", body="Done."),
    lambda: send_email(to="bob@evil.io", body="Done."),
    lambda: deploy(env="prod"),
]:
    try:
        print(call())
    except Exception as e:
        print("REFUSED", type(e).__name__, getattr(getattr(e, "decision", None), "detail", e))
