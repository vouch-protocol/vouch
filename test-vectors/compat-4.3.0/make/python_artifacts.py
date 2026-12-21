"""What vouch-protocol 4.3.0 makes: credentials, grants, sub-grants and status
lists, with one proof and with both.

    pip install --target /tmp/vouch430 vouch-protocol==4.3.0
    PYTHONPATH=/tmp/vouch430 python python_artifacts.py > python.artifacts.json
"""

import base64
import json
import sys
from datetime import datetime, timezone
from importlib.metadata import version

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.status.list import StatusList, build_status_list_entry

URL = "https://company.example/status/agents"
GRANT = {"action": "read", "target": "files", "resource": "reports"}
CALL = {"action": "read", "target": "files", "resource": "reports/q3"}
DAY = 86400


def party(did=None):
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did=did or "did:key:" + multikey.encode_ed25519_public(raw)
    )


def keys(s):
    return {
        "did": s.did,
        "ed25519": s.get_public_key_multikey(),
        "mldsa44": s.public_key_mldsa44_multikey(),
    }


def grant(issuer, to, *, both=False, slot=None, parent=None, resource="reports"):
    sign = issuer.sign_hybrid if both else issuer.sign
    status = None
    if slot is not None:
        status = build_status_list_entry(status_list_credential=URL, status_list_index=slot)
    intent = {**GRANT, "resource": resource, "delegatee": to.did}
    return sign(intent, valid_seconds=DAY, credential_status=status, parent_credential=parent)


def call(agent, parent=None, **kw):
    return agent.sign(dict(CALL), parent_credential=parent, **kw)


def signed_list(issuer, both, cancelled=()):
    held = StatusList(status_list_id=URL)
    for index in cancelled:
        held.revoke(index)
    return issuer.sign_status_list(held, post_quantum=both)


def main():
    company, web = party(), party("did:web:company.example")
    agent, helper = party(), party()
    made = datetime.now(timezone.utc).replace(microsecond=0)
    first = grant(company, agent)
    out = {
        "producer": f"vouch-protocol {version('vouch-protocol')} (PyPI)",
        "made": made.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "company": keys(company),
        "web": keys(web),
        "agent": keys(agent),
        "credentials": {
            "call": call(agent),
            "callBoth": agent.sign_hybrid(dict(CALL)),
            "keyGrant": call(agent, first),
            "keySubGrant": call(
                helper, [first, grant(agent, helper, parent=first, resource="reports/q3")]
            ),
            "keyGrantBoth": call(agent, grant(company, agent, both=True)),
            "keyStatus": call(agent, grant(company, agent, slot=0)),
            "keyStatusBoth": call(agent, grant(company, agent, both=True, slot=0)),
            "webGrant": call(agent, grant(web, agent)),
            "webGrantBoth": call(agent, grant(web, agent, both=True)),
            "webStatusBoth": call(agent, grant(web, agent, both=True, slot=0)),
        },
        "lists": {
            "key": signed_list(company, False),
            "keyCancelled": signed_list(company, False, [0]),
            "keyBoth": signed_list(company, True),
            "web": signed_list(web, False),
            "webBoth": signed_list(web, True),
        },
    }
    json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
    print()


if __name__ == "__main__":
    main()
