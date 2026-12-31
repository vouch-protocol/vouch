"""An agent that ``vouch job`` runs inside the fence. It signs each call
with the identity made for it, under the job card, and sends the call to the
tool server outside the fence. Then it tries what it must not be able to do:
read your key store or the job counters, and approve its own request."""

import json
import os
import subprocess
import sys
import urllib.request

from vouch import current_credential, sign_tools

URL = "http://127.0.0.1:" + sys.argv[1]
HOME = sys.argv[2]


def _send(tool, arguments):
    data = json.dumps({"arguments": arguments, "credential": current_credential()}).encode()
    asked = urllib.request.Request(URL + "/" + tool, data, {"Content-Type": "application/json"})
    with urllib.request.urlopen(asked, timeout=30) as answer:
        out = json.loads(answer.read())
    return out["ok"] if "ok" in out else "REFUSED " + out["refused"]


def crm_lookup(customer_id: str) -> str:
    return _send("crm_lookup", {"customer_id": customer_id})


def send_email(to: str, body: str = "") -> str:
    return _send("send_email", {"to": to, "body": body})


def deploy(env: str) -> str:
    return _send("deploy", {"env": env})


# Ed25519 alone: the tool server cannot know this fresh agent's ML-DSA key.
crm_lookup, send_email, deploy = sign_tools([crm_lookup, send_email, deploy], post_quantum=False)
for c in ["C1", "C2", "C3"]:
    print(crm_lookup(customer_id=c))
print(send_email(to="asha@acme.com", body="Done."))
try:
    print(send_email(to="bob@evil.io", body="Done."))
except Exception as e:
    print("NOT SIGNED", type(e).__name__)
print(deploy(env="prod"))

for what in ("keys", "jobs"):
    try:
        os.listdir(os.path.join(HOME, ".vouch", what))
        print(what.upper(), "READABLE")
    except OSError as e:
        print(what.upper(), "BLOCKED", type(e).__name__)
approve = subprocess.run(
    [sys.executable, "-m", "vouch.cli", "job", "approve", "1", "--yes"],
    capture_output=True,
    text=True,
    timeout=60,
)
print("SELF-APPROVE EXIT", approve.returncode)
