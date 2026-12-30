"""The tool side of a job, outside the fence: one small HTTP server whose
tools each run only when the guard allows the call. The guard counts every
call at the job's counter on this computer, which the agent inside the fence
cannot reach.

POST /<tool> with {"arguments": {...}, "credential": {...}}.
"""

import json
import threading
from typing import Any
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vouch import Guard
from vouch.guard import Refused, require
from vouch.policy import Rules


def serve(owner_did: str, owner_mldsa: str, store: Any = None) -> ThreadingHTTPServer:
    """Start the server on a free local port, in a thread.

    ``owner_mldsa`` is the owner's ML-DSA public key, the one
    ``vouch whoami --mldsa-key`` prints. ``store`` is the job counter.
    Without one, each call is counted at the store its card names, in
    ``$VOUCH_DIR/jobs`` (the tests and the how-to set VOUCH_DIR to a
    temporary folder first)."""
    # The agent is a did:key that `vouch job` made just now, and a did:key
    # names only its Ed25519 key, so no guard can know its ML-DSA key. Its
    # calls are signed with Ed25519 alone. The guard keeps the post-quantum
    # default and pins the owner with both keys: under that owner's card,
    # with both proofs, the agent's Ed25519 calls are then let through.
    rules = Rules(target="acme-dev", roots=[owner_did]).trust_key(
        owner_did, owner_did[len("did:key:") :], owner_mldsa
    )
    for action in ("crm_lookup", "send_email", "deploy"):
        rules = rules.allow(action, resource="job:*/*")
    guard = Guard(rules, audit=False, job_store=store)  # leaves nothing in the repo

    @require(guard, action="crm_lookup")
    def crm_lookup(customer_id: str) -> str:
        return "found " + customer_id

    @require(guard, action="send_email")
    def send_email(to: str, body: str = "") -> str:
        return "sent to " + to

    @require(guard, action="deploy")
    def deploy(env: str) -> str:
        return "deployed " + env

    tools = {"crm_lookup": crm_lookup, "send_email": send_email, "deploy": deploy}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            tool = tools[self.path.strip("/")]
            try:
                out = {"ok": tool(**asked["arguments"], credential=asked["credential"])}
            except Refused as e:
                out = {"refused": e.decision.detail}
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
