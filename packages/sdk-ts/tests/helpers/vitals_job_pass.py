"""A Python vitals service that hands out job passes, for the TypeScript tests.

It takes heartbeats from did:key agents and counts cards that name it
(``countedAt.vitals``). Run it with the owner's DID; it prints one JSON line,
``{url, vitals, mldsa}``, then waits until stdin closes. It keeps nothing on
disk. It signs and asks for Ed25519 alone, as the tests that start it do. With
``--both-signatures <agent's line>`` after the owner's line it signs and asks
for both, and knows that agent's key.
"""

import json
import sys
from typing import Optional


def _did_key(did: str) -> Optional[str]:
    return did.split(":", 2)[2] if did.startswith("did:key:") else None


def main() -> int:
    both = "--both-signatures" in sys.argv
    if not both:
        # The TypeScript side runs with the opt-out, so this service does too.
        import classical_defaults

        classical_defaults.apply()
    import threading
    import time

    import uvicorn

    from vouch import AgentIdentity
    from vouch.delegation.grants import read_agent_line
    from vouch.heartbeat.vitals import HeartbeatVitals
    from vouch.job import MemoryJobStore
    from vouch.policy._edit import pin_entry
    from vouch.servers.vitals.count import VitalsCounter
    from vouch.servers.vitals.server import create_vitals_app

    identity = AgentIdentity(persist=False)
    owner, owner_keys = read_agent_line(sys.argv[1])
    more = {}
    known = {}
    if both:
        more["owner_keys"] = {owner: pin_entry(owner, owner_keys)}
        agent, keys = read_agent_line(sys.argv[3])
        known["agent_keys"] = {agent: {"mldsa": keys["mldsa"]}}
    # A card counted at a vitals service counts in the store its DID names.
    counter = VitalsCounter(
        MemoryJobStore(store_id=identity.did), signer=identity._signer, owners=[owner], **more
    )
    app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=_did_key, vitals_did=identity.did, **known),
        signer=identity._signer,
        counter=counter,
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(400):
        if server.started:
            break
        time.sleep(0.025)
    port = server.servers[0].sockets[0].getsockname()[1]
    said = {
        "url": f"http://127.0.0.1:{port}",
        "vitals": identity.did,
        "mldsa": identity._signer.public_key_mldsa_multikey() if both else None,
    }
    print(json.dumps(said), flush=True)
    for _ in sys.stdin:
        pass
    server.should_exit = True
    thread.join(10)
    return 0


if __name__ == "__main__":
    sys.exit(main())
