"""A Python vitals service that hands out job passes, for the TypeScript tests.

It takes heartbeats from did:key agents and counts cards that name it
(``countedAt.vitals``). Run it with the owner's DID; it prints one JSON line,
``{url, vitals}``, then waits until stdin closes. It keeps nothing on disk.
"""

import json
import sys
from typing import Optional


def _did_key(did: str) -> Optional[str]:
    return did.split(":", 2)[2] if did.startswith("did:key:") else None


def main() -> int:
    # The TypeScript side runs with the opt-out, so this service does too.
    import classical_defaults

    classical_defaults.apply()
    import threading
    import time

    import uvicorn

    from vouch import AgentIdentity
    from vouch.heartbeat.vitals import HeartbeatVitals
    from vouch.job import MemoryJobStore
    from vouch.servers.vitals.count import VitalsCounter
    from vouch.servers.vitals.server import create_vitals_app

    identity = AgentIdentity(persist=False)
    # A card counted at a vitals service counts in the store its DID names.
    counter = VitalsCounter(
        MemoryJobStore(store_id=identity.did), signer=identity._signer, owners=[sys.argv[1]]
    )
    app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=_did_key, vitals_did=identity.did),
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
    print(json.dumps({"url": f"http://127.0.0.1:{port}", "vitals": identity.did}), flush=True)
    for _ in sys.stdin:
        pass
    server.should_exit = True
    thread.join(10)
    return 0


if __name__ == "__main__":
    sys.exit(main())
