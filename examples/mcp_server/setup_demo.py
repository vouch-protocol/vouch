#!/usr/bin/env python3
"""Set up an identity, rules, and files for the Vouch-protected MCP server.

    python3 examples/mcp_server/setup_demo.py --out /tmp/vouch-demo

Mints a ``did:key`` identity (self-certifying, so it resolves offline with no
DID document to host), writes one policy file, ``vouch-policy.json``, naming
that DID, and creates a small tree to act on. Both servers read the same
policy: the protected server checks calls against it, and vouch-mcp-signer,
the signer, signs only what its rules allow. The key goes in a key file,
``agent.key.json`` (the Multikey key file every Vouch Protocol signer reads,
readable by its owner only). Prints the environment both need.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

from vouch.crypto import multikey
from vouch.keys import MLDSA, generate_identity, keyfile


def policy(did: str, mldsa: str) -> dict:
    """The policy both servers read: this agent may read and list reports/**.
    ``trust.keys`` pins both of its keys, as a did:key names the Ed25519 one alone.
    Deliberately absent: write_file and delete_file, and anything outside
    reports/, so secrets/ is refused."""
    return {
        "version": 1,
        "target": "files",
        "trust": {
            "issuers": [did],
            "keys": {did: {"ed25519": did[len("did:key:") :], "mldsa": mldsa}},
        },
        "rules": [
            {
                "did": did,
                "allow": [
                    {"id": "read-reports", "action": "read_file", "resource": "reports/**"},
                    {"id": "list-reports", "action": "list_dir", "resource": "reports/**"},
                ],
            }
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="/tmp/vouch-demo", help="demo directory")
    args = parser.parse_args()

    out = Path(args.out)
    (out / "reports").mkdir(parents=True, exist_ok=True)
    (out / "secrets").mkdir(parents=True, exist_ok=True)

    keypair = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(keypair.public_key_jwk)["x"] + "==")
    did = "did:key:" + multikey.encode_ed25519_public(raw)

    mldsa = keypair.key_for(MLDSA).public_key

    key_file = out / "agent.key.json"
    if key_file.exists():
        key_file.unlink()  # a new identity each run
    keyfile.save(str(key_file), keyfile.from_key_pair(keypair, did=did))
    (out / "vouch-policy.json").write_text(json.dumps(policy(did, mldsa), indent=2) + "\n")
    (out / "reports" / "q3.txt").write_text("Q3 revenue: up and to the right.\n")
    (out / "secrets" / "keys.txt").write_text("this file must never be read\n")

    print(f"Demo directory: {out}")
    print(f"  agent DID  : {did}")
    print("  rules      : read_file + list_dir on reports/** and nothing else")
    print("  files      : reports/q3.txt, secrets/keys.txt")
    print()
    print("Environment for the protected server:")
    print()
    print(f'  export VOUCH_FS_ROOT="{out}"')
    print(f'  export VOUCH_POLICY="{out}/vouch-policy.json"')
    print()
    print("And for vouch-mcp-signer, the signer:")
    print()
    print(f'  export VOUCH_POLICY="{out}/vouch-policy.json"')
    print(f'  export VOUCH_KEY="{key_file}"')
    print(f'  export VOUCH_DID="{did}"')
    return 0


if __name__ == "__main__":
    sys.exit(main())
