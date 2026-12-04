#!/usr/bin/env python3
"""Live check of the test revocation registry at revocation.vouch-protocol.com.

The check pins the issuer key from revocation-registry-worker/expected-key.json,
then runs the walk-through from examples/04_enterprise/04_revocation_registry.py
against the live host: the ready-made samples, the DID-level revocation list,
and a live credential that is minted, verified, revoked and verified again.

Until the registry is deployed and its key pinned, expected-key.json holds a
placeholder, and the check says so and stops without failing. If the host
cannot be reached, answers with an HTTP error, or redirects, the check fails
with one plain line saying so (it never follows a redirect).

  python scripts/revocation_registry_check.py          run the check
  python scripts/revocation_registry_check.py --pin    write the served key into expected-key.json
"""

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
EXPECTED = ROOT / "revocation-registry-worker" / "expected-key.json"
EXAMPLE = ROOT / "examples" / "04_enterprise" / "04_revocation_registry.py"


def load_example() -> Any:
    spec = importlib.util.spec_from_file_location("revocation_registry_example", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def served_key(registry: Any, issuer_did: str) -> str:
    """The issuer's assertion key, as the DID document on the host publishes it."""
    from vouch.crypto import multikey
    from vouch.did.web import DIDDocument

    doc = DIDDocument.from_json(registry.get("/.well-known/did.json"))
    raw = doc.assertion_key(issuer_did, f"{issuer_did}#key-1", "Ed25519")
    return multikey.encode_ed25519_public(raw)


def pinned_checks(registry: Any, expected: Dict[str, str]) -> List[str]:
    """Problems with the host's identity, or an empty list."""
    problems = []
    did = expected["issuerDid"]
    key = served_key(registry, did)
    if key != expected["publicKeyMultibase"]:
        problems.append(f"the DID document's key {key} is not the pinned key")
    index = registry.get("/index.json")
    if index.get("testRegistry") is not True or "test registry" not in str(index.get("notice")):
        problems.append("index.json does not say it is a test registry")
    if index.get("issuer", {}).get("publicKeyMultibase") != expected["publicKeyMultibase"]:
        problems.append("index.json names another key")
    for name in ("good", "revoked", "scheduled"):
        doc = registry.get(f"/agents/{name}/did.json")
        if doc.get("id") != f"{did}:agents:{name}":
            problems.append(f"the {name} agent's DID document has the wrong id")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pin", action="store_true", help="pin the key the host serves now")
    args = parser.parse_args(argv)

    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    example = load_example()
    try:
        return _run(args, expected, example)
    except example.RegistryError as e:
        print(f"::error::{e}")
        return 1


def _run(args: argparse.Namespace, expected: Dict[str, str], example: Any) -> int:
    registry = example.LiveRegistry(expected["host"])

    if args.pin:
        expected["publicKeyMultibase"] = served_key(registry, expected["issuerDid"])
        EXPECTED.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
        print(f"Pinned {expected['publicKeyMultibase']} in {EXPECTED.relative_to(ROOT)}")
        return 0

    if not str(expected.get("publicKeyMultibase", "")).startswith("z6Mk"):
        print(
            "::warning::The test revocation registry's key is not pinned yet. After the first "
            "deploy, run: python scripts/revocation_registry_check.py --pin"
        )
        return 0

    print(f"Checking https://{expected['host']} against the pinned key\n")
    problems = pinned_checks(registry, expected)
    for problem in problems:
        print(f"::error::{problem}")
    if problems:
        return 1
    print("The host serves the pinned key and says it is a test registry.\n")
    return 0 if example.run_flow(registry) else 1


if __name__ == "__main__":
    sys.exit(main())
