"""Old `vouch vitals` flags, as a policy file.

Release 4.0 moved what the vitals service accepts into the policy's
``heartbeat.vitalsService`` section. The vitals service suites were written against the
flags, so this helper turns those flags into a policy file and passes
``--policy``: each suite keeps its exact expectations while the vitals service reads
only the policy. ``requireAudience`` is written as the flag says (off unless
``--require-audience`` is given), since that is what each test checks.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from typing import Any, Callable, Dict, List, Sequence

_VALUE_FLAGS = {
    "--agent": "agents",
    "--interval": "interval",
    "--max-missed": "maxMissed",
    "--live-pass-validity": "livePassValidity",
    "--quorum-vitals": "quorumMembers",
    "--allowed-host": "allowedHosts",
}
_SWITCHES = {"--accept-any-did-key": "acceptAnyDidKey", "--require-audience": "requireAudience"}


def _duration(value: str) -> str:
    return f"{value}s" if value.isdigit() else value


def policy_from_flags(argv: Sequence[str]) -> "tuple[List[str], Dict[str, Any]]":
    """(the flags that stay, the policy document the others mean)."""
    rest: List[str] = []
    vitals: Dict[str, Any] = {"requireAudience": False}
    network: Dict[str, Any] = {}
    own_did = None
    items = list(argv)
    i = 0
    while i < len(items):
        flag = items[i]
        if flag in _SWITCHES:
            vitals[_SWITCHES[flag]] = True
            i += 1
            continue
        if flag in _VALUE_FLAGS:
            key, value = _VALUE_FLAGS[flag], items[i + 1]
            if key in ("agents", "quorumMembers"):
                vitals.setdefault(key, []).append(value)
            elif key == "allowedHosts":
                network.setdefault(key, []).append(value)
            elif key == "maxMissed":
                vitals[key] = int(value)
            else:
                vitals[key] = _duration(value)
            i += 2
            continue
        if flag == "--did":
            own_did = items[i + 1]
        rest.append(flag)
        i += 1
    if vitals.get("quorumMembers") and own_did and own_did not in vitals["quorumMembers"]:
        vitals["quorumMembers"].append(own_did)
    document: Dict[str, Any] = {"version": 1, "heartbeat": {"vitalsService": vitals}}
    if network:
        document["network"] = network
    return rest, document


def write_policy(document: Dict[str, Any]) -> str:
    folder = tempfile.mkdtemp(prefix="vouch-vitals-policy-")
    path = os.path.join(folder, "vouch-policy.json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    return path


def _one_signature() -> List[str]:
    """The flags for one signature, in a test that runs with the opt-out
    (tests/_classical.py); none under the real defaults."""
    import inspect

    from vouch.servers.vitals.server import create_vitals_app

    if inspect.signature(create_vitals_app).parameters["post_quantum"].default is not False:
        return []
    return ["--no-post-quantum-passes", "--no-require-post-quantum"]


def parse_vitals_args(add_arguments: Callable[[Any], None], argv: Sequence[str]) -> Any:
    """Parse old-style vitals service flags into args that carry ``--policy``."""
    rest, document = policy_from_flags(argv)
    parser = argparse.ArgumentParser()
    add_arguments(parser)
    rest += _one_signature()
    if "--policy" in rest:
        return parser.parse_args(rest)
    return parser.parse_args(rest + ["--policy", write_policy(document)])
