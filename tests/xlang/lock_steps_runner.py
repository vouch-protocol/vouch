"""The Python leg of tests/test_lock_steps.py: makes one change for each line
it reads, and answers ``ok`` or ``error <why>``.

    python lock_steps_runner.py <kind> <folder>

A line is a name that no other change has. ``kind`` is what is changed in the
folder: ``limits`` (the limit file), ``job`` (the job counter), ``revoked``
(``vouch revoke`` in Python), ``core`` (the same in the Rust core), ``epochs``
(the MCP signer's record), ``trail`` (the audit trail in Python) or
``trail-core`` (the same in the Rust core). ``limits`` and ``job`` are the Rust
core.
"""

import hashlib
import json
import os
import sys
from pathlib import Path

COUNTER = json.loads(
    (Path(__file__).resolve().parents[2] / "test-vectors" / "job" / "counter.json").read_text(
        "utf-8"
    )
)
STORE = COUNTER["storeId"]


def job_check(name):
    """A call that counts one new customer on a line with room for many."""
    check = COUNTER["steps"][0]["check"]
    digest = hashlib.sha256(name.encode()).hexdigest()
    take = {**check["takes"][0], "limit": 1_000_000, "valueDigest": digest}
    return {**check, "credentialKey": digest, "takes": [take]}


def changer(kind, folder):
    """The change that adds ``name``, once."""
    if kind == "limits":
        from vouch.limit_store import FileLimitStore

        store = FileLimitStore(os.path.join(folder, "limits.json"))

        def add(name):
            for _ in range(100_000):
                old = store.read("k")
                if store.swap("k", old, name if old is None else f"{old},{name}", None):
                    return
            raise RuntimeError("no turn came")

    elif kind == "job":
        from vouch.job.store import FileJobStore

        jobs = FileJobStore(STORE, os.path.join(folder, STORE), create=True)

        def add(name):
            got = jobs.take(job_check(name), {}, "2026-12-28T12:05:00Z")
            if got["answer"] != "allowed":
                raise RuntimeError(str(got))

    elif kind in ("revoked", "core"):
        policy = os.path.join(folder, "vouch-policy.json")
        if kind == "revoked":
            from vouch.policy import revoke

            def add(name):
                revoke(f"did:web:{name}.example", policy=policy)

        else:
            from vouch import _corecall

            def add(name):
                asked = {"fn": "revoke", "policy": policy, "what": f"did:web:{name}.example"}
                said = _corecall.call("revoked_list_file", asked)
                if said.get("changed") is not True:
                    raise RuntimeError(str(said))

    elif kind == "epochs":
        from vouch import Signer
        from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair
        from vouch.keys import generate_identity
        from vouch.servers import mcp_signer

        mine = generate_identity()
        signer = Signer(
            private_key=mine.private_key_jwk, did=mine.did, mldsa_keypair=generate_mldsa_keypair()
        )
        mcp_signer.resolve_signer = lambda: signer
        mcp_signer._STATE_DIR = folder
        rule = {"action": "create_authority_state", "target": "authority-state", "resource": "**"}
        mcp_signer._use_policy({"version": 1, "rules": [{"did": mine.did, "allow": [rule]}]})

        def add(name):
            said = mcp_signer.create_authority_state(1, subject_did=f"did:web:{name}.example")
            if not said.startswith("{"):
                raise RuntimeError(said)

    elif kind == "trail":
        from vouch.accountability.audit_trail import AuditTrail

        add = AuditTrail(os.path.join(folder, "audit.jsonl")).append

    elif kind == "trail-core":
        from vouch import _corecall

        asked = {"fn": "record", "path": os.path.join(folder, "audit.jsonl"), "policyId": "p"}
        asked.update(now="2026-12-28T12:05:00Z", decision={"allowed": True, "reason": "ok"})

        def add(name):
            said = _corecall.call("guard_audit", {**asked, "call": {"action": name}})
            if said["written"] is not True:
                raise RuntimeError(str(said))

    else:
        raise SystemExit(f"no such kind: {kind}")
    return add


def main():
    add = changer(sys.argv[1], sys.argv[2])
    print("ready", flush=True)
    for line in sys.stdin:
        try:
            add(line.strip())
            print("ok", flush=True)
        except Exception as e:  # the test reads what it says
            print("error", " ".join(str(e).split()), flush=True)


if __name__ == "__main__":
    main()
