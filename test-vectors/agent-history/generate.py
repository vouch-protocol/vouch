"""Write the agent history vector from the Python reference.

Every file under ``files/`` is made by the real code (the fixtures of
tests/test_history.py), then copied and damaged. ``vector.json`` holds, for
each case, the arguments of ``build_history`` and what it answered. Every
SDK reads the same files with the same arguments and must give the same
records, counts and table.

Run once: ``PYTHONPATH=. python test-vectors/agent-history/generate.py``.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import _classical  # noqa: E402
from test_history import World  # noqa: E402

from vouch.accountability import history as h  # noqa: E402


def edit_line(source: str, target: str, number: int, change) -> str:
    lines = Path(source).read_text().splitlines()
    record = json.loads(lines[number])
    change(record)
    lines[number] = json.dumps(record)
    Path(target).write_text("\n".join(lines) + "\n")
    return target


def main() -> None:
    # The fixtures sign as tests/test_history.py does: Ed25519 alone.
    _classical.apply_here()
    os.chdir(HERE)
    shutil.rmtree("files", ignore_errors=True)
    os.mkdir("files")
    world = World(Path("files"))
    everything = world.everything()

    edited = edit_line(
        everything["audit_trails"][0],
        "files/audit-edited.jsonl",
        0,
        lambda e: e.__setitem__("decision", "deny"),
    )
    forged_receipts = edit_line(
        everything["transparency"][0],
        "files/transparency-forged.jsonl",
        0,
        lambda r: r["entry"]["credentialSubject"]["intent"].__setitem__("action", "steal"),
    )
    os.mkdir("files/grants-forged")
    grant = json.loads(Path("files/grants/received.json").read_text())
    grant["credentialSubject"]["intent"]["action"] = "everything"
    Path("files/grants-forged/forged.json").write_text(json.dumps(grant))
    Path("files/grants-forged/broken.json").write_text("{not json\n")

    other_key = world.helper.get_public_key_multikey()
    did = world.did
    cases = {
        "everything": everything,
        "no_keys": {
            "audit_trails": everything["audit_trails"],
            "audit_heads": everything["audit_heads"],
            "flight_recorders": everything["flight_recorders"],
            "transparency": everything["transparency"],
            "grants": everything["grants"],
            "vitals_dirs": everything["vitals_dirs"],
            "live_passes": everything["live_passes"],
        },
        "damaged": {
            "audit_trails": [edited, everything["audit_trails"][0], "files/missing.jsonl"],
            "audit_heads": [everything["audit_heads"][0], "files/missing-head.json"],
            "audit_head_key": other_key,
            "keys": everything["keys"],
            "transparency": [forged_receipts],
            "grants": ["files/grants-forged"],
            "log_public_key": other_key,
        },
        "nothing": {},
    }
    out = []
    for name, args in cases.items():
        records = h.build_history(did, **args)
        out.append(
            {
                "name": name,
                "args": args,
                "answer": h.history_json(did, records),
                "table": h.render_table(did, records),
            }
        )
    Path("vector.json").write_text(json.dumps({"did": did, "cases": out}, indent=1) + "\n")
    for lock in Path("files").rglob("*.lock"):
        lock.unlink()
    for case in out:
        print(case["name"], case["answer"]["counts"])


if __name__ == "__main__":
    main()
