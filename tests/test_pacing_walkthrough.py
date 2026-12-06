"""
The Pacing Profile walkthrough runs end to end, and so does the guide's code.

``examples/pacing/pacing_walkthrough.py`` is the full script behind
``docs/guides/pacing-profile-guide.md``. Every Python block in the guide is a
consecutive piece of that script, so the blocks are joined and run as well.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "examples" / "pacing" / "pacing_walkthrough.py"
GUIDE = ROOT / "docs" / "guides" / "pacing-profile-guide.md"

EXPECTED_LINES = [
    "PASS     auditor rebuilds the census from the published enrollments",
    "REFUSED  the same device enrolled twice: duplicate_device",
    "PASS     restraint attestation (sample chosen by the auditor's seed)",
    "seed basis: verifier-supplied",
    "REFUSED  a period where one device stayed silent: unexplained_device_absence",
    "REFUSED  admission 30 minutes in: challenge_window_not_elapsed",
    "PASS     admission two hours in",
    "window start basis: proven",
    "REFUSED  admission after the regulator objected: objection_in_force",
    "REFUSED  the same step under a tighter bound of 2: human_distance_bound_exceeded",
    "REFUSED  a laxer policy logged after the result: policy_not_committed_before_measurement",
    "REFUSED  a second step backed by the same reviews: oversight_ratio_not_met",
    "REFUSED  a ledger that leaves out a workload: undeclared_allocation",
    "REFUSED  epoch endorsed by one holder alone: quorum_not_met",
    "REFUSED  an advancement that understates the jump: increment_mismatch",
    "REFUSED  weights with one changed byte: weight_identifier_mismatch",
    "REFUSED  the institute's commitment after the close: commitment_after_closing_index",
    "REFUSED  a concern rewritten after the fact: commitment_mismatch",
    "VERDICT census: complete, 4 devices",
    "VERDICT restraint: within ceiling 40 and quota 100",
    "VERDICT prereg: admitted after the window, results match the plan",
    "VERDICT recursion: inputs within 3 hops of a human decision",
    "VERDICT redline: policy committed before the result, threshold not crossed",
    "VERDICT oversight: ratio 0.05 met, receipts spent",
    "VERDICT custody: books agree",
    "VERDICT pace: epoch 1 in force, quorum 2 of 3",
    "VERDICT fuse: delay proof verified for increment 0.5",
    "VERDICT load: weights authorized, envelope narrowing",
    "VERDICT disclosure: round closed by log index, ranking published",
    "VERDICT dissent: concern released and verified",
]


def _run(path):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, str(path)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )


def _check(completed):
    assert completed.returncode == 0, completed.stderr
    lines = [line.strip() for line in completed.stdout.splitlines()]
    for expected in EXPECTED_LINES:
        assert expected in lines, expected
    assert any(line.startswith("ALL CHECKS PASSED") for line in lines)


def test_the_walkthrough_script_runs_and_prints_every_verdict():
    _check(_run(SCRIPT))


def test_the_guide_code_blocks_run_in_order(tmp_path):
    blocks = re.findall(r"```python\n(.*?)```", GUIDE.read_text(encoding="utf-8"), re.S)
    assert len(blocks) >= 14
    joined = tmp_path / "guide_blocks.py"
    joined.write_text("\n".join(blocks), encoding="utf-8")
    _check(_run(joined))
