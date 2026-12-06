"""Every autonomous-vehicle guide example runs to completion.

The scripts in examples/autonomous_vehicles/ back the code shown in
docs/guides/autonomous-vehicles/. Each one is run as a subprocess and must exit
0, and the lines that show a forgery being refused must print False.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples" / "autonomous_vehicles"
GUIDES = ROOT / "docs" / "guides" / "autonomous-vehicles"
SCRIPTS = sorted(p.name for p in EXAMPLES.glob("[0-9][0-9]_*.py"))


def _run(name: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, str(EXAMPLES / name)],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(ROOT),
        env=env,
    )


def test_every_guide_has_examples():
    assert len(SCRIPTS) >= 12


@pytest.mark.parametrize("name", SCRIPTS)
def test_example_exits_zero(name):
    result = _run(name)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip(), "the example printed nothing"


# Lines whose verdict must be a refusal: a forged, replayed or out-of-scope input.
REFUSALS = {
    "01_vehicle_identity.py": [
        "pinned a different anchor: False",
        "clone with another key: False",
        "passport with an added permission: False",
    ],
    "02_software_updates.py": [
        "config changed outside an update: False",
        "history replayed out of order: False",
        "update signed by someone else: False",
    ],
    "03_operating_domain.py": [
        "fog bank: False",
        "report edited after signing: False",
        "out on the street: False",
        "12 m/s with pedestrians close: False",
    ],
    "04_remote_operation.py": [
        "hand-off signed by the wrong party: False",
        "emergency stop from an outsider: False",
        "one approval sent twice: False",
    ],
    "05_perception_and_localization.py": [
        "edited camera frame: False",
        "log with a record removed: False",
        "a different world model presented later: False",
        "fusion that used a frame the car never logged: False",
    ],
    "06_v2v_and_platooning.py": [
        "truck from an untrusted domain: refused",
        "relayed message claiming 2 km away: False",
        "a participant who was never admitted: False",
        "one peer sends its report three times: False",
    ],
    "07_depot_charging_delivery.py": [
        "same request replayed by a recorder: False",
        "a different car presents this car's grant: False",
        "chain with the first hop cut out: False",
        "handover record edited afterwards: False",
    ],
    "08_event_recorder_and_safety_record.py": [
        "an entry edited after the crash: False",
        "the last two entries cut off: False",
        "a summary that leaves out the incident: False",
    ],
    "09_offline_revocation.py": [
        "fresh snapshot, lease revoked | routine: False",
        "renewal forged by a thief, active: True",
        "same proof presented for another lease: False",
        "the same token replayed: False",
    ],
    "10_lifecycle_wear_resale.py": [
        "wear level edited down before a sale: False",
        "a 'sale' signed by someone who never owned it: False",
        "rotation signed by a key that was never current: False",
        "post-quantum credential with an edited serial: False",
    ],
    "11_passenger_consent.py": [
        "same token checked against another ride: False",
        "evidence checked against swapped footage: False",
        "an unknown basis: refused",
    ],
    "12_in_car_assistant.py": [
        "in-car movie rental: refused",
        "drop the owner's link to escape its cap: refused",
        "request with the bay changed in transit: False",
    ],
}


@pytest.mark.parametrize("name", sorted(REFUSALS))
def test_example_refuses_forgeries(name):
    result = _run(name)
    assert result.returncode == 0, result.stderr
    for expected in REFUSALS[name]:
        assert expected in result.stdout, f"{name}: missing {expected!r}"


GUIDE_FILES = sorted(p.name for p in GUIDES.glob("[0-9][0-9]-*.md"))


@pytest.mark.parametrize("guide", GUIDE_FILES)
def test_guide_code_blocks_run_in_order(guide, tmp_path):
    """The Python blocks of a guide, read top to bottom, form a script that runs."""
    blocks = re.findall(r"```python\n(.*?)\n```", (GUIDES / guide).read_text(), re.S)
    assert blocks, f"{guide} has no Python blocks"
    script = tmp_path / "guide.py"
    script.write_text("\n\n".join(blocks) + "\n")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(tmp_path),
        env=env,
    )
    assert result.returncode == 0, result.stderr
