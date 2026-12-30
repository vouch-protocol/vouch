# Event data recorder and safety record

Every car built today has some kind of event data recorder: a box that keeps the last few seconds of speed, braking and steering before a crash. For a driverless car, that recording is the closest thing to a witness statement.

So who gets to read it? And how does anyone know nobody edited it, or quietly dropped the last two seconds?

Separately, regulators and insurers want a safety history: incidents, near misses, times a human had to take over. That history has to travel with the car, and it has to be honest.

This guide shows an encrypted, tamper-evident recorder that an investigator can check without reading it, a safety ledger summarised into a signed record that is rechecked against the ledger, and a signed heartbeat that says the car stayed inside its limits.

## Words used here

- **Black box (event recorder)**: an append-only log. Each entry's contents are encrypted with AES-256-GCM under a 32-byte key. Each entry also carries a sequence number, the hash of the previous entry and its own hash, so the order and contents are tamper-evident without the key.
- **Signed head**: the hash of the last entry and the entry count, signed by the car. It shows the log has not been cut short or extended.
- **Safety ledger**: a plaintext, hash-linked list of safety events. Event types are `incident`, `near_miss`, `manual_override`, `kill_switch`, `envelope_breach` and `maintenance`; severities are `info`, `low`, `medium`, `high` and `critical`.
- **Safety record**: a signed summary of the ledger (counts by type and severity, and the ledger head) that the car can hand to a regulator or insurer.
- **Heartbeat**: a short credential the car signs every interval, with a motion digest: the peak speeds it reached, including near people, and how many samples broke its limits.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Recorder head | The car | Investigators, with no key |
| Recorder contents | Nobody new: the key holder decrypts | The key holder only |
| Safety record | The car (or its operator) | Regulators, insurers, buyers, against the ledger |
| Heartbeat | The car | The operations centre, continuously |

## Step by step

```python
import copy
import json
import os
import tempfile

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    BlackBoxLog,
    MotionCollector,
    SafetyEventLog,
    build_blackbox_head,
    build_robot_heartbeat,
    build_safety_record,
    is_live,
    summarize_entries,
    verify_blackbox_chain,
    verify_blackbox_head,
    verify_robot_heartbeat,
    verify_safety_record,
)
from vouch.profiles.robotics.segments import verify_log_stream


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())
```

**1. Record events and seal the recorder.** `BlackBoxLog.append` encrypts each payload and links the entry. `build_blackbox_head` signs the head and count. `verify_blackbox_head` checks the entries against that signed head with no key. Only `open_entry` with the right key reads a payload. A long recording is checked from a file in segments with `verify_log_stream`, in constant memory. Every signed record in this guide is now checked with the car's ML-DSA key too.

```python
car = new_signer()
car_key = {car.did: car.get_public_key_multikey()}
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
car_mldsa = {car.did: car.public_key_mldsa_multikey()}

# 1. The recorder. The key stays with the operator (or an escrow agent).
key = os.urandom(32)
recorder = BlackBoxLog(key)
recorder.append("speed", {"kph": 47, "lane": 2})
recorder.append("detection", {"object": "pedestrian", "rangeM": 18.5})
recorder.append("brake", {"decelMps2": 6.1, "reason": "pedestrian-crossing"})
recorder.append("controller", {"mode": "autonomous"})
head = build_blackbox_head(car, recorder)
entries = recorder.entries()

ok, _ = verify_blackbox_head(head, car_key, entries=entries, mldsa_keys=car_mldsa)
print("1. recorder matches the car's signed head (no key needed):", ok)
print("   brake entry, read with the key:", recorder.open_entry(entries[2]))

edited = copy.deepcopy(entries)
edited[1]["event"] = "nothing"
ok, reason = verify_blackbox_chain(edited)
print("   an entry edited after the crash:", ok, "|", reason)
ok, reason = verify_blackbox_head(head, car_key, entries=entries[:2], mldsa_keys=car_mldsa)
print("   the last two entries cut off:", ok, "|", reason)
try:
    BlackBoxLog(os.urandom(32)).open_entry(entries[2])
    print("   read with a wrong key: opened")
except Exception as exc:
    print("   read with a wrong key: refused |", type(exc).__name__)

# A long recording is checked from a file, one segment at a time.
with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, "recorder.jsonl")
    with open(path, "w") as fh:
        for e in entries:
            fh.write(json.dumps(e) + "\n")
    ok, _ = verify_log_stream(
        path, head_credential=head, robot_public_key=car_key, mldsa_keys=car_mldsa
    )
    print("   recorder file checked in segments:", ok)
```

**2. Keep a safety ledger and sign a summary.** `summarize_entries` counts events by type and severity and records the ledger head. `verify_safety_record(..., entries=...)` recomputes the summary from the ledger and refuses a signed summary whose counts do not match. A summary alone is the signer's own count, so without the ledger it is accepted only from an issuer you name in `trusted_issuers`, such as an independent assessor.

```python
# 2. The safety ledger and the signed record a regulator or insurer receives.
ledger = SafetyEventLog()
ledger.append("near_miss", severity="medium", details={"what": "cyclist cut in"})
ledger.append("manual_override", severity="low", details={"what": "remote operator took over"})
ledger.append("maintenance", severity="info", details={"what": "lidar recalibrated"})
ledger.append("incident", severity="high", details={"what": "low-speed contact, parked car"})
summary = summarize_entries(ledger.entries(), head=ledger.head())
record = build_safety_record(car, robot_did=car.did, summary=summary)
ok, sub = verify_safety_record(
    record, car_key, entries=ledger.entries(), robot_did=car.did, mldsa_keys=car_mldsa
)
counts = {k: v for k, v in sub["eventCounts"].items() if v}
print("2. safety record verifies against the ledger:", ok, "| events:", counts)

# The operator tries to hide the incident from the summary it publishes.
cleaner = dict(summary, totalEvents=summary["totalEvents"] - 1)
cleaner["eventCounts"] = dict(summary["eventCounts"], incident=0)
cleaner["severityCounts"] = dict(summary["severityCounts"], high=0)
whitewashed = build_safety_record(car, robot_did=car.did, summary=cleaner)
ok, _ = verify_safety_record(
    whitewashed, car_key, entries=ledger.entries(), robot_did=car.did, mldsa_keys=car_mldsa
)
print("   a summary that leaves out the incident:", ok)
```

**3. Send a heartbeat with a motion digest.** `MotionCollector` records each commanded motion against the car's limits. `is_live` is true only when the heartbeat is fresh, covers at least one sample, was checked against the car's limits, and reports no broken limits. A car that broke a limit is not treated as live, even with a freshly signed heartbeat.

```python
# 3. A heartbeat every 60 s: what the car did physically, against its limits.
limits = {"maxSpeedMps": 20.0, "maxSpeedNearHumansMps": 8.0}
motion = MotionCollector(scope=limits)
motion.record(speed_mps=13.0, near_humans=False)
motion.record(speed_mps=6.5, near_humans=True)
beat = build_robot_heartbeat(
    car,
    session_id="shift-0612",
    interval_index=1,
    motion_digest=motion.digest(),
    interval_seconds=60,
)
ok, _ = verify_robot_heartbeat(beat, car_key, mldsa_keys=car_mldsa)
print("3. heartbeat verifies:", ok, "| car counts as live:", is_live(beat))

fast = MotionCollector(scope=limits)
fast.record(speed_mps=13.0, near_humans=False)
fast.record(speed_mps=11.0, near_humans=True)  # too fast near people
beat2 = build_robot_heartbeat(
    car,
    session_id="shift-0612",
    interval_index=2,
    motion_digest=fast.digest(),
    interval_seconds=60,
)
ok, _ = verify_robot_heartbeat(beat2, car_key, mldsa_keys=car_mldsa)
print("   fresh heartbeat but a limit was broken:", ok, "| live:", is_live(beat2))
```

## How a forgery is refused

- **An edited entry**: its hash no longer matches (`entryHash mismatch`).
- **A recording cut short**: the entry count no longer matches the signed head.
- **A wrong key**: decryption fails.
- **A summary that hides an incident**: the counts do not match the ledger it names.
- **A heartbeat that broke a limit**: it verifies, so the record is kept, but `is_live` is false.

## Run it

```bash
python examples/autonomous_vehicles/08_event_recorder_and_safety_record.py
```

```text
1. recorder matches the car's signed head (no key needed): True
   brake entry, read with the key: {'decelMps2': 6.1, 'reason': 'pedestrian-crossing'}
   an entry edited after the crash: False | entry 1 entryHash mismatch (tampered)
   the last two entries cut off: False | log has 2 entries, the signed head says 4
   read with a wrong key: refused | BlackBoxError
   recorder file checked in segments: True
2. safety record verifies against the ledger: True | events: {'incident': 1, 'maintenance': 1, 'manual_override': 1, 'near_miss': 1}
   a summary that leaves out the incident: False
3. heartbeat verifies: True | car counts as live: True
   fresh heartbeat but a limit was broken: True | live: False
```

## Good to know

- Store control handoffs ([Remote operation](04-remote-operation.md)) and perception seals ([Perception](05-perception-and-localization.md)) as recorder entries, so one signed head covers the whole story.
- The recorder key decides who can read. A fleet can hold it with an escrow agent so that an investigator reads only with a court order, while anyone can check integrity.
- These records are designed to support evidence for event-data-recorder rules and for disengagement and incident reporting. They do not by themselves meet a specific regulation's data format.

Next: [Revocation while offline](09-offline-revocation.md). Back to the [index](README.md).
