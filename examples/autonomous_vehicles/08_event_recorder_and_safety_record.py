"""
Event data recorder, crash evidence, safety record and driving heartbeat.

The car writes every safety-relevant event to an encrypted, hash-linked
recorder and signs its head. An investigator can prove nothing was changed or
cut without the key; only the key holder reads the contents. A separate
plaintext ledger of incidents, near misses and disengagements is summarised
into a signed safety record the verifier rechecks against the ledger. A signed
heartbeat with a motion digest says the car stayed inside its limits.

Run it:  python examples/autonomous_vehicles/08_event_recorder_and_safety_record.py
"""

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


def main() -> None:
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


if __name__ == "__main__":
    main()
