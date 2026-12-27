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

{{code:08_event_recorder_and_safety_record.py|import copy|def main}}

**1. Record events and seal the recorder.** `BlackBoxLog.append` encrypts each payload and links the entry. `build_blackbox_head` signs the head and count. `verify_blackbox_head` checks the entries against that signed head with no key. Only `open_entry` with the right key reads a payload. A long recording is checked from a file in segments with `verify_log_stream`, in constant memory.

{{code:08_event_recorder_and_safety_record.py|car = new_signer()|# 2. The safety ledger}}

**2. Keep a safety ledger and sign a summary.** `summarize_entries` counts events by type and severity and records the ledger head. `verify_safety_record(..., entries=...)` recomputes the summary from the ledger and refuses a signed summary whose counts do not match. A summary alone is the signer's own count, so without the ledger it is accepted only from an issuer you name in `trusted_issuers`, such as an independent assessor.

{{code:08_event_recorder_and_safety_record.py|# 2. The safety ledger|# 3. A heartbeat}}

**3. Send a heartbeat with a motion digest.** `MotionCollector` records each commanded motion against the car's limits. `is_live` is true only when the heartbeat is fresh, covers at least one sample, was checked against the car's limits, and reports no broken limits. A car that broke a limit is not treated as live, even with a freshly signed heartbeat.

{{code:08_event_recorder_and_safety_record.py|# 3. A heartbeat|if __name__}}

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

{{output:08_event_recorder_and_safety_record.py}}

## Good to know

- Store control handoffs ([Remote operation](04-remote-operation.md)) and perception seals ([Perception](05-perception-and-localization.md)) as recorder entries, so one signed head covers the whole story.
- The recorder key decides who can read. A fleet can hold it with an escrow agent so that an investigator reads only with a court order, while anyone can check integrity.
- These records are designed to support evidence for event-data-recorder rules and for disengagement and incident reporting. They do not by themselves meet a specific regulation's data format.

Next: [Revocation while offline](09-offline-revocation.md). Back to the [index](README.md).
