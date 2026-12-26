"""
Generate the shared flight recorder vectors.

Python is the source of truth: ``vouch.accountability.flight_recorder``. The
flight recorder writes one plain JSON line per event. It has no signature and
no chain; use the audit trail when a log must prove something.

  lines.json  an event in, the exact line out; and calls on a recorder at a
              fixed moment, with the line each wrote

Run from the repo root:  python test-vectors/flight-recorder/generate.py
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List

from vouch.accountability import flight_recorder
from vouch.accountability.flight_recorder import LogEntry

HERE = Path(__file__).resolve().parent
T = "2026-12-24T09:30:00.123456Z"
AGENT = "did:web:agent.example.com"


def text_of(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


# (name, note, event as JSON text). The texts are read with an order-keeping
# reader that tells 1 from 1.0.
CASES = [
    (
        "allowed",
        "",
        text_of(
            {
                "timestamp": T,
                "event": "ALLOWED",
                "did": AGENT,
                "tool": "read_file",
                "args": {"path": "/data"},
            }
        ),
    ),
    (
        "blocked",
        "",
        text_of(
            {
                "timestamp": T,
                "event": "BLOCKED",
                "did": AGENT,
                "tool": "run_command",
                "args": {"cmd": "rm -rf /"},
                "reason": "DID not trusted",
            }
        ),
    ),
    (
        "error",
        "",
        text_of(
            {"timestamp": T, "event": "ERROR", "reason": "disk full", "metadata": {"code": 28}}
        ),
    ),
    (
        "session_start",
        "",
        text_of({"timestamp": T, "event": "SESSION_START", "metadata": {"session": "s1"}}),
    ),
    ("session_end", "", text_of({"timestamp": T, "event": "SESSION_END"})),
    (
        "fixed_member_order",
        "The line's order is timestamp, event, did, tool, args, reason, metadata, whatever order they come in.",
        text_of(
            {
                "metadata": {"m": 1},
                "reason": "r",
                "args": {"a": 1},
                "tool": "t",
                "did": AGENT,
                "event": "BLOCKED",
                "timestamp": T,
            }
        ),
    ),
    (
        "null_left_out",
        "A member that is null is left out.",
        text_of(
            {
                "timestamp": T,
                "event": "ALLOWED",
                "did": None,
                "tool": "t",
                "args": None,
                "reason": None,
                "metadata": None,
            }
        ),
    ),
    (
        "empty_args_kept",
        "An empty object stays.",
        text_of({"timestamp": T, "event": "ALLOWED", "did": AGENT, "tool": "t", "args": {}}),
    ),
    (
        "args_order_kept",
        "",
        text_of(
            {
                "timestamp": T,
                "event": "ALLOWED",
                "tool": "t",
                "args": {"z": 1, "a": {"y": 2, "b": 3}},
            }
        ),
    ),
    (
        "unicode_escaped",
        "Every character outside ASCII is escaped, as in the audit trail's line.",
        text_of(
            {
                "timestamp": T,
                "event": "BLOCKED",
                "did": "did:web:agént.example",
                "tool": "lire_fichier",
                "reason": "refusé \U0001f600 \u2028",
            }
        ),
    ),
    (
        "control_characters",
        "",
        text_of({"timestamp": T, "event": "ERROR", "reason": 'a\tb\nc\u0000d\u001fe\u007f"\\/'}),
    ),
    (
        "numbers",
        "",
        '{"timestamp": "%s", "event": "ALLOWED", "tool": "t", "args": {"f": 1.0, "g": 1E16, "h": 1e-7, "i": 9223372036854775807, "j": -0.0, "k": 0.1, "l": -0}}'
        % T,
    ),
    (
        "nested_args",
        "",
        text_of(
            {
                "timestamp": T,
                "event": "ALLOWED",
                "tool": "t",
                "args": {"l": [1, None, True, {"x": [], "y": {}}], "n": None},
            }
        ),
    ),
    (
        "empty_texts_kept",
        "",
        text_of({"timestamp": "", "event": "", "did": "", "tool": "", "reason": ""}),
    ),
]

# Calls on a recorder: (name, method, arguments, Unix seconds, microseconds).
CALLS = [
    (
        "allowed",
        "allowed",
        {"did": AGENT, "tool": "read_file", "args": {"path": "/data"}},
        1798104600,
        123456,
    ),
    ("allowed_no_args", "allowed", {"did": AGENT, "tool": "read_file"}, 1798104600, 0),
    (
        "blocked",
        "blocked",
        {"did": AGENT, "tool": "run_command", "reason": "DID not trusted", "args": {"cmd": "ls"}},
        1798104601,
        1,
    ),
    ("error", "error", {"message": "disk full", "metadata": {"code": 28}}, 1798104602, 500000),
    ("error_no_metadata", "error", {"message": "timeout"}, 0, 0),
    ("session_start", "session_start", {"metadata": {"session": "s1"}}, 1709164800, 999999),
    ("session_end", "session_end", {}, 1709164801, 10),
]


class _Clock(datetime):
    """The recorder's clock, stopped at one moment."""

    moment = datetime(1970, 1, 1)

    @classmethod
    def utcnow(cls) -> datetime:  # type: ignore[override]
        return cls.moment

    @classmethod
    def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
        # The recorder reads the time in UTC; the moment is in UTC too.
        return cls.moment if tz is None else cls.moment.replace(tzinfo=tz)


def record_calls() -> List[Dict[str, Any]]:
    """Each call made on a recorder that writes a file, and the line it wrote."""
    out = []
    saved = flight_recorder.datetime
    flight_recorder.datetime = _Clock
    try:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "recorder.log")
            recorder = flight_recorder.FlightRecorder(log_path=path)
            for name, method, arguments, seconds, micros in CALLS:
                _Clock.moment = datetime(1970, 1, 1) + timedelta(
                    seconds=seconds, microseconds=micros
                )
                getattr(recorder, method)(**arguments)
                recorder.flush()
                out.append(
                    {
                        "name": name,
                        "call": method,
                        "arguments": arguments,
                        "unixSeconds": seconds,
                        "microseconds": micros,
                    }
                )
            with open(path, "rb") as fh:
                lines = fh.read().decode("ascii").split("\n")
    finally:
        flight_recorder.datetime = saved
    if lines[-1] != "" or len(lines) != len(out) + 1:
        raise SystemExit("the recorder did not write one line per call")
    for case, line in zip(out, lines):
        case["expected"] = line
    return out


def build() -> Dict[str, Any]:
    return {
        "description": (
            "Flight recorder lines. cases: one event as JSON text in, the exact line the "
            "recorder writes for it out, without the newline that follows it in the file. "
            "calls: a call on a recorder at a moment (Unix seconds and microseconds, UTC) and "
            "the line it wrote; the timestamp is ISO 8601 with six digits of microseconds, left "
            "out when they are 0, and Z. allowed(did, tool, args) is ALLOWED; blocked(did, tool, "
            "reason, args) is BLOCKED; error(message, metadata) is ERROR with the message as "
            "reason; session_start(metadata) and session_end(metadata) are SESSION_START and "
            "SESSION_END. A line is written the way the audit trail writes its lines: the rules "
            "are in test-vectors/audit-trail/lines.json."
        ),
        "cases": [
            {"name": n, "note": note, "event": e, "expected": LogEntry(**json.loads(e)).to_json()}
            for n, note, e in CASES
        ],
        "calls": record_calls(),
    }


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "lines.json").write_text(json.dumps(build(), indent=2) + "\n", encoding="ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--out", type=Path, default=HERE, help="folder to write to")
    write(parser.parse_args().out)
