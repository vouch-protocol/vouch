"""
Vouch Shield - Flight Recorder (Audit Logger).

Logs all agent actions for compliance and forensics.
Integrates with the existing Vouch auditor infrastructure.
"""

import os
import json
import logging
import math
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, asdict, fields
from datetime import datetime, timezone
from pathlib import Path
from enum import Enum

logger = logging.getLogger(__name__)

#: How many entries the recorder keeps while it cannot write its log. Past
#: this, it drops the oldest ones, so memory stays bounded on a full disk.
MAX_KEPT_ENTRIES = 10_000


class EventType(Enum):
    """Types of logged events."""

    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"
    SESSION_START = "SESSION_START"
    SESSION_END = "SESSION_END"


@dataclass
class LogEntry:
    """A single audit log entry."""

    timestamp: str
    event: str
    did: Optional[str] = None
    tool: Optional[str] = None
    args: Optional[Dict[str, Any]] = None
    reason: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary, excluding None values."""
        return {k: v for k, v in asdict(self).items() if v is not None}

    def to_json(self) -> str:
        """Convert to JSON string. A value with no JSON form is written as text."""
        given = {f.name: getattr(self, f.name) for f in fields(self)}
        given = {k: v for k, v in given.items() if v is not None}
        try:
            return json.dumps(given, default=str, allow_nan=False)
        except Exception:  # noqa: BLE001 - logging never stops the agent
            # NaN or an infinity, a dict key that is not text, or a value
            # that holds itself: each such value is written as text.
            try:
                return json.dumps(_as_text_where_needed(given, 0, frozenset()), allow_nan=False)
            except Exception:  # noqa: BLE001 - logging never stops the agent
                # Still no JSON form: keep the time and the event.
                return json.dumps({"timestamp": _text(self.timestamp), "event": _text(self.event)})


_NO_JSON_FORM = "(no JSON form)"


def _text(value: Any) -> str:
    try:
        return str(value)
    except Exception:  # noqa: BLE001 - logging never stops the agent
        return _NO_JSON_FORM


def _as_text_where_needed(value: Any, depth: int, seen: frozenset) -> Any:
    """``value`` as plain JSON, with each value that has no JSON form (NaN,
    an infinity, a key that is not text, a value that holds itself, an object
    of another type) written as text, and the rest kept."""
    if isinstance(value, float):
        return value if math.isfinite(value) else _text(value)
    if isinstance(value, int) and not isinstance(value, bool):
        try:
            int.__repr__(value)  # how JSON writes it
        except ValueError:  # too many digits to write
            return _NO_JSON_FORM
        return value
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, (dict, list, tuple)):
        if id(value) in seen or depth > 64:
            return _NO_JSON_FORM
        inside = seen | {id(value)}
        if isinstance(value, dict):
            return {
                (k if isinstance(k, str) else _text(k)): _as_text_where_needed(v, depth + 1, inside)
                for k, v in value.items()
            }
        return [_as_text_where_needed(v, depth + 1, inside) for v in value]
    return _text(value)


class FlightRecorder:
    """
    Records all agent actions for audit and compliance.

    Each entry is in the file when the call returns. Pass ``buffer_size`` to
    write several at a time instead; entries still waiting are lost if the
    program ends before :meth:`flush` or :meth:`shutdown`. An entry that cannot
    be written (a full disk, say) is kept and written again with the next one,
    so it may appear twice. Up to 10,000 entries are kept this way
    (``MAX_KEPT_ENTRIES``). Past that, the oldest ones are dropped, and the
    count of dropped entries is logged as an error.

    Example:
        >>> recorder = FlightRecorder()
        >>> recorder.allowed("did:vouch:agent", "read_file", {"path": "/data"})
        >>> recorder.blocked("did:vouch:bad", "run_command", "DID not trusted")
        >>> stats = recorder.get_stats()
    """

    def __init__(
        self,
        log_path: Optional[str] = None,
        max_file_size: int = 10 * 1024 * 1024,  # 10 MB
        buffer_size: int = 1,
    ):
        """
        Initialize the flight recorder.

        Args:
            log_path: Path to the log file.
            max_file_size: Maximum size before rotation (bytes).
            buffer_size: How many entries to write at a time. 1 writes each
                entry as it is logged. At most ``MAX_KEPT_ENTRIES`` wait.
        """
        self._log_path = log_path or self._default_log_path()
        self._max_file_size = max_file_size
        self._buffer_size = buffer_size
        self._buffer: List[str] = []  # lines not written yet
        self._dropped = 0  # lines dropped since the last write that worked

        self._ensure_directory()

    def _default_log_path(self) -> str:
        """Get default log path."""
        vouch_dir = Path.home() / ".vouch" / "logs"
        vouch_dir.mkdir(parents=True, exist_ok=True)
        return str(vouch_dir / "flight_recorder.log")

    def _ensure_directory(self) -> None:
        """Ensure log directory exists."""
        Path(self._log_path).parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        event: EventType,
        did: Optional[str] = None,
        tool: Optional[str] = None,
        args: Optional[Dict[str, Any]] = None,
        reason: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log an event."""
        entry = LogEntry(
            timestamp=datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z",
            event=event.value,
            did=did,
            tool=tool,
            args=args,
            reason=reason,
            metadata=metadata,
        )

        self._buffer.append(entry.to_json() + "\n")
        if len(self._buffer) > MAX_KEPT_ENTRIES:
            # The log cannot be written: keep the newest entries only.
            del self._buffer[0]
            if not self._dropped:
                logger.error(
                    "Flight recorder cannot write its log, so it keeps only the newest "
                    f"{MAX_KEPT_ENTRIES} entries"
                )
            self._dropped += 1

        # Immediate flush for important events
        if event in (EventType.BLOCKED, EventType.ERROR):
            self.flush()
        elif len(self._buffer) >= min(self._buffer_size, MAX_KEPT_ENTRIES):
            # Never more than MAX_KEPT_ENTRIES wait, so an entry is dropped
            # only when the log cannot be written.
            self.flush()

    def allowed(self, did: str, tool: str, args: Optional[Dict[str, Any]] = None) -> None:
        """Log an allowed action."""
        self.log(EventType.ALLOWED, did=did, tool=tool, args=args)

    def blocked(
        self,
        did: str,
        tool: str,
        reason: str,
        args: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log a blocked action."""
        self.log(EventType.BLOCKED, did=did, tool=tool, reason=reason, args=args)

    def error(self, message: str, metadata: Optional[Dict[str, Any]] = None) -> None:
        """Log an error."""
        self.log(EventType.ERROR, reason=message, metadata=metadata)

    def session_start(self, metadata: Optional[Dict[str, Any]] = None) -> None:
        """Log session start."""
        self.log(EventType.SESSION_START, metadata=metadata)

    def session_end(self, metadata: Optional[Dict[str, Any]] = None) -> None:
        """Log session end."""
        self.log(EventType.SESSION_END, metadata=metadata)

    def flush(self) -> None:
        """Write the entries that wait to the file. On a failure they are kept
        for the next try, and the failure is logged."""
        if not self._buffer:
            return
        lines = "".join(self._buffer).encode("utf-8")
        try:
            with open(self._log_path, "a+b") as f:
                if f.seek(0, os.SEEK_END):
                    f.seek(-1, os.SEEK_END)
                    if f.read(1) != b"\n":
                        # An earlier write broke off part way: start a new line.
                        lines = b"\n" + lines
                f.write(lines)
        except Exception as e:  # noqa: BLE001 - logging never stops the agent
            logger.error(f"Flight recorder flush failed: {e}")
            return
        self._buffer.clear()
        if self._dropped:
            logger.error(f"Flight recorder dropped {self._dropped} entries it could not write")
            self._dropped = 0
        self._rotate_if_needed()

    def _rotate_if_needed(self) -> None:
        """Rename the log file when it passes the size limit, to a name of its
        own next to it: ``name.<time>.log``."""
        try:
            if os.path.getsize(self._log_path) <= self._max_file_size:
                return
            stem, extension = os.path.splitext(self._log_path)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            rotated, n = f"{stem}.{stamp}{extension}", 1
            while os.path.lexists(rotated):
                rotated, n = f"{stem}.{stamp}_{n}{extension}", n + 1
            os.rename(self._log_path, rotated)
            logger.info(f"Rotated log to {rotated}")
        except OSError as e:
            logger.error(f"Flight recorder could not rotate its log: {e}")

    def read_recent(self, count: int = 100) -> List[LogEntry]:
        """Read recent log entries."""
        try:
            if not os.path.exists(self._log_path):
                return []

            with open(self._log_path, "r") as f:
                lines = f.readlines()[-count:]

            entries = []
            for line in lines:
                try:
                    data = json.loads(line.strip())
                    entries.append(LogEntry(**data))
                except Exception:
                    pass

            return entries
        except Exception:
            return []

    def get_stats(self) -> Dict[str, int]:
        """Get statistics from the log."""
        entries = self.read_recent(10000)
        return {
            "allowed": sum(1 for e in entries if e.event == "ALLOWED"),
            "blocked": sum(1 for e in entries if e.event == "BLOCKED"),
            "errors": sum(1 for e in entries if e.event == "ERROR"),
            "total": len(entries),
        }

    def shutdown(self) -> None:
        """Flush and close the recorder."""
        self.session_end()
        self.flush()
