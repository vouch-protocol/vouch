"""
Behavioral Attestation digest builder for the Heartbeat Protocol.

Implements the per-interval signal collection and digest computation
referenced in Specification §11.3. An agent records signals as it runs
(API calls, tokens consumed, resources accessed, the time of the last
call); on each heartbeat the collector produces a `behavioralDigest`
object that is embedded in the heartbeat request.

Schema (Specification §11.3):

  {
   "apiCalls": <int>,
   "tokensConsumed": <int>,
   "resourcesAccessed": [<string>],
   "resourcesTruncated": true,          (only when the list was cut)
   "resourcesTotal": <int>,             (only when the list was cut)
   "lastCallAt": "<RFC 3339 UTC time>"  (only once a call was recorded)
  }

The digest holds facts only. A vitals service shows them and never decides
with them. Any other member is refused.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from vouch import timefmt


# Cap on how many distinct resource URIs are carried in a single digest
# to prevent unbounded growth. Beyond this cap, additional accesses are
# counted but not enumerated (the count remains accurate in apiCalls).
DEFAULT_MAX_RESOURCES = 64


# The largest whole number every language reads exactly.
_MAX_TOKENS = 2**53 - 1

# Every member a digest may carry. Any other is refused.
DIGEST_MEMBERS = (
    "apiCalls",
    "tokensConsumed",
    "resourcesAccessed",
    "resourcesTruncated",
    "resourcesTotal",
    "lastCallAt",
)


class BehavioralAttestationError(Exception):
    """Raised on invalid configuration or input."""


@dataclass
class BehavioralSample:
    """One observed action, used for testing and audit."""

    api_call: str
    tokens: int
    resource: Optional[str]
    timestamp_ns: int


@dataclass
class BehavioralCollector:
    """
    Thread-safe collector for per-interval behavioral signals.

    Typical lifecycle:
      collector = BehavioralCollector()
      # ... during heartbeat interval, agent records signals as they happen ...
      collector.record_api_call("https://api.example.com/orders", tokens=120)
      collector.record_api_call("https://api.example.com/orders", tokens=80)
      collector.record_resource_access("order:42")
      # ... heartbeat time arrives ...
      digest = collector.digest()
      collector.reset() # start fresh for the next interval

    Attributes:
      max_resources: Soft cap on the number of distinct resource URIs
        enumerated in the digest. Counts beyond this cap are tracked
        via apiCalls / tokens but not listed individually; the digest
        then carries `resourcesTruncated: true` and `resourcesTotal`
        (the number of distinct resources seen) so a reader can tell the
        list is partial. Both are omitted when nothing was cut, so
        untruncated digests are unchanged.

    Each recorded call also sets the digest's `lastCallAt`, the time of the
    latest call in whole seconds (UTC).
    """

    max_resources: int = DEFAULT_MAX_RESOURCES
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _api_calls: int = field(default=0, init=False)
    _tokens: int = field(default=0, init=False)
    _resources: List[str] = field(default_factory=list, init=False)
    _resources_seen: set = field(default_factory=set, init=False, repr=False)
    _last_call_at: Optional[str] = field(default=None, init=False)
    _samples: List[BehavioralSample] = field(default_factory=list, init=False, repr=False)

    def record_api_call(
        self,
        endpoint: str,
        *,
        tokens: int = 0,
        resource: Optional[str] = None,
    ) -> None:
        """
        Record a single outbound API call.

        Args:
          endpoint: The URL or operation name being called.
          tokens: Tokens consumed by this call (LLM input + output).
          resource: Optional resource URI accessed. If supplied, is
            recorded in `resourcesAccessed`.
        """
        if tokens < 0:
            raise BehavioralAttestationError(f"tokens must be non-negative, got {tokens}")

        now_ns = _now_ns()
        with self._lock:
            self._check_tokens(int(tokens))
            self._api_calls += 1
            self._tokens += int(tokens)
            if resource is not None and resource not in self._resources_seen:
                if len(self._resources) < self.max_resources:
                    self._resources.append(resource)
                self._resources_seen.add(resource)
            self._last_call_at = _protocol_time(now_ns)
            # Audit trail sample (capped for memory safety).
            if len(self._samples) < 1024:
                self._samples.append(
                    BehavioralSample(
                        api_call=endpoint,
                        tokens=int(tokens),
                        resource=resource,
                        timestamp_ns=now_ns,
                    )
                )

    def record_tokens(self, count: int) -> None:
        """Record tokens consumed outside of an API call (e.g., local inference)."""
        if count < 0:
            raise BehavioralAttestationError(f"count must be non-negative, got {count}")
        with self._lock:
            self._check_tokens(int(count))
            self._tokens += int(count)

    def _check_tokens(self, more: int) -> None:
        """Refuse a count the vitals service would not accept. Holds the lock."""
        if self._tokens + more > _MAX_TOKENS:
            raise BehavioralAttestationError("tokens must stay below 2^53")

    def record_resource_access(self, resource: str) -> None:
        """Record a resource access not tied to a specific API call."""
        if not resource:
            raise BehavioralAttestationError("resource is required")
        with self._lock:
            if resource not in self._resources_seen:
                if len(self._resources) < self.max_resources:
                    self._resources.append(resource)
                self._resources_seen.add(resource)

    def snapshot_samples(self) -> List[BehavioralSample]:
        """
        Return a copy of the per-sample audit trail.

        Useful for debugging or post-hoc analysis. Not included in the
        digest itself (which carries only aggregates).
        """
        with self._lock:
            return list(self._samples)

    def digest(self) -> Dict[str, Any]:
        """
        Return the behavioralDigest object suitable for embedding in a
        heartbeat request (Specification §11.3).
        """
        with self._lock:
            digest: Dict[str, Any] = {
                "apiCalls": self._api_calls,
                "tokensConsumed": self._tokens,
                "resourcesAccessed": list(self._resources),
            }
            if len(self._resources_seen) > len(self._resources):
                # The list was cut at max_resources: say so, with the true count.
                digest["resourcesTruncated"] = True
                digest["resourcesTotal"] = len(self._resources_seen)
            if self._last_call_at is not None:
                digest["lastCallAt"] = self._last_call_at
            return digest

    def reset(self) -> None:
        """
        Clear all state. Call this after submitting a heartbeat so the
        next interval starts fresh.
        """
        with self._lock:
            self._api_calls = 0
            self._tokens = 0
            self._resources.clear()
            self._resources_seen.clear()
            self._last_call_at = None
            self._samples.clear()


def validate_behavioral_digest(
    digest: Dict[str, Any], max_resources: int = DEFAULT_MAX_RESOURCES
) -> None:
    """
    Verifier-side structural validation of a behavioralDigest object.

    `resourcesAccessed` may hold at most `max_resources` entries. If
    `resourcesTotal` / `resourcesTruncated` are present they must be
    consistent with the list (a reader should treat a truncated list as
    partial). `lastCallAt`, when present, is a protocol time. Any member
    outside DIGEST_MEMBERS is refused.

    Raises BehavioralAttestationError on malformed input. Does NOT
    judge whether the values themselves are suspicious; that is policy.
    """
    if not isinstance(digest, dict):
        raise BehavioralAttestationError("digest must be a dict")

    unknown = sorted(name for name in digest if name not in DIGEST_MEMBERS)
    if unknown:
        raise BehavioralAttestationError(f"digest.{unknown[0]} is not a digest member")

    for field_name in ("apiCalls", "tokensConsumed"):
        if field_name not in digest:
            raise BehavioralAttestationError(f"digest.{field_name} is required")
        if (
            isinstance(digest[field_name], bool)
            or not isinstance(digest[field_name], int)
            or digest[field_name] < 0
        ):
            raise BehavioralAttestationError(f"digest.{field_name} must be a non-negative integer")

    resources = digest.get("resourcesAccessed")
    if resources is None:
        raise BehavioralAttestationError("digest.resourcesAccessed is required")
    if not isinstance(resources, list):
        raise BehavioralAttestationError("digest.resourcesAccessed must be a list")
    if len(resources) > max_resources:
        raise BehavioralAttestationError(
            f"digest.resourcesAccessed has {len(resources)} entries, more than {max_resources}"
        )
    for r in resources:
        if not isinstance(r, str):
            raise BehavioralAttestationError("digest.resourcesAccessed entries must be strings")
    total = digest.get("resourcesTotal")
    truncated = digest.get("resourcesTruncated")
    if total is not None and (
        isinstance(total, bool) or not isinstance(total, int) or total < len(resources)
    ):
        raise BehavioralAttestationError(
            "digest.resourcesTotal must be an integer >= len(resourcesAccessed)"
        )
    if truncated is not None and not isinstance(truncated, bool):
        raise BehavioralAttestationError("digest.resourcesTruncated must be a boolean")
    if total is not None and truncated is not None and truncated != (total > len(resources)):
        raise BehavioralAttestationError("digest.resourcesTruncated disagrees with resourcesTotal")

    last = digest.get("lastCallAt")
    if last is not None and not timefmt.is_protocol_time(last):
        raise BehavioralAttestationError("digest.lastCallAt must be a protocol time")


def _now_ns() -> int:
    import time as _time

    return _time.time_ns()


def _protocol_time(ns: int) -> str:
    """A time in nanoseconds as a protocol time, in whole seconds (UTC)."""
    return timefmt.format_protocol_time(datetime.fromtimestamp(ns // 1_000_000_000, timezone.utc))


__all__ = [
    "DEFAULT_MAX_RESOURCES",
    "BehavioralAttestationError",
    "BehavioralCollector",
    "BehavioralSample",
    "DIGEST_MEMBERS",
    "validate_behavioral_digest",
]
