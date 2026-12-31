"""
Vouch Protocol Reputation Engine.

Provides reputation scoring, history tracking, and slashing for AI agents.
Implements a dynamic scoring algorithm with decay toward baseline.

A store that cannot answer raises :class:`ReputationStoreError`. Read it as
"the score is unknown", never as a score.
"""

import time
import json
import logging
import asyncio
import math
import threading
from abc import ABC, abstractmethod
from typing import Any, Callable, Optional, List, Dict, Literal
from dataclasses import dataclass, field, asdict
from enum import Enum
from collections import defaultdict

from vouch import _steady_math
from vouch.exceptions import VouchError
from vouch.profiles.reputation.receipts import _number

logger = logging.getLogger(__name__)


class ReputationStoreError(VouchError):
    """
    A reputation store could not read: it did not answer, or what it holds
    cannot be read.

    The score is unknown. Treat the agent as one you know nothing good about,
    or try again later.

    Import it with ``from vouch.profiles.reputation.engine import ReputationStoreError``.
    """


class ActionType(Enum):
    """Types of reputation-affecting actions."""

    SUCCESS = "success"
    FAILURE = "failure"
    SLASH = "slash"
    BOOST = "boost"


@dataclass
class ReputationEvent:
    """
    A single reputation-affecting event.

    Attributes:
        did: The agent DID.
        action_type: Type of action (success, failure, slash, boost).
        delta: Score change (+/-).
        reason: Description of the event.
        timestamp: Unix timestamp of event.
        metadata: Optional additional data.
    """

    did: str
    action_type: str
    delta: int
    reason: str
    timestamp: int
    metadata: Dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "ReputationEvent":
        return cls(**data)


@dataclass
class ReputationScore:
    """
    Current reputation score for an agent.

    Attributes:
        did: The agent DID.
        score: Current score (0-100).
        total_actions: Total number of actions recorded.
        success_rate: Percentage of successful actions.
        last_action_at: Timestamp of last action.
        decay_applied: Whether decay was applied to current score.
    """

    did: str
    score: int
    total_actions: int
    success_rate: float
    last_action_at: Optional[int]
    decay_applied: bool = False

    @property
    def tier(self) -> str:
        """Get reputation tier based on score."""
        if self.score >= 90:
            return "exceptional"
        elif self.score >= 75:
            return "trusted"
        elif self.score >= 50:
            return "neutral"
        elif self.score >= 25:
            return "cautionary"
        else:
            return "untrusted"


class ReputationStoreInterface(ABC):
    """Abstract interface for reputation storage."""

    @abstractmethod
    async def get_score(self, did: str) -> int:
        """Get raw score for DID."""
        pass

    @abstractmethod
    async def set_score(self, did: str, score: int) -> None:
        """Set score for DID."""
        pass

    @abstractmethod
    async def add_event(self, event: ReputationEvent) -> None:
        """Record a reputation event."""
        pass

    @abstractmethod
    async def get_events(self, did: str, limit: int = 100) -> List[ReputationEvent]:
        """Get history of events for DID."""
        pass

    @abstractmethod
    async def get_stats(self, did: str) -> Dict:
        """Get statistics for DID."""
        pass


def _clamped(score: Any) -> Any:
    """A score as a store keeps it, from 0 to 100."""
    if score != score:
        raise ValueError("a score must be a number")
    return max(0, min(100, score))


def _replaced(store: Any, owner: type) -> bool:
    """
    True when a subclass, or a patch on the object, has its own version of a
    method that ``owner`` skips when it does a change in one step.
    """
    return any(
        getattr(getattr(store, name), "__func__", None) is not getattr(owner, name)
        for name in ("get_score", "set_score", "add_event", "get_stats")
    )


class MemoryReputationStore(ReputationStoreInterface):
    """
    In-memory reputation store for testing and single-instance deployments.

    Threads may share one store. With :class:`ReputationEngine`, a change is
    one step: changes that arrive together are all counted. It holds
    everything in this process, so a restart starts every agent at the base
    score again.
    """

    def __init__(self):
        self._scores: Dict[str, int] = defaultdict(lambda: 50)
        self._events: Dict[str, List[ReputationEvent]] = defaultdict(list)
        self._stats: Dict[str, Dict] = defaultdict(
            lambda: {"successes": 0, "failures": 0, "last_action_at": None}
        )
        # The one lock of the store. Held only while values are read or set,
        # never across an await.
        self._thread_lock = threading.Lock()
        self._lock_obj: Optional[asyncio.Lock] = None

    @property
    def _lock(self) -> asyncio.Lock:
        """
        An asyncio lock this class no longer uses, kept for a subclass that does.

        Made on first use, inside a running loop: Python 3.9 needs a loop when
        an asyncio.Lock is made.
        """
        if self._lock_obj is None:
            self._lock_obj = asyncio.Lock()
        return self._lock_obj

    def __getstate__(self) -> Dict:
        """What a copy takes over: everything but the locks."""
        locks = ("_lock_obj", "_thread_lock")
        return {name: value for name, value in self.__dict__.items() if name not in locks}

    def __setstate__(self, state: Dict) -> None:
        self.__dict__.update(state)
        self._thread_lock = threading.Lock()
        self._lock_obj = None

    async def get_score(self, did: str) -> int:
        with self._thread_lock:
            return self._scores[did]

    async def set_score(self, did: str, score: int) -> None:
        with self._thread_lock:
            self._scores[did] = _clamped(score)

    async def add_event(self, event: ReputationEvent) -> None:
        with self._thread_lock:
            self._record(event)

    def _record(self, event: ReputationEvent) -> None:
        self._events[event.did].append(event)
        self._stats[event.did]["last_action_at"] = event.timestamp

        if event.action_type == ActionType.SUCCESS.value:
            self._stats[event.did]["successes"] += 1
        elif event.action_type == ActionType.FAILURE.value:
            self._stats[event.did]["failures"] += 1

    async def get_events(self, did: str, limit: int = 100) -> List[ReputationEvent]:
        with self._thread_lock:
            events = self._events.get(did, [])
            return sorted(events, key=lambda e: e.timestamp, reverse=True)[:limit]

    async def get_stats(self, did: str) -> Dict:
        with self._thread_lock:
            return _stats_summary(**self._stats[did])

    def _change_score(
        self, event: ReputationEvent, change: Callable[[Any, Optional[int]], Any]
    ) -> Any:
        """
        Work out the new score from the score and the time of the last action,
        save it and record the event, as one step. Returns the new score.
        """
        with self._thread_lock:
            new_score = _clamped(
                change(self._scores[event.did], self._stats[event.did]["last_action_at"])
            )
            self._scores[event.did] = new_score
            self._record(event)
        return new_score


def _stats_summary(successes: int, failures: int, last_action_at: Optional[int]) -> Dict:
    total = successes + failures
    return {
        "total_actions": total,
        "successes": successes,
        "failures": failures,
        "success_rate": successes / total if total > 0 else 0.0,
        "last_action_at": last_action_at,
    }


# -- Reading what Redis holds --------------------------------------------------


def _text(value: Any) -> Any:
    """A value as text, whether the client answers in bytes or in text."""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def _stored_number(
    value: Any, what: str, lowest: float = -math.inf, highest: float = math.inf
) -> Any:
    """
    A number Redis holds, written the way this store writes one: ASCII digits
    with at most one point (the grammar of ``receipts._number``). It comes back
    as an int, or as a float when it has a fraction.

    Raises:
        ReputationStoreError: It is written another way, or it lies outside
            ``lowest`` to ``highest``.
    """
    number = _number(_text(value))
    if number is None:
        raise ReputationStoreError(f"the stored {what} is not a number: {str(value)[:40]!r}")
    if not lowest <= number <= highest:
        raise ReputationStoreError(f"the stored {what} is out of range: {str(value)[:40]!r}")
    return int(number) if number.is_integer() else number


def _stored_count(value: Any, what: str) -> int:
    """A count Redis holds: a whole number, zero or more."""
    number = _stored_number(value, what, 0)
    if not isinstance(number, int):
        raise ReputationStoreError(f"the stored {what} is not a whole number")
    return number


def _for_redis(score: Any) -> Any:
    """A score as Redis is given it: a whole number, or plain decimal text, never an exponent."""
    clamped = _clamped(score)
    if isinstance(clamped, float):
        return ("%.9f" % clamped).rstrip("0").rstrip(".")
    return clamped


class RedisReputationStore(ReputationStoreInterface):
    """
    Redis-backed reputation store for distributed deployments (10K-50K RPS).

    Provides sub-millisecond reads and fast writes suitable for production.

    When Redis does not answer, or holds a value the store did not write,
    reads raise :class:`ReputationStoreError` and never give a score. It works
    with a client that answers in bytes and with one made with
    ``decode_responses=True``.

    Requires: pip install redis

    Example:
        >>> import redis.asyncio as redis
        >>> client = redis.Redis(host='localhost', port=6379)
        >>> store = RedisReputationStore(client)
        >>> engine = ReputationEngine(store=store)
    """

    def __init__(
        self, redis_client, key_prefix: str = "vouch:reputation:", default_score: int = 50
    ):
        self._redis = redis_client
        self._prefix = key_prefix
        self._default_score = default_score

    def _score_key(self, did: str) -> str:
        return f"{self._prefix}score:{did}"

    def _stats_key(self, did: str) -> str:
        return f"{self._prefix}stats:{did}"

    def _events_key(self, did: str) -> str:
        return f"{self._prefix}events:{did}"

    def _no_answer(self, what: str, exc: Exception) -> ReputationStoreError:
        logger.warning("Redis did not give the %s: %s", what, exc)
        return ReputationStoreError(f"Redis did not give the {what}, so it is unknown: {exc}")

    async def get_score(self, did: str) -> int:
        try:
            raw = await self._redis.get(self._score_key(did))
        except Exception as e:
            raise self._no_answer("score", e) from e
        if raw is None:
            return self._default_score
        return _stored_number(raw, "score", 0, 100)

    async def set_score(self, did: str, score: int) -> None:
        try:
            clamped = _for_redis(score)
            await self._redis.set(self._score_key(did), clamped)
        except Exception as e:
            logger.error(f"Redis set_score error: {e}")
            raise

    async def add_event(self, event: ReputationEvent) -> None:
        try:
            # Store event in list
            await self._redis.lpush(self._events_key(event.did), json.dumps(event.to_dict()))
            # Trim to last 1000 events
            await self._redis.ltrim(self._events_key(event.did), 0, 999)

            # Update stats
            stats_key = self._stats_key(event.did)
            await self._redis.hset(stats_key, "last_action_at", event.timestamp)

            if event.action_type == ActionType.SUCCESS.value:
                await self._redis.hincrby(stats_key, "successes", 1)
            elif event.action_type == ActionType.FAILURE.value:
                await self._redis.hincrby(stats_key, "failures", 1)
        except Exception as e:
            logger.error(f"Redis add_event error: {e}")
            raise

    async def get_events(self, did: str, limit: int = 100) -> List[ReputationEvent]:
        try:
            raw_events = await self._redis.lrange(self._events_key(did), 0, limit - 1)
        except Exception as e:
            raise self._no_answer("history", e) from e
        events = []
        for raw in raw_events:
            try:
                events.append(ReputationEvent.from_dict(json.loads(_text(raw))))
            except (ValueError, TypeError, AttributeError) as e:
                logger.warning("Left out an event that cannot be read: %s", e)
        return events

    async def get_stats(self, did: str) -> Dict:
        try:
            raw = await self._redis.hgetall(self._stats_key(did))
        except Exception as e:
            raise self._no_answer("statistics", e) from e
        stats = {_text(name): value for name, value in raw.items()}
        last = stats.get("last_action_at")
        return _stats_summary(
            _stored_count(stats.get("successes", 0), "number of successes"),
            _stored_count(stats.get("failures", 0), "number of failures"),
            int(_stored_number(last, "time of the last action")) if last else None,
        )


class KafkaReputationStore(ReputationStoreInterface):
    """
    Kafka-backed reputation store for high-throughput event streaming (50K+ RPS).

    This store uses Kafka for async event ingestion and Redis for fast score reads.
    Events are streamed to Kafka and a separate consumer updates Redis.

    Architecture:
    - Writes: Async publish to Kafka topic (non-blocking)
    - Reads: From Redis (sub-ms latency)
    - Processing: Separate Flink/Kafka Streams job updates Redis from Kafka

    Requires: pip install aiokafka redis

    Example:
        >>> from aiokafka import AIOKafkaProducer
        >>> import redis.asyncio as redis
        >>>
        >>> producer = AIOKafkaProducer(bootstrap_servers='kafka:9092')
        >>> redis_client = redis.Redis(host='localhost', port=6379)
        >>>
        >>> store = KafkaReputationStore(
        ...     kafka_producer=producer,
        ...     redis_client=redis_client,
        ...     topic="vouch.profiles.reputation.engine.events"
        ... )
        >>> engine = ReputationEngine(store=store)
    """

    def __init__(
        self,
        kafka_producer,
        redis_client,
        topic: str = "vouch.profiles.reputation.engine.events",
        key_prefix: str = "vouch:reputation:",
    ):
        """
        Initialize Kafka + Redis hybrid store.

        Args:
            kafka_producer: AIOKafkaProducer instance.
            redis_client: Redis async client for fast reads.
            topic: Kafka topic for events.
            key_prefix: Redis key prefix.
        """
        self._producer = kafka_producer
        self._redis = redis_client
        self._topic = topic
        self._prefix = key_prefix
        self._redis_store = RedisReputationStore(redis_client, key_prefix)

    async def get_score(self, did: str) -> int:
        """Read from Redis (fast path)."""
        return await self._redis_store.get_score(did)

    async def set_score(self, did: str, score: int) -> None:
        """Write to Redis (for immediate consistency)."""
        await self._redis_store.set_score(did, score)

    async def add_event(self, event: ReputationEvent) -> None:
        """
        Publish event to Kafka (async, non-blocking).

        The score update is written directly to Redis for consistency,
        while the event is streamed to Kafka for durable storage and
        downstream processing.
        """
        # Publish to Kafka asynchronously
        try:
            key = event.did.encode("utf-8")
            value = json.dumps(event.to_dict()).encode("utf-8")

            # Fire-and-forget for max throughput
            await self._producer.send(self._topic, key=key, value=value)

            logger.debug(f"Published event to Kafka: {event.did}")
        except Exception as e:
            logger.error(f"Kafka publish error: {e}")
            # Fall back to direct Redis write

        # Also update Redis directly for consistency
        await self._redis_store.add_event(event)

    async def get_events(self, did: str, limit: int = 100) -> List[ReputationEvent]:
        """Read from Redis (events are synced from Kafka by consumer)."""
        return await self._redis_store.get_events(did, limit)

    async def get_stats(self, did: str) -> Dict:
        """Read from Redis."""
        return await self._redis_store.get_stats(did)


# =============================================================================
# Kafka Consumer for Background Processing (separate process)
# =============================================================================


class KafkaReputationConsumer:
    """
    Kafka consumer for processing reputation events.

    Run this as a separate background worker to consume events
    from Kafka and update Redis.

    Example:
        >>> consumer = KafkaReputationConsumer(
        ...     bootstrap_servers='kafka:9092',
        ...     redis_url='redis://localhost:6379',
        ...     topic='vouch.profiles.reputation.engine.events',
        ...     group_id='reputation-processor'
        ... )
        >>> await consumer.run()  # Blocks, consuming events
    """

    def __init__(
        self,
        bootstrap_servers: str,
        redis_url: str,
        topic: str = "vouch.profiles.reputation.engine.events",
        group_id: str = "reputation-processor",
    ):
        self._bootstrap = bootstrap_servers
        self._redis_url = redis_url
        self._topic = topic
        self._group_id = group_id
        self._running = False

    async def run(self) -> None:
        """Start consuming events and updating Redis."""
        try:
            from aiokafka import AIOKafkaConsumer
            import redis.asyncio as redis_async
        except ImportError:
            raise ImportError("Kafka consumer requires: pip install aiokafka redis")

        consumer = AIOKafkaConsumer(
            self._topic,
            bootstrap_servers=self._bootstrap,
            group_id=self._group_id,
            auto_offset_reset="earliest",
        )

        redis_client = redis_async.from_url(self._redis_url)
        store = RedisReputationStore(redis_client)

        await consumer.start()
        self._running = True

        logger.info(f"Started Kafka consumer for {self._topic}")

        try:
            async for msg in consumer:
                if not self._running:
                    break

                try:
                    event_data = json.loads(msg.value.decode())
                    event = ReputationEvent.from_dict(event_data)

                    # Process event: update score in Redis
                    current_score = await store.get_score(event.did)
                    new_score = max(0, min(100, current_score + event.delta))
                    await store.set_score(event.did, new_score)

                    logger.debug(f"Processed event for {event.did}: {event.delta:+}")
                except Exception as e:
                    logger.error(f"Error processing message: {e}")
        finally:
            await consumer.stop()
            await redis_client.close()

    def stop(self) -> None:
        """Signal the consumer to stop."""
        self._running = False


def _check_change(delta: Any) -> None:
    """
    Refuse a score change that is not a finite number.

    Infinity, NaN and a whole number too large for a float would be saved in
    the history as they are, and other readers could not use that event.
    """
    if isinstance(delta, bool) or not isinstance(delta, (int, float)):
        raise TypeError("a score change must be a whole number or a float")
    try:
        finite = math.isfinite(delta)
    except OverflowError:
        finite = False
    if not finite:
        raise ValueError("a score change must be a finite number")


def _checked(amount: Any) -> Any:
    """The amount of a slash or boost, once :func:`_check_change` has passed it."""
    _check_change(amount)
    return amount


class ReputationEngine:
    """
    High-level reputation management engine.

    Features:
    - Dynamic scoring with configurable weights
    - Time-based decay toward baseline
    - Slashing for serious violations
    - History tracking

    Scoring Algorithm:
    - Base score: 50
    - Success: +1 (max 100)
    - Failure: -2
    - Slash: Configurable penalty
    - Decay: Score trends toward 50 after inactivity

    Example:
        >>> engine = ReputationEngine()
        >>>
        >>> # Record actions
        >>> await engine.record_success("did:web:agent.com", "Completed transaction")
        >>> await engine.record_failure("did:web:agent.com", "Failed to respond")
        >>>
        >>> # Get reputation
        >>> score = await engine.get_score("did:web:agent.com")
        >>> print(f"Score: {score.score}, Tier: {score.tier}")
        >>>
        >>> # Slash for violation
        >>> await engine.slash("did:web:agent.com", amount=20, reason="Policy violation")
    """

    DEFAULT_CONFIG = {
        "base_score": 50,
        "max_score": 100,
        "min_score": 0,
        "success_reward": 1,
        "failure_penalty": 2,
        "decay_rate": 0.1,  # Decay 10% of distance to base per day
        "decay_threshold_days": 7,  # Start decay after 7 days inactivity
    }

    def __init__(
        self, store: Optional[ReputationStoreInterface] = None, config: Optional[Dict] = None
    ):
        """
        Initialize the reputation engine.

        Args:
            store: Storage backend for reputation data.
            config: Custom configuration overrides.
        """
        self._store = store or MemoryReputationStore()
        self._config = {**self.DEFAULT_CONFIG, **(config or {})}

    async def record_success(
        self,
        did: str,
        reason: str = "Action completed successfully",
        metadata: Optional[Dict] = None,
    ) -> int:
        """
        Record a successful action.

        Args:
            did: The agent DID.
            reason: Description of success.
            metadata: Optional additional data.

        Returns:
            New score after update.
        """
        return await self._apply_delta(
            did=did,
            delta=self._config["success_reward"],
            action_type=ActionType.SUCCESS,
            reason=reason,
            metadata=metadata or {},
        )

    async def record_failure(
        self, did: str, reason: str = "Action failed", metadata: Optional[Dict] = None
    ) -> int:
        """
        Record a failed action.

        Args:
            did: The agent DID.
            reason: Description of failure.
            metadata: Optional additional data.

        Returns:
            New score after update.
        """
        return await self._apply_delta(
            did=did,
            delta=-self._config["failure_penalty"],
            action_type=ActionType.FAILURE,
            reason=reason,
            metadata=metadata or {},
        )

    async def slash(
        self, did: str, amount: int, reason: str, metadata: Optional[Dict] = None
    ) -> int:
        """
        Apply a slashing penalty for serious violations.

        Args:
            did: The agent DID.
            amount: Points to deduct (positive number).
            reason: Reason for slashing.
            metadata: Optional additional data.

        Returns:
            New score after slashing.

        Raises:
            ValueError: ``amount`` is infinite, not a number (NaN), or a
                whole number too large for a float.
            TypeError: ``amount`` is not an int or a float (a bool is refused too).
        """
        return await self._apply_delta(
            did=did,
            delta=-abs(_checked(amount)),
            action_type=ActionType.SLASH,
            reason=reason,
            metadata=metadata or {},
        )

    async def boost(
        self, did: str, amount: int, reason: str, metadata: Optional[Dict] = None
    ) -> int:
        """
        Apply a reputation boost (e.g., for verified credentials).

        Args:
            did: The agent DID.
            amount: Points to add.
            reason: Reason for boost.
            metadata: Optional additional data.

        Returns:
            New score after boost.

        Raises:
            ValueError: ``amount`` is infinite, not a number (NaN), or a
                whole number too large for a float.
            TypeError: ``amount`` is not an int or a float (a bool is refused too).
        """
        return await self._apply_delta(
            did=did,
            delta=abs(_checked(amount)),
            action_type=ActionType.BOOST,
            reason=reason,
            metadata=metadata or {},
        )

    async def _apply_delta(
        self, did: str, delta: int, action_type: ActionType, reason: str, metadata: Dict
    ) -> int:
        """Apply a score change and record event."""
        _check_change(delta)
        clock = time.time()
        now = int(clock)
        event = ReputationEvent(
            did=did,
            action_type=action_type.value,
            delta=delta,
            reason=reason,
            timestamp=now,
            metadata=metadata,
        )
        store = self._store
        if isinstance(store, MemoryReputationStore) and not _replaced(store, MemoryReputationStore):
            # Read, change and save in one step, so changes that arrive
            # together are all counted.
            new_score = store._change_score(
                event, lambda score, last: self._new_score(score, last, delta, clock)
            )
        else:
            current = await self._get_score_with_decay(did)
            new_score = self._new_score(current, None, delta, clock)
            await store.set_score(did, new_score)
            await store.add_event(event)

        logger.debug(f"Reputation update: {did} {delta:+} -> {new_score}")

        return new_score

    def _new_score(self, score: Any, last_action: Optional[int], delta: Any, clock: float) -> Any:
        """The score after one change: first the decay, then the change, within the limits."""
        current = self._decayed(score, last_action, clock)
        return max(self._config["min_score"], min(self._config["max_score"], current + delta))

    async def _get_score_with_decay(self, did: str) -> int:
        """Get score with time-based decay applied."""
        current = await self._store.get_score(did)
        stats = await self._store.get_stats(did)
        return self._decayed(current, stats.get("last_action_at"), time.time())

    def _decayed(self, current: Any, last_action: Optional[int], clock: float) -> Any:
        """A score after the time since the last action has drawn it toward the base."""
        if not last_action:
            return current

        # Calculate days since last action
        days_inactive = (clock - last_action) / 86400

        if days_inactive < self._config["decay_threshold_days"]:
            return current

        # Apply decay toward base score
        base = self._config["base_score"]
        decay_days = days_inactive - self._config["decay_threshold_days"]
        decay_factor = _steady_math.pow(1 - self._config["decay_rate"], decay_days)

        # Decay pulls score toward base
        distance_from_base = current - base
        decayed_score = base + (distance_from_base * decay_factor)

        return int(round(decayed_score))

    async def get_score(self, did: str) -> ReputationScore:
        """
        Get full reputation score for an agent.

        Args:
            did: The agent DID.

        Returns:
            ReputationScore with current score and metadata.
        """
        raw_score = await self._store.get_score(did)
        decayed_score = await self._get_score_with_decay(did)
        stats = await self._store.get_stats(did)

        return ReputationScore(
            did=did,
            score=decayed_score,
            total_actions=stats.get("total_actions", 0),
            success_rate=stats.get("success_rate", 0.0),
            last_action_at=stats.get("last_action_at"),
            decay_applied=(decayed_score != raw_score),
        )

    async def get_history(self, did: str, limit: int = 100) -> List[ReputationEvent]:
        """
        Get reputation history for an agent.

        Args:
            did: The agent DID.
            limit: Maximum events to return.

        Returns:
            List of ReputationEvent objects.
        """
        return await self._store.get_events(did, limit)

    async def reset(self, did: str) -> None:
        """Reset reputation to base score (admin function)."""
        await self._store.set_score(did, self._config["base_score"])
        logger.info(f"Reset reputation for {did}")
