"""Thread-safe Token Bucket rate limiter keyed by client IP.

Implements the classic Token Bucket algorithm in pure Python:
- Each client IP receives a bucket initialized at ``capacity`` tokens so
  short, legitimate bursts are absorbed gracefully.
- Tokens refill continuously at ``refill_rate_per_sec`` up to ``capacity``.
- When a client exhausts its bucket, requests are rejected with an exact
  ``retry_after_sec`` hint so the HTTP layer can emit ``429 Too Many Requests``
  with standard ``Retry-After`` and ``X-RateLimit-Remaining`` headers.
"""

from __future__ import annotations

from dataclasses import dataclass
import threading
import time
from typing import Any, Callable, NamedTuple


class RateLimitDecision(NamedTuple):
    """Decision returned by ``TokenBucketLimiter.consume``.

    Subclasses ``tuple`` so callers can either unpack
    ``allowed, remaining, retry_after = limiter.consume(ip)``
    or access named fields directly.
    """

    allowed: bool
    remaining: int
    retry_after_sec: float


@dataclass
class _BucketState:
    """Mutable per-client token bucket state protected by the limiter lock."""

    tokens: float
    last_refill: float


class TokenBucketLimiter:
    """Per-IP Token Bucket rate limiter with injectable clock for testing.

    Args:
        capacity: Maximum burst size (tokens) allowed per client IP.
        refill_rate_per_sec: Sustained token refill rate per second.
        clock: Monotonic clock callable returning seconds as ``float``.
            Defaults to ``time.monotonic``; inject a deterministic clock in
            unit tests to verify refill behavior without ``time.sleep``.
    """

    def __init__(
        self,
        capacity: int = 20,
        refill_rate_per_sec: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if capacity < 1:
            raise ValueError("capacity must be at least 1")
        if refill_rate_per_sec <= 0:
            raise ValueError("refill_rate_per_sec must be greater than 0")

        self.capacity: int = capacity
        self.refill_rate_per_sec: float = float(refill_rate_per_sec)
        self._clock: Callable[[], float] = clock
        self._buckets: dict[str, _BucketState] = {}
        self._lock = threading.Lock()

    def consume(self, client_ip: str, cost: float = 1.0) -> RateLimitDecision:
        """Attempt to consume ``cost`` tokens for ``client_ip``.

        Returns:
            ``RateLimitDecision(allowed, remaining, retry_after_sec)`` where
            ``remaining`` is the integer floor of tokens left after this call,
            and ``retry_after_sec`` is ``0.0`` when allowed or the seconds
            required before ``cost`` tokens become available when blocked.
        """
        if cost <= 0:
            raise ValueError("cost must be greater than 0")

        key = client_ip.strip() or "unknown"
        with self._lock:
            now = self._clock()
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _BucketState(tokens=float(self.capacity), last_refill=now)
                self._buckets[key] = bucket
            else:
                elapsed = max(0.0, now - bucket.last_refill)
                refilled = bucket.tokens + (elapsed * self.refill_rate_per_sec)
                bucket.tokens = min(float(self.capacity), refilled)
                bucket.last_refill = now

            if bucket.tokens >= cost:
                bucket.tokens -= cost
                remaining = max(0, int(bucket.tokens))
                return RateLimitDecision(
                    allowed=True,
                    remaining=remaining,
                    retry_after_sec=0.0,
                )

            deficit = cost - bucket.tokens
            retry_after = max(0.001, round(deficit / self.refill_rate_per_sec, 3))
            return RateLimitDecision(
                allowed=False,
                remaining=0,
                retry_after_sec=retry_after,
            )

    def reset(self, client_ip: str | None = None) -> None:
        """Clear token state for a specific IP or all tracked clients."""
        with self._lock:
            if client_ip is None:
                self._buckets.clear()
            else:
                self._buckets.pop(client_ip.strip(), None)

    def snapshot(self) -> dict[str, Any]:
        """Return non-sensitive rate limiter configuration and active client count."""
        with self._lock:
            return {
                "algorithm": "token_bucket",
                "capacity": self.capacity,
                "refill_rate_per_sec": self.refill_rate_per_sec,
                "tracked_clients": len(self._buckets),
            }
