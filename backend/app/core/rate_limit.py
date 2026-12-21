"""Thread-safe sliding-window rate limiter for authentication endpoints."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass


@dataclass
class RateLimitResult:
    allowed: bool
    retry_after: int


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter.

    Suitable for single-process deployments and tests; multi-instance cloud
    deployments should swap this behind the same interface with Redis.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str, *, limit: int, window_seconds: int) -> RateLimitResult:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                oldest = bucket[0]
                retry_after = max(1, int(window_seconds - (now - oldest)) + 1)
                return RateLimitResult(allowed=False, retry_after=retry_after)
            bucket.append(now)
            return RateLimitResult(allowed=True, retry_after=0)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


_auth_rate_limiter = SlidingWindowRateLimiter()


def get_rate_limiter() -> SlidingWindowRateLimiter:
    return _auth_rate_limiter
