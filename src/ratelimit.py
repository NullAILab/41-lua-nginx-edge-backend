"""
Sliding-window rate limiter — in-memory, per-key (IP or user ID).

Algorithm: each request timestamp is appended to a deque; on check, timestamps
older than window_seconds are pruned; if len >= limit the request is denied.

Injectable clock enables deterministic testing.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict


@dataclass
class RateLimitResult:
    allowed: bool
    remaining: int       # requests left in current window
    limit: int           # total limit
    reset_at: float      # Unix timestamp when window resets (approx)
    retry_after: float   # seconds to wait if denied


class RateLimiter:
    """
    Thread-safe sliding-window rate limiter.

    Args:
        limit:          Max requests per window.
        window_seconds: Window duration in seconds.
        clock:          Injectable time source (defaults to time.time).
    """

    def __init__(
        self,
        limit: int = 100,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.time,
    ):
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        self._buckets: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _prune(self, dq: Deque[float], now: float) -> None:
        cutoff = now - self.window
        while dq and dq[0] <= cutoff:
            dq.popleft()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def check(self, key: str) -> RateLimitResult:
        """
        Record a request for *key* and return whether it's allowed.

        The request timestamp is recorded regardless of allow/deny so
        that burst attempts don't reset the window.
        """
        now = self._clock()
        with self._lock:
            if key not in self._buckets:
                self._buckets[key] = deque()
            dq = self._buckets[key]
            self._prune(dq, now)

            count = len(dq)
            if count >= self.limit:
                # Denied — compute retry_after from oldest timestamp
                oldest = dq[0]
                retry_after = (oldest + self.window) - now
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    limit=self.limit,
                    reset_at=oldest + self.window,
                    retry_after=max(0.0, retry_after),
                )

            dq.append(now)
            remaining = self.limit - len(dq)
            reset_at = dq[0] + self.window if dq else now + self.window
            return RateLimitResult(
                allowed=True,
                remaining=remaining,
                limit=self.limit,
                reset_at=reset_at,
                retry_after=0.0,
            )

    def reset(self, key: str) -> None:
        """Clear the bucket for *key* (useful in tests)."""
        with self._lock:
            self._buckets.pop(key, None)

    def reset_all(self) -> None:
        """Clear all buckets."""
        with self._lock:
            self._buckets.clear()

    def get_count(self, key: str) -> int:
        """Return current request count in window for *key* (non-recording)."""
        now = self._clock()
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                return 0
            self._prune(dq, now)
            return len(dq)
