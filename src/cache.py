"""
In-memory TTL response cache.

Each entry stores the raw response bytes/string, status code, and headers.
Expired entries are evicted lazily (on access) and on explicit purge.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Callable, Dict, Optional


@dataclass
class CacheEntry:
    key: str
    body: Any
    status: int
    headers: Dict[str, str]
    expires_at: float

    def is_expired(self, now: float) -> bool:
        return now >= self.expires_at


class ResponseCache:
    """
    Simple TTL-based in-memory cache.

    Args:
        default_ttl: Default entry lifetime in seconds.
        clock:       Injectable time source.
    """

    def __init__(
        self,
        default_ttl: float = 60.0,
        clock: Callable[[], float] = time.time,
    ):
        self.default_ttl = default_ttl
        self._clock = clock
        self._store: Dict[str, CacheEntry] = {}
        self._lock = Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get(self, key: str) -> Optional[CacheEntry]:
        """Return cached entry if present and not expired; else None."""
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            if entry.is_expired(self._clock()):
                del self._store[key]
                return None
            return entry

    def set(
        self,
        key: str,
        body: Any,
        status: int = 200,
        headers: Optional[Dict[str, str]] = None,
        ttl: Optional[float] = None,
    ) -> CacheEntry:
        """Store a response. Returns the created CacheEntry."""
        effective_ttl = ttl if ttl is not None else self.default_ttl
        expires_at = self._clock() + effective_ttl
        entry = CacheEntry(
            key=key,
            body=body,
            status=status,
            headers=headers or {},
            expires_at=expires_at,
        )
        with self._lock:
            self._store[key] = entry
        return entry

    def invalidate(self, key: str) -> bool:
        """Remove a specific entry. Returns True if it existed."""
        with self._lock:
            return self._store.pop(key, None) is not None

    def invalidate_prefix(self, prefix: str) -> int:
        """Remove all entries whose key starts with *prefix*. Returns count."""
        with self._lock:
            keys = [k for k in self._store if k.startswith(prefix)]
            for k in keys:
                del self._store[k]
            return len(keys)

    def purge_expired(self) -> int:
        """Evict all expired entries. Returns count removed."""
        now = self._clock()
        with self._lock:
            expired = [k for k, e in self._store.items() if e.is_expired(now)]
            for k in expired:
                del self._store[k]
            return len(expired)

    def clear(self) -> None:
        """Empty the entire cache."""
        with self._lock:
            self._store.clear()

    def size(self) -> int:
        """Return number of (possibly expired) entries."""
        with self._lock:
            return len(self._store)

    def stats(self) -> Dict[str, int]:
        now = self._clock()
        with self._lock:
            total = len(self._store)
            expired = sum(1 for e in self._store.values() if e.is_expired(now))
            return {"total": total, "live": total - expired, "expired": expired}
