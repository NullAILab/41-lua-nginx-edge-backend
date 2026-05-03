"""
Structured JSON request logger.

Each log entry is a JSON line written to a list (in-memory) and optionally
to a file. The in-memory buffer makes it easy to assert on in tests.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, IO, List, Optional


@dataclass
class RequestLog:
    method: str
    path: str
    status: int
    ip: str
    latency_ms: float
    user_agent: str = ""
    user_id: Optional[str] = None
    waf_blocked: bool = False
    rate_limited: bool = False
    cache_hit: bool = False
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "ip": self.ip,
            "latency_ms": round(self.latency_ms, 3),
            "user_agent": self.user_agent,
            "user_id": self.user_id,
            "waf_blocked": self.waf_blocked,
            "rate_limited": self.rate_limited,
            "cache_hit": self.cache_hit,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


class RequestLogger:
    """
    Appends RequestLog entries to an in-memory buffer and optional file sink.

    Args:
        sink: Optional file-like object for writing JSON lines.
        clock: Injectable time source.
    """

    def __init__(
        self,
        sink: Optional[IO] = None,
        clock: Callable[[], float] = time.time,
    ):
        self._sink = sink
        self._clock = clock
        self._buffer: List[RequestLog] = []

    def log(
        self,
        method: str,
        path: str,
        status: int,
        ip: str,
        latency_ms: float,
        user_agent: str = "",
        user_id: Optional[str] = None,
        waf_blocked: bool = False,
        rate_limited: bool = False,
        cache_hit: bool = False,
    ) -> RequestLog:
        entry = RequestLog(
            method=method,
            path=path,
            status=status,
            ip=ip,
            latency_ms=latency_ms,
            user_agent=user_agent,
            user_id=user_id,
            waf_blocked=waf_blocked,
            rate_limited=rate_limited,
            cache_hit=cache_hit,
            timestamp=self._clock(),
        )
        self._buffer.append(entry)
        if self._sink:
            self._sink.write(entry.to_json() + "\n")
            self._sink.flush()
        return entry

    def entries(self) -> List[RequestLog]:
        return list(self._buffer)

    def clear(self) -> None:
        self._buffer.clear()

    def filter(self, **kwargs) -> List[RequestLog]:
        """Return entries matching all given field values."""
        result = []
        for entry in self._buffer:
            if all(getattr(entry, k, None) == v for k, v in kwargs.items()):
                result.append(entry)
        return result
