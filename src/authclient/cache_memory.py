"""In-memory TTL-based introspection cache."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

from authclient.models import CacheResult


@dataclass
class _Entry:
    value: str
    expires_at: float


class InMemoryCache:
    """Thread-safe in-memory cache with TTL and max-size eviction.

    Suitable for single-instance services.
    """

    def __init__(self, max_size: int = 1000) -> None:
        self._max_size = max_size
        self._store: dict[str, _Entry] = {}
        self._lock = asyncio.Lock()

    async def get(self, key: str) -> CacheResult:
        async with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return CacheResult()
            if entry.expires_at <= time.monotonic():
                del self._store[key]
                return CacheResult()
            return CacheResult(value=entry.value, hit=True)

    async def set(self, key: str, value: str, ttl_seconds: float) -> None:
        async with self._lock:
            self._evict_expired()
            if len(self._store) >= self._max_size and key not in self._store:
                self._evict_oldest()
            self._store[key] = _Entry(
                value=value,
                expires_at=time.monotonic() + ttl_seconds,
            )

    async def delete(self, *keys: str) -> int:
        async with self._lock:
            count = 0
            for k in keys:
                if k in self._store:
                    del self._store[k]
                    count += 1
            return count

    def _evict_expired(self) -> None:
        now = time.monotonic()
        expired = [k for k, v in self._store.items() if v.expires_at <= now]
        for k in expired:
            del self._store[k]

    def _evict_oldest(self) -> None:
        if not self._store:
            return
        oldest_key = min(self._store, key=lambda k: self._store[k].expires_at)
        del self._store[oldest_key]
