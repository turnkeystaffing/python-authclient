"""Redis adapter for introspection caching.

Supports both raw redis.asyncio.Redis and prefixed_redis.PrefixedClient.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from authclient.models import CacheResult


@runtime_checkable
class _RedisLike(Protocol):
    """Minimal protocol matching both redis.asyncio.Redis and PrefixedClient."""

    async def get(self, key: str) -> Any: ...
    async def set(self, key: str, value: Any, **kwargs: Any) -> Any: ...
    async def delete(self, *keys: str) -> Any: ...


class RedisIntrospectionCache:
    """Introspection cache backed by async Redis.

    Accepts either:
    - redis.asyncio.Redis (raw)
    - prefixed_redis.PrefixedClient (keys auto-prefixed)

    Install with: pip install authclient[redis]
    """

    def __init__(self, client: Any) -> None:
        self._client = client
        # Detect if this is a PrefixedClient (uses positional ttl) vs raw Redis (uses ex= kwarg)
        self._is_prefixed = hasattr(client, "prefix") and hasattr(client, "_pk")

    async def get(self, key: str) -> CacheResult:
        result = await self._client.get(key)
        if result is None:
            return CacheResult()
        # PrefixedClient returns CacheResult, raw Redis returns str/bytes
        if hasattr(result, "hit"):
            return CacheResult(value=result.value, hit=result.hit)
        value = result.decode() if isinstance(result, bytes) else str(result)
        return CacheResult(value=value, hit=True)

    async def set(self, key: str, value: str, ttl_seconds: float) -> None:
        if self._is_prefixed:
            await self._client.set(key, value, ttl_seconds)
        else:
            await self._client.set(key, value, ex=int(ttl_seconds))

    async def delete(self, *keys: str) -> int:
        if not keys:
            return 0
        result = await self._client.delete(*keys)
        return int(result)
