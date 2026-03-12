"""Tests for RedisIntrospectionCache with mock Redis clients."""

import pytest

from authclient.cache_redis import RedisIntrospectionCache


class FakeRawRedis:
    """Simulates redis.asyncio.Redis (raw client)."""

    def __init__(self):
        self._store: dict[str, str] = {}
        self.set_calls: list[tuple] = []
        self.delete_calls: list[tuple] = []

    async def get(self, key: str) -> bytes | None:
        val = self._store.get(key)
        return val.encode() if val else None

    async def set(self, key: str, value: str, *, ex: int | None = None) -> None:
        self._store[key] = value
        self.set_calls.append((key, value, ex))

    async def delete(self, *keys: str) -> int:
        self.delete_calls.append(keys)
        count = 0
        for k in keys:
            if k in self._store:
                del self._store[k]
                count += 1
        return count


class FakePrefixedClient:
    """Simulates PrefixedClient from python-redis."""

    def __init__(self):
        self._store: dict[str, str] = {}
        self.prefix = "test:"
        self._pk = lambda k: self.prefix + k  # noqa: E731
        self.set_calls: list[tuple] = []

    async def get(self, key: str):
        from authclient.models import CacheResult
        val = self._store.get(key)
        if val is None:
            return CacheResult()
        return CacheResult(value=val, hit=True)

    async def set(self, key: str, value: str, ttl_seconds: float = 0) -> None:
        self._store[key] = value
        self.set_calls.append((key, value, ttl_seconds))

    async def delete(self, *keys: str) -> int:
        count = 0
        for k in keys:
            if k in self._store:
                del self._store[k]
                count += 1
        return count


class TestRawRedis:
    async def test_get_miss(self):
        redis = FakeRawRedis()
        cache = RedisIntrospectionCache(redis)
        result = await cache.get("missing")
        assert result.hit is False

    async def test_get_hit_bytes(self):
        redis = FakeRawRedis()
        redis._store["key1"] = "value1"
        cache = RedisIntrospectionCache(redis)
        result = await cache.get("key1")
        assert result.hit is True
        assert result.value == "value1"

    async def test_set_with_ex(self):
        redis = FakeRawRedis()
        cache = RedisIntrospectionCache(redis)
        await cache.set("k", "v", ttl_seconds=120.5)
        assert redis.set_calls[-1] == ("k", "v", 120)  # int(120.5)

    async def test_delete_no_keys(self):
        redis = FakeRawRedis()
        cache = RedisIntrospectionCache(redis)
        count = await cache.delete()
        assert count == 0
        assert len(redis.delete_calls) == 0

    async def test_delete_with_keys(self):
        redis = FakeRawRedis()
        redis._store["a"] = "1"
        cache = RedisIntrospectionCache(redis)
        count = await cache.delete("a", "b")
        assert count == 1


class TestPrefixedClient:
    async def test_get_miss(self):
        client = FakePrefixedClient()
        cache = RedisIntrospectionCache(client)
        result = await cache.get("missing")
        assert result.hit is False

    async def test_get_hit(self):
        client = FakePrefixedClient()
        client._store["key1"] = "value1"
        cache = RedisIntrospectionCache(client)
        result = await cache.get("key1")
        assert result.hit is True
        assert result.value == "value1"

    async def test_set_with_positional_ttl(self):
        client = FakePrefixedClient()
        cache = RedisIntrospectionCache(client)
        await cache.set("k", "v", ttl_seconds=60)
        assert client.set_calls[-1] == ("k", "v", 60)