"""Tests for InMemoryCache."""

import asyncio
from unittest.mock import patch

import pytest

from authclient.cache_memory import InMemoryCache


@pytest.fixture
def cache():
    return InMemoryCache(max_size=3)


class TestInMemoryCache:
    async def test_get_miss(self, cache):
        result = await cache.get("nonexistent")
        assert result.hit is False
        assert result.value == ""

    async def test_set_and_get(self, cache):
        await cache.set("key1", "value1", ttl_seconds=60)
        result = await cache.get("key1")
        assert result.hit is True
        assert result.value == "value1"

    async def test_delete_existing(self, cache):
        await cache.set("key1", "v1", ttl_seconds=60)
        count = await cache.delete("key1")
        assert count == 1
        result = await cache.get("key1")
        assert result.hit is False

    async def test_delete_nonexistent(self, cache):
        count = await cache.delete("nope")
        assert count == 0

    async def test_delete_multiple(self, cache):
        await cache.set("a", "1", ttl_seconds=60)
        await cache.set("b", "2", ttl_seconds=60)
        count = await cache.delete("a", "b", "c")
        assert count == 2

    async def test_ttl_expiration(self, cache):
        await cache.set("expiring", "val", ttl_seconds=60)

        # Simulate time passing beyond TTL
        for entry in cache._store.values():
            entry.expires_at = 0  # already expired

        result = await cache.get("expiring")
        assert result.hit is False

    async def test_max_size_eviction(self, cache):
        # cache max_size=3
        await cache.set("a", "1", ttl_seconds=10)
        await cache.set("b", "2", ttl_seconds=20)
        await cache.set("c", "3", ttl_seconds=30)
        # 4th item should evict the one with earliest expiry ("a")
        await cache.set("d", "4", ttl_seconds=40)

        result_a = await cache.get("a")
        result_d = await cache.get("d")
        assert result_a.hit is False
        assert result_d.hit is True

    async def test_overwrite_existing(self, cache):
        await cache.set("k", "v1", ttl_seconds=60)
        await cache.set("k", "v2", ttl_seconds=60)
        result = await cache.get("k")
        assert result.value == "v2"
        # Should not have grown in size
        assert len(cache._store) == 1

    async def test_expired_entries_cleaned_on_set(self, cache):
        await cache.set("old1", "v", ttl_seconds=60)
        await cache.set("old2", "v", ttl_seconds=60)

        # Expire both
        for entry in cache._store.values():
            entry.expires_at = 0

        # New set should clean expired entries
        await cache.set("new", "v", ttl_seconds=60)
        assert len(cache._store) == 1
        assert "new" in cache._store