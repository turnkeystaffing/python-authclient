"""Tests for Claims, IntrospectionResponse, CacheResult."""

import time
from datetime import datetime, timedelta, timezone

from authclient.models import CacheResult, Claims, IntrospectionResponse


class TestClaims:
    def test_defaults(self):
        c = Claims()
        assert c.client_id == ""
        assert c.scopes == []
        assert c.audience == []
        assert c.expires_at is None
        assert c.grant_type == ""
        assert c.auth_time == 0

    def test_deep_copy_isolation(self):
        original = Claims(scopes=["read", "write"], audience=["api"])
        copy = original.deep_copy()
        copy.scopes.append("admin")
        copy.audience.append("other")
        assert original.scopes == ["read", "write"]
        assert original.audience == ["api"]

    def test_authenticated_within_no_auth_time(self):
        c = Claims(auth_time=0)
        assert c.authenticated_within() is False

    def test_authenticated_within_recent(self):
        c = Claims(auth_time=int(time.time()) - 60)  # 1 min ago
        assert c.authenticated_within() is True

    def test_authenticated_within_stale(self):
        c = Claims(auth_time=int(time.time()) - 1200)  # 20 min ago
        assert c.authenticated_within() is False  # default 15 min

    def test_authenticated_within_custom_max_age(self):
        c = Claims(auth_time=int(time.time()) - 180)  # 3 min ago
        assert c.authenticated_within(timedelta(minutes=5)) is True
        assert c.authenticated_within(timedelta(minutes=2)) is False

    def test_authenticated_within_zero_uses_default(self):
        c = Claims(auth_time=int(time.time()) - 60)
        assert c.authenticated_within(timedelta(0)) is True  # falls back to 15 min

    def test_authenticated_within_none_uses_default(self):
        c = Claims(auth_time=int(time.time()) - 60)
        assert c.authenticated_within(None) is True


class TestIntrospectionResponse:
    def test_scopes_empty(self):
        r = IntrospectionResponse(scope="")
        assert r.scopes() == []

    def test_scopes_single(self):
        r = IntrospectionResponse(scope="read")
        assert r.scopes() == ["read"]

    def test_scopes_multiple(self):
        r = IntrospectionResponse(scope="read write admin")
        assert r.scopes() == ["read", "write", "admin"]


class TestCacheResult:
    def test_defaults(self):
        r = CacheResult()
        assert r.hit is False
        assert r.value == ""

    def test_hit(self):
        r = CacheResult(value="data", hit=True)
        assert r.hit is True
        assert r.value == "data"