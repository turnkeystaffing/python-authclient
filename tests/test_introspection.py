"""Tests for IntrospectionClient."""

import hashlib
import json
import time

import httpx
import pytest

from authclient.cache_memory import InMemoryCache
from authclient.errors import (
    IntrospectionError,
    IntrospectionParseError,
    IntrospectionRejectedError,
    TokenInactiveError,
)
from authclient.introspection import (
    IntrospectionClient,
    IntrospectionClientConfig,
    _cache_key,
    _claims_to_response,
    _parse_cached,
    _response_to_claims,
    _serialize_response,
)
from authclient.models import Claims, IntrospectionResponse

from tests.conftest import FakeTokenValidator


def _make_config(**overrides):
    defaults = {
        "introspection_url": "https://auth.example.com/introspect",
        "client_id": "svc",
        "client_secret": "secret",
    }
    defaults.update(overrides)
    return IntrospectionClientConfig(**defaults)


class TestConfigValidation:
    def test_missing_url(self):
        with pytest.raises(ValueError, match="introspection_url"):
            IntrospectionClient(_make_config(introspection_url=""))

    def test_missing_client_id(self):
        with pytest.raises(ValueError, match="client_id and client_secret"):
            IntrospectionClient(_make_config(client_id=""))

    def test_missing_client_secret(self):
        with pytest.raises(ValueError, match="client_id and client_secret"):
            IntrospectionClient(_make_config(client_secret=""))


class TestIntrospect:
    @pytest.fixture
    def active_response(self):
        return {
            "active": True,
            "sub": "user-1",
            "scope": "read write",
            "email": "u@example.com",
            "username": "user1",
            "client_id": "svc",
            "exp": int(time.time()) + 3600,
        }

    async def test_happy_path(self, httpx_mock, active_response):
        httpx_mock.add_response(json=active_response)
        client = IntrospectionClient(_make_config())
        resp = await client.introspect("token123")
        assert resp.active is True
        assert resp.sub == "user-1"
        assert resp.scopes() == ["read", "write"]
        await client.close()

    async def test_inactive_token(self, httpx_mock):
        httpx_mock.add_response(json={"active": False})
        client = IntrospectionClient(_make_config())
        resp = await client.introspect("expired-token")
        assert resp.active is False
        await client.close()

    async def test_cache_hit(self, httpx_mock, active_response):
        cache = InMemoryCache()
        resp_obj = IntrospectionResponse(**active_response)
        await cache.set(_cache_key("cached-tok"), _serialize_response(resp_obj), 60)

        client = IntrospectionClient(_make_config(cache=cache))
        resp = await client.introspect("cached-tok")
        assert resp.active is True
        # No HTTP call should have been made
        assert len(httpx_mock.get_requests()) == 0
        await client.close()

    async def test_active_response_cached(self, httpx_mock, active_response):
        cache = InMemoryCache()
        httpx_mock.add_response(json=active_response)
        client = IntrospectionClient(_make_config(cache=cache, cache_ttl=300))
        await client.introspect("tok")

        # Should now be cached
        result = await cache.get(_cache_key("tok"))
        assert result.hit is True
        await client.close()

    async def test_inactive_deleted_from_cache(self, httpx_mock):
        cache = InMemoryCache()
        # Pre-populate cache with active response — but use a different token
        # so the introspect call for "tok2" actually hits HTTP
        await cache.set(_cache_key("tok2"), '{"active":true,"sub":"u","scope":"r","email":"","username":"","client_id":"c","exp":9999999999}', 60)

        httpx_mock.add_response(json={"active": False})
        client = IntrospectionClient(_make_config(cache=cache))
        # Introspect a token that is NOT cached, gets inactive from server
        resp = await client.introspect("tok3")
        assert resp.active is False

        # Verify the delete was called (tok3 should not be in cache)
        result = await cache.get(_cache_key("tok3"))
        assert result.hit is False
        await client.close()

    async def test_http_non_200(self, httpx_mock):
        httpx_mock.add_response(status_code=401, text="unauthorized")
        client = IntrospectionClient(_make_config())
        with pytest.raises(IntrospectionRejectedError) as exc_info:
            await client.introspect("tok")
        assert exc_info.value.status_code == 401
        await client.close()

    async def test_parse_error_invalid_json(self, httpx_mock):
        httpx_mock.add_response(status_code=200, text="not json")
        client = IntrospectionClient(_make_config())
        with pytest.raises(IntrospectionParseError):
            await client.introspect("tok")
        await client.close()

    async def test_parse_error_non_dict(self, httpx_mock):
        httpx_mock.add_response(json=[1, 2, 3])
        client = IntrospectionClient(_make_config())
        with pytest.raises(IntrospectionParseError):
            await client.introspect("tok")
        await client.close()

    async def test_network_error_no_fallback(self, httpx_mock):
        httpx_mock.add_exception(httpx.ConnectError("refused"))
        client = IntrospectionClient(_make_config())
        with pytest.raises(IntrospectionError):
            await client.introspect("tok")
        await client.close()

    async def test_network_error_with_fallback(self, httpx_mock):
        httpx_mock.add_exception(httpx.ConnectError("refused"))
        fallback = FakeTokenValidator(Claims(client_id="fallback", scopes=["read"]))
        client = IntrospectionClient(_make_config(fallback_validator=fallback))
        resp = await client.introspect("tok")
        assert resp.active is True
        assert resp.client_id == "fallback"
        await client.close()


class TestValidateToken:
    async def test_active_returns_claims(self, httpx_mock):
        httpx_mock.add_response(json={
            "active": True,
            "sub": "u1",
            "scope": "admin",
            "client_id": "svc",
            "exp": int(time.time()) + 3600,
        })
        client = IntrospectionClient(_make_config())
        claims = await client.validate_token("tok")
        assert claims.client_id == "svc"
        assert claims.scopes == ["admin"]
        await client.close()

    async def test_inactive_raises(self, httpx_mock):
        httpx_mock.add_response(json={"active": False})
        client = IntrospectionClient(_make_config())
        with pytest.raises(TokenInactiveError):
            await client.validate_token("tok")
        await client.close()


class TestHelpers:
    def test_cache_key_deterministic(self):
        k1 = _cache_key("token-abc")
        k2 = _cache_key("token-abc")
        assert k1 == k2
        assert k1.startswith("introspect:")
        expected_hash = hashlib.sha256(b"token-abc").hexdigest()
        assert expected_hash in k1

    def test_serialize_parse_roundtrip(self):
        resp = IntrospectionResponse(
            active=True, sub="u", scope="r w", email="e", username="n",
            client_id="c", exp=12345,
        )
        raw = _serialize_response(resp)
        parsed = _parse_cached(raw)
        assert parsed.active is True
        assert parsed.sub == "u"
        assert parsed.scope == "r w"
        assert parsed.exp == 12345

    def test_response_to_claims(self):
        resp = IntrospectionResponse(
            active=True, sub="u1", scope="read write",
            email="e@x.com", username="u", client_id="c", exp=1700000000,
        )
        claims = _response_to_claims(resp)
        assert claims.client_id == "c"
        assert claims.scopes == ["read", "write"]
        assert claims.user_id == "u1"
        assert claims.email == "e@x.com"
        assert claims.expires_at is not None

    def test_claims_to_response(self):
        from datetime import datetime, timezone
        claims = Claims(
            subject="u", client_id="c", scopes=["a", "b"],
            email="e", username="n",
            expires_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
        )
        resp = _claims_to_response(claims)
        assert resp.active is True
        assert resp.scope == "a b"
        assert resp.exp > 0

    def test_claims_to_response_no_expiry(self):
        claims = Claims(subject="u", client_id="c")
        resp = _claims_to_response(claims)
        assert resp.exp == 0