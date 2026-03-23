"""Tests for OAuthTokenProvider."""

import asyncio
import logging
import time

import httpx
import pytest

from authclient.errors import AuthClientError, ScopeValidationError, TokenProviderClosedError
from authclient.token_provider import OAuthTokenProvider, OAuthTokenProviderConfig


def _make_config(**overrides):
    defaults = {
        "client_id": "svc",
        "client_secret": "secret",
        "token_url": "https://auth.example.com/token",
    }
    defaults.update(overrides)
    return OAuthTokenProviderConfig(**defaults)


def _token_response(
    access_token: str = "tok-123",
    token_type: str = "Bearer",
    expires_in: int = 3600,
    scope: str = "",
):
    body = {
        "access_token": access_token,
        "token_type": token_type,
        "expires_in": expires_in,
    }
    if scope:
        body["scope"] = scope
    return body


class TestConfigValidation:
    def test_missing_client_id(self):
        with pytest.raises(ValueError, match="client_id"):
            OAuthTokenProvider(_make_config(client_id=""))

    def test_missing_client_secret(self):
        with pytest.raises(ValueError, match="client_id"):
            OAuthTokenProvider(_make_config(client_secret=""))

    def test_missing_token_url(self):
        with pytest.raises(ValueError, match="token_url"):
            OAuthTokenProvider(_make_config(token_url=""))


class TestToken:
    async def test_first_call_fetches(self, httpx_mock):
        httpx_mock.add_response(json=_token_response())
        provider = OAuthTokenProvider(_make_config())
        token = await provider.token()
        assert token == "tok-123"
        assert len(httpx_mock.get_requests()) == 1
        await provider.close()

    async def test_cached_no_refetch(self, httpx_mock):
        httpx_mock.add_response(json=_token_response())
        provider = OAuthTokenProvider(_make_config())
        t1 = await provider.token()
        t2 = await provider.token()
        assert t1 == t2
        assert len(httpx_mock.get_requests()) == 1
        await provider.close()

    async def test_expired_refetches(self, httpx_mock):
        httpx_mock.add_response(json=_token_response(access_token="tok-1"))
        httpx_mock.add_response(json=_token_response(access_token="tok-2"))
        provider = OAuthTokenProvider(_make_config())
        t1 = await provider.token()
        assert t1 == "tok-1"

        # Force expiry
        provider._expires_at = 0
        provider._refresh_at = 0
        t2 = await provider.token()
        assert t2 == "tok-2"
        await provider.close()

    async def test_closed_raises(self, httpx_mock):
        httpx_mock.add_response(json=_token_response())
        provider = OAuthTokenProvider(_make_config())
        await provider.token()
        await provider.close()
        with pytest.raises(TokenProviderClosedError):
            await provider.token()

    async def test_concurrent_calls_single_fetch(self, httpx_mock):
        httpx_mock.add_response(json=_token_response())
        provider = OAuthTokenProvider(_make_config())
        results = await asyncio.gather(
            provider.token(), provider.token(), provider.token()
        )
        assert all(r == "tok-123" for r in results)
        # Should have fetched only once (double-checked locking)
        assert len(httpx_mock.get_requests()) == 1
        await provider.close()


class TestFetchErrors:
    async def test_network_error(self, httpx_mock):
        httpx_mock.add_exception(httpx.ConnectError("refused"))
        provider = OAuthTokenProvider(_make_config())
        with pytest.raises(AuthClientError, match="token request failed"):
            await provider.token()
        await provider.close()

    async def test_non_200(self, httpx_mock):
        httpx_mock.add_response(status_code=401, text="unauthorized")
        provider = OAuthTokenProvider(_make_config())
        with pytest.raises(AuthClientError, match="HTTP 401"):
            await provider.token()
        await provider.close()

    async def test_invalid_json(self, httpx_mock):
        httpx_mock.add_response(status_code=200, text="not-json")
        provider = OAuthTokenProvider(_make_config())
        with pytest.raises(AuthClientError, match="parse"):
            await provider.token()
        await provider.close()

    async def test_missing_access_token(self, httpx_mock):
        httpx_mock.add_response(json={"token_type": "Bearer", "expires_in": 3600})
        provider = OAuthTokenProvider(_make_config())
        with pytest.raises(AuthClientError, match="access_token"):
            await provider.token()
        await provider.close()

    async def test_wrong_token_type(self, httpx_mock):
        httpx_mock.add_response(json=_token_response(token_type="MAC"))
        provider = OAuthTokenProvider(_make_config())
        with pytest.raises(AuthClientError, match="token_type"):
            await provider.token()
        await provider.close()

    async def test_expires_in_zero(self, httpx_mock):
        httpx_mock.add_response(json=_token_response(expires_in=0))
        provider = OAuthTokenProvider(_make_config())
        with pytest.raises(AuthClientError, match="expires_in"):
            await provider.token()
        await provider.close()

    async def test_expires_in_too_large(self, httpx_mock):
        httpx_mock.add_response(json=_token_response(expires_in=999_999_999))
        provider = OAuthTokenProvider(_make_config())
        with pytest.raises(AuthClientError, match="expires_in"):
            await provider.token()
        await provider.close()


class TestScopeHandling:
    async def test_scope_in_request(self, httpx_mock):
        httpx_mock.add_response(json=_token_response(scope="data:read data:write"))
        provider = OAuthTokenProvider(_make_config(scopes="data:read data:write"))
        await provider.token()
        req = httpx_mock.get_requests()[0]
        assert b"scope=" in req.content
        await provider.close()

    async def test_scope_mismatch_warning(self, httpx_mock, caplog):
        httpx_mock.add_response(json=_token_response(scope="data:read"))
        provider = OAuthTokenProvider(_make_config(scopes="data:read data:write"))
        with caplog.at_level(logging.WARNING):
            await provider.token()
        assert "scope mismatch" in caplog.text
        await provider.close()

    async def test_no_scope_no_param(self, httpx_mock):
        httpx_mock.add_response(json=_token_response())
        provider = OAuthTokenProvider(_make_config(scopes=""))
        await provider.token()
        req = httpx_mock.get_requests()[0]
        assert b"scope=" not in req.content
        await provider.close()

    def test_invalid_scope_rejected_at_init(self):
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            OAuthTokenProvider(_make_config(scopes="invalid"))

    def test_uppercase_scope_rejected_at_init(self):
        with pytest.raises(ScopeValidationError, match="lowercase"):
            OAuthTokenProvider(_make_config(scopes="Expenses:Approve"))

    def test_valid_oidc_scope_accepted(self):
        provider = OAuthTokenProvider(_make_config(scopes="openid profile"))
        assert provider._config.scopes == "openid profile"

    def test_mixed_valid_scopes_accepted(self):
        provider = OAuthTokenProvider(_make_config(scopes="openid expenses:approve"))
        assert provider._config.scopes == "openid expenses:approve"


class TestCacheIntegration:
    async def test_token_stored_in_cache(self, httpx_mock):
        from authclient.cache_memory import InMemoryCache
        cache = InMemoryCache()
        httpx_mock.add_response(json=_token_response())
        provider = OAuthTokenProvider(_make_config(cache=cache))
        await provider.token()
        result = await cache.get(provider._cache_key)
        assert result.hit is True
        assert result.value == "tok-123"
        await provider.close()

    async def test_token_read_from_cache_on_cold_start(self, httpx_mock):
        from authclient.cache_memory import InMemoryCache
        cache = InMemoryCache()
        provider = OAuthTokenProvider(_make_config(cache=cache))
        await cache.set(provider._cache_key, "cached-tok", 300)
        # No HTTP mock needed — should get token from cache
        tok = await provider.token()
        assert tok == "cached-tok"
        assert len(httpx_mock.get_requests()) == 0
        await provider.close()

    async def test_different_configs_produce_different_cache_keys(self):
        """Tokens from different clients/scopes must not collide."""
        p1 = OAuthTokenProvider(_make_config(scopes="data:read"))
        p2 = OAuthTokenProvider(_make_config(scopes="data:write"))
        p3 = OAuthTokenProvider(_make_config(token_url="https://other.example.com/token"))
        p4 = OAuthTokenProvider(_make_config(client_id="other-svc"))
        assert len({p1._cache_key, p2._cache_key, p3._cache_key, p4._cache_key}) == 4
        await p1.close()
        await p2.close()
        await p3.close()
        await p4.close()

    async def test_no_cache_no_error(self, httpx_mock):
        httpx_mock.add_response(json=_token_response())
        provider = OAuthTokenProvider(_make_config(cache=None))
        tok = await provider.token()
        assert tok == "tok-123"
        await provider.close()


class TestClose:
    async def test_clears_state(self, httpx_mock):
        httpx_mock.add_response(json=_token_response())
        provider = OAuthTokenProvider(_make_config())
        await provider.token()
        await provider.close()
        assert provider._access_token == ""
        assert provider._closed is True