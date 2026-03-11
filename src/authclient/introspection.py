"""RFC 7662 token introspection client with caching and fallback."""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from authclient.errors import (
    IntrospectionError,
    IntrospectionParseError,
    IntrospectionRejectedError,
    TokenInactiveError,
)
from authclient.interfaces import IntrospectionCache, TokenValidator
from authclient.models import CacheResult, Claims, IntrospectionResponse

logger = logging.getLogger(__name__)

_MAX_RESPONSE_BODY = 1024 * 1024  # 1 MB


@dataclass
class IntrospectionClientConfig:
    """Configuration for RFC 7662 introspection client."""

    introspection_url: str
    client_id: str
    client_secret: str
    cache: IntrospectionCache | None = None
    cache_ttl: float = 300.0  # seconds
    fallback_validator: TokenValidator | None = None
    http_timeout: float = 10.0


class _NoopCache:
    async def get(self, key: str) -> CacheResult:
        return CacheResult()

    async def set(self, key: str, value: str, ttl_seconds: float) -> None:
        pass

    async def delete(self, *keys: str) -> int:
        return 0


class IntrospectionClient:
    """RFC 7662 token introspection with caching and optional JWKS fallback.

    Implements both TokenValidator and Introspector protocols.
    """

    def __init__(self, config: IntrospectionClientConfig) -> None:
        if not config.introspection_url:
            raise ValueError("introspection_url is required")
        if not config.client_id or not config.client_secret:
            raise ValueError("client_id and client_secret are required")

        self._config = config
        self._cache: IntrospectionCache = config.cache or _NoopCache()
        self._client = httpx.AsyncClient(
            timeout=config.http_timeout,
            follow_redirects=False,
        )

    async def validate_token(self, token: str) -> Claims:
        """Validate token via introspection and return claims."""
        response = await self.introspect(token)
        if not response.active:
            raise TokenInactiveError("token is not active")
        return _response_to_claims(response)

    async def introspect(self, token: str) -> IntrospectionResponse:
        """Perform RFC 7662 token introspection."""
        cache_key = _cache_key(token)

        # Check cache
        cached = await self._cache.get(cache_key)
        if cached.hit:
            return _parse_cached(cached.value)

        # Call introspection endpoint
        try:
            response = await self._do_introspect(token)
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            # Network error → try fallback
            if self._config.fallback_validator is not None:
                logger.warning("introspection network error, using fallback: %s", exc)
                claims = await self._config.fallback_validator.validate_token(token)
                return _claims_to_response(claims)
            raise IntrospectionError(f"introspection request failed: {exc}") from exc

        # Cache active responses
        if response.active:
            ttl = self._effective_ttl(response)
            if ttl > 0:
                await self._cache.set(cache_key, _serialize_response(response), ttl)
        else:
            # Delete from cache if previously cached as active
            await self._cache.delete(cache_key)

        return response

    async def _do_introspect(self, token: str) -> IntrospectionResponse:
        resp = await self._client.post(
            self._config.introspection_url,
            data={"token": token},
            auth=(self._config.client_id, self._config.client_secret),
            headers={"Accept": "application/json"},
        )

        if resp.status_code != 200:
            raise IntrospectionRejectedError(resp.status_code, resp.text[:500])

        try:
            data = resp.json()
        except (json.JSONDecodeError, ValueError) as exc:
            raise IntrospectionParseError(f"failed to parse response: {exc}") from exc

        if not isinstance(data, dict):
            raise IntrospectionParseError("response is not a JSON object")

        return IntrospectionResponse(
            active=bool(data.get("active", False)),
            sub=str(data.get("sub", "")),
            scope=str(data.get("scope", "")),
            email=str(data.get("email", "")),
            username=str(data.get("username", "")),
            client_id=str(data.get("client_id", "")),
            exp=int(data.get("exp", 0)),
        )

    def _effective_ttl(self, response: IntrospectionResponse) -> float:
        ttl = self._config.cache_ttl
        if response.exp > 0:
            remaining = response.exp - time.time()
            if remaining <= 0:
                return 0
            ttl = min(ttl, remaining)
        return ttl

    async def close(self) -> None:
        await self._client.aclose()


def _cache_key(token: str) -> str:
    h = hashlib.sha256(token.encode()).hexdigest()
    return f"introspect:{h}"


def _serialize_response(resp: IntrospectionResponse) -> str:
    return json.dumps({
        "active": resp.active,
        "sub": resp.sub,
        "scope": resp.scope,
        "email": resp.email,
        "username": resp.username,
        "client_id": resp.client_id,
        "exp": resp.exp,
    })


def _parse_cached(raw: str) -> IntrospectionResponse:
    data = json.loads(raw)
    return IntrospectionResponse(
        active=data["active"],
        sub=data.get("sub", ""),
        scope=data.get("scope", ""),
        email=data.get("email", ""),
        username=data.get("username", ""),
        client_id=data.get("client_id", ""),
        exp=data.get("exp", 0),
    )


def _response_to_claims(resp: IntrospectionResponse) -> Claims:
    return Claims(
        subject=resp.sub,
        client_id=resp.client_id,
        scopes=resp.scopes(),
        user_id=resp.sub,
        email=resp.email,
        username=resp.username,
        expires_at=(
            datetime.fromtimestamp(resp.exp, tz=timezone.utc) if resp.exp > 0 else None
        ),
    )


def _claims_to_response(claims: Claims) -> IntrospectionResponse:
    exp = int(claims.expires_at.timestamp()) if claims.expires_at else 0
    return IntrospectionResponse(
        active=True,
        sub=claims.subject,
        scope=" ".join(claims.scopes),
        email=claims.email,
        username=claims.username,
        client_id=claims.client_id,
        exp=exp,
    )
