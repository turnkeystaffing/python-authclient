"""OAuth client_credentials token provider with proactive refresh."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from dataclasses import dataclass
from urllib.parse import quote

import httpx

from authclient.errors import AuthClientError, TokenProviderClosedError
from authclient.interfaces import Cache
from authclient.scope import validate_scope_names

logger = logging.getLogger(__name__)

_MAX_EXPIRES_IN = 31_536_000  # 1 year in seconds


_CACHE_KEY_PREFIX = "token_provider:"


@dataclass
class OAuthTokenProviderConfig:
    """Configuration for the OAuth client_credentials token provider."""

    client_id: str
    client_secret: str
    token_url: str
    scopes: str = ""
    http_timeout: float = 10.0
    cache: Cache | None = None


class OAuthTokenProvider:
    """Acquires and caches OAuth tokens using the client_credentials grant.

    Features:
    - In-memory caching with proactive refresh at 80% lifetime
    - Double-checked locking to prevent thundering herd
    - Async background refresh
    """

    def __init__(self, config: OAuthTokenProviderConfig) -> None:
        if not config.client_id or not config.client_secret:
            raise ValueError("client_id and client_secret are required")
        if not config.token_url:
            raise ValueError("token_url is required")

        validate_scope_names(config.scopes)

        self._config = config
        self._client = httpx.AsyncClient(
            timeout=config.http_timeout,
            follow_redirects=False,
        )
        self._cache = config.cache
        key_input = f"{config.client_id}:{config.token_url}:{config.scopes}"
        key_hash = hashlib.sha256(key_input.encode()).hexdigest()[:16]
        self._cache_key = f"{_CACHE_KEY_PREFIX}{config.client_id}:{key_hash}"

        self._lock = asyncio.Lock()
        self._access_token: str = ""
        self._expires_at: float = 0.0
        self._refresh_at: float = 0.0
        self._refreshing = False
        self._closed = False

    async def token(self) -> str:
        """Return a valid access token, refreshing if needed."""
        if self._closed:
            raise TokenProviderClosedError("token provider is closed")

        now = time.monotonic()

        # Fast path: in-memory token is valid
        if self._access_token and now < self._expires_at:
            # Proactive refresh at 80% lifetime
            if now >= self._refresh_at and not self._refreshing:
                self._refreshing = True
                self._refresh_task = asyncio.create_task(self._background_refresh())
            return self._access_token

        # Try external cache before fetching
        if self._cache is not None and not self._access_token:
            result = await self._cache.get(self._cache_key)
            if result.hit:
                self._access_token = result.value
                # We don't know exact expiry from cache, set a short window
                # and let proactive refresh handle it
                self._expires_at = now + 60
                self._refresh_at = now  # trigger refresh immediately
                return self._access_token

        # Slow path: need synchronous fetch
        async with self._lock:
            # Double-check after acquiring lock
            if self._access_token and time.monotonic() < self._expires_at:
                return self._access_token
            await self._fetch_token()
            return self._access_token

    async def _background_refresh(self) -> None:
        try:
            async with self._lock:
                await self._fetch_token()
        except Exception:
            logger.exception("background token refresh failed")
        finally:
            self._refreshing = False

    async def _fetch_token(self) -> None:
        body = "grant_type=client_credentials"
        if self._config.scopes:
            body += f"&scope={quote(self._config.scopes, safe='')}"

        auth = (
            quote(self._config.client_id, safe=""),
            quote(self._config.client_secret, safe=""),
        )

        try:
            resp = await self._client.post(
                self._config.token_url,
                content=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                auth=auth,
            )
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            raise AuthClientError(f"token request failed: {exc}") from exc

        if resp.status_code != 200:
            raise AuthClientError(
                f"token endpoint returned HTTP {resp.status_code}: {resp.text[:500]}"
            )

        try:
            data = resp.json()
        except Exception as exc:
            raise AuthClientError(f"failed to parse token response: {exc}") from exc

        access_token = data.get("access_token", "")
        if not access_token:
            raise AuthClientError("token response missing access_token")

        token_type = str(data.get("token_type", ""))
        if token_type.lower() != "bearer":
            raise AuthClientError(f"unexpected token_type: {token_type!r}")

        expires_in = int(data.get("expires_in", 0))
        if expires_in <= 0 or expires_in > _MAX_EXPIRES_IN:
            raise AuthClientError(f"invalid expires_in: {expires_in}")

        # Check scope mismatch
        granted_scope = data.get("scope", "")
        if self._config.scopes and granted_scope:
            requested = set(self._config.scopes.split())
            granted = set(granted_scope.split())
            if requested != granted:
                logger.warning(
                    "scope mismatch: requested=%s granted=%s", requested, granted
                )

        now = time.monotonic()
        self._access_token = access_token
        self._expires_at = now + expires_in
        self._refresh_at = now + (expires_in * 4 // 5)  # 80% threshold

        # Store in external cache
        if self._cache is not None:
            await self._cache.set(self._cache_key, access_token, expires_in)

    async def close(self) -> None:
        """Close the token provider and release resources."""
        self._closed = True
        self._access_token = ""
        self._expires_at = 0.0
        self._refresh_at = 0.0
        await self._client.aclose()
