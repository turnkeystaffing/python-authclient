"""Core protocols (interfaces) for the authclient library."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from authclient.models import CacheResult, Claims, IntrospectionResponse


@runtime_checkable
class TokenValidator(Protocol):
    """Validates a bearer token and returns claims."""

    async def validate_token(self, token: str) -> Claims: ...


@runtime_checkable
class TokenProvider(Protocol):
    """Acquires OAuth tokens (e.g. client_credentials)."""

    async def token(self) -> str: ...


@runtime_checkable
class Introspector(Protocol):
    """RFC 7662 token introspection."""

    async def introspect(self, token: str) -> IntrospectionResponse: ...


@runtime_checkable
class Cache(Protocol):
    """General-purpose async cache interface.

    Used by both IntrospectionClient and OAuthTokenProvider.
    """

    async def get(self, key: str) -> CacheResult: ...

    async def set(self, key: str, value: str, ttl_seconds: float) -> None: ...

    async def delete(self, *keys: str) -> int: ...


# Backwards-compatible alias
IntrospectionCache = Cache
