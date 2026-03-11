"""FastAPI dependencies and middleware for OAuth token validation."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from authclient.context import set_claims
from authclient.errors import AuthClientError, TokenExpiredError, TokenInvalidError
from authclient.interfaces import TokenValidator
from authclient.models import Claims
from authclient.scope import has_any_scope, has_scope

logger = logging.getLogger(__name__)

try:
    from fastapi import Depends, HTTPException, Request
    from fastapi.responses import JSONResponse
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
    from starlette.middleware.base import BaseHTTPMiddleware
except ImportError as exc:
    raise ImportError(
        "FastAPI is required for middleware. Install with: pip install authclient[fastapi]"
    ) from exc


_bearer_scheme = HTTPBearer(auto_error=False)


def _error_response(status: int, error: str, description: str) -> HTTPException:
    """Create an RFC 6750 compliant error response."""
    return HTTPException(
        status_code=status,
        detail={"error": error, "error_description": description},
        headers={
            "WWW-Authenticate": f'Bearer error="{error}", error_description="{description}"'
        },
    )


class BearerAuth:
    """FastAPI dependency that validates Bearer tokens and injects Claims.

    Usage:
        auth = BearerAuth(validator)

        @app.get("/protected")
        async def protected(claims: Claims = Depends(auth)):
            ...
    """

    def __init__(
        self,
        validator: TokenValidator,
        *,
        error_handler: Callable[[Request, Exception], HTTPException] | None = None,
    ) -> None:
        self._validator = validator
        self._error_handler = error_handler

    async def __call__(
        self,
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    ) -> Claims:
        if credentials is None:
            raise _error_response(401, "invalid_token", "missing bearer token")

        token = credentials.credentials
        try:
            claims = await self._validator.validate_token(token)
        except AuthClientError as exc:
            if self._error_handler:
                raise self._error_handler(request, exc)
            if isinstance(exc, TokenExpiredError):
                raise _error_response(401, "invalid_token", "token has expired")
            raise _error_response(401, "invalid_token", "token validation failed")

        set_claims(claims)
        return claims


class RequireScope:
    """FastAPI dependency that checks for a required scope.

    Usage:
        auth = BearerAuth(validator)

        @app.get("/admin")
        async def admin(claims: Claims = Depends(auth), _=Depends(RequireScope("admin"))):
            ...
    """

    def __init__(self, scope: str) -> None:
        self._scope = scope

    async def __call__(self, request: Request) -> None:
        from authclient.context import get_claims

        claims = get_claims()
        if claims is None:
            raise _error_response(401, "invalid_token", "no authentication claims")
        if not has_scope(claims, self._scope):
            raise _error_response(
                403, "insufficient_scope", f"required scope: {self._scope}"
            )


class RequireAnyScope:
    """FastAPI dependency that checks for any of the required scopes.

    Usage:
        @app.get("/items")
        async def items(
            claims: Claims = Depends(auth),
            _=Depends(RequireAnyScope(["read", "admin"])),
        ):
            ...
    """

    def __init__(self, scopes: Sequence[str]) -> None:
        self._scopes = list(scopes)

    async def __call__(self, request: Request) -> None:
        from authclient.context import get_claims

        claims = get_claims()
        if claims is None:
            raise _error_response(401, "invalid_token", "no authentication claims")
        if not has_any_scope(claims, *self._scopes):
            raise _error_response(
                403,
                "insufficient_scope",
                f"required one of scopes: {', '.join(self._scopes)}",
            )


class NoopAuth:
    """FastAPI dependency that injects default claims without validation.

    WARNING: For development and testing only.
    """

    def __init__(self, default_claims: Claims | None = None) -> None:
        logger.warning("NoopAuth initialized — NOT FOR PRODUCTION USE")
        self._default_claims = default_claims or Claims(
            client_id="noop",
            scopes=["admin"],
        )

    async def __call__(self, request: Request) -> Claims:
        claims = self._default_claims.deep_copy()
        set_claims(claims)
        return claims


class NoopScope:
    """FastAPI dependency that skips scope checking.

    WARNING: For development and testing only.
    """

    async def __call__(self, request: Request) -> None:
        pass
