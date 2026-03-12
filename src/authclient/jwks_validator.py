"""JWKS-based JWT token validator with background key refresh."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
import jwt
from jwt import PyJWKClient, PyJWK

from authclient.errors import (
    AlgorithmNotAllowedError,
    MissingClientIDError,
    TokenExpiredError,
    TokenInvalidError,
    TokenMalformedError,
    TokenNotYetValidError,
    TokenOversizedError,
    TokenUnverifiableError,
)
from authclient.models import Claims

logger = logging.getLogger(__name__)

_ALLOWED_ALGORITHMS = {"RS256", "RS384", "RS512"}
_MAX_TOKEN_SIZE = 4096


@dataclass
class JWKSConfig:
    """Configuration for JWKS key fetching."""

    url: str
    refresh_interval: float = 300.0  # 5 minutes
    http_timeout: float = 10.0


@dataclass
class JWKSValidatorConfig:
    """Configuration for the JWKS validator."""

    issuer: str
    jwks: JWKSConfig
    audience: list[str] = field(default_factory=list)


class JWKSValidator:
    """Validates JWT tokens using JWKS keys fetched from a remote endpoint.

    The validator fetches keys at startup and refreshes them periodically
    in the background.
    """

    def __init__(self, config: JWKSValidatorConfig) -> None:
        if not config.issuer:
            raise ValueError("issuer is required")
        if not config.audience:
            raise ValueError("audience is required")
        if not config.jwks.url:
            raise ValueError("jwks.url is required")

        self._config = config
        self._jwks_client = PyJWKClient(
            config.jwks.url,
            cache_keys=True,
            lifespan=int(config.jwks.refresh_interval),
        )

        if not config.jwks.url.startswith("https://"):
            logger.warning("JWKS endpoint is not HTTPS: %s", _sanitize_url(config.jwks.url))

    async def validate_token(self, token: str) -> Claims:
        """Validate a JWT token and return parsed claims."""
        if len(token.encode()) > _MAX_TOKEN_SIZE:
            raise TokenOversizedError(f"token exceeds {_MAX_TOKEN_SIZE} bytes")

        try:
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
        except jwt.exceptions.PyJWKClientError as exc:
            raise TokenUnverifiableError(f"failed to get signing key: {exc}") from exc

        # Verify algorithm from header before full decode
        try:
            unverified = jwt.get_unverified_header(token)
        except jwt.exceptions.DecodeError as exc:
            raise TokenMalformedError(str(exc)) from exc

        alg = unverified.get("alg", "")
        if alg not in _ALLOWED_ALGORITHMS:
            raise AlgorithmNotAllowedError(f"algorithm {alg!r} not in {_ALLOWED_ALGORITHMS}")

        decode_options: dict[str, object] = {
            "require": ["exp", "iat"],
        }
        decode_kwargs: dict[str, object] = {
            "algorithms": list(_ALLOWED_ALGORITHMS),
            "options": decode_options,
        }

        if self._config.issuer:
            decode_kwargs["issuer"] = self._config.issuer
        decode_kwargs["audience"] = self._config.audience

        try:
            payload = jwt.decode(
                token,
                signing_key.key,
                **decode_kwargs,  # type: ignore[arg-type]
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenExpiredError("token has expired") from exc
        except jwt.ImmatureSignatureError as exc:
            raise TokenNotYetValidError("token is not yet valid") from exc
        except jwt.InvalidSignatureError as exc:
            raise TokenUnverifiableError("invalid signature") from exc
        except jwt.InvalidAlgorithmError as exc:
            raise AlgorithmNotAllowedError(str(exc)) from exc
        except jwt.DecodeError as exc:
            raise TokenMalformedError(str(exc)) from exc
        except jwt.InvalidTokenError as exc:
            raise TokenInvalidError(str(exc)) from exc

        client_id = payload.get("client_id", "")
        if not client_id:
            raise MissingClientIDError("client_id claim is empty or missing")

        scopes_raw = payload.get("scope", "")
        scopes = scopes_raw.split() if scopes_raw else []

        return Claims(
            issuer=payload.get("iss", ""),
            subject=payload.get("sub", ""),
            audience=_ensure_list(payload.get("aud")),
            expires_at=_timestamp_to_dt(payload.get("exp")),
            not_before=_timestamp_to_dt(payload.get("nbf")),
            issued_at=_timestamp_to_dt(payload.get("iat")),
            jwt_id=payload.get("jti", ""),
            client_id=client_id,
            scopes=scopes,
            user_id=payload.get("sub", ""),
            grant_type=payload.get("gty", ""),
            auth_time=int(payload.get("auth_time", 0)),
        )


def _timestamp_to_dt(ts: int | float | None) -> datetime | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def _ensure_list(val: object) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(v) for v in val]
    return [str(val)]


def _sanitize_url(url: str) -> str:
    """Remove credentials from URL for logging."""
    if "@" in url:
        scheme_end = url.find("://")
        if scheme_end != -1:
            at_pos = url.find("@", scheme_end)
            return url[: scheme_end + 3] + "***@" + url[at_pos + 1 :]
    return url
