"""OAuth token validation and acquisition library for FastAPI."""

from authclient.models import Claims, IntrospectionResponse, CacheResult
from authclient.errors import (
    AuthClientError,
    TokenOversizedError,
    TokenMalformedError,
    TokenExpiredError,
    TokenNotYetValidError,
    TokenUnverifiableError,
    TokenInvalidError,
    AlgorithmNotAllowedError,
    MissingClientIDError,
    IntrospectionError,
    IntrospectionRejectedError,
    IntrospectionParseError,
    TokenInactiveError,
    TokenProviderClosedError,
)
from authclient.interfaces import TokenValidator, TokenProvider, Introspector, Cache, IntrospectionCache
from authclient.context import set_claims, get_claims
from authclient.scope import has_scope, has_any_scope
from authclient.jwks_validator import JWKSValidator, JWKSValidatorConfig, JWKSConfig
from authclient.introspection import IntrospectionClient, IntrospectionClientConfig
from authclient.token_provider import OAuthTokenProvider, OAuthTokenProviderConfig
from authclient.cache_memory import InMemoryCache
from authclient.noop import NoopValidator

__all__ = [
    # Models
    "Claims",
    "IntrospectionResponse",
    "CacheResult",
    # Errors
    "AuthClientError",
    "TokenOversizedError",
    "TokenMalformedError",
    "TokenExpiredError",
    "TokenNotYetValidError",
    "TokenUnverifiableError",
    "TokenInvalidError",
    "AlgorithmNotAllowedError",
    "MissingClientIDError",
    "IntrospectionError",
    "IntrospectionRejectedError",
    "IntrospectionParseError",
    "TokenInactiveError",
    "TokenProviderClosedError",
    # Interfaces
    "TokenValidator",
    "TokenProvider",
    "Introspector",
    "Cache",
    "IntrospectionCache",
    # Context
    "set_claims",
    "get_claims",
    # Scope
    "has_scope",
    "has_any_scope",
    # Validators
    "JWKSValidator",
    "JWKSValidatorConfig",
    "JWKSConfig",
    "IntrospectionClient",
    "IntrospectionClientConfig",
    "NoopValidator",
    # Token Provider
    "OAuthTokenProvider",
    "OAuthTokenProviderConfig",
    # Cache
    "InMemoryCache",
]
