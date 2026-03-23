"""Sentinel errors mirroring the Go authclient error hierarchy."""

from __future__ import annotations


class AuthClientError(Exception):
    """Base error for all authclient errors."""


# --- Token validation errors ---


class TokenOversizedError(AuthClientError):
    """Token exceeds maximum allowed size (4096 bytes)."""


class TokenMalformedError(AuthClientError):
    """JWT token could not be parsed."""


class TokenExpiredError(AuthClientError):
    """Token exp claim is in the past."""


class TokenNotYetValidError(AuthClientError):
    """Token nbf claim is in the future."""


class TokenUnverifiableError(AuthClientError):
    """Token signature could not be verified."""


class TokenInvalidError(AuthClientError):
    """General token validation failure."""


class AlgorithmNotAllowedError(AuthClientError):
    """Token algorithm is not in the allowed set (RS256, RS384, RS512)."""


class MissingClientIDError(AuthClientError):
    """Token is missing the client_id claim."""


# --- Introspection errors ---


class IntrospectionError(AuthClientError):
    """Base introspection error (network/transport failure)."""


class IntrospectionRejectedError(IntrospectionError):
    """Introspection endpoint returned non-200 HTTP status."""

    def __init__(self, status_code: int, body: str = "") -> None:
        self.status_code = status_code
        self.body = body
        super().__init__(f"introspection rejected: HTTP {status_code}")


class IntrospectionParseError(IntrospectionError):
    """Introspection response body could not be parsed."""


class TokenInactiveError(TokenInvalidError):
    """Introspection reports token as inactive."""


# --- Scope validation errors ---


class ScopeValidationError(AuthClientError):
    """Scope name fails validation rules."""


# --- Token provider errors ---


class TokenProviderClosedError(AuthClientError):
    """Token() called after close()."""


# --- Error classification for OTel ---

_ERROR_TYPE_MAP: dict[type[AuthClientError], str] = {
    TokenOversizedError: "token_oversized",
    TokenMalformedError: "token_malformed",
    TokenExpiredError: "token_expired",
    TokenNotYetValidError: "token_not_yet_valid",
    TokenUnverifiableError: "token_unverifiable",
    AlgorithmNotAllowedError: "algorithm_not_allowed",
    MissingClientIDError: "missing_client_id",
    TokenInactiveError: "token_inactive",
    IntrospectionRejectedError: "introspection_rejected",
    IntrospectionParseError: "introspection_parse",
    IntrospectionError: "introspection_failed",
    TokenInvalidError: "token_invalid",
}


def classify_error(err: Exception) -> str:
    """Map an error to a short label string for OTel attributes."""
    for err_type, label in _ERROR_TYPE_MAP.items():
        if isinstance(err, err_type):
            return label
    return "unknown"
