"""Scope checking and validation helpers.

Validation rules mirror the Go auth service's scope_validator.go to ensure
client-side validation matches server-side enforcement.
"""

from __future__ import annotations

import re

from authclient.errors import ScopeValidationError
from authclient.models import Claims

# Matches valid scope names: 2-3 colon-separated segments.
# First segment: lowercase alphanumeric + underscore.
# Subsequent segments: same plus wildcard (*).
_SCOPE_NAME_RE = re.compile(r"^[a-z0-9_]+(?::[a-z0-9_*]+){1,2}$")

_OIDC_STANDARD_SCOPES = frozenset({
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
})

_MAX_SCOPE_NAME_LEN = 255


def validate_scope_name(name: str) -> None:
    """Validate a single scope name against auth service rules.

    Raises ScopeValidationError if the name is invalid.
    """
    if not name:
        raise ScopeValidationError("scope name cannot be empty")

    if len(name) > _MAX_SCOPE_NAME_LEN:
        raise ScopeValidationError(
            f"scope name cannot exceed {_MAX_SCOPE_NAME_LEN} characters"
        )

    if name != name.lower():
        raise ScopeValidationError(
            "scope names are case-sensitive and must be lowercase only"
        )

    # OIDC standard scopes bypass pattern validation
    if name in _OIDC_STANDARD_SCOPES:
        return

    # Universal wildcards
    if name in ("*:*", "*"):
        return

    if not _SCOPE_NAME_RE.match(name):
        raise ScopeValidationError(
            "scope name must match pattern: service:resource:action "
            "(max 3 segments, lowercase letters, numbers, underscores, "
            "and * for wildcards)"
        )

    # Validate wildcard usage
    if "*" in name:
        _validate_wildcard(name)


def _validate_wildcard(name: str) -> None:
    """Check wildcard placement rules in a multi-segment scope name."""
    segments = name.split(":")

    # Embedded wildcards: each non-first segment with * must be exactly "*"
    for seg in segments[1:]:
        if seg != "*" and "*" in seg:
            raise ScopeValidationError(
                "wildcard (*) must be the entire segment, "
                "not embedded within a segment name"
            )

    # Wildcard only allowed as final segment
    for seg in segments[:-1]:
        if seg == "*":
            raise ScopeValidationError(
                "wildcard (*) is only allowed as the final segment "
                "in a scope name"
            )


def validate_scope_names(scopes: str) -> None:
    """Validate a space-separated scope string.

    Raises ScopeValidationError on the first invalid scope.
    """
    if not scopes:
        return
    for name in scopes.split():
        validate_scope_name(name)


def has_scope(claims: Claims | None, required: str) -> bool:
    """Check if claims contain the required scope (exact, case-sensitive)."""
    if claims is None or not required:
        return False
    return required in claims.scopes


def has_any_scope(claims: Claims | None, *required: str) -> bool:
    """Check if claims contain any of the required scopes."""
    if claims is None or not required:
        return False
    scopes_set = set(claims.scopes)
    return any(s and s in scopes_set for s in required)