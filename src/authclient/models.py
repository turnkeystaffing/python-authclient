"""Data models: Claims, IntrospectionResponse, CacheResult."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone


@dataclass
class Claims:
    """Validated token claims.

    Mirrors Go Claims struct (jwt.RegisteredClaims + custom fields).
    """

    # Standard JWT registered claims
    issuer: str = ""
    subject: str = ""
    audience: list[str] = field(default_factory=list)
    expires_at: datetime | None = None
    not_before: datetime | None = None
    issued_at: datetime | None = None
    jwt_id: str = ""

    # OAuth / custom claims
    client_id: str = ""
    scopes: list[str] = field(default_factory=list)
    user_id: str = ""
    email: str = ""
    username: str = ""
    grant_type: str = ""
    auth_time: int = 0

    # Default maximum age for step-up authentication checks (15 minutes)
    DEFAULT_REAUTH_MAX_AGE: timedelta = field(
        default=timedelta(minutes=15), init=False, repr=False, compare=False
    )

    def deep_copy(self) -> Claims:
        return copy.deepcopy(self)

    def authenticated_within(self, max_age: timedelta | None = None) -> bool:
        """Check if user authenticated within the given duration (step-up auth).

        Returns False if auth_time is absent (e.g. client_credentials tokens).
        Defaults to 15 minutes if max_age is None or zero.
        """
        if self.auth_time == 0:
            return False
        if max_age is None or max_age == timedelta(0):
            max_age = self.DEFAULT_REAUTH_MAX_AGE
        auth_dt = datetime.fromtimestamp(self.auth_time, tz=timezone.utc)
        return datetime.now(tz=timezone.utc) - auth_dt <= max_age


@dataclass
class IntrospectionResponse:
    """RFC 7662 introspection response."""

    active: bool = False
    sub: str = ""
    scope: str = ""
    email: str = ""
    username: str = ""
    client_id: str = ""
    exp: int = 0

    def scopes(self) -> list[str]:
        """Parse space-delimited scope string into list."""
        if not self.scope:
            return []
        return self.scope.split()


@dataclass
class CacheResult:
    """Result from introspection cache lookup."""

    value: str = ""
    hit: bool = False
