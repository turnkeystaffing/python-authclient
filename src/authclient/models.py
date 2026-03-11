"""Data models: Claims, IntrospectionResponse, CacheResult."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime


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

    def deep_copy(self) -> Claims:
        return copy.deepcopy(self)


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
