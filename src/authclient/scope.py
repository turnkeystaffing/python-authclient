"""Scope checking helpers."""

from __future__ import annotations

from authclient.models import Claims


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
