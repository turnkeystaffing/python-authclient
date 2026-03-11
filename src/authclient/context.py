"""Context propagation for claims using contextvars."""

from __future__ import annotations

from contextvars import ContextVar

from authclient.models import Claims

_claims_var: ContextVar[Claims | None] = ContextVar("authclient_claims", default=None)


def set_claims(claims: Claims) -> None:
    """Store claims in the current context."""
    _claims_var.set(claims)


def get_claims() -> Claims | None:
    """Retrieve claims from the current context, or None if not set."""
    return _claims_var.get()
