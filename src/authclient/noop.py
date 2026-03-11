"""Noop validator for development and testing."""

from __future__ import annotations

import logging

from authclient.models import Claims

logger = logging.getLogger(__name__)


class NoopValidator:
    """Returns pre-configured default claims without any token validation.

    WARNING: For development and testing only. Never use in production.
    """

    def __init__(self, default_claims: Claims | None = None) -> None:
        logger.warning("NoopValidator initialized — NOT FOR PRODUCTION USE")
        self._default_claims = default_claims or Claims(
            client_id="noop",
            scopes=["admin"],
        )

    async def validate_token(self, token: str) -> Claims:
        return self._default_claims.deep_copy()
