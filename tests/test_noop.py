"""Tests for NoopValidator."""

import logging

import pytest

from authclient.models import Claims
from authclient.noop import NoopValidator


class TestNoopValidator:
    async def test_default_claims(self):
        v = NoopValidator()
        claims = await v.validate_token("anything")
        assert claims.client_id == "noop"
        assert claims.scopes == ["admin"]

    async def test_custom_claims(self):
        custom = Claims(client_id="custom", scopes=["read"])
        v = NoopValidator(default_claims=custom)
        claims = await v.validate_token("token")
        assert claims.client_id == "custom"
        assert claims.scopes == ["read"]

    async def test_deep_copy_returned(self):
        v = NoopValidator()
        c1 = await v.validate_token("a")
        c1.scopes.append("extra")
        c2 = await v.validate_token("b")
        assert "extra" not in c2.scopes

    def test_warning_logged(self, caplog):
        with caplog.at_level(logging.WARNING):
            NoopValidator()
        assert "NOT FOR PRODUCTION" in caplog.text