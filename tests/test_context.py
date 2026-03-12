"""Tests for contextvars-based claims propagation."""

import contextvars

from authclient.context import get_claims, set_claims
from authclient.models import Claims


class TestContext:
    def test_get_claims_default_none(self):
        # Run in isolated context to avoid pollution
        ctx = contextvars.copy_context()
        result = ctx.run(get_claims)
        assert result is None

    def test_set_and_get_roundtrip(self):
        claims = Claims(client_id="ctx-test")

        def _run():
            set_claims(claims)
            return get_claims()

        ctx = contextvars.copy_context()
        result = ctx.run(_run)
        assert result is claims
        assert result.client_id == "ctx-test"

    def test_context_isolation(self):
        parent_claims = Claims(client_id="parent")
        child_claims = Claims(client_id="child")

        def _parent():
            set_claims(parent_claims)

            def _child():
                set_claims(child_claims)
                return get_claims()

            child_ctx = contextvars.copy_context()
            child_result = child_ctx.run(_child)

            assert child_result.client_id == "child"
            # Parent context unchanged
            assert get_claims().client_id == "parent"

        ctx = contextvars.copy_context()
        ctx.run(_parent)