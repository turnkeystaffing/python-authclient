"""Tests for FastAPI middleware dependencies."""

import pytest
import httpx
from fastapi import Depends, FastAPI

from authclient.errors import TokenExpiredError, TokenInvalidError
from authclient.middleware import (
    BearerAuth,
    NoopAuth,
    NoopScope,
    RequireAnyScope,
    RequireScope,
)
from authclient.models import Claims

from tests.conftest import FakeTokenValidator


def _make_app(validator, scopes=None, any_scopes=None):
    """Build a minimal FastAPI app with auth dependencies."""
    app = FastAPI()
    auth = BearerAuth(validator)

    @app.get("/protected")
    async def protected(claims: Claims = Depends(auth)):
        return {"client_id": claims.client_id, "scopes": claims.scopes}

    if scopes:
        @app.get("/scoped")
        async def scoped(
            claims: Claims = Depends(auth),
            _=Depends(RequireScope(scopes)),
        ):
            return {"ok": True}

    if any_scopes:
        @app.get("/any-scoped")
        async def any_scoped(
            claims: Claims = Depends(auth),
            _=Depends(RequireAnyScope(any_scopes)),
        ):
            return {"ok": True}

    return app


@pytest.fixture
def valid_claims():
    return Claims(client_id="test-svc", scopes=["read", "write", "admin"])


class TestBearerAuth:
    async def test_happy_path(self, valid_claims):
        app = _make_app(FakeTokenValidator(valid_claims))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/protected", headers={"Authorization": "Bearer valid-token"}
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["client_id"] == "test-svc"

    async def test_missing_header(self, valid_claims):
        app = _make_app(FakeTokenValidator(valid_claims))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get("/protected")
        assert resp.status_code == 401

    async def test_expired_token(self):
        app = _make_app(FakeTokenValidator(error=TokenExpiredError("expired")))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/protected", headers={"Authorization": "Bearer expired-tok"}
            )
        assert resp.status_code == 401
        assert "expired" in resp.json()["detail"]["error_description"]

    async def test_invalid_token(self):
        app = _make_app(FakeTokenValidator(error=TokenInvalidError("bad")))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/protected", headers={"Authorization": "Bearer bad-tok"}
            )
        assert resp.status_code == 401
        assert "failed" in resp.json()["detail"]["error_description"]

    async def test_www_authenticate_header(self):
        app = _make_app(FakeTokenValidator(error=TokenInvalidError("bad")))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/protected", headers={"Authorization": "Bearer x"}
            )
        assert "WWW-Authenticate" in resp.headers


class TestRequireScope:
    async def test_has_scope(self, valid_claims):
        app = _make_app(FakeTokenValidator(valid_claims), scopes="admin")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/scoped", headers={"Authorization": "Bearer tok"}
            )
        assert resp.status_code == 200

    async def test_missing_scope(self, valid_claims):
        app = _make_app(FakeTokenValidator(valid_claims), scopes="superadmin")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/scoped", headers={"Authorization": "Bearer tok"}
            )
        assert resp.status_code == 403


class TestRequireAnyScope:
    async def test_has_one(self, valid_claims):
        app = _make_app(FakeTokenValidator(valid_claims), any_scopes=["admin", "super"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/any-scoped", headers={"Authorization": "Bearer tok"}
            )
        assert resp.status_code == 200

    async def test_missing_all(self, valid_claims):
        app = _make_app(FakeTokenValidator(valid_claims), any_scopes=["super", "ultra"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/any-scoped", headers={"Authorization": "Bearer tok"}
            )
        assert resp.status_code == 403


class TestNoopAuth:
    async def test_returns_default_claims(self):
        app = FastAPI()
        noop = NoopAuth(Claims(client_id="dev", scopes=["all"]))

        @app.get("/dev")
        async def dev(claims: Claims = Depends(noop)):
            return {"client_id": claims.client_id}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get("/dev")
        assert resp.status_code == 200
        assert resp.json()["client_id"] == "dev"


class TestNoopScope:
    async def test_always_passes(self):
        app = FastAPI()
        noop_auth = NoopAuth()
        noop_scope = NoopScope()

        @app.get("/open")
        async def open_route(
            claims: Claims = Depends(noop_auth),
            _=Depends(noop_scope),
        ):
            return {"ok": True}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get("/open")
        assert resp.status_code == 200


class TestCustomErrorHandler:
    async def test_custom_handler_called(self):
        from fastapi import HTTPException, Request

        def custom_error(request: Request, exc: Exception) -> HTTPException:
            return HTTPException(status_code=418, detail="custom")

        app = FastAPI()
        auth = BearerAuth(
            FakeTokenValidator(error=TokenInvalidError("bad")),
            error_handler=custom_error,
        )

        @app.get("/custom")
        async def custom(claims: Claims = Depends(auth)):
            return {}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/custom", headers={"Authorization": "Bearer x"}
            )
        assert resp.status_code == 418