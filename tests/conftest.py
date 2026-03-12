"""Shared test fixtures: RSA keys, JWT minting, fake validators."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from authclient.models import Claims


@pytest.fixture(scope="session")
def rsa_private_key():
    """Generate an RSA private key for test JWT signing."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def rsa_public_key(rsa_private_key):
    return rsa_private_key.public_key()


@pytest.fixture(scope="session")
def rsa_private_pem(rsa_private_key):
    return rsa_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


@pytest.fixture(scope="session")
def rsa_public_pem(rsa_public_key):
    return rsa_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture
def mint_jwt(rsa_private_pem):
    """Factory fixture to create signed JWTs with configurable claims."""

    def _mint(
        claims: dict[str, Any] | None = None,
        algorithm: str = "RS256",
        headers: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        default_claims = {
            "iss": "https://auth.example.com",
            "sub": "user-123",
            "aud": ["my-api"],
            "exp": now + 3600,
            "iat": now,
            "client_id": "test-client",
            "scope": "read write",
            "gty": "authorization_code",
            "auth_time": now - 60,
        }
        if claims:
            default_claims.update(claims)
        return pyjwt.encode(
            default_claims,
            rsa_private_pem,
            algorithm=algorithm,
            headers=headers,
        )

    return _mint


@pytest.fixture
def mock_jwks_client(rsa_public_pem):
    """Create a mock PyJWKClient that returns the test public key."""
    mock_key = MagicMock()
    mock_key.key = serialization.load_pem_public_key(rsa_public_pem)
    mock_client = MagicMock()
    mock_client.get_signing_key_from_jwt.return_value = mock_key
    return mock_client


@pytest.fixture
def sample_claims() -> Claims:
    """A reusable Claims instance with sensible defaults."""
    return Claims(
        issuer="https://auth.example.com",
        subject="user-123",
        audience=["my-api"],
        expires_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
        issued_at=datetime(2024, 1, 1, tzinfo=timezone.utc),
        client_id="test-client",
        scopes=["read", "write", "admin"],
        user_id="user-123",
        email="test@example.com",
        username="testuser",
        grant_type="authorization_code",
        auth_time=int(time.time()) - 60,
    )


class FakeTokenValidator:
    """A controllable TokenValidator for testing middleware."""

    def __init__(self, claims: Claims | None = None, error: Exception | None = None):
        self.claims = claims
        self.error = error
        self.call_count = 0
        self.last_token: str | None = None

    async def validate_token(self, token: str) -> Claims:
        self.call_count += 1
        self.last_token = token
        if self.error:
            raise self.error
        if self.claims is None:
            return Claims(client_id="fake", scopes=["read"])
        return self.claims