"""Tests for JWKSValidator."""

import logging
import time
from unittest.mock import patch, MagicMock

import jwt as pyjwt
import pytest

from authclient.errors import (
    AlgorithmNotAllowedError,
    MissingClientIDError,
    TokenExpiredError,
    TokenMalformedError,
    TokenNotYetValidError,
    TokenOversizedError,
    TokenUnverifiableError,
)
from authclient.jwks_validator import (
    JWKSConfig,
    JWKSValidator,
    JWKSValidatorConfig,
    _ensure_list,
    _sanitize_url,
    _timestamp_to_dt,
)


def _make_config(**overrides):
    defaults = {
        "issuer": "https://auth.example.com",
        "audience": ["my-api"],
        "jwks": JWKSConfig(url="https://auth.example.com/.well-known/jwks.json"),
    }
    defaults.update(overrides)
    return JWKSValidatorConfig(**defaults)


class TestConfigValidation:
    def test_missing_issuer(self):
        with pytest.raises(ValueError, match="issuer"):
            JWKSValidator(_make_config(issuer=""))

    def test_missing_audience(self):
        with pytest.raises(ValueError, match="audience"):
            JWKSValidator(_make_config(audience=[]))

    def test_missing_jwks_url(self):
        with pytest.raises(ValueError, match="jwks.url"):
            JWKSValidator(_make_config(jwks=JWKSConfig(url="")))

    def test_non_https_warning(self, caplog):
        with caplog.at_level(logging.WARNING):
            JWKSValidator(_make_config(
                jwks=JWKSConfig(url="http://localhost/.well-known/jwks.json")
            ))
        assert "not HTTPS" in caplog.text


class TestValidateToken:
    @pytest.fixture
    def validator(self, mock_jwks_client):
        v = JWKSValidator(_make_config())
        v._jwks_client = mock_jwks_client
        return v

    async def test_happy_path(self, validator, mint_jwt):
        token = mint_jwt()
        claims = await validator.validate_token(token)
        assert claims.client_id == "test-client"
        assert claims.issuer == "https://auth.example.com"
        assert claims.scopes == ["read", "write"]
        assert claims.user_id == "user-123"
        assert claims.grant_type == "authorization_code"
        assert claims.auth_time > 0

    async def test_oversized_token(self, validator):
        token = "x" * 5000
        with pytest.raises(TokenOversizedError):
            await validator.validate_token(token)

    async def test_signing_key_failure(self, validator):
        validator._jwks_client.get_signing_key_from_jwt.side_effect = (
            pyjwt.exceptions.PyJWKClientError("fail")
        )
        with pytest.raises(TokenUnverifiableError):
            await validator.validate_token("some.jwt.token")

    async def test_malformed_token(self, validator):
        validator._jwks_client.get_signing_key_from_jwt.side_effect = (
            pyjwt.exceptions.PyJWKClientError("fail")
        )
        with pytest.raises(TokenUnverifiableError):
            await validator.validate_token("not-a-jwt")

    async def test_disallowed_algorithm(self, validator, mint_jwt, rsa_private_pem):
        # Create a token claiming HS256 in header but signed with RS256
        # The algorithm check happens on the unverified header
        token = mint_jwt()
        # Patch get_unverified_header to return HS256
        with patch("authclient.jwks_validator.jwt.get_unverified_header", return_value={"alg": "HS256"}):
            with pytest.raises(AlgorithmNotAllowedError):
                await validator.validate_token(token)

    async def test_expired_token(self, validator, mint_jwt):
        token = mint_jwt(claims={"exp": int(time.time()) - 3600})
        with pytest.raises(TokenExpiredError):
            await validator.validate_token(token)

    async def test_not_yet_valid(self, validator, mint_jwt):
        token = mint_jwt(claims={"nbf": int(time.time()) + 3600})
        with pytest.raises(TokenNotYetValidError):
            await validator.validate_token(token)

    async def test_missing_client_id(self, validator, mint_jwt):
        token = mint_jwt(claims={"client_id": ""})
        with pytest.raises(MissingClientIDError):
            await validator.validate_token(token)

    async def test_no_client_id_claim(self, validator, mint_jwt):
        # Mint without client_id at all
        now = int(time.time())
        token = mint_jwt(claims={
            "client_id": None,  # will be excluded by jwt.encode
        })
        # client_id defaults to "" via .get("client_id", "")
        with pytest.raises(MissingClientIDError):
            await validator.validate_token(token)

    async def test_empty_scope(self, validator, mint_jwt):
        token = mint_jwt(claims={"scope": ""})
        claims = await validator.validate_token(token)
        assert claims.scopes == []

    async def test_audience_as_string(self, validator, mint_jwt):
        token = mint_jwt(claims={"aud": "my-api"})
        claims = await validator.validate_token(token)
        assert claims.audience == ["my-api"]

    async def test_audience_as_list(self, validator, mint_jwt):
        token = mint_jwt(claims={"aud": ["my-api", "other"]})
        claims = await validator.validate_token(token)
        assert claims.audience == ["my-api", "other"]

    async def test_auth_time_zero_when_absent(self, validator, rsa_private_pem):
        import jwt as pyjwt
        now = int(time.time())
        # Build token manually without auth_time or gty
        payload = {
            "iss": "https://auth.example.com",
            "sub": "user",
            "aud": ["my-api"],
            "exp": now + 3600,
            "iat": now,
            "client_id": "c",
            "scope": "read",
        }
        token = pyjwt.encode(payload, rsa_private_pem, algorithm="RS256")
        claims = await validator.validate_token(token)
        assert claims.auth_time == 0
        assert claims.grant_type == ""


class TestHelpers:
    def test_timestamp_to_dt_none(self):
        assert _timestamp_to_dt(None) is None

    def test_timestamp_to_dt_int(self):
        dt = _timestamp_to_dt(1704067200)  # 2024-01-01 00:00:00 UTC
        assert dt.year == 2024
        assert dt.tzinfo is not None

    def test_ensure_list_none(self):
        assert _ensure_list(None) == []

    def test_ensure_list_string(self):
        assert _ensure_list("api") == ["api"]

    def test_ensure_list_list(self):
        assert _ensure_list(["a", "b"]) == ["a", "b"]

    def test_ensure_list_other(self):
        assert _ensure_list(42) == ["42"]

    def test_sanitize_url_no_creds(self):
        assert _sanitize_url("https://example.com/jwks") == "https://example.com/jwks"

    def test_sanitize_url_with_creds(self):
        result = _sanitize_url("https://user:pass@example.com/jwks")
        assert "user" not in result
        assert "pass" not in result
        assert "***@" in result