"""Tests for error hierarchy and classify_error."""

from authclient.errors import (
    AlgorithmNotAllowedError,
    AuthClientError,
    IntrospectionError,
    IntrospectionParseError,
    IntrospectionRejectedError,
    MissingClientIDError,
    TokenExpiredError,
    TokenInactiveError,
    TokenInvalidError,
    TokenMalformedError,
    TokenNotYetValidError,
    TokenOversizedError,
    TokenProviderClosedError,
    TokenUnverifiableError,
    classify_error,
)


class TestErrorHierarchy:
    def test_all_inherit_from_authclient_error(self):
        errors = [
            TokenOversizedError,
            TokenMalformedError,
            TokenExpiredError,
            TokenNotYetValidError,
            TokenUnverifiableError,
            TokenInvalidError,
            AlgorithmNotAllowedError,
            MissingClientIDError,
            IntrospectionError,
            IntrospectionRejectedError,
            IntrospectionParseError,
            TokenInactiveError,
            TokenProviderClosedError,
        ]
        for err_cls in errors:
            assert issubclass(err_cls, AuthClientError), f"{err_cls.__name__}"

    def test_introspection_subtypes(self):
        assert issubclass(IntrospectionRejectedError, IntrospectionError)
        assert issubclass(IntrospectionParseError, IntrospectionError)

    def test_token_inactive_is_token_invalid(self):
        assert issubclass(TokenInactiveError, TokenInvalidError)

    def test_introspection_rejected_attributes(self):
        err = IntrospectionRejectedError(403, "forbidden")
        assert err.status_code == 403
        assert err.body == "forbidden"
        assert "403" in str(err)


class TestClassifyError:
    def test_each_error_type(self):
        cases = [
            (TokenOversizedError("x"), "token_oversized"),
            (TokenMalformedError("x"), "token_malformed"),
            (TokenExpiredError("x"), "token_expired"),
            (TokenNotYetValidError("x"), "token_not_yet_valid"),
            (TokenUnverifiableError("x"), "token_unverifiable"),
            (AlgorithmNotAllowedError("x"), "algorithm_not_allowed"),
            (MissingClientIDError("x"), "missing_client_id"),
            (TokenInactiveError("x"), "token_inactive"),
            (IntrospectionRejectedError(400), "introspection_rejected"),
            (IntrospectionParseError("x"), "introspection_parse"),
            (IntrospectionError("x"), "introspection_failed"),
            (TokenInvalidError("x"), "token_invalid"),
        ]
        for err, expected in cases:
            assert classify_error(err) == expected, f"{type(err).__name__}"

    def test_unknown_error(self):
        assert classify_error(ValueError("x")) == "unknown"

    def test_base_authclient_error(self):
        assert classify_error(AuthClientError("x")) == "unknown"