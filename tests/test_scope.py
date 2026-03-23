"""Tests for scope checking and validation helpers."""

import pytest

from authclient.errors import ScopeValidationError
from authclient.models import Claims
from authclient.scope import has_any_scope, has_scope, validate_scope_name, validate_scope_names


class TestHasScope:
    def test_none_claims(self):
        assert has_scope(None, "read") is False

    def test_empty_required(self):
        assert has_scope(Claims(scopes=["read"]), "") is False

    def test_scope_present(self):
        assert has_scope(Claims(scopes=["read", "write"]), "read") is True

    def test_scope_absent(self):
        assert has_scope(Claims(scopes=["read"]), "admin") is False

    def test_case_sensitive(self):
        assert has_scope(Claims(scopes=["admin"]), "Admin") is False

    def test_empty_scopes(self):
        assert has_scope(Claims(scopes=[]), "read") is False


class TestHasAnyScope:
    def test_none_claims(self):
        assert has_any_scope(None, "read") is False

    def test_no_required(self):
        assert has_any_scope(Claims(scopes=["read"])) is False

    def test_one_match(self):
        assert has_any_scope(Claims(scopes=["read", "write"]), "admin", "read") is True

    def test_no_match(self):
        assert has_any_scope(Claims(scopes=["read"]), "admin", "write") is False

    def test_empty_strings_ignored(self):
        # Empty strings in required should not cause open access
        assert has_any_scope(Claims(scopes=[""]), "", "admin") is False

    def test_all_match(self):
        assert has_any_scope(Claims(scopes=["read", "write"]), "read", "write") is True


class TestValidateScopeName:
    """Mirrors Go scope_validator.go ValidateName rules."""

    # --- Valid names ---

    @pytest.mark.parametrize("name", [
        "expenses:approve",
        "user_profile:read",
        "profile:read_write",
        "user123:action456",
        "expenses:*",
        "bgc:contractors:read",
        "bgc:contractors:*",
        "app:context:affiliate",
        "admin:*",
        "svc1:res2:act3",
        "bgc_uk:contractor_us:read_all",
    ])
    def test_valid_scope_names(self, name):
        validate_scope_name(name)  # should not raise

    # --- OIDC standard scopes bypass ---

    @pytest.mark.parametrize("name", [
        "openid", "profile", "email", "address", "phone", "offline_access",
    ])
    def test_oidc_standard_scopes_valid(self, name):
        validate_scope_name(name)

    def test_non_oidc_single_word_rejected(self):
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            validate_scope_name("custom")

    # --- Universal wildcards ---

    @pytest.mark.parametrize("name", ["*:*", "*"])
    def test_universal_wildcards_valid(self, name):
        validate_scope_name(name)

    # --- Empty / length ---

    def test_empty_name(self):
        with pytest.raises(ScopeValidationError, match="cannot be empty"):
            validate_scope_name("")

    def test_name_too_long(self):
        with pytest.raises(ScopeValidationError, match="cannot exceed 255"):
            validate_scope_name("a" * 256)

    def test_name_at_max_length_valid(self):
        name = "a" * 127 + ":" + "b" * 127  # 255 chars
        validate_scope_name(name)

    # --- Case sensitivity ---

    @pytest.mark.parametrize("name", [
        "Expenses:approve",
        "expenses:Approve",
        "Expenses:Approve",
        "ExPeNsEs:ApPrOvE",
        "USER123:ACTION",
        "BGC:contractors:read",
        "bgc:Contractors:read",
        "bgc:contractors:Read",
    ])
    def test_uppercase_rejected(self, name):
        with pytest.raises(ScopeValidationError, match="lowercase"):
            validate_scope_name(name)

    # --- Pattern validation ---

    @pytest.mark.parametrize("name", [
        "expensesapprove",     # missing colon
        "expenses-admin:approve",  # hyphen
        "expenses.admin:approve",  # dot
        ":approve",            # missing resource
        "expenses:",           # missing action
    ])
    def test_invalid_pattern(self, name):
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            validate_scope_name(name)

    def test_space_in_scope_rejected(self):
        # space splits into two tokens in validate_scope_names, but
        # validate_scope_name sees a single string with a space
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            validate_scope_name("expenses admin:approve")

    # --- Segment count ---

    @pytest.mark.parametrize("name", [
        "a:b:c:d",
        "svc:mod:sub:res:act",
        "a:b:c:d:e:f",
        "a:b:c:*",
    ])
    def test_too_many_segments_rejected(self, name):
        with pytest.raises(ScopeValidationError, match="max 3 segments"):
            validate_scope_name(name)

    # --- Wildcard rules ---

    def test_wildcard_resource_not_allowed(self):
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            validate_scope_name("*:read")

    @pytest.mark.parametrize("name", [
        "expenses:app*rove",
        "expenses:app*",
        "bgc:cont*actors:read",
        "bgc:contractors:app*rove",
    ])
    def test_embedded_wildcard_rejected(self, name):
        with pytest.raises(ScopeValidationError, match="must be the entire segment"):
            validate_scope_name(name)

    def test_wildcard_mid_segment_rejected(self):
        with pytest.raises(ScopeValidationError, match="only allowed as the final segment"):
            validate_scope_name("bgc:*:read")

    def test_multiple_wildcards_rejected(self):
        with pytest.raises(ScopeValidationError, match="only allowed as the final segment"):
            validate_scope_name("bgc:*:*")

    # --- Edge cases ---

    def test_consecutive_colons_rejected(self):
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            validate_scope_name("a::b")

    def test_leading_colon_rejected(self):
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            validate_scope_name(":a:b")

    def test_trailing_colon_rejected(self):
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            validate_scope_name("a:b:")

    def test_non_ascii_rejected(self):
        with pytest.raises(ScopeValidationError):
            validate_scope_name("\u00fcber:scope")


class TestValidateScopeNames:
    def test_empty_string_allowed(self):
        validate_scope_names("")  # no scopes to validate

    def test_single_valid(self):
        validate_scope_names("expenses:approve")

    def test_multiple_valid(self):
        validate_scope_names("expenses:approve users:read admin:*")

    def test_mixed_oidc_and_custom(self):
        validate_scope_names("openid profile expenses:approve")

    def test_first_invalid_raises(self):
        with pytest.raises(ScopeValidationError, match="lowercase"):
            validate_scope_names("expenses:approve Invalid:Name users:read")

    def test_invalid_single_scope_raises(self):
        with pytest.raises(ScopeValidationError, match="must match pattern"):
            validate_scope_names("nocolon")