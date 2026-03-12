"""Tests for scope checking helpers."""

from authclient.models import Claims
from authclient.scope import has_any_scope, has_scope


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