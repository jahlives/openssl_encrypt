#!/usr/bin/env python3
"""
Unit tests for password-based authentication in keyserver plugin.

Tests the client-side changes to support the server's new password requirement:
- Login sends {client_id, password}
- Handles 403 "password_required" for legacy accounts
- Password stored securely alongside tokens
"""

from unittest.mock import MagicMock

import pytest

from openssl_encrypt.plugins.keyserver.config import KeyserverConfig
from openssl_encrypt.plugins.keyserver.keyserver_plugin import AuthenticationError, KeyserverPlugin

# ---------------------------------------------------------------------------
# Password Storage Tests
# ---------------------------------------------------------------------------


class TestPasswordStorage:
    """Tests for password persistence in config."""

    def test_config_has_password_file_attribute(self, tmp_path):
        """KeyserverConfig must have a password_file path."""
        config = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=tmp_path / "cache.db",
            api_token_file=tmp_path / "token",
            refresh_token_file=tmp_path / "refresh_token",
        )
        assert hasattr(config, "password_file")

    def test_save_and_load_password(self, tmp_path):
        """Saved password can be loaded back."""
        config = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=tmp_path / "cache.db",
            api_token_file=tmp_path / "token",
            refresh_token_file=tmp_path / "refresh_token",
            password_file=tmp_path / "password",
        )
        config.save_password("my_secure_password")
        assert config.load_password() == "my_secure_password"

    def test_load_password_returns_none_when_missing(self, tmp_path):
        """load_password returns None if no password file exists."""
        config = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=tmp_path / "cache.db",
            api_token_file=tmp_path / "token",
            refresh_token_file=tmp_path / "refresh_token",
            password_file=tmp_path / "password",
        )
        assert config.load_password() is None

    def test_clear_password(self, tmp_path):
        """clear_password removes the stored password."""
        config = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=tmp_path / "cache.db",
            api_token_file=tmp_path / "token",
            refresh_token_file=tmp_path / "refresh_token",
            password_file=tmp_path / "password",
        )
        config.save_password("my_secure_password")
        assert config.clear_password() is True
        assert config.load_password() is None

    def test_password_file_has_secure_permissions(self, tmp_path):
        """Password file must be created with 0600 permissions."""
        import os
        import platform

        config = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=tmp_path / "cache.db",
            api_token_file=tmp_path / "token",
            refresh_token_file=tmp_path / "refresh_token",
            password_file=tmp_path / "password",
        )
        config.save_password("my_secure_password")

        if platform.system() != "Windows":
            mode = oct(os.stat(tmp_path / "password").st_mode & 0o777)
            assert mode == "0o600", f"Password file has insecure permissions: {mode}"


# ---------------------------------------------------------------------------
# Login with Password Tests
# ---------------------------------------------------------------------------


class TestLoginWithPassword:
    """Tests for login with client_id + password."""

    def _make_plugin(self, tmp_path):
        config = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=tmp_path / "cache.db",
            api_token_file=tmp_path / "token",
            refresh_token_file=tmp_path / "refresh_token",
            password_file=tmp_path / "password",
        )
        plugin = KeyserverPlugin(config)
        plugin.session = MagicMock()
        return plugin, config

    def test_login_sends_password(self, tmp_path):
        """Login sends {client_id, password} when password is provided."""
        plugin, config = self._make_plugin(tmp_path)

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "client_id": "abc",
            "access_token": "tok",
            "refresh_token": "ref",
            "expires_at": "2026-03-26T12:00:00Z",
            "token_type": "Bearer",
        }
        plugin.session.post.return_value = mock_response

        plugin.login("abc", password="securepassword12")

        call_args = plugin.session.post.call_args
        assert call_args[1]["json"] == {
            "client_id": "abc",
            "password": "securepassword12",
        }

    def test_login_sends_stored_password(self, tmp_path):
        """Login uses stored password from config when no password arg given."""
        plugin, config = self._make_plugin(tmp_path)
        config.save_password("stored_password")

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "client_id": "abc",
            "access_token": "tok",
            "token_type": "Bearer",
        }
        plugin.session.post.return_value = mock_response

        plugin.login("abc")

        call_args = plugin.session.post.call_args
        assert call_args[1]["json"] == {
            "client_id": "abc",
            "password": "stored_password",
        }

    def test_login_without_password_sends_client_id_only(self, tmp_path):
        """Login without stored or provided password sends client_id only."""
        plugin, config = self._make_plugin(tmp_path)

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "client_id": "abc",
            "access_token": "tok",
            "token_type": "Bearer",
        }
        plugin.session.post.return_value = mock_response

        plugin.login("abc")

        call_args = plugin.session.post.call_args
        assert call_args[1]["json"] == {"client_id": "abc"}

    def test_login_saves_password_on_success(self, tmp_path):
        """Login saves the password after successful authentication."""
        plugin, config = self._make_plugin(tmp_path)

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "client_id": "abc",
            "access_token": "tok",
            "token_type": "Bearer",
        }
        plugin.session.post.return_value = mock_response

        plugin.login("abc", password="new_password_12", remember_password=True)

        assert config.load_password() == "new_password_12"

    def test_login_does_not_persist_the_password_without_opt_in(self, tmp_path):
        """gitlab#374: the account password is never stored silently."""
        plugin, config = self._make_plugin(tmp_path)
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "client_id": "abc",
            "access_token": "tok",
            "token_type": "Bearer",
        }
        plugin.session.post.return_value = mock_response
        plugin.login("abc", password="new_password_12")
        assert config.load_password() is None

    def test_login_prefers_the_refresh_token_over_a_stored_password(self, tmp_path):
        """gitlab#374: with a refresh token on disk, login refreshes and sends no password."""
        plugin, config = self._make_plugin(tmp_path)
        config.save_password("stored_password")
        config.save_refresh_token("refresh-abc")
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "client_id": "abc",
            "access_token": "fresh",
            "refresh_token": "refresh-2",
        }
        plugin.session.post.return_value = mock_response
        result = plugin.login("abc")
        assert result["access_token"] == "fresh" and result.get("refreshed") is True
        assert result["client_id"] == "abc"
        call_args = plugin.session.post.call_args
        assert call_args[0][0].endswith("/api/v1/keys/refresh")
        assert "password" not in call_args[1]["json"]

    def test_refresh_for_another_account_falls_through_to_a_real_login(self, tmp_path):
        """gitlab#374 review: a refresh token for A must not be reported as a login of B."""
        plugin, config = self._make_plugin(tmp_path)
        config.save_refresh_token("refresh-of-A")
        login_ok = MagicMock()
        login_ok.status_code = 200
        login_ok.json.return_value = {
            "client_id": "B",
            "access_token": "tok-B",
            "token_type": "Bearer",
        }
        plugin.session.post.side_effect = [login_ok]
        result = plugin.login("B", password="pw-of-B-123456")
        assert result["client_id"] == "B" and result["access_token"] == "tok-B"
        assert result.get("refreshed") is None
        # with an explicit password the refresh shortcut is not even attempted
        assert plugin.session.post.call_count == 1

    def test_refresh_without_password_but_other_account_logs_in_with_client_id(self, tmp_path):
        plugin, config = self._make_plugin(tmp_path)
        config.save_refresh_token("refresh-of-A")
        refresh_ok = MagicMock()
        refresh_ok.status_code = 200
        refresh_ok.json.return_value = {"client_id": "A", "access_token": "tok-A"}
        login_ok = MagicMock()
        login_ok.status_code = 200
        login_ok.json.return_value = {
            "client_id": "B",
            "access_token": "tok-B",
            "token_type": "Bearer",
        }
        plugin.session.post.side_effect = [refresh_ok, login_ok]
        result = plugin.login("B")
        assert result["client_id"] == "B"
        assert plugin.session.post.call_args[0][0].endswith("/api/v1/keys/login")

    def test_failed_login_for_another_account_does_not_rotate_the_stored_session(self, tmp_path):
        """gitlab#374 review round 2: a refresh for A must not be persisted while logging in as B."""
        plugin, config = self._make_plugin(tmp_path)
        config.save_api_token("old-access-A")
        config.save_refresh_token("old-refresh-A")
        refresh_ok = MagicMock()
        refresh_ok.status_code = 200
        refresh_ok.json.return_value = {
            "client_id": "A",
            "access_token": "new-access-A",
            "refresh_token": "new-refresh-A",
        }
        login_fail = MagicMock()
        login_fail.status_code = 401
        plugin.session.post.side_effect = [refresh_ok, login_fail]
        with pytest.raises(AuthenticationError):
            plugin.login("B")
        assert config.load_api_token() == "old-access-A"
        assert config.load_refresh_token() == "old-refresh-A"

    def test_refresh_response_without_client_id_falls_back_without_the_account_warning(
        self, tmp_path, caplog
    ):
        plugin, config = self._make_plugin(tmp_path)
        config.save_refresh_token("refresh-x")
        refresh_ok = MagicMock()
        refresh_ok.status_code = 200
        refresh_ok.json.return_value = {"access_token": "fresh"}
        login_ok = MagicMock()
        login_ok.status_code = 200
        login_ok.json.return_value = {
            "client_id": "abc",
            "access_token": "tok",
            "token_type": "Bearer",
        }
        plugin.session.post.side_effect = [refresh_ok, login_ok]
        import logging

        with caplog.at_level(logging.WARNING):
            result = plugin.login("abc")
        assert result["client_id"] == "abc"
        assert "another account" not in caplog.text

    def test_401_refresh_only_contacts_the_failing_server(self, tmp_path):
        """gitlab#374 review round 4: the auto-refresh after a 401 stays with that server."""
        plugin, config = self._make_plugin(tmp_path)
        config.servers = ["https://a.example", "https://b.example"]
        config.save_api_token("stale")
        config.save_refresh_token("refresh-b")
        unauthorized = MagicMock()
        unauthorized.status_code = 401
        refresh_ok = MagicMock()
        refresh_ok.status_code = 200
        refresh_ok.json.return_value = {"client_id": "abc", "access_token": "fresh"}
        retry_ok = MagicMock()
        retry_ok.status_code = 200
        plugin.session.get.side_effect = [unauthorized, retry_ok]
        plugin.session.post.side_effect = [refresh_ok]
        plugin._authenticated_request("get", "https://b.example/api/v1/keys/mine")
        urls = [c[0][0] for c in plugin.session.post.call_args_list]
        assert urls == ["https://b.example/api/v1/keys/refresh"]

    def test_refresh_only_contacts_the_selected_server(self, tmp_path):
        plugin, config = self._make_plugin(tmp_path)
        config.servers = ["https://a.example", "https://b.example"]
        config.save_refresh_token("refresh-b")
        refresh_ok = MagicMock()
        refresh_ok.status_code = 200
        refresh_ok.json.return_value = {"client_id": "abc", "access_token": "fresh"}
        plugin.session.post.return_value = refresh_ok
        plugin.login("abc", server_url="https://b.example")
        urls = [c[0][0] for c in plugin.session.post.call_args_list]
        assert urls == ["https://b.example/api/v1/keys/refresh"]

    def test_login_falls_back_to_the_stored_password_when_refresh_fails(self, tmp_path):
        plugin, config = self._make_plugin(tmp_path)
        config.save_password("stored_password")
        config.save_refresh_token("refresh-expired")
        refresh_fail = MagicMock()
        refresh_fail.status_code = 401
        login_ok = MagicMock()
        login_ok.status_code = 200
        login_ok.json.return_value = {
            "client_id": "abc",
            "access_token": "tok",
            "token_type": "Bearer",
        }
        plugin.session.post.side_effect = [refresh_fail, login_ok]
        plugin.login("abc")
        call_args = plugin.session.post.call_args
        assert call_args[1]["json"] == {"client_id": "abc", "password": "stored_password"}


# ---------------------------------------------------------------------------
# Legacy Client (403 password_required) Tests
# ---------------------------------------------------------------------------


class TestPasswordRequiredHandling:
    """Tests for handling 403 password_required from server."""

    def _make_plugin(self, tmp_path):
        config = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=tmp_path / "cache.db",
            api_token_file=tmp_path / "token",
            refresh_token_file=tmp_path / "refresh_token",
            password_file=tmp_path / "password",
        )
        plugin = KeyserverPlugin(config)
        plugin.session = MagicMock()
        return plugin, config

    def test_login_raises_password_required_on_403(self, tmp_path):
        """Login raises PasswordRequiredError on 403 password_required."""
        from openssl_encrypt.plugins.keyserver.keyserver_plugin import PasswordRequiredError

        plugin, config = self._make_plugin(tmp_path)

        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_response.json.return_value = {
            "status": "password_required",
            "message": "Password setup required.",
        }
        plugin.session.post.return_value = mock_response

        with pytest.raises(PasswordRequiredError):
            plugin.login("legacy_client_id")

    def test_password_required_error_is_authentication_error(self):
        """PasswordRequiredError must be a subclass of AuthenticationError."""
        from openssl_encrypt.plugins.keyserver.keyserver_plugin import PasswordRequiredError

        assert issubclass(PasswordRequiredError, AuthenticationError)
