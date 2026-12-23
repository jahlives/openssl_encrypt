#!/usr/bin/env python3
"""
Regression tests for gitlab#354 (keyserver plugin hardening residuals).

Covered:
- item 2: the SQLite cache file is created 0600 and its directory is 0700,
  independent of the umask; an existing wider file/directory is tightened
- item 3: KeyserverConfig validates URL/timeout/cache settings BEFORE the
  credential-file paths, and ``validate()`` re-checks a mutated instance
  (``from_file`` / ``to_file`` call it)
- item 4: a server body above the size cap is refused before ``.text`` or
  ``.json()`` is touched, at every ``response.json()`` site
- item 5: path-interpolated identifiers (revoke fingerprint, fetch
  fingerprint, registration_id) are validated and percent-encoded
- item 6: the e-mail registration polling loop fails fast on
  TooManyRedirects and on a non-retryable 4xx instead of retrying for 30 min

No network access: ``requests`` is never reached (the session is a MagicMock).
"""

import json
import os
import stat
import sys
from pathlib import Path
from unittest.mock import MagicMock, PropertyMock, patch
from urllib.parse import quote

import pytest
import requests

from openssl_encrypt.plugins.keyserver import keyserver_plugin as ksp
from openssl_encrypt.plugins.keyserver.cache import KeyserverCache
from openssl_encrypt.plugins.keyserver.config import ConfigError, KeyserverConfig
from openssl_encrypt.plugins.keyserver.keyserver_plugin import (
    AuthenticationError,
    KeyserverPlugin,
    NetworkError,
)

POSIX = sys.platform != "win32"
pytestmark_posix = pytest.mark.skipif(not POSIX, reason="POSIX permission bits")

FULL_FP = ":".join(["3a", "4b", "5c", "6d"] * 8)  # 32 pairs = SHA-256 fingerprint
HUGE = str(2 * 1024 * 1024)


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def umask_022():
    """A permissive umask: the code must not rely on the ambient umask."""
    old = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(old)


@pytest.fixture
def config(tmp_path):
    return KeyserverConfig(
        enabled=True,
        servers=["https://keys.example.com"],
        cache_path=tmp_path / "cache.db",
        api_token_file=tmp_path / "token",
        refresh_token_file=tmp_path / "refresh_token",
        password_file=tmp_path / "password",
    )


@pytest.fixture
def plugin(config):
    p = KeyserverPlugin(config)
    p.session = MagicMock()
    return p


def _untouchable_response(status_code=200, headers=None, content=None):
    """A response whose ``.text`` and ``.json()`` must never be reached.

    ``.text`` is where requests materialises (and charset-detects) the whole
    body; ``.json()`` parses it. Both raise AssertionError here so the test
    fails if the plugin reads an oversized body.
    """
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.headers = {} if headers is None else headers
    type(resp).text = PropertyMock(side_effect=AssertionError(".text read on oversized body"))
    resp.json.side_effect = AssertionError(".json() called on oversized body")
    if content is not None:
        resp.content = content
    return resp


# ---------------------------------------------------------------------------
# item 2: cache file / directory permissions
# ---------------------------------------------------------------------------


@pytestmark_posix
class TestCachePermissions:
    def test_cache_file_0600_and_directory_0700_under_umask_022(self, tmp_path, umask_022):
        cache_path = tmp_path / "sub" / "deeper" / "cache.db"
        KeyserverCache(cache_path)
        assert cache_path.exists()
        assert _mode(cache_path) == 0o600
        assert _mode(cache_path.parent) == 0o700
        assert _mode(cache_path.parent.parent) == 0o700

    def test_existing_wide_cache_file_is_tightened_with_warning(self, tmp_path, umask_022, caplog):
        cache_path = tmp_path / "cache.db"
        # a cache file created at the umask by a previous version
        KeyserverCache(cache_path)
        os.chmod(cache_path, 0o644)
        with caplog.at_level("WARNING", logger="openssl_encrypt.plugins.keyserver.cache"):
            KeyserverCache(cache_path)
        assert _mode(cache_path) == 0o600
        assert any("permission" in rec.getMessage().lower() for rec in caplog.records)

    def test_wide_pre_existing_cache_directory_is_refused_not_chmodded(self, tmp_path, umask_022):
        """Review: cache_path is operator-named; $HOME or /tmp must never be chmod'ed."""
        from openssl_encrypt.plugins.keyserver.cache import CacheError

        cache_dir = tmp_path / "wide"
        cache_dir.mkdir(mode=0o755)
        os.chmod(cache_dir, 0o755)
        with pytest.raises(CacheError, match="accessible to other users"):
            KeyserverCache(cache_dir / "cache.db")
        assert _mode(cache_dir) == 0o755

    def test_private_pre_existing_cache_directory_is_accepted(self, tmp_path, umask_022):
        cache_dir = tmp_path / "private"
        cache_dir.mkdir(mode=0o700)
        os.chmod(cache_dir, 0o700)
        KeyserverCache(cache_dir / "cache.db")
        assert _mode(cache_dir / "cache.db") == 0o600

    def test_reopening_cache_does_not_truncate_it(self, tmp_path, umask_022):
        """The secure create must not O_TRUNC an existing database."""
        cache_path = tmp_path / "cache.db"
        KeyserverCache(cache_path)
        size_before = cache_path.stat().st_size
        assert size_before > 0  # schema written
        KeyserverCache(cache_path)
        assert cache_path.stat().st_size == size_before
        assert _mode(cache_path) == 0o600

    def test_cache_content_survives_reopen(self, tmp_path, umask_022):
        cache_path = tmp_path / "cache.db"
        cache = KeyserverCache(cache_path)
        with patch.object(cache, "_cleanup_expired"), patch.object(cache, "_evict_if_full"):
            bundle = MagicMock()
            bundle.fingerprint = FULL_FP
            bundle.name = "alice"
            bundle.email = None
            bundle.to_dict.return_value = {"name": "alice"}
            cache.put(bundle)
        reopened = KeyserverCache(cache_path)
        assert reopened.get_stats()["total_entries"] == 1


# ---------------------------------------------------------------------------
# item 3: validation order + validate()
# ---------------------------------------------------------------------------


class TestConfigValidationOrder:
    def test_bad_url_reported_even_when_token_path_unset(self, tmp_path):
        with pytest.raises(ConfigError, match="Invalid server URL"):
            KeyserverConfig(
                servers=["http://keys.example.com"],
                cache_path=tmp_path / "cache.db",
                api_token_file=None,
                refresh_token_file=None,
                password_file=None,
            )

    def test_bad_timeout_reported_even_when_token_path_unset(self, tmp_path):
        with pytest.raises(ConfigError, match="connect_timeout_seconds"):
            KeyserverConfig(
                servers=["https://keys.example.com"],
                connect_timeout_seconds=0,
                cache_path=tmp_path / "cache.db",
                api_token_file=None,
                refresh_token_file=None,
                password_file=None,
            )

    def test_bad_cache_setting_reported_even_when_token_path_unset(self, tmp_path):
        with pytest.raises(ConfigError, match="cache_max_entries"):
            KeyserverConfig(
                servers=["https://keys.example.com"],
                cache_max_entries=0,
                cache_path=tmp_path / "cache.db",
                api_token_file=None,
                refresh_token_file=None,
                password_file=None,
            )

    def test_unset_token_path_still_rejected_when_rest_is_valid(self, tmp_path):
        with pytest.raises(ConfigError, match="api_token_file is not set"):
            KeyserverConfig(
                servers=["https://keys.example.com"],
                cache_path=tmp_path / "cache.db",
                api_token_file=None,
                refresh_token_file=None,
                password_file=None,
            )

    @pytest.mark.parametrize(
        "field,value",
        [
            ("connect_timeout_seconds", True),
            ("read_timeout_seconds", "5"),
            ("cache_ttl_seconds", None),
            ("cache_max_entries", 10**9),
        ],
    )
    def test_numeric_settings_are_type_and_range_checked(self, config, field, value):
        setattr(config, field, value)
        with pytest.raises(ConfigError, match=field):
            config.validate()

    @pytest.mark.parametrize(
        "server",
        [
            "https://keys.example.com/x?y=",
            "https://user:pw@keys.example.com",
            "https://keys.example.com/#frag",
            "https://",
        ],
    )
    def test_base_url_with_query_fragment_or_userinfo_is_refused(self, config, server):
        config.servers = [server]
        with pytest.raises(ConfigError, match="Invalid server URL"):
            config.validate()

    def test_plugin_init_validates_a_mutated_config(self, config):
        config.servers = ["http://keys.example.com"]
        with pytest.raises(ConfigError, match="Invalid server URL"):
            KeyserverPlugin(config)

    def test_validate_catches_mutation_after_construction(self, config):  # noqa: F811
        config.servers = ["http://keys.example.com"]
        with pytest.raises(ConfigError, match="Invalid server URL"):
            config.validate()

    def test_validate_is_idempotent_on_a_valid_config(self, config):
        config.validate()
        config.validate()

    def test_to_file_refuses_to_persist_an_invalid_mutation(self, config, tmp_path):
        config.servers = ["http://keys.example.com"]
        target = tmp_path / "config.json"
        with pytest.raises(ConfigError):
            config.to_file(target)
        assert not target.exists()

    def test_from_file_rejects_bad_url_with_readable_error(self, tmp_path):
        target = tmp_path / "config.json"
        target.write_text(
            json.dumps(
                {
                    "servers": ["http://keys.example.com"],
                    "cache_path": str(tmp_path / "cache.db"),
                    "api_token_file": str(tmp_path / "token"),
                    "refresh_token_file": str(tmp_path / "refresh"),
                    "password_file": str(tmp_path / "pw"),
                }
            )
        )
        with pytest.raises(ConfigError, match="Invalid server URL"):
            KeyserverConfig.from_file(target)


# ---------------------------------------------------------------------------
# item 4: bounded response bodies
# ---------------------------------------------------------------------------


class TestOversizedBodyRefused:
    def test_fetch_from_server_refuses_declared_oversized_body(self, plugin):
        plugin.session.get.return_value = _untouchable_response(
            200, headers={"Content-Length": HUGE}
        )
        with pytest.raises(NetworkError, match="too large"):
            plugin._fetch_from_server("https://keys.example.com", "alice")

    def test_fetch_from_server_refuses_oversized_content_without_length_header(self, plugin):
        plugin.session.get.return_value = _untouchable_response(
            200, headers={}, content=b"x" * (ksp._MAX_RESPONSE_BYTES + 1)
        )
        with pytest.raises(NetworkError, match="too large"):
            plugin._fetch_from_server("https://keys.example.com", "alice")

    def test_error_message_does_not_read_text_of_oversized_body(self, plugin):
        plugin.session.get.return_value = _untouchable_response(
            500, headers={"Content-Length": HUGE}
        )
        with pytest.raises(NetworkError, match="500"):
            plugin._fetch_from_server("https://keys.example.com", "alice")

    def test_search_keys_skips_oversized_body(self, plugin):
        resp = _untouchable_response(200, headers={"Content-Length": HUGE})
        plugin.session.get.return_value = resp
        assert plugin.search_keys("alice") == []
        resp.json.assert_not_called()

    def test_login_refuses_oversized_body(self, plugin):
        plugin.session.post.return_value = _untouchable_response(
            200, headers={"Content-Length": HUGE}
        )
        with pytest.raises(NetworkError, match="too large"):
            plugin.login("client-1", password="pw")
        assert not plugin.config.api_token_file.exists()

    def test_login_403_oversized_body_does_not_read_text(self, plugin):
        plugin.session.post.return_value = _untouchable_response(
            403, headers={"Content-Length": HUGE}
        )
        with pytest.raises(AuthenticationError, match="forbidden"):
            plugin.login("client-1", password="pw")

    def test_register_refuses_oversized_body(self, plugin):
        plugin.session.post.return_value = _untouchable_response(
            200, headers={"Content-Length": HUGE}
        )
        with pytest.raises(NetworkError, match="too large"):
            plugin.register()

    def test_refresh_tokens_refuses_oversized_body(self, plugin):
        plugin.config.save_refresh_token("r1")
        resp = _untouchable_response(200, headers={"Content-Length": HUGE})
        plugin.session.post.return_value = resp
        assert plugin._refresh_tokens() is None
        resp.json.assert_not_called()
        assert not plugin.config.api_token_file.exists()

    def test_register_with_email_refuses_oversized_202(self, plugin):
        plugin.session.post.return_value = _untouchable_response(
            202, headers={"Content-Length": HUGE}
        )
        with pytest.raises(NetworkError, match="too large"):
            plugin.register_with_email("user@example.com")
        plugin.session.get.assert_not_called()

    def test_request_challenge_refuses_oversized_body(self, plugin):
        resp = _untouchable_response(200, headers={"Content-Length": HUGE})
        with patch.object(plugin, "_authenticated_request", return_value=resp):
            with pytest.raises(NetworkError, match="too large"):
                plugin._request_challenge("https://keys.example.com")

    def test_malformed_content_length_falls_back_to_content_check(self, plugin):
        """A junk Content-Length is not a free pass: the materialised content is bounded."""
        plugin.session.get.return_value = _untouchable_response(
            200,
            headers={"Content-Length": "not-a-number"},
            content=b"x" * (ksp._MAX_RESPONSE_BYTES + 1),
        )
        with pytest.raises(NetworkError, match="too large"):
            plugin._fetch_from_server("https://keys.example.com", "alice")

    def test_small_body_is_parsed_normally(self, plugin):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.headers = {"Content-Length": "2"}
        resp.content = b"{}"
        resp.json.return_value = {}
        plugin.session.get.return_value = resp
        assert plugin._fetch_from_server("https://keys.example.com", "alice") is None
        resp.json.assert_called_once()


# ---------------------------------------------------------------------------
# item 5: path-interpolated identifiers
# ---------------------------------------------------------------------------


class TestPathIdentifiers:
    def test_revoke_refuses_path_traversal_identifier(self, plugin):
        with patch.object(plugin, "_authenticated_request") as req:
            with pytest.raises(ValueError):
                plugin.revoke_key("../../admin", b"sig")
            req.assert_not_called()

    @pytest.mark.parametrize("bad", ["", "3a:4b", "3a4b" * 16, "x" * 95, "3a:4b/../x"])
    def test_revoke_refuses_non_fingerprint(self, plugin, bad):
        with patch.object(plugin, "_authenticated_request") as req:
            with pytest.raises(ValueError):
                plugin.revoke_key(bad, b"sig")
            req.assert_not_called()

    def test_revoke_quotes_valid_fingerprint(self, plugin):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        with patch.object(plugin, "_authenticated_request", return_value=resp) as req:
            assert plugin.revoke_key(FULL_FP.upper(), b"sig") is True
        url = req.call_args[0][1]
        assert url == f"https://keys.example.com/api/v1/keys/{FULL_FP.lower()}/revoke"
        assert "%" not in url  # colons stay: the wire format is unchanged

    def test_fetch_quotes_fingerprint_in_path(self, plugin):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 404
        resp.headers = {}
        plugin.session.get.return_value = resp
        assert plugin._fetch_from_server("https://keys.example.com", FULL_FP.upper()) is None
        url = plugin.session.get.call_args[0][0]
        assert url == f"https://keys.example.com/api/v1/keys/{FULL_FP.lower()}"

    def test_fetch_traversal_identifier_never_reaches_the_path(self, plugin):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 404
        resp.headers = {}
        plugin.session.get.return_value = resp
        assert plugin._fetch_from_server("https://keys.example.com", "../../admin") is None
        url = plugin.session.get.call_args[0][0]
        assert url == "https://keys.example.com/api/v1/keys/search"
        assert plugin.session.get.call_args[1]["params"] == {"q": "../../admin"}

    def test_registration_id_traversal_refused(self, plugin):
        post = MagicMock(spec=requests.Response)
        post.status_code = 202
        post.headers = {}
        post.json.return_value = {"registration_id": "../../admin"}
        plugin.session.post.return_value = post
        with pytest.raises(NetworkError, match="registration_id"):
            plugin.register_with_email("user@example.com")
        plugin.session.get.assert_not_called()

    def test_registration_id_alphabet_needs_no_escaping(self):
        """The regex admits only URL-unreserved characters, so quote() is a no-op
        belt-and-braces: pin the alphabet so a loosened regex is caught here."""
        import string

        alphabet = string.ascii_letters + string.digits + "_.-"
        assert quote(alphabet, safe="") == alphabet
        for ch in "/?#%:@ ":
            assert ksp._REGISTRATION_ID_RE.fullmatch(f"reg{ch}1") is None

    def test_registration_id_is_quoted_in_status_url(self, plugin):
        post = MagicMock(spec=requests.Response)
        post.status_code = 202
        post.headers = {}
        post.json.return_value = {"registration_id": "reg_abc-123.x"}
        plugin.session.post.return_value = post
        status = MagicMock(spec=requests.Response)
        status.status_code = 200
        status.headers = {}
        status.json.return_value = {"status": "confirmed", "access_token": "tok"}
        plugin.session.get.return_value = status
        with patch("time.sleep"):
            plugin.register_with_email("user@example.com")
        url = plugin.session.get.call_args[0][0]
        assert url == "https://keys.example.com/api/v1/keys/register/status/reg_abc-123.x"


# ---------------------------------------------------------------------------
# item 6: polling loop fails fast
# ---------------------------------------------------------------------------


def _accepted_post():
    post = MagicMock(spec=requests.Response)
    post.status_code = 202
    post.headers = {}
    post.json.return_value = {"registration_id": "reg_1"}
    return post


class TestPollingFailsFast:
    def test_too_many_redirects_fails_immediately(self, plugin):
        plugin.session.post.return_value = _accepted_post()
        plugin.session.get.side_effect = requests.exceptions.TooManyRedirects("loop")
        with patch("time.sleep") as sleep:
            with pytest.raises(NetworkError, match="redirect"):
                plugin.register_with_email("user@example.com")
            sleep.assert_not_called()
        assert plugin.session.get.call_count == 1

    @pytest.mark.parametrize("status", [400, 401, 403, 422])
    def test_non_retryable_4xx_fails_immediately(self, plugin, status):
        plugin.session.post.return_value = _accepted_post()
        resp = MagicMock(spec=requests.Response)
        resp.status_code = status
        resp.headers = {}
        resp.content = b"nope"
        plugin.session.get.return_value = resp
        with patch("time.sleep") as sleep:
            with pytest.raises(NetworkError, match=str(status)):
                plugin.register_with_email("user@example.com")
            sleep.assert_not_called()
        assert plugin.session.get.call_count == 1

    def test_429_is_retried_then_confirmed(self, plugin):
        plugin.session.post.return_value = _accepted_post()
        throttled = MagicMock(spec=requests.Response)
        throttled.status_code = 429
        throttled.headers = {}
        confirmed = MagicMock(spec=requests.Response)
        confirmed.status_code = 200
        confirmed.headers = {}
        confirmed.json.return_value = {"status": "confirmed", "access_token": "tok"}
        plugin.session.get.side_effect = [throttled, confirmed]
        with patch("time.sleep") as sleep:
            result = plugin.register_with_email("user@example.com")
            assert sleep.call_count == 1
        assert result["status"] == "confirmed"

    def test_transient_connection_error_still_retries(self, plugin):
        plugin.session.post.return_value = _accepted_post()
        confirmed = MagicMock(spec=requests.Response)
        confirmed.status_code = 200
        confirmed.headers = {}
        confirmed.json.return_value = {"status": "confirmed", "access_token": "tok"}
        plugin.session.get.side_effect = [
            requests.exceptions.ConnectionError("blip"),
            confirmed,
        ]
        with patch("time.sleep") as sleep:
            result = plugin.register_with_email("user@example.com")
            assert sleep.call_count == 1
        assert result["status"] == "confirmed"


# ---------------------------------------------------------------------------
# review round 2: credential echo, token/nonce validation, symlinked cache
# ---------------------------------------------------------------------------


class TestLoginNeverEchoesTheRequestBody:
    @pytest.mark.parametrize("status", [403, 400, 500])
    def test_error_text_carries_no_server_body(self, plugin, status):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = status
        resp.headers = {}
        resp.content = b'{"detail":[{"input":{"client_id":"abc","password":"hunter2-echo"}}]}'
        resp.json.return_value = {"detail": "x"}
        plugin.session.post.return_value = resp
        with pytest.raises((AuthenticationError, NetworkError)) as exc:
            plugin.login(client_id="abc", password="hunter2-echo")
        assert "hunter2-echo" not in str(exc.value)
        assert "abc" not in str(exc.value)


class TestServerTokensAreValidated:
    def _confirmed(self, payload):
        status = MagicMock(spec=requests.Response)
        status.status_code = 200
        status.headers = {}
        status.json.return_value = payload
        return status

    def test_confirmed_registration_without_token_is_a_network_error(self, plugin):
        plugin.session.post.return_value = _accepted_post()
        plugin.session.get.return_value = self._confirmed({"status": "confirmed"})
        with patch("time.sleep"):
            with pytest.raises(NetworkError, match="access token"):
                plugin.register_with_email("user@example.com")
        assert not plugin.config.api_token_file.exists()

    @pytest.mark.parametrize("token", [7, ["t"], "x" * 9000])
    def test_malformed_token_is_refused_and_not_saved(self, plugin, token):
        plugin.session.post.return_value = _accepted_post()
        plugin.session.get.return_value = self._confirmed(
            {"status": "confirmed", "access_token": token}
        )
        with patch("time.sleep"):
            with pytest.raises(NetworkError, match="access_token"):
                plugin.register_with_email("user@example.com")
        assert not plugin.config.api_token_file.exists()

    def test_login_refresh_token_is_validated(self, plugin):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = {"access_token": "ok", "refresh_token": {"nested": 1}}
        plugin.session.post.return_value = resp
        with pytest.raises(NetworkError, match="refresh_token"):
            plugin.login(client_id="abc", password="pw")
        # validated BEFORE anything is persisted (review F2)
        assert not plugin.config.api_token_file.exists()

    def test_password_required_message_is_a_constant(self, plugin):
        from openssl_encrypt.plugins.keyserver.keyserver_plugin import PasswordRequiredError

        resp = MagicMock(spec=requests.Response)
        resp.status_code = 403
        resp.headers = {}
        resp.content = b"x"
        resp.json.return_value = {"status": "password_required", "message": "echo hunter2-pw"}
        plugin.session.post.return_value = resp
        with pytest.raises(PasswordRequiredError) as exc:
            plugin.login(client_id="abc", password="hunter2-pw")
        assert "hunter2-pw" not in str(exc.value)
        assert str(exc.value) == "Password setup required."

    @pytest.mark.parametrize("token", ["with space", "a\r\nb", "tab\tx", "tok\n", "\u00b2"])
    def test_token_with_whitespace_or_controls_is_refused(self, plugin, token):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = {"access_token": token}
        plugin.session.post.return_value = resp
        with pytest.raises(NetworkError, match="access_token"):
            plugin.login(client_id="abc", password="pw")
        assert not plugin.config.api_token_file.exists()

    def test_huge_content_length_header_is_treated_as_unknown(self):
        resp = MagicMock(spec=requests.Response)
        resp.headers = {"Content-Length": "9" * 25}
        assert ksp._declared_length(resp) is None
        resp.headers = {"Content-Length": "\u00b2"}  # isdigit() but not int()
        assert ksp._declared_length(resp) is None

    def test_nonce_with_trailing_newline_is_refused(self, plugin):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = {"nonce": "ab" * 32 + "\n", "challenge_id": "c1"}
        with patch.object(plugin, "_authenticated_request", return_value=resp):
            with pytest.raises(NetworkError, match="malformed"):
                plugin._request_challenge("https://keys.example.com")

    def test_cache_parent_that_is_a_file_is_refused_and_untouched(self, tmp_path, umask_022):
        from openssl_encrypt.plugins.keyserver.cache import CacheError

        parent = tmp_path / "notadir"
        parent.write_bytes(b"x")
        os.chmod(parent, 0o444)
        with pytest.raises(CacheError, match="not a directory"):
            KeyserverCache(parent / "cache.db")
        assert _mode(parent) == 0o444


class TestChallengeNonceIsValidated:
    @pytest.mark.parametrize(
        "challenge",
        [
            {"nonce": "zz" * 32, "challenge_id": "c1"},
            {"nonce": "ab" * 31, "challenge_id": "c1"},
            {"nonce": "ab" * 32},
            {"nonce": "ab" * 32, "challenge_id": "../x"},
            ["ab" * 32],
        ],
    )
    def test_malformed_challenge_is_refused(self, plugin, challenge):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = challenge
        with patch.object(plugin, "_authenticated_request", return_value=resp):
            with pytest.raises(NetworkError, match="malformed"):
                plugin._request_challenge("https://keys.example.com")

    def test_well_formed_challenge_is_returned(self, plugin):
        resp = MagicMock(spec=requests.Response)
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = {"nonce": "ab" * 32, "challenge_id": "c1"}
        with patch.object(plugin, "_authenticated_request", return_value=resp):
            assert plugin._request_challenge("https://keys.example.com")["nonce"] == "ab" * 32


class TestCacheLocationIsNotFollowed:
    def test_symlinked_cache_path_is_refused_and_target_untouched(self, tmp_path, umask_022):
        from openssl_encrypt.plugins.keyserver.cache import CacheError

        victim = tmp_path / "victim"
        victim.write_bytes(b"not a database")
        os.chmod(victim, 0o644)
        link = tmp_path / "cache.db"
        os.symlink(victim, link)
        with pytest.raises(CacheError):
            KeyserverCache(link)
        assert victim.read_bytes() == b"not a database"
        assert _mode(victim) == 0o644

    @pytest.mark.skipif(os.geteuid() == 0, reason="root owns everything")
    def test_cache_file_owned_by_someone_else_is_refused(self, tmp_path, umask_022):
        from openssl_encrypt.plugins.keyserver.cache import CacheError

        path = tmp_path / "cache.db"
        path.write_bytes(b"")
        fake_stat = os.stat(path)
        with patch("os.fstat") as fstat:
            fstat.return_value = os.stat_result(
                (
                    fake_stat.st_mode,
                    fake_stat.st_ino,
                    fake_stat.st_dev,
                    1,
                    fake_stat.st_uid + 1,
                    fake_stat.st_gid,
                    0,
                    0,
                    0,
                    0,
                )
            )
            with pytest.raises(CacheError, match="not owned"):
                KeyserverCache(path)

    def test_cli_handles_cache_errors(self):
        from openssl_encrypt.modules import crypt_cli

        src = Path(crypt_cli.__file__).read_text(encoding="utf-8")
        assert "except _KsCacheError as exc:" in src
