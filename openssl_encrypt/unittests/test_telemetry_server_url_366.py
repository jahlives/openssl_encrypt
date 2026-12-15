#!/usr/bin/env python3
"""
Regression tests for gitlab#366 — the telemetry server URL must be https.

``TELEMETRY_SERVER_URL`` was taken from the environment as-is and the
uploader attached ``Authorization: Bearer <api key>`` to whatever it was;
``verify=True`` on the request only matters once the scheme is https. A
plain-http (or scheme-less) URL therefore sent the API key in cleartext.
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.plugins.telemetry.telemetry_plugin import (
    TelemetryPluginConfig,
    validate_server_url,
)


class TestValidateServerUrl(unittest.TestCase):
    def test_https_is_accepted_and_normalised(self):
        self.assertEqual(
            validate_server_url("https://telemetry.example.com/"), "https://telemetry.example.com"
        )
        self.assertEqual(
            validate_server_url("https://telemetry.example.com:8443/base/"),
            "https://telemetry.example.com:8443/base",
        )

    def test_underscore_and_port_hosts_are_accepted(self):
        self.assertEqual(
            validate_server_url("https://telemetry_int.corp.example:8443"),
            "https://telemetry_int.corp.example:8443",
        )

    def test_plain_http_to_a_remote_host_is_refused(self):
        for url in ("http://telemetry.example.com", "http://10.0.0.5:8080", "HTTP://x.test"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_server_url(url)

    def test_loopback_http_is_allowed_for_local_development(self):
        for url in ("http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"):
            with self.subTest(url=url):
                self.assertEqual(validate_server_url(url), url)

    def test_other_schemes_and_malformed_values_are_refused(self):
        for url in (
            "telemetry.example.com",
            "ftp://telemetry.example.com",
            "https://",
            "",
            None,
            "https://user:secret@telemetry.example.com",
            "https://telemetry.example.com/?token=x",
            "https://telemetry.example.com/#frag",
            "https://telemetry.exa mple.com",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_server_url(url)

    def test_error_text_does_not_echo_credentials_in_the_url(self):
        with self.assertRaises(ValueError) as ctx:
            validate_server_url("https://user:hunter2@telemetry.example.com")
        self.assertNotIn("hunter2", str(ctx.exception))


class TestConfigAndComponentsEnforceIt(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_config_refuses_http(self):
        with self.assertRaises(ValueError):
            TelemetryPluginConfig(
                server_url="http://telemetry.example.com", buffer_path=self.tmp / "b.db"
            )

    def test_config_accepts_https(self):
        cfg = TelemetryPluginConfig(
            server_url="https://telemetry.example.com/", buffer_path=self.tmp / "b.db"
        )
        self.assertEqual(cfg.server_url, "https://telemetry.example.com")

    def test_environment_http_url_is_refused_at_plugin_construction(self):
        from openssl_encrypt.plugins.telemetry.telemetry_plugin import (
            OpenSSLEncryptTelemetryPlugin,
        )

        with mock.patch.dict(os.environ, {"TELEMETRY_SERVER_URL": "http://evil.example"}):
            with mock.patch(
                "openssl_encrypt.plugins.telemetry.telemetry_plugin.Path.home",
                return_value=self.tmp,
            ):
                with self.assertRaises(ValueError):
                    OpenSSLEncryptTelemetryPlugin()

    def test_uploader_and_key_manager_refuse_a_smuggled_http_url(self):
        from openssl_encrypt.plugins.telemetry.api_key_manager import APIKeyManager
        from openssl_encrypt.plugins.telemetry.uploader import TelemetryUploader

        cfg = mock.Mock(
            server_url="http://evil.example", buffer_path=self.tmp / "b.db", batch_size=10
        )
        with self.assertRaises(ValueError):
            APIKeyManager(cfg)
        with self.assertRaises(ValueError):
            TelemetryUploader(cfg, mock.Mock())

    def test_key_file_is_created_owner_only(self):
        import stat

        from openssl_encrypt.plugins.telemetry.api_key_manager import APIKeyManager

        cfg = mock.Mock(
            server_url="https://telemetry.example.com", buffer_path=self.tmp / "t" / "b.db"
        )
        km = APIKeyManager(cfg)
        km._save_key_data(
            {"client_id": "c", "api_key": "k", "expires": "2099-01-01T00:00:00+00:00"}
        )
        self.assertEqual(stat.S_IMODE(os.stat(km.key_file).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(km.key_file.parent).st_mode), 0o700)

    def test_bearer_token_never_leaves_over_http(self):
        from openssl_encrypt.plugins.telemetry.uploader import TelemetryUploader

        cfg = mock.Mock(
            server_url="https://telemetry.example.com", buffer_path=self.tmp / "b.db", batch_size=10
        )
        km = mock.Mock()
        km.get_api_key.return_value = "api-key-366"
        up = TelemetryUploader(cfg, km)
        up.server_url = "http://evil.example"  # a later mutation must not help either
        with mock.patch("openssl_encrypt.plugins.telemetry.uploader.requests.post") as post:
            with self.assertRaises(ValueError):
                up.upload_batch([{"e": 1}])
        post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
