#!/usr/bin/env python3
"""
Regression tests for gitlab#367 — plugin configuration refuses to store a
credential value in its plaintext JSON.

``PluginConfigManager._basic_validate_config`` only logged a warning for keys
that looked like credentials and stored the value unchanged in
``~/.openssl_encrypt/plugins/<id>/config.json``. The project keeps secrets in
separate owner-only files and references them from configuration
(``*_file`` / ``*_path`` keys); a configuration key that IS a credential is
now refused with a pointer to that convention. Reference-style keys, hashes,
identifiers and non-string values keep working.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from openssl_encrypt.modules.plugin_system.plugin_config import (
    ConfigValidationError,
    PluginConfigManager,
)


class TestCredentialValuesAreRefused(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.manager = PluginConfigManager(self.tmp)

    def _store(self, config):
        self.manager.set_plugin_config("plugin_367", config)
        return self.manager.get_plugin_config("plugin_367")

    def test_credential_keys_are_refused(self):
        for key in (
            "password",
            "passphrase",
            "secret",
            "api_key",
            "apikey",
            "access_token",
            "refresh_token",
            "token",
            "private_key",
            "client_secret",
            "db_password",
            "Auth_Token",
            "credentials",
            "accessToken",
            "clientSecret",
            "api-key",
            "secret_key",
            "signing_key",
            "masterKey",
            "passwords",
            "tokens",
            "api_keys",
        ):
            with self.subTest(key=key):
                with self.assertRaises(ConfigValidationError) as ctx:
                    self._store({key: "hunter2-value-367"})
                self.assertNotIn("hunter2", str(ctx.exception))
                self.assertIn("_file", str(ctx.exception))
        self.assertFalse((self.tmp / "plugin_367" / "config.json").exists())

    def test_reference_style_and_derived_keys_are_allowed(self):
        cfg = {
            "api_token_file": "/home/u/.openssl_encrypt/plugins/x/token",
            "password_file": "/home/u/.openssl_encrypt/plugins/x/password",
            "private_key_path": "/home/u/.ssh/id",
            "password_env": "MY_PASSWORD",
            "token_url": "https://auth.example/token",
            "client_id": "cid-123",
            "key_name": "signing-2026",
            "password_hash": "hash123",
            "require_auth": True,
            "token_ttl": 3600,
            "api_endpoint": "https://example.com/api",
            "username": "user123",
        }
        stored = self._store(cfg)
        for key, value in cfg.items():
            self.assertEqual(stored[key], value)

    def test_empty_credential_value_is_allowed(self):
        # an unset placeholder is not a stored secret
        stored = self._store({"api_key": "", "token": None})
        self.assertEqual(stored["api_key"], "")
        self.assertIsNone(stored["token"])

    def test_nested_credentials_are_refused_too(self):
        with self.assertRaises(ConfigValidationError):
            self._store({"server": {"password": "hunter2-value-367"}})
        with self.assertRaises(ConfigValidationError):
            self._store({"accounts": [{"token": "hunter2-value-367"}]})

    def test_legacy_stored_credential_does_not_lock_the_plugin_out(self):
        # a config.json written before the rule existed: enable/disable must still work
        import json

        plugin_dir = self.tmp / "legacy_367"
        plugin_dir.mkdir()
        (plugin_dir / "config.json").write_text(
            json.dumps({"password": "stored-before-the-rule", "enabled": False})
        )
        manager = PluginConfigManager(self.tmp)
        manager.update_plugin_config("legacy_367", {"enabled": True})
        stored = manager.get_plugin_config("legacy_367")
        self.assertTrue(stored["enabled"])
        self.assertEqual(stored["password"], "stored-before-the-rule")  # kept, not dropped
        with self.assertRaises(ConfigValidationError):
            manager.update_plugin_config("legacy_367", {"api_key": "new-secret"})

    def test_bypass_flag_is_keyword_only_and_not_a_write_path(self):
        with self.assertRaises(TypeError):
            self.manager.set_plugin_config("plugin_367", {"api_key": "x"}, True)

    def test_schema_validated_configs_are_covered_too(self):
        from unittest import mock

        # a schema that accepts anything: the credential rule must still apply
        schema = mock.Mock()
        schema.validate = lambda config: dict(config)
        self.manager.register_plugin_schema("schema_367", schema)
        with self.assertRaises(ConfigValidationError):
            self.manager.set_plugin_config(
                "schema_367", {"api_key": "hunter2-value-367", "name": "n"}
            )
        self.assertEqual(self.manager.set_plugin_config("schema_367", {"name": "n"}), None)

    def test_public_key_and_key_names_are_allowed(self):
        stored = self._store({"public_key": "ssh-ed25519 AAAA", "keystore": "/x", "key_name": "k"})
        self.assertEqual(stored["public_key"], "ssh-ed25519 AAAA")

    def test_update_path_is_covered(self):
        self._store({"api_endpoint": "https://example.com/api"})
        with self.assertRaises(ConfigValidationError):
            self.manager.update_plugin_config("plugin_367", {"api_key": "hunter2-value-367"})
        self.assertNotIn("api_key", self.manager.get_plugin_config("plugin_367"))


if __name__ == "__main__":
    unittest.main()
