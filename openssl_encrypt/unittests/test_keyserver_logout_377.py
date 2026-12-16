#!/usr/bin/env python3
"""
Regression tests for gitlab#377 — ``keyserver logout`` and the "do not
remember means forget" rule for ``keyserver login``.

Before this fix only ``clear-token`` existed and it deleted the access token
alone: ``KeyserverConfig.clear_refresh_token()`` and ``clear_password()`` were
reachable from no CLI path, so an account password stored in cleartext by a
pre-gitlab#374 build stayed on disk forever (``login()`` keeps using it as the
fallback credential after the refresh token).

Review round: the credential files are shredded, must be regular files inside
the keyserver data directory (a symlink is refused, never followed; a
config.json pointing elsewhere is refused at load), ``logout`` works without
``requests`` and with an unloadable config.json, and every failure is exit 1.

The network is never touched: the plugin's ``requests`` session is replaced
by a MagicMock exactly as openssl_encrypt/plugins/keyserver/unittests do.
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli
from openssl_encrypt.modules.crypt_cli_subparser import build_subparser
from openssl_encrypt.plugins.keyserver import config as ks_config
from openssl_encrypt.plugins.keyserver.config import ConfigError, KeyserverConfig
from openssl_encrypt.plugins.keyserver.keyserver_plugin import KeyserverPlugin

CLIENT_ID = "cd94f345a0067203e01212fb4fa9ff8b"
KS_PKG = "openssl_encrypt.plugins.keyserver"
# The production containment check, captured at import (before the conftest
# seam relaxes it for temp paths): the tests below exercise the real rule.
_STRICT_REQUIRE = ks_config._require_inside_data_dir


def _login_ok():
    response = mock.MagicMock()
    response.status_code = 200
    response.json.return_value = {
        "client_id": CLIENT_ID,
        "access_token": "access-377",
        "refresh_token": "refresh-377",
        "expires_at": "2026-12-31T00:00:00Z",
        "token_type": "Bearer",
    }
    return response


def _run_handler(args):
    """Run the real handler; capture stderr/stdout and the exit code."""
    from openssl_encrypt.modules import json_output

    json_output.reset_emitted()
    err, out = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
        try:
            crypt_cli.handle_keyserver_command(args)
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, err.getvalue(), out.getvalue()


class _Harness(unittest.TestCase):
    """Real KeyserverConfig on tmp files, real handler, mocked plugin network.

    The keyserver data directory is this test's temp dir, so the containment
    rule is exercised for real (not just relaxed to the temp root).
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ks377-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        for patcher in (
            mock.patch.object(ks_config, "keyserver_data_dir", return_value=self.tmp),
            mock.patch.object(ks_config, "_require_inside_data_dir", _STRICT_REQUIRE),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.config = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=self.tmp / "cache.db",
            api_token_file=self.tmp / "token",
            refresh_token_file=self.tmp / "refresh_token",
            password_file=self.tmp / "password",
        )
        self.posts = []

        def _fake_plugin(cfg):
            plugin = KeyserverPlugin(cfg)
            plugin.session = mock.MagicMock()
            plugin.session.post.return_value = _login_ok()
            self.posts.append(plugin.session.post)
            return plugin

        self._fake_plugin = _fake_plugin

    # -- helpers -----------------------------------------------------------

    def store_all(self):
        self.config.save_api_token("access-old")
        self.config.save_refresh_token("refresh-old")
        self.config.save_password("hunter2-377")

    def stored(self):
        """Which of the three credential files currently exist."""
        return {
            name: (self.tmp / fname).exists()
            for name, fname in (
                ("access", "token"),
                ("refresh", "refresh_token"),
                ("password", "password"),
            )
        }

    def run_cli(self, *tail, patch_from_file=True):
        """Drive ``keyserver <tail>`` through the real parser and handler."""
        args = build_subparser().parse_args(["keyserver", *tail])
        with contextlib.ExitStack() as stack:
            if patch_from_file:
                stack.enter_context(
                    mock.patch(f"{KS_PKG}.KeyserverConfig.from_file", return_value=self.config)
                )
            stack.enter_context(
                mock.patch(f"{KS_PKG}.KeyserverPlugin", side_effect=self._fake_plugin)
            )
            return _run_handler(args)


class TestLogout(_Harness):
    def test_logout_removes_access_refresh_and_password(self):
        self.store_all()
        code, err, out = self.run_cli("logout")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.stored(), {"access": False, "refresh": False, "password": False})
        # the user is told what went away
        low = err.lower()
        self.assertIn("access token", low)
        self.assertIn("refresh token", low)
        self.assertIn("password", low)
        self.assertEqual(out, "", "no stdout document without --json")

    def test_keep_password_retains_only_the_password(self):
        self.store_all()
        code, err, _ = self.run_cli("logout", "--keep-password")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.stored(), {"access": False, "refresh": False, "password": True})
        self.assertEqual(self.config.load_password(), "hunter2-377")
        self.assertIn("kept", err.lower())

    def test_logout_is_idempotent_when_nothing_is_stored(self):
        self.assertEqual(self.stored(), {"access": False, "refresh": False, "password": False})
        code, err, _ = self.run_cli("logout")
        self.assertEqual(code, 0, err)
        self.assertNotIn("✗", err)
        self.assertIn("nothing", err.lower())
        # and a second time after a real logout
        self.store_all()
        self.run_cli("logout")
        code, err, _ = self.run_cli("logout")
        self.assertEqual(code, 0, err)
        self.assertNotIn("✗", err)

    def test_logout_json_reports_each_credential(self):
        self.store_all()
        code, err, out = self.run_cli("logout", "--json")
        self.assertEqual(code, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual(
            doc["data"],
            {"access_token": "removed", "refresh_token": "removed", "password": "removed"},
        )
        # secrets never appear anywhere
        for secret in ("access-old", "refresh-old", "hunter2-377"):
            self.assertNotIn(secret, out)
            self.assertNotIn(secret, err)

        code, err, out = self.run_cli("logout", "--json", "--keep-password")
        self.assertEqual(code, 0, err)
        self.assertEqual(
            json.loads(out)["data"],
            {"access_token": "absent", "refresh_token": "absent", "password": "absent"},
        )
        self.config.save_password("hunter2-377")
        _, _, out = self.run_cli("logout", "--json", "--keep-password")
        self.assertEqual(json.loads(out)["data"]["password"], "kept")

    def test_logout_works_with_the_plugin_disabled_and_without_network(self):
        """Removing local credentials must not depend on plugin state or a server."""
        self.store_all()
        self.config.enabled = False
        code, err, _ = self.run_cli("logout")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.stored(), {"access": False, "refresh": False, "password": False})
        self.assertEqual(self.posts, [], "logout must not construct the network plugin")

    def test_logout_leaves_config_and_cache_untouched(self):
        self.store_all()
        config_path = self.tmp / "config.json"
        self.config.to_file(config_path)
        (self.tmp / "cache.db").write_bytes(b"sqlite-ish")
        code, err, _ = self.run_cli("logout")
        self.assertEqual(code, 0, err)
        self.assertTrue(config_path.exists())
        self.assertEqual((self.tmp / "cache.db").read_bytes(), b"sqlite-ish")
        self.assertEqual(self.stored(), {"access": False, "refresh": False, "password": False})

    def test_credential_file_is_overwritten_before_removal(self):
        """F1: shred-then-unlink -- the shred helper is driven for each file."""
        from openssl_encrypt.modules import crypt_utils

        self.store_all()
        with mock.patch.object(
            crypt_utils, "secure_shred_file", wraps=crypt_utils.secure_shred_file
        ) as spy:
            code, err, _ = self.run_cli("logout")
        self.assertEqual(code, 0, err)
        shredded = sorted(os.path.basename(c.args[0]) for c in spy.call_args_list)
        self.assertEqual(shredded, ["password", "refresh_token", "token"])
        for c in spy.call_args_list:
            self.assertEqual(c.args[1], 1)
            self.assertTrue(c.kwargs.get("quiet"))
        self.assertEqual(self.stored(), {"access": False, "refresh": False, "password": False})


class TestLogoutFailures(_Harness):
    def test_one_failing_credential_is_exit_1_but_the_others_are_removed(self):
        self.store_all()
        boom = ConfigError("Failed to delete refresh token: disk on fire")
        with mock.patch.object(self.config, "clear_refresh_token", side_effect=boom):
            code, err, out = self.run_cli("logout")
        self.assertEqual(code, 1)
        self.assertIn("✗ Failed to remove refresh token", err)
        self.assertEqual(out, "")
        # the loop did not stop at the failure
        self.assertEqual(self.stored(), {"access": False, "refresh": True, "password": False})

    def test_failure_in_json_mode_is_one_error_document_without_secrets(self):
        self.store_all()
        boom = ConfigError("Failed to delete refresh token: disk on fire")
        with mock.patch.object(self.config, "clear_refresh_token", side_effect=boom):
            code, err, out = self.run_cli("logout", "--json")
        self.assertEqual(code, 1)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1, out)
        doc = json.loads(lines[0])
        self.assertEqual(doc["status"], "error")
        self.assertIn("refresh token", doc["error"]["message"].lower())
        for secret in ("access-old", "refresh-old", "hunter2-377"):
            self.assertNotIn(secret, out)
            self.assertNotIn(secret, err)

    def test_symlinked_credential_file_is_refused_and_its_target_kept(self):
        victim = self.tmp / "victim"
        victim.write_text("precious")
        self.config.save_api_token("access-old")
        os.symlink(victim, self.tmp / "password")
        code, err, out = self.run_cli("logout", "--json")
        self.assertEqual(code, 1)
        doc = json.loads(out)
        self.assertEqual(doc["status"], "error")
        self.assertIn("not a regular file", doc["error"]["message"])
        self.assertEqual(victim.read_text(), "precious", "the link target must not be touched")
        self.assertTrue(os.path.islink(self.tmp / "password"), "the link is refused, not unlinked")
        self.assertFalse((self.tmp / "token").exists(), "regular files are still removed")

    def test_dangling_symlink_is_an_error_not_absent(self):
        os.symlink(self.tmp / "nowhere", self.tmp / "refresh_token")
        code, err, out = self.run_cli("logout", "--json")
        self.assertEqual(code, 1)
        self.assertIn("refresh token", json.loads(out)["error"]["message"].lower())
        self.assertTrue(os.path.islink(self.tmp / "refresh_token"))

    def test_clear_token_failure_is_exit_1_and_sanitized(self):
        boom = ConfigError("Failed to delete API token: \x1b[31mred\x1b[0m")
        with mock.patch.object(self.config, "clear_api_token", side_effect=boom):
            code, err, _ = self.run_cli("clear-token")
        self.assertEqual(code, 1)
        self.assertIn("Failed to delete API token", err)
        self.assertNotIn("\x1b", err)


class TestCredentialPathContainment(_Harness):
    """B1: credential paths must resolve inside the keyserver data directory."""

    def setUp(self):
        super().setUp()
        self.outside = Path(tempfile.mkdtemp(prefix="ks377-outside-")).resolve()
        self.addCleanup(shutil.rmtree, self.outside, ignore_errors=True)

    def _config(self, **overrides):
        kwargs = dict(
            enabled=True,
            servers=["https://keyserver.example.com"],
            cache_path=self.tmp / "cache.db",
            api_token_file=self.tmp / "token",
            refresh_token_file=self.tmp / "refresh_token",
            password_file=self.tmp / "password",
        )
        kwargs.update(overrides)
        return KeyserverConfig(**kwargs)

    def test_validate_refuses_a_path_outside_the_data_dir(self):
        for attr in ("api_token_file", "refresh_token_file", "password_file"):
            with self.subTest(attr=attr):
                with self.assertRaises(ConfigError) as ctx:
                    self._config(**{attr: self.outside / "x"})
                self.assertIn("inside the keyserver data directory", str(ctx.exception))
        self.assertFalse((self.outside / "x").exists())

    def test_validate_refuses_credential_paths_naming_the_plugins_own_files(self):
        for name in ("config.json", "cache.db"):
            with self.subTest(name=name):
                with self.assertRaises(ConfigError) as ctx:
                    self._config(password_file=self.tmp / name)
                self.assertIn(name, str(ctx.exception))

    def test_validate_refuses_two_credentials_in_one_file(self):
        with self.assertRaises(ConfigError):
            self._config(refresh_token_file=self.tmp / "token")

    def test_validate_refuses_a_symlinked_parent(self):
        os.symlink(self.outside, self.tmp / "link")
        with self.assertRaises(ConfigError):
            self._config(password_file=self.tmp / "link" / "password")

    def test_from_file_refuses_a_config_pointing_outside(self):
        config_path = self.tmp / "config.json"
        self._config().to_file(config_path)
        data = json.loads(config_path.read_text())
        data["password_file"] = str(self.outside / "password")
        config_path.write_text(json.dumps(data))
        with self.assertRaises(ConfigError):
            KeyserverConfig.from_file(config_path)

    def test_from_file_warns_when_config_is_writable_by_others(self):
        config_path = self.tmp / "config.json"
        self._config().to_file(config_path)
        os.chmod(config_path, 0o666)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            KeyserverConfig.from_file(config_path)
        self.assertIn("writable by other users", err.getvalue())
        os.chmod(config_path, 0o600)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            KeyserverConfig.from_file(config_path)
        self.assertNotIn("writable by other users", err.getvalue())

    def test_the_clear_helpers_refuse_a_path_outside_even_if_constructed(self):
        cfg = self._config()
        cfg.password_file = self.outside / "password"  # bypasses __post_init__
        (self.outside / "password").write_text("x")
        with self.assertRaises(ConfigError):
            cfg.clear_password()
        self.assertTrue((self.outside / "password").exists())


class TestClearTokenUnchanged(_Harness):
    def test_clear_token_leaves_refresh_token_and_password(self):
        self.store_all()
        code, err, _ = self.run_cli("clear-token")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.stored(), {"access": False, "refresh": True, "password": True})

    def test_clear_token_help_points_at_logout(self):
        parser = build_subparser()
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            with self.assertRaises(SystemExit):
                parser.parse_args(["keyserver", "--help"])
        help_text = text.getvalue()
        self.assertIn("logout", help_text)
        # the clear-token line itself refers to logout
        line = next(ln for ln in help_text.splitlines() if "clear-token" in ln)
        self.assertIn("logout", line)


class TestLoginForgetsUnlessRemembered(_Harness):
    def test_login_without_remember_password_forgets_a_stored_password(self):
        # a pre-gitlab#374 build left the account password behind; no refresh
        # token is stored, so login() uses that password as its credential
        self.config.save_password("hunter2-377")
        code, err, _ = self.run_cli("login", CLIENT_ID)
        self.assertEqual(code, 0, err)
        self.assertIn("Login successful", err)
        body = self.posts[0].call_args[1]["json"]
        self.assertEqual(body, {"client_id": CLIENT_ID, "password": "hunter2-377"})
        self.assertEqual(self.stored(), {"access": True, "refresh": True, "password": False})
        self.assertIn("password", err.lower())
        self.assertNotIn("hunter2-377", err)

    def test_login_with_remember_password_keeps_it(self):
        self.config.save_password("hunter2-377")
        code, err, _ = self.run_cli("login", CLIENT_ID, "--remember-password")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.stored(), {"access": True, "refresh": True, "password": True})
        self.assertEqual(self.config.load_password(), "hunter2-377")

    def test_login_without_a_stored_password_still_succeeds(self):
        code, err, _ = self.run_cli("login", CLIENT_ID)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.stored(), {"access": True, "refresh": True, "password": False})

    def test_login_via_refresh_token_does_not_forget_the_password(self):
        """F2: no password was verified on the refresh path, so none is forgotten."""
        self.config.save_refresh_token("refresh-old")
        self.config.save_password("hunter2-377")
        code, err, _ = self.run_cli("login", CLIENT_ID)
        self.assertEqual(code, 0, err)
        self.assertTrue(self.posts[0].call_args[0][0].endswith("/api/v1/keys/refresh"))
        self.assertEqual(self.posts[0].call_count, 1, "no credential login happened")
        self.assertEqual(self.stored(), {"access": True, "refresh": True, "password": True})
        self.assertEqual(self.config.load_password(), "hunter2-377")

    def test_server_cannot_spoof_the_refreshed_marker(self):
        """A credential login whose server body carries ``refreshed`` still forgets."""
        self.config.save_password("hunter2-377")
        ok = _login_ok()
        ok.json.return_value["refreshed"] = True
        real_fake_plugin = self._fake_plugin

        def _spoofing_plugin(cfg):
            plugin = real_fake_plugin(cfg)
            plugin.session.post.return_value = ok
            return plugin

        self._fake_plugin = _spoofing_plugin
        code, err, _ = self.run_cli("login", CLIENT_ID)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.stored()["password"], False)

    def test_failing_forget_step_is_a_warning_not_a_failed_login(self):
        """F4: any exception from clear_password() leaves the login successful."""
        self.config.save_password("hunter2-377")
        with mock.patch.object(self.config, "clear_password", side_effect=RuntimeError("fs")):
            code, err, _ = self.run_cli("login", CLIENT_ID)
        self.assertEqual(code, 0, err)
        self.assertIn("Login successful", err)
        self.assertIn("Warning: could not remove the stored account password", err)
        self.assertNotIn("Login failed", err)

    def test_remember_password_help_states_the_rule(self):
        parser = build_subparser()
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            with self.assertRaises(SystemExit):
                parser.parse_args(["keyserver", "login", "--help"])
        help_text = text.getvalue()
        self.assertIn("removed", help_text)
        self.assertIn("refresh token", help_text)


class TestLogoutWithoutThePluginStack(unittest.TestCase):
    """B2: logout must work when the plugin cannot be built or configured.

    HOME points at a temp dir so the real default paths (and the real data
    directory containment) are exercised; the test does not patch the
    data-dir helper.
    """

    MODULES = (KS_PKG, f"{KS_PKG}.config", f"{KS_PKG}.cache", f"{KS_PKG}.keyserver_plugin")

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="ks377-home-")).resolve()
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        env = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        env.start()
        self.addCleanup(env.stop)
        self.data_dir = self.home / ".openssl_encrypt" / "plugins" / "keyserver"

    def _default_paths(self):
        return {
            name: self.data_dir / fname
            for name, fname in (
                ("access", "token"),
                ("refresh", "refresh_token"),
                ("password", "password"),
            )
        }

    def _store_defaults(self, config_cls):
        cfg = config_cls()
        cfg.save_api_token("access-old")
        cfg.save_refresh_token("refresh-old")
        cfg.save_password("hunter2-377")
        for p in self._default_paths().values():
            self.assertTrue(p.exists(), p)

    @contextlib.contextmanager
    def _without_requests(self):
        """Fresh keyserver modules in a process where ``import requests`` fails."""
        saved = {name: sys.modules.get(name) for name in self.MODULES + ("requests",)}
        for name in self.MODULES:
            sys.modules.pop(name, None)
        sys.modules["requests"] = None  # ImportError on import
        try:
            yield
        finally:
            for name in self.MODULES + ("requests",):
                sys.modules.pop(name, None)
                if saved[name] is not None:
                    sys.modules[name] = saved[name]

    def test_logout_removes_credentials_when_requests_is_missing(self):
        import importlib

        with self._without_requests():
            fresh_config = importlib.import_module(f"{KS_PKG}.config")
            with self.assertRaises(ImportError):
                importlib.import_module(f"{KS_PKG}.keyserver_plugin")
            self._store_defaults(fresh_config.KeyserverConfig)

            args = build_subparser().parse_args(["keyserver", "logout"])
            code, err, out = _run_handler(args)
        self.assertEqual(code, 0, err)
        self.assertIn("Logged out", err)
        for p in self._default_paths().values():
            self.assertFalse(p.exists(), p)

    def test_other_actions_without_requests_exit_1_not_0(self):
        with self._without_requests():
            args = build_subparser().parse_args(["keyserver", "login", CLIENT_ID])
            code, err, out = _run_handler(args)
            self.assertEqual(code, 1)
            self.assertIn("not available", err)
            self.assertEqual(out, "")

            args = build_subparser().parse_args(["keyserver", "status", "--json"])
            code, err, out = _run_handler(args)
            self.assertEqual(code, 1)
            doc = json.loads(out)
            self.assertEqual(doc["status"], "error")
            self.assertIn("not available", doc["error"]["message"])

    def test_logout_with_an_unloadable_config_falls_back_to_default_paths(self):
        self._store_defaults(KeyserverConfig)
        (self.data_dir / "config.json").write_text("{not json")
        args = build_subparser().parse_args(["keyserver", "logout"])
        code, err, out = _run_handler(args)
        self.assertEqual(code, 0, err)
        self.assertIn("could not be loaded", err)
        self.assertIn("Logged out", err)
        for p in self._default_paths().values():
            self.assertFalse(p.exists(), p)
        self.assertTrue((self.data_dir / "config.json").exists(), "config.json is not touched")

    def test_unreadable_config_logout_warns_about_custom_locations(self):
        self._store_defaults(KeyserverConfig)
        (self.data_dir / "config.json").write_text("{not json")
        code, err, _ = _run_handler(build_subparser().parse_args(["keyserver", "logout"]))
        self.assertEqual(code, 0, err)
        self.assertIn("custom locations", err)
        args = build_subparser().parse_args(["keyserver", "logout", "--json"])
        code, err, out = _run_handler(args)
        self.assertEqual(code, 0, err)
        self.assertIn("custom locations", json.loads(out)["data"]["warning"])

    def _refused_config_with_a_custom_password_file(self):
        """A configuration an older build could have written: the password file
        lives outside the data directory, which from_file() now refuses."""
        self._store_defaults(KeyserverConfig)
        # the conftest seam accepts temp paths; these tests need the real rule
        strict = mock.patch.object(ks_config, "_require_inside_data_dir", _STRICT_REQUIRE)
        strict.start()
        self.addCleanup(strict.stop)
        outside = self.home / "elsewhere"
        outside.mkdir()
        custom = outside / "ks-password"
        custom.write_text("hunter2-custom-377")
        (self.data_dir / "config.json").write_text(json.dumps({"password_file": str(custom)}))
        return custom

    def test_logout_does_not_claim_success_while_a_configured_file_remains(self):
        custom = self._refused_config_with_a_custom_password_file()
        code, err, _ = _run_handler(build_subparser().parse_args(["keyserver", "logout"]))
        self.assertEqual(code, 1, err)
        self.assertIn(str(custom), err)
        self.assertIn("NOT removed", err)
        self.assertNotIn("hunter2", err)
        # the default-location credentials are still removed ...
        for p in self._default_paths().values():
            self.assertFalse(p.exists(), p)
        # ... and the file outside the data directory is never touched
        self.assertEqual(custom.read_text(), "hunter2-custom-377")

    def test_logout_json_reports_the_remaining_file_as_an_error(self):
        custom = self._refused_config_with_a_custom_password_file()
        args = build_subparser().parse_args(["keyserver", "logout", "--json"])
        code, err, out = _run_handler(args)
        self.assertEqual(code, 1, err)
        document = json.loads(out)
        self.assertEqual(document["status"], "error")
        self.assertIn(str(custom), json.dumps(document))
        self.assertNotIn("hunter2", out + err)
        self.assertEqual(custom.read_text(), "hunter2-custom-377")

    def test_keep_password_does_not_complain_about_a_custom_password_file(self):
        self._refused_config_with_a_custom_password_file()
        args = build_subparser().parse_args(["keyserver", "logout", "--keep-password"])
        code, err, _ = _run_handler(args)
        self.assertEqual(code, 0, err)
        # ... and does not report the password as absent while that file exists
        (self.data_dir / "password").unlink(missing_ok=True)
        args = build_subparser().parse_args(["keyserver", "logout", "--keep-password", "--json"])
        code, err, out = _run_handler(args)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["data"]["password"], "kept")

    def test_a_configured_path_that_no_longer_exists_is_not_an_error(self):
        custom = self._refused_config_with_a_custom_password_file()
        custom.unlink()
        code, err, _ = _run_handler(build_subparser().parse_args(["keyserver", "logout"]))
        self.assertEqual(code, 0, err)

    def test_login_with_an_unloadable_config_still_exits_1(self):
        (self.data_dir).mkdir(parents=True, exist_ok=True)
        (self.data_dir / "config.json").write_text("{not json")
        args = build_subparser().parse_args(["keyserver", "login", CLIENT_ID])
        code, err, _ = _run_handler(args)
        self.assertEqual(code, 1)
        self.assertIn("Failed to load keyserver configuration", err)


class TestLogoutParser(unittest.TestCase):
    def test_logout_flags(self):
        parser = build_subparser()
        args = parser.parse_args(["keyserver", "logout"])
        self.assertEqual(args.keyserver_action, "logout")
        self.assertFalse(getattr(args, "keep_password", False))
        self.assertFalse(getattr(args, "json", False))
        args = parser.parse_args(["keyserver", "logout", "--keep-password", "--json"])
        self.assertTrue(args.keep_password)
        self.assertTrue(args.json)

    def test_existing_subcommands_are_untouched(self):
        """GUI argv contract: no rename of existing keyserver subcommands/options."""
        parser = build_subparser()
        parser.parse_args(["keyserver", "clear-token"])
        args = parser.parse_args(
            ["keyserver", "login", CLIENT_ID, "--password-file", "/x", "--remember-password"]
        )
        self.assertEqual(args.keyserver_password_file, "/x")
        self.assertTrue(args.remember_password)

    def test_package_exposes_the_plugin_lazily_with_the_import_error_contract(self):
        import importlib

        pkg = importlib.import_module(KS_PKG)
        self.assertIs(pkg.KeyserverPlugin, KeyserverPlugin)
        with self.assertRaises(AttributeError):
            getattr(pkg, "NoSuchThing")


if __name__ == "__main__":
    unittest.main()
