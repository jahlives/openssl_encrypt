#!/usr/bin/env python3
"""
Regression tests for the CLI side of gitlab#374 — ``keyserver login`` takes
the account password from ``--password-file`` or an interactive prompt (never
argv), stores it only with ``--remember-password``, and shows the client id
abbreviated (it alone yields tokens).
"""

import os
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli
from openssl_encrypt.modules.crypt_cli_subparser import build_subparser


class TestLoginFlags(unittest.TestCase):
    def test_login_subparser_has_the_new_flags(self):
        parser = build_subparser()
        args = parser.parse_args(
            ["keyserver", "login", "cid-123", "--password-file", "/x/pw", "--remember-password"]
        )
        self.assertEqual(args.keyserver_password_file, "/x/pw")
        self.assertTrue(args.remember_password)
        args = parser.parse_args(["keyserver", "login", "cid-123"])
        self.assertIsNone(args.keyserver_password_file)
        self.assertFalse(args.remember_password)

    def test_password_file_first_line_is_used(self):
        import argparse

        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("s3cret-pass\nsecond line ignored\n")
        self.addCleanup(os.unlink, f.name)
        ns = argparse.Namespace(keyserver_password_file=f.name)
        self.assertEqual(crypt_cli._keyserver_login_password(ns), "s3cret-pass")
        self.assertIsNone(crypt_cli._keyserver_login_password(argparse.Namespace()))

    def test_empty_or_unreadable_password_file_exits(self):
        import argparse
        import contextlib
        import io

        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            pass
        self.addCleanup(os.unlink, f.name)
        for path in (f.name, os.path.join(tempfile.gettempdir(), "does-not-exist-374")):
            with self.subTest(path=path):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        crypt_cli._keyserver_login_password(
                            argparse.Namespace(keyserver_password_file=path)
                        )

    def test_saved_password_file_is_owner_only_from_creation(self):
        import stat

        from openssl_encrypt.modules import file_permissions
        from openssl_encrypt.plugins.keyserver.config import KeyserverConfig

        tmp = tempfile.mkdtemp(prefix="ks374-")
        self.addCleanup(__import__("shutil").rmtree, tmp, ignore_errors=True)
        cfg = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            api_token_file=os.path.join(tmp, "token"),
            refresh_token_file=os.path.join(tmp, "refresh"),
            password_file=os.path.join(tmp, "password"),
        )
        with mock.patch.object(
            file_permissions, "create_secure_file", wraps=file_permissions.create_secure_file
        ) as spy:
            cfg.save_password("hunter2-374")
        self.assertTrue(spy.called, "the password sink must use the secure-create helper")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(tmp, "password")).st_mode), 0o600)
        self.assertEqual(cfg.load_password(), "hunter2-374")

    def test_token_files_are_owner_only_from_creation(self):
        import stat

        from openssl_encrypt.modules import file_permissions
        from openssl_encrypt.plugins.keyserver.config import KeyserverConfig

        tmp = tempfile.mkdtemp(prefix="ks374t-")
        self.addCleanup(__import__("shutil").rmtree, tmp, ignore_errors=True)
        cfg = KeyserverConfig(
            enabled=True,
            servers=["https://keyserver.example.com"],
            api_token_file=os.path.join(tmp, "d", "token"),
            refresh_token_file=os.path.join(tmp, "d", "refresh"),
            password_file=os.path.join(tmp, "d", "password"),
        )
        with mock.patch.object(
            file_permissions, "create_secure_file", wraps=file_permissions.create_secure_file
        ) as spy:
            cfg.save_api_token("access-374")
            cfg.save_refresh_token("refresh-374")
        self.assertEqual(spy.call_count, 2)
        for name in ("token", "refresh"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(tmp, "d", name)).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(tmp, "d")).st_mode), 0o700)
        self.assertEqual(cfg.load_api_token(), "access-374")
        self.assertEqual(cfg.load_refresh_token(), "refresh-374")

    def test_world_readable_password_file_warns(self):
        import argparse
        import contextlib
        import io

        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("pw-374\n")
        self.addCleanup(os.unlink, f.name)
        os.chmod(f.name, 0o644)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            value = crypt_cli._keyserver_login_password(
                argparse.Namespace(keyserver_password_file=f.name)
            )
        self.assertEqual(value, "pw-374")
        self.assertIn("readable by other users", err.getvalue())


if __name__ == "__main__":
    unittest.main()
