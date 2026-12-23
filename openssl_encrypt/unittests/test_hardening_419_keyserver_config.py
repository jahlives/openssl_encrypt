#!/usr/bin/env python3
"""gitlab#419: the keyserver configuration file is not written through a link."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.plugins.keyserver import config as ks_config
from openssl_encrypt.plugins.keyserver.config import KeyserverConfig


class TestKeyserverConfigWrite(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ks419-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        patcher = mock.patch.object(ks_config, "keyserver_data_dir", return_value=self.tmp)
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
        self.path = self.tmp / "config.json"

    def test_written_owner_only_and_complete(self):
        self.config.to_file(self.path)
        self.assertEqual(json.loads(self.path.read_text())["servers"], self.config.servers)
        if os.name == "posix":
            self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["config.json"])

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")
    def test_a_link_at_the_name_is_replaced_not_followed(self):
        outside = self.tmp / "outside.txt"
        outside.write_text("untouched")
        os.symlink(outside, self.path)
        self.config.to_file(self.path)
        self.assertEqual(outside.read_text(), "untouched")
        self.assertFalse(os.path.islink(self.path))
        self.assertTrue(json.loads(self.path.read_text())["enabled"])

    def test_a_failed_write_keeps_the_old_file(self):
        self.config.to_file(self.path)
        before = self.path.read_bytes()
        with mock.patch.object(json, "dump", side_effect=OSError(28, "No space left")):
            with self.assertRaises(Exception):
                self.config.to_file(self.path)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["config.json"])

    def test_an_existing_entry_at_the_sibling_name_is_not_removed(self):
        """If the exclusive create fails, the entry is somebody else's: it stays."""
        import secrets

        with mock.patch.object(secrets, "token_hex", return_value="feedfacefeedface"):
            stranger = self.tmp / ".config.json.feedfacefeedface.tmp"
            stranger.write_text("not ours")
            with self.assertRaises(Exception):
                self.config.to_file(self.path)
            self.assertEqual(stranger.read_text(), "not ours")


if __name__ == "__main__":
    unittest.main()
