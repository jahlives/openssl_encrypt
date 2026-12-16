#!/usr/bin/env python3
"""
Regression tests for gitlab#370 — the remote pepper name is random per
encryption and never replaces an existing blob.

The name used to be ``sha256(abspath(input))[:32]``: encrypting a second file
at the same path replaced the first blob through ``update_pepper`` (making the
first ciphertext undecryptable) and told the server a stable hash of the
client's file path; the description even carried the file's basename.
"""

import base64
import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, encrypt_file

PASSWORD = b"remote-pepper-370"
HASH_CONFIG = {"sha256": 10, "pbkdf2_iterations": 1000}


def _metadata(path):
    with open(path, "rb") as f:
        return json.loads(base64.b64decode(f.read().split(b":", 1)[0]))


class TestRemotePepperName(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pepper370-")
        self.plain = os.path.join(self.tmp, "secret-report.txt")
        with open(self.plain, "wb") as f:
            f.write(b"remote pepper 370\n" * 8)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _encrypt(self, plugin, out):
        with contextlib.redirect_stderr(io.StringIO()):
            encrypt_file(
                self.plain,
                out,
                PASSWORD,
                dict(HASH_CONFIG),
                quiet=True,
                algorithm=EncryptionAlgorithm.AES_GCM,
                pepper_plugin=plugin,
            )

    def test_name_is_random_and_recorded_in_metadata(self):
        plugin = mock.MagicMock()
        out1, out2 = os.path.join(self.tmp, "a.enc"), os.path.join(self.tmp, "b.enc")
        self._encrypt(plugin, out1)
        self._encrypt(plugin, out2)
        names = [c.kwargs["name"] for c in plugin.store_pepper.call_args_list]
        self.assertEqual(len(names), 2)
        self.assertNotEqual(names[0], names[1], "same input path must not reuse a name")
        for name in names:
            self.assertRegex(name, r"^[0-9a-f]{32}$")
        self.assertEqual(_metadata(out1)["encryption"]["pepper_name"], names[0])
        self.assertEqual(_metadata(out2)["encryption"]["pepper_name"], names[1])
        plugin.update_pepper.assert_not_called()

    def test_name_is_not_derived_from_the_path(self):
        import hashlib

        plugin = mock.MagicMock()
        self._encrypt(plugin, os.path.join(self.tmp, "c.enc"))
        name = plugin.store_pepper.call_args.kwargs["name"]
        self.assertNotEqual(
            name, hashlib.sha256(os.path.abspath(self.plain).encode()).hexdigest()[:32]
        )

    def test_description_carries_no_file_name(self):
        plugin = mock.MagicMock()
        self._encrypt(plugin, os.path.join(self.tmp, "d.enc"))
        desc = plugin.store_pepper.call_args.kwargs.get("description", "")
        self.assertNotIn("secret-report", desc)

    def test_existing_name_is_refused_never_replaced(self):
        plugin = mock.MagicMock()
        plugin.store_pepper.side_effect = RuntimeError("Pepper already exists")
        with self.assertRaises(Exception):
            self._encrypt(plugin, os.path.join(self.tmp, "e.enc"))
        plugin.update_pepper.assert_not_called()
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "e.enc")))


if __name__ == "__main__":
    unittest.main()
