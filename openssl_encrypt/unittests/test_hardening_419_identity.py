#!/usr/bin/env python3
"""gitlab#419: identity names, identity files and the atomic identity save."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import identity as identity_module
from openssl_encrypt.modules.identity import Identity, validate_identity_name
from openssl_encrypt.modules.key_bundle import _FULL_FINGERPRINT_RE


class TestPatternsEndAtTheEnd(unittest.TestCase):
    """``$`` also matches before a trailing newline; the patterns must not."""

    def test_identity_name_with_a_trailing_newline_is_refused(self):
        validate_identity_name("alice")
        for name in ("alice\n", "alice\n\n", "a\nb"):
            with self.assertRaises(Exception, msg=repr(name)):
                validate_identity_name(name)

    def test_fingerprint_and_algorithm_patterns(self):
        fingerprint = ":".join(["ab"] * 32)
        self.assertTrue(identity_module._IDENTITY_FINGERPRINT_RE.match(fingerprint))
        self.assertFalse(identity_module._IDENTITY_FINGERPRINT_RE.match(fingerprint + "\n"))
        self.assertTrue(identity_module._IDENTITY_ALGORITHM_RE.match("ML-KEM-768"))
        self.assertFalse(identity_module._IDENTITY_ALGORITHM_RE.match("ML-KEM-768\n"))
        self.assertTrue(_FULL_FINGERPRINT_RE.match(fingerprint))
        self.assertFalse(_FULL_FINGERPRINT_RE.match(fingerprint + "\n"))


class TestIdentitySave(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identity = Identity.generate("alice", None, "first passphrase 419")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        self.path = Path(self.tmp) / "alice"

    def _contents(self):
        return {
            name: (self.path / name).read_bytes()
            for name in sorted(os.listdir(self.path))
            if not name.startswith(".")
        }

    def test_public_key_file_is_not_written_through_a_link(self):
        self.identity.save(self.path, "first passphrase 419")
        outside = Path(self.tmp) / "outside"
        outside.write_bytes(b"untouched")
        os.unlink(self.path / "encryption_public.pem")
        os.symlink(outside, self.path / "encryption_public.pem")
        self.identity.save(self.path, "first passphrase 419", overwrite=True)
        self.assertEqual(outside.read_bytes(), b"untouched")
        self.assertFalse(os.path.islink(self.path / "encryption_public.pem"))
        self.assertEqual(
            (self.path / "encryption_public.pem").read_bytes(), self.identity.encryption_public_key
        )

    def test_a_failure_between_the_private_keys_leaves_the_old_identity(self):
        self.identity.save(self.path, "first passphrase 419")
        before = self._contents()
        real = identity_module._encrypt_private_key
        calls = []

        def failing(*args, **kwargs):
            calls.append(kwargs.get("key_purpose", ["encryption", "signing"][len(calls) % 2]))
            if len(calls) == 2:
                raise RuntimeError("token unplugged")
            return real(*args, **kwargs)

        with mock.patch.object(identity_module, "_encrypt_private_key", failing):
            with self.assertRaises(RuntimeError):
                self.identity.save(self.path, "second passphrase 419", overwrite=True)
        self.assertEqual(calls, ["encryption", "signing"])
        self.assertEqual(self._contents(), before)
        self.assertEqual([n for n in os.listdir(self.path) if n.endswith(".tmp")], [])
        loaded = Identity.load(self.path, "first passphrase 419")
        self.assertEqual(loaded.fingerprint, self.identity.fingerprint)

    def test_a_failed_write_leaves_the_old_identity_and_no_siblings(self):
        self.identity.save(self.path, "first passphrase 419")
        before = self._contents()
        real = os.replace

        def no_rename(src, dst, *args, **kwargs):
            raise OSError(28, "No space left on device")

        with mock.patch.object(os, "replace", no_rename):
            with self.assertRaises(OSError):
                self.identity.save(self.path, "second passphrase 419", overwrite=True)
        self.assertIs(os.replace, real)
        self.assertEqual(self._contents(), before)
        self.assertEqual([n for n in os.listdir(self.path) if n.startswith(".")], [])

    def test_change_of_passphrase_round_trip_and_modes(self):
        self.identity.save(self.path, "first passphrase 419")
        self.identity.save(self.path, "second passphrase 419", overwrite=True)
        loaded = Identity.load(self.path, "second passphrase 419")
        self.assertEqual(loaded.fingerprint, self.identity.fingerprint)
        with self.assertRaises(Exception):
            Identity.load(self.path, "first passphrase 419")
        if os.name == "posix":
            mode = lambda name: os.stat(self.path / name).st_mode & 0o777  # noqa: E731
            self.assertEqual(mode("encryption_private.pem"), 0o600)
            self.assertEqual(mode("signing_private.pem"), 0o600)
            self.assertEqual(mode("identity.json"), 0o600)
            self.assertEqual(mode("encryption_public.pem"), 0o644)
            self.assertEqual(mode("signing_public.pem"), 0o644)


if __name__ == "__main__":
    unittest.main()
