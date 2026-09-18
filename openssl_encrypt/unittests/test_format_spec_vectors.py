#!/usr/bin/env python3
"""
FORMAT.md §13 worked vectors (gitlab#305).

Two pins:
1. The reference implementation decrypts every vector under
   testfiles/format_spec/ (and the fixture corpus it also cites).
2. The clean-room decryptor shipped next to the spec
   (docs/examples/cleanroom_decryptor.py), which imports nothing from
   openssl_encrypt and is written from FORMAT.md alone, decrypts the same
   vectors — proof that the document is sufficient.

DO NOT regenerate the vectors to make a failing test pass; a failure means
the on-disk format or the spec drifted.
"""

import hashlib
import importlib.util
import json
import os
import tempfile
import unittest

from openssl_encrypt.modules.crypt_core import decrypt_file

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_DIR = os.path.join(HERE, "testfiles", "format_spec")
CORPUS_DIR = os.path.join(HERE, "testfiles", "format_versions")
CLEANROOM = os.path.join(os.path.dirname(HERE), "docs", "examples", "cleanroom_decryptor.py")

with open(os.path.join(SPEC_DIR, "manifest.json"), "r", encoding="utf-8") as fh:
    MANIFEST = json.load(fh)
PASSWORD = MANIFEST["password"].encode()
with open(os.path.join(SPEC_DIR, MANIFEST["plaintext_file"]), "rb") as fh:
    PLAINTEXT = fh.read()


def _load_cleanroom():
    spec = importlib.util.spec_from_file_location("cleanroom_decryptor", CLEANROOM)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _needs(name):
    """Optional dependencies a vector needs beyond the stdlib + cryptography."""
    if "randomx" in name:
        return "randomx_native"
    if "blake3" in name or "indep_multi" in name or "seq_multi" in name:
        return "blake3"
    return None


class TestFormatSpecVectorsReference(unittest.TestCase):
    """Pin 1: the reference implementation reads every vector."""

    def test_manifest_plaintext_hash(self):
        self.assertEqual(hashlib.sha256(PLAINTEXT).hexdigest(), MANIFEST["plaintext_sha256"])

    def test_reference_decrypts_all_vectors(self):
        for name, info in MANIFEST["vectors"].items():
            with self.subTest(vector=name):
                dep = _needs(name)
                if dep and importlib.util.find_spec(dep) is None:
                    self.skipTest(f"{dep} not installed")
                out = os.path.join(tempfile.mkdtemp(), name + ".out")
                kwargs = {"quiet": True}
                if info.get("second_password"):
                    kwargs["second_password"] = info["second_password"].encode()
                if "armor" in name:
                    from openssl_encrypt.modules.armor import dearmor

                    with open(os.path.join(SPEC_DIR, name + ".enc"), "rb") as fh:
                        raw = dearmor(fh.read())
                    src = os.path.join(tempfile.mkdtemp(), name + ".bin")
                    with open(src, "wb") as fh:
                        fh.write(raw)
                else:
                    src = os.path.join(SPEC_DIR, name + ".enc")
                decrypt_file(src, out, PASSWORD, **kwargs)
                with open(out, "rb") as fh:
                    self.assertEqual(fh.read(), PLAINTEXT)


class TestFormatSpecVectorsCleanRoom(unittest.TestCase):
    """Pin 2: an implementation written from FORMAT.md alone reads the same vectors."""

    @classmethod
    def setUpClass(cls):
        cls.cr = _load_cleanroom()

    def _check(self, path, password, expected, second=None):
        self.assertEqual(self.cr.decrypt_file(path, password, second), expected)

    def test_cleanroom_decrypts_spec_vectors(self):
        for name, info in MANIFEST["vectors"].items():
            with self.subTest(vector=name):
                dep = _needs(name)
                if dep and importlib.util.find_spec(dep) is None:
                    self.skipTest(f"{dep} not installed")
                second = info["second_password"].encode() if info.get("second_password") else None
                self._check(os.path.join(SPEC_DIR, name + ".enc"), PASSWORD, PLAINTEXT, second)

    def test_cleanroom_decrypts_fixture_corpus(self):
        with open(os.path.join(CORPUS_DIR, "plaintext.bin"), "rb") as fh:
            expected = fh.read()
        for name in (
            "v14_default.enc",
            "v13_sequential.enc",
            "v13_independent.enc",
            "v12_streaming.enc",
            "v14_streaming.enc",
            "v11_independent.enc",
            "v9_plain.enc",
        ):
            with self.subTest(vector=name):
                self._check(
                    os.path.join(CORPUS_DIR, name), b"fixture-corpus-password-2026", expected
                )

    def test_cleanroom_decrypts_envelope_password_path(self):
        path = os.path.join(HERE, "testfiles", "recovery_slots", "passphrase.enc")
        self.assertTrue(self.cr.decrypt_file(path, b"1234"))


if __name__ == "__main__":
    unittest.main()
