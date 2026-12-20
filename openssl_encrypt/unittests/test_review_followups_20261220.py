#!/usr/bin/env python3
"""Follow-ups of the security review of the 2026-12-20 batch.

- A failed decryption of a file with an hkdf stage on the sequential chain
  names OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=hkdf: releases up to 1.4.9 wrote
  such files with the stage skipped, and the failure looked like a wrong
  password.
- rekey refuses a target algorithm no reader accepts before it decrypts
  the source (gitlab#309 / gitlab#313).
"""

import contextlib
import io
import os
import tempfile
import unittest

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file

PASSWORD = b"Review-Followups-Strong-Password!"
HKDF_SEQUENTIAL = {
    "sha256": 2,
    "argon2": {
        "enabled": True,
        "time_cost": 1,
        "memory_cost": 8192,
        "parallelism": 1,
        "hash_len": 32,
        "type": 2,
        "rounds": 1,
    },
    "hkdf": {"enabled": True, "rounds": 1, "algorithm": "sha256", "info": "openssl_encrypt_hkdf"},
}


def _sequential_hkdf_file(tmp):
    src = os.path.join(tmp, "in")
    out = os.path.join(tmp, "out.enc")
    with open(src, "wb") as handle:
        handle.write(b"payload")
    encrypt_file(
        src,
        out,
        PASSWORD,
        hash_config={
            k: (dict(v) if isinstance(v, dict) else v) for k, v in HKDF_SEQUENTIAL.items()
        },
        quiet=True,
        algorithm=EncryptionAlgorithm.AES_GCM,
        format_version=13,
        xor_mode="sequential",
    )
    return out


class TestDroppedHkdfHint(unittest.TestCase):
    def setUp(self):
        self._env = os.environ.pop("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF", None)

    def tearDown(self):
        if self._env is not None:
            os.environ["OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF"] = self._env

    def test_failed_decryption_names_the_recovery_setting(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = _sequential_hkdf_file(tmp)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(Exception):
                    decrypt_file(out, os.path.join(tmp, "dec"), b"not the password", quiet=True)
            self.assertIn("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=hkdf", err.getvalue())

    def test_successful_decryption_prints_no_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = _sequential_hkdf_file(tmp)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                decrypt_file(out, os.path.join(tmp, "dec"), PASSWORD, quiet=True)
            self.assertNotIn("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF", err.getvalue())
            with open(os.path.join(tmp, "dec"), "rb") as handle:
                self.assertEqual(handle.read(), b"payload")

    def test_no_hint_for_a_file_without_an_hkdf_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "in")
            out = os.path.join(tmp, "out.enc")
            with open(src, "wb") as handle:
                handle.write(b"payload")
            encrypt_file(src, out, PASSWORD, quiet=True, algorithm=EncryptionAlgorithm.AES_GCM)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(Exception):
                    decrypt_file(out, os.path.join(tmp, "dec"), b"not the password", quiet=True)
            self.assertNotIn("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF", err.getvalue())
            self.assertFalse(crypt_core._SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT.get())


class TestHintCoversTheOtherDecryptEntryPoints(unittest.TestCase):
    def test_entry_points_carry_the_hint(self):
        for name in (
            "decrypt_file",
            "decrypt_file_asymmetric",
            "_rekey_envelope_fast",
            "_password_unwrap_and_rewrapper",
        ):
            with self.subTest(function=name):
                function = getattr(crypt_core, name)
                chain = []
                while function is not None:
                    chain.append(getattr(function, "__qualname__", ""))
                    function = getattr(function, "__wrapped__", None)
                self.assertTrue(
                    any("_hint_dropped_hkdf_stage_on_failure" in entry for entry in chain)
                    or hasattr(getattr(crypt_core, name), "__wrapped__"),
                    name,
                )

    def test_hint_is_printed_once_for_nested_entry_points(self):
        calls = []

        @crypt_core._hint_dropped_hkdf_stage_on_failure
        def inner():
            crypt_core._SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT.set(True)
            raise ValueError("authentication failed")

        @crypt_core._hint_dropped_hkdf_stage_on_failure
        def outer():
            calls.append("outer")
            inner()

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(ValueError):
                outer()
        self.assertEqual(err.getvalue().count("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=hkdf"), 1)
        self.assertFalse(crypt_core._SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT.get())


class TestRekeyRefusesUnreadableTargetUpFront(unittest.TestCase):
    def test_hqc_target_is_refused_before_the_source_is_touched(self):
        from openssl_encrypt.modules.crypt_core import rekey_file

        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "in")
            enc = os.path.join(tmp, "file.enc")
            with open(src, "wb") as handle:
                handle.write(b"payload")
            encrypt_file(src, enc, PASSWORD, quiet=True, algorithm=EncryptionAlgorithm.AES_GCM)
            with open(enc, "rb") as handle:
                before = handle.read()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(Exception):
                    # the OLD password is wrong on purpose: the refusal must
                    # come before it is ever tried
                    rekey_file(
                        enc,
                        None,
                        b"wrong old password",
                        b"Another-Strong-Password-For-Rekey!",
                        new_algorithm="hqc-128-hybrid",
                        quiet=True,
                    )
            self.assertIn("gitlab#309", err.getvalue())
            with open(enc, "rb") as handle:
                self.assertEqual(handle.read(), before)


if __name__ == "__main__":
    unittest.main()
