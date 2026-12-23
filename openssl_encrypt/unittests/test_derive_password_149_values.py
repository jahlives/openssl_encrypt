#!/usr/bin/env python3
"""derive-password keeps deriving the values release 1.4.9 derived (1.4 line).

Maintainer rule 2026-12-20: nothing that decrypted, opened or derived on the
released 1.4.9 may stop doing so on the 1.4 line. Release 1.4.9 dropped a KDF
stage silently when it failed; in ``derive-password`` that made

- ``--enable-hkdf`` a no-op: the stage always died (an UnboundLocalError,
  repaired by gitlab#290) and was skipped;
- a stage with parameters the KDF rejects (``--scrypt-n 1000``, not a power
  of two) a no-op as well.

The values below were measured by running the v1.4.9 tag. The tip derives
them again and says so on stderr; anything that writes a file stays
fail-closed.
"""

import os
import subprocess
import sys
import tempfile
import unittest

PASSWORD = "Residuals-395-Strong-Password!"
SALT = "00112233445566778899aabbccddeeff"
# measured on tag v1.4.9 (password / salt above, --sha256-rounds 2)
V149_PBKDF2_FALLBACK = "ddf0c2fe2bb97dbed11fcaa9f2830864305eff886dff821718fef804e371753b"
V149_ARGON2_ONE_ROUND = "9889798209011a4a4f54551e2f88307734383ab50ad238b5e2ab0247f70a6b0b"
V149_HASH_ONLY = "192cb8d3b727f7629b301703473abf242459412dad0499e92bcf5d1edba13b1e"

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _derive(*options):
    env = dict(os.environ, OPENSSL_ENCRYPT_PASSWORD=PASSWORD, PYTHONPATH=REPO_ROOT)
    env.pop("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF", None)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "openssl_encrypt.crypt",
            "--quiet",
            "derive-password",
            "--force-password",
            "--salt",
            SALT,
            "--sha256-rounds",
            "2",
            *options,
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
        stdin=subprocess.DEVNULL,
        timeout=600,
    )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    return proc.returncode, (lines[-1].strip() if lines else ""), proc.stderr


class TestDerivePasswordKeeps149Values(unittest.TestCase):
    def test_hkdf_stage_is_skipped_as_on_149(self):
        rc, value, err = _derive("--enable-hkdf")
        self.assertEqual(rc, 0, err)
        self.assertEqual(value, V149_PBKDF2_FALLBACK)
        self.assertIn("hkdf", err.lower())
        self.assertIn("1.4.9", err)

    def test_hkdf_next_to_argon2_is_skipped_as_on_149(self):
        rc, value, err = _derive("--enable-hkdf", "--enable-argon2", "--argon2-rounds", "1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(value, V149_ARGON2_ONE_ROUND)
        self.assertIn("hkdf", err.lower())

    def test_scrypt_with_rejected_n_is_skipped_as_on_149(self):
        rc, value, err = _derive("--enable-scrypt", "--scrypt-rounds", "1", "--scrypt-n", "1000")
        self.assertEqual(rc, 0, err)
        self.assertEqual(value, V149_PBKDF2_FALLBACK)
        self.assertIn("scrypt", err.lower())
        self.assertIn("1.4.9", err)

    def test_rejected_scrypt_next_to_argon2_is_skipped_as_on_149(self):
        rc, value, err = _derive(
            "--enable-argon2",
            "--argon2-rounds",
            "1",
            "--enable-scrypt",
            "--scrypt-rounds",
            "1",
            "--scrypt-n",
            "1000",
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(value, V149_ARGON2_ONE_ROUND)

    def test_ignored_hash_options_keep_the_149_value(self):
        """1.4.9 accepted --sha384-rounds and the other hashes no derivation runs
        and ignored them (measured on the v1.4.9 tag)."""
        rc, value, err = _derive("--sha384-rounds", "5")
        self.assertEqual(rc, 0, err)
        self.assertEqual(value, V149_HASH_ONLY)
        self.assertIn("sha384", err)
        self.assertIn("1.4.9", err)
        rc, value, err = _derive("--sha224-rounds", "4", "--enable-argon2", "--argon2-rounds", "1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(value, V149_ARGON2_ONE_ROUND)

    def test_healthy_command_line_prints_no_stage_warning(self):
        rc, value, err = _derive("--enable-argon2", "--argon2-rounds", "1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(value, V149_ARGON2_ONE_ROUND)
        self.assertNotIn("as on release 1.4.9", err)


class TestStageDropStaysOutOfFileWrites(unittest.TestCase):
    """The 1.4.9 stage drop is for derive-password only: writing stays fail-closed."""

    def test_encrypt_with_rejected_scrypt_n_fails_closed(self):
        from openssl_encrypt.modules import crypt_core

        self.assertFalse(crypt_core._derive_password_149_stage_drop_active())
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "in")
            out = os.path.join(tmp, "out.enc")
            with open(src, "wb") as handle:
                handle.write(b"payload")
            with self.assertRaises(Exception):
                crypt_core.encrypt_file(
                    src,
                    out,
                    PASSWORD.encode(),
                    hash_config={
                        "sha256": 2,
                        "scrypt": {"enabled": True, "n": 1000, "r": 8, "p": 1, "rounds": 1},
                    },
                    quiet=True,
                    algorithm=crypt_core.EncryptionAlgorithm.AES_GCM,
                    format_version=9,
                )
            self.assertFalse(os.path.exists(out) and os.path.getsize(out) > 0)

    def test_encrypt_file_refuses_to_run_inside_the_switch(self):
        from openssl_encrypt.modules import crypt_core

        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "in")
            out = os.path.join(tmp, "out.enc")
            with open(src, "wb") as handle:
                handle.write(b"payload")
            with crypt_core.derive_password_149_stage_drop():
                with self.assertRaises(Exception):
                    crypt_core.encrypt_file(
                        src,
                        out,
                        PASSWORD.encode(),
                        quiet=True,
                        algorithm=crypt_core.EncryptionAlgorithm.AES_GCM,
                    )
            self.assertFalse(os.path.exists(out) and os.path.getsize(out) > 0)

    def test_switch_is_not_visible_in_another_thread(self):
        import threading

        from openssl_encrypt.modules import crypt_core

        seen = []
        with crypt_core.derive_password_149_stage_drop():
            worker = threading.Thread(
                target=lambda: seen.append(crypt_core._derive_password_149_stage_drop_active())
            )
            worker.start()
            worker.join()
        self.assertEqual(seen, [False])

    def test_drop_rules(self):
        """Missing library and parameter errors drop; lack of memory, decryption
        configs and keys that are written never do."""
        import contextlib
        import io

        from openssl_encrypt.modules import crypt_core
        from openssl_encrypt.modules.crypt_errors import KeyDerivationError

        def fail(config, exc):
            with contextlib.redirect_stderr(io.StringIO()):
                return crypt_core._kdf_stage_failure(
                    "scrypt", config, True, bytearray(b"k"), None, exc=exc
                )

        with crypt_core.derive_password_149_stage_drop():
            self.assertTrue(fail({"scrypt": {"enabled": True}}, None))
            self.assertTrue(fail({"scrypt": {"enabled": True}}, ValueError("bad n")))
            self.assertTrue(fail({"scrypt": {"enabled": True}}, OverflowError("too big")))
            # an allocation failure reported under a library's own class
            with self.assertRaises(KeyDerivationError):
                fail({"scrypt": {"enabled": True}}, RuntimeError("Memory allocation error"))
            with self.assertRaises(KeyDerivationError):
                fail({"scrypt": {"enabled": True}}, MemoryError())
            with self.assertRaises(KeyDerivationError):
                fail({"scrypt": {"enabled": True}, "_deny_dropped_stage_recovery": True}, None)
        with self.assertRaises(KeyDerivationError):
            fail({"scrypt": {"enabled": True}}, None)

    def test_context_is_reset_after_use_and_after_an_error(self):
        from openssl_encrypt.modules import crypt_core

        with crypt_core.derive_password_149_stage_drop():
            self.assertTrue(crypt_core._derive_password_149_stage_drop_active())
        self.assertFalse(crypt_core._derive_password_149_stage_drop_active())
        with self.assertRaises(RuntimeError):
            with crypt_core.derive_password_149_stage_drop():
                raise RuntimeError("boom")
        self.assertFalse(crypt_core._derive_password_149_stage_drop_active())


if __name__ == "__main__":
    unittest.main()
