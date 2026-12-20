#!/usr/bin/env python3
"""aes-siv is not written with a 32-byte key any more (gitlab#311).

With an explicit legacy ``format_version`` 9 and scrypt or Balloon as the last
stage of the sequential chain, the derivation yields 32 bytes and ``AESSIV``
silently ran as AES-128-SIV although the algorithm's key length is 64. The
write path refuses that now. The read path is untouched (FORMAT.md 5.5: such
files exist and a reader takes the key as it is).
"""

import contextlib
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file

PASSWORD = b"Aes-Siv-311-Strong-Password!"
PLAINTEXT = b"gitlab#311\n"
LAST_STAGE = {
    "scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": 1},
    "balloon": {"enabled": True, "time_cost": 1, "space_cost": 8, "parallelism": 1, "rounds": 1},
    "argon2": {
        "enabled": True,
        "time_cost": 1,
        "memory_cost": 8192,
        "parallelism": 1,
        "hash_len": 32,
        "type": 2,
        "rounds": 1,
    },
}


def _config(stage):
    return {"sha256": 2, stage: dict(LAST_STAGE[stage])}


class TestRule(unittest.TestCase):
    def test_lengths(self):
        crypt_core._require_full_aes_siv_key(b"k" * 64)
        for short in (32, 48):
            with self.assertRaises(Exception) as ctx:
                crypt_core._require_full_aes_siv_key(b"k" * short)
            self.assertIn("gitlab#311", str(ctx.exception))
            self.assertNotIn("kkkk", str(ctx.exception))


class TestAesSiv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(PLAINTEXT)

    def _encrypt(self, name, stage, **kw):
        out = os.path.join(self.tmp, name)
        with contextlib.redirect_stderr(io.StringIO()):
            encrypt_file(
                self.src,
                out,
                PASSWORD,
                hash_config=_config(stage),
                quiet=True,
                algorithm=EncryptionAlgorithm.AES_SIV,
                **kw,
            )
        return out

    def _plain(self, path):
        with contextlib.redirect_stderr(io.StringIO()):
            return bytes(decrypt_file(path, None, PASSWORD, quiet=True))

    def test_legacy_format_with_a_32_byte_last_stage_is_refused(self):
        for stage in ("scrypt", "balloon"):
            with self.subTest(stage=stage):
                out = os.path.join(self.tmp, f"{stage}.enc")
                with self.assertRaises(Exception) as ctx:
                    self._encrypt(f"{stage}.enc", stage, format_version=9)
                self.assertIn("gitlab#311", str(ctx.exception))
                self.assertFalse(os.path.exists(out) and os.path.getsize(out) > 0)

    def test_what_yields_64_bytes_is_written_as_before(self):
        for name, stage, kw in (
            ("v9-argon2.enc", "argon2", {"format_version": 9}),
            ("v13-scrypt.enc", "scrypt", {"format_version": 13, "xor_mode": "sequential"}),
            ("default-scrypt.enc", "scrypt", {}),
            ("default-balloon.enc", "balloon", {}),
        ):
            with self.subTest(file=name):
                self.assertEqual(self._plain(self._encrypt(name, stage, **kw)), PLAINTEXT)

    def test_a_file_written_the_old_way_still_decrypts(self):
        """The READ rule of FORMAT.md 5.5: the key is taken as it is."""
        seen = []
        real = crypt_core.AESSIV

        def spy(key):
            seen.append(len(key))
            return real(key)

        with mock.patch.object(crypt_core, "_require_full_aes_siv_key"):
            with mock.patch.object(crypt_core, "AESSIV", spy):
                out = self._encrypt("old.enc", "scrypt", format_version=9)
        self.assertEqual(seen, [32])
        self.assertEqual(self._plain(out), PLAINTEXT)


if __name__ == "__main__":
    unittest.main()
