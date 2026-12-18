#!/usr/bin/env python3
"""``--argon2-preset`` on its own must run Argon2 (gitlab#394).

The implicit rounds fill ran before the preset block enabled the stage, so a
preset without ``--argon2-rounds`` recorded Argon2 as enabled with rounds 0.
On the sequential chain the stage's loop then never ran, while the tool
reported "Using Argon2" and the header listed the preset's parameters. The
same happened to RandomX when one of its parameters enabled it.
"""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import decrypt_file

PASSWORD = "Preset-394-Strong-Password!"
PLAINTEXT = b"gitlab#394\n"


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)
    patched["OPENSSL_ENCRYPT_PASSWORD"] = PASSWORD
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with mock.patch.dict(os.environ, patched, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    crypt_cli.main()
                    code = 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


class TestArgon2PresetAlone(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as fh:
            fh.write(PLAINTEXT)

    def _encrypt(self, name, *extra):
        out = os.path.join(self.tmp, name)
        code, _o, err = _run_cli(
            ["encrypt", "-i", self.src, "-o", out, "--algorithm", "aes-gcm", *extra]
        )
        return code, err, out

    def _argon2(self, path):
        meta = crypt_core.extract_file_metadata(path)["metadata"]
        return meta["derivation_config"]["kdf_config"]["argon2"]

    def _argon2_calls_on_decrypt(self, path):
        import argon2.low_level

        real = argon2.low_level.hash_secret_raw
        with mock.patch.object(argon2.low_level, "hash_secret_raw", side_effect=real) as kdf:
            decrypt_file(path, path + ".dec", PASSWORD.encode(), quiet=True)
        with open(path + ".dec", "rb") as fh:
            self.assertEqual(fh.read(), PLAINTEXT)
        return kdf.call_count

    def test_sequential_chain_runs_argon2(self):
        code, err, out = self._encrypt("seq.enc", "--use-xor-composition", "--argon2-preset", "low")
        self.assertEqual(code, 0, err)
        entry = self._argon2(out)
        self.assertTrue(entry["enabled"])
        self.assertEqual(entry["rounds"], 10)  # the sequential chain's default
        self.assertEqual(self._argon2_calls_on_decrypt(out), 10)

    def test_kdf_rounds_sets_the_fill(self):
        code, err, out = self._encrypt(
            "seq3.enc", "--use-xor-composition", "--argon2-preset", "low", "--kdf-rounds", "3"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(self._argon2(out)["rounds"], 3)
        self.assertEqual(self._argon2_calls_on_decrypt(out), 3)

    def test_default_derivation_accepts_the_preset(self):
        """It failed there ("argon2 rounds must be an integer >= 1")."""
        code, err, out = self._encrypt("ind.enc", "--argon2-preset", "low", "--kdf-rounds", "2")
        self.assertEqual(code, 0, err)
        self.assertEqual(self._argon2(out)["rounds"], 2)
        self.assertEqual(self._argon2_calls_on_decrypt(out), 2)

    def test_explicit_rounds_are_kept(self):
        code, err, out = self._encrypt(
            "explicit.enc",
            "--use-xor-composition",
            "--argon2-preset",
            "low",
            "--argon2-rounds",
            "2",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(self._argon2(out)["rounds"], 2)

    def test_randomx_enabled_by_a_parameter_gets_rounds(self):
        """Checked on the configuration handed to encrypt_file (RandomX need not be installed)."""
        seen = {}

        def capture(*args, **kwargs):
            seen["hash_config"] = kwargs.get("hash_config", args[3] if len(args) > 3 else None)
            raise RuntimeError("stop before encrypting")

        with mock.patch.object(crypt_cli, "encrypt_file", side_effect=capture):
            self._encrypt("rx.enc", "--use-xor-composition", "--randomx-mode", "fast")
        self.assertIn("hash_config", seen, "encrypt_file was not reached")
        randomx = seen["hash_config"]["randomx"]
        self.assertTrue(randomx["enabled"])
        self.assertGreaterEqual(randomx["rounds"], 1)


if __name__ == "__main__":
    unittest.main()
