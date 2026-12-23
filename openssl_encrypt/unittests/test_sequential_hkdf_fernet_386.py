#!/usr/bin/env python3
"""Sequential chain with an hkdf stage: the final transform is kept, Fernet is refused (gitlab#386).

``generate_key`` reads the hkdf stage's hash name into the variable that holds
the cipher name, so with an hkdf stage on the SEQUENTIAL chain the final key
encoding does not take place - the key is the combined value itself. That is
the behaviour of every file written so far and is deliberately not changed
(it would change the keys of existing files). Every cipher works with that
key except Fernet, whose encryption failed late with a generic error; that
combination is refused up front now.
"""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file

PASSWORD = b"Sequential-386-Strong-Password!"
PLAINTEXT = b"gitlab#386\n"
TINY_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}
HKDF = {"enabled": True, "rounds": 1, "algorithm": "sha256", "info": "openssl_encrypt_hkdf"}
REPO_ROOT = Path(__file__).resolve().parents[2]


def _config(hkdf=True):
    config = {"sha256": 2, "argon2": dict(TINY_ARGON2)}
    if hkdf:
        config["hkdf"] = dict(HKDF)
    return config


class TestRule(unittest.TestCase):
    check = staticmethod(crypt_core._reject_sequential_hkdf_fernet)

    def test_fernet_with_a_sequential_hkdf_stage(self):
        for algorithm in (EncryptionAlgorithm.FERNET, "fernet"):
            with self.assertRaises(ValueError) as ctx:
                self.check(_config(), algorithm, 13, "sequential")
            self.assertIn("gitlab#386", str(ctx.exception))
            self.assertIn("--algorithm aes-gcm", str(ctx.exception))
        with self.assertRaises(ValueError):
            self.check(_config(), "fernet", 9, None)  # format 9 is the sequential chain

    def test_the_nested_shape(self):
        nested = {"derivation_config": {"kdf_config": {"hkdf": dict(HKDF)}}}
        with self.assertRaises(ValueError):
            self.check(nested, "fernet", 13, "sequential")

    def test_what_is_not_refused(self):
        self.check(_config(hkdf=False), "fernet", 13, "sequential")
        self.check(_config(), "aes-gcm", 13, "sequential")
        self.check(_config(), EncryptionAlgorithm.THREEFISH_512, 13, "sequential")
        self.check({"sha256": 2, "hkdf": dict(HKDF, enabled=False)}, "fernet", 13, "sequential")
        # the independent path (the default) never touches the cipher name
        self.check(_config(), "fernet", crypt_core.LATEST_STABLE_FORMAT_VERSION, None)
        self.check(_config(), "fernet", 13, "independent")
        self.check(None, "fernet", 13, "sequential")


class _Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(PLAINTEXT)

    def _out(self, name):
        return os.path.join(self.tmp, name)

    def _round_trip(self, name, algorithm, **kw):
        out = self._out(name)
        encrypt_file(self.src, out, PASSWORD, quiet=True, algorithm=algorithm, **kw)
        return out, bytes(decrypt_file(out, None, PASSWORD, quiet=True))


class TestEncrypt(_Files):
    def test_fernet_is_refused_before_anything_is_written(self):
        out = self._out("fernet.enc")
        with mock.patch.object(crypt_core, "generate_key") as derive:
            with self.assertRaises(Exception) as ctx:
                encrypt_file(
                    self.src,
                    out,
                    PASSWORD,
                    hash_config=_config(),
                    algorithm=EncryptionAlgorithm.FERNET,
                    format_version=13,
                    xor_mode="sequential",
                    quiet=True,
                )
        derive.assert_not_called()
        self.assertIn("gitlab#386", str(ctx.exception))
        self.assertEqual(os.listdir(self.tmp), ["plain"])

    def test_the_other_ciphers_are_unchanged(self):
        """The final transform is kept: these wrote and read before, and still do."""
        for algorithm in (
            EncryptionAlgorithm.AES_GCM,
            EncryptionAlgorithm.CHACHA20_POLY1305,
            EncryptionAlgorithm.XCHACHA20_POLY1305,
            EncryptionAlgorithm.AES_SIV,
            EncryptionAlgorithm.AES_GCM_SIV,
            EncryptionAlgorithm.THREEFISH_512,
            EncryptionAlgorithm.THREEFISH_1024,
        ):
            with self.subTest(algorithm=algorithm.value):
                _out, plain = self._round_trip(
                    f"{algorithm.value}.enc",
                    algorithm,
                    hash_config=_config(),
                    format_version=13,
                    xor_mode="sequential",
                )
                self.assertEqual(plain, PLAINTEXT)

    def test_the_key_with_an_hkdf_stage_is_the_combined_value(self):
        """FORMAT.md 5.5 (amended): no Threefish key expansion after an hkdf
        stage - the key generate_key returns is what the stage chain yields."""
        lengths = {}
        real = crypt_core.generate_key

        def spy(*a, **kw):
            result = real(*a, **kw)
            lengths[kw.get("algorithm")] = len(result[0])
            return result

        with mock.patch.object(crypt_core, "generate_key", spy):
            for algorithm, expected in (
                (EncryptionAlgorithm.THREEFISH_512, 64),
                (EncryptionAlgorithm.THREEFISH_1024, 128),
                (EncryptionAlgorithm.AES_GCM, 32),
            ):
                self._round_trip(
                    f"k-{algorithm.value}.enc",
                    algorithm,
                    hash_config=_config(),
                    format_version=13,
                    xor_mode="sequential",
                )
                self.assertIn(expected, lengths.values())

    def test_fernet_without_the_stage_and_on_the_default_path(self):
        _out, plain = self._round_trip(
            "seq.enc",
            EncryptionAlgorithm.FERNET,
            hash_config=_config(hkdf=False),
            format_version=13,
            xor_mode="sequential",
        )
        self.assertEqual(plain, PLAINTEXT)
        _out, plain = self._round_trip(
            "independent.enc", EncryptionAlgorithm.FERNET, hash_config=_config()
        )
        self.assertEqual(plain, PLAINTEXT)


class TestCommandLine(_Files):
    def _run(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        target = self._out("cli.enc")
        argv = ["crypt.py", "encrypt", "-i", self.src, "-o", target, *extra]
        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)
        env["OPENSSL_ENCRYPT_PASSWORD"] = PASSWORD.decode()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, env, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    crypt_cli.main()
                    code = 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        return code, err.getvalue(), target

    BASE = (
        "--use-xor-composition",
        "--sha256-rounds",
        "2",
        "--enable-scrypt",
        "--scrypt-n",
        "64",
        "--scrypt-r",
        "1",
        "--scrypt-p",
        "1",
        "--scrypt-rounds",
        "1",
        "--enable-hkdf",
    )

    def test_default_algorithm_is_refused(self):
        code, err, target = self._run(*self.BASE)
        self.assertNotEqual(code, 0, err)
        self.assertFalse(os.path.exists(target) and os.path.getsize(target) > 0)

    def test_another_algorithm_works(self):
        code, err, target = self._run(*self.BASE, "--algorithm", "aes-gcm")
        self.assertEqual(code, 0, err)
        self.assertEqual(bytes(decrypt_file(target, None, PASSWORD, quiet=True)), PLAINTEXT)


class TestSpec(unittest.TestCase):
    def test_format_md_states_the_rule(self):
        text = (REPO_ROOT / "openssl_encrypt" / "docs" / "FORMAT.md").read_text(encoding="utf-8")
        self.assertIn("Sequential path with an `hkdf` stage [amended 2026-12-20, gitlab#386]", text)
        self.assertIn("NO Threefish key expansion", text)
        self.assertIn("[added 2026-12-20, gitlab#386]", text)
        # the document was not truncated by the edit
        self.assertGreater(text.count("\n"), 6900)


if __name__ == "__main__":
    unittest.main()
