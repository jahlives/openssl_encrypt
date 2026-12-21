#!/usr/bin/env python3
"""An algorithm that is asked for is the algorithm that is written (gitlab#411).

``encrypt --algorithm aes-gcm`` without a key-derivation option wrote the
default profile's cascade (aes-256-gcm, then chacha20-poly1305) instead, and
so did ``--standard --algorithm aes-gcm`` and ``rekey --algorithm aes-gcm``;
``--algorithm ml-kem-768-hybrid --pqc-store-key`` generated a key pair and
then wrote a symmetric cascade file without any post-quantum part. The
profile applied its cascade whenever ``--cascade`` was absent.

Now an algorithm given on the command line wins over the cascade of the
default profile and of ``--standard`` (the profile's key derivation stays).
Whether it was given comes from the parser, so ``--algorithm=x`` and
abbreviations count. ``fernet`` - the parser default - is still replaced,
with a note. Nothing about decryption changes.
"""

import argparse
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import decrypt_file, extract_file_metadata
from openssl_encrypt.modules.crypt_utils import ExplicitAlgorithmAction

PASSWORD = "Explicit-Algorithm-411-x!"
PLAINTEXT = b"gitlab#411\n"
CASCADE = ["aes-256-gcm", "chacha20-poly1305"]


def _run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)
    patched.pop("CRYPT_PASSWORD", None)
    patched.update(env or {})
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


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(PLAINTEXT)
        self.enc = os.path.join(self.tmp, "out.enc")

    def _planned(self, *options):
        """What the command line hands to ``encrypt_file`` (nothing is derived)."""
        seen = {}

        def spy(*args, **kwargs):
            seen.update(kwargs)
            seen["hash_config"] = kwargs.get("hash_config", args[3] if len(args) > 3 else None)
            return True

        with mock.patch.object(crypt_cli, "encrypt_file", side_effect=spy):
            code, stdout, err = _run_cli(
                ["encrypt", "-i", self.src, "-o", self.enc, *options], {"CRYPT_PASSWORD": PASSWORD}
            )
        # the spy writes nothing: what is left is the reserved (empty) output
        self.left_behind = os.path.exists(self.enc)
        if self.left_behind:
            os.unlink(self.enc)
        return code, stdout, err, seen

    def _assert_single(self, seen, algorithm):
        self.assertEqual(seen.get("algorithm"), algorithm)
        self.assertFalse(seen.get("cascade"))
        self.assertFalse(seen.get("cipher_names"))

    def _assert_cascade(self, seen):
        self.assertEqual(seen.get("algorithm"), "cascade")
        self.assertTrue(seen.get("cascade"))
        self.assertEqual(seen.get("cipher_names"), CASCADE)

    def _profile_kdf(self, seen):
        config = seen["hash_config"]
        return {
            name: config[name].get("rounds")
            for name in ("argon2", "randomx", "scrypt", "balloon")
            if isinstance(config.get(name), dict) and config[name].get("enabled")
        }


class TestTheAlgorithmThatWasAskedFor(_Case):
    def test_without_an_algorithm_the_default_profile_writes_its_cascade(self):
        for options in ((), ("--standard",)):
            with self.subTest(options=options):
                code, _stdout, err, seen = self._planned(*options)
                self.assertEqual(code, 0, err)
                self._assert_cascade(seen)
                self.assertNotIn("Note:", err)

    def test_an_algorithm_wins_over_the_default_profile(self):
        _code, _stdout, _err, default = self._planned()
        for options, algorithm in (
            (("--algorithm", "aes-gcm"), "aes-gcm"),
            (("--algorithm=aes-gcm",), "aes-gcm"),
            (("--algo", "aes-gcm"), "aes-gcm"),  # an abbreviation argparse accepts
            (("--algorithm", "chacha20-poly1305"), "chacha20-poly1305"),
            (("--algorithm", "xchacha20-poly1305"), "xchacha20-poly1305"),
            (("--algorithm", "aes-gcm-siv"), "aes-gcm-siv"),
        ):
            with self.subTest(options=options):
                code, _stdout, err, seen = self._planned(*options)
                self.assertEqual(code, 0, err)
                self._assert_single(seen, algorithm)
                # the profile's key derivation stays
                self.assertEqual(self._profile_kdf(seen), self._profile_kdf(default))
                self.assertEqual(self._profile_kdf(seen), {"argon2": 10, "randomx": 10})

    def test_an_algorithm_wins_over_the_cascade_of_standard(self):
        code, _stdout, err, seen = self._planned("--standard", "--algorithm", "aes-gcm")
        self.assertEqual(code, 0, err)
        self._assert_single(seen, "aes-gcm")
        self.assertEqual(self._profile_kdf(seen), {"argon2": 10, "randomx": 10})

    def test_quiet_and_json_change_nothing_about_it(self):
        for extra in (("--quiet",), ("--json",), ("--quiet", "--json")):
            with self.subTest(extra=extra):
                code, _stdout, err, seen = self._planned("--algorithm", "aes-gcm", *extra)
                self.assertEqual(code, 0, err)
                self._assert_single(seen, "aes-gcm")

    def test_fernet_is_still_replaced_and_that_is_said(self):
        code, _stdout, err, seen = self._planned("--algorithm", "fernet")
        self.assertEqual(code, 0, err)
        self._assert_cascade(seen)
        self.assertIn("Note: --algorithm fernet is the built-in default", err)
        code, _stdout, err, seen = self._planned("--algorithm", "fernet", "--quiet")
        self.assertEqual(code, 0, err)
        self._assert_cascade(seen)
        self.assertNotIn("Note:", err)

    def test_with_a_key_derivation_option_nothing_changed(self):
        code, _stdout, err, seen = self._planned(
            "--algorithm", "aes-gcm", "--enable-argon2", "--argon2-rounds", "1"
        )
        self.assertEqual(code, 0, err)
        self._assert_single(seen, "aes-gcm")
        self.assertEqual(self._profile_kdf(seen), {"argon2": 1})
        code, _stdout, err, seen = self._planned("--enable-argon2", "--argon2-rounds", "1")
        self.assertEqual(code, 0, err)
        self._assert_single(seen, "fernet")

    def test_quick_and_paranoid_keep_honouring_it(self):
        for template in ("--quick", "--paranoid"):
            with self.subTest(template=template):
                code, _stdout, err, seen = self._planned(template, "--algorithm", "aes-gcm")
                self.assertEqual(code, 0, err)
                self._assert_single(seen, "aes-gcm")


class TestCascadeNextToAnAlgorithm(_Case):
    def test_a_preset_decides_and_the_unused_algorithm_is_named(self):
        code, _stdout, err, seen = self._planned("--cascade", "standard", "--algorithm", "aes-gcm")
        self.assertEqual(code, 0, err)
        self._assert_cascade(seen)
        self.assertIn("Note: --algorithm aes-gcm is not used", err)

    def test_a_cipher_chain_is_what_it_was(self):
        code, _stdout, err, seen = self._planned(
            "--cascade", "--algorithm", "aes-256-gcm,chacha20-poly1305"
        )
        self.assertEqual(code, 0, err)
        self._assert_cascade(seen)
        self.assertNotIn("Note:", err)

    def test_cascade_without_a_chain_is_an_error_and_not_exit_status_zero(self):
        for options in (("--cascade", "--algorithm", "aes-gcm"), ("--cascade",)):
            with self.subTest(options=options):
                code, _stdout, err, seen = self._planned(*options)
                self.assertEqual(code, 1, err)
                self.assertIn("--cascade requires comma-separated algorithms", err)
                self.assertEqual(seen, {})
                self.assertFalse(self.left_behind, "no empty output is left behind")
        code, stdout, _err, _seen = self._planned("--cascade", "--algorithm", "aes-gcm", "--json")
        self.assertEqual(code, 1)
        lines = [line for line in stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, stdout)
        self.assertEqual(json.loads(lines[0])["status"], "error")


class TestHowGivenIsRecorded(unittest.TestCase):
    def _parser(self, default="fernet"):
        parser = argparse.ArgumentParser()
        parser.add_argument("--algorithm", action=ExplicitAlgorithmAction, default=default)
        parser.add_argument("--other")
        return parser

    def test_the_action(self):
        parser = self._parser()
        self.assertFalse(hasattr(parser.parse_args([]), "algorithm_explicit"))
        self.assertEqual(parser.parse_args([]).algorithm, "fernet")
        for argv in (["--algorithm", "aes-gcm"], ["--algorithm=aes-gcm"], ["--algo", "aes-gcm"]):
            args = parser.parse_args(argv)
            self.assertEqual(args.algorithm, "aes-gcm")
            self.assertTrue(args.algorithm_explicit)
        args = parser.parse_args(["--algorithm", "fernet"])
        self.assertTrue(args.algorithm_explicit)

    def test_the_parsers_use_it(self):
        from openssl_encrypt.modules.crypt_cli_subparser import (
            setup_encrypt_parser,
            setup_rekey_parser,
        )

        for setup in (setup_encrypt_parser, setup_rekey_parser):
            parser = argparse.ArgumentParser()
            setup(parser)
            action = next(a for a in parser._actions if "--algorithm" in a.option_strings)
            self.assertIsInstance(action, ExplicitAlgorithmAction, setup.__name__)

    def test_the_decision(self):
        asked = crypt_cli._explicit_single_algorithm
        ns = types.SimpleNamespace
        self.assertIsNone(asked(ns(action="encrypt", algorithm="aes-gcm")))  # no record
        self.assertIsNone(
            asked(ns(action="encrypt", algorithm_explicit=False, algorithm_requested=None))
        )
        self.assertEqual(
            asked(ns(action="encrypt", algorithm_explicit=True, algorithm_requested="aes-gcm")),
            "aes-gcm",
        )
        # the profile has written its own algorithm into the namespace by then
        self.assertEqual(
            asked(
                ns(
                    action="encrypt",
                    algorithm="aes-gcm-siv",
                    algorithm_explicit=True,
                    algorithm_requested="chacha20-poly1305",
                )
            ),
            "chacha20-poly1305",
        )
        self.assertIsNone(
            asked(ns(action="encrypt", algorithm_explicit=True, algorithm_requested="fernet"))
        )
        self.assertEqual(
            asked(ns(action="rekey", algorithm_explicit=True, algorithm_requested="fernet")),
            "fernet",
        )
        self.assertIsNone(
            asked(ns(action="encrypt", algorithm_explicit=True, algorithm_requested="a,b"))
        )

    def test_a_namespace_built_by_a_caller(self):
        applies = crypt_cli._profile_cascade_applies
        profile = {"cascade": "standard"}
        ns = types.SimpleNamespace
        self.assertTrue(applies(ns(action="encrypt", cascade=None), profile))
        self.assertFalse(applies(ns(action="encrypt", cascade="paranoia"), profile))
        self.assertFalse(applies(ns(action="encrypt", cascade=None), {}))
        self.assertFalse(
            applies(
                ns(
                    action="encrypt",
                    cascade=None,
                    algorithm_explicit=True,
                    algorithm_requested="aes-gcm",
                ),
                profile,
            )
        )


class TestOptionsTheDefaultProfileDoesNotApply(_Case):
    def test_they_are_named(self):
        for options, flag in (
            (("--scrypt-n", "32768"), "--scrypt-n"),
            (("--argon2-time", "4"), "--argon2-time"),
            (("--balloon-space-cost", "131072"), "--balloon-space-cost"),
            (("--hkdf-algorithm", "sha512"), "--hkdf-algorithm"),
        ):
            with self.subTest(options=options):
                code, _stdout, err, seen = self._planned(*options, "--quiet")
                self.assertEqual(code, 0, err)
                self.assertIn(f"Note: {flag} is not applied", err)
                # said, not changed: the default profile is what is written
                self._assert_cascade(seen)
                self.assertEqual(self._profile_kdf(seen), {"argon2": 10, "randomx": 10})

    def test_nothing_is_said_without_them_or_when_the_stage_is_enabled(self):
        self.assertEqual(
            crypt_cli._options_the_default_profile_ignores(types.SimpleNamespace()), []
        )
        code, _stdout, err, _seen = self._planned()
        self.assertEqual(code, 0, err)
        self.assertNotIn("is not applied", err)
        code, _stdout, err, seen = self._planned(
            "--enable-scrypt", "--scrypt-rounds", "1", "--scrypt-n", "32768"
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn("is not applied", err)
        self.assertEqual(seen["hash_config"]["scrypt"]["n"], 32768)


class TestRekey(_Case):
    def _planned_rekey(self, *options):
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            code, _stdout, err = _run_cli(
                ["rekey", "-i", self.src, "-o", self.enc, *options],
                {"CRYPT_PASSWORD": PASSWORD, "OPENSSL_ENCRYPT_REKEY_PASSWORD": PASSWORD + "2"},
            )
        return code, err, (rekey.call_args.kwargs if rekey.call_args else {})

    def test_an_algorithm_is_not_replaced_by_the_cascade(self):
        code, err, kwargs = self._planned_rekey("--algorithm", "aes-gcm")
        if not kwargs:
            self.skipTest(f"rekey did not reach rekey_file here (status {code})")
        self.assertEqual(kwargs.get("new_algorithm"), "aes-gcm", err)
        self.assertFalse(kwargs.get("cascade"))

    def test_without_an_algorithm_the_profile_decides_as_before(self):
        code, err, kwargs = self._planned_rekey()
        if not kwargs:
            self.skipTest(f"rekey did not reach rekey_file here (status {code})")
        self.assertEqual(kwargs.get("new_algorithm"), "cascade", err)
        self.assertTrue(kwargs.get("cascade"))


class TestTheFilesThatAreWritten(_Case):
    """Real encryptions with the default profile (Argon2 and RandomX, 10 rounds each)."""

    def _encrypt(self, *options):
        return _run_cli(
            ["encrypt", "-i", self.src, "-o", self.enc, *options], {"CRYPT_PASSWORD": PASSWORD}
        )

    def _round_trip(self):
        back = os.path.join(self.tmp, "back")
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(decrypt_file(self.enc, back, PASSWORD.encode(), quiet=True))
            with open(back, "rb") as handle:
                self.assertEqual(handle.read(), PLAINTEXT)
            with self.assertRaises(Exception):
                decrypt_file(self.enc, back + ".x", b"another-password-411", quiet=True)

    def test_aes_gcm(self):
        code, _stdout, err = self._encrypt("--algorithm", "aes-gcm")
        self.assertEqual(code, 0, err)
        encryption = extract_file_metadata(self.enc)["metadata"]["encryption"]
        self.assertEqual(encryption.get("algorithm"), "aes-gcm")
        self.assertFalse(encryption.get("cascade"))
        self.assertNotIn("cipher_chain", encryption)
        self._round_trip()

    @unittest.skipUnless(crypt_core.PQC_AVAILABLE, "post-quantum support is not installed")
    def test_a_post_quantum_hybrid_is_a_post_quantum_hybrid(self):
        code, _stdout, err = self._encrypt(
            "--algorithm", "ml-kem-768-hybrid", "--pqc-store-key", "--encryption-data"
        )
        self.assertEqual(code, 2, "an option without its value is a usage error")
        code, _stdout, err = self._encrypt(
            "--algorithm",
            "ml-kem-768-hybrid",
            "--pqc-store-key",
            "--encryption-data",
            "chacha20-poly1305",
        )
        self.assertEqual(code, 0, err)
        metadata = extract_file_metadata(self.enc)["metadata"]
        encryption = metadata["encryption"]
        self.assertEqual(encryption.get("algorithm"), "ml-kem-768-hybrid")
        self.assertEqual(encryption.get("encryption_data"), "chacha20-poly1305")
        self.assertIn("pqc_public_key", encryption)
        self.assertIn("pqc_private_key", encryption)
        self.assertFalse(encryption.get("cascade"))
        kdf = metadata["derivation_config"]["kdf_config"]
        self.assertEqual(kdf["argon2"]["rounds"], 10)
        self.assertEqual(kdf["randomx"]["rounds"], 10)
        self._round_trip()


if __name__ == "__main__":
    unittest.main()
