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
                    returned = crypt_cli.main()
                    # a run that returns hands its status back (not every
                    # normal return is a success)
                    code = returned if isinstance(returned, int) else 0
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
        self.assertIn("Note: --algorithm fernet is replaced by", err)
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
    def test_a_preset_and_an_algorithm_contradict_each_other(self):
        for options in (
            ("--cascade", "standard", "--algorithm", "aes-gcm"),
            ("--cascade", "standard", "--algorithm", "aes-gcm", "--quiet"),
            ("--cascade", "paranoia", "--algorithm", "chacha20-poly1305"),
            ("--cascade", "standard", "--algorithm", "ml-kem-768-hybrid", "--pqc-store-key"),
            ("--cascade", "standard", "--algorithm", "aes-256-gcm,chacha20-poly1305,threefish-512"),
        ):
            with self.subTest(options=options):
                code, _stdout, err, seen = self._planned(*options)
                self.assertEqual(code, 1, err)
                self.assertIn("contradict each other", err)
                self.assertEqual(seen, {})
                self.assertFalse(self.left_behind)

    def test_the_contradiction_is_refused_before_anything_is_used_or_written(self):
        keyfile = os.path.join(self.tmp, "pair.key")
        with mock.patch.object(
            crypt_cli, "_resolve_second_password", side_effect=AssertionError("credential used")
        ):
            with mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
                code, stdout, err, seen = self._planned(
                    "--cascade",
                    "standard",
                    "--algorithm",
                    "ml-kem-768-hybrid",
                    "--pqc-gen-key",
                    "--pqc-keyfile",
                    keyfile,
                    "--json",
                )
        self.assertEqual(code, 1, err)
        self.assertEqual(seen, {})
        self.assertFalse(os.path.exists(keyfile), "no key file for a file that is not written")
        self.assertFalse(self.left_behind)
        lines = [line for line in stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, stdout)
        self.assertEqual(json.loads(lines[0])["status"], "error")

    def test_a_preset_with_an_explicit_fernet_is_refused_too(self):
        code, _stdout, err, seen = self._planned("--cascade", "standard", "--algorithm", "fernet")
        self.assertEqual(code, 1, err)
        self.assertIn("contradict each other", err)
        self.assertEqual(seen, {})

    def test_an_empty_cascade_value_of_a_caller_is_not_given(self):
        args = types.SimpleNamespace(action="encrypt", algorithm="fernet", cascade="", json=False)
        crypt_cli._settle_requested_algorithm(args)  # no refusal
        args = types.SimpleNamespace(action="encrypt", algorithm="aes-gcm", cascade="", json=False)
        crypt_cli._settle_requested_algorithm(args)
        self.assertEqual(args.algorithm_requested, "aes-gcm")

    def test_a_preset_alone_and_with_the_parser_default_are_what_they_were(self):
        for options in (("--cascade", "standard"), ("--cascade", "paranoia")):
            with self.subTest(options=options):
                code, _stdout, err, seen = self._planned(*options)
                self.assertEqual(code, 0, err)
                self.assertEqual(seen.get("algorithm"), "cascade")
                self.assertTrue(seen.get("cipher_names"))

    def test_a_chain_without_cascade_is_refused_with_the_right_form(self):
        chain = "aes-256-gcm,chacha20-poly1305,threefish-512"
        code, _stdout, err, seen = self._planned("--algorithm", chain)
        self.assertEqual(code, 1, err)
        self.assertIn(f"--cascade --algorithm {chain}", err)
        self.assertEqual(seen, {})
        self.assertFalse(self.left_behind)

    def test_an_unknown_preset_is_refused_before_the_output_is_reserved(self):
        code, _stdout, err, seen = self._planned("--cascade", "bogus")
        self.assertEqual(code, 1, err)
        self.assertIn("Unknown cascade preset", err)
        self.assertEqual(seen, {})
        self.assertFalse(self.left_behind)

    def test_what_is_shown_of_the_algorithm_is_sanitized(self):
        code, _stdout, err, _seen = self._planned("--algorithm", "aes-gcm,\x1b[31mred\x07")
        self.assertEqual(code, 1, err)
        self.assertNotIn("\x1b", err)
        self.assertNotIn("\x07", err)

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
        # ... on rekey as well: the profile replaces it there as on encrypt
        self.assertIsNone(
            asked(ns(action="rekey", algorithm_explicit=True, algorithm_requested="fernet"))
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
            (("--argon2-hash-len", "64"), "--argon2-hash-len"),
            (("--argon2-type", "d"), "--argon2-type"),
        ):
            with self.subTest(options=options):
                code, _stdout, err, seen = self._planned(*options, "--quiet")
                self.assertEqual(code, 0, err)
                self.assertIn(f"Note: {flag} is not applied", err)
                # said, not changed: the default profile is what is written
                self._assert_cascade(seen)
                self.assertEqual(self._profile_kdf(seen), {"argon2": 10, "randomx": 10})

    def test_not_on_a_run_for_a_recipient(self):
        ignored = crypt_cli._options_the_default_profile_ignores
        self.assertEqual(ignored(types.SimpleNamespace(scrypt_n=32768)), ["--scrypt-n"])
        self.assertEqual(
            ignored(types.SimpleNamespace(argon2_type="d", argon2_hash_len=64)),
            ["--argon2-hash-len", "--argon2-type"],
        )
        self.assertEqual(
            ignored(types.SimpleNamespace(argon2_preset="high", argon2_type="d", argon2_time=6)),
            [],
        )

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
    ENV = {"CRYPT_PASSWORD": PASSWORD, "OPENSSL_ENCRYPT_REKEY_PASSWORD": PASSWORD + "2"}

    def _planned_rekey(self, *options, source_algorithm=None):
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            with mock.patch.object(
                crypt_cli, "_source_algorithm_of", return_value=source_algorithm
            ):
                code, stdout, err = _run_cli(
                    ["rekey", "-i", self.src, "-o", self.enc, *options], self.ENV
                )
        self.stdout = stdout
        if os.path.exists(self.enc):
            os.unlink(self.enc)  # the reserved output of a run whose rekey was a stand-in
        return code, err, (rekey.call_args.kwargs if rekey.call_args else None)

    def test_an_algorithm_is_not_replaced_by_the_cascade(self):
        code, err, kwargs = self._planned_rekey("--algorithm", "aes-gcm")
        self.assertIsNotNone(kwargs, f"rekey_file was not reached (status {code}): {err}")
        self.assertEqual(kwargs.get("new_algorithm"), "aes-gcm", err)
        self.assertFalse(kwargs.get("cascade"))

    def test_without_an_algorithm_the_profile_decides_as_before(self):
        code, err, kwargs = self._planned_rekey(source_algorithm="aes-gcm")
        self.assertIsNotNone(kwargs, f"rekey_file was not reached (status {code}): {err}")
        self.assertEqual(kwargs.get("new_algorithm"), "cascade", err)
        self.assertTrue(kwargs.get("cascade"))

    def test_a_typed_fernet_is_replaced_as_release_149_replaced_it(self):
        # measured on v1.4.9: the cascade without options and with --standard,
        # Fernet with --template quick and with a key-derivation option
        for options, algorithm, note in (
            (("--algorithm", "fernet"), "cascade", True),
            (("--algorithm", "fernet", "--standard"), "cascade", True),
            (("--algorithm", "fernet", "--quick"), "aes-gcm-siv", True),
            (("--algorithm", "fernet", "--paranoid"), "xchacha20-poly1305", True),
            (("--algorithm", "fernet", "--template", "quick"), "fernet", False),
            (("--algorithm", "fernet", "--enable-argon2", "--argon2-rounds", "1"), "fernet", False),
        ):
            with self.subTest(options=options):
                code, err, kwargs = self._planned_rekey(*options, source_algorithm="aes-gcm")
                self.assertIsNotNone(kwargs, f"rekey_file was not reached (status {code}): {err}")
                self.assertEqual(kwargs.get("new_algorithm"), algorithm, err)
                self.assertEqual(bool(kwargs.get("cascade")), algorithm == "cascade")
                self.assertEqual("Note: --algorithm fernet is replaced by" in err, note, err)
        code, err, kwargs = self._planned_rekey(
            "--algorithm", "fernet", "--quiet", source_algorithm="aes-gcm"
        )
        self.assertEqual(kwargs.get("new_algorithm"), "cascade", err)
        self.assertNotIn("is replaced by", err)

    def test_a_post_quantum_target_is_refused_before_a_password_is_used(self):
        with mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
            with mock.patch.object(
                crypt_cli, "_resolve_second_password", side_effect=AssertionError("credential")
            ):
                code, err, kwargs = self._planned_rekey(
                    "--algorithm", "ml-kem-768-hybrid", "--json"
                )
        self.assertEqual(code, 1, err)
        self.assertIsNone(kwargs)
        self.assertIn("rekey cannot write a post-quantum hybrid", err)
        self.assertIn("--pqc-store-key", err)
        self.assertNotIn("pqc_keypair", err, "no API keyword in a command-line message")
        document = json.loads(self.stdout.strip().splitlines()[-1])
        self.assertEqual(document["status"], "error")

    def test_a_post_quantum_source_needs_an_explicit_algorithm(self):
        for source in ("ml-kem-768-hybrid", "ml-kem-1024-chacha20", "kyber768-hybrid"):
            with self.subTest(source=source):
                with mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
                    code, err, kwargs = self._planned_rekey(source_algorithm=source)
                self.assertEqual(code, 1, err)
                self.assertIsNone(kwargs)
                self.assertIn("post-quantum hybrid", err)
                self.assertIn("Give --algorithm", err)
        # with an explicit choice it is the user's decision
        code, err, kwargs = self._planned_rekey(
            "--algorithm", "aes-gcm", source_algorithm="ml-kem-768-hybrid"
        )
        self.assertIsNotNone(kwargs, err)
        self.assertEqual(kwargs.get("new_algorithm"), "aes-gcm")
        code, err, kwargs = self._planned_rekey(
            "--cascade", "standard", source_algorithm="ml-kem-768-hybrid"
        )
        self.assertIsNotNone(kwargs, err)
        self.assertEqual(kwargs.get("new_algorithm"), "cascade")

    def test_the_source_algorithm_is_read_from_the_public_header(self):
        read = crypt_cli._source_algorithm_of
        for odd in (None, 7, os.path.join(self.tmp, "missing"), self.tmp, self.src):
            self.assertIsNone(read(odd))
        config = {"sha256": 10}
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.encrypt_file(
                self.src,
                self.enc,
                PASSWORD.encode(),
                hash_config=dict(config),
                quiet=True,
                algorithm="aes-gcm",
            )
            self.assertEqual(read(self.enc), "aes-gcm")
            if crypt_core.PQC_AVAILABLE:
                hybrid = os.path.join(self.tmp, "hybrid.enc")
                crypt_core.encrypt_file(
                    self.src,
                    hybrid,
                    PASSWORD.encode(),
                    hash_config=dict(config),
                    quiet=True,
                    algorithm="ml-kem-768-hybrid",
                    pqc_store_private_key=True,
                )
                self.assertEqual(read(hybrid), "ml-kem-768-hybrid")

    def test_cascade_without_a_preset_is_the_standard_preset_as_before(self):
        code, err, kwargs = self._planned_rekey("--cascade", source_algorithm="aes-gcm")
        self.assertIsNotNone(kwargs, f"rekey_file was not reached (status {code}): {err}")
        self.assertEqual(kwargs.get("new_algorithm"), "cascade", err)
        self.assertEqual(kwargs.get("cipher_names"), CASCADE)
        # ... but not next to a single algorithm
        code, err, kwargs = self._planned_rekey("--cascade", "--algorithm", "aes-gcm")
        self.assertEqual(code, 1, err)
        self.assertIsNone(kwargs)
        self.assertIn("--cascade requires comma-separated algorithms", err)

    def test_every_post_quantum_family_counts_as_such_a_source(self):
        for source in ("hqc-192-hybrid", "mayo-3-hybrid", "cross-128-hybrid"):
            with self.subTest(source=source):
                code, err, kwargs = self._planned_rekey(source_algorithm=source)
                self.assertEqual(code, 1, err)
                self.assertIsNone(kwargs)
                self.assertIn("would not be a post-quantum hybrid any more", err)
        for name, expected in (
            ("ml-kem-768-hybrid", True),
            ("ML-KEM-1024-CHACHA20", True),
            ("kyber768-hybrid", True),
            ("hqc-128-hybrid", True),
            ("mayo-1-hybrid", True),
            ("cross-256-hybrid", True),
            ("aes-gcm", False),
            ("cascade", False),
            (None, False),
            (7, False),
        ):
            self.assertIs(crypt_core.is_post_quantum_hybrid(name), expected, name)

    def test_the_help_says_what_is_written(self):
        from openssl_encrypt.modules.crypt_cli_subparser import setup_rekey_parser

        parser = argparse.ArgumentParser()
        setup_rekey_parser(parser)
        action = next(a for a in parser._actions if "--algorithm" in a.option_strings)
        self.assertNotIn("inherit from file", action.help)
        self.assertIn("except 'fernet'", action.help)
        self.assertIn("default profile", action.help)
        self.assertIn("post-quantum hybrid", action.help)


class TestWithoutLiboqs(_Case):
    """S2: a post-quantum hybrid is never turned into aes-gcm."""

    def _without_oqs(self):
        import builtins

        real_import = builtins.__import__

        def blocked(name, *args, **kwargs):
            if name == "oqs" or name.startswith("oqs."):
                raise ImportError("oqs is blocked for this test")
            return real_import(name, *args, **kwargs)

        return mock.patch.object(builtins, "__import__", side_effect=blocked)

    def test_the_request_fails_closed(self):
        for options in (
            ("--pqc-store-key",),
            ("--pqc-store-key", "--quiet"),
            ("--pqc-store-key", "--sha256-rounds", "10", "--quiet"),
        ):
            with self.subTest(options=options), self._without_oqs():
                code, _stdout, err, seen = self._planned(
                    "--algorithm", "ml-kem-768-hybrid", *options
                )
                self.assertEqual(code, 1, err)
                self.assertIn("needs liboqs-python", err)
                self.assertEqual(seen, {})
                self.assertFalse(self.left_behind)

    def test_under_json_it_is_one_error_document(self):
        with self._without_oqs():
            code, stdout, err, seen = self._planned(
                "--algorithm", "ml-kem-768-hybrid", "--pqc-store-key", "--json"
            )
        self.assertEqual(code, 1, err)
        self.assertEqual(seen, {})
        lines = [line for line in stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, stdout)
        self.assertEqual(json.loads(lines[0])["status"], "error")

    def test_a_symmetric_algorithm_does_not_need_it(self):
        with self._without_oqs():
            code, _stdout, err, seen = self._planned("--algorithm", "aes-gcm")
        self.assertEqual(code, 0, err)
        self._assert_single(seen, "aes-gcm")


class TestEncryptForARecipient(unittest.TestCase):
    """S7, corrected by gitlab#425: encryption to a recipient has one data cipher,
    AES-256-GCM. --algorithm and --encryption-data select nothing there (the
    earlier statement that the cipher "is chosen with --encryption-data" was
    wrong: both only became a label in the header)."""

    REFUSED = crypt_cli.EXPLICIT_ALGORITHM_WITH_FOR_REFUSED
    SAYS = "always encrypts the content with AES-256-GCM"

    def _settle(self, **given):
        from openssl_encrypt.modules import json_output

        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)
        values = dict(
            action="encrypt",
            for_identity=["alice"],
            algorithm="fernet",
            cascade=None,
            encryption_data=None,
            json=False,
            quiet=True,
        )
        values.update(given)
        args = types.SimpleNamespace(**values)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                crypt_cli._settle_requested_algorithm(args)
                code = 0
            except SystemExit as exc:
                code = exc.code
        return code, err.getvalue(), json_output.pending_warnings()

    def test_a_cipher_recipient_mode_does_not_have(self):
        for given, named in (
            (
                dict(algorithm="xchacha20-poly1305", algorithm_explicit=True),
                ["--algorithm xchacha"],
            ),
            (dict(algorithm="aes-gcm-siv", algorithm_explicit=True), ["--algorithm aes-gcm-siv"]),
            # gitlab#425: before, this one was "what --for writes" - it never was
            (
                dict(algorithm="chacha20-poly1305", algorithm_explicit=True),
                ["--algorithm chacha20-poly1305"],
            ),
            # a typed fernet as well (and no word about a cascade)
            (dict(algorithm="fernet", algorithm_explicit=True), ["--algorithm fernet"]),
            (
                dict(
                    algorithm="aes-gcm",
                    algorithm_explicit=True,
                    encryption_data="chacha20-poly1305",
                ),
                ["--encryption-data chacha20-poly1305"],
            ),
            (
                dict(
                    algorithm="chacha20-poly1305",
                    algorithm_explicit=True,
                    encryption_data="chacha20-poly1305",
                ),
                ["--algorithm chacha20-poly1305", "--encryption-data chacha20-poly1305"],
            ),
            (
                dict(
                    algorithm="xchacha20-poly1305",
                    algorithm_explicit=True,
                    encryption_data="aes-gcm",
                ),
                ["--algorithm xchacha20-poly1305"],
            ),
        ):
            with self.subTest(given=given):
                code, err, warnings = self._settle(**given)
                self.assertIn(self.SAYS, err)
                for name in named:
                    self.assertIn(name, err)
                self.assertNotIn("is chosen with", err)
                self.assertNotIn("cascade", err)
                if self.REFUSED:
                    self.assertEqual(code, 1, err)
                else:
                    # the 1.4 line accepts the command line as release 1.4.9
                    # did - and says so, also under --quiet and in the --json
                    # document
                    self.assertEqual(code, 0, err)
                    self.assertTrue(any(self.SAYS in t for t in warnings))

    def test_nothing_is_said_when_aes_gcm_or_nothing_was_asked_for(self):
        for given in (
            dict(),
            dict(algorithm="aes-gcm", algorithm_explicit=True),
            dict(algorithm="aes-gcm", algorithm_explicit=True, encryption_data="aes-gcm"),
            dict(encryption_data="aes-gcm"),
        ):
            with self.subTest(given=given):
                code, err, warnings = self._settle(**given)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                self.assertEqual(warnings, [])


class TestAliases(_Case):
    """S6: an alias selects what its help promises, or the run is refused."""

    def _apply(self, **given):
        from openssl_encrypt.modules.cli_aliases import add_cli_aliases, process_cli_aliases

        parser = argparse.ArgumentParser()
        parser.add_argument("--algorithm", action=ExplicitAlgorithmAction, default="fernet")
        parser.add_argument("--template", default=None)
        parser.add_argument("--encryption-data", default=None)
        parser.set_defaults(action="encrypt")  # the aliases select only for an encryption
        processor = add_cli_aliases(parser)
        args, errors = process_cli_aliases(parser.parse_args(given.pop("argv")), processor)
        self.assertEqual(errors, [])
        return args

    def test_the_algorithm_an_alias_stands_for_is_selected(self):
        for argv, algorithm in (
            (["--crypto-family", "aes"], "aes-gcm"),
            (["--crypto-family", "chacha"], "chacha20-poly1305"),
            (["--crypto-family", "xchacha"], "xchacha20-poly1305"),
            (["--quantum-safe", "pq-standard"], "ml-kem-768-hybrid"),
            (["--quantum-safe", "pq-high"], "ml-kem-1024-hybrid"),
            (["--fast"], "aes-gcm"),
            (["--secure"], "aes-gcm"),
            (["--max-security"], "xchacha20-poly1305"),
            (["--for-personal"], "aes-gcm"),
            (["--for-business"], "xchacha20-poly1305"),
            (["--for-archival"], "ml-kem-1024-hybrid"),
            (["--for-compliance"], "aes-gcm"),
        ):
            with self.subTest(argv=argv):
                args = self._apply(argv=list(argv))
                self.assertEqual(args.algorithm, algorithm)
                self.assertTrue(args.algorithm_explicit)
                self.assertTrue(args.algorithm_from_alias)
                self.assertFalse(hasattr(args, "pqc_algorithm"))

    def _errors(self, *argv):
        from openssl_encrypt.modules.cli_aliases import add_cli_aliases

        parser = argparse.ArgumentParser()
        parser.add_argument("--algorithm", action=ExplicitAlgorithmAction, default="fernet")
        processor = add_cli_aliases(parser)
        return processor.validate_alias_combinations(parser.parse_args(list(argv)))

    def test_an_algorithm_the_user_typed_wins_over_a_symmetric_alias(self):
        args = self._apply(argv=["--crypto-family", "aes", "--algorithm", "chacha20-poly1305"])
        self.assertEqual(args.algorithm, "chacha20-poly1305")
        self.assertFalse(getattr(args, "algorithm_from_alias", False))

    def test_aliases_that_select_different_things_are_refused(self):
        for argv, word in (
            (("--crypto-family", "chacha", "--for-personal"), "different algorithms"),
            (("--quantum-safe", "pq-standard", "--for-archival"), "post-quantum algorithms"),
            (("--max-security", "--for-personal"), "different templates"),
            (("--fast", "--for-archival"), "different templates"),
            (("--quantum-safe", "pq-high", "--algorithm", "aes-gcm"), "--algorithm names"),
            (
                ("--quantum-safe", "pq-high", "--algorithm", "ml-kem-768-hybrid"),
                "--algorithm names",
            ),
        ):
            with self.subTest(argv=argv):
                errors = self._errors(*argv)
                self.assertTrue(any(word in error for error in errors), errors)

    def test_the_documented_combination_selects_a_hybrid_with_the_family_as_data_cipher(self):
        args = self._apply(
            argv=["--secure", "--crypto-family", "xchacha", "--quantum-safe", "pq-high"]
        )
        self.assertEqual(args.algorithm, "ml-kem-1024-hybrid")
        self.assertEqual(args.template, "standard")
        from openssl_encrypt.modules.pqc import PQC_CLI_DATA_CIPHERS

        if "xchacha20-poly1305" in PQC_CLI_DATA_CIPHERS:
            self.assertEqual(args.encryption_data, "xchacha20-poly1305")

    def test_a_namespace_of_a_caller_without_the_parser_record(self):
        from openssl_encrypt.modules.cli_aliases import apply_alias_overrides

        overrides = {"algorithm": "aes-gcm"}
        for value, replaced in (
            (None, True),
            ("fernet", True),  # the parser default: nothing was asked for
            ("chacha20-poly1305", False),  # a caller's own choice stays
        ):
            with self.subTest(value=value):
                args = apply_alias_overrides(argparse.Namespace(algorithm=value), dict(overrides))
                self.assertEqual(args.algorithm, "aes-gcm" if replaced else value)
        # the parser's record decides where there is one
        args = apply_alias_overrides(
            argparse.Namespace(algorithm="fernet", algorithm_explicit=True), dict(overrides)
        )
        self.assertEqual(args.algorithm, "fernet")
        args = apply_alias_overrides(
            argparse.Namespace(algorithm="chacha20-poly1305", algorithm_explicit=False),
            dict(overrides),
        )
        self.assertEqual(args.algorithm, "aes-gcm")

    def test_aliases_that_agree_are_accepted(self):
        for argv in (
            ("--crypto-family", "aes", "--secure"),
            ("--crypto-family", "aes", "--for-personal"),
            ("--secure", "--for-personal"),
            ("--quantum-safe", "pq-high", "--for-archival"),
            ("--quantum-safe", "pq-high", "--algorithm", "ml-kem-1024-hybrid"),
            ("--crypto-family", "aes", "--quantum-safe", "pq-high"),
            # the documented combination: a security level (template and a
            # default algorithm), a family and a post-quantum choice
            ("--secure", "--crypto-family", "xchacha", "--quantum-safe", "pq-high"),
            ("--max-security", "--crypto-family", "aes"),
            ("--fast", "--quantum-safe", "pq-standard"),
            ("--secure", "--for-business"),  # same template, the use case names the cipher
            (),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self._errors(*argv), [])

    def test_the_help_names_the_cipher(self):
        from openssl_encrypt.modules.cli_aliases import add_cli_aliases

        parser = argparse.ArgumentParser()
        add_cli_aliases(parser)
        # without white space: argparse wraps the help, also inside names
        text = "".join(parser.format_help().split())
        for flag, cipher in (
            ("--secure", "aes-gcm"),
            ("--for-personal", "aes-gcm"),
            ("--for-business", "xchacha20-poly1305"),
            ("--for-archival", "ml-kem-1024-hybrid"),
        ):
            start = text.rindex(flag)  # the option list, not the usage line
            self.assertIn(cipher, text[start : start + 400], flag)
        self.assertIn("requires--keystore", text)

    def test_archival_keeps_its_symmetric_part_as_the_data_cipher(self):
        args = self._apply(argv=["--for-archival"])
        self.assertEqual(args.algorithm, "ml-kem-1024-hybrid")
        from openssl_encrypt.modules.pqc import PQC_CLI_DATA_CIPHERS

        if "xchacha20-poly1305" in PQC_CLI_DATA_CIPHERS:
            self.assertEqual(args.encryption_data, "xchacha20-poly1305")

    def test_archival_does_not_overwrite_a_data_cipher_the_user_typed(self):
        from openssl_encrypt.modules.cli_aliases import add_cli_aliases, process_cli_aliases
        from openssl_encrypt.modules.crypt_utils import ExplicitValueAction

        parser = argparse.ArgumentParser()
        parser.add_argument("--algorithm", action=ExplicitAlgorithmAction, default="fernet")
        parser.add_argument("--template", default=None)
        parser.add_argument("--encryption-data", action=ExplicitValueAction, default="aes-gcm")
        parser.set_defaults(action="encrypt")
        processor = add_cli_aliases(parser)
        for typed in ("aes-gcm", "chacha20-poly1305"):
            args, errors = process_cli_aliases(
                parser.parse_args(["--for-archival", "--encryption-data", typed]), processor
            )
            self.assertEqual(errors, [])
            self.assertEqual(args.encryption_data, typed)
            self.assertTrue(args.encryption_data_explicit)

    def test_compliance_without_a_keystore_is_refused(self):
        args = types.SimpleNamespace(
            action="encrypt", algorithm="aes-gcm", require_keystore=True, keystore=None, json=False
        )
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as caught:
                crypt_cli._settle_requested_algorithm(args)
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("--for-compliance requires a keystore", err.getvalue())

    def _legacy(self, *argv):
        """The form that reaches the parser which defines the aliases (if any does)."""
        seen = {}

        def spy(*args, **kwargs):
            seen.update(kwargs)
            return True

        with mock.patch.object(crypt_cli, "encrypt_file", side_effect=spy):
            code, _stdout, err = _run_cli(
                [*argv, "encrypt", "-i", self.src, "-o", self.enc], {"CRYPT_PASSWORD": PASSWORD}
            )
        if os.path.exists(self.enc):
            os.unlink(self.enc)
        return code, err, seen

    def test_on_the_command_line(self):
        # an alias flag before the command reaches the parser that defines them
        code, err, seen = self._legacy("--crypto-family", "chacha", "--secure")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen.get("algorithm"), "chacha20-poly1305")
        self.assertFalse(seen.get("cascade"))
        # a hybrid needs a place for its private key (gitlab#410)
        code, err, seen = self._legacy("--quantum-safe", "pq-high", "--secure")
        self.assertEqual(code, 1, err)
        self.assertEqual(seen, {})
        self.assertIn("--pqc-store-key", err)
        # the Fernet family never ends in another cipher
        code, err, seen = self._legacy("--crypto-family", "fernet", "--secure")
        self.assertEqual(code, 1, err)
        self.assertEqual(seen, {})
        self.assertIn("--crypto-family fernet", err)
        self.assertIn("instead of Fernet", err)

    def test_a_fernet_alias_with_a_key_derivation_of_its_own_is_written(self):
        ran = 0
        # the configuration step takes its custom branch for each of these; the
        # refusal is decided by that branch, not predicted before it
        for options in (
            ("--argon2-rounds", "3"),
            ("--use-argon2",),
            ("--sha512-rounds", "5"),
            ("--scrypt-rounds", "1", "--scrypt-n", "16384"),
            ("--argon2-preset", "low"),
            ("--enable-argon2", "--argon2-rounds", "1"),
            ("--argon2-rounds", "3", "--enable-argon2"),
        ):
            with self.subTest(options=options):
                code, err, seen = self._legacy("--crypto-family", "fernet", *options)
                if code == 2:
                    continue  # a form this release line's routing does not accept
                ran += 1
                self.assertEqual(code, 0, err)
                self.assertEqual(seen.get("algorithm"), "fernet")
                self.assertFalse(seen.get("cascade"))
        # at least one of the forms really reached the configuration step on
        # this release line (the 1.4 line routes the ones that end in a flag)
        self.assertGreaterEqual(ran, 1)
        # the branch itself, on every line: no refusal when the configuration
        # is not replaced, whatever led there
        args = types.SimpleNamespace(
            action="encrypt",
            algorithm_explicit=True,
            algorithm_requested="fernet",
            algorithm_from_alias=True,
            json=False,
            quiet=True,
        )
        crypt_cli._fernet_replaced_by(args, "the template's cipher (fernet)", "fernet")

    def test_alias_errors_under_json_are_one_error_document(self):
        with mock.patch.object(crypt_cli, "encrypt_file", return_value=True):
            code, stdout, err = _run_cli(
                ["--json", "--crypto-family", "chacha", "--for-personal"]
                + ["encrypt", "-i", self.src, "-o", self.enc],
                {"CRYPT_PASSWORD": PASSWORD},
            )
        if os.path.exists(self.enc):
            os.unlink(self.enc)
        self.assertEqual(code, 1, err)
        self.assertIn("Aliases select different algorithms", err)
        lines = [line for line in stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, stdout)
        document = json.loads(lines[0])
        self.assertEqual(document["status"], "error")
        self.assertIn("different algorithms", document["error"]["message"])

    def test_a_template_option_that_differs_from_the_alias_is_refused(self):
        for argv, refused in (
            (("--max-security", "--quick"), True),
            (("--for-personal", "--paranoid"), True),
            (("--secure", "--template", "quick"), True),
            (("--fast", "--standard"), True),
            (("--secure", "--standard"), False),
            (("--max-security", "--paranoid"), False),
            (("--quick",), False),
            (("--quick", "--paranoid"), False),  # no alias: the options decide as before
        ):
            with self.subTest(argv=argv):
                errors = self._template_errors(*argv)
                self.assertEqual(any("different templates" in e for e in errors), refused, errors)

    def _template_errors(self, *argv):
        from openssl_encrypt.modules.cli_aliases import add_cli_aliases

        parser = argparse.ArgumentParser()
        parser.add_argument("--algorithm", action=ExplicitAlgorithmAction, default="fernet")
        for flag in ("--quick", "--standard", "--paranoid"):
            parser.add_argument(flag, action="store_true")
        parser.add_argument("--template", default=None)
        processor = add_cli_aliases(parser)
        return processor.validate_alias_combinations(parser.parse_args(list(argv)))

    def test_a_typed_hybrid_that_is_the_alias_one_still_gets_its_data_cipher(self):
        from openssl_encrypt.modules.cli_aliases import add_cli_aliases, process_cli_aliases
        from openssl_encrypt.modules.crypt_utils import ExplicitValueAction
        from openssl_encrypt.modules.pqc import PQC_CLI_DATA_CIPHERS

        if "xchacha20-poly1305" not in PQC_CLI_DATA_CIPHERS:
            self.skipTest("xchacha20-poly1305 is no data cipher of the hybrids here")
        parser = argparse.ArgumentParser()
        parser.add_argument("--algorithm", action=ExplicitAlgorithmAction, default="fernet")
        parser.add_argument("--template", default=None)
        parser.add_argument("--encryption-data", action=ExplicitValueAction, default="aes-gcm")
        parser.set_defaults(action="encrypt")
        processor = add_cli_aliases(parser)
        args, errors = process_cli_aliases(
            parser.parse_args(["--for-archival", "--algorithm", "ml-kem-1024-hybrid"]), processor
        )
        self.assertEqual(errors, [])
        self.assertEqual(args.algorithm, "ml-kem-1024-hybrid")
        self.assertEqual(args.encryption_data, "xchacha20-poly1305")
        args, errors = process_cli_aliases(
            parser.parse_args(
                ["--for-archival", "--algorithm", "ml-kem-1024-hybrid"]
                + ["--encryption-data", "aes-gcm"]
            ),
            processor,
        )
        self.assertEqual(errors, [])
        self.assertEqual(args.encryption_data, "aes-gcm")

    def test_a_typed_fernet_with_a_template_is_replaced_and_that_is_said(self):
        code, _stdout, err, seen = self._planned("--algorithm", "fernet", "--quick")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen.get("algorithm"), "aes-gcm-siv")
        self.assertIn("Note: --algorithm fernet is replaced by", err)
        self.assertIn("the template's cipher (aes-gcm-siv)", err)
        code, _stdout, err, seen = self._planned("--algorithm", "fernet", "--paranoid", "--quiet")
        self.assertEqual(code, 0, err)
        self.assertNotIn("Note: --algorithm fernet", err)
        # nothing is said when nothing was typed
        code, _stdout, err, seen = self._planned("--quick")
        self.assertEqual(code, 0, err)
        self.assertNotIn("Note: --algorithm fernet", err)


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


class TestReadingAFileNeverDependsOnTheseOptions(_Case):
    """Confirmation review: only encrypt and rekey are looked at."""

    ACTIONS = ("decrypt", "info", "verify", "list-recovery", "check-password", "armor", "shred")

    def test_the_settlement_does_nothing_for_other_actions(self):
        for action in self.ACTIONS:
            for given in (
                dict(algorithm="ml-kem-768-hybrid", algorithm_explicit=True),
                dict(algorithm="kyber768-hybrid"),
                dict(algorithm="a,b,c", algorithm_explicit=True),
                dict(algorithm="aes-gcm", algorithm_explicit=True, cascade="standard"),
                dict(algorithm="fernet", cascade=True),
                dict(algorithm="fernet", cascade="bogus"),
                dict(algorithm="aes-gcm", require_keystore=True, keystore=None),
                dict(algorithm="xchacha20-poly1305", algorithm_explicit=True, for_identity=["a"]),
            ):
                with self.subTest(action=action, given=given):
                    args = types.SimpleNamespace(action=action, json=False, input=self.src, **given)
                    with mock.patch.object(crypt_cli, "_liboqs_usable", return_value=False):
                        with mock.patch.object(
                            crypt_cli, "_source_algorithm_of", return_value="ml-kem-768-hybrid"
                        ):
                            crypt_cli._settle_requested_algorithm(args)  # never refuses
                    self.assertIsNone(args.algorithm_requested)
                    self.assertIsNone(crypt_cli._explicit_single_algorithm(args))
                    # the profile's cascade is taken as it always was
                    self.assertEqual(
                        crypt_cli._profile_cascade_applies(args, {"cascade": "standard"}),
                        not given.get("cascade"),
                    )

    def test_aliases_do_nothing_new_for_a_reading_action(self):
        from openssl_encrypt.modules.cli_aliases import (
            add_cli_aliases,
            apply_alias_overrides,
            process_cli_aliases,
        )

        parser = argparse.ArgumentParser()
        parser.add_argument("--algorithm", action=ExplicitAlgorithmAction, default="fernet")
        for flag in ("--quick", "--standard", "--paranoid"):
            parser.add_argument(flag, action="store_true")
        parser.add_argument("--template", default=None)
        processor = add_cli_aliases(parser)
        conflicts = (
            ["--crypto-family", "chacha", "--for-personal"],
            ["--quantum-safe", "pq-high", "--algorithm", "aes-gcm"],
            ["--quantum-safe", "pq-standard", "--for-archival"],
            ["--max-security", "--quick"],
        )
        for action in self.ACTIONS:
            for argv in conflicts:
                with self.subTest(action=action, argv=argv):
                    args = parser.parse_args(argv)
                    args.action = action
                    self.assertEqual(processor.validate_alias_combinations(args, writing=False), [])
                    typed = args.algorithm
                    args, errors = process_cli_aliases(args, processor)
                    self.assertEqual(errors, [])
                    # no alias selects an algorithm there (as before gitlab#411)
                    self.assertEqual(args.algorithm, typed)
                    self.assertFalse(getattr(args, "algorithm_from_alias", False))
        # ... while an encryption with the same options is refused
        args = parser.parse_args(conflicts[0])
        args.action = "encrypt"
        self.assertTrue(process_cli_aliases(args, processor)[1])
        # the old filling of missing / None attributes is what it was
        filled = apply_alias_overrides(
            argparse.Namespace(algorithm=None, template=None),
            {"algorithm": "aes-gcm", "template": "standard", "pqc_algorithm": "ml-kem-768-hybrid"},
            writing=False,
        )
        self.assertEqual(
            (filled.algorithm, filled.template, filled.pqc_algorithm),
            ("aes-gcm", "standard", "ml-kem-768-hybrid"),
        )

    def test_decrypt_with_alias_options_that_would_be_refused_for_an_encryption(self):
        config = {"sha256": 10}
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.encrypt_file(
                self.src,
                self.enc,
                PASSWORD.encode(),
                hash_config=dict(config),
                quiet=True,
                algorithm="aes-gcm",
            )
        back = os.path.join(self.tmp, "back")
        for options in (
            ("--crypto-family", "chacha", "--for-personal"),
            ("--max-security", "--quick", "--crypto-family", "aes", "--for-personal"),
        ):
            with self.subTest(options=options):
                if os.path.exists(back):
                    os.unlink(back)
                code, _stdout, err = _run_cli(
                    [*options, "decrypt", "-i", self.enc, "-o", back], {"CRYPT_PASSWORD": PASSWORD}
                )
                self.assertEqual(code, 0, err)
                with open(back, "rb") as handle:
                    self.assertEqual(handle.read(), PLAINTEXT)

    def test_decrypt_with_a_stray_algorithm_value_and_without_liboqs(self):
        import builtins

        config = {"sha256": 10}
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.encrypt_file(
                self.src,
                self.enc,
                PASSWORD.encode(),
                hash_config=dict(config),
                quiet=True,
                algorithm="aes-gcm",
            )
        real_import = builtins.__import__

        def blocked(name, *args, **kwargs):
            if name == "oqs" or name.startswith("oqs."):
                raise ImportError("oqs is blocked for this test")
            return real_import(name, *args, **kwargs)

        back = os.path.join(self.tmp, "back")
        for stray in ("ml-kem-768-hybrid", "kyber768-hybrid"):
            with self.subTest(stray=stray):
                if os.path.exists(back):
                    os.unlink(back)
                with mock.patch.object(builtins, "__import__", side_effect=blocked):
                    # the form that reaches the parser which accepts the option
                    # on decrypt; where every command goes to the sub-command
                    # parsers it is a usage error (as on release 1.4.9)
                    code, _stdout, err = _run_cli(
                        ["--algorithm", stray, "decrypt", "-i", self.enc, "-o", back],
                        {"CRYPT_PASSWORD": PASSWORD},
                    )
                self.assertNotEqual(code, 1, err)
                self.assertNotIn("needs liboqs-python", err)
                if code == 0:
                    with open(back, "rb") as handle:
                        self.assertEqual(handle.read(), PLAINTEXT)
                else:
                    self.assertEqual(code, 2, err)

    def test_the_second_line_of_the_liboqs_check_is_for_encryptions_only(self):
        import inspect

        source = inspect.getsource(crypt_cli.main_with_args)
        self.assertIn('if not pqc_available and args.action == "encrypt":', source)
        self.assertNotIn('args.algorithm = "aes-gcm"', source)

    def test_liboqs_probe_fails_closed(self):
        from openssl_encrypt.modules import pqc

        with mock.patch.object(pqc, "LIBOQS_AVAILABLE", False):
            self.assertFalse(crypt_cli._liboqs_usable())
        import builtins

        real_import = builtins.__import__

        def broken(name, *args, **kwargs):
            if name == "oqs":
                raise RuntimeError("a shared library that does not load")
            return real_import(name, *args, **kwargs)

        with mock.patch.object(builtins, "__import__", side_effect=broken):
            self.assertFalse(crypt_cli._liboqs_usable())


class TestATemplateWhoseOwnCipherIsFernet(_Case):
    """Confirmation review (B1): "replaced by itself" is never reported."""

    def test_the_helper_never_reports_a_replacement_by_the_same_algorithm(self):
        for alias in (False, True):
            for action in ("encrypt", "rekey"):
                args = types.SimpleNamespace(
                    action=action,
                    algorithm_explicit=True,
                    algorithm_requested="fernet",
                    algorithm_from_alias=alias,
                    json=False,
                    quiet=False,
                )
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    crypt_cli._fernet_replaced_by(args, "the template's cipher (fernet)", "fernet")
                self.assertEqual(err.getvalue(), "")
        # ... and a real replacement is: refused for an alias, said for a typed value
        args = types.SimpleNamespace(
            action="encrypt",
            algorithm_explicit=True,
            algorithm_requested="fernet",
            algorithm_from_alias=True,
            json=False,
            quiet=False,
        )
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            crypt_cli._fernet_replaced_by(
                args, "the template's cipher (aes-gcm-siv)", "aes-gcm-siv"
            )
        args.algorithm_from_alias = False
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            crypt_cli._fernet_replaced_by(
                args, "the template's cipher (aes-gcm-siv)", "aes-gcm-siv"
            )
        self.assertIn("is replaced by the template's cipher (aes-gcm-siv)", err.getvalue())
        # nothing was asked for: nothing is said
        quiet = types.SimpleNamespace(
            action="encrypt", algorithm_explicit=False, algorithm_requested=None, json=False
        )
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            crypt_cli._fernet_replaced_by(quiet, "x", "aes-gcm")
        self.assertEqual(err.getvalue(), "")

    def test_a_typed_fernet_with_the_quick_template_file_is_fernet_without_a_note(self):
        code, _stdout, err, seen = self._planned("--algorithm", "fernet", "--template", "quick")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen.get("algorithm"), "fernet")
        self.assertNotIn("is replaced by", err)
        code, _stdout, err, seen = self._planned("--template", "quick")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen.get("algorithm"), "fernet")

    def _legacy(self, *argv):
        seen = {}

        def spy(*args, **kwargs):
            seen.update(kwargs)
            return True

        with mock.patch.object(crypt_cli, "encrypt_file", side_effect=spy):
            code, _stdout, err = _run_cli(
                [*argv, "encrypt", "-i", self.src, "-o", self.enc], {"CRYPT_PASSWORD": PASSWORD}
            )
        if os.path.exists(self.enc):
            os.unlink(self.enc)
        return code, err, seen

    def test_the_fernet_family_with_the_fast_alias_writes_fernet(self):
        # release 1.4.9 wrote Fernet with the quick template for this
        code, err, seen = self._legacy("--crypto-family", "fernet", "--fast")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen.get("algorithm"), "fernet")
        self.assertFalse(seen.get("cascade"))
        self.assertNotIn("instead of Fernet", err)


class TestAliasesOnRekey(_Case):
    """Rekey writes a file too: an alias selects there what its help names."""

    ENV = {"CRYPT_PASSWORD": PASSWORD, "OPENSSL_ENCRYPT_REKEY_PASSWORD": PASSWORD + "2"}

    def _rekey(self, *pre):
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            with mock.patch.object(crypt_cli, "_source_algorithm_of", return_value="aes-gcm"):
                with mock.patch.object(
                    crypt_cli, "_resolve_second_password", side_effect=lambda args: None
                ) as second:
                    code, stdout, err = _run_cli(
                        [*pre, "rekey", "-i", self.src, "-o", self.enc], self.ENV
                    )
        if os.path.exists(self.enc):
            os.unlink(self.enc)
        self.second_password_calls = second.call_count
        self.stdout = stdout
        return code, err, (rekey.call_args.kwargs if rekey.call_args else None)

    def test_a_family_with_a_security_level(self):
        code, err, kwargs = self._rekey("--crypto-family", "chacha", "--secure")
        self.assertIsNotNone(kwargs, f"rekey_file was not reached (status {code}): {err}")
        # release 1.4.9 applied the standard template and wrote aes-gcm-siv here
        self.assertEqual(kwargs.get("new_algorithm"), "chacha20-poly1305", err)
        self.assertFalse(kwargs.get("cascade"))

    def test_what_an_alias_selected_is_said(self):
        code, err, kwargs = self._rekey("--crypto-family", "chacha", "--secure")
        self.assertIsNotNone(kwargs, err)
        self.assertIn(
            "Note: rekey writes chacha20-poly1305 (selected by --secure, --crypto-family chacha)",
            err,
        )
        code, err, kwargs = self._rekey("--json", "--crypto-family", "chacha", "--secure")
        self.assertIsNotNone(kwargs, err)
        from openssl_encrypt.modules import json_output

        self.assertTrue(
            any("rekey writes chacha20-poly1305" in text for text in json_output.pending_warnings())
        )
        code, err, kwargs = self._rekey("--quiet", "--crypto-family", "chacha", "--secure")
        self.assertIsNotNone(kwargs, err)
        self.assertNotIn("rekey writes", err)

    def test_an_alias_is_no_consent_to_losing_the_post_quantum_part(self):
        if not crypt_core.PQC_AVAILABLE:
            self.skipTest("post-quantum support is not installed")
        hybrid = os.path.join(self.tmp, "hybrid.enc")
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.encrypt_file(
                self.src,
                hybrid,
                PASSWORD.encode(),
                hash_config={"sha256": 10},
                quiet=True,
                algorithm="ml-kem-768-hybrid",
                pqc_store_private_key=True,
            )
        before = open(hybrid, "rb").read()

        def rekey(*pre, post=()):
            # the real header is read: no stand-in for the source's algorithm
            with mock.patch.object(crypt_core, "rekey_file", return_value=True) as called:
                with mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
                    code, _stdout, err = _run_cli(
                        [*pre, "rekey", "-i", hybrid, "-o", self.enc, *post], self.ENV
                    )
            if os.path.exists(self.enc):
                os.unlink(self.enc)
            return code, err, called.call_args

        for pre in (
            ("--crypto-family", "aes", "--secure"),
            ("--crypto-family", "chacha", "--secure"),
        ):
            with self.subTest(pre=pre):
                code, err, call = rekey(*pre)
                self.assertEqual(code, 1, err)
                self.assertIsNone(call)
                self.assertIn("would not be a post-quantum hybrid any more", err)
                self.assertIn("an alias does not count", err)
        code, err, call = rekey()
        self.assertEqual(code, 1, err)
        self.assertIsNone(call)
        # a typed algorithm is the user's decision
        code, err, call = rekey(post=("--algorithm", "aes-gcm"))
        self.assertIsNotNone(call, err)
        self.assertEqual(call.kwargs.get("new_algorithm"), "aes-gcm")
        self.assertEqual(open(hybrid, "rb").read(), before)

    def test_a_post_quantum_alias_is_refused_before_any_password(self):
        with mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
            code, err, kwargs = self._rekey("--quantum-safe", "pq-high", "--secure")
        self.assertEqual(code, 1, err)
        self.assertIsNone(kwargs)
        self.assertIn("rekey cannot write a post-quantum hybrid", err)
        self.assertEqual(self.second_password_calls, 0)

    def test_the_fernet_family_with_a_template_that_replaces_it(self):
        code, err, kwargs = self._rekey("--crypto-family", "fernet", "--secure")
        self.assertEqual(code, 1, err)
        self.assertIsNone(kwargs)
        self.assertIn("instead of Fernet", err)
        # refused in the settlement: no credential was read for it
        self.assertEqual(self.second_password_calls, 0)

    def test_aliases_that_disagree_are_refused_and_json_gets_a_document(self):
        code, err, kwargs = self._rekey("--json", "--crypto-family", "chacha", "--for-personal")
        self.assertEqual(code, 1, err)
        self.assertIsNone(kwargs)
        lines = [line for line in self.stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, self.stdout)
        self.assertEqual(json.loads(lines[0])["status"], "error")

    def test_the_keystore_alias_has_no_meaning_for_rekey(self):
        args = types.SimpleNamespace(
            action="rekey", algorithm="aes-gcm", require_keystore=True, json=False, input=None
        )
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                crypt_cli._settle_requested_algorithm(args)
        self.assertIn("which rekey does not use", err.getvalue())


class TestALateRefusalLeavesNothingBehind(unittest.TestCase):
    def test_the_keyring_is_written_after_the_configuration_step(self):
        import inspect

        # gitlab#422 moved the write further: it happens in the dispatch
        # finally, for a run that succeeded, through one helper.
        source = inspect.getsource(crypt_cli.main_with_args)
        self.assertNotIn("_keyring.set_password(", source)
        store = source.index("_store_password_in_keyring(args, _keyring_secret)")
        self.assertEqual(source.count("_store_password_in_keyring("), 1)
        self.assertGreater(store, source.index("get_template_config(SecurityTemplate.PARANOID)"))
        self.assertGreater(store, source.index("all_hash_rounds_zero and all_kdfs_disabled"))
        self.assertGreater(store, source.index("except _DispatchFailed:"))
        self.assertLess(source.index("args._keyring_store_pending = True"), store)

    def test_a_refusal_announces_only_a_password_file_this_run_wrote(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = os.path.join(tmp, "pw.txt")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("a password\n")

        def refuse(args):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                crypt_cli._refuse_request(args, "no")
            self.assertEqual(caught.exception.code, 1)
            return err.getvalue()

        # nothing was written by this run: no word about the file at that path
        args = types.SimpleNamespace(json=False, random_password_out=path)
        self.assertNotIn("pw.txt", refuse(args))
        # this run wrote it: announced
        args._random_password_file_written = True
        said = refuse(args)
        self.assertIn("a password file may remain at", said)
        self.assertNotIn("a password\n", said)
        # ... and a failing announcement never replaces the refusal
        with mock.patch.object(
            crypt_cli, "_warn_orphan_random_password", side_effect=RuntimeError("x")
        ):
            refuse(args)

    def test_a_password_file_of_an_earlier_run_is_left_alone_and_not_called_removable(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        src, out = os.path.join(tmp, "plain"), os.path.join(tmp, "out.enc")
        with open(src, "wb") as handle:
            handle.write(PLAINTEXT)
        earlier = os.path.join(tmp, "pw.txt")
        with open(earlier, "w", encoding="utf-8") as handle:
            handle.write("the password of yesterday's file\n")
        code, _stdout, err = _run_cli(
            ["encrypt", "-i", src, "-o", out, "--random", "24", "--random-password-out", earlier]
            + ["--cascade", "--algorithm", "aes-gcm"]
        )
        self.assertEqual(code, 1, err)
        self.assertIn("--cascade requires comma-separated algorithms", err)
        with open(earlier, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "the password of yesterday's file\n")
        for phrase in ("may remain", "remove it", "pw.txt"):
            self.assertNotIn(phrase, err)
        self.assertFalse(os.path.exists(out))

    def test_the_flag_is_set_as_soon_as_this_run_created_the_file(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = os.path.join(tmp, "pw.txt")
        events = []
        real_write = os.write

        def write(fd, data):
            events.append("write")
            return real_write(fd, data)

        with mock.patch.object(os, "write", side_effect=write):
            crypt_cli._write_generated_password_file(
                path, "generated", created=lambda: events.append("created")
            )
        # before the write and the syncs: a signal in between finds it announced
        self.assertEqual(events[:2], ["created", "write"])
        # a path that already exists is never labelled as this run's
        events.clear()
        with self.assertRaises(Exception):
            crypt_cli._write_generated_password_file(
                path, "another", created=lambda: events.append("created")
            )
        self.assertEqual(events, [])
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "generated\n")
        import inspect

        source = inspect.getsource(crypt_cli.main_with_args)
        self.assertIn("created=lambda: setattr(", source)
        self.assertNotIn("args._random_password_file_written = True", source)

    def test_the_flag_of_an_earlier_run_does_not_survive_into_the_next(self):
        for action in ("encrypt", "rekey", "decrypt", "info"):
            args = types.SimpleNamespace(
                action=action,
                algorithm="fernet" if action != "rekey" else None,
                cascade=None,
                json=False,
                input=None,
                _random_password_file_written=True,
            )
            with mock.patch.object(crypt_cli, "_source_algorithm_of", return_value=None):
                crypt_cli._settle_requested_algorithm(args)
            self.assertFalse(args._random_password_file_written, action)

    def test_a_template_that_cannot_be_used_ends_the_run_before_a_password_is_delivered(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        src, out = os.path.join(tmp, "plain"), os.path.join(tmp, "out.enc")
        with open(src, "wb") as handle:
            handle.write(PLAINTEXT)
        password_file = os.path.join(tmp, "pw.txt")
        with mock.patch.object(
            crypt_cli, "_resolve_second_password", side_effect=AssertionError("credential used")
        ):
            code, _stdout, err = _run_cli(
                ["encrypt", "-i", src, "-o", out, "--template", "no-such-template-411"]
                + ["--random", "24", "--random-password-out", password_file]
            )
        self.assertNotEqual(code, 0, err)
        self.assertFalse(os.path.exists(password_file), "no password was generated and delivered")
        self.assertFalse(os.path.exists(out))

    def test_the_note_about_a_fernet_alias_comes_after_the_last_gate(self):
        import inspect

        source = inspect.getsource(crypt_cli.main_with_args)
        note = source.index("_note_alias_rekey_outcome(args)")
        self.assertEqual(source.count("_note_alias_rekey_outcome(args)"), 1)
        self.assertGreater(note, source.index("_reject_zero_pass_kdf_rounds(hash_config)"))
        self.assertGreater(note, source.rindex("_reject_unapplied_kdf_parameters("))


class TestSmallThings(_Case):
    def _legacy(self, *argv, post=()):
        seen = {}

        def spy(*args, **kwargs):
            seen.update(kwargs)
            seen["hash_config"] = kwargs.get("hash_config", args[3] if len(args) > 3 else None)
            return True

        with mock.patch.object(crypt_cli, "encrypt_file", side_effect=spy):
            code, _stdout, err = _run_cli(
                [*argv, "encrypt", "-i", self.src, "-o", self.enc, *post],
                {"CRYPT_PASSWORD": PASSWORD},
            )
        if os.path.exists(self.enc):
            os.unlink(self.enc)
        return code, err, seen

    def test_a_named_template_is_loaded_once(self):
        real = crypt_cli.get_template_config
        loads = []

        def counting(name):
            loads.append(name)
            return real(name)

        # the settlement has to look at the template here (a Fernet alias), and
        # the configuration step then builds the configuration from it
        with mock.patch.object(crypt_cli, "get_template_config", side_effect=counting):
            code, err, seen = self._legacy(
                "--crypto-family", "fernet", "--use-argon2", post=("--template", "quick")
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(seen.get("algorithm"), "fernet")
        self.assertEqual(loads, ["quick"], "one load for the whole run")

    def test_a_template_that_a_caller_planted_is_never_used(self):
        planted = {"hash_config": {"algorithm": "aes-gcm", "sha256": 1}}
        real = crypt_cli.get_template_config
        for action in ("encrypt", "rekey", "decrypt", "info"):
            for value in (planted, ("quick", planted), ("other", planted)):
                with self.subTest(action=action, value=type(value).__name__):
                    args = types.SimpleNamespace(
                        action=action,
                        algorithm="fernet",
                        cascade=None,
                        json=False,
                        template="quick",
                        input=None,
                        _loaded_template_config=value,
                    )
                    crypt_cli._settle_requested_algorithm(args)
                    kept = args._loaded_template_config
                    if action in ("encrypt", "rekey"):
                        # the named template, really loaded by this run
                        self.assertEqual(kept, ("quick", real("quick")))
                        self.assertNotEqual(kept[1], planted)
                    else:
                        self.assertIsNone(kept)
        # what the settlement loads itself is kept with its name ...
        args = types.SimpleNamespace(
            action="encrypt",
            algorithm="fernet",
            algorithm_explicit=True,
            algorithm_from_alias=True,
            template="quick",
            cascade=None,
            json=False,
            _loaded_template_config=("quick", planted),
        )
        crypt_cli._settle_requested_algorithm(args)
        name, config = args._loaded_template_config
        self.assertEqual(name, "quick")
        self.assertEqual(config, real("quick"))
        # ... and the configuration step reuses it only under that name
        import inspect

        source = inspect.getsource(crypt_cli.main_with_args)
        self.assertIn("_kept[0] == args.template", source)

    def test_a_typed_cascade_wins_over_an_algorithm_an_alias_chose(self):
        from openssl_encrypt.modules import json_output

        for cascade, expected in ((True, "standard"), ("paranoia", "paranoia")):
            with self.subTest(cascade=cascade):
                json_output.reset_emitted()
                args = types.SimpleNamespace(
                    action="rekey",
                    algorithm="aes-gcm",
                    algorithm_explicit=True,
                    algorithm_from_alias=True,
                    secure=True,
                    cascade=cascade,
                    json=False,
                    quiet=False,
                    input=None,
                )
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    crypt_cli._settle_requested_algorithm(args)  # no refusal
                self.assertEqual(args.cascade, expected)
                self.assertIsNone(args.algorithm)
                self.assertIsNone(args.algorithm_requested)
                self.assertFalse(args.algorithm_from_alias)
                self.assertIn(f"rekey writes the cascade of --cascade {expected}", err.getvalue())
                self.assertIn("(selected by --secure) is not used", err.getvalue())
                self.assertTrue(json_output.pending_warnings())
        json_output.reset_emitted()
        # a TYPED algorithm next to a preset still contradicts it
        args = types.SimpleNamespace(
            action="rekey",
            algorithm="aes-gcm",
            algorithm_explicit=True,
            cascade="paranoia",
            json=False,
            input=None,
        )
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            crypt_cli._settle_requested_algorithm(args)
        # encrypt: a preset wins over the alias's algorithm as well
        args = types.SimpleNamespace(
            action="encrypt",
            algorithm="aes-gcm",
            algorithm_explicit=True,
            algorithm_from_alias=True,
            cascade="standard",
            json=False,
        )
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            crypt_cli._settle_requested_algorithm(args)
        self.assertEqual(args.algorithm, "fernet")
        self.assertIsNone(crypt_cli._explicit_single_algorithm(args))
        self.assertIn("encrypt writes the cascade of --cascade standard", err.getvalue())
        self.assertIn("aes-gcm", err.getvalue())
        # ... but never at the price of the post-quantum part an alias asked for
        for action in ("encrypt", "rekey"):
            args = types.SimpleNamespace(
                action=action,
                algorithm="ml-kem-1024-hybrid",
                algorithm_explicit=True,
                algorithm_from_alias=True,
                quantum_safe="pq-high",
                cascade="standard",
                json=False,
                input=None,
            )
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                crypt_cli._settle_requested_algorithm(args)
            self.assertEqual(caught.exception.code, 1)
            self.assertIn("--quantum-safe pq-high", err.getvalue())
            self.assertIn("post-quantum hybrid", err.getvalue())

    def test_the_note_about_a_fernet_alias_on_rekey_waits_for_the_outcome(self):
        from openssl_encrypt.modules import json_output

        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)
        args = types.SimpleNamespace(
            action="rekey",
            algorithm="fernet",
            algorithm_explicit=True,
            algorithm_from_alias=True,
            crypto_family="fernet",
            cascade=None,
            json=False,
            quiet=False,
            input=None,
        )
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            crypt_cli._settle_requested_algorithm(args)
        self.assertNotIn("rekey writes", err.getvalue())
        self.assertEqual(json_output.pending_warnings(), [])
        # once the configuration step has left Fernet in place it is said
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            crypt_cli._note_alias_rekey_outcome(args)
        self.assertIn("rekey writes fernet (selected by --crypto-family fernet)", err.getvalue())
        # ... and not when the step replaced it (it refuses in that case)
        json_output.reset_emitted()
        args.algorithm = "aes-gcm-siv"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            crypt_cli._note_alias_rekey_outcome(args)
        self.assertEqual(err.getvalue(), "")

    def test_a_keyless_hidden_header_does_not_hide_a_post_quantum_source(self):
        if not crypt_core.PQC_AVAILABLE:
            self.skipTest("post-quantum support is not installed")
        hidden = os.path.join(self.tmp, "hidden-hybrid.enc")
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.encrypt_file(
                self.src,
                hidden,
                PASSWORD.encode(),
                hash_config={"sha256": 10},
                quiet=True,
                algorithm="ml-kem-768-hybrid",
                pqc_store_private_key=True,
                hidden_header=True,
            )
        with open(hidden, "rb") as handle:
            # no plain base64 JSON header at the start of the file
            self.assertFalse(handle.read(3) == b"eyJ", "the header is whitened")
        self.assertEqual(crypt_cli._source_algorithm_of(hidden), "ml-kem-768-hybrid")
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            code, _stdout, err = _run_cli(
                ["rekey", "-i", hidden, "-o", self.enc],
                {"CRYPT_PASSWORD": PASSWORD, "OPENSSL_ENCRYPT_REKEY_PASSWORD": PASSWORD + "2"},
            )
        self.assertEqual(code, 1, err)
        rekey.assert_not_called()
        self.assertIn("would not be a post-quantum hybrid any more", err)

    def test_the_keyring_help_says_when_the_password_is_stored(self):
        from openssl_encrypt.modules.crypt_cli_subparser import setup_encrypt_parser

        parser = argparse.ArgumentParser()
        setup_encrypt_parser(parser)
        action = next(a for a in parser._actions if "--keyring-store" in a.option_strings)
        # gitlab#422: stored once the operation has succeeded
        self.assertIn("once the operation has succeeded", action.help)
        self.assertIn("rekey stores the new password", action.help)


class TestTemplateNotUsedIsNotLoaded(unittest.TestCase):
    """--quick / --standard / --paranoid win over --template in the configuration
    step, so the settlement must not load (and fail on, or warn about) a
    template the run never uses."""

    def _settle(self, **given):
        import argparse

        from openssl_encrypt.modules import crypt_cli

        values = dict(
            action="encrypt",
            algorithm="fernet",
            algorithm_explicit=False,
            cascade=None,
            quick=False,
            standard=False,
            paranoid=False,
            template=None,
            quiet=True,
        )
        values.update(given)
        args = argparse.Namespace(**values)
        loaded = []

        def load(name):
            loaded.append(name)
            return {"hash_config": {"algorithm": "aes-gcm"}}

        with mock.patch.object(crypt_cli, "get_template_config", load):
            crypt_cli._settle_requested_algorithm(args)
        return args, loaded

    def test_a_profile_option_next_to_a_template_loads_nothing(self):
        for flag in ("quick", "standard", "paranoid"):
            with self.subTest(flag=flag):
                args, loaded = self._settle(template="no-such-template-411", **{flag: True})
                self.assertEqual(loaded, [])
                self.assertIsNone(args._loaded_template_config)

    def test_a_template_alone_is_loaded_once(self):
        args, loaded = self._settle(template="mine")
        self.assertEqual(loaded, ["mine"])
        self.assertEqual(args._loaded_template_config[0], "mine")


if __name__ == "__main__":
    unittest.main()
