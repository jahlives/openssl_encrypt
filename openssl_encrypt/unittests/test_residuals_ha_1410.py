#!/usr/bin/env python3
"""Command-line residuals of gitlab#404, gitlab#398 and gitlab#405.

gitlab#404
    ``encrypt`` accepts ``--chunk-size``, ``--no-streaming`` and
    ``--streaming-threshold`` (only the legacy single parser defined them).
gitlab#398
    ``derive-password``: a stretching stage that runs with next to no work is
    refused on the 1.5 line and warned about on the 1.4 line; the PBKDF2
    fallback claim of the 1.4 line follows what v1.4.9 does; a "derived" value
    that is the password itself is never printed without a word. ``rekey``:
    the refusal for a file with recovery slots says why the header-only path
    is not taken.
gitlab#405
    One policy builder for the main encrypt gates; an unusable custom
    common-password list is reported as such in the ``--json`` document; the
    recovery passphrase policy honours the options that adjust the level.
"""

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

from openssl_encrypt.modules import crypt_cli, crypt_core, password_policy, recovery_slots
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, encrypt_file
from openssl_encrypt.modules.crypt_errors import ValidationError
from openssl_encrypt.modules.recovery_slots import generate_recovery_code

# Line constant: the 1.5 line refuses what the 1.4 line only warns about.
REFUSES = crypt_cli.DERIVE_PASSWORD_REFUSES_ZERO_ROUND_STAGES
# Line constant: a custom common-password list that cannot be read stops the
# run on the 1.5 line; the 1.4 line says so and uses the built-in lists.
LIST_MUST_LOAD = password_policy.CUSTOM_PASSWORD_LIST_MUST_LOAD

PASSWORD = "Residuals-HA-Strong-Password-1!"
SALT_HEX = "000102030405060708090a0b0c0d0e0f"
TINY_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}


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


def _derive_args(**given):
    """A derive-password namespace with every stage off unless given."""
    values = {f"enable_{stage}": False for stage in ("argon2", "scrypt", "balloon", "randomx")}
    values["enable_hkdf"] = False
    values.update(given)
    return types.SimpleNamespace(**values)


class TestEncryptStreamingOptions(unittest.TestCase):
    """gitlab#404 item 1."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain.bin")
        with open(self.src, "wb") as handle:
            handle.write(os.urandom(300 * 1024))

    def _encrypt(self, *options):
        out = os.path.join(self.tmp, f"out{len(os.listdir(self.tmp))}.enc")
        seen = {}
        real = crypt_core.encrypt_file

        def spy(*args, **kwargs):
            for name in ("chunk_size", "no_streaming", "streaming_threshold"):
                seen[name] = kwargs.get(name)
            return real(*args, **kwargs)

        with mock.patch.object(crypt_cli, "encrypt_file", side_effect=spy):
            code, _stdout, err = _run_cli(
                ["encrypt", "-i", self.src, "-o", out, "--quick", *options],
                {"CRYPT_PASSWORD": PASSWORD},
            )
        return code, err, seen, out

    def _streaming_header(self, path):
        return crypt_core.extract_file_metadata(path)["metadata"].get("streaming")

    def test_the_three_options_are_accepted_and_reach_the_encryption(self):
        code, err, seen, out = self._encrypt("--chunk-size", "64K", "--streaming-threshold", "100K")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen["chunk_size"], 64 * 1024)
        self.assertEqual(seen["streaming_threshold"], 100 * 1024)
        self.assertFalse(seen["no_streaming"])
        header = self._streaming_header(out)
        self.assertIsInstance(header, dict, "a file above the threshold is streamed")
        self.assertEqual(header["chunk_size"], 64 * 1024)

    def test_the_file_written_with_them_decrypts(self):
        code, err, _seen, out = self._encrypt(
            "--chunk-size", "64K", "--streaming-threshold", "100K"
        )
        self.assertEqual(code, 0, err)
        back = os.path.join(self.tmp, "back.bin")
        code, _stdout, err = _run_cli(
            ["decrypt", "-i", out, "-o", back], {"CRYPT_PASSWORD": PASSWORD}
        )
        self.assertEqual(code, 0, err)
        with open(back, "rb") as got, open(self.src, "rb") as want:
            self.assertEqual(got.read(), want.read())

    def test_no_streaming_wins_over_the_threshold(self):
        code, err, seen, out = self._encrypt("--streaming-threshold", "100K", "--no-streaming")
        self.assertEqual(code, 0, err)
        self.assertTrue(seen["no_streaming"])
        self.assertFalse(self._streaming_header(out))

    def test_without_them_a_small_file_is_not_streamed(self):
        code, err, seen, out = self._encrypt()
        self.assertEqual(code, 0, err)
        self.assertIsNone(seen["chunk_size"])
        self.assertIsNone(seen["streaming_threshold"])
        self.assertFalse(self._streaming_header(out))

    def test_a_value_that_is_no_size_is_refused(self):
        for option, value in (
            ("--chunk-size", "many"),
            ("--chunk-size", " "),
            ("--chunk-size", "-4"),
            ("--chunk-size", "K"),
            ("--streaming-threshold", "-1"),
            ("--streaming-threshold", "1X"),
        ):
            with self.subTest(option=option, value=value):
                code, err, seen, out = self._encrypt(f"{option}={value}")
                self.assertEqual(code, 1, err)
                self.assertIn(f"Invalid {option}", err)
                self.assertEqual(seen, {}, "nothing was encrypted")
                self.assertFalse(os.path.exists(out))

    def test_zero_means_the_default_as_in_release_149(self):
        code, err, seen, out = self._encrypt("--chunk-size", "0", "--streaming-threshold", "0")
        self.assertEqual(code, 0, err)
        self.assertIsNone(seen["chunk_size"])
        self.assertIsNone(seen["streaming_threshold"])
        self.assertFalse(self._streaming_header(out))

    def test_an_invalid_size_under_json_is_one_error_document(self):
        out = os.path.join(self.tmp, "json.enc")
        code, stdout, err = _run_cli(
            ["encrypt", "-i", self.src, "-o", out, "--quick", "--json", "--chunk-size", "many"],
            {"CRYPT_PASSWORD": PASSWORD},
        )
        self.assertEqual(code, 1, err)
        lines = [line for line in stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, stdout)
        document = json.loads(lines[0])
        self.assertEqual(document["status"], "error")
        self.assertIn("--chunk-size", document["error"]["message"])
        self.assertFalse(os.path.exists(out))

    def test_where_the_options_have_no_effect_it_is_said(self):
        note = crypt_cli._streaming_options_without_effect
        ns = types.SimpleNamespace
        self.assertIsNone(note(ns(input=self.src)))
        self.assertIsNone(note(ns(input=self.src, chunk_size="1M")))
        text = note(ns(input=self.src, chunk_size="1M", for_identity="alice"))
        self.assertIn("--for", text)
        self.assertIn("--chunk-size", text)
        text = note(ns(input="/dev/stdin", streaming_threshold="1M", no_streaming=True))
        if not os.path.isfile("/dev/stdin"):
            self.assertIn("no regular file", text)
            self.assertIn("--streaming-threshold / --no-streaming", text)

    def test_a_chunk_size_no_reader_accepts_is_still_refused(self):
        code, err, _seen, out = self._encrypt("--chunk-size", "1", "--streaming-threshold", "1K")
        self.assertNotEqual(code, 0)
        self.assertIn("chunk size", err)
        self.assertFalse(os.path.exists(out))

    def test_helper(self):
        read = crypt_cli._streaming_size_option
        self.assertIsNone(read(types.SimpleNamespace(), "chunk_size", "--chunk-size"))
        self.assertIsNone(read(types.SimpleNamespace(chunk_size=""), "chunk_size", "--chunk-size"))
        args = types.SimpleNamespace(chunk_size="2m")
        self.assertEqual(read(args, "chunk_size", "--chunk-size"), 2 * 1024 * 1024)


class TestDerivePasswordWorkFloor(unittest.TestCase):
    """gitlab#398 item 6."""

    def test_which_stages_are_under_the_floor(self):
        under = crypt_cli._derive_password_stages_under_floor
        names = lambda args: [stage for stage, _text in under(args)]  # noqa: E731
        scrypt = dict(enable_scrypt=True, scrypt_rounds=1, scrypt_r=8)
        self.assertEqual(names(_derive_args(scrypt_n=2, **scrypt)), ["scrypt"])
        self.assertEqual(names(_derive_args(scrypt_n=8192, **scrypt)), ["scrypt"])
        self.assertEqual(names(_derive_args(scrypt_n=16384, **scrypt)), [])
        # the memory is N * r: a larger block size makes up for a smaller N
        self.assertEqual(
            names(_derive_args(enable_scrypt=True, scrypt_rounds=1, scrypt_n=8192, scrypt_r=16)), []
        )
        self.assertEqual(
            names(_derive_args(enable_scrypt=True, scrypt_rounds=1, scrypt_n=16384, scrypt_r=1)),
            ["scrypt"],
        )
        # N below 1024 is never enough, whatever the block size
        self.assertEqual(
            names(_derive_args(enable_scrypt=True, scrypt_rounds=1, scrypt_n=512, scrypt_r=512)),
            ["scrypt"],
        )
        balloon = dict(enable_balloon=True, balloon_rounds=1)
        for space, time_cost, parallelism, weak in (
            (16, 1, 4, True),
            (16384, 3, 4, True),  # 512 KiB of state per instance
            (16384, 3, 64, True),  # parallelism does not add memory
            (65536, 1, 4, True),  # too few passes
            (65536, 3, 0, True),
            (65536, 3, 1, False),  # 2 MiB per instance, 3 passes
            (65536, 3, 4, False),
            (1048576, 3, 1, False),
        ):
            with self.subTest(space=space, time_cost=time_cost, parallelism=parallelism):
                args = _derive_args(
                    balloon_space_cost=space,
                    balloon_time_cost=time_cost,
                    balloon_parallelism=parallelism,
                    **balloon,
                )
                self.assertEqual(names(args), ["balloon"] if weak else [])
        # the parser defaults are at the floor
        self.assertEqual(names(_derive_args(**balloon)), [])
        # RandomX with its output cut is no stage with real work
        randomx = dict(enable_randomx=True, randomx_rounds=1)
        self.assertEqual(names(_derive_args(randomx_hash_len=16, **randomx)), ["randomx"])
        self.assertEqual(names(_derive_args(randomx_hash_len=32, **randomx)), [])
        self.assertEqual(names(_derive_args(**randomx)), [])

    def test_a_stage_that_does_not_run_is_not_this_finding(self):
        args = _derive_args(enable_scrypt=True, scrypt_rounds=0, scrypt_n=2)
        self.assertEqual(crypt_cli._derive_password_stages_under_floor(args), [])
        self.assertIsNone(crypt_cli._derive_password_floor_message(args))

    def test_no_finding_next_to_a_stage_that_does_real_work(self):
        weak = dict(enable_scrypt=True, scrypt_rounds=1, scrypt_n=2, scrypt_r=8)
        message = crypt_cli._derive_password_floor_message
        self.assertIn("--scrypt-n 2", message(_derive_args(**weak)))
        self.assertIsNone(message(_derive_args(enable_argon2=True, argon2_rounds=1, **weak)))
        self.assertIsNone(message(_derive_args(enable_randomx=True, randomx_rounds=1, **weak)))
        self.assertIsNotNone(
            message(_derive_args(enable_randomx=True, randomx_rounds=1, randomx_hash_len=8, **weak))
        )
        # ... but a second stage that does not run, or is weak itself, is no help
        self.assertIsNotNone(message(_derive_args(enable_argon2=True, argon2_rounds=0, **weak)))
        self.assertIsNotNone(
            message(
                _derive_args(
                    enable_balloon=True,
                    balloon_rounds=1,
                    balloon_space_cost=16,
                    balloon_time_cost=1,
                    **weak,
                )
            )
        )

    def test_the_text_names_the_minimum_and_never_a_secret(self):
        text = crypt_cli._derive_password_floor_message(
            _derive_args(enable_scrypt=True, scrypt_rounds=1, scrypt_n=2, scrypt_r=8)
        )
        self.assertIn("--scrypt-n 16384", text)
        self.assertIn("1.4.x" if REFUSES else "Release 1.5.0 refuses", text)

    def _derive(self, *options):
        return _run_cli(["derive-password", "--password", PASSWORD, "--salt", SALT_HEX, *options])

    def test_on_the_command_line(self):
        for options in (
            ("--enable-scrypt", "--scrypt-rounds", "1", "--scrypt-n", "2"),
            (
                "--enable-balloon",
                "--balloon-rounds",
                "1",
                "--balloon-space-cost",
                "16",
                "--balloon-time-cost",
                "1",
            ),
        ):
            with self.subTest(options=options):
                code, stdout, err = self._derive(*options)
                self.assertIn("below the minimum work", err)
                self.assertNotIn(PASSWORD, err)
                if REFUSES:
                    self.assertEqual(code, 1, err)
                    self.assertEqual(stdout.strip(), "")
                    self.assertIn("Error:", err)
                else:
                    # the 1.4 line keeps deriving the value release 1.4.9 derived
                    self.assertEqual(code, 0, err)
                    self.assertEqual(len(stdout.strip()), 64)
                    self.assertIn("WARNING:", err)

    def test_the_14_line_values_are_the_ones_of_release_149(self):
        if REFUSES:
            self.skipTest("the 1.5 line refuses these command lines")
        # measured on the v1.4.9 tag with this password and salt
        code, stdout, err = _run_cli(
            [
                "derive-password",
                "--password",
                "Xk9-vTq2-LmPw7-zR4d",
                "--salt",
                SALT_HEX,
                "--enable-scrypt",
                "--scrypt-rounds",
                "1",
                "--scrypt-n",
                "2",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(
            stdout.strip(), "f04c567050de78f04cc06135f921e90e4b6f346a5a870e41adb4b7c444f8fbd4"
        )

    def test_costs_at_the_floor_pass_without_the_finding(self):
        code, stdout, err = self._derive(
            "--enable-scrypt", "--scrypt-rounds", "1", "--scrypt-n", "16384"
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn("below the minimum work", err)
        self.assertEqual(len(stdout.strip()), 64)


class TestRandomxOutputLength(unittest.TestCase):
    """gitlab#398: --randomx-hash-len cuts the stage's output."""

    def test_derive_password_names_the_option(self):
        args = _derive_args(
            enable_randomx=True, randomx_rounds=1, randomx_hash_len=16, enable_argon2=True
        )
        args.argon2_rounds = 1
        kinds = [kind for kind, _text in crypt_cli._derive_password_option_problems(args)]
        self.assertIn("randomx-truncated", kinds)
        args.randomx_hash_len = 32
        kinds = [kind for kind, _text in crypt_cli._derive_password_option_problems(args)]
        self.assertNotIn("randomx-truncated", kinds)
        if REFUSES:
            args.randomx_hash_len = 16
            self.assertIn("--randomx-hash-len 16", crypt_cli._derive_password_kdf_refusal(args))

    def test_a_value_shorter_than_the_output_length(self):
        # whatever cut it: here a stand-in key of 16 bytes
        with mock.patch.object(
            crypt_core, "generate_key", return_value=(bytes(range(100, 116)), None, None)
        ):
            code, stdout, err = _run_cli(
                ["derive-password", "--password", PASSWORD, "--salt", SALT_HEX]
                + ["--enable-argon2", "--argon2-rounds", "1", "--json"]
            )
        self.assertIn("fewer than the 32 of --output-length", err)
        self.assertNotIn("--randomx-hash-len", err, "the cause is not guessed")
        document = json.loads(stdout.strip().splitlines()[-1])
        if REFUSES:
            self.assertEqual(code, 1, err)
            self.assertEqual(document["status"], "error")
        else:
            self.assertEqual(code, 0, err)
            self.assertEqual(document["data"]["derived"], bytes(range(100, 116)).hex())
            self.assertTrue(any("fewer than" in text for text in document["warnings"]))

    def test_encrypt_refuses_or_warns(self):
        refused = crypt_core.RANDOMX_TRUNCATED_OUTPUT_REFUSED
        self.assertEqual(refused, REFUSES)
        check = crypt_core._reject_truncated_randomx_output
        for config in (
            {"randomx": {"enabled": True, "rounds": 1, "hash_len": 16}},
            {"derivation_config": {"kdf_config": {"randomx": {"enabled": True, "hash_len": 1}}}},
        ):
            err = io.StringIO()
            with self.subTest(config=config), contextlib.redirect_stderr(err):
                if refused:
                    with self.assertRaises(ValueError) as caught:
                        check(config)
                    self.assertIn("--randomx-hash-len", str(caught.exception))
                else:
                    check(config)
                    self.assertIn("Release 1.5.0 refuses this", err.getvalue())
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for fine in (
                None,
                {},
                {"randomx": {"enabled": False, "hash_len": 1}},
                {"randomx": {"enabled": True, "hash_len": 32}},
                {"randomx": {"enabled": True}},
                {"randomx": {"enabled": True, "hash_len": 64}},
            ):
                check(fine)
        self.assertEqual(err.getvalue(), "")

    def test_an_output_length_that_is_no_integer_is_refused_on_both_lines(self):
        check = crypt_core._reject_truncated_randomx_output
        for value in (True, False, "16", 16.0, None):
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(ValueError) as caught:
                    check({"randomx": {"enabled": True, "rounds": 1, "hash_len": value}})
                self.assertIn("must be an integer", str(caught.exception))
        # not behind the test-only override of the other parameter checks
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        src, out = os.path.join(tmp, "plain"), os.path.join(tmp, "out.enc")
        with open(src, "wb") as handle:
            handle.write(b"gitlab#398\n")
        config = {"sha256": 2, "randomx": {"enabled": True, "rounds": 1, "hash_len": True}}
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Exception):
                encrypt_file(
                    src,
                    out,
                    PASSWORD.encode(),
                    quiet=True,
                    algorithm="aes-gcm",
                    hash_config=config,
                    _test_only_allow_unapplied_kdf_params=True,
                )
        self.assertFalse(os.path.exists(out))

    def test_encrypt_file_goes_through_the_check(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        src, out = os.path.join(tmp, "plain"), os.path.join(tmp, "out.enc")
        with open(src, "wb") as handle:
            handle.write(b"gitlab#398\n")
        seen = []
        real = crypt_core._reject_truncated_randomx_output

        def spy(config, **kwargs):
            seen.append((config, kwargs))
            return real(config, **kwargs)

        config = {"sha256": 2, "argon2": dict(TINY_ARGON2)}
        with mock.patch.object(crypt_core, "_reject_truncated_randomx_output", side_effect=spy):
            encrypt_file(
                src, out, PASSWORD.encode(), quiet=True, algorithm="aes-gcm", hash_config=config
            )
        # the pre-flight asks without the warning, the encryption itself with it
        self.assertIn({"warn": False}, [kwargs for _config, kwargs in seen])
        self.assertIn({}, [kwargs for _config, kwargs in seen])


class TestDerivePasswordFallbackClaim(unittest.TestCase):
    """gitlab#398 item 7: what v1.4.9 does, measured on the tag."""

    def test_rule(self):
        runs = crypt_cli._derive_password_fallback_runs
        zero = crypt_cli._derive_password_zero_round_stages
        cases = (
            # an Argon2 / scrypt / Balloon stage without rounds, alone
            (dict(enable_scrypt=True, scrypt_rounds=0), True),
            (dict(enable_argon2=True, argon2_rounds=0), True),
            # HKDF plays no part, with or without rounds
            (dict(enable_scrypt=True, scrypt_rounds=0, enable_hkdf=True, hkdf_rounds=1), True),
            (dict(enable_scrypt=True, scrypt_rounds=0, enable_hkdf=True, hkdf_rounds=0), True),
            # hkdf alone asks for no fallback
            (dict(enable_hkdf=True, hkdf_rounds=0), False),
            # an enabled RandomX stage stops it, even without rounds
            (
                dict(enable_argon2=True, argon2_rounds=0, enable_randomx=True, randomx_rounds=0),
                False,
            ),
            (dict(enable_randomx=True, randomx_rounds=0), False),
            # a stage that really runs: no fallback
            (
                dict(enable_argon2=True, argon2_rounds=1, enable_scrypt=True, scrypt_rounds=0),
                False,
            ),
        )
        for given, expected in cases:
            with self.subTest(given=given):
                args = _derive_args(**given)
                self.assertIs(runs(zero(args), args), expected)
        self.assertFalse(runs(["scrypt"], None))

    def test_the_fallback_value_next_to_hkdf_on_the_14_line(self):
        if REFUSES:
            self.skipTest("the 1.5 line has no PBKDF2 fallback and refuses the command line")
        # v1.4.9: --enable-hkdf --enable-scrypt gives the PBKDF2 fallback value
        code, stdout, err = _run_cli(
            [
                "derive-password",
                "--password",
                "Xk9-vTq2-LmPw7-zR4d",
                "--salt",
                SALT_HEX,
                "--enable-hkdf",
                "--enable-scrypt",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(
            stdout.strip(), "6542ffe8936cd018074e63e01bfb53579fe2d84df0832f6e1413f6fb03bfc32a"
        )
        self.assertIn("PBKDF2 fallback", err)
        self.assertNotIn("no password-stretching stage is enabled", err)


class TestDerivedValueThatIsThePassword(unittest.TestCase):
    """gitlab#398: a zero-round RandomX stage leaves the password as the "value"."""

    def test_helper(self):
        shows = crypt_cli._derived_value_shows_password
        self.assertTrue(shows(bytearray(b"secret-password\x00\x01"), "secret-password"))
        self.assertTrue(shows(b"secret-p", b"secret-password"))
        self.assertTrue(shows(b"secret-password", bytearray(b"secret-password")))
        self.assertFalse(shows(b"\x8f" * 32, "secret-password"))
        self.assertFalse(shows(b"sec", "secret-password"), "too short to tell")
        self.assertFalse(shows(b"abc" + b"\x00" * 29, "abc"), "too short to tell")
        # a short password counts only together with the salt that follows it
        salt = bytes(range(16))
        self.assertTrue(shows(b"abc" + salt + b"\x09" * 13, "abc", salt))
        self.assertTrue(shows(b"a" + salt[:7], b"a", salt))
        self.assertFalse(shows(b"abc" + b"\x77" * 29, "abc", salt), "chance, not the layout")
        self.assertFalse(shows(b"xbc" + salt, "abc", salt))
        self.assertFalse(shows(b"abc", "abc", salt), "three bytes are too few to tell")
        self.assertFalse(shows(b"abc" + salt, "", salt))
        self.assertTrue(shows(b"secret-p", b"secret-password", salt))
        # with a hardware token its response follows the salt (generate_key
        # builds the seed as password, salt, pepper)
        pepper = bytes(range(200, 232))
        self.assertTrue(shows(b"abc" + salt + pepper, "abc", salt, pepper))
        self.assertTrue(shows(b"ab" + salt[:9], "ab", salt, pepper))
        self.assertTrue(shows(b"abc" + salt + pepper[:5], "abc", salt, pepper))
        self.assertFalse(shows(b"abc" + pepper + salt, "abc", salt, pepper))
        self.assertFalse(shows(b"abc" + salt + b"\x00" * 13, "abc", salt, pepper))
        self.assertIn(
            "followed by the salt and, with --hsm", crypt_cli._DERIVED_VALUE_IS_INPUT_TEXT
        )
        self.assertIn("--hsm", crypt_cli._DERIVED_VALUE_IS_INPUT_TEXT)
        self.assertFalse(shows(b"", ""))
        self.assertFalse(shows(None, "secret-password"))

    def test_the_run_on_the_command_line(self):
        code, stdout, err = _run_cli(
            ["derive-password", "--password", PASSWORD, "--salt", SALT_HEX, "--enable-randomx"]
        )
        self.assertNotIn(PASSWORD, err)
        if REFUSES:
            self.assertEqual(code, 1, err)
            self.assertEqual(stdout.strip(), "")
        else:
            # release 1.4.9 printed this value; it is kept, and now said
            self.assertEqual(code, 0, err)
            self.assertTrue(stdout.strip().startswith(PASSWORD.encode().hex()))
            self.assertIn("it is the password itself", err)
            code, stdout, err = _run_cli(
                ["derive-password", "--password", PASSWORD, "--salt", SALT_HEX]
                + ["--enable-randomx", "--json"]
            )
            self.assertEqual(code, 0, err)
            document = json.loads(stdout.strip().splitlines()[-1])
            self.assertTrue(
                any("it is the password itself" in text for text in document["warnings"]),
                document.get("warnings"),
            )

    def test_the_guard_refuses_where_the_line_refuses(self):
        if not REFUSES:
            self.skipTest("the 1.4 line warns (previous test)")
        # the cause is refused earlier on this line; the guard is the backstop
        with mock.patch.object(
            crypt_core, "generate_key", return_value=(PASSWORD.encode() + b"\x00" * 32, None, None)
        ):
            code, stdout, err = _run_cli(
                [
                    "derive-password",
                    "--password",
                    PASSWORD,
                    "--salt",
                    SALT_HEX,
                    "--enable-argon2",
                    "--argon2-rounds",
                    "1",
                ]
            )
        self.assertEqual(code, 1, err)
        self.assertEqual(stdout.strip(), "")
        self.assertIn("it is the password itself", err)
        self.assertNotIn(PASSWORD, err)


class TestRekeyRefusalSaysWhy(unittest.TestCase):
    """gitlab#398 item 8."""

    FLAGS = dict(
        requested_algorithm=False,
        requested_derivation=False,
        hardware_token=False,
        pepper=False,
        parallel_kdf=False,
        pqc_key=False,
        weak_format=False,
        format_version=14,
    )

    def test_reasons(self):
        why = crypt_core._rekey_full_reencrypt_reasons
        self.assertIn("the file's own header", why(**self.FLAGS))
        self.assertIn("hardware token", why(**{**self.FLAGS, "hardware_token": True}))
        text = why(**{**self.FLAGS, "requested_algorithm": True, "parallel_kdf": True})
        self.assertIn("an algorithm was given", text)
        self.assertIn("parallel key derivation", text)
        self.assertIn("rewrites only the header", text)
        text = why(**{**self.FLAGS, "weak_format": True, "format_version": 10})
        self.assertIn("format version 10", text)

    def test_the_refusal_of_rekey_file(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        src = os.path.join(tmp, "plain")
        with open(src, "wb") as handle:
            handle.write(b"gitlab#398\n")
        source = os.path.join(tmp, "slots.enc")
        encrypt_file(
            src,
            source,
            PASSWORD.encode(),
            quiet=True,
            algorithm=EncryptionAlgorithm.AES_GCM,
            hash_config={"sha256": 2, "argon2": dict(TINY_ARGON2)},
            envelope=True,
            recovery_credentials=[{"type": "recovery_code", "code": generate_recovery_code()}],
        )
        before = open(source, "rb").read()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(Exception):
                crypt_core.rekey_file(
                    source,
                    os.path.join(tmp, "new.enc"),
                    PASSWORD.encode(),
                    b"Residuals-HA-Other-Password!",
                    quiet=True,
                    new_algorithm="aes-gcm",
                )
        text = err.getvalue()
        self.assertEqual(text.count("--allow-drop-recovery"), 1, text)
        self.assertIn("an algorithm was given", text)
        self.assertNotIn("hardware token", text)
        self.assertEqual(open(source, "rb").read(), before)
        self.assertFalse(os.path.exists(os.path.join(tmp, "new.enc")))


class TestOnePolicyBuilder(unittest.TestCase):
    """gitlab#405: the main encrypt gates and the --json text."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(b"gitlab#405\n")
        self.out = os.path.join(self.tmp, "out.enc")

    def _encrypt(self, password, *options, by="env"):
        argv = ["encrypt", "-i", self.src, "-o", self.out, "--quick", *options]
        env = {}
        if by == "env":
            env["CRYPT_PASSWORD"] = password
        else:
            argv += ["--password", password]
        return _run_cli(argv, env)

    def test_the_builder_is_the_shared_one(self):
        args = types.SimpleNamespace(
            password_policy="basic",
            min_password_length=21,
            min_password_entropy=None,
            strict_strength=False,
            disable_common_password_check=True,
            custom_password_list=None,
        )
        with mock.patch(
            "openssl_encrypt.modules.password_policy.policy_from_args", return_value="shared"
        ) as shared:
            self.assertEqual(crypt_cli._password_policy_from_args(args), "shared")
        shared.assert_called_once_with(args)
        policy = crypt_cli._password_policy_from_args(args)
        self.assertEqual(policy.min_length, 21)
        self.assertFalse(policy.check_common_passwords)

    def test_the_options_still_decide_on_both_sources(self):
        for by in ("env", "argument"):
            with self.subTest(by=by):
                code, _stdout, err = self._encrypt(PASSWORD, "--min-password-length", "64", by=by)
                self.assertEqual(code, 1, err)
                self.assertIn("too short", err)
                self.assertIn("--force-password", err)
                self.assertNotIn(PASSWORD, err)
                self.assertFalse(os.path.exists(self.out))
                code, _stdout, err = self._encrypt(PASSWORD, by=by)
                self.assertEqual(code, 0, err)
                os.unlink(self.out)

    def test_an_unusable_custom_list_is_named_in_the_json_document(self):
        missing = os.path.join(self.tmp, "no-such-list")
        for by in ("env", "argument"):
            with self.subTest(by=by):
                code, stdout, err = self._encrypt(
                    PASSWORD, "--custom-password-list", missing, "--json", by=by
                )
                if not LIST_MUST_LOAD:
                    self.assertEqual(code, 0, err)
                    self.assertIn("is not used", err)
                    os.unlink(self.out)
                    continue
                self.assertEqual(code, 1, err)
                document = json.loads(stdout.strip().splitlines()[-1])
                self.assertEqual(document["status"], "error")
                self.assertIn("cannot be applied", document["error"]["message"])
                self.assertNotIn("does not meet", document["error"]["message"])
                self.assertNotIn(PASSWORD, stdout + err)
                self.assertFalse(os.path.exists(self.out))

    def test_a_refused_password_keeps_its_json_text(self):
        code, stdout, err = self._encrypt("short", "--json")
        self.assertEqual(code, 1, err)
        document = json.loads(stdout.strip().splitlines()[-1])
        self.assertEqual(document["error"]["message"], "password does not meet the password policy")

    def test_the_prompt_stops_on_an_unusable_list_instead_of_asking_for_ever(self):
        missing = os.path.join(self.tmp, "no-such-list")
        asked = []

        def prompt(text=""):
            asked.append(text)
            if len(asked) > 2:
                raise AssertionError("asked again")
            return PASSWORD

        with mock.patch("getpass.getpass", side_effect=prompt):
            code, _stdout, err = _run_cli(
                ["encrypt", "-i", self.src, "-o", self.out, "--quick"]
                + ["--custom-password-list", missing]
            )
        self.assertEqual(len(asked), 2)
        if not LIST_MUST_LOAD:
            self.assertEqual(code, 0, err)
            self.assertIn("is not used", err)
            return
        self.assertEqual(code, 1, err)
        self.assertFalse(os.path.exists(self.out))

    def test_a_weak_password_at_the_prompt_is_asked_for_again(self):
        answers = iter(["short", "short", PASSWORD, PASSWORD])
        with mock.patch("getpass.getpass", side_effect=lambda text="": next(answers)):
            code, _stdout, err = _run_cli(["encrypt", "-i", self.src, "-o", self.out, "--quick"])
        self.assertEqual(code, 0, err)
        self.assertIn("--force-password", err)
        self.assertTrue(os.path.exists(self.out))


class TestRecoveryPassphrasePolicyOptions(unittest.TestCase):
    """gitlab#405: the options that adjust the level are honoured."""

    GOOD = "Recovery-HA-Passphrase-405-x!"

    def _args(self, **given):
        values = dict(force_password=False, password_policy="standard")
        values.update(given)
        return types.SimpleNamespace(**values)

    def _check(self, value, **given):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                result = recovery_slots._policy_checked_passphrase(
                    value, "test", self._args(**given)
                )
            except ValidationError:
                result = None
        return result, err.getvalue()

    def test_the_level_alone_is_what_it_was(self):
        self.assertEqual(self._check(self.GOOD)[0], self.GOOD)
        result, err = self._check("weak")
        self.assertIsNone(result)
        self.assertIn("standard password policy", err)
        self.assertNotIn("entropy:", err)

    def test_minimum_length(self):
        result, err = self._check(self.GOOD, min_password_length=64)
        self.assertIsNone(result)
        self.assertIn("too short", err)
        self.assertNotIn(self.GOOD, err)

    def test_minimum_entropy(self):
        result, _err = self._check(self.GOOD, min_password_entropy=100000.0)
        self.assertIsNone(result)

    def test_custom_list(self):
        listed = os.path.join(tempfile.mkdtemp(), "list.txt")
        self.addCleanup(shutil.rmtree, os.path.dirname(listed), ignore_errors=True)
        with open(listed, "w", encoding="utf-8") as handle:
            handle.write(self.GOOD + "\n")
        result, err = self._check(self.GOOD, custom_password_list=listed)
        self.assertIsNone(result)
        self.assertNotIn(self.GOOD, err)

    def test_an_unusable_custom_list_stops_and_says_so(self):
        result, err = self._check(self.GOOD, custom_password_list="/nonexistent/list-405")
        if not LIST_MUST_LOAD:
            self.assertEqual(result, self.GOOD)
            self.assertIn("is not used", err)
            return
        self.assertIsNone(result)
        self.assertIn("cannot be applied", err)
        self.assertIn("--force-password", err)

    def test_the_options_may_only_tighten(self):
        for given in (
            dict(min_password_length=4),
            dict(min_password_entropy=1.0),
            dict(disable_common_password_check=True),
        ):
            with self.subTest(given=given):
                result, err = self._check(self.GOOD, **given)
                self.assertIsNone(result)
                self.assertIn("may only tighten", err)
                self.assertNotIn(self.GOOD, err)
                self.assertTrue(
                    recovery_slots.recovery_policy_options_that_loosen(self._args(**given))
                )
                # --force-password stays the one way around the policy
                self.assertEqual(self._check(self.GOOD, force_password=True, **given)[0], self.GOOD)
        loosen = recovery_slots.recovery_policy_options_that_loosen
        self.assertEqual(loosen(self._args(min_password_length=40, min_password_entropy=200)), [])
        self.assertEqual(loosen(self._args()), [])
        self.assertEqual(
            loosen(self._args(password_policy="minimal", disable_common_password_check=True)), []
        )

    def test_add_recovery_stops_before_the_file_is_opened(self):
        args = self._args(
            add_passphrase=True,
            add_code=False,
            add_shares=None,
            min_password_length=4,
            input="/nonexistent/in",
            output="/nonexistent/out",
            password=None,
            recovery_code=None,
            json=False,
            recovery_code_out=None,
            shares_dir=".",
            quiet=True,
        )
        with mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(ValueError) as caught:
                    recovery_slots.add_recovery_cli(args)
        self.assertIn("may only tighten", str(caught.exception))

    def test_force_and_none(self):
        self.assertEqual(self._check("weak", force_password=True)[0], "weak")
        # "none" is no escape hatch: it is read as the standard level
        self.assertIsNone(self._check("weak", password_policy="none")[0])
        with self.assertRaises(ValueError):
            recovery_slots._policy_checked_passphrase("   ", "test", self._args())

    def test_add_recovery_offers_the_options(self):
        import argparse

        from openssl_encrypt.modules.crypt_cli_subparser import setup_add_recovery_parser

        parser = argparse.ArgumentParser()
        setup_add_recovery_parser(parser)
        args = parser.parse_args(
            ["-i", "a", "-o", "b", "--add-passphrase", "--min-password-length", "30"]
            + ["--min-password-entropy", "90", "--strict-strength"]
            + ["--disable-common-password-check", "--custom-password-list", "/x"]
        )
        self.assertEqual(args.min_password_length, 30)
        self.assertEqual(args.min_password_entropy, 90.0)
        self.assertTrue(args.strict_strength)
        self.assertTrue(args.disable_common_password_check)
        self.assertEqual(args.custom_password_list, "/x")


class TestReviewFollowUps(unittest.TestCase):
    """Second review: warnings in the JSON document, causes named, lists added up."""

    def _derive(self, *options):
        return _run_cli(["derive-password", "--password", PASSWORD, "--salt", SALT_HEX, *options])

    def test_the_floor_warning_is_in_the_json_document(self):
        if REFUSES:
            self.skipTest("the 1.5 line refuses the command line")
        code, stdout, err = self._derive(
            "--enable-scrypt", "--scrypt-rounds", "1", "--scrypt-n", "1024", "--json"
        )
        self.assertEqual(code, 0, err)
        document = json.loads(stdout.strip().splitlines()[-1])
        self.assertTrue(any("below the minimum work" in text for text in document["warnings"]))

    def test_an_early_refusal_under_json_is_one_error_document(self):
        if not REFUSES:
            self.skipTest("the 1.4 line warns and derives")
        for options in (
            ("--enable-scrypt", "--scrypt-rounds", "1", "--scrypt-n", "2"),
            ("--enable-argon2",),
            (),
        ):
            with self.subTest(options=options):
                code, stdout, err = self._derive(*options, "--json")
                self.assertEqual(code, 1, err)
                lines = [line for line in stdout.strip().splitlines() if line.strip()]
                self.assertEqual(len(lines), 1, stdout)
                document = json.loads(lines[0])
                self.assertEqual(document["status"], "error")
                self.assertTrue(document["error"]["message"])
                self.assertNotIn(PASSWORD, stdout + err)

    def test_an_output_length_above_what_the_action_yields(self):
        code, stdout, err = self._derive(
            "--enable-argon2", "--argon2-rounds", "1", "--output-length", "200"
        )
        self.assertIn("derive-password yields at most 128 bytes", err)
        self.assertNotIn("--randomx-hash-len", err)
        if REFUSES:
            self.assertEqual(code, 1, err)
            self.assertEqual(stdout.strip(), "")
        else:
            self.assertEqual(code, 0, err)
            self.assertEqual(len(stdout.strip()), 256)

    def test_the_truncated_randomx_warning_is_said_once_and_recorded(self):
        if crypt_core.RANDOMX_TRUNCATED_OUTPUT_REFUSED:
            self.skipTest("the 1.5 line refuses the configuration")
        from openssl_encrypt.modules import json_output

        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)
        weak = {"enabled": True, "rounds": 1, "hash_len": 16}
        config = {
            "randomx": dict(weak),
            "derivation_config": {"kdf_config": {"randomx": dict(weak)}},
        }
        check = crypt_core._reject_truncated_randomx_output
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            check(config, warn=False)  # what a pre-flight does
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(json_output.pending_warnings(), [])
        # one warning per encryption, however many records and however many
        # encryptions this process has done before
        for _encryption in range(2):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                check(config)
            self.assertEqual(err.getvalue().count("WARNING:"), 1, err.getvalue())
        self.assertEqual(len(json_output.pending_warnings()), 1)
        # a weak first record does not hide a second one that is no integer
        config["derivation_config"]["kdf_config"]["randomx"]["hash_len"] = True
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(ValueError):
                check(config)
            with self.assertRaises(ValueError):
                check(config, warn=False)

    def test_a_custom_list_adds_to_the_shipped_lists(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        listed = os.path.join(tmp, "one-line.txt")
        with open(listed, "w", encoding="utf-8") as handle:
            handle.write("only-this-one-entry-405\n")
        checker = password_policy.CommonPasswordChecker
        with contextlib.redirect_stderr(io.StringIO()):
            plain = checker()
            custom = checker(listed)
        shipped = [path for path in checker.DEFAULT_PATHS if os.path.exists(path)]
        self.assertTrue(shipped, "the package ships a list")
        self.assertTrue(plain.is_common_password("123456789"))
        self.assertTrue(custom.is_common_password("123456789"), "a shipped entry stays refused")
        self.assertTrue(custom.is_common_password("only-this-one-entry-405"))
        self.assertTrue(custom.password_hashes >= plain.password_hashes)


class TestAShortPasswordWithAHardwareToken(unittest.TestCase):
    """gitlab#407, end to end: password, salt, then the token's response."""

    SHORT = "ab"
    PEPPER = bytes(range(160, 180))

    def _plugin(self):
        from openssl_encrypt.modules.plugin_system.plugin_base import PluginResult

        pepper = self.PEPPER

        class FakeChallengeResponse:
            """Stands in for the YubiKey plugin: salt and context in, response out."""

            plugin_id = "yubikey_hsm"
            name = "Fake challenge-response token"

            def initialize(self, config):
                return PluginResult.success_result("initialized")

            def get_required_capabilities(self):
                return set()

            def get_hsm_pepper(self, salt, context):
                return PluginResult.success_result("ok", data={"hsm_pepper": pepper, "slot": 2})

        return mock.patch(
            "openssl_encrypt.plugins.hsm.yubikey_challenge_response.YubikeyHSMPlugin",
            FakeChallengeResponse,
        )

    def _derive(self, *options):
        argv = ["derive-password", "--password", self.SHORT, "--salt", SALT_HEX]
        argv += ["--hsm", "yubikey", "--output-length", "32", *options]
        with self._plugin():
            return _run_cli(argv)

    def test_the_layout_and_what_is_said(self):
        if REFUSES:
            # the cause (a stage without rounds) is refused first on this line;
            # the backstop is reached with a key that has that layout
            layout = self.SHORT.encode() + bytes.fromhex(SALT_HEX) + self.PEPPER
            with mock.patch.object(crypt_core, "generate_key", return_value=(layout, None, None)):
                code, stdout, err = self._derive("--enable-argon2", "--argon2-rounds", "1")
            self.assertEqual(code, 1, err)
            self.assertEqual(stdout.strip(), "")
            self.assertIn("it is the password itself", err)
            return
        code, stdout, err = self._derive("--enable-randomx")
        self.assertEqual(code, 0, err)
        expected = (self.SHORT.encode() + bytes.fromhex(SALT_HEX) + self.PEPPER)[:32]
        self.assertEqual(stdout.strip(), expected.hex(), "password, salt, token response")
        self.assertIn("it is the password itself", err)
        code, stdout, err = self._derive("--enable-randomx", "--json")
        self.assertEqual(code, 0, err)
        document = json.loads(stdout.strip().splitlines()[-1])
        self.assertTrue(
            any("it is the password itself" in text for text in document["warnings"]),
            document.get("warnings"),
        )


if __name__ == "__main__":
    unittest.main()
