#!/usr/bin/env python3
"""gitlab#419, command-line hardening notes of the 1.4.10 pre-release review.

* an exported ``CRYPT_PASSWORD`` no longer replaces a password the command
  line names itself;
* ``--enable-argon2`` without the argon2 module, and ``--stego-hide`` /
  ``--stego-extract`` without the plugin, are refused instead of being dropped;
* cleartext debug mode is set on every run, not only under ``--debug``;
* ``info`` shows header values that should be numbers escaped.
"""

import argparse
import contextlib
import inspect
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FILE_PASSWORD = "File-Password-Is-The-One-77!q"
ENV_PASSWORD = "Environment-Password-88?zz"
KDF = ("--algorithm", "aes-gcm", "--enable-argon2", "--argon2-rounds", "1")
#: The 1.4 line keeps the order of release 1.4.9 (the variable wins, with a
#: warning); 1.5 lets the option win.
ENV_WINS = "this changes in 1.5" in inspect.getsource(crypt_cli.main_with_args)
GOLDEN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testfiles", "cli_149_compat")


def _in_process(*argv):
    """Run the command line in this process; returns (status, stderr)."""
    err = io.StringIO()
    code = 0
    with mock.patch.object(sys, "argv", ["openssl-encrypt", *argv]), contextlib.redirect_stderr(
        err
    ), contextlib.redirect_stdout(io.StringIO()):
        try:
            code = crypt_cli.main() or 0
        except SystemExit as leaving:
            code = leaving.code or 0
    return code, err.getvalue()


class TestExplicitPasswordSourceWins(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "w", encoding="utf-8") as handle:
            handle.write("gitlab#419\n")
        self.pw = os.path.join(self.tmp, "pw")
        with open(self.pw, "w", encoding="utf-8") as handle:
            handle.write(FILE_PASSWORD)
        self.enc = os.path.join(self.tmp, "c.enc")
        self.back = os.path.join(self.tmp, "back")

    def _run(self, *argv, env_password=None):
        env = dict(os.environ)
        env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
        for name in ("CRYPT_PASSWORD", "OPENSSL_ENCRYPT_PASSWORD"):
            env.pop(name, None)
        if env_password is not None:
            env["CRYPT_PASSWORD"] = env_password
        return subprocess.run(
            [sys.executable, "-m", "openssl_encrypt", *argv],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )

    def _encrypt_with_both(self, *extra):
        return self._run(
            "encrypt",
            "-i",
            self.src,
            "-o",
            self.enc,
            *KDF,
            "--password-file",
            self.pw,
            *extra,
            env_password=ENV_PASSWORD,
        )

    def _opens_with(self):
        """Which of the two passwords opens the file: 'file', 'env' or both."""
        opened = []
        done = self._run("decrypt", "-i", self.enc, "-o", self.back, "--password-file", self.pw)
        if done.returncode == 0:
            opened.append("file")
            os.unlink(self.back)
        other = os.path.join(self.tmp, "env.pw")
        with open(other, "w", encoding="utf-8") as handle:
            handle.write(ENV_PASSWORD)
        done = self._run("decrypt", "-i", self.enc, "-o", self.back, "--password-file", other)
        if done.returncode == 0:
            opened.append("env")
            os.unlink(self.back)
        return opened

    @unittest.skipIf(ENV_WINS, "1.5 behaviour")
    def test_the_password_file_is_used_although_the_variable_is_exported(self):
        done = self._encrypt_with_both("--quiet")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        # said under --quiet too: release 1.4 used the variable here
        self.assertIn("CRYPT_PASSWORD is set but not used", done.stderr)
        self.assertIn("--password-file", done.stderr)
        self.assertNotIn(ENV_PASSWORD, done.stderr)
        self.assertEqual(self._opens_with(), ["file"])

    @unittest.skipUnless(ENV_WINS, "1.4 behaviour")
    def test_the_variable_wins_as_in_release_1_4_9_and_says_so(self):
        done = self._encrypt_with_both("--quiet")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertIn(
            "CRYPT_PASSWORD is set and is used instead of --password-file; this changes in 1.5",
            done.stderr,
        )
        for secret in (ENV_PASSWORD, FILE_PASSWORD):
            self.assertNotIn(secret, done.stderr)
        self.assertEqual(self._opens_with(), ["env"])

    @unittest.skipUnless(ENV_WINS, "1.4 behaviour")
    def test_the_warning_names_the_option_that_lost(self):
        for option, extra, stdin in (
            ("--password", ("--password", FILE_PASSWORD), None),
            ("--password-file", ("--password-file", "-"), FILE_PASSWORD + "\n"),
        ):
            with self.subTest(option=option):
                if os.path.exists(self.enc):
                    os.unlink(self.enc)
                env = dict(os.environ)
                env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
                env.pop("OPENSSL_ENCRYPT_PASSWORD", None)
                env["CRYPT_PASSWORD"] = ENV_PASSWORD
                done = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "openssl_encrypt",
                        "encrypt",
                        "-i",
                        self.src,
                        "-o",
                        self.enc,
                        *KDF,
                        "-q",
                        *extra,
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    input=stdin,
                    timeout=300,
                )
                self.assertEqual(done.returncode, 0, done.stderr[-600:])
                self.assertIn(f"is used instead of {option};", done.stderr)
                self.assertEqual(self._opens_with(), ["env"])

    @unittest.skipUnless(ENV_WINS, "1.4 behaviour")
    def test_a_file_of_release_1_4_9_opens_under_the_command_line_that_wrote_it(self):
        """Golden: written by v1.4.9 with CRYPT_PASSWORD=A and --password-file B."""
        for extra in ((), ("--quiet",)):
            with self.subTest(extra=extra):
                if os.path.exists(self.back):
                    os.unlink(self.back)
                done = self._run(
                    "decrypt",
                    "-i",
                    os.path.join(GOLDEN, "env_password_wins.enc"),
                    "-o",
                    self.back,
                    "--password-file",
                    os.path.join(GOLDEN, "password_file_b.txt"),
                    *extra,
                    env_password=ENV_PASSWORD,
                )
                self.assertEqual(done.returncode, 0, done.stderr[-600:])
                self.assertIn("is used instead of --password-file", done.stderr)
                with open(self.back, "rb") as handle, open(
                    os.path.join(GOLDEN, "plaintext.txt"), "rb"
                ) as expected:
                    self.assertEqual(handle.read(), expected.read())

    def test_the_document_carries_the_warning(self):
        import json

        done = self._encrypt_with_both("--quiet", "--json")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        document = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertTrue(
            any("CRYPT_PASSWORD" in warning for warning in document.get("warnings", [])),
            document,
        )

    def test_rekey_reads_the_old_password_in_the_same_order(self):
        self.assertEqual(self._encrypt_with_both("--quiet").returncode, 0)
        winner = ENV_PASSWORD if ENV_WINS else FILE_PASSWORD
        new = os.path.join(self.tmp, "new.pw")
        with open(new, "w", encoding="utf-8") as handle:
            handle.write("New-Password-For-The-Rekey-77?q")
        # the same two sources again: the one that sealed the file opens it
        done = self._run(
            "rekey",
            "-i",
            self.enc,
            "--password-file",
            self.pw,
            "--rekey-password-file",
            new,
            "--quiet",
            env_password=ENV_PASSWORD,
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertNotIn(winner, done.stderr)

    def test_the_variable_alone_still_works(self):
        done = self._run(
            "encrypt", "-i", self.src, "-o", self.enc, *KDF, "-q", env_password=ENV_PASSWORD
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        done = self._run(
            "decrypt", "-i", self.enc, "-o", self.back, "-q", env_password=ENV_PASSWORD
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])

    def test_which_source_counts_as_explicit(self):
        source = crypt_cli._explicit_password_source
        make = argparse.Namespace
        self.assertIsNone(source(make(password=None)))
        self.assertIsNone(source(make(password="x", _password_from_env=True)))
        self.assertEqual(source(make(password="x", _password_option_given=True)), "--password")
        self.assertEqual(source(make(password="x", password_file="f")), "--password-file")
        self.assertEqual(source(make(password="x", password_fd=0)), "--password-fd")
        self.assertEqual(source(make(password="x", keyring_load="l")), "--keyring-load")
        # the sources are read in this order; the first one given is the one used
        self.assertEqual(
            source(make(password="x", _password_option_given=True, keyring_load="l")),
            "--password",
        )
        self.assertEqual(
            source(make(password="x", password_file="f", keyring_load="l")), "--password-file"
        )


class TestRequestedStagesAreNotDropped(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "w", encoding="utf-8") as handle:
            handle.write("gitlab#419\n")
        self.out = os.path.join(self.tmp, "out.enc")

    def test_argon2_asked_for_but_missing_is_refused(self):
        with mock.patch.object(crypt_cli, "ARGON2_AVAILABLE", False), mock.patch.dict(
            os.environ, {"CRYPT_PASSWORD": FILE_PASSWORD}
        ):
            code, err = _in_process("encrypt", "-i", self.src, "-o", self.out, *KDF, "--quiet")
        self.assertEqual(code, 1, err)
        self.assertIn("argon2-cffi", err)
        self.assertFalse(os.path.exists(self.out))

    def test_decrypt_is_not_refused_for_it(self):
        """The refusal is for runs that WRITE with a stage that was asked for;
        a decrypt run - whose parser has no such option - is never stopped by it."""
        with mock.patch.dict(os.environ, {"CRYPT_PASSWORD": FILE_PASSWORD}):
            code, err = _in_process("encrypt", "-i", self.src, "-o", self.out, *KDF, "--quiet")
        self.assertEqual(code, 0, err)
        back = os.path.join(self.tmp, "back")
        with mock.patch.object(crypt_cli, "ARGON2_AVAILABLE", False), mock.patch.dict(
            os.environ, {"CRYPT_PASSWORD": FILE_PASSWORD}
        ):
            code, err = _in_process("decrypt", "-i", self.out, "-o", back, "--quiet")
        self.assertEqual(code, 0, err)
        with open(back, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#419\n")

    def test_hiding_without_the_plugin_is_refused_before_anything_is_written(self):
        if "stego_hide" not in inspect.getsource(crypt_cli.main_with_args):
            self.skipTest("no steganography on this line")
        cover = os.path.join(self.tmp, "cover.png")
        with open(cover, "wb") as handle:
            handle.write(b"not really an image")
        with mock.patch.object(crypt_cli, "_get_steganography_plugin", return_value=None):
            code, err = _in_process(
                "encrypt",
                "-i",
                self.src,
                "--overwrite",
                "--stego-hide",
                cover,
                *KDF,
                "--quiet",
            )
        self.assertEqual(code, 1, err)
        self.assertIn("steganography", err.lower())
        with open(self.src, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#419\n")  # not replaced by a ciphertext

    def test_extracting_without_the_plugin_decrypts_the_input_as_release_1_4_9_did(self):
        if "stego_extract" not in inspect.getsource(crypt_cli.main_with_args):
            self.skipTest("no steganography on this line")
        with mock.patch.dict(os.environ, {"CRYPT_PASSWORD": FILE_PASSWORD}):
            code, err = _in_process("encrypt", "-i", self.src, "-o", self.out, *KDF, "--quiet")
        self.assertEqual(code, 0, err)
        back = os.path.join(self.tmp, "back")
        with mock.patch.object(
            crypt_cli, "_get_steganography_plugin", return_value=None
        ), mock.patch.dict(os.environ, {"CRYPT_PASSWORD": FILE_PASSWORD}):
            code, err = _in_process(
                "decrypt", "-i", self.out, "-o", back, "--stego-extract", "--quiet"
            )
        self.assertEqual(code, 0, err)
        self.assertIn("--stego-extract was asked for", err)  # not silenced by --quiet
        with open(back, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#419\n")

    def test_a_failed_hide_says_what_is_at_the_output(self):
        if not hasattr(crypt_cli, "_report_output_after_failed_hide"):
            self.skipTest("no steganography on this line")
        with open(self.out, "wb") as handle:
            handle.write(b"the ciphertext")
        with mock.patch.object(crypt_cli, "eprint") as said:
            crypt_cli._report_output_after_failed_hide(self.out, b"the ciphertext")
        self.assertIn("A complete ciphertext", str(said.call_args_list))
        with mock.patch.object(crypt_cli, "eprint") as said:
            crypt_cli._report_output_after_failed_hide(self.out, b"something else")
        self.assertIn("do not rely on it", str(said.call_args_list))


class TestShowSecretsIsSetEveryRun(unittest.TestCase):
    def test_it_is_set_outside_the_debug_branch(self):
        source = inspect.getsource(crypt_cli.main_with_args)
        call = source.index("set_show_secrets(bool(args.debug and unsafe_show_secrets))")
        # ... and switched off at the very top, before any exit a run can take
        self.assertEqual(source.count("set_show_secrets("), 2)
        self.assertLess(source.index("set_show_secrets(False)"), call)
        self.assertLess(source.index("set_show_secrets(False)"), source.index("parse_args"))
        line_start = source.rfind("\n", 0, call) + 1
        self.assertEqual(source[line_start:call], "    ", "must not sit inside 'if args.debug:'")

    def test_a_run_without_debug_switches_it_off(self):
        from openssl_encrypt.modules import debug_redaction

        debug_redaction.set_show_secrets(True)
        self.addCleanup(debug_redaction.set_show_secrets, False)
        _in_process("version")
        if debug_redaction.show_secrets_enabled():
            # the version action may end before the gate; a real action must not
            tmp = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
            _in_process("info", "-i", os.path.join(tmp, "missing"))
        self.assertFalse(debug_redaction.show_secrets_enabled())


class TestInfoValues(unittest.TestCase):
    def test_numbers_stay_numbers(self):
        self.assertEqual(crypt_core._info_number(14), "14")
        self.assertEqual(crypt_core._info_bits(32), "256")

    def test_text_is_escaped_and_not_repeated(self):
        evil = "\x1b[31mred"
        for shown in (crypt_core._info_number(evil), crypt_core._info_bits(evil)):
            self.assertNotIn("\x1b", shown)
            self.assertEqual(shown.count("red"), 1)
        self.assertLessEqual(len(crypt_core._info_number("x" * 500)), 40)
        self.assertNotEqual(crypt_core._info_bits(True), "8")


if __name__ == "__main__":
    unittest.main()
