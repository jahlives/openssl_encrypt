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

    def test_the_password_file_is_used_although_the_variable_is_exported(self):
        done = self._run(
            "encrypt",
            "-i",
            self.src,
            "-o",
            self.enc,
            *KDF,
            "--password-file",
            self.pw,
            env_password=ENV_PASSWORD,
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertIn("CRYPT_PASSWORD is set but not used", done.stderr)
        self.assertNotIn(ENV_PASSWORD, done.stderr)
        # the file opens with the password the command line named ...
        done = self._run("decrypt", "-i", self.enc, "-o", self.back, "--password-file", self.pw)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        os.unlink(self.back)
        # ... and not with the exported one
        done = self._run("decrypt", "-i", self.enc, "-o", self.back, env_password=ENV_PASSWORD)
        self.assertNotEqual(done.returncode, 0)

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
        self.assertEqual(source(make(password="x")), "--password")
        self.assertEqual(source(make(password="x", password_file="f")), "--password-file")
        self.assertEqual(source(make(password="x", password_fd=0)), "--password-fd")
        self.assertEqual(source(make(password="x", keyring_load="l")), "--keyring-load")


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
        source = inspect.getsource(crypt_cli.main_with_args)
        block = source[source.index("and not ARGON2_AVAILABLE:") :][:700]
        self.assertIn('in ("encrypt", "rekey", "derive-password")', block)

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


class TestShowSecretsIsSetEveryRun(unittest.TestCase):
    def test_it_is_set_outside_the_debug_branch(self):
        source = inspect.getsource(crypt_cli.main_with_args)
        call = source.index("set_show_secrets(bool(args.debug and unsafe_show_secrets))")
        self.assertEqual(source.count("set_show_secrets("), 1)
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
