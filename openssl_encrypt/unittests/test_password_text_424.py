#!/usr/bin/env python3
"""gitlab#424: no error text made from password bytes reaches the output.

``--password-file`` / ``--password-fd`` (and the rekey forms) were decoded
strictly and only ``OSError`` was caught: a byte that is no valid text in the
locale ended the run with a traceback that names the byte and its position.
``derive-password`` encoded strictly inside a handler that printed the error.
"""

import inspect
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from openssl_encrypt.modules import crypt_cli

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LATIN1 = b"Pass\xe4wort-mit-Umlaut-99!xy"
KDF = ("--algorithm", "aes-gcm", "--enable-argon2", "--argon2-rounds", "1")
LEAKS = ("0xe4", "\\xe4", "\\udce4", "position 4", "can't decode", "can't encode", "Traceback")


class _CommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "w", encoding="utf-8") as handle:
            handle.write("gitlab#424\n")
        self.pw = os.path.join(self.tmp, "pw")
        with open(self.pw, "wb") as handle:
            handle.write(LATIN1 + b"\n")
        self.enc = os.path.join(self.tmp, "c.enc")

    def _run(self, *argv, env_extra=None, pass_fds=(), stdin=None):
        env = dict(os.environ)
        env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
        env["LC_ALL"] = "C.UTF-8"
        env["PYTHONUTF8"] = "1"
        for name in ("CRYPT_PASSWORD", "OPENSSL_ENCRYPT_PASSWORD"):
            env.pop(name, None)
        env.update(env_extra or {})
        return subprocess.run(
            [sys.executable, "-m", "openssl_encrypt", *argv],
            capture_output=True,
            env=env,
            timeout=300,
            pass_fds=pass_fds,
            input=stdin,
        )

    def _no_leak(self, done):
        text = (done.stdout + done.stderr).decode("utf-8", "replace")
        for leak in LEAKS:
            self.assertNotIn(leak, text)


class TestPasswordText(_CommandLine):
    def test_a_password_file_with_a_byte_that_is_no_utf8(self):
        done = self._run(
            "encrypt", "-i", self.src, "-o", self.enc, *KDF, "--password-file", self.pw, "-q"
        )
        self._no_leak(done)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        back = os.path.join(self.tmp, "back")
        done = self._run("decrypt", "-i", self.enc, "-o", back, "--password-file", self.pw, "-q")
        self._no_leak(done)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(back, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#424\n")

    @unittest.skipUnless(hasattr(os, "pipe") and os.name == "posix", "POSIX descriptors")
    def test_a_descriptor_with_such_a_byte(self):
        def with_fd(*argv):
            read_end, write_end = os.pipe()
            try:
                os.write(write_end, LATIN1 + b"\n")
                os.close(write_end)
                return self._run(*argv, "--password-fd", str(read_end), pass_fds=(read_end,))
            finally:
                os.close(read_end)

        done = with_fd("encrypt", "-i", self.src, "-o", self.enc, *KDF, "-q")
        self._no_leak(done)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        # the same bytes from the file open the file: one decoding rule
        back = os.path.join(self.tmp, "back")
        done = self._run("decrypt", "-i", self.enc, "-o", back, "--password-file", self.pw, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])

    def test_the_rekey_password_file(self):
        good = os.path.join(self.tmp, "good")
        with open(good, "w", encoding="utf-8") as handle:
            handle.write("Correct-Horse-Battery-Staple-9!x")
        done = self._run(
            "encrypt", "-i", self.src, "-o", self.enc, *KDF, "--password-file", good, "-q"
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        done = self._run(
            "rekey", "-i", self.enc, "--password-file", good, "--rekey-password-file", self.pw, "-q"
        )
        self._no_leak(done)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        back = os.path.join(self.tmp, "back")
        done = self._run("decrypt", "-i", self.enc, "-o", back, "--password-file", self.pw, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])

    def test_a_text_password_file_gives_the_bytes_it_always_gave(self):
        text = "Pässwörd-with-ümlauts-99!xy"
        with open(self.pw, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        done = self._run(
            "encrypt", "-i", self.src, "-o", self.enc, *KDF, "--password-file", self.pw, "-q"
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        # the same password given as an argument is the same key
        back = os.path.join(self.tmp, "back")
        done = self._run("decrypt", "-i", self.enc, "-o", back, "--password", text, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])

    def test_derive_password_with_a_byte_that_is_no_text(self):
        done = self._run(
            "derive-password",
            "--enable-argon2",
            "--argon2-rounds",
            "1",
            "--salt",
            "0123456789abcdef0123456789abcdef",
            env_extra={"OPENSSL_ENCRYPT_PASSWORD": "ab\udce9cd-long-enough-Pass-1!"},
        )
        text = (done.stdout + done.stderr).decode("utf-8", "replace")
        for leak in ("\\udce9", "position 2", "can't encode", "Traceback"):
            self.assertNotIn(leak, text)


class TestStrictStandardInput(_CommandLine):
    """The prompt (without a terminal) and ``--password-file -`` read stdin
    through a strict text wrapper; its error names the byte and position."""

    STRICT = {"PYTHONIOENCODING": "utf-8:strict"}

    def test_the_prompt(self):
        done = self._run(
            "encrypt",
            "-i",
            self.src,
            "-o",
            self.enc,
            *KDF,
            env_extra=self.STRICT,
            stdin=LATIN1 + b"\n" + LATIN1 + b"\n",
        )
        self._no_leak(done)
        self.assertEqual(done.returncode, 1)
        self.assertIn(b"could not be read as text", done.stderr)
        self.assertFalse(os.path.exists(self.enc))

    def test_the_prompt_of_rekey_for_the_new_password(self):
        good = os.path.join(self.tmp, "good")
        with open(good, "w", encoding="utf-8") as handle:
            handle.write("Correct-Horse-Battery-Staple-9!x")
        done = self._run(
            "encrypt", "-i", self.src, "-o", self.enc, *KDF, "--password-file", good, "-q"
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        done = self._run(
            "rekey",
            "-i",
            self.enc,
            "--password-file",
            good,
            env_extra=self.STRICT,
            stdin=LATIN1 + b"\n" + LATIN1 + b"\n",
        )
        self._no_leak(done)
        self.assertEqual(done.returncode, 1)
        self.assertIn(b"could not be read as text", done.stderr)

    def test_the_password_file_that_is_standard_input(self):
        done = self._run(
            "encrypt",
            "-i",
            self.src,
            "-o",
            self.enc,
            *KDF,
            "--password-file",
            "-",
            "-q",
            env_extra=self.STRICT,
            stdin=LATIN1 + b"\n",
        )
        self._no_leak(done)
        self.assertEqual(done.returncode, 1)
        self.assertIn(b"could not be read as text", done.stderr)

    def test_a_text_password_is_still_accepted_from_the_prompt(self):
        text = "Pässwörd-with-ümlauts-99!xy\n".encode("utf-8")
        done = self._run(
            "encrypt", "-i", self.src, "-o", self.enc, *KDF, env_extra=self.STRICT, stdin=text * 2
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(self.pw, "wb") as handle:
            handle.write(text)
        back = os.path.join(self.tmp, "back")
        done = self._run("decrypt", "-i", self.enc, "-o", back, "--password-file", self.pw, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])


class TestFileWrittenByRelease149(_CommandLine):
    """A file release 1.4.9 wrote with a non-ASCII UTF-8 password file."""

    GOLDEN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testfiles", "cli_149_compat")

    def test_it_opens_with_the_same_password_file(self):
        back = os.path.join(self.tmp, "back")
        done = self._run(
            "decrypt",
            "-i",
            os.path.join(self.GOLDEN, "utf8_password_file.enc"),
            "-o",
            back,
            "--password-file",
            os.path.join(self.GOLDEN, "password_utf8.txt"),
            "-q",
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(back, "rb") as handle, open(
            os.path.join(self.GOLDEN, "plaintext.txt"), "rb"
        ) as expected:
            self.assertEqual(handle.read(), expected.read())


class TestSource(unittest.TestCase):
    def test_no_strict_text_read_of_a_password_source_is_left(self):
        source = inspect.getsource(crypt_cli.main_with_args)
        for strict in (
            'open(password_file, "r")',
            'os.fdopen(password_fd, "r", closefd=False)',
            'open(rekey_pw_file, "r")',
            'os.fdopen(rekey_pw_fd, "r", closefd=False)',
            'derive_password.encode("utf-8")',
        ):
            self.assertNotIn(strict, source)
        self.assertGreaterEqual(source.count("except UnicodeError:"), 7)
        for prompt in ("Enter password: ", "Confirm password: ", "Enter new password: "):
            self.assertNotIn('getpass.getpass("%s")' % prompt, source)

    def test_every_prompt_of_the_command_line_goes_through_the_wrapper(self):
        """Keystore password, identity passphrase, second password, USB master
        password: the same strict read, the same fixed message."""
        source = inspect.getsource(crypt_cli)
        self.assertEqual(source.count("getpass.getpass("), 0)  # all through the wrapper

    def test_the_package_has_exactly_one_raw_getpass_call(self):
        """Keystore, identity, recovery, USB, signing, interop, HSM PIN prompts:
        every module asks through ``crypt_utils.prompt_password``."""
        import ast

        package = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        calls = []
        for folder, _dirs, files in os.walk(package):
            if "unittests" in folder or "__pycache__" in folder:
                continue
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as handle:
                    tree = ast.parse(handle.read())
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    called = node.func
                    raw = (
                        isinstance(called, ast.Attribute)
                        and called.attr in ("getpass", "fallback_getpass", "unix_getpass")
                    ) or (isinstance(called, ast.Name) and called.id == "getpass")
                    if raw:
                        calls.append(os.path.relpath(path, package))
        self.assertEqual(calls, [os.path.join("modules", "crypt_utils.py")])

    def test_the_shared_wrapper_raises_a_fixed_message_and_no_chain(self):
        import getpass
        from unittest import mock

        from openssl_encrypt.modules import crypt_utils

        error = UnicodeDecodeError("utf-8", b"ab\xe4cd", 2, 3, "invalid continuation byte")
        with mock.patch.object(getpass, "getpass", side_effect=error), self.assertRaises(
            crypt_utils.PasswordNotTextError
        ) as caught:
            crypt_utils.prompt_password("Enter keystore password: ")
        self.assertEqual(str(caught.exception), crypt_utils.PASSWORD_NOT_TEXT)
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        for leak in ("0xe4", "position", "\\xe4"):
            self.assertNotIn(leak, repr(caught.exception))
        self.assertIsInstance(caught.exception, ValueError)

    def test_the_modules_that_prompt_use_the_shared_wrapper(self):
        import importlib

        from openssl_encrypt.modules import crypt_utils

        for name in (
            "keystore_cli",
            "keystore_utils",
            "keystore_wrapper",
            "identity_cli",
            "recovery_slots",
            "secure_memory",
            "portable_media.usb_creator",
        ):
            module = importlib.import_module("openssl_encrypt.modules." + name)
            self.assertIs(module.prompt_password, crypt_utils.prompt_password, name)

    def test_a_module_prompt_ends_in_the_fixed_text(self):
        import getpass
        from unittest import mock

        from openssl_encrypt.modules import crypt_utils, keystore_utils

        error = UnicodeDecodeError("utf-8", b"ab\xe4cd", 2, 3, "invalid continuation byte")
        asking = [
            getattr(keystore_utils, name)
            for name in dir(keystore_utils)
            if name in ("get_keystore_password", "_prompt_keystore_password")
        ]
        with mock.patch.object(getpass, "getpass", side_effect=error):
            with self.assertRaises(crypt_utils.PasswordNotTextError) as caught:
                crypt_utils.prompt_password("Enter keystore password: ")
            for function in asking:
                import argparse

                try:
                    function(
                        argparse.Namespace(
                            keystore_password=None, keystore_password_file=None, quiet=True
                        )
                    )
                except crypt_utils.PasswordNotTextError as raised:
                    self.assertEqual(str(raised), crypt_utils.PASSWORD_NOT_TEXT)
                except (SystemExit, Exception) as raised:  # its own handling: no bytes
                    self.assertNotIn("0xe4", str(raised))
        self.assertNotIn("0xe4", str(caught.exception))

    def test_the_wrapper_says_nothing_of_the_bytes(self):
        import getpass
        from unittest import mock

        error = UnicodeDecodeError("utf-8", b"ab\xe4cd", 2, 3, "invalid continuation byte")
        with mock.patch.object(getpass, "getpass", side_effect=error), mock.patch.object(
            crypt_cli, "eprint"
        ) as said, self.assertRaises(SystemExit) as leaving:
            crypt_cli._prompt_password("Enter keystore password: ")
        self.assertEqual(leaving.exception.code, 1)
        text = " ".join(str(call.args) for call in said.call_args_list)
        for leak in ("0xe4", "position", "ab", "cd-"):
            self.assertNotIn(leak, text.replace("could not be read as text", ""))
        self.assertIn("could not be read as text", text)

    def test_the_wrapper_passes_what_was_entered(self):
        import getpass
        from unittest import mock

        with mock.patch.object(getpass, "getpass", return_value="Pässwörd") as asked:
            self.assertEqual(crypt_cli._prompt_password("Passphrase: "), "Pässwörd")
        asked.assert_called_once_with("Passphrase: ")

    def test_the_fixed_message_names_nothing_of_the_password(self):
        self.assertNotIn("{", crypt_cli._PASSWORD_NOT_TEXT)
        self.assertIn("could not be read as text", crypt_cli._PASSWORD_NOT_TEXT)


if __name__ == "__main__":
    unittest.main()
