"""gitlab#351 item 3: the password policy for NEW second, keystore and USB passwords.

``ENFORCES`` is the one line-specific fact: the 1.5 line refuses, the 1.4
line warns and continues. Passwords that open existing data are never checked.
"""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from openssl_encrypt.modules import keystore_cli, password_policy
from openssl_encrypt.modules.password_policy import check_additional_new_password

ENFORCES = False

WEAK = "weakpass"
STRONG = "Str0ng!Additional#Passw0rd-351"
MAIN = "M4in!Encrypt#Passw0rd-351-xyz"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _call(*args, **kwargs):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        result = check_additional_new_password(*args, **kwargs)
    return result, err.getvalue()


class TestCheck(unittest.TestCase):
    def test_the_line_constant(self):
        self.assertIs(password_policy.ENFORCE_ADDITIONAL_PASSWORD_POLICY, ENFORCES)

    def test_a_strong_password_passes_silently(self):
        self.assertEqual(_call(STRONG, "Keystore password"), (True, ""))

    def test_a_weak_password(self):
        result, text = _call(WEAK, "Keystore password")
        self.assertIs(result, not ENFORCES)
        self.assertIn("Keystore password", text)
        self.assertNotIn(WEAK, text)
        self.assertNotIn("Password strength:", text)
        if ENFORCES:
            self.assertIn("--force-password", text)
        else:
            self.assertIn("Warning", text)

    def test_force_accepts_anything_silently(self):
        self.assertEqual(_call(WEAK, "Keystore password", force=True), (True, ""))

    def test_bytes_and_empty_values(self):
        for value in (WEAK.encode(), bytearray(WEAK.encode()), "", b""):
            with self.subTest(value=type(value).__name__):
                result, text = _call(value, "Second password")
                self.assertIs(result, not ENFORCES)
                self.assertTrue(text)

    def test_quiet_silences_only_the_warning(self):
        result, text = _call(WEAK, "Keystore password", quiet=True)
        if ENFORCES:
            self.assertFalse(result)
            self.assertIn("validation failed", text)
        else:
            self.assertEqual((result, text), (True, ""))


class _Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pol351-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run(self, *argv, module="openssl_encrypt.cli"):
        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)
        return subprocess.run(
            [sys.executable, "-m", module, *argv],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=REPO_ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
        )


class TestSecondPassword(_Cli):
    def _encrypt(self, second, *extra):
        plain = os.path.join(self.tmp, "p.txt")
        with open(plain, "w") as handle:
            handle.write("second password 351\n")
        out = os.path.join(self.tmp, "p.enc")
        result = self._run(
            "encrypt",
            "-i",
            plain,
            "-o",
            out,
            "--password",
            MAIN,
            "--second-password",
            second,
            "--quick",
            *extra,
        )
        return result, out

    def test_a_weak_new_second_password(self):
        result, out = self._encrypt(WEAK)
        self.assertNotIn(WEAK, result.stderr)
        if ENFORCES:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Second password validation failed", result.stderr)
            self.assertFalse(os.path.exists(out))
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Warning: Second password", result.stderr)
            self.assertTrue(os.path.exists(out))

    def test_force_and_a_strong_one_are_accepted_and_decrypt_is_never_checked(self):
        result, out = self._encrypt(WEAK, "--force-password")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Second password", result.stderr)
        back = os.path.join(self.tmp, "p.out")
        result = self._run(
            "decrypt", "-i", out, "-o", back, "--password", MAIN, "--second-password", WEAK
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Second password", result.stderr)
        with open(back) as handle:
            self.assertEqual(handle.read(), "second password 351\n")


class TestKeystoreCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pol351k-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "k.pqc")

    def _main(self, *argv):
        err = io.StringIO()
        with mock.patch.object(sys, "argv", ["keystore", *argv]), contextlib.redirect_stderr(
            err
        ), contextlib.redirect_stdout(io.StringIO()):
            try:
                code = keystore_cli.main()
            except SystemExit as exit_error:
                code = exit_error.code
        return code, err.getvalue()

    def test_creating_a_keystore_with_a_weak_password(self):
        code, text = self._main("--keystore", self.path, "--keystore-password", WEAK, "create")
        self.assertNotIn(WEAK, text)
        if ENFORCES:
            self.assertEqual(code, 1)
            self.assertIn("Keystore password validation failed", text)
            self.assertFalse(os.path.exists(self.path))
        else:
            self.assertIn("Warning: Keystore password", text)
            self.assertTrue(os.path.exists(self.path))

    def test_force_creates_it_and_opening_is_never_checked(self):
        code, text = self._main(
            "--keystore", self.path, "--keystore-password", WEAK, "--force-password", "create"
        )
        self.assertTrue(os.path.exists(self.path), text)
        self.assertNotIn("Keystore password validation failed", text)
        self.assertNotIn("Warning: Keystore password", text)
        code, text = self._main("--keystore", self.path, "--keystore-password", WEAK, "list-keys")
        self.assertNotIn("validation failed", text)
        self.assertNotIn("does not meet the password policy", text)

    def test_a_weak_new_master_password(self):
        self._main("--keystore", self.path, "--keystore-password", STRONG, "create")
        with mock.patch("getpass.getpass", side_effect=[WEAK, WEAK]):
            code, text = self._main(
                "--keystore", self.path, "--keystore-password", STRONG, "change-master-password"
            )
        if ENFORCES:
            self.assertEqual(code, 1)
            self.assertIn("New keystore password validation failed", text)
            # the old password still opens it
            code, text = self._main(
                "--keystore", self.path, "--keystore-password", STRONG, "list-keys"
            )
            self.assertNotIn("rror", text)
        else:
            self.assertIn("Warning: New keystore password", text)

    def test_the_usb_master_password(self):
        args = SimpleNamespace(
            password=WEAK,
            password_file=None,
            usb_path=os.path.join(self.tmp, "usb"),
            security_profile="standard",
            force_password=False,
            quiet=False,
        )
        err = io.StringIO()
        creator = mock.MagicMock()
        with contextlib.redirect_stderr(err), mock.patch.object(
            keystore_cli, "_new_password_refused", wraps=keystore_cli._new_password_refused
        ) as gate:
            try:
                code = keystore_cli.handle_create_usb_command(args)
            except Exception:  # the drive creation itself is not under test
                code = None
        gate.assert_called_once()
        self.assertEqual(gate.call_args[0][2], "USB master password")
        self.assertNotIn(WEAK, err.getvalue())
        if ENFORCES:
            self.assertEqual(code, 1)
            self.assertIn("USB master password validation failed", err.getvalue())
            self.assertFalse(os.path.exists(args.usb_path))
        else:
            self.assertIn("Warning: USB master password", err.getvalue())
        del creator


if __name__ == "__main__":
    unittest.main()
