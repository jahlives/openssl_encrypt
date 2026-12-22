#!/usr/bin/env python3
"""gitlab#422: ``--keyring-store`` stores the password of a run that succeeded.

``rekey --keyring-store`` stored the OLD password (the one being rotated) and
said "stored"; ``decrypt --keyring-store`` stored before the password was
proven, so a mistyped password replaced a good entry.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OLD = "Correct-Horse-Battery-Staple-9!x"
NEW = "New-Password-For-The-Rekey-77?q"
WRONG = "wrong-Password-entirely-88!zz"

FAKE_KEYRING = """
import json, os
STORE = os.environ["FAKE_KEYRING_STORE"]
def _load():
    try:
        with open(STORE) as handle:
            return json.load(handle)
    except Exception:
        return {}
def set_password(service, label, password):
    entries = _load()
    entries[service + "/" + label] = password
    with open(STORE, "w") as handle:
        json.dump(entries, handle)
def get_password(service, label):
    return _load().get(service + "/" + label)
def delete_password(service, label):
    entries = _load()
    entries.pop(service + "/" + label, None)
    with open(STORE, "w") as handle:
        json.dump(entries, handle)
"""


class TestKeyringStoreAfterSuccess(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        package = os.path.join(self.tmp, "fake", "keyring")
        os.makedirs(package)
        with open(os.path.join(package, "__init__.py"), "w", encoding="utf-8") as handle:
            handle.write(FAKE_KEYRING)
        self.store = os.path.join(self.tmp, "store.json")
        self.files = {}
        for name, value in (("old", OLD), ("new", NEW), ("wrong", WRONG)):
            self.files[name] = os.path.join(self.tmp, name + ".pw")
            with open(self.files[name], "w", encoding="utf-8") as handle:
                handle.write(value)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "w", encoding="utf-8") as handle:
            handle.write("gitlab#422\n")
        self.enc = os.path.join(self.tmp, "file.enc")

    def _run(self, *argv):
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [ROOT, os.path.join(self.tmp, "fake"), env.get("PYTHONPATH", "")]
        )
        env["FAKE_KEYRING_STORE"] = self.store
        env.pop("CRYPT_PASSWORD", None)
        return subprocess.run(
            [sys.executable, "-m", "openssl_encrypt", *argv],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )

    def _entries(self):
        try:
            with open(self.store, encoding="utf-8") as handle:
                return json.load(handle)
        except FileNotFoundError:
            return {}

    def _encrypt(self, *extra):
        done = self._run(
            "encrypt",
            "-i",
            self.src,
            "-o",
            self.enc,
            "--algorithm",
            "aes-gcm",
            "--enable-argon2",
            "--argon2-rounds",
            "1",
            "--password-file",
            self.files["old"],
            *extra,
        )
        self.assertEqual(done.returncode, 0, done.stderr[-800:])
        return done

    def test_encrypt_stores_and_says_so(self):
        done = self._encrypt("--keyring-store", "enc")
        self.assertEqual(self._entries(), {"openssl_encrypt/enc": OLD})
        self.assertIn("Password stored in keyring as 'enc'", done.stderr)

    def test_rekey_stores_the_new_password(self):
        self._encrypt("--quiet")
        done = self._run(
            "rekey",
            "-i",
            self.enc,
            "--password-file",
            self.files["old"],
            "--rekey-password-file",
            self.files["new"],
            "--keyring-store",
            "rotated",
        )
        self.assertEqual(done.returncode, 0, done.stderr[-800:])
        self.assertEqual(self._entries(), {"openssl_encrypt/rotated": NEW})
        # ... and that entry opens the file
        out = os.path.join(self.tmp, "back")
        done = self._run("decrypt", "-i", self.enc, "-o", out, "--keyring-load", "rotated", "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-800:])
        with open(out, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#422\n")

    def test_a_failed_rekey_stores_nothing(self):
        self._encrypt("--quiet")
        done = self._run(
            "rekey",
            "-i",
            self.enc,
            "--password-file",
            self.files["wrong"],
            "--rekey-password-file",
            self.files["new"],
            "--keyring-store",
            "rotated",
        )
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self._entries(), {})
        self.assertIn("not stored in the keyring", done.stderr)

    def test_rekey_stores_once_the_rewrite_is_committed_whatever_follows(self):
        """The file opens with the new password from the commit on; a step
        that fails after it must not leave the keyring with nothing."""
        import contextlib
        import io

        self._encrypt("--quiet")
        stored = []
        fake = mock.Mock(set_password=lambda service, label, secret: stored.append(secret))
        argv = [
            "openssl-encrypt",
            "rekey",
            "-i",
            self.enc,
            "--password-file",
            self.files["old"],
            "--rekey-password-file",
            self.files["new"],
            "--keyring-store",
            "rotated",
            "--json",
            "--quiet",
        ]
        code = 0
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(
            sys.modules, {"keyring": fake}
        ), mock.patch(
            "openssl_encrypt.modules.json_output.emit_json",
            side_effect=RuntimeError("after the commit"),
        ), contextlib.redirect_stderr(
            io.StringIO()
        ), contextlib.redirect_stdout(
            io.StringIO()
        ):
            try:
                code = crypt_cli.main() or 0
            except SystemExit as leaving:
                code = leaving.code or 0
        self.assertEqual(code, 1)
        self.assertEqual(stored, [NEW])

    def test_decrypt_with_a_wrong_password_keeps_the_entry(self):
        self._encrypt("--keyring-store", "good")
        out = os.path.join(self.tmp, "back")
        done = self._run(
            "decrypt",
            "-i",
            self.enc,
            "-o",
            out,
            "--password-file",
            self.files["wrong"],
            "--keyring-store",
            "good",
            "--quiet",
        )
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self._entries(), {"openssl_encrypt/good": OLD})
        self.assertIn("not stored in the keyring", done.stderr)

    def test_decrypt_stores_a_password_that_opened_the_file(self):
        self._encrypt("--quiet")
        out = os.path.join(self.tmp, "back")
        done = self._run(
            "decrypt",
            "-i",
            self.enc,
            "-o",
            out,
            "--password-file",
            self.files["old"],
            "--keyring-store",
            "opened",
        )
        self.assertEqual(done.returncode, 0, done.stderr[-800:])
        self.assertEqual(self._entries(), {"openssl_encrypt/opened": OLD})

    def test_a_refused_encrypt_stores_nothing(self):
        done = self._run(
            "encrypt",
            "-i",
            self.src,
            "-o",
            self.enc,
            "--cascade",
            "--algorithm",
            "aes-256-gcm,chacha20-poly1035",
            "--password-file",
            self.files["old"],
            "--keyring-store",
            "never",
        )
        self.assertEqual(done.returncode, 1, done.stderr[-800:])
        self.assertEqual(self._entries(), {})


class TestStoreHelper(unittest.TestCase):
    def _args(self, **given):
        values = dict(keyring_store="label", quiet=True)
        values.update(given)
        return argparse.Namespace(**values)

    def test_a_password_that_is_no_utf8_is_refused_without_its_bytes(self):
        calls = []
        fake = mock.Mock(set_password=lambda *a: calls.append(a))
        with mock.patch.dict(sys.modules, {"keyring": fake}), mock.patch.object(
            crypt_cli, "eprint"
        ) as said:
            self.assertFalse(crypt_cli._store_password_in_keyring(self._args(), b"abc\xe4def"))
        self.assertEqual(calls, [])
        text = " ".join(str(call.args) for call in said.call_args_list)
        for leak in ("0xe4", "\\xe4", "position", "abc", "def"):
            self.assertNotIn(leak, text)

    def test_a_backend_error_is_named_by_type_only(self):
        def refuse(service, label, password):
            raise RuntimeError("cannot store " + password)

        fake = mock.Mock(set_password=refuse)
        with mock.patch.dict(sys.modules, {"keyring": fake}), mock.patch.object(
            crypt_cli, "eprint"
        ) as said:
            self.assertFalse(crypt_cli._store_password_in_keyring(self._args(), b"Secret-pw-1"))
        text = " ".join(str(call.args) for call in said.call_args_list)
        self.assertIn("RuntimeError", text)
        self.assertNotIn("Secret-pw-1", text)

    def test_the_label_is_shown_escaped(self):
        fake = mock.Mock(set_password=lambda *a: None)
        with mock.patch.dict(sys.modules, {"keyring": fake}), mock.patch.object(
            crypt_cli, "eprint"
        ) as said:
            self.assertTrue(
                crypt_cli._store_password_in_keyring(
                    self._args(keyring_store="x\x1b[31my", quiet=False), b"pw"
                )
            )
        self.assertNotIn("\x1b", " ".join(str(call.args) for call in said.call_args_list))


if __name__ == "__main__":
    unittest.main()
