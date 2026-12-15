#!/usr/bin/env python3
"""
Regression tests for gitlab#321 — asymmetric decrypt leaked the plaintext to
stdout.

After ``decrypt_file_asymmetric(..., output_file=...)`` the CLI printed the
whole plaintext with ``print(plaintext.decode(...))`` in both the quiet and
the non-quiet branch — even when ``-o`` named a file (so the plaintext went to
the file AND to the terminal, scrollback, ``script(1)`` transcripts, pipes and
the GUI's captured stdout) and even under ``--json``, where it preceded the
envelope and broke the one-document rule.

The asymmetric route always writes a file (``-o``, ``--overwrite`` or the
name derived from the input), so that file is the single destination of the
plaintext: stdout carries nothing in plain mode and exactly one JSON document
under ``--json``. A caller who wants the plaintext on stdout passes
``-o /dev/stdout`` and gets it once, from the writer.
"""

import contextlib
import getpass
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli
from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE

PLAINTEXT = "top secret asymmetric payload 321\nsecond line\n"
PASS = "identity-pass-321"


def _run_cli(argv):
    """Run the CLI in-process; return (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                crypt_cli.main()
                code = 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
class TestAsymmetricDecryptStdout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.crypt_core import encrypt_file_asymmetric
        from openssl_encrypt.modules.identity import Identity, IdentityStore

        cls.tmp = tempfile.mkdtemp()
        cls.store_dir = os.path.join(cls.tmp, "store")
        store = IdentityStore(base_path=Path(cls.store_dir))
        cls.alice = Identity.generate("alice321", None, PASS)
        cls.bob = Identity.generate("bob321", None, PASS)
        store.add_identity(cls.alice, PASS)
        store.add_identity(cls.bob, PASS)

        plain = os.path.join(cls.tmp, "msg.txt")
        with open(plain, "w") as f:
            f.write(PLAINTEXT)
        cls.enc = os.path.join(cls.tmp, "msg.txt.enc")
        encrypt_file_asymmetric(
            input_file=plain,
            output_file=cls.enc,
            recipients=[cls.alice],
            sender=cls.bob,
            quiet=True,
        )
        os.unlink(plain)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.case_dir = tempfile.mkdtemp(dir=self.tmp)
        # The audit-log singleton is built at import time; the asymmetric
        # route logs no event, so only the identity store needs redirecting.
        self.env = mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_IDENTITY_STORE": self.store_dir})
        self.env.start()
        self.gp = mock.patch.object(getpass, "getpass", return_value=PASS)
        self.gp.start()

    def tearDown(self):
        self.gp.stop()
        self.env.stop()

    def _decrypt(self, *extra, global_flags=()):
        enc = os.path.join(self.case_dir, "copy.enc")
        shutil.copyfile(self.enc, enc)
        argv = [
            *global_flags,
            "decrypt",
            "-i",
            enc,
            "--with-key",
            "alice321",
            "--no-verify",
            *extra,
        ]
        return enc, _run_cli(argv)

    def test_output_file_given_plaintext_not_on_stdout(self):
        out_file = os.path.join(self.case_dir, "msg.txt")
        _, (code, out, err) = self._decrypt("-o", out_file)
        self.assertEqual(code, 0, err)
        with open(out_file) as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertEqual(out, "")
        self.assertIn("Asymmetric decryption successful! ✅", err)

    def test_quiet_output_file_stdout_empty(self):
        out_file = os.path.join(self.case_dir, "msg.txt")
        _, (code, out, err) = self._decrypt("-o", out_file, global_flags=("--quiet",))
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        with open(out_file) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_json_emits_exactly_one_document_and_no_plaintext(self):
        out_file = os.path.join(self.case_dir, "msg.txt")
        enc, (code, out, err) = self._decrypt("-o", out_file, "--json")
        self.assertEqual(code, 0, err)
        self.assertNotIn("top secret", out)
        doc = json.loads(out)  # exactly one document, nothing before or after it
        self.assertEqual(doc["status"], "ok")
        self.assertEqual(doc["data"], {"action": "decrypt", "input": enc, "output": out_file})
        with open(out_file) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_derived_output_name_is_the_single_destination(self):
        enc, (code, out, err) = self._decrypt()
        self.assertEqual(code, 0, err)
        derived = enc[: -len(".enc")]
        with open(derived) as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertNotIn("top secret", out)

    def _tampered_copy(self):
        """Copy of the ciphertext with one base64 symbol of the AEAD body
        flipped to another alphabet symbol, so decoding succeeds and the
        failure is the authentication tag, not padding."""
        enc = os.path.join(self.case_dir, "tampered.enc")
        with open(self.enc, "rb") as f:
            data = bytearray(f.read())
        pos = data.index(b":") + 1 + 20  # inside the base64 body, past the nonce
        data[pos] = ord("B") if data[pos] != ord("B") else ord("C")
        with open(enc, "wb") as f:
            f.write(data)
        return enc

    def test_json_failure_emits_exactly_one_error_document(self):
        out_file = os.path.join(self.case_dir, "msg.txt")
        enc = self._tampered_copy()
        argv = ["decrypt", "-i", enc, "--with-key", "alice321", "--no-verify", "-o", out_file]
        code, out, err = _run_cli([*argv, "--json"])
        self.assertEqual(code, 1)
        doc = json.loads(out)
        self.assertEqual(doc["status"], "error")
        self.assertNotIn("top secret", out)
        self.assertFalse(os.path.exists(out_file))

    def test_authentication_failure_has_a_readable_reason(self):
        enc = self._tampered_copy()
        code, out, err = _run_cli(["decrypt", "-i", enc, "--with-key", "alice321", "--no-verify"])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertRegex(err, r"ERROR: Asymmetric decryption failed: \S")

    def test_overwrite_replaces_input_without_echo(self):
        enc, (code, out, err) = self._decrypt("--overwrite")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        self.assertIn("Asymmetric decryption successful! ✅", err)
        with open(enc) as f:
            self.assertEqual(f.read(), PLAINTEXT)


class TestSourcePins(unittest.TestCase):
    def test_no_plaintext_print_left_in_the_cli(self):
        src = Path(crypt_cli.__file__).read_text()
        self.assertEqual(
            re.findall(r"print\(\s*plaintext\.decode", src),
            [],
            "asymmetric decrypt must never print the plaintext (gitlab#321)",
        )
        self.assertIn("_report_asymmetric_decrypt_success(", src)
        self.assertIn("_report_asymmetric_decrypt_failure(", src)
        self.assertNotIn("plaintext = decrypt_file_asymmetric(", src)


if __name__ == "__main__":
    unittest.main()
