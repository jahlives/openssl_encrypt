#!/usr/bin/env python3
"""gitlab#419: the public key of a .pqc key file is checked against its private key.

Only the private key of a key file is inside the AES-GCM wrap; the public key
sits beside it as plain JSON. Somebody who can write the key file could put
their own public key there, and every later encryption with that key file
went to them.
"""

import argparse
import base64
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli, json_output

try:
    from openssl_encrypt.modules.crypt_core import _kem_for_generation
    from openssl_encrypt.modules.pqc import LIBOQS_AVAILABLE, PQCipher
except Exception:  # pragma: no cover
    LIBOQS_AVAILABLE = False

ALGORITHM = "ml-kem-768-hybrid"
PASSWORD = "Key-File-Check-419-x!"


def _pair():
    return PQCipher(_kem_for_generation(ALGORITHM), quiet=True).generate_keypair()


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)
    patched.pop("CRYPT_PASSWORD", None)
    try:
        json_output.reset_emitted()
        with mock.patch.dict(os.environ, patched, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    returned = crypt_cli.main()
                    code = returned if isinstance(returned, int) else 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


@unittest.skipUnless(LIBOQS_AVAILABLE, "liboqs not available")
class TestPairCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.public, cls.private = _pair()
        cls.other_public, cls.other_private = _pair()

    def setUp(self):
        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)

    def test_keys_of_one_pair_belong_together(self):
        check = crypt_cli._pqc_keyfile_keys_belong_together
        self.assertIs(check(ALGORITHM, self.public, self.private), True)
        self.assertIs(check(ALGORITHM, self.other_public, self.private), False)
        self.assertIs(check(ALGORITHM, self.public, self.other_private), False)
        self.assertIs(check(ALGORITHM, b"short", self.private), False)
        self.assertIsNone(check("aes-gcm", self.public, self.private))

    def _args(self, **given):
        values = dict(algorithm=ALGORITHM, quiet=True, json=False, pqc_keyfile="k.pqc")
        values.update(given)
        return argparse.Namespace(**values)

    def _check(self, public, private):
        err = io.StringIO()
        code = None
        with contextlib.redirect_stderr(err):
            try:
                crypt_cli._check_pqc_keyfile_pair(self._args(), public, private)
            except SystemExit as exc:
                code = exc.code
        return code, err.getvalue()

    def test_a_matching_pair_passes_silently(self):
        self.assertEqual(self._check(self.public, self.private), (None, ""))

    def test_a_public_key_that_is_not_the_private_keys_is_refused(self):
        code, err = self._check(self.other_public, self.private)
        self.assertEqual(code, 1)
        self.assertIn("does not belong", err)

    def test_a_private_key_that_could_not_be_unlocked(self):
        code, err = self._check(self.public, None)
        self.assertIn("could not be checked against its private key", err)
        if crypt_cli.PQC_KEYFILE_UNCHECKED_PUBLIC_KEY_REFUSED:
            self.assertEqual(code, 1)
        else:
            self.assertIsNone(code)  # as 1.4.9 did, but said also under --quiet
            self.assertTrue(
                any("could not be checked" in warning for warning in json_output._warnings)
            )


@unittest.skipUnless(LIBOQS_AVAILABLE, "liboqs not available")
class TestThroughTheCommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(b"key file check 419\n")
        self.pw = os.path.join(self.tmp, "pw")
        with open(self.pw, "w") as handle:
            handle.write(PASSWORD)
        self.keyfile = os.path.join(self.tmp, "key.pqc")

    def _encrypt(self, target, *extra, password_file=None, algorithm=ALGORITHM):
        return _run_cli(
            [
                "encrypt",
                "-i",
                self.src,
                "-o",
                target,
                "--algorithm",
                algorithm,
                "--sha256-rounds",
                "1000",
                "--password-file",
                password_file or self.pw,
                "--pqc-keyfile",
                self.keyfile,
                *extra,
            ]
        )

    def test_swapped_public_key_stops_the_encryption(self):
        first = os.path.join(self.tmp, "first.enc")
        code, _out, err = self._encrypt(first, "--pqc-gen-key")
        self.assertEqual(code, 0, err)
        # an untouched key file keeps working
        second = os.path.join(self.tmp, "second.enc")
        code, _out, err = self._encrypt(second)
        self.assertEqual(code, 0, err)

        with open(self.keyfile) as handle:
            document = json.load(handle)
        attacker_public, _ = _pair()
        document["public_key"] = base64.b64encode(attacker_public).decode("ascii")
        with open(self.keyfile, "w") as handle:
            json.dump(document, handle)

        third = os.path.join(self.tmp, "third.enc")
        code, _out, err = self._encrypt(third)
        self.assertEqual(code, 1, err)
        self.assertIn("does not belong", err)
        self.assertFalse(os.path.exists(third))

    def test_key_file_under_another_password(self):
        first = os.path.join(self.tmp, "first.enc")
        code, _out, err = self._encrypt(first, "--pqc-gen-key")
        self.assertEqual(code, 0, err)
        other_pw = os.path.join(self.tmp, "pw2")
        with open(other_pw, "w") as handle:
            handle.write("Another-Password-419-y?")
        second = os.path.join(self.tmp, "second.enc")
        code, _out, err = self._encrypt(second, "--quiet", password_file=other_pw)
        self.assertIn("could not be checked against its private key", err)
        if crypt_cli.PQC_KEYFILE_UNCHECKED_PUBLIC_KEY_REFUSED:
            self.assertEqual(code, 1, err)
            self.assertFalse(os.path.exists(second))
        else:
            self.assertEqual(code, 0, err)

    def test_key_file_made_for_another_parameter_set_says_so(self):
        first = os.path.join(self.tmp, "first.enc")
        code, _out, err = self._encrypt(first, "--pqc-gen-key")
        self.assertEqual(code, 0, err)
        second = os.path.join(self.tmp, "second.enc")
        code, _out, err = self._encrypt(second, algorithm="ml-kem-1024-hybrid")
        self.assertEqual(code, 1, err)
        self.assertIn("was made for ml-kem-768-hybrid", err)
        self.assertNotIn("changed or is damaged", err)
        self.assertFalse(os.path.exists(second))

    def test_key_file_without_a_wrap(self):
        """A whole pair can be swapped in such a file; the pair check cannot notice."""
        public, private = _pair()
        with open(self.keyfile, "w") as handle:
            json.dump(
                {
                    "algorithm": ALGORITHM,
                    "public_key": base64.b64encode(public).decode("ascii"),
                    "private_key": base64.b64encode(private).decode("ascii"),
                },
                handle,
            )
        target = os.path.join(self.tmp, "legacy.enc")
        code, _out, err = self._encrypt(target, "--quiet")
        self.assertIn("without a password wrap", err)
        if crypt_cli.UNWRAPPED_PQC_KEYFILE_REFUSED_ON_ENCRYPT:
            self.assertEqual(code, 1, err)
            self.assertFalse(os.path.exists(target))
        else:
            self.assertEqual(code, 0, err)
            self.assertTrue(os.path.exists(target))


@unittest.skipUnless(LIBOQS_AVAILABLE, "liboqs not available")
class TestUnwrappedKeyFileNote(unittest.TestCase):
    def test_said_under_quiet_and_in_the_json_document(self):
        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)
        args = argparse.Namespace(algorithm=ALGORITHM, quiet=True, json=False, pqc_keyfile="k")
        err, code = io.StringIO(), None
        with contextlib.redirect_stderr(err):
            try:
                crypt_cli._unwrapped_pqc_keyfile_on_encrypt(args)
            except SystemExit as exc:
                code = exc.code
        self.assertIn("without a password wrap", err.getvalue())
        if crypt_cli.UNWRAPPED_PQC_KEYFILE_REFUSED_ON_ENCRYPT:
            self.assertEqual(code, 1)
        else:
            self.assertIsNone(code)
            self.assertTrue(any("password wrap" in w for w in json_output._warnings))

    def test_only_the_encrypt_loader_calls_it(self):
        import inspect

        source = inspect.getsource(crypt_cli.main_with_args)
        self.assertEqual(source.count("_unwrapped_pqc_keyfile_on_encrypt(args)"), 1)
        # the three decrypt-side loaders keep their legacy branch as it was
        self.assertEqual(
            source.count("WARNING: Using legacy unencrypted private key from keyfile"), 3
        )


if __name__ == "__main__":
    unittest.main()
