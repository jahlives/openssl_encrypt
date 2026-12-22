#!/usr/bin/env python3
"""gitlab#415: decrypting in place (``--overwrite``).

Closing review of the 1.4.10 pre-release work: the plaintext of a
password-based in-place decryption got the full mode of the ciphertext, an
armored recipient-mode file was truncated in place, and a namespace used for
a second run carried the per-run state of the first.
"""

import contextlib
import getpass
import io
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli

PASSWORD = "Correct-Horse-Battery-Staple-9!x"
PASSPHRASE = "identity-pass-415"
KDF = ("--algorithm", "aes-gcm", "--enable-argon2", "--argon2-rounds", "1")
POSIX = os.name == "posix"


def _legacy_format_option():
    """``--legacy-format`` where the line writes the hidden header by default.

    The recipient-mode reader of the command line recognises the plain
    header only; these tests are about what happens to the files, not about
    that.
    """
    import inspect

    from openssl_encrypt.modules import crypt_cli_subparser

    return (
        ("--legacy-format",)
        if '"--legacy-format"' in inspect.getsource(crypt_cli_subparser)
        else ()
    )


LEGACY_FORMAT = _legacy_format_option()


def _run(argv, password=PASSWORD, prompt=None, namespace=None):
    """Run the command line in this process; returns (status, stderr)."""
    err = io.StringIO()
    code = 0
    patches = [
        mock.patch.object(sys, "argv", ["openssl-encrypt", *argv]),
        mock.patch.dict(os.environ, {"CRYPT_PASSWORD": password} if password else {}),
        contextlib.redirect_stderr(err),
        contextlib.redirect_stdout(io.StringIO()),
    ]
    if prompt is not None:
        patches.append(mock.patch.object(getpass, "getpass", return_value=prompt))
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        try:
            if namespace is not None:
                code = crypt_cli.main_with_args(namespace) or 0
            else:
                code = crypt_cli.main() or 0
        except SystemExit as leaving:
            code = leaving.code if isinstance(leaving.code, int) else (1 if leaving.code else 0)
    return code, err.getvalue()


def _liboqs() -> bool:
    try:
        from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE

        return bool(LIBOQS_AVAILABLE)
    except Exception:
        return False


class _Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plain = os.path.join(self.tmp, "plain.txt")
        with open(self.plain, "w", encoding="utf-8") as handle:
            handle.write("gitlab#415\n")

    def _encrypted(self, name="data.enc", *extra):
        enc = os.path.join(self.tmp, name)
        code, err = _run(["encrypt", "-i", self.plain, "-o", enc, *KDF, "--quiet", *extra])
        self.assertEqual(code, 0, err[-800:])
        return enc

    def _text(self, path):
        with open(path, "rb") as handle:
            return handle.read()


@unittest.skipUnless(POSIX, "POSIX modes")
class TestModeOfThePlaintext(_Files):
    def test_password_based_in_place_keeps_only_the_owner_bits(self):
        for before, after in ((0o644, 0o600), (0o755, 0o700), (0o600, 0o600), (0o440, 0o400)):
            with self.subTest(before=oct(before)):
                enc = self._encrypted("m%o.enc" % before)
                os.chmod(enc, before)
                code, err = _run(["decrypt", "-i", enc, "--overwrite", "--quiet"])
                self.assertEqual(code, 0, err[-800:])
                self.assertEqual(self._text(enc), b"gitlab#415\n")
                self.assertEqual(stat.S_IMODE(os.stat(enc).st_mode), after)

    def test_in_place_encryption_keeps_the_mode_of_the_file(self):
        """Ciphertext, not plaintext: unchanged behaviour."""
        target = os.path.join(self.tmp, "shared.txt")
        shutil.copyfile(self.plain, target)
        os.chmod(target, 0o644)
        code, err = _run(["encrypt", "-i", target, "--overwrite", *KDF, "--quiet"])
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o644)


@unittest.skipUnless(POSIX and _liboqs(), "POSIX with liboqs")
class _Recipient(_Files):
    """A recipient-mode file and the identities to open it."""

    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.identity import Identity, IdentityStore

        cls.base = tempfile.mkdtemp()
        cls.store = os.path.join(cls.base, "store")
        store = IdentityStore(base_path=Path(cls.store))
        for name in ("alice415", "bob415"):
            store.add_identity(Identity.generate(name, None, PASSPHRASE), PASSPHRASE)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, ignore_errors=True)

    def setUp(self):
        super().setUp()
        patch = mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_IDENTITY_STORE": self.store})
        patch.start()
        self.addCleanup(patch.stop)

    def _for_alice(self, name, *extra):
        enc = os.path.join(self.tmp, name)
        code, err = _run(
            [
                "encrypt",
                "-i",
                self.plain,
                "-o",
                enc,
                "--for-identity",
                "alice415",
                "--sign-with",
                "bob415",
                "--quiet",
                *LEGACY_FORMAT,
                *extra,
            ],
            password=None,
            prompt=PASSPHRASE,
        )
        self.assertEqual(code, 0, err[-800:])
        return enc

    def _open_in_place(self, enc, *extra, prompt=PASSPHRASE):
        return _run(
            ["decrypt", "-i", enc, "--with-key", "alice415", "--no-verify", "--overwrite", *extra],
            password=None,
            prompt=prompt,
        )


class TestModeOfTheRecipientPlaintext(_Recipient):
    def test_recipient_mode_in_place_is_owner_only(self):
        enc = self._for_alice("msg.enc")
        os.chmod(enc, 0o644)
        code, err = self._open_in_place(enc, "--quiet")
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(enc), b"gitlab#415\n")
        self.assertEqual(stat.S_IMODE(os.stat(enc).st_mode) & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
