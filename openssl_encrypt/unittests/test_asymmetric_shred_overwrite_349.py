#!/usr/bin/env python3
"""
Regression tests for gitlab#349 — asymmetric CLI paths: ``--overwrite
--shred`` destroyed the result, asymmetric ``encrypt --shred`` raised
ImportError, and the derived decrypt output name split the whole path.

1. ``decrypt --with-key ID -i f.enc --overwrite --shred``: ``--overwrite``
   replaces ``f.enc`` in place with the PLAINTEXT, and the unconditional
   shred that followed then overwrote and unlinked that very file. With
   ``--overwrite`` there is no separate original left to shred (the
   symmetric encrypt path already guards this).
2. The same ordering existed in asymmetric ``encrypt --overwrite --shred``
   (the ciphertext would be shredded), and asymmetric ``encrypt --shred``
   imported a non-existent ``crypt_utils.shred_file`` — success was reported
   and then a traceback followed, with the plaintext original left on disk.
3. Without ``-o``, the derived output name was ``input.rsplit(".", 1)[0]`` on
   the WHOLE path, so ``/home/u/my.dir/file`` wrote to ``/home/u/my``. The
   name is now derived from the basename (strip ``.enc``, else append
   ``.dec``) and an existing target is refused without ``--overwrite``.
"""

import contextlib
import getpass
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli
from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE

PLAINTEXT = "payload for gitlab#349\n"
PASS = "identity-pass-349"


def _run_cli(argv):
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
class _AsymBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.crypt_core import encrypt_file_asymmetric
        from openssl_encrypt.modules.identity import Identity, IdentityStore

        cls.tmp = tempfile.mkdtemp()
        cls.store_dir = os.path.join(cls.tmp, "store")
        store = IdentityStore(base_path=Path(cls.store_dir))
        cls.alice = Identity.generate("alice349", None, PASS)
        cls.bob = Identity.generate("bob349", None, PASS)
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
        self.env = mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_IDENTITY_STORE": self.store_dir})
        self.env.start()
        self.gp = mock.patch.object(getpass, "getpass", return_value=PASS)
        self.gp.start()

    def tearDown(self):
        self.gp.stop()
        self.env.stop()

    def _copy_enc(self, name="copy.enc", subdir=None):
        d = self.case_dir if subdir is None else os.path.join(self.case_dir, subdir)
        os.makedirs(d, exist_ok=True)
        enc = os.path.join(d, name)
        shutil.copyfile(self.enc, enc)
        return enc

    def _decrypt(self, enc, *extra):
        return _run_cli(["decrypt", "-i", enc, "--with-key", "alice349", "--no-verify", *extra])


class TestDecryptOverwriteShred(_AsymBase):
    def test_overwrite_shred_keeps_the_plaintext(self):
        enc = self._copy_enc()
        code, out, err = self._decrypt(enc, "--overwrite", "--shred")
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(enc), "the in-place result was shredded")
        with open(enc) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_output_file_shred_removes_only_the_input(self):
        enc = self._copy_enc()
        out_file = os.path.join(self.case_dir, "out.txt")
        code, out, err = self._decrypt(enc, "-o", out_file, "--shred")
        self.assertEqual(code, 0, err)
        with open(out_file) as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertFalse(os.path.exists(enc))


class TestDecryptDerivedOutputName(_AsymBase):
    def test_dot_in_directory_name_does_not_redirect_the_output(self):
        enc = self._copy_enc(name="copy", subdir="my.dir")
        code, out, err = self._decrypt(enc)
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(enc + ".dec"))
        self.assertFalse(os.path.lexists(os.path.join(self.case_dir, "my")))
        with open(enc + ".dec") as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_enc_suffix_is_stripped_from_the_basename(self):
        enc = self._copy_enc(name="report.pdf.enc", subdir="v1.2")
        code, out, err = self._decrypt(enc)
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(os.path.join(self.case_dir, "v1.2", "report.pdf")))

    def test_existing_derived_target_that_is_not_the_users_plain_file_is_refused(self):
        """1.4 line (gitlab#423 review): release 1.4.9 wrote over a file at the
        derived name, so the user's own single-named regular file is replaced
        again (next test). A file with a second name - or a link, or a file
        of another user - stays refused, and nothing is written to it."""
        enc = self._copy_enc(name="copy.enc")
        target = os.path.join(self.case_dir, "copy")
        with open(target, "w") as f:
            f.write("KEEP")
        os.link(target, os.path.join(self.case_dir, "second-name"))
        code, out, err = self._decrypt(enc)
        self.assertNotEqual(code, 0)
        with open(target) as f:
            self.assertEqual(f.read(), "KEEP")
        self.assertTrue(os.path.isfile(enc))

    def test_existing_own_derived_target_is_replaced_as_1_4_9_did(self):
        enc = self._copy_enc(name="copy.enc")
        target = os.path.join(self.case_dir, "copy")
        with open(target, "w") as f:
            f.write("an older copy")
        code, out, err = self._decrypt(enc)
        self.assertEqual(code, 0, err)
        self.assertIn("replacing existing output file", err)
        with open(target) as f:
            self.assertEqual(f.read(), PLAINTEXT)


class TestEncryptShred(_AsymBase):
    def _plain(self, name="note.txt"):
        p = os.path.join(self.case_dir, name)
        with open(p, "w") as f:
            f.write(PLAINTEXT)
        return p

    def _encrypt(self, plain, *extra):
        return _run_cli(
            [
                "encrypt",
                "-i",
                plain,
                "--for-identity",
                "alice349",
                "--sign-with",
                "bob349",
                *extra,
            ]
        )

    def test_shred_removes_the_plaintext_original(self):
        plain = self._plain()
        enc = os.path.join(self.case_dir, "note.enc")
        code, out, err = self._encrypt(plain, "-o", enc, "--shred")
        self.assertEqual(code, 0, err)
        self.assertNotIn("Traceback", err)
        self.assertTrue(os.path.isfile(enc))
        self.assertFalse(os.path.exists(plain), "original must be shredded")

    def test_overwrite_shred_keeps_the_ciphertext(self):
        plain = self._plain()
        code, out, err = self._encrypt(plain, "--overwrite", "--shred")
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(plain), "the in-place ciphertext was shredded")
        with open(plain, "rb") as f:
            data = f.read()
        self.assertNotIn(PLAINTEXT.encode(), data)
        self.assertGreater(len(data), 0)


class TestSamePathShred(_AsymBase):
    """``-i f -o f`` is a supported same-file rewrite: the result lives at the
    input path, so ``--shred`` must skip (loudly) instead of wiping it."""

    SKIP_MSG = "--shred skipped"

    def test_asymmetric_decrypt_output_equals_input(self):
        enc = self._copy_enc()
        code, out, err = self._decrypt(enc, "-o", enc, "--shred")
        self.assertEqual(code, 0, err)
        with open(enc) as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertIn(self.SKIP_MSG, err)

    def test_asymmetric_encrypt_output_equals_input(self):
        plain = os.path.join(self.case_dir, "note.txt")
        with open(plain, "w") as f:
            f.write(PLAINTEXT)
        code, out, err = _run_cli(
            [
                "encrypt",
                "-i",
                plain,
                "-o",
                plain,
                "--for-identity",
                "alice349",
                "--sign-with",
                "bob349",
                "--shred",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(plain))
        with open(plain, "rb") as f:
            self.assertNotIn(PLAINTEXT.encode(), f.read())
        self.assertIn(self.SKIP_MSG, err)

    def test_overwrite_shred_warns_even_when_quiet(self):
        enc = self._copy_enc()
        code, out, err = _run_cli(
            [
                "--quiet",
                "decrypt",
                "-i",
                enc,
                "--with-key",
                "alice349",
                "--no-verify",
                "--overwrite",
                "--shred",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn(self.SKIP_MSG, err)


class _SymmetricCliMixin:
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _run(argv):
        # The CLI consumes and deletes OPENSSL_ENCRYPT_PASSWORD on each run,
        # so it has to be provided per invocation.
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": "Sym-Pass-349!xyz"}):
            return _run_cli(argv)

    def _plain(self):
        p = os.path.join(self.tmp, "data.txt")
        with open(p, "w") as f:
            f.write(PLAINTEXT)
        return p

    def _enc_args(self, src, dst):
        return [
            "encrypt",
            "-i",
            src,
            "-o",
            dst,
            "--force-password",
            "--algorithm",
            "fernet",
            "--argon2-rounds",
            "1",
        ]


class TestSymmetricSamePathShred(_SymmetricCliMixin, unittest.TestCase):
    """The symmetric paths share the rule (they used only ``not --overwrite``)."""

    def test_encrypt_output_equals_input_keeps_ciphertext(self):
        plain = self._plain()
        code, out, err = self._run([*self._enc_args(plain, plain), "--shred"])
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(plain))
        with open(plain, "rb") as f:
            self.assertNotIn(PLAINTEXT.encode(), f.read())
        self.assertIn("--shred skipped", err)

    def test_decrypt_output_equals_input_keeps_plaintext(self):
        plain = self._plain()
        enc = os.path.join(self.tmp, "data.enc")
        code, out, err = self._run(self._enc_args(plain, enc))
        self.assertEqual(code, 0, err)
        code, out, err = self._run(["decrypt", "-i", enc, "-o", enc, "--shred"])
        self.assertEqual(code, 0, err)
        with open(enc) as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertIn("--shred skipped", err)

    def test_decrypt_separate_output_still_shreds_input(self):
        plain = self._plain()
        enc = os.path.join(self.tmp, "data.enc")
        self._run(self._enc_args(plain, enc))
        out_file = os.path.join(self.tmp, "back.txt")
        code, out, err = self._run(["decrypt", "-i", enc, "-o", out_file, "--shred"])
        self.assertEqual(code, 0, err)
        self.assertFalse(os.path.exists(enc))
        with open(out_file) as f:
            self.assertEqual(f.read(), PLAINTEXT)


class TestDerivedOutputReservation(_AsymBase):
    def test_dangling_symlink_at_derived_path_is_refused(self):
        enc = self._copy_enc(name="copy.enc")
        target = os.path.join(self.case_dir, "copy")
        os.symlink(os.path.join(self.case_dir, "nowhere"), target)
        code, out, err = self._decrypt(enc)
        self.assertNotEqual(code, 0)
        self.assertTrue(os.path.islink(target))
        self.assertFalse(os.path.exists(os.path.join(self.case_dir, "nowhere")))

    def test_reserved_output_is_removed_when_decryption_fails(self):
        enc = self._copy_enc(name="bad.enc")
        with open(enc, "rb") as f:
            data = bytearray(f.read())
        pos = data.index(b":") + 1 + 20
        data[pos] = ord("B") if data[pos] != ord("B") else ord("C")
        with open(enc, "wb") as f:
            f.write(data)
        code, out, err = self._decrypt(enc)
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.lexists(os.path.join(self.case_dir, "bad")))


class TestReservationCleanupOnEarlyExit(_AsymBase):
    def test_wrong_passphrase_leaves_no_reservation_and_retry_works(self):
        enc = self._copy_enc(name="retry.enc")
        derived = os.path.join(self.case_dir, "retry")
        self.gp.stop()
        with mock.patch.object(getpass, "getpass", return_value="wrong-" + PASS):
            code, out, err = self._decrypt(enc)
        self.gp.start()
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.lexists(derived), "empty reservation left behind")
        code, out, err = self._decrypt(enc)
        self.assertEqual(code, 0, err)
        with open(derived) as f:
            self.assertEqual(f.read(), PLAINTEXT)


class TestSymmetricOverwriteShredWarns(_SymmetricCliMixin, unittest.TestCase):
    def test_decrypt_overwrite_shred_warns(self):
        plain = self._plain()
        enc = os.path.join(self.tmp, "data.enc")
        code, out, err = self._run(self._enc_args(plain, enc))
        self.assertEqual(code, 0, err)
        code, out, err = self._run(["decrypt", "-i", enc, "--overwrite", "--shred"])
        self.assertEqual(code, 0, err)
        with open(enc) as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertIn("--shred skipped", err)

    def test_encrypt_overwrite_shred_warns(self):
        plain = self._plain()
        code, out, err = self._run(
            [
                "encrypt",
                "-i",
                plain,
                "--overwrite",
                "--force-password",
                "--algorithm",
                "fernet",
                "--argon2-rounds",
                "1",
                "--shred",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(plain))
        self.assertIn("--shred skipped", err)


class TestResultIsCommittedBeforePostProcessing(_AsymBase):
    def test_failure_after_the_write_keeps_the_plaintext(self):
        """Ctrl-C or a pipe error during the shred/report must never remove
        the just-written plaintext (it was registered for exit cleanup)."""
        enc = self._copy_enc(name="keep.enc")
        derived = os.path.join(self.case_dir, "keep")

        def boom(args, output_path):
            raise RuntimeError("post-processing failed")

        registered = []
        with mock.patch.object(crypt_cli, "_shred_input_after_success", boom), mock.patch.object(
            crypt_cli.atexit, "register", side_effect=lambda fn, *a, **k: registered.append(fn)
        ):
            code, out, err = self._decrypt(enc, "--shred")
        self.assertEqual(code, 1)
        self.assertIn("post-processing", err)
        self.assertIn("was kept", err)
        # The in-process runner never reaches interpreter exit: run the exit
        # handlers the CLI registered, as a real process would.
        for fn in registered:
            fn()
        with open(derived) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_output_path_refusal_is_not_reported_as_a_decryption_failure(self):
        enc = self._copy_enc(name="taken.enc")
        with open(os.path.join(self.case_dir, "taken"), "w") as f:
            f.write("KEEP")
        # a second name: not the plain own file the 1.4 line replaces (gitlab#423)
        os.link(os.path.join(self.case_dir, "taken"), os.path.join(self.case_dir, "taken-too"))
        code, out, err = self._decrypt(enc)
        self.assertNotEqual(code, 0)
        self.assertIn("cannot create output file", err)
        self.assertNotIn("decryption failed", err)

    def test_empty_plaintext_roundtrip_via_derived_name(self):
        from openssl_encrypt.modules.crypt_core import encrypt_file_asymmetric
        from openssl_encrypt.modules.identity import Identity

        # The class-level sender's private signing key was consumed by the
        # fixture's encrypt call; sign this one with a fresh identity.
        sender = Identity.generate("tmpsender349", None, PASS)
        empty = os.path.join(self.case_dir, "empty.txt")
        open(empty, "w").close()
        enc = os.path.join(self.case_dir, "empty.txt.enc")
        encrypt_file_asymmetric(
            input_file=empty, output_file=enc, recipients=[self.alice], sender=sender, quiet=True
        )
        os.unlink(empty)
        code, out, err = self._decrypt(enc)
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(empty))
        self.assertEqual(os.path.getsize(empty), 0)


class TestShredHelperInputTypes(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "mkfifo"), "no mkfifo")
    def test_non_regular_input_is_skipped_with_a_note(self):
        import argparse
        import contextlib as _cl
        import io as _io

        tmp = tempfile.mkdtemp()
        try:
            fifo = os.path.join(tmp, "pipe")
            os.mkfifo(fifo)
            args = argparse.Namespace(
                shred=True, shred_passes=1, quiet=False, overwrite=False, input=fifo
            )
            err = _io.StringIO()
            with _cl.redirect_stderr(err):
                crypt_cli._shred_input_after_success(args, os.path.join(tmp, "out"))
            self.assertIn("not a regular file", err.getvalue())
            self.assertNotIn("failed", err.getvalue())
            self.assertTrue(os.path.exists(fifo))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_regular_file_under_dev_like_path_is_still_shredded(self):
        """The rule is the file TYPE, not a path prefix: a regular file is shredded."""
        import argparse
        import contextlib as _cl
        import io as _io

        tmp = tempfile.mkdtemp()
        try:
            victim = os.path.join(tmp, "dev", "shm", "secret.enc")
            os.makedirs(os.path.dirname(victim))
            with open(victim, "w") as f:
                f.write("x" * 100)
            args = argparse.Namespace(
                shred=True, shred_passes=1, quiet=True, overwrite=False, input=victim
            )
            with _cl.redirect_stderr(_io.StringIO()):
                crypt_cli._shred_input_after_success(args, os.path.join(tmp, "out"))
            self.assertFalse(os.path.exists(victim))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestDerivedNameUnit(unittest.TestCase):
    def test_cases(self):
        f = crypt_cli._asymmetric_derived_output
        self.assertEqual(f("/a/b.dir/x.enc"), "/a/b.dir/x")
        self.assertEqual(f("/a/b.dir/x"), "/a/b.dir/x.dec")
        self.assertEqual(f("x.enc"), "x")
        self.assertEqual(f("x"), "x.dec")
        self.assertEqual(f("/a/.enc"), "/a/.enc.dec")
        self.assertEqual(f("/a/..enc"), "/a/..enc.dec")
        self.assertEqual(f("/a/...enc"), "/a/...enc.dec")
        self.assertEqual(f("/dev/stdin"), "/dev/stdin.dec")

    def test_same_file_predicate(self):
        tmp = tempfile.mkdtemp()
        try:
            a = os.path.join(tmp, "a")
            with open(a, "w") as fh:
                fh.write("x")
            os.symlink(a, os.path.join(tmp, "link"))
            self.assertTrue(crypt_cli._shred_targets_the_result(a, a))
            self.assertTrue(crypt_cli._shred_targets_the_result(a, os.path.join(tmp, "link")))
            self.assertFalse(crypt_cli._shred_targets_the_result(a, os.path.join(tmp, "other")))
            self.assertFalse(crypt_cli._shred_targets_the_result(a, None))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestSourcePins(unittest.TestCase):
    def test_no_dangling_shred_file_import_and_no_flag_only_guard(self):
        src = Path(crypt_cli.__file__).read_text()
        self.assertNotIn("from .crypt_utils import shred_file", src)
        self.assertNotIn("if args.shred and not args.overwrite:", src)
        self.assertIn("_shred_input_after_success(", src)


if __name__ == "__main__":
    unittest.main()
