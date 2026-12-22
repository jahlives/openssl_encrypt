#!/usr/bin/env python3
"""
Regression tests for gitlab#350 — asymmetric CLI residuals after gitlab#349.

1. ASCII-armored input: ``decrypt -i msg.asc --with-key ID`` without ``-o``
   rebound ``args.input`` to the de-armored temp file, so the derived output
   landed in $TMPDIR (and was deleted with the temp files) and ``--shred``
   wiped the temp copy while ``msg.asc`` stayed. The pre-dearmor path is
   kept (``args._original_input``) and drives both the derived output and
   the shred target.
2. ``--shred-passes 0`` (or negative) was accepted: zero overwrite passes,
   truncate, unlink, "success". The parsers refuse values below 1 and
   ``secure_shred_file`` clamps to one pass with a warning.
3. Asymmetric encrypt ran its post-processing inside the try whose handler
   printed ``Asymmetric encryption failed`` (unsanitised) and left the
   completion flags unset although the ciphertext was on disk.
4. ``decrypt --shred`` to the screen never shredded and said nothing.
5. The derived-output reservation was re-opened by path for the write; a
   symlink swapped in between reservation and write was followed.
"""

import argparse
import atexit
import contextlib
import getpass
import io
import os
import re
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_cli_subparser, crypt_utils
from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE

PLAINTEXT = "payload for gitlab#350\n"
PASS = "identity-pass-350"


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


@contextlib.contextmanager
def _captured_atexit():
    """Collect the exit handlers the CLI registers and run them afterwards,
    as a real process exit would (the in-process runner never exits)."""
    registered = []
    with mock.patch.object(
        atexit, "register", side_effect=lambda fn, *a, **k: registered.append(fn)
    ):
        yield registered
    for fn in registered:
        fn()


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
class _AsymBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.crypt_core import encrypt_file_asymmetric
        from openssl_encrypt.modules.identity import Identity, IdentityStore

        cls.tmp = tempfile.mkdtemp()
        cls.store_dir = os.path.join(cls.tmp, "store")
        store = IdentityStore(base_path=Path(cls.store_dir))
        cls.alice = Identity.generate("alice350", None, PASS)
        cls.bob = Identity.generate("bob350", None, PASS)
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
        return _run_cli(["decrypt", "-i", enc, "--with-key", "alice350", "--no-verify", *extra])


class _ArmoredMixin:
    def _armored_copy(self, name="copy.asc", subdir="work"):
        from openssl_encrypt.modules.armor import armor_file

        asc = self._copy_enc(name=name, subdir=subdir)
        armor_file(asc)
        return asc

    @contextlib.contextmanager
    def _isolated_tmpdir(self):
        """Point tempfile at a fresh directory so anything the de-armor step
        leaves in $TMPDIR is visible to the test."""
        tmpdir = tempfile.mkdtemp(dir=self.case_dir, prefix="tmpdir-")
        old = tempfile.tempdir
        tempfile.tempdir = tmpdir
        try:
            yield tmpdir
        finally:
            tempfile.tempdir = old


class TestArmoredDecryptDerivedOutput(_ArmoredMixin, _AsymBase):
    def test_derived_output_lands_next_to_the_armored_input(self):
        asc = self._armored_copy()
        with self._isolated_tmpdir() as tmpdir, _captured_atexit():
            code, out, err = self._decrypt(asc)
        self.assertEqual(code, 0, err)
        expected = asc + ".dec"
        self.assertTrue(os.path.isfile(expected), f"derived output missing: {expected}")
        with open(expected) as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertEqual(os.listdir(tmpdir), [], "de-armored temp copy or output left in $TMPDIR")
        self.assertTrue(os.path.isfile(asc), "the armored input must stay without --shred")

    def test_shred_removes_the_armored_input_not_the_temp_copy(self):
        asc = self._armored_copy(name="secret.asc")
        with self._isolated_tmpdir() as tmpdir, _captured_atexit():
            code, out, err = self._decrypt(asc, "--shred")
        self.assertEqual(code, 0, err)
        self.assertFalse(os.path.exists(asc), "--shred must remove the armored input")
        self.assertNotIn("failed", err)
        with open(asc + ".dec") as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertEqual(os.listdir(tmpdir), [])

    def test_overwrite_replaces_the_armored_input_in_place(self):
        asc = self._armored_copy(name="inplace.asc")
        with self._isolated_tmpdir() as tmpdir, _captured_atexit():
            code, out, err = self._decrypt(asc, "--overwrite")
        self.assertEqual(code, 0, err)
        with open(asc) as f:
            self.assertEqual(f.read(), PLAINTEXT)
        self.assertEqual(os.listdir(tmpdir), [], "plaintext must not land in $TMPDIR")


class TestShredPassesParser(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.target = os.path.join(self.tmp, "f.enc")
        with open(self.target, "w") as f:
            f.write("x")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_zero_is_rejected_by_the_decrypt_subparser(self):
        code, out, err = _run_cli(["decrypt", "-i", self.target, "--shred-passes", "0"])
        self.assertEqual(code, 2, err)
        self.assertIn("--shred-passes", err)
        self.assertTrue(os.path.isfile(self.target))

    def test_negative_is_rejected_by_the_encrypt_subparser(self):
        code, out, err = _run_cli(["encrypt", "-i", self.target, "--shred-passes", "-2"])
        self.assertEqual(code, 2, err)
        self.assertIn("--shred-passes", err)

    def test_type_function_contract(self):
        f = crypt_cli_subparser._shred_passes_type
        self.assertEqual(f("1"), 1)
        self.assertEqual(f("7"), 7)
        for bad in ("0", "-1", "abc", "1.5", "101", "100000000"):
            with self.assertRaises(argparse.ArgumentTypeError):
                f(bad)
        self.assertEqual(f("100"), 100)

    def test_every_shred_passes_declaration_uses_the_type(self):
        pattern = re.compile(r'"--shred-passes",\s*type=(\w+)')
        for module in (crypt_cli, crypt_cli_subparser):
            src = Path(module.__file__).read_text()
            types = pattern.findall(src)
            self.assertEqual(
                len(types),
                src.count('"--shred-passes"'),
                f"{module.__name__}: a --shred-passes declaration has no type=",
            )
            self.assertTrue(types, f"{module.__name__}: no --shred-passes declaration found")
            for t in types:
                self.assertEqual(t, "_shred_passes_type", module.__name__)


class TestSecureShredFileClampsPasses(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _victim(self):
        p = os.path.join(self.tmp, "victim.bin")
        with open(p, "wb") as f:
            f.write(b"S" * 4096)
        return p

    def test_zero_passes_still_overwrites_once_and_warns(self):
        victim = self._victim()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ok = crypt_utils.secure_shred_file(victim, passes=0, quiet=False)
        self.assertTrue(ok)
        self.assertFalse(os.path.exists(victim))
        text = err.getvalue()
        self.assertIn("Performing 1 overwrite pass", text)
        self.assertIn("positive integer", text)

    def test_negative_passes_warn_even_when_quiet(self):
        victim = self._victim()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ok = crypt_utils.secure_shred_file(victim, passes=-3, quiet=True)
        self.assertTrue(ok)
        self.assertIn("positive integer", err.getvalue())


class TestAsymmetricEncryptPostProcessing(_AsymBase):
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
                "alice350",
                "--sign-with",
                "bob350",
                *extra,
            ]
        )

    def test_post_processing_failure_keeps_the_ciphertext_and_is_labelled(self):
        plain = self._plain()
        enc = os.path.join(self.case_dir, "note.enc")

        def boom(args, output_path):
            raise RuntimeError("shred exploded")

        with mock.patch.object(crypt_cli, "_shred_input_after_success", boom), _captured_atexit():
            code, out, err = self._encrypt(plain, "-o", enc, "--shred")
        self.assertEqual(code, 1)
        self.assertIn("post-processing after a successful encryption failed", err)
        self.assertIn("was kept", err)
        self.assertIn("shred exploded", err)
        self.assertNotIn("Asymmetric encryption failed", err)
        self.assertNotIn("NOTE:", err)
        self.assertTrue(os.path.isfile(enc))
        self.assertGreater(os.path.getsize(enc), 0)
        self.assertTrue(os.path.isfile(plain), "a failed shred must not have removed the input")

    def test_encryption_failure_message_is_sanitised(self):
        plain = self._plain()
        enc = os.path.join(self.case_dir, "note.enc")
        with mock.patch(
            "openssl_encrypt.modules.crypt_core.encrypt_file_asymmetric",
            side_effect=RuntimeError("bad \x1b[1A recipient"),
        ):
            code, out, err = self._encrypt(plain, "-o", enc)
        self.assertEqual(code, 1)
        self.assertIn("Asymmetric encryption failed", err)
        self.assertNotIn("\x1b", err)
        self.assertIn("\\x1b", err)
        self.assertTrue(os.path.isfile(plain))


class _SymmetricCliMixin:
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _run(argv):
        # The CLI consumes and deletes OPENSSL_ENCRYPT_PASSWORD on each run,
        # so it has to be provided per invocation.
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": "Sym-Pass-350!xyz"}):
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


class TestDecryptToScreenShred(_SymmetricCliMixin, unittest.TestCase):
    NOTE = "--shred is ignored when decrypting to the screen"

    def test_shred_is_skipped_loudly_and_the_input_is_kept(self):
        plain = self._plain()
        enc = os.path.join(self.tmp, "data.enc")
        code, out, err = self._run(self._enc_args(plain, enc))
        self.assertEqual(code, 0, err)
        code, out, err = self._run(["decrypt", "-i", enc, "--shred"])
        self.assertEqual(code, 0, err)
        self.assertIn(PLAINTEXT.strip(), out)
        self.assertTrue(os.path.isfile(enc), "the only copy of the data must not be shredded")
        self.assertIn(self.NOTE, err)
        self.assertIn("the input was not removed", err)

    def test_no_note_without_shred(self):
        plain = self._plain()
        enc = os.path.join(self.tmp, "data.enc")
        self._run(self._enc_args(plain, enc))
        code, out, err = self._run(["decrypt", "-i", enc])
        self.assertEqual(code, 0, err)
        self.assertNotIn(self.NOTE, err)


class TestDistinctOutputWriter(unittest.TestCase):
    """crypt_core._open_distinct_output: the sink every distinct-destination write uses."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_regular_file_is_created_owner_only(self):
        from openssl_encrypt.modules import crypt_core

        path = os.path.join(self.tmp, "out.bin")
        with crypt_core._open_distinct_output(path) as fh:
            fh.write(b"abc")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"abc")

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "needs O_NOFOLLOW")
    def test_symlink_to_regular_file_is_refused(self):
        from openssl_encrypt.modules import crypt_core
        from openssl_encrypt.modules.crypt_errors import ValidationError

        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as fh:
            fh.write(b"keep")
        link = os.path.join(self.tmp, "out.bin")
        os.symlink(victim, link)
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(ValidationError):
            crypt_core._open_distinct_output(link)
        with open(victim, "rb") as fh:
            self.assertEqual(fh.read(), b"keep")
        self.assertIn("Refusing to write", err.getvalue())

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "needs O_NOFOLLOW")
    def test_symlink_to_a_device_is_written_through(self):
        """gitlab#423 review: release 1.4.9 wrote through a link to a device
        (/dev/mapper/x, /dev/disk/by-*); refusing every link broke that. The
        link is followed without creating or truncating and the DESCRIPTOR
        decides - a device or the user's own FIFO is written, a regular file
        is not - so there is still no check-then-open step to race."""
        from openssl_encrypt.modules import crypt_core
        from openssl_encrypt.modules.crypt_errors import ValidationError

        link = os.path.join(self.tmp, "null.bin")
        os.symlink("/dev/null", link)
        with crypt_core._open_distinct_output(link) as fh:
            fh.write(b"discarded")
        self.assertTrue(os.path.islink(link))
        victim = os.path.join(self.tmp, "victim.bin")
        with open(victim, "wb") as fh:
            fh.write(b"keep")
        to_file = os.path.join(self.tmp, "to-file.bin")
        os.symlink(victim, to_file)
        with redirect_stderr(io.StringIO()), self.assertRaises(ValidationError):
            crypt_core._open_distinct_output(to_file)
        with open(victim, "rb") as fh:
            self.assertEqual(fh.read(), b"keep")

    def test_dev_stdout_redirected_to_a_file_still_works(self):
        from openssl_encrypt.modules import crypt_core

        target = os.path.join(self.tmp, "captured")
        saved = os.dup(1)
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.dup2(fd, 1)
            os.close(fd)
            with crypt_core._open_distinct_output("/dev/stdout") as fh:
                fh.write(b"to-stdout")
        finally:
            os.dup2(saved, 1)
            os.close(saved)
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"to-stdout")


class TestReservedOutputSwap(_ArmoredMixin, _AsymBase):
    def test_symlink_swapped_in_after_the_reservation_is_refused(self):
        enc = self._copy_enc(name="swap.enc")
        derived = os.path.join(self.case_dir, "swap")
        victim = os.path.join(self.case_dir, "victim")
        with open(victim, "w") as f:
            f.write("VICTIM")
        real_reserve = crypt_cli._reserve_output_path

        def reserve_then_swap(path):
            error = real_reserve(path)
            if error is None and path == derived:
                os.unlink(path)
                os.symlink(victim, path)
            return error

        with mock.patch.object(crypt_cli, "_reserve_output_path", reserve_then_swap):
            code, out, err = self._decrypt(enc)
        self.assertNotEqual(code, 0)
        with open(victim) as f:
            self.assertEqual(f.read(), "VICTIM", "the plaintext was written through the symlink")
        self.assertTrue(os.path.islink(derived))
        self.assertNotIn("decryption failed", err)
        self.assertIn("was swapped between", err)

    def test_explicit_output_swapped_after_the_claim_is_refused(self):
        """Review: the explicit -o reservation gets the same re-check as the derived one."""
        enc = self._copy_enc(name="explicit.enc")
        out = os.path.join(self.case_dir, "explicit.out")
        victim = os.path.join(self.case_dir, "victim2")
        with open(victim, "w") as f:
            f.write("VICTIM")
        real_reserve = crypt_cli._reserve_output_path

        def reserve_then_swap(path):
            error = real_reserve(path)
            if error is None and os.path.abspath(path) == os.path.abspath(out):
                os.unlink(path)
                os.symlink(victim, path)
            return error

        with mock.patch.object(crypt_cli, "_reserve_output_path", reserve_then_swap):
            code, out_text, err = self._decrypt(enc, "-o", out)
        self.assertNotEqual(code, 0)
        with open(victim) as f:
            self.assertEqual(f.read(), "VICTIM", "the plaintext was written through the symlink")
        self.assertTrue(os.path.islink(out))

    def test_armored_input_with_symlinked_explicit_output_is_refused(self):
        """An armored payload cannot be classified before the claim; the gitlab#359
        gate refuses the pre-existing entry (and the core writer, tested directly
        below, would refuse the link even without a claim)."""
        asc = self._armored_copy(name="link.asc")
        victim = os.path.join(self.case_dir, "victim3")
        with open(victim, "w") as f:
            f.write("VICTIM")
        link = os.path.join(self.case_dir, "planted.out")
        os.symlink(victim, link)
        code, out_text, err = self._decrypt(asc, "-o", link)
        self.assertNotEqual(code, 0)
        with open(victim) as f:
            self.assertEqual(f.read(), "VICTIM")
        self.assertNotIn(PLAINTEXT, out_text)

    def test_explicit_output_is_written_normally(self):
        enc = self._copy_enc(name="explicit2.enc")
        out = os.path.join(self.case_dir, "explicit2.out")
        code, out_text, err = self._decrypt(enc, "-o", out)
        self.assertEqual(code, 0, err)
        with open(out) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_claimed_reservation_helper(self):
        from types import SimpleNamespace

        args = SimpleNamespace(_reserved_outputs=[os.path.join(self.case_dir, "x.out")])
        self.assertEqual(
            crypt_cli._claimed_reservation_for(args, os.path.join(self.case_dir, "x.out")),
            args._reserved_outputs[0],
        )
        cwd = os.getcwd()
        os.chdir(self.case_dir)
        try:
            self.assertEqual(
                crypt_cli._claimed_reservation_for(args, "x.out"), args._reserved_outputs[0]
            )
        finally:
            os.chdir(cwd)
        self.assertIsNone(crypt_cli._claimed_reservation_for(args, "other.out"))
        self.assertIsNone(crypt_cli._claimed_reservation_for(SimpleNamespace(), "x.out"))
        self.assertIsNone(crypt_cli._claimed_reservation_for(args, None))

    def test_regular_reservation_is_written_normally(self):
        enc = self._copy_enc(name="plain.enc")
        code, out, err = self._decrypt(enc)
        self.assertEqual(code, 0, err)
        with open(os.path.join(self.case_dir, "plain")) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_check_helper_contract(self):
        check = crypt_cli._check_reserved_output
        good = os.path.join(self.case_dir, "good")
        self.assertIsNone(crypt_cli._reserve_output_path(good))
        self.assertIsNone(check(good))
        link = os.path.join(self.case_dir, "link")
        os.symlink(good, link)
        self.assertIsNotNone(check(link))
        with open(good, "w") as f:
            f.write("filled")
        self.assertIsNotNone(check(good), "a reservation that is no longer empty is refused")
        self.assertIsNotNone(check(os.path.join(self.case_dir, "missing")))
        d = os.path.join(self.case_dir, "dir")
        os.mkdir(d)
        self.assertIsNotNone(check(d))


if __name__ == "__main__":
    unittest.main()
