#!/usr/bin/env python3
"""
Regression tests for the ``decrypt --from <fmt>`` output/shred block (gitlab#368
review of the interop command; 1.5.x only -- 1.4.x has no interop package).

* ``-i F -o F --shred`` used to write the plaintext over F and then shred F:
  both copies gone. The command now takes the gitlab#349 decision
  (``_shred_input_after_success``): never shred the input when the output
  replaced it, report a refused shred.
* ``--shred`` while decrypting to the screen is ignored with a Note (the
  input is the only copy).
* The plaintext file is created 0600 through O_NOFOLLOW instead of at the
  umask through a followed link.
"""

import io
import os
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from types import SimpleNamespace
from unittest import mock

try:
    from openssl_encrypt.modules import interop
    from openssl_encrypt.modules.interop import age as _age
except ImportError:  # pragma: no cover - 1.4.x
    interop = None


@unittest.skipIf(interop is None, "no interop package on this line")
class TestForeignDecryptShred(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.inp = os.path.join(self.tmp, "msg.age")
        with open(self.inp, "wb") as fh:
            fh.write(b"ciphertext" * 50)
        self.old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self.old_umask)

    def _args(self, **kw):
        base = dict(
            from_format="age",
            input=self.inp,
            output=None,
            age_identity=None,
            password="pw",
            shred=False,
            shred_passes=1,
            quiet=False,
            overwrite=False,
        )
        base.update(kw)
        return SimpleNamespace(**base)

    def _run(self, args):
        err = io.StringIO()
        out = io.BytesIO()
        fake_stdout = mock.MagicMock()
        fake_stdout.buffer = out
        with mock.patch.object(_age, "decrypt", return_value=b"plaintext-bytes"), redirect_stderr(
            err
        ), mock.patch.object(sys, "stdout", fake_stdout):
            rc = interop.decrypt_foreign_cli(args)
        return rc, err.getvalue(), out.getvalue()

    def test_output_equal_to_input_with_shred_keeps_the_plaintext(self):
        rc, err, _ = self._run(self._args(output=self.inp, shred=True))
        self.assertEqual(rc, 0)
        with open(self.inp, "rb") as fh:
            self.assertEqual(fh.read(), b"plaintext-bytes")
        self.assertIn("--shred skipped", err)

    def test_shred_to_screen_is_ignored_with_a_note(self):
        rc, err, out = self._run(self._args(shred=True))
        self.assertEqual(rc, 0)
        self.assertEqual(out, b"plaintext-bytes")
        self.assertTrue(os.path.exists(self.inp))
        self.assertIn("--shred is ignored when decrypting to the screen", err)

    def test_separate_output_shreds_the_input(self):
        outp = os.path.join(self.tmp, "plain.txt")
        rc, err, _ = self._run(self._args(output=outp, shred=True))
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(self.inp))
        with open(outp, "rb") as fh:
            self.assertEqual(fh.read(), b"plaintext-bytes")

    def test_output_file_is_owner_only(self):
        outp = os.path.join(self.tmp, "plain.txt")
        rc, _, _ = self._run(self._args(output=outp))
        self.assertEqual(rc, 0)
        self.assertEqual(stat.S_IMODE(os.stat(outp).st_mode) & 0o077, 0)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "needs O_NOFOLLOW")
    def test_symlinked_output_is_not_followed(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as fh:
            fh.write(b"keep")
        link = os.path.join(self.tmp, "plain.txt")
        os.symlink(victim, link)
        rc, err, _ = self._run(self._args(output=link))
        self.assertEqual(rc, 1)
        self.assertIn("cannot write the output file", err)
        with open(victim, "rb") as fh:
            self.assertEqual(fh.read(), b"keep")

    def test_refused_shred_is_reported(self):
        outp = os.path.join(self.tmp, "plain.txt")
        link = os.path.join(self.tmp, "link.age")
        os.symlink(self.inp, link)
        rc, err, _ = self._run(self._args(input=link, output=outp, shred=True))
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(self.inp))
        self.assertIn("Refusing to shred a symbolic link", err)
        self.assertIn("did not complete", err)

    def test_overwrite_is_refused_with_from(self):
        rc, err, out = self._run(self._args(overwrite=True))
        self.assertEqual(rc, 1)
        self.assertEqual(out, b"")
        self.assertIn("--overwrite is not supported with --from", err)


if __name__ == "__main__":
    unittest.main()
