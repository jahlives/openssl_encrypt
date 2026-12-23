#!/usr/bin/env python3
"""
Regression tests for the ``secure_shred_file`` residuals of gitlab#368 (item 3:
raw path echoes) and gitlab#369 (item 3: files without owner-read permission).

* Every path and OS error text the shred helper prints goes through
  ``sanitize_for_display`` -- a filename carrying terminal escapes could
  otherwise drive the user's terminal from ``--shred`` output.
* A file with mode 0200 (owner-write only) is inspected and overwritten through
  a write-only O_NOFOLLOW descriptor and is actually shredded; a file with no
  owner permission at all (0000) is refused fail-closed with the file left in
  place, because fixing its mode by path would reopen the gitlab#358 link race.
"""

import io
import os
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from openssl_encrypt.modules.crypt_utils import secure_shred_file

ESC = "\x1b"


@unittest.skipIf(os.name != "posix", "POSIX permission semantics")
class TestShredWithoutOwnerRead(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        if os.geteuid() == 0:
            self.skipTest("root bypasses file permission bits")

    def _file(self, mode, content=b"secret" * 100):
        path = self.tmp / "victim.bin"
        path.write_bytes(content)
        os.chmod(path, mode)
        self.addCleanup(lambda: os.path.exists(path) and os.chmod(path, 0o600))
        return path

    def test_write_only_file_is_shredded(self):
        path = self._file(0o200)
        err = io.StringIO()
        with redirect_stderr(err):
            ok = secure_shred_file(str(path), passes=1, quiet=False)
        self.assertTrue(ok, err.getvalue())
        self.assertFalse(path.exists())
        self.assertIn("Securely shredding file", err.getvalue())

    def test_write_only_file_is_shredded_quietly(self):
        path = self._file(0o200)
        err = io.StringIO()
        with redirect_stderr(err):
            ok = secure_shred_file(str(path), passes=1, quiet=True)
        self.assertTrue(ok)
        self.assertFalse(path.exists())
        self.assertEqual(err.getvalue(), "")

    def test_no_permission_file_is_refused_and_kept(self):
        path = self._file(0o000)
        err = io.StringIO()
        with redirect_stderr(err):
            ok = secure_shred_file(str(path), passes=1, quiet=False)
        self.assertFalse(ok)
        self.assertTrue(path.exists())
        os.chmod(path, 0o600)
        self.assertEqual(path.read_bytes(), b"secret" * 100, "content must be untouched")
        self.assertIn("no read or write permission", err.getvalue())

    def test_write_only_fifo_is_still_refused(self):
        """The write-only retry must not turn a FIFO into something we 'shred'."""
        fifo = self.tmp / "pipe"
        os.mkfifo(fifo, 0o600)
        # a reader so the O_WRONLY|O_NONBLOCK open does not fail with ENXIO;
        # opened before the mode drops to write-only (the retry path)
        rfd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, rfd)
        os.chmod(fifo, 0o200)
        err = io.StringIO()
        with redirect_stderr(err):
            ok = secure_shred_file(str(fifo), passes=1, quiet=False)
        self.assertFalse(ok)
        self.assertTrue(fifo.exists())


class TestShredMessagesAreSanitised(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _shred(self, target, **kw):
        err = io.StringIO()
        with redirect_stderr(err):
            ok = secure_shred_file(str(target), passes=1, quiet=False, **kw)
        return ok, err.getvalue()

    def test_file_path_echo_is_escaped(self):
        path = self.tmp / f"x{ESC}[31mred.bin"
        path.write_bytes(b"a" * 64)
        ok, out = self._shred(path)
        self.assertTrue(ok)
        self.assertIn("Securely shredding file", out)
        self.assertNotIn(ESC, out)

    def test_missing_file_echo_is_escaped(self):
        ok, out = self._shred(self.tmp / f"gone{ESC}]0;title\x07.bin")
        self.assertFalse(ok)
        self.assertIn("File not found", out)
        self.assertNotIn(ESC, out)
        self.assertNotIn("\x07", out)

    def test_directory_echoes_are_escaped(self):
        root = self.tmp / f"dir{ESC}[2J"
        (root / "sub").mkdir(parents=True)
        (root / "sub" / "f").write_bytes(b"b" * 16)
        ok, out = self._shred(root)
        self.assertTrue(ok)
        self.assertIn("Recursively shredding directory", out)
        self.assertIn("Removed directory", out)
        self.assertNotIn(ESC, out)

    def test_special_device_echo_is_escaped(self):
        ok, out = self._shred(f"/dev/fd/{ESC}[0m0")
        self.assertFalse(ok)
        self.assertIn("Skipping shred", out)
        self.assertNotIn(ESC, out)

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "needs an undeletable file")
    def test_os_error_text_is_escaped(self):
        """``str(OSError)`` repeats the path; the message must not re-leak it raw."""
        root = self.tmp / f"ro{ESC}[5m"
        root.mkdir()
        victim = root / "f.bin"
        victim.write_bytes(b"c" * 32)
        os.chmod(root, 0o500)  # overwrite works, unlink does not
        self.addCleanup(os.chmod, root, 0o700)
        ok, out = self._shred(victim)
        self.assertFalse(ok)
        self.assertIn("Could not remove file", out)
        self.assertNotIn(ESC, out)


class TestShredPassesArgument(unittest.TestCase):
    def test_bool_and_non_int_passes_are_clamped_with_a_warning(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for bad in (True, None, "3"):
            path = tmp / "f.bin"
            path.write_bytes(b"z" * 32)
            err = io.StringIO()
            with redirect_stderr(err):
                ok = secure_shred_file(str(path), passes=bad, quiet=True)
            self.assertTrue(ok, bad)
            self.assertIn("positive integer", err.getvalue())
            self.assertFalse(path.exists())


class TestShredCallersCheckTheResult(unittest.TestCase):
    def test_interop_decrypt_checks_the_shred_result(self):
        """gitlab#368 item 2 / gitlab#369 item 4 (1.5.x: the interop CLI)."""
        try:
            from openssl_encrypt.modules import interop
        except ImportError:  # 1.4.x has no interop package
            self.skipTest("no interop package on this line")
        src = Path(interop.__file__).read_text(encoding="utf-8")
        # the gitlab#349 decision is shared with the native paths (review)
        self.assertIn("_shred_input_after_success(args, output)", src)
        self.assertIn("--shred is ignored when decrypting to the screen", src)

    def test_no_raw_path_echo_remains_in_the_shred_helper(self):
        import inspect

        src = inspect.getsource(secure_shred_file)
        for raw in ("{file_path}", "{dir_path}", "{full_path}", ": {e}"):
            self.assertNotIn(raw, src, f"raw echo {raw!r} left in secure_shred_file")


if __name__ == "__main__":
    unittest.main()
