#!/usr/bin/env python3
"""gitlab#423: an output that is not the input is never written through a link.

``encrypt_file`` / ``decrypt_file`` wrote a distinct destination with a plain
``open(path, "wb")`` and then changed its mode by path; the derived output
name (``<input>.encrypted``) was not looked at before the write. A link
planted at that name sent the ciphertext over another file of the user and
made that file owner-only; a swapped ``-o`` reservation took the plaintext.
"""

import inspect
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_core, crypt_utils, streaming
from openssl_encrypt.modules.crypt_errors import ValidationError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PASSWORD = "Correct-Horse-Battery-Staple-9!x"
POSIX = hasattr(os, "geteuid") and hasattr(os, "symlink")


def _quiet():
    return mock.patch.object(crypt_utils, "eprint")


@unittest.skipUnless(POSIX, "POSIX file semantics")
class TestDistinctOutputWriter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(crypt_utils._reserved_output_identities.clear)
        self.target = os.path.join(self.tmp, "out")

    def _write(self, path=None, data=b"result"):
        with crypt_utils.open_distinct_output(path or self.target) as handle:
            handle.write(data)

    def test_a_new_file_is_owner_only(self):
        old = os.umask(0)
        try:
            self._write()
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o600)
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"result")

    def test_an_own_existing_file_is_replaced_and_made_owner_only(self):
        with open(self.target, "wb") as handle:
            handle.write(b"x" * 100)
        os.chmod(self.target, 0o644)
        self._write()
        self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o600)
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"result")

    def test_a_link_is_refused_and_its_target_untouched(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as handle:
            handle.write(b"victim data")
        os.chmod(victim, 0o644)
        os.symlink(victim, self.target)
        with _quiet(), self.assertRaises(ValidationError):
            self._write()
        with open(victim, "rb") as handle:
            self.assertEqual(handle.read(), b"victim data")
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o644)
        self.assertTrue(os.path.islink(self.target))

    def test_a_dangling_link_is_refused(self):
        os.symlink(os.path.join(self.tmp, "nowhere"), self.target)
        with _quiet(), self.assertRaises(ValidationError):
            self._write()
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "nowhere")))

    def test_a_file_with_a_second_name_is_refused(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as handle:
            handle.write(b"victim data")
        os.link(victim, self.target)
        with _quiet(), self.assertRaises(ValidationError) as caught:
            self._write()
        self.assertIn("more than one name", str(caught.exception))
        with open(victim, "rb") as handle:
            self.assertEqual(handle.read(), b"victim data")

    def test_a_file_of_another_user_is_refused_untouched(self):
        with open(self.target, "wb") as handle:
            handle.write(b"theirs")
        with _quiet(), mock.patch.object(
            crypt_utils.os, "geteuid", return_value=os.geteuid() + 1
        ), self.assertRaises(ValidationError) as caught:
            self._write()
        self.assertIn("another user", str(caught.exception))
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"theirs")

    def test_a_swapped_reservation_is_refused(self):
        # the reservation ...
        fd = os.open(self.target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        crypt_utils.remember_reserved_output(self.target, os.fstat(fd))
        os.close(fd)
        # ... is moved away and another own file put in its place
        os.rename(self.target, self.target + ".moved")
        with open(self.target, "wb") as handle:
            handle.write(b"another file of the user")
        with _quiet(), self.assertRaises(ValidationError) as caught:
            self._write(data=b"plaintext")
        self.assertIn("reserved", str(caught.exception))
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"another file of the user")

    def test_an_intact_reservation_is_written(self):
        fd = os.open(self.target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        crypt_utils.remember_reserved_output(self.target, os.fstat(fd))
        os.close(fd)
        self._write(data=b"plaintext")
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"plaintext")

    def test_a_forgotten_reservation_no_longer_binds_the_path(self):
        fd = os.open(self.target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        crypt_utils.remember_reserved_output(self.target, os.fstat(fd))
        os.close(fd)
        crypt_utils.forget_reserved_output(self.target)
        os.unlink(self.target)
        with open(self.target, "wb") as handle:
            handle.write(b"old")
        self._write()
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"result")

    def test_a_fifo_the_user_named_is_written_as_a_stream(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no FIFOs here")
        os.mkfifo(self.target)
        reader = os.open(self.target, os.O_RDONLY | os.O_NONBLOCK)
        try:
            self._write(data=b"piped")
            self.assertEqual(os.read(reader, 16), b"piped")
        finally:
            os.close(reader)
        self.assertTrue(stat.S_ISFIFO(os.stat(self.target).st_mode))

    def test_the_stream_names_are_opened_by_name(self):
        with crypt_utils.open_distinct_output("/dev/null") as handle:
            handle.write(b"x")


class TestTheWriteSitesUseTheWriter(unittest.TestCase):
    def test_encrypt_and_decrypt_do_not_open_a_distinct_output_by_plain_open(self):
        for function in (crypt_core.encrypt_file, crypt_core.decrypt_file):
            source = inspect.getsource(inspect.unwrap(function))
            self.assertIn("_open_distinct_output(output_file)", source, function.__name__)
            for line in source.splitlines():
                if 'safe_open_file(output_file, "wb"' in line:
                    # only the stdout / stderr stream branch may remain
                    self.assertIn("secure_mode=secure_mode", line)
            self.assertLessEqual(source.count('safe_open_file(output_file, "wb"'), 1)

    def test_the_streaming_writer_uses_it(self):
        source = inspect.getsource(streaming)
        self.assertNotIn('open(output_file, "wb")', source)
        self.assertIn("open_distinct_output(output_file)", source)

    def test_the_core_name_is_the_shared_writer(self):
        self.assertIs(crypt_core._open_distinct_output_impl, crypt_utils.open_distinct_output)
        self.assertEqual(crypt_core._PASSTHROUGH_OUTPUT_NAMES, crypt_utils.PASSTHROUGH_OUTPUT_NAMES)


@unittest.skipUnless(POSIX, "POSIX file semantics")
class TestCommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "report.txt")
        with open(self.src, "w", encoding="utf-8") as handle:
            handle.write("gitlab#423\n")
        self.pw = os.path.join(self.tmp, "pw")
        with open(self.pw, "w", encoding="utf-8") as handle:
            handle.write(PASSWORD)
        self.victim = os.path.join(self.tmp, "victim")
        with open(self.victim, "w", encoding="utf-8") as handle:
            handle.write("victim data")
        os.chmod(self.victim, 0o644)

    def _run(self, *argv):
        env = dict(os.environ)
        env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
        env.pop("CRYPT_PASSWORD", None)
        return subprocess.run(
            [sys.executable, "-m", "openssl_encrypt", *argv],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )

    KDF = ("--algorithm", "aes-gcm", "--enable-argon2", "--argon2-rounds", "1")

    def _victim_untouched(self):
        with open(self.victim, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "victim data")
        self.assertEqual(stat.S_IMODE(os.stat(self.victim).st_mode), 0o644)

    def test_a_link_at_the_derived_name_is_refused_before_the_password(self):
        os.symlink(self.victim, self.src + ".encrypted")
        # no password source at all: the refusal must come before it is asked for
        done = self._run("encrypt", "-i", self.src, *self.KDF, "--quiet")
        self.assertEqual(done.returncode, 1, done.stderr[-600:])
        self.assertIn("symbolic link", done.stderr)
        self._victim_untouched()

    def test_an_existing_regular_file_at_the_derived_name_is_replaced_as_before(self):
        derived = self.src + ".encrypted"
        with open(derived, "w", encoding="utf-8") as handle:
            handle.write("old result")
        os.chmod(derived, 0o644)
        done = self._run("encrypt", "-i", self.src, *self.KDF, "--password-file", self.pw, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertEqual(stat.S_IMODE(os.stat(derived).st_mode), 0o600)
        back = os.path.join(self.tmp, "back")
        done = self._run("decrypt", "-i", derived, "-o", back, "--password-file", self.pw, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(back, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#423\n")
        self.assertEqual(stat.S_IMODE(os.stat(back).st_mode), 0o600)

    def test_decrypt_to_a_new_output_through_a_linked_name_is_refused(self):
        enc = os.path.join(self.tmp, "c.enc")
        done = self._run(
            "encrypt", "-i", self.src, "-o", enc, *self.KDF, "--password-file", self.pw, "-q"
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        out = os.path.join(self.tmp, "plain.out")
        os.symlink(self.victim, out)
        done = self._run("decrypt", "-i", enc, "-o", out, "--password-file", self.pw, "-q")
        self.assertNotEqual(done.returncode, 0)
        self._victim_untouched()


if __name__ == "__main__":
    unittest.main()
