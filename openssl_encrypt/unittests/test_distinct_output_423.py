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

from openssl_encrypt.modules import crypt_cli, crypt_core, crypt_utils, streaming
from openssl_encrypt.modules.crypt_errors import ValidationError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PASSWORD = "Correct-Horse-Battery-Staple-9!x"
POSIX = hasattr(os, "geteuid") and hasattr(os, "symlink")
#: the 1.4 line replaces an existing output on decrypt, as release 1.4.9 did
REPLACES_ON_DECRYPT = hasattr(crypt_cli, "_replaceable_decrypt_output")


def _quiet():
    return mock.patch.object(crypt_utils, "eprint")


@unittest.skipUnless(POSIX, "POSIX file semantics")
class TestDistinctOutputWriter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(crypt_utils.forget_all_output_claims)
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

    # -- review round 2 -------------------------------------------------

    def _fifo_with_reader(self, path):
        os.mkfifo(path)
        reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        return reader

    def _nothing_arrived(self, reader):
        try:
            self.assertEqual(os.read(reader, 64), b"")
        except BlockingIOError:
            pass  # no writer ever opened it

    def test_a_link_to_a_device_is_written_through(self):
        os.symlink("/dev/null", self.target)
        self._write(data=b"gone")
        self.assertTrue(os.path.islink(self.target))

    def test_a_link_to_an_own_fifo_is_written_through(self):
        fifo = os.path.join(self.tmp, "fifo")
        reader = self._fifo_with_reader(fifo)
        os.symlink(fifo, self.target)
        self._write(data=b"piped")
        self.assertEqual(os.read(reader, 16), b"piped")

    def test_a_link_to_a_fifo_of_another_user_is_refused(self):
        fifo = os.path.join(self.tmp, "fifo")
        reader = self._fifo_with_reader(fifo)
        os.symlink(fifo, self.target)
        with _quiet(), mock.patch.object(
            crypt_utils.os, "geteuid", return_value=os.geteuid() + 1
        ), self.assertRaises(ValidationError):
            self._write(data=b"plaintext")
        self._nothing_arrived(reader)

    def test_a_fifo_of_another_user_is_refused(self):
        reader = self._fifo_with_reader(self.target)
        with _quiet(), mock.patch.object(
            crypt_utils.os, "geteuid", return_value=os.geteuid() + 1
        ), self.assertRaises(ValidationError) as caught:
            self._write(data=b"plaintext")
        self.assertIn("another user", str(caught.exception))
        self._nothing_arrived(reader)

    def test_a_fifo_without_a_reader_of_another_user_does_not_block(self):
        os.mkfifo(self.target)
        with _quiet(), mock.patch.object(
            crypt_utils.os, "geteuid", return_value=os.geteuid() + 1
        ), self.assertRaises(ValidationError):
            self._write(data=b"plaintext")

    def test_a_fifo_in_place_of_the_reservation_gets_nothing(self):
        fd = os.open(self.target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        crypt_utils.remember_reserved_output(self.target, os.fstat(fd))
        os.close(fd)
        os.unlink(self.target)
        reader = self._fifo_with_reader(self.target)  # the user's own, even
        with _quiet(), self.assertRaises(ValidationError) as caught:
            self._write(data=b"plaintext")
        self.assertIn("not a regular file", str(caught.exception))
        self._nothing_arrived(reader)

    def test_a_fifo_created_at_an_unreserved_output_gets_nothing(self):
        crypt_utils.remember_unreserved_output(self.target)  # nothing there yet
        self.assertEqual(crypt_utils.output_claim(self.target)[0], crypt_utils.OUTPUT_ABSENT)
        reader = self._fifo_with_reader(self.target)
        with _quiet(), self.assertRaises(ValidationError):
            self._write(data=b"plaintext")
        self._nothing_arrived(reader)

    def test_a_file_with_content_appearing_at_an_unreserved_output_is_kept(self):
        crypt_utils.remember_unreserved_output(self.target)
        with open(self.target, "wb") as handle:
            handle.write(b"another file of the user")
        with _quiet(), self.assertRaises(ValidationError):
            self._write(data=b"plaintext")
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"another file of the user")

    def test_an_unreserved_output_is_created_and_can_be_rewritten(self):
        crypt_utils.remember_unreserved_output(self.target)
        self._write(data=b"first")
        self._write(data=b"second")  # the keystore key-id rewrite
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"second")

    def test_a_stream_named_at_the_claim_is_written(self):
        reader = self._fifo_with_reader(self.target)
        crypt_utils.remember_unreserved_output(self.target)
        self.assertEqual(crypt_utils.output_claim(self.target)[0], crypt_utils.OUTPUT_STREAM)
        self._write(data=b"piped")
        self.assertEqual(os.read(reader, 16), b"piped")

    def test_another_stream_than_the_one_claimed_is_refused(self):
        self._fifo_with_reader(self.target)
        crypt_utils.remember_unreserved_output(self.target)
        os.rename(self.target, self.target + ".moved")
        reader = self._fifo_with_reader(self.target)
        with _quiet(), self.assertRaises(ValidationError):
            self._write(data=b"plaintext")
        self._nothing_arrived(reader)

    def test_a_fifo_at_a_name_that_takes_a_regular_file_only(self):
        crypt_utils.remember_output_claim(self.target, crypt_utils.OUTPUT_FILE)
        reader = self._fifo_with_reader(self.target)
        with _quiet(), self.assertRaises(ValidationError):
            self._write(data=b"ciphertext")
        self._nothing_arrived(reader)

    def test_a_renumbered_reservation_is_taken_while_it_is_empty(self):
        """Some file systems (FUSE) renumber a file once it is closed."""
        fd = os.open(self.target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        entry = os.fstat(fd)
        os.close(fd)
        renumbered = mock.Mock(st_dev=entry.st_dev, st_ino=entry.st_ino + 1)
        crypt_utils.remember_reserved_output(self.target, renumbered)
        self._write(data=b"plaintext")
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"plaintext")

    def test_a_renumbered_reservation_with_content_is_refused(self):
        with open(self.target, "wb") as handle:
            handle.write(b"content")
        entry = os.stat(self.target)
        crypt_utils.remember_reserved_output(
            self.target, mock.Mock(st_dev=entry.st_dev, st_ino=entry.st_ino + 1)
        )
        with _quiet(), self.assertRaises(ValidationError):
            self._write(data=b"plaintext")

    def test_an_output_that_is_not_secret_follows_the_umask(self):
        old = os.umask(0o022)
        try:
            with crypt_utils.open_distinct_output(self.target, owner_only=False) as handle:
                handle.write(b"signature")
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o644)

    def test_without_o_nofollow_a_link_is_refused_by_the_check_before(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as handle:
            handle.write(b"victim data")
        os.symlink(victim, self.target)
        real = os.O_NOFOLLOW
        try:
            del os.O_NOFOLLOW
            with _quiet(), self.assertRaises(ValidationError):
                self._write()
        finally:
            os.O_NOFOLLOW = real
        with open(victim, "rb") as handle:
            self.assertEqual(handle.read(), b"victim data")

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

    def test_no_plain_open_of_a_user_named_output_is_left(self):
        from openssl_encrypt.modules import file_signature, keystore_wrapper

        for module in (keystore_wrapper, file_signature):
            source = inspect.getsource(module)
            self.assertNotIn('open(output_file, "wb")', source, module.__name__)
            self.assertIn("open_distinct_output(output_file", source, module.__name__)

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

    def test_pinned_an_explicit_output_that_is_a_link_to_a_file_stays_refused(self):
        """Pins behaviour that predates gitlab#423 (the gitlab#359 claim refuses
        the existing link before the writer is reached); it guards the 1.4
        line's replace-on-decrypt rule against taking a link for a file."""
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

    def _decrypt(self, enc, out, *extra):
        return self._run("decrypt", "-i", enc, "-o", out, "--password-file", self.pw, *extra)

    def _encrypted(self):
        enc = os.path.join(self.tmp, "c.enc")
        done = self._run(
            "encrypt", "-i", self.src, "-o", enc, *self.KDF, "--password-file", self.pw, "-q"
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        return enc

    def test_decrypt_through_a_link_to_a_device(self):
        out = os.path.join(self.tmp, "sink")
        os.symlink("/dev/null", out)
        done = self._decrypt(self._encrypted(), out, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertTrue(os.path.islink(out))

    def test_decrypt_through_a_link_to_an_own_fifo(self):
        fifo = os.path.join(self.tmp, "fifo")
        os.mkfifo(fifo)
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        out = os.path.join(self.tmp, "pipe-link")
        os.symlink(fifo, out)
        done = self._decrypt(self._encrypted(), out, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertEqual(os.read(reader, 64), b"gitlab#423\n")

    def test_decrypt_onto_an_existing_own_file(self):
        enc = self._encrypted()
        out = os.path.join(self.tmp, "existing")
        with open(out, "w", encoding="utf-8") as handle:
            handle.write("old content")
        os.chmod(out, 0o644)
        done = self._decrypt(enc, out)
        if not REPLACES_ON_DECRYPT:
            self.assertEqual(done.returncode, 1)  # gitlab#359, unchanged on 1.5
            with open(out, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "old content")
            return
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertIn("replacing existing output file", done.stderr)
        with open(out, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#423\n")
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        # quiet as release 1.4.9 was
        with open(out, "w", encoding="utf-8") as handle:
            handle.write("old content")
        done = self._decrypt(enc, out, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertNotIn("replacing existing", done.stderr)

    def test_decrypt_onto_a_hard_linked_file_stays_refused(self):
        enc = self._encrypted()
        out = os.path.join(self.tmp, "second-name")
        os.link(self.victim, out)
        done = self._decrypt(enc, out, "-q")
        self.assertEqual(done.returncode, 1)
        self._victim_untouched()

    def test_encrypt_onto_an_existing_file_stays_refused(self):
        out = os.path.join(self.tmp, "existing.enc")
        with open(out, "w", encoding="utf-8") as handle:
            handle.write("old content")
        done = self._run(
            "encrypt", "-i", self.src, "-o", out, *self.KDF, "--password-file", self.pw, "-q"
        )
        self.assertEqual(done.returncode, 1)
        with open(out, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "old content")

    def test_a_fifo_at_the_derived_name_is_refused_and_the_input_kept(self):
        derived = self.src + ".encrypted"
        os.mkfifo(derived)
        reader = os.open(derived, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        done = self._run(
            "encrypt", "-i", self.src, *self.KDF, "--password-file", self.pw, "--shred", "-q"
        )
        self.assertEqual(done.returncode, 1, done.stderr[-600:])
        self.assertIn("not a regular file", done.stderr)
        with open(self.src, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#423\n")  # not shredded
        try:
            self.assertEqual(os.read(reader, 64), b"")
        except BlockingIOError:
            pass


@unittest.skipUnless(POSIX, "POSIX file semantics")
class TestClaimsOfTheCommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(crypt_utils.forget_all_output_claims)
        self.path = os.path.join(self.tmp, "out")

    def test_a_reservation_that_is_discarded_is_forgotten(self):
        self.assertIsNone(crypt_cli._reserve_output_path(self.path))
        self.assertEqual(crypt_utils.output_claim(self.path)[0], crypt_utils.OUTPUT_RESERVED)
        crypt_cli._discard_reserved_output(self.path)
        self.assertFalse(os.path.lexists(self.path))
        self.assertIsNone(crypt_utils.output_claim(self.path))

    def test_what_replaced_the_reservation_is_not_unlinked(self):
        victim = os.path.join(self.tmp, "victim")
        open(victim, "wb").close()  # empty, like the reservation
        for put in ("link", "content", "hard link"):
            with self.subTest(put=put):
                self.assertIsNone(crypt_cli._reserve_output_path(self.path))
                os.unlink(self.path)
                if put == "link":
                    os.symlink(victim, self.path)
                elif put == "content":
                    with open(self.path, "wb") as handle:
                        handle.write(b"somebody's data")
                else:
                    os.link(victim, self.path)
                crypt_cli._discard_reserved_output(self.path)
                self.assertTrue(os.path.lexists(self.path))
                self.assertTrue(os.path.exists(victim))
                self.assertIsNone(crypt_utils.output_claim(self.path))
                os.unlink(self.path)

    def test_a_file_of_another_user_is_not_unlinked(self):
        self.assertIsNone(crypt_cli._reserve_output_path(self.path))
        crypt_utils.forget_reserved_output(self.path)  # no identity to compare
        with mock.patch.object(crypt_cli.os, "geteuid", return_value=os.geteuid() + 1):
            crypt_cli._discard_reserved_output(self.path)
        self.assertTrue(os.path.exists(self.path))

    def test_a_second_run_in_the_same_process_is_not_judged_by_the_first(self):
        import contextlib
        import io
        import sys

        src = os.path.join(self.tmp, "plain")
        with open(src, "w", encoding="utf-8") as handle:
            handle.write("gitlab#423\n")
        argv = [
            "openssl-encrypt",
            "encrypt",
            "-i",
            src,
            "-o",
            self.path,
            "--algorithm",
            "aes-gcm",
            "--enable-argon2",
            "--argon2-rounds",
            "1",
            "--quiet",
        ]
        for _run in range(2):
            if os.path.exists(self.path):
                os.unlink(self.path)
            code = 0
            with mock.patch.object(sys, "argv", argv), mock.patch.dict(
                os.environ, {"CRYPT_PASSWORD": PASSWORD}
            ), contextlib.redirect_stderr(io.StringIO()) as err:
                try:
                    code = crypt_cli.main() or 0
                except SystemExit as leaving:
                    code = leaving.code or 0
            self.assertEqual(code, 0, err.getvalue()[-600:])
            # committed: nothing of the run is a claim any more
            self.assertEqual(crypt_utils._output_claims, {})
        # the path now holds another file than the one that was reserved; the
        # writer must not refuse it by a stale identity
        os.unlink(self.path)
        with open(self.path, "wb") as handle:
            handle.write(b"a later file")
        with crypt_utils.open_distinct_output(self.path) as handle:
            handle.write(b"rewritten")

    def test_the_input_is_not_shredded_when_the_derived_output_is_no_file(self):
        import argparse

        helper = getattr(crypt_cli, "_shred_input_after_success")
        owner = crypt_cli if helper.__module__ == crypt_cli.__name__ else crypt_utils
        src = os.path.join(self.tmp, "plain")
        with open(src, "w", encoding="utf-8") as handle:
            handle.write("the only copy")
        os.mkfifo(src + ".encrypted")
        args = argparse.Namespace(
            action="encrypt", shred=True, shred_passes=1, input=src, output=None, quiet=True
        )
        with mock.patch.object(owner, "secure_shred_file") as shredder, mock.patch.object(
            owner, "eprint"
        ) as said:
            helper(args, src + ".encrypted")
        shredder.assert_not_called()
        self.assertIn("--shred skipped", " ".join(str(c.args) for c in said.call_args_list))

    def test_the_mode_is_set_by_path_where_the_descriptor_cannot(self):
        """Windows has no fchmod: the owner-only setter runs after the write."""
        source = inspect.getsource(inspect.unwrap(crypt_core.decrypt_file))
        self.assertIn("_distinct_plaintext_output = _DESCRIPTOR_MODE_SUPPORTED", source)
        source = inspect.getsource(inspect.unwrap(crypt_core.encrypt_file))
        self.assertIn("_same_file_output = not _DESCRIPTOR_MODE_SUPPORTED", source)
        with mock.patch.object(crypt_utils, "DESCRIPTOR_MODE_SUPPORTED", False), mock.patch.object(
            crypt_utils.os, "fchmod"
        ) as fchmod:
            with open(self.path, "wb") as handle:
                handle.write(b"old")
            with crypt_utils.open_distinct_output(self.path) as handle:
                handle.write(b"new")
        fchmod.assert_not_called()


if __name__ == "__main__":
    unittest.main()
