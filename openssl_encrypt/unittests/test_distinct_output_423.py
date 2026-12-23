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

    # -- review round 3 -------------------------------------------------

    def _opens_of(self, name):
        """Run the writer on ``name`` and return the flags of every os.open of it."""
        seen = []
        real = os.open

        def spy(path, flags, *args, **kwargs):
            if os.fspath(path) == name:
                seen.append(flags)
            return real(path, flags, *args, **kwargs)

        return seen, mock.patch.object(crypt_utils.os, "open", spy)

    def test_a_link_where_a_file_is_expected_is_refused_without_opening_its_target(self):
        fifo = os.path.join(self.tmp, "fifo")  # nobody reads it: an open would block
        os.mkfifo(fifo)
        for kind in (
            crypt_utils.OUTPUT_FILE,
            crypt_utils.OUTPUT_ABSENT,
            crypt_utils.OUTPUT_RESERVED,
        ):
            with self.subTest(kind=kind):
                crypt_utils.remember_output_claim(self.target, kind)
                os.symlink(fifo, self.target)  # raced in after the claim
                seen, spying = self._opens_of(self.target)
                with _quiet(), spying, self.assertRaises(ValidationError) as caught:
                    self._write(data=b"plaintext")
                self.assertIn("symbolic link", str(caught.exception))
                self.assertTrue(seen)
                for flags in seen:  # never without O_NOFOLLOW
                    self.assertTrue(flags & os.O_NOFOLLOW)
                os.unlink(self.target)

    def test_a_link_to_a_device_where_a_file_is_expected_is_not_opened(self):
        crypt_utils.remember_output_claim(self.target, crypt_utils.OUTPUT_FILE)
        os.symlink("/dev/null", self.target)
        seen, spying = self._opens_of(self.target)
        with _quiet(), spying, self.assertRaises(ValidationError):
            self._write(data=b"plaintext")
        for flags in seen:
            self.assertTrue(flags & os.O_NOFOLLOW)

    def test_a_link_claimed_as_a_stream_is_still_followed(self):
        os.symlink("/dev/null", self.target)
        crypt_utils.remember_unreserved_output(self.target)
        self.assertEqual(crypt_utils.output_claim(self.target)[0], crypt_utils.OUTPUT_STREAM)
        self._write(data=b"gone")

    def test_emlink_is_a_link_too(self):
        """FreeBSD answers EMLINK, not ELOOP, for a link under O_NOFOLLOW."""
        import errno

        crypt_utils.remember_output_claim(self.target, crypt_utils.OUTPUT_FILE)
        os.symlink("/dev/null", self.target)
        real = os.open

        def bsd(path, flags, *args, **kwargs):
            try:
                return real(path, flags, *args, **kwargs)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise OSError(errno.EMLINK, "Too many links") from None
                raise

        with _quiet(), mock.patch.object(crypt_utils.os, "open", bsd), self.assertRaises(
            ValidationError
        ) as caught:
            self._write(data=b"plaintext")
        self.assertIn("symbolic link", str(caught.exception))

    def test_every_open_of_an_output_has_o_noctty(self):
        with open(self.target, "wb") as handle:
            handle.write(b"old")
        seen, spying = self._opens_of(self.target)
        with spying:
            self._write()
        self.assertTrue(seen)
        for flags in seen:
            self.assertTrue(flags & os.O_NOCTTY)

    def test_an_own_socket_is_refused_for_what_it_is(self):
        import socket

        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server.close)
        try:
            server.bind(self.target)
        except OSError:
            self.skipTest("no unix sockets here")
        with _quiet(), self.assertRaises(ValidationError) as caught:
            self._write(data=b"plaintext")
        self.assertIn("socket", str(caught.exception))
        self.assertNotIn("another user", str(caught.exception))

    def test_an_own_fifo_where_a_file_is_expected_is_not_called_foreign(self):
        crypt_utils.remember_output_claim(self.target, crypt_utils.OUTPUT_FILE)
        os.mkfifo(self.target)  # no reader: must return, not wait
        with _quiet(), self.assertRaises(ValidationError) as caught:
            self._write(data=b"plaintext")
        self.assertNotIn("another user", str(caught.exception))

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
        from openssl_encrypt.modules import armor, file_signature, keystore_wrapper

        self.assertNotIn('open(path, "wb")', inspect.getsource(armor))
        self.assertNotIn('open(out_path, "wb")', inspect.getsource(armor))
        self.assertEqual(inspect.getsource(armor).count("open_distinct_output("), 2)
        # ... nor the predictable "<output>.tmp" written with a plain open()
        self.assertNotIn(
            '.tmp"\n', inspect.getsource(keystore_wrapper).replace('suffix=".tmp"', "")
        )
        self.assertNotIn('open(tmp_output, "wb")', inspect.getsource(keystore_wrapper))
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
class TestClosingReviewNits(TestCommandLine):
    locals().update({name: None for name in dir(TestCommandLine) if name.startswith("test_")})

    def test_a_link_that_leads_nowhere_is_called_a_link(self):
        out = os.path.join(self.tmp, "dangling.enc")
        os.symlink(os.path.join(self.tmp, "nowhere"), out)
        done = self._run(
            "encrypt", "-i", self.src, "-o", out, *self.KDF, "--password-file", self.pw, "-q"
        )
        self.assertEqual(done.returncode, 1)
        self.assertIn("symbolic link", done.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "nowhere")))

    def test_output_names_are_shown_escaped(self):
        out = os.path.join(self.tmp, "odd\x1b[31mname.enc")
        done = self._run(
            "encrypt", "-i", self.src, "-o", out, *self.KDF, "--password-file", self.pw
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertNotIn("\x1b[31m", done.stderr)
        back = os.path.join(self.tmp, "back\x1b[31m.txt")
        done = self._run("decrypt", "-i", out, "-o", back, "--password-file", self.pw)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertNotIn("\x1b[31m", done.stderr)
        asc = os.path.join(self.tmp, "odd\x1b[31m.asc")
        done = self._run("armor", "-i", out, "-o", asc)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertNotIn("\x1b[31m", done.stderr)

    def test_no_path_is_printed_as_it_was_given(self):
        """Final review: the remaining messages that echoed a path unescaped."""
        from openssl_encrypt.modules import identity_cli, recovery_slots
        from openssl_encrypt.modules.portable_media import usb_creator

        for module, raw in (
            (crypt_core, '"Decrypting {input_file} for'),
            (crypt_core, '"Encrypting {input_file} for'),
            (identity_cli, "exported to: {output_file}"),
            (recovery_slots, "Recovered to: {args.output}"),
            (recovery_slots, "wrote: {args.output}"),
            (usb_creator, "USB workspace: {input_file}"),
        ):
            self.assertNotIn(raw, inspect.getsource(module), module.__name__)

    def test_the_recipient_mode_lines_show_the_name_escaped(self):
        import io
        from contextlib import redirect_stderr

        odd = os.path.join(self.tmp, "odd\x1b[31m.txt")
        shutil.copyfile(self.src, odd)
        err = io.StringIO()
        with redirect_stderr(err):
            try:
                crypt_core.encrypt_file_asymmetric(
                    input_file=odd,
                    output_file=odd + ".enc",
                    recipients=[],
                    sender=None,
                    quiet=False,
                )
            except Exception:
                pass  # no recipients: only the first line matters here
        self.assertNotIn("\x1b[31m", err.getvalue())

    def test_a_failed_hide_in_place_leaves_no_temporary_file(self):
        """The branch ends with _DispatchFailed, which is no Exception: the
        local cleanup of the --overwrite block was skipped."""
        import contextlib
        import io

        if "stego_hide" not in inspect.getsource(crypt_cli.main_with_args):
            self.skipTest("no steganography on this line")
        target = os.path.join(self.tmp, "inplace.txt")
        shutil.copyfile(self.src, target)
        cover = os.path.join(self.tmp, "cover.png")
        with open(cover, "wb") as handle:
            handle.write(b"cover")
        plugin = mock.Mock()
        plugin.hide_data.return_value = mock.Mock(success=False, message="no room")
        argv = [
            "openssl-encrypt",
            "encrypt",
            "-i",
            target,
            "--overwrite",
            "--stego-hide",
            cover,
            *self.KDF,
            "--quiet",
        ]
        code = 0
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(
            os.environ, {"CRYPT_PASSWORD": PASSWORD}
        ), mock.patch.object(
            crypt_cli, "_get_steganography_plugin", return_value=plugin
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
        self.assertTrue(plugin.hide_data.called)
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#423\n")  # the input is untouched
        self.assertEqual(
            sorted(os.listdir(self.tmp)),
            sorted(["cover.png", "inplace.txt", "pw", "report.txt", "victim"]),
        )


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


@unittest.skipUnless(POSIX, "POSIX file semantics")
class TestArmorOutputs(TestCommandLine):
    """armor.py re-opened user-named outputs with a plain open(path, "wb")."""

    # the inherited cases are not repeated here
    locals().update({name: None for name in dir(TestCommandLine) if name.startswith("test_")})

    def _armored(self):
        enc = self._encrypted()
        asc = enc + ".asc"
        done = self._run("armor", "-i", enc)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        return enc, asc

    def test_armor_and_dearmor_round_trip(self):
        enc, asc = self._armored()
        back = os.path.join(self.tmp, "back.bin")
        done = self._run("dearmor", "-i", asc, "-o", back)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(enc, "rb") as first, open(back, "rb") as second:
            self.assertEqual(first.read(), second.read())

    def test_force_replaces_an_own_file_and_keeps_its_mode(self):
        enc = self._encrypted()
        out = os.path.join(self.tmp, "existing.asc")
        with open(out, "w", encoding="utf-8") as handle:
            handle.write("old")
        os.chmod(out, 0o644)
        self.assertEqual(self._run("armor", "-i", enc, "-o", out).returncode, 1)  # as before
        done = self._run("armor", "-i", enc, "-o", out, "--force")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(out, "rb") as handle:
            self.assertTrue(handle.read().startswith(b"-----BEGIN"))
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o644)

    def test_force_does_not_write_through_a_link(self):
        enc = self._encrypted()
        out = os.path.join(self.tmp, "link.asc")
        os.symlink(self.victim, out)
        done = self._run("armor", "-i", enc, "-o", out, "--force")
        self.assertEqual(done.returncode, 1)
        self.assertIn("Refusing to write", done.stderr)
        self._victim_untouched()

    def test_dearmor_does_not_write_through_a_link(self):
        _enc, asc = self._armored()
        out = os.path.join(self.tmp, "link.bin")
        os.symlink(self.victim, out)
        done = self._run("dearmor", "-i", asc, "-o", out, "--force")
        self.assertEqual(done.returncode, 1)
        self._victim_untouched()

    def test_encrypt_with_armor_still_writes_an_armored_owner_only_file(self):
        for extra, out in ((("-o", os.path.join(self.tmp, "a.asc")), None), (("--overwrite",), 1)):
            with self.subTest(extra=extra):
                src = os.path.join(self.tmp, "plain-%d" % len(extra))
                with open(src, "w", encoding="utf-8") as handle:
                    handle.write("gitlab#423\n")
                done = self._run(
                    "encrypt",
                    "-i",
                    src,
                    *extra,
                    "--armor",
                    *self.KDF,
                    "--password-file",
                    self.pw,
                    "-q",
                )
                self.assertEqual(done.returncode, 0, done.stderr[-600:])
                result = extra[1] if out is None else src
                with open(result, "rb") as handle:
                    self.assertTrue(handle.read().startswith(b"-----BEGIN"))
                self.assertEqual(stat.S_IMODE(os.stat(result).st_mode), 0o600)
                back = os.path.join(self.tmp, "back-%d" % len(extra))
                done = self._run(
                    "decrypt", "-i", result, "-o", back, "--password-file", self.pw, "-q"
                )
                self.assertEqual(done.returncode, 0, done.stderr[-600:])

    def test_decrypt_of_an_armored_input_into_an_own_fifo(self):
        """An armored input is not classified at the claim, so the output is
        not reserved: the FIFO the user named is noted as the stream it is."""
        import threading

        _enc, asc = self._armored()
        fifo = os.path.join(self.tmp, "p")
        os.mkfifo(fifo)
        received = []

        def read():
            with open(fifo, "rb") as handle:
                received.append(handle.read())

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        done = self._run("decrypt", "-i", asc, "-o", fifo, "--password-file", self.pw, "-q")
        reader.join(30)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertEqual(received, [b"gitlab#423\n"])
        self.assertTrue(stat.S_ISFIFO(os.stat(fifo).st_mode))


def _stego_transport():
    try:
        import numpy  # noqa: F401
        import PIL  # noqa: F401

        from openssl_encrypt.plugins.steganography import transport

        return transport
    except Exception:
        return None


@unittest.skipUnless(POSIX and _stego_transport() is not None, "steganography with Pillow")
class TestSteganographyOutput(TestCommandLine):
    """The media writer resolved a link at the output and renamed the media
    into the directory of its target; a non-regular target was written with a
    plain open, whatever the run had claimed."""

    locals().update({name: None for name in dir(TestCommandLine) if name.startswith("test_")})

    def setUp(self):
        super().setUp()
        self.addCleanup(crypt_utils.forget_all_output_claims)
        self.writer = _stego_transport().SteganographyTransport._write_output

    def test_a_new_file_and_an_own_existing_file(self):
        out = os.path.join(self.tmp, "media.png")
        self.writer(out, b"first")
        self.writer(out, b"second")  # replaced, as before
        with open(out, "rb") as handle:
            self.assertEqual(handle.read(), b"second")
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith(".stego_")], [])

    def test_a_link_is_refused_and_nothing_lands_beside_its_target(self):
        from openssl_encrypt.plugins.steganography.core import SteganographyError

        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.mkdir(elsewhere)
        target = os.path.join(elsewhere, "theirs.png")
        with open(target, "wb") as handle:
            handle.write(b"victim data")
        out = os.path.join(self.tmp, "media.png")
        os.symlink(target, out)
        with self.assertRaises(SteganographyError) as caught:
            self.writer(out, b"media")
        self.assertIn("symbolic link", str(caught.exception))
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), b"victim data")
        self.assertEqual(os.listdir(elsewhere), ["theirs.png"])
        self.assertTrue(os.path.islink(out))

    def test_a_fifo_is_written_only_where_a_stream_was_claimed(self):
        out = os.path.join(self.tmp, "pipe")
        os.mkfifo(out)
        reader = os.open(out, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        crypt_utils.remember_output_claim(out, crypt_utils.OUTPUT_FILE)  # a file was expected
        with _quiet(), self.assertRaises(ValidationError):
            self.writer(out, b"media")
        crypt_utils.remember_unreserved_output(out)  # the user named this stream
        self.writer(out, b"media")
        self.assertEqual(os.read(reader, 16), b"media")

    def test_the_reserved_output_of_a_run_becomes_the_media(self):
        cover = os.path.join(self.tmp, "cover.png")
        from PIL import Image

        Image.frombytes("RGB", (400, 400), os.urandom(400 * 400 * 3)).save(cover)
        out = os.path.join(self.tmp, "hidden.png")
        done = self._run(
            "encrypt",
            "-i",
            self.src,
            "--stego-hide",
            cover,
            "-o",
            out,
            *self.KDF,
            "--password-file",
            self.pw,
            "-q",
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(out, "rb") as handle:
            self.assertEqual(handle.read(8), b"\x89PNG\r\n\x1a\n")
        back = os.path.join(self.tmp, "back")
        done = self._run(
            "decrypt", "-i", out, "--stego-extract", "-o", back, "--password-file", self.pw, "-q"
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(back, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#423\n")


@unittest.skipUnless(POSIX, "POSIX file semantics")
class TestStreamedDecryptionIntoAStream(TestCommandLine):
    """A streamed decryption stages its plaintext and renamed the staging
    file onto the output: the user's FIFO was replaced by a regular plaintext
    file on disk, and /dev/stdout failed (nothing can be staged in /dev)."""

    locals().update({name: None for name in dir(TestCommandLine) if name.startswith("test_")})

    def setUp(self):
        super().setUp()
        self.big = os.path.join(self.tmp, "big.bin")
        self.data = os.urandom(1024) * 1500  # 1.5 MB: above the threshold below
        with open(self.big, "wb") as handle:
            handle.write(self.data)
        self.enc = os.path.join(self.tmp, "big.enc")
        done = self._run(
            "encrypt",
            "-i",
            self.big,
            "-o",
            self.enc,
            *self.KDF,
            "--streaming-threshold",
            "1M",
            "--chunk-size",
            "256K",
            "--password-file",
            self.pw,
            "-q",
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertLess(os.path.getsize(self.enc), len(self.data) * 1.2, "not a streamed file")

    def _into_fifo(self, enc):
        import threading

        fifo = os.path.join(self.tmp, "p")
        os.mkfifo(fifo)
        received = []

        def read():
            # O_RDWR: this reader never blocks the writer's open and never
            # sees end-of-file by itself; it reads what arrives in 5 seconds
            fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
            try:
                import select

                data = b""
                while select.select([fd], [], [], 5)[0]:
                    block = os.read(fd, 1 << 20)
                    if not block:
                        break
                    data += block
                    if len(data) >= len(self.data):
                        break
                received.append(data)
            finally:
                os.close(fd)

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        import time

        time.sleep(0.3)
        done = self._run("decrypt", "-i", enc, "-o", fifo, "--password-file", self.pw, "-q")
        reader.join(60)
        return fifo, done, (received or [b""])[0]

    def test_the_fifo_gets_the_plaintext_and_stays_a_fifo(self):
        fifo, done, received = self._into_fifo(self.enc)
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertEqual(received, self.data)
        self.assertTrue(stat.S_ISFIFO(os.lstat(fifo).st_mode), "the FIFO was replaced")
        leftovers = [name for name in os.listdir(self.tmp) if name.endswith(".part")]
        self.assertEqual(leftovers, [])

    def test_data_that_does_not_verify_never_reaches_the_fifo(self):
        with open(self.enc, "rb") as handle:
            content = bytearray(handle.read())
        content[len(content) // 2] ^= 0x01
        damaged = os.path.join(self.tmp, "damaged.enc")
        with open(damaged, "wb") as handle:
            handle.write(bytes(content))
        fifo, done, received = self._into_fifo(damaged)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(received, b"")
        self.assertTrue(stat.S_ISFIFO(os.lstat(fifo).st_mode))
        self.assertEqual([n for n in os.listdir(self.tmp) if n.endswith(".part")], [])

    def test_standard_output(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
        env.pop("CRYPT_PASSWORD", None)
        private = os.path.join(self.tmp, "tmp")
        os.mkdir(private)
        env["TMPDIR"] = private
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "openssl_encrypt",
                "decrypt",
                "-i",
                self.enc,
                "-o",
                "/dev/stdout",
                "--password-file",
                self.pw,
                "-q",
            ],
            capture_output=True,
            env=env,
            timeout=300,
        )
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        self.assertEqual(done.stdout[: len(self.data)], self.data)
        self.assertEqual(done.stdout[len(self.data) :], b"\n\n")  # as the buffered path
        # the staging file and its private directory are gone
        self.assertEqual(os.listdir(private), [])

    def test_a_regular_output_is_still_renamed_into_place(self):
        out = os.path.join(self.tmp, "plain.out")
        done = self._run("decrypt", "-i", self.enc, "-o", out, "--password-file", self.pw, "-q")
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        with open(out, "rb") as handle:
            self.assertEqual(handle.read(), self.data)
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)


GOLDEN_RECIPIENT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "testfiles", "cli_149_compat", "recipient"
)


def _liboqs() -> bool:
    try:
        from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE

        return bool(LIBOQS_AVAILABLE)
    except Exception:
        return False


@unittest.skipUnless(
    POSIX and REPLACES_ON_DECRYPT and os.path.isdir(GOLDEN_RECIPIENT) and _liboqs(),
    "1.4 line with the release 1.4.9 recipient fixture and liboqs",
)
class TestDerivedDecryptNameOfRelease149(unittest.TestCase):
    """``decrypt -i msg.txt.enc --with-key …`` without ``-o`` derives ``msg.txt``.
    Release 1.4.9 wrote over a file of that name (measured); the reservation
    of gitlab#349 refused the same command line with "File exists"."""

    PASSPHRASE = "identity-pass-149-golden"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(crypt_utils.forget_all_output_claims)
        self.store = os.path.join(self.tmp, "store")
        shutil.copytree(os.path.join(GOLDEN_RECIPIENT, "store"), self.store)
        for folder, _dirs, files in os.walk(self.store):
            os.chmod(folder, 0o700)
            for name in files:
                os.chmod(os.path.join(folder, name), 0o600)
        self.enc = os.path.join(self.tmp, "msg.txt.enc")
        shutil.copyfile(os.path.join(GOLDEN_RECIPIENT, "msg.txt.enc"), self.enc)
        self.derived = os.path.join(self.tmp, "msg.txt")
        with open(os.path.join(GOLDEN_RECIPIENT, "expected_plaintext.txt"), "rb") as handle:
            self.expected = handle.read()

    def _decrypt(self, *extra, passphrase=None):
        import contextlib
        import getpass
        import io

        argv = [
            "openssl-encrypt",
            "decrypt",
            "-i",
            self.enc,
            "--with-key",
            "golden-recipient",
            "--no-verify",
            *extra,
        ]
        err = io.StringIO()
        code = 0
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(
            os.environ, {"OPENSSL_ENCRYPT_IDENTITY_STORE": self.store}
        ), mock.patch.object(
            getpass, "getpass", return_value=passphrase or self.PASSPHRASE
        ), contextlib.redirect_stderr(
            err
        ), contextlib.redirect_stdout(
            io.StringIO()
        ):
            try:
                code = crypt_cli.main() or 0
            except SystemExit as leaving:
                code = leaving.code if isinstance(leaving.code, int) else 1
        return code, err.getvalue()

    def _derived(self):
        with open(self.derived, "rb") as handle:
            return handle.read()

    def test_the_name_is_new(self):
        code, err = self._decrypt()
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._derived(), self.expected)

    def test_an_own_file_at_the_name_is_replaced_as_in_release_1_4_9(self):
        with open(self.derived, "wb") as handle:
            handle.write(b"an older copy")
        os.chmod(self.derived, 0o644)
        code, err = self._decrypt()
        self.assertEqual(code, 0, err[-800:])
        self.assertIn("replacing existing output file", err)
        self.assertEqual(self._derived(), self.expected)
        self.assertEqual(stat.S_IMODE(os.stat(self.derived).st_mode), 0o600)

    def test_it_is_quiet_about_it_under_quiet(self):
        with open(self.derived, "wb") as handle:
            handle.write(b"an older copy")
        code, err = self._decrypt("--quiet")
        self.assertEqual(code, 0, err[-800:])
        self.assertNotIn("replacing existing", err)
        self.assertEqual(self._derived(), self.expected)

    def test_a_failed_run_leaves_the_existing_file_alone(self):
        with open(self.derived, "wb") as handle:
            handle.write(b"an older copy")
        code, _err = self._decrypt(passphrase="not-the-passphrase")
        self.assertNotEqual(code, 0)
        self.assertEqual(self._derived(), b"an older copy")

    def test_a_link_or_a_second_name_at_the_derived_name_stays_refused(self):
        victim = os.path.join(self.tmp, "victim")
        for put in ("link", "hard link"):
            with self.subTest(put=put):
                with open(victim, "wb") as handle:
                    handle.write(b"victim data")
                if put == "link":
                    os.symlink(victim, self.derived)
                else:
                    os.link(victim, self.derived)
                code, err = self._decrypt()
                self.assertEqual(code, 1, err[-800:])
                with open(victim, "rb") as handle:
                    self.assertEqual(handle.read(), b"victim data")
                os.unlink(self.derived)


if __name__ == "__main__":
    unittest.main()
