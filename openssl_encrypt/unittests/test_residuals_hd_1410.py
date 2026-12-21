#!/usr/bin/env python3
"""gitlab#398 items 2-4: the drive's seal, vault bounds and write-out.

* a file that changes while it is sealed stops the seal - also when its size
  and time stamps stay the same (a second read is compared by digest);
* the clean-up after a seal goes by directory descriptor and does not recurse;
  the walk is bounded in depth;
* a vault is one AES-GCM message: the file is read with that bound, and a
  workspace that needs more is refused;
* cleartext goes through buffers that are wiped (no buffered reader, no
  ``extractfile`` chunks, no ``bytes(key)`` copies);
* an ``fsync`` that the file system does not confirm is reported once.
"""

import contextlib
import errno
import hashlib
import io
import os
import shutil
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError

POSIX = os.name == "posix"
BY_DESCRIPTOR = usb_creator.USBDriveCreator._walks_by_descriptor()
USB_PASSWORD = "Correct-Horse-Battery-Staple-42!"
DRIVE_CONFIG = {"sha512": 1000}
KEY = b"k" * 32


class _Drive(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.creator = usb_creator.USBDriveCreator()
        self.data = self.tmp / "data"
        self.unlocked = self.data / "unlocked"
        self.unlocked.mkdir(parents=True)
        self.vault = self.data / self.creator.VAULT_FILENAME
        usb_creator._durability_warning_given = False
        self.addCleanup(setattr, usb_creator, "_durability_warning_given", False)

    def _write(self, files):
        for name, content in files.items():
            target = self.unlocked / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)

    def _vault_files(self):
        dest = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
        self.creator._unlock_workspace_vault(self.vault, dest, KEY)
        return {
            path.relative_to(dest).as_posix(): path.read_bytes()
            for path in dest.rglob("*")
            if path.is_file()
        }


def _coarse_fstat(real_fstat):
    """An ``os.fstat`` whose time stamps never move (a FAT-like file system)."""

    def fstat(fd):
        entry = real_fstat(fd)
        return types.SimpleNamespace(
            st_mode=entry.st_mode,
            st_ino=entry.st_ino,
            st_dev=entry.st_dev,
            st_size=entry.st_size,
            st_mtime_ns=0,
            st_ctime_ns=0,
        )

    return fstat


class TestAFileThatChangesWhileItIsSealed(_Drive):
    def _seal_with_a_writer(self, write, when="after"):
        real_addfile = tarfile.TarFile.addfile

        def addfile(archive, info, fileobj=None):
            if info.name == "db.bin" and when == "before":
                write()
            result = real_addfile(archive, info, fileobj)
            if info.name == "db.bin" and when == "after":
                write()
            return result

        return mock.patch.object(tarfile.TarFile, "addfile", addfile)

    def test_same_size_same_time_stamps(self):
        """Only the second read can tell: the seal stops, nothing is touched."""
        self._write({"a.txt": b"a", "db.bin": b"A" * 100_000, "z.txt": b"z"})
        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        before = self.vault.read_bytes()
        self._write({"a.txt": b"a", "db.bin": b"A" * 100_000, "z.txt": b"z"})

        def write():
            with open(self.unlocked / "db.bin", "r+b") as handle:
                handle.seek(70_000)
                handle.write(b"B" * 10)

        with self._seal_with_a_writer(write), mock.patch.object(
            usb_creator.os, "fstat", _coarse_fstat(os.fstat)
        ):
            with self.assertRaises(USBCreationError) as caught:
                self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertIn("db.bin", str(caught.exception))
        self.assertIn("changed while it was read", str(caught.exception))
        self.assertEqual(self.vault.read_bytes(), before)
        self.assertEqual(
            sorted(p.name for p in self.unlocked.iterdir()), ["a.txt", "db.bin", "z.txt"]
        )

    def test_a_write_the_time_stamps_show(self):
        self._write({"db.bin": b"A" * 4096, "other.txt": b"other"})

        def write():
            target = self.unlocked / "db.bin"
            with open(target, "r+b") as handle:
                handle.write(b"B" * 4096)
            later = os.stat(target).st_mtime_ns + 5_000_000_000
            os.utime(target, ns=(later, later))

        for when in ("before", "after"):
            with self.subTest(when=when):
                with self._seal_with_a_writer(write, when):
                    with self.assertRaises(USBCreationError):
                        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
                self.assertFalse(self.vault.exists())
                self.assertTrue((self.unlocked / "other.txt").exists())

    def test_a_file_that_grew_or_shrank(self):
        for new_size in (10, 9000):
            with self.subTest(new_size=new_size):
                self._write({"db.bin": b"A" * 4096})

                def write(new_size=new_size):
                    (self.unlocked / "db.bin").write_bytes(b"C" * new_size)

                with self._seal_with_a_writer(write, "before"):
                    with self.assertRaises(USBCreationError) as caught:
                        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
                self.assertIn("changed while it was read", str(caught.exception))
                self.assertFalse(self.vault.exists())

    def test_at_creation_too(self):
        """Not only where the loose files are removed afterwards."""
        self._write({"db.bin": b"A" * 4096})

        def write():
            with open(self.unlocked / "db.bin", "r+b") as handle:
                handle.write(b"B")

        with self._seal_with_a_writer(write), mock.patch.object(
            usb_creator.os, "fstat", _coarse_fstat(os.fstat)
        ):
            with self.assertRaises(USBCreationError):
                self.creator._build_workspace_vault(self.unlocked, KEY)

    def test_untouched_files_are_sealed_and_removed(self):
        files = {"a.txt": b"a", "sub/b.bin": os.urandom(200_000), "sub/empty": b""}
        self._write(files)
        count, left = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertEqual((count, left), (3, 0))
        self.assertFalse(self.unlocked.exists())
        self.assertEqual(self._vault_files(), files)

    def test_untouched_files_on_coarse_time_stamps(self):
        files = {"a.txt": b"a", "b.bin": os.urandom(70_000)}
        self._write(files)
        with mock.patch.object(usb_creator.os, "fstat", _coarse_fstat(os.fstat)):
            blob, count = self.creator._build_workspace_vault(self.unlocked, KEY)
        self.assertEqual(count, 2)


class TestTheWalkAndTheCleanUpDoNotRecurse(_Drive):
    def _deep(self, depth):
        path = self.unlocked
        for _ in range(depth):
            path = path / "d"
        path.mkdir(parents=True)
        (path / "f.txt").write_bytes(b"deep")
        return path

    def _both_ways(self):
        ways = [False]
        if BY_DESCRIPTOR:
            ways.append(True)
        return ways

    def test_a_deep_tree_with_little_stack(self):
        for descriptor in self._both_ways():
            with self.subTest(descriptor=descriptor):
                self._deep(150)
                limit = sys.getrecursionlimit()
                depth_now = len(__import__("inspect").stack(0))
                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
                ):
                    sys.setrecursionlimit(depth_now + 110)
                    try:
                        count, left = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
                    finally:
                        sys.setrecursionlimit(limit)
                self.assertEqual((count, left), (1, 0))
                self.assertFalse(self.unlocked.exists())
                self.unlocked.mkdir()

    @unittest.skipUnless(BY_DESCRIPTOR, "needs dir_fd")
    def test_deeper_than_the_bound_is_refused(self):
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_WORKSPACE_DEPTH", 20):
            self._deep(21)
            with self.assertRaises(USBCreationError) as caught:
                self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
            self.assertIn("nested deeper than 20", str(caught.exception))
            self.assertFalse(self.vault.exists())
            shutil.rmtree(self.unlocked)
            self.unlocked.mkdir()
            self._deep(20)
            self.assertEqual(self.creator._seal_and_clear(self.unlocked, self.vault, KEY), (1, 0))

    def test_the_real_bounds(self):
        self.assertEqual(self.creator._MAX_WORKSPACE_DEPTH, 256)
        self.assertGreaterEqual(self.creator._MAX_WORKSPACE_ENTRIES, 1_000_000)

    def test_too_many_entries_are_refused(self):
        if not BY_DESCRIPTOR:
            self.skipTest("needs dir_fd")
        self._write({f"f{i}": b"x" for i in range(6)})
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_WORKSPACE_ENTRIES", 5):
            with self.assertRaises(USBCreationError) as caught:
                self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertIn("more than 5 entries", str(caught.exception))
        self.assertEqual(len(list(self.unlocked.iterdir())), 6)

    def test_what_the_clean_up_leaves(self):
        """Files that appeared, and the directories that hold them."""
        for descriptor in self._both_ways():
            with self.subTest(descriptor=descriptor):
                self._write({"a/b/c.txt": b"c", "a/keep/x.txt": b"x", "top.txt": b"t"})
                real = self.creator._seal_workspace_vault

                def seal_then_add(*args, **kwargs):
                    result = real(*args, **kwargs)
                    (self.unlocked / "a" / "keep" / "new.txt").write_bytes(b"new")
                    (self.unlocked / "empty" / "inner").mkdir(parents=True)
                    return result

                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
                ), mock.patch.object(self.creator, "_seal_workspace_vault", seal_then_add):
                    count, left = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
                self.assertEqual((count, left), (3, 1))
                self.assertEqual(
                    sorted(
                        p.relative_to(self.unlocked).as_posix() for p in self.unlocked.rglob("*")
                    ),
                    ["a", "a/keep", "a/keep/new.txt"],
                )
                shutil.rmtree(self.unlocked)
                self.unlocked.mkdir()

    @unittest.skipUnless(POSIX and BY_DESCRIPTOR, "needs symlinks and dir_fd")
    def test_a_directory_swapped_for_a_link_is_not_followed(self):
        """A hard link to the sealed file below a directory of the host: the
        same file by every number, reachable only through the planted link."""
        self._write({"sub/secret.txt": b"sealed", "top.txt": b"t"})
        outside = self.tmp / "outside"
        outside.mkdir()
        # before the seal: a new link changes the file's change time
        os.link(self.unlocked / "sub" / "secret.txt", outside / "secret.txt")
        real = self.creator._seal_workspace_vault

        def seal_then_swap(*args, **kwargs):
            result = real(*args, **kwargs)
            os.rename(self.unlocked / "sub", self.tmp / "moved")
            os.symlink(outside, self.unlocked / "sub")
            return result

        with mock.patch.object(self.creator, "_seal_workspace_vault", seal_then_swap):
            count, left = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertEqual((count, left), (2, 1))
        self.assertEqual((outside / "secret.txt").read_bytes(), b"sealed")
        self.assertTrue(os.path.islink(self.unlocked / "sub"))
        self.assertFalse((self.unlocked / "top.txt").exists())

    @unittest.skipUnless(BY_DESCRIPTOR, "needs dir_fd")
    def test_no_descriptor_is_left_open(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("needs /proc")
        self._write({"a/b/c.txt": b"c", "a/d.txt": b"d", "e.txt": b"e"})
        before = len(os.listdir("/proc/self/fd"))
        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        self._write({"a/b/c.txt": b"c"})
        (self.unlocked / "a" / "b" / "c.txt").chmod(0)
        if os.access(self.unlocked / "a" / "b" / "c.txt", os.R_OK):
            self.skipTest("file modes do not apply")
        with self.assertRaises(USBCreationError):
            self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_the_order_of_the_walk(self):
        self._write({"b/x": b"1", "a": b"2", "b/a/y": b"3", "c": b"4", "b.txt": b"5"})
        for descriptor in self._both_ways():
            with mock.patch.object(
                usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
            ):
                names = [n for n, _h, _s in self.creator._iter_workspace_files(self.unlocked)]
            if descriptor:
                self.assertEqual(names, ["a", "b/a/y", "b/x", "b.txt", "c"])
            self.assertEqual(sorted(names), sorted(["a", "b/a/y", "b/x", "b.txt", "c"]))


class TestVaultBounds(_Drive):
    def test_the_bound_is_what_one_message_holds(self):
        creator = self.creator
        self.assertEqual(creator._MAX_VAULT_CLEARTEXT_BYTES, 2**31 - 1)
        self.assertEqual(
            creator._MAX_VAULT_BYTES,
            creator.NONCE_LENGTH + 2**31 - 1 + creator.TAG_LENGTH,
        )

    def test_unlock_does_not_read_a_larger_file(self):
        self._write({"a.txt": b"a" * 5000})
        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        size = self.vault.stat().st_size
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_VAULT_BYTES", size - 1):
            with self.assertRaises(USBCreationError):
                self.creator._unlock_workspace_vault(self.vault, self.tmp / "o1", KEY)
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_VAULT_BYTES", size):
            self.assertEqual(
                self.creator._unlock_workspace_vault(self.vault, self.tmp / "o2", KEY), 1
            )

    def test_a_larger_file_is_not_carried(self):
        portable = self.tmp / "p"
        data = portable / self.creator.DATA_DIR
        data.mkdir(parents=True)
        (data / self.creator.VAULT_FILENAME).write_bytes(b"x" * 4096)
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_VAULT_BYTES", 4095):
            with self.assertRaises(USBCreationError) as caught:
                self.creator._carried_workspace_vault(
                    portable, usb_creator.SecureBytes(b"pw"), None, bytearray(KEY), False
                )
        self.assertIn("larger than any vault", str(caught.exception))

    def test_a_workspace_that_needs_more_is_refused(self):
        self._write({"a.bin": b"a" * 3000, "b.bin": b"b" * 3000})
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_VAULT_CLEARTEXT_BYTES", 5000):
            with self.assertRaises(USBCreationError) as caught:
                self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertIn("more than a vault can", str(caught.exception))
        self.assertFalse(self.vault.exists())
        self.assertEqual(len(list(self.unlocked.iterdir())), 2)

    def test_carried_and_loose_together(self):
        self._write({"old.bin": b"o" * 3000})
        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        carried = self._carried()
        self.unlocked.mkdir()
        self._write({"new.bin": b"n" * 3000})
        try:
            with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_VAULT_CLEARTEXT_BYTES", 5000):
                with self.assertRaises(USBCreationError) as caught:
                    self.creator._build_workspace_vault(self.unlocked, KEY, carried=carried)
            self.assertIn("more than a vault can", str(caught.exception))
        finally:
            self.creator._wipe_buffer(carried)

    def _carried(self):
        blob = self.vault.read_bytes()
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return io.BytesIO(AESGCM(KEY).decrypt(blob[:12], blob[12:], None))


class TestCleartextGoesThroughWipedBuffers(_Drive):
    def test_loose_files_are_read_unbuffered(self):
        self._write({"a.txt": b"a"})
        for descriptor in [False] + ([True] if BY_DESCRIPTOR else []):
            with mock.patch.object(
                usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
            ):
                for _name, handle, _size in self.creator._iter_workspace_files(self.unlocked):
                    self.assertIsInstance(handle, io.FileIO)

    def test_carried_members_are_not_extracted(self):
        files = {"a.txt": b"A" * 70_000, "sub/b.txt": b"b", "empty": b""}
        self._write(files)
        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        blob = self.vault.read_bytes()
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        carried = io.BytesIO(AESGCM(KEY).decrypt(blob[:12], blob[12:], None))
        self.unlocked.mkdir()
        self._write({"new.txt": b"new"})
        with mock.patch.object(
            tarfile.TarFile, "extractfile", side_effect=AssertionError("cleartext chunks")
        ):
            new_blob, count = self.creator._build_workspace_vault(
                self.unlocked, KEY, carried=carried
            )
        self.creator._wipe_buffer(carried)
        self.assertTrue(carried.closed)
        self.assertEqual(count, 4)
        self.vault.write_bytes(new_blob)
        self.assertEqual(self._vault_files(), dict(files, **{"new.txt": b"new"}))

    def test_the_scratch_buffer_is_wiped(self):
        self._write({"a.txt": b"MARKER-CLEARTEXT" * 100})
        made = []
        real = usb_creator._WipedSource

        class Watched(real):
            def __init__(self, raw):
                super().__init__(raw)
                made.append(self)

        with mock.patch.object(usb_creator, "_WipedSource", Watched):
            self.creator._build_workspace_vault(self.unlocked, KEY)
        self.assertTrue(made)
        for source in made:
            self.assertEqual(bytes(source._scratch).strip(b"\x00"), b"")

    def test_the_archive_buffer_does_not_grow(self):
        """One allocation of the final size: a buffer that grows is moved."""
        self._write(
            {
                "a.txt": b"A" * 70_000,
                "sub/" + "n" * 150 + ".bin": b"B" * 513,
                "ümlaut.txt": b"u",
                "empty": b"",
            }
        )
        sizes = []
        real = io.BytesIO

        class Watched(real):
            def write(self, data):
                written = super().write(data)
                sizes.append(len(self.getbuffer()))
                return written

        with mock.patch("io.BytesIO", Watched):
            blob, count = self.creator._build_workspace_vault(self.unlocked, KEY)
        self.assertEqual(count, 4)
        self.assertEqual(len(set(sizes)), 1, sizes[:3] + sizes[-3:])
        self.vault.write_bytes(blob)
        self.assertEqual(len(self._vault_files()), 4)

    def test_the_archive_is_what_it_was(self):
        """The vault's cleartext is the plain tar archive earlier releases wrote."""
        files = {"a.txt": b"a" * 1000, "sub/b.txt": b"b"}
        self._write(files)
        blob, _count = self.creator._build_workspace_vault(self.unlocked, KEY)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        cleartext = AESGCM(KEY).decrypt(blob[:12], blob[12:], None)
        expected = io.BytesIO()
        with tarfile.open(fileobj=expected, mode="w") as tar:
            for name in sorted(files):
                info = tarfile.TarInfo(name=name)
                info.size = len(files[name])
                info.mode = 0o600
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tar.addfile(info, io.BytesIO(files[name]))
        self.assertEqual(cleartext, expected.getvalue())

    def test_the_pbkdf2_key_is_the_one_it_was(self):
        password = usb_creator.SecureBytes(b"a password")
        salt = bytes(range(32))
        key = self.creator._derive_key_pbkdf2_fallback(password, salt)
        self.assertEqual(
            bytes(key), hashlib.pbkdf2_hmac("sha256", b"a password", salt, 100_000, 32)
        )
        self.assertEqual(bytes(password), b"a password")

    def test_no_copy_of_the_key_for_the_ciphers(self):
        source = Path(usb_creator.__file__).read_text(encoding="utf-8")
        self.assertNotIn("algorithms.AES(bytes(", source)
        self.assertNotIn("AESGCM(bytes(", source)
        self.assertNotIn("kdf.derive(bytes(", source)


class TestAWriteOutThatIsNotConfirmed(_Drive):
    def _write_with(self, code):
        target = self.tmp / "file.bin"
        target.write_bytes(b"old")
        err = io.StringIO()
        with mock.patch.object(usb_creator.os, "fsync", side_effect=OSError(code, "no")):
            with contextlib.redirect_stderr(err):
                usb_creator.USBDriveCreator._write_drive_file(target, b"new")
        return target, err.getvalue()

    def test_tolerated_answers_are_reported(self):
        codes = [errno.EPERM, errno.EACCES, errno.EBADF, errno.EINVAL, errno.ENOSYS]
        for code in codes:
            with self.subTest(code=errno.errorcode[code]):
                usb_creator._durability_warning_given = False
                with self.assertLogs(usb_creator.logger, level="WARNING") as logs:
                    target, shown = self._write_with(code)
                self.assertEqual(target.read_bytes(), b"new")
                self.assertIn("did not confirm", shown)
                self.assertIn(errno.errorcode[code], shown)
                self.assertTrue(any("did not confirm" in line for line in logs.output))

    def test_once_per_run(self):
        _target, first = self._write_with(errno.EPERM)
        _target, second = self._write_with(errno.EPERM)
        self.assertIn("did not confirm", first)
        self.assertEqual(second, "")

    def test_a_failed_write_out_still_fails(self):
        for code in (errno.EIO, errno.ENOSPC, errno.EROFS):
            with self.subTest(code=errno.errorcode[code]):
                target = self.tmp / "file.bin"
                target.write_bytes(b"old")
                with mock.patch.object(usb_creator.os, "fsync", side_effect=OSError(code, "x")):
                    with self.assertRaises(OSError):
                        usb_creator.USBDriveCreator._write_drive_file(target, b"new")
                self.assertEqual(target.read_bytes(), b"old")
                self.assertEqual(
                    [p.name for p in self.tmp.iterdir() if p.name.startswith(".file")], []
                )

    @unittest.skipUnless(POSIX, "needs a directory handle")
    def test_an_error_of_the_directory_sync_is_logged_not_raised(self):
        target = self.tmp / "file.bin"
        real = os.fsync
        calls = []

        def fsync(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError(errno.EIO, "I/O error")
            return real(fd)

        with mock.patch.object(usb_creator.os, "fsync", fsync):
            with self.assertLogs(usb_creator.logger, level="WARNING") as logs:
                usb_creator.USBDriveCreator._write_drive_file(target, b"new")
        self.assertEqual(target.read_bytes(), b"new")
        self.assertTrue(any("EIO" in line for line in logs.output))

    def test_nothing_is_said_when_the_sync_works(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            usb_creator.USBDriveCreator._write_drive_file(self.tmp / "f", b"x")
        self.assertEqual(err.getvalue(), "")
        self.assertFalse(usb_creator._durability_warning_given)


if __name__ == "__main__":
    unittest.main()
