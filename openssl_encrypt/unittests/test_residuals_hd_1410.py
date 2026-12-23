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

        with self._seal_with_a_writer(write, "after"):
            with self.assertRaises(USBCreationError):
                self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertFalse(self.vault.exists())
        self.assertTrue((self.unlocked / "other.txt").exists())

    def test_only_the_time_stamps_moved(self):
        """Both reads gave the same bytes: that is the evidence, not the clock."""
        self._write({"db.bin": b"A" * 4096, "other.txt": b"other"})

        def touch():
            target = self.unlocked / "db.bin"
            later = os.stat(target).st_mtime_ns + 5_000_000_000
            os.utime(target, ns=(later, later))

        for when in ("before", "after"):
            with self.subTest(when=when):
                with self._seal_with_a_writer(touch, when):
                    count, left = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
                self.assertEqual((count, left), (2, 0))
                self.assertEqual(self._vault_files()["db.bin"], b"A" * 4096)
                self.unlocked.mkdir()
                self._write({"db.bin": b"A" * 4096, "other.txt": b"other"})

    def test_written_before_the_read_is_sealed_as_written(self):
        self._write({"db.bin": b"A" * 4096})

        def write():
            with open(self.unlocked / "db.bin", "r+b") as handle:
                handle.write(b"B" * 4096)

        with self._seal_with_a_writer(write, "before"):
            self.assertEqual(self.creator._seal_and_clear(self.unlocked, self.vault, KEY), (1, 0))
        self.assertEqual(self._vault_files()["db.bin"], b"B" * 4096)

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


class TestBetweenTheTwoPasses(_Drive):
    """The buffer is sized in a first pass; the second packs exactly that."""

    def _seal_with(self, change, **kwargs):
        real = usb_creator.USBDriveCreator._iter_workspace_files
        calls = []

        def walk(source_dir, **kw):
            calls.append(1)
            if len(calls) == 2:
                change()
            return real(source_dir, **kw)

        with mock.patch.object(
            usb_creator.USBDriveCreator, "_iter_workspace_files", staticmethod(walk)
        ):
            return self.creator._build_workspace_vault(self.unlocked, KEY, **kwargs)

    def test_a_file_that_appeared(self):
        self._write({"a.txt": b"a"})
        with self.assertRaises(USBCreationError) as caught:
            self._seal_with(lambda: (self.unlocked / "late.bin").write_bytes(b"x" * 100_000))
        self.assertIn("late.bin", str(caught.exception))
        self.assertIn("changed while it was read", str(caught.exception))

    def test_a_file_that_grew_or_shrank(self):
        for size in (10, 500_000):
            with self.subTest(size=size):
                self._write({"a.txt": b"a" * 1000})
                with self.assertRaises(USBCreationError) as caught:
                    self._seal_with(lambda: (self.unlocked / "a.txt").write_bytes(b"b" * size))
                self.assertIn("a.txt", str(caught.exception))

    def test_a_file_that_went_is_no_error(self):
        self._write({"a.txt": b"a", "b.txt": b"b"})
        _blob, count = self._seal_with(lambda: (self.unlocked / "a.txt").unlink())
        self.assertEqual(count, 1)

    def test_the_buffer_never_grows_with_a_carried_vault(self):
        files = {"old/" + "n" * 140 + ".bin": b"o" * 70_001, "ö.txt": b"u", "x": b""}
        self._write(files)
        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        blob = self.vault.read_bytes()
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        carried = io.BytesIO(AESGCM(KEY).decrypt(blob[:12], blob[12:], None))
        self.unlocked.mkdir()
        self._write({"new/" + "m" * 120: b"n" * 33_333, "x": b"loose, gives way"})
        sizes = []
        real = io.BytesIO

        class Watched(real):
            def write(self, data):
                written = super().write(data)
                sizes.append(len(self.getbuffer()))
                return written

        with mock.patch("io.BytesIO", Watched):
            new_blob, count = self.creator._build_workspace_vault(
                self.unlocked, KEY, carried=carried
            )
        self.creator._wipe_buffer(carried)
        self.assertEqual(count, 4)
        self.assertEqual(len(set(sizes)), 1)


class TestWhatIsRemovedAfterTheSeal(_Drive):
    def _seal_then(self, change):
        real = self.creator._seal_workspace_vault

        def seal(*args, **kwargs):
            result = real(*args, **kwargs)
            change()
            return result

        err = io.StringIO()
        with mock.patch.object(self.creator, "_seal_workspace_vault", seal):
            with contextlib.redirect_stderr(err):
                outcome = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        return outcome, err.getvalue()

    def _ways(self):
        return [False] + ([True] if BY_DESCRIPTOR else [])

    def test_same_size_other_content_stays(self):
        """Size and time stamps as recorded: only the digest tells."""
        for descriptor in self._ways():
            with self.subTest(descriptor=descriptor):
                self._write({"db.bin": b"A" * 5000, "other.txt": b"o"})
                target = self.unlocked / "db.bin"

                def change():
                    before = os.stat(target)
                    with open(target, "r+b") as handle:
                        handle.seek(100)
                        handle.write(b"B")
                    os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))

                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
                ):
                    (count, left), shown = self._seal_then(change)
                self.assertEqual((count, left), (2, 1))
                self.assertTrue(target.exists())
                self.assertFalse((self.unlocked / "other.txt").exists())
                self.assertIn("db.bin", shown)
                self.assertIn("Not removed after the seal (1)", shown)
                shutil.rmtree(self.unlocked)
                self.unlocked.mkdir()

    def test_the_record_holds_the_digest(self):
        self._write({"a.txt": b"content"})
        sealed = []
        directories = {}
        self.creator._build_workspace_vault(
            self.unlocked, KEY, sealed=sealed, directories=directories
        )
        entry = os.stat(self.unlocked / "a.txt")
        self.assertEqual(
            sealed,
            [("a.txt", entry.st_dev, entry.st_ino, 7, hashlib.sha256(b"content").digest())],
        )
        top = os.stat(self.unlocked)
        self.assertEqual(directories, {"": (top.st_dev, top.st_ino)})

    def test_the_directories_are_recorded(self):
        self._write({"a/b/c.txt": b"c", "d.txt": b"d"})
        for descriptor in self._ways():
            directories = {}
            with mock.patch.object(
                usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
            ):
                self.creator._build_workspace_vault(self.unlocked, KEY, directories=directories)
            self.assertEqual(sorted(directories), ["", "a", "a/b"])
            inner = os.stat(self.unlocked / "a" / "b")
            self.assertEqual(directories["a/b"], (inner.st_dev, inner.st_ino))

    @unittest.skipUnless(POSIX, "needs hard links")
    def test_a_directory_replaced_by_another_one(self):
        """Not a link: a real directory holding the very same file (a hard
        link made before the seal). It is not the directory that was sealed."""
        for descriptor in self._ways():
            with self.subTest(descriptor=descriptor):
                self._write({"sub/secret.txt": b"sealed", "top.txt": b"t"})
                other = self.tmp / "other"
                other.mkdir()
                os.link(self.unlocked / "sub" / "secret.txt", other / "secret.txt")

                def change():
                    os.rename(self.unlocked / "sub", self.tmp / "moved")
                    os.rename(other, self.unlocked / "sub")

                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
                ):
                    (count, left), shown = self._seal_then(change)
                self.assertEqual((count, left), (2, 1))
                self.assertEqual((self.unlocked / "sub" / "secret.txt").read_bytes(), b"sealed")
                self.assertFalse((self.unlocked / "top.txt").exists())
                self.assertIn("sub/secret.txt", shown)
                shutil.rmtree(self.unlocked)
                shutil.rmtree(self.tmp / "moved")
                self.unlocked.mkdir()

    @unittest.skipUnless(POSIX, "needs hard links")
    def test_the_sealed_directory_itself_replaced(self):
        for descriptor in self._ways():
            with self.subTest(descriptor=descriptor):
                self._write({"a.txt": b"a", "sub/b.txt": b"b"})
                other = self.tmp / "other"
                (other / "sub").mkdir(parents=True)
                os.link(self.unlocked / "a.txt", other / "a.txt")
                os.link(self.unlocked / "sub" / "b.txt", other / "sub" / "b.txt")

                def change():
                    os.rename(self.unlocked, self.tmp / "moved")
                    os.rename(other, self.unlocked)

                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
                ):
                    (count, left), shown = self._seal_then(change)
                self.assertEqual(count, 2)
                self.assertGreaterEqual(left, 1)
                self.assertEqual((self.unlocked / "a.txt").read_bytes(), b"a")
                self.assertEqual((self.unlocked / "sub" / "b.txt").read_bytes(), b"b")
                shutil.rmtree(self.unlocked)
                shutil.rmtree(self.tmp / "moved")
                self.unlocked.mkdir()

    def test_same_identity(self):
        same = usb_creator.USBDriveCreator._same_identity
        entry = types.SimpleNamespace(st_dev=7, st_ino=11)
        self.assertTrue(same(entry, (7, 11)))
        self.assertFalse(same(entry, (7, 12)))
        self.assertFalse(same(entry, (8, 11)))
        self.assertFalse(same(entry, None))
        # a file system that numbers no files: the device still has to agree
        unnumbered = types.SimpleNamespace(st_dev=7, st_ino=0)
        self.assertTrue(same(unnumbered, (7, 11)))
        self.assertTrue(same(entry, (7, 0)))
        self.assertFalse(same(unnumbered, (8, 0)))
        self.assertFalse(same(unnumbered, (8, 11)))


class TestTheVaultIsNotConfirmed(_Drive):
    """The loose files are the only other copy: they stay."""

    def _seal(self, fsync):
        err = io.StringIO()
        with mock.patch.object(usb_creator.os, "fsync", fsync):
            with contextlib.redirect_stderr(err):
                outcome = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        return outcome, err.getvalue()

    def _assert_kept(self, outcome, shown):
        self.assertEqual(outcome, (2, 2))
        self.assertTrue(self.creator.seal_unconfirmed)
        self.assertEqual((self.unlocked / "a.txt").read_bytes(), b"a")
        self.assertEqual((self.unlocked / "sub" / "b.txt").read_bytes(), b"b")
        self.assertIn("did not confirm that it is on the medium", shown)
        self.assertIn("NOT removed", shown)
        self.assertEqual(self._vault_files(), {"a.txt": b"a", "sub/b.txt": b"b"})

    def test_a_sync_the_file_system_does_not_have(self):
        for code in (errno.EINVAL, errno.ENOSYS, errno.EBADF):
            with self.subTest(code=errno.errorcode[code]):
                self._write({"a.txt": b"a", "sub/b.txt": b"b"})
                outcome, shown = self._seal(mock.Mock(side_effect=OSError(code, "no")))
                self._assert_kept(outcome, shown)

    @unittest.skipUnless(POSIX, "needs a directory handle")
    def test_an_error_of_the_directory_sync(self):
        self._write({"a.txt": b"a", "sub/b.txt": b"b"})
        real = os.fsync
        calls = []

        def fsync(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError(errno.EIO, "I/O error")
            return real(fd)

        outcome, shown = self._seal(fsync)
        self._assert_kept(outcome, shown)

    def test_a_confirmed_seal_afterwards_removes_them(self):
        self._write({"a.txt": b"a", "sub/b.txt": b"b"})
        self._seal(mock.Mock(side_effect=OSError(errno.EINVAL, "no")))
        self.assertEqual(self.creator._seal_and_clear(self.unlocked, self.vault, KEY), (2, 0))
        self.assertFalse(self.creator.seal_unconfirmed)
        self.assertFalse(self.unlocked.exists())

    def test_a_refused_write_back_fails_the_seal(self):
        """EPERM / EACCES: what NFS and SMB answer when the server refused."""
        self._write({"a.txt": b"a"})
        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        before = self.vault.read_bytes()
        for code in (errno.EPERM, errno.EACCES):
            with self.subTest(code=errno.errorcode[code]):
                self.unlocked.mkdir(exist_ok=True)
                self._write({"a.txt": b"newer"})
                with mock.patch.object(usb_creator.os, "fsync", side_effect=OSError(code, "x")):
                    with self.assertRaises(OSError):
                        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
                self.assertEqual(self.vault.read_bytes(), before)
                self.assertEqual((self.unlocked / "a.txt").read_bytes(), b"newer")

    def test_the_drive_script_says_so(self):
        source = Path(usb_creator.__file__).read_text(encoding="utf-8")
        self.assertIn('getattr(creator, "seal_unconfirmed", False)', source)
        self.assertIn("the loose files were kept", source)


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

    def test_the_walk_by_path_has_the_bounds_too(self):
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=False
        ):
            with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_WORKSPACE_DEPTH", 20):
                self._deep(21)
                with self.assertRaises(USBCreationError) as caught:
                    self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
                self.assertIn("nested deeper than 20", str(caught.exception))
                shutil.rmtree(self.unlocked)
                self.unlocked.mkdir()
                self._deep(20)
                self.assertEqual(
                    self.creator._seal_and_clear(self.unlocked, self.vault, KEY), (1, 0)
                )
            self.unlocked.mkdir()
            self._write({f"f{i}": b"x" for i in range(6)})
            with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_WORKSPACE_ENTRIES", 5):
                with self.assertRaises(USBCreationError) as caught:
                    self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
            self.assertIn("more than 5 entries", str(caught.exception))

    def test_no_listing_is_read_whole(self):
        """The entry bound applies while the names are read."""
        self._write({"a/b.txt": b"b", "c.txt": b"c"})
        for descriptor in self._both_ways():
            with mock.patch.object(
                usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
            ), mock.patch.object(
                usb_creator.os, "listdir", side_effect=AssertionError("whole listing")
            ):
                count, left = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
            self.assertEqual((count, left), (2, 0))
            self.unlocked.mkdir()
            self._write({"a/b.txt": b"b", "c.txt": b"c"})
        budget = [0]
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_WORKSPACE_ENTRIES", 1):
            self.assertIsNone(self.creator._bounded_listing(self.unlocked, budget))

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
                # a/b was walked by the seal and is empty now: it goes. The
                # directories that appeared afterwards were never sealed:
                # they stay, empty or not.
                self.assertEqual((count, left), (3, 2))
                self.assertEqual(
                    sorted(
                        p.relative_to(self.unlocked).as_posix() for p in self.unlocked.rglob("*")
                    ),
                    ["a", "a/keep", "a/keep/new.txt", "empty", "empty/inner"],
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
                self.confirmed = usb_creator.USBDriveCreator._write_drive_file(target, b"new")
        return target, err.getvalue()

    def test_tolerated_answers_are_reported(self):
        codes = [errno.EBADF, errno.EINVAL, errno.ENOSYS]
        for code in codes:
            with self.subTest(code=errno.errorcode[code]):
                usb_creator._durability_warning_given = False
                with self.assertLogs(usb_creator.logger, level="WARNING") as logs:
                    target, shown = self._write_with(code)
                self.assertEqual(target.read_bytes(), b"new")
                self.assertIs(self.confirmed, False)
                self.assertIn("did not confirm", shown)
                self.assertIn(errno.errorcode[code], shown)
                self.assertTrue(any("did not confirm" in line for line in logs.output))

    def test_once_per_run(self):
        _target, first = self._write_with(errno.EINVAL)
        _target, second = self._write_with(errno.EINVAL)
        self.assertIn("did not confirm", first)
        self.assertEqual(second, "")

    def test_a_failed_write_out_still_fails(self):
        for code in (errno.EIO, errno.ENOSPC, errno.EROFS, errno.EPERM, errno.EACCES):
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
                confirmed = usb_creator.USBDriveCreator._write_drive_file(target, b"new")
        self.assertIs(confirmed, False)
        self.assertEqual(target.read_bytes(), b"new")
        self.assertTrue(any("EIO" in line for line in logs.output))

    def test_nothing_is_said_when_the_sync_works(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            confirmed = usb_creator.USBDriveCreator._write_drive_file(self.tmp / "f", b"x")
        self.assertIs(confirmed, True)
        self.assertEqual(err.getvalue(), "")
        self.assertFalse(usb_creator._durability_warning_given)


class TestTheLeafBetweenTheHashAndTheUnlink(_Drive):
    """What is removed is the file that was hashed, whatever stands at its
    name by then."""

    def _ways(self):
        return [False] + ([True] if BY_DESCRIPTOR else [])

    def _seal_with_a_swap(self, swap, descriptor):
        real = usb_creator.USBDriveCreator._is_the_sealed_content

        def hashed_then_swapped(handle, record):
            same = real(handle, record)
            if record[0] == "sub/db.bin":
                swap()
            return same

        err = io.StringIO()
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
        ), mock.patch.object(
            usb_creator.USBDriveCreator,
            "_is_the_sealed_content",
            staticmethod(hashed_then_swapped),
        ):
            with contextlib.redirect_stderr(err):
                outcome = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        return outcome, err.getvalue()

    def test_another_file_at_the_name_survives_under_it(self):
        for descriptor in self._ways():
            with self.subTest(descriptor=descriptor):
                self._write({"sub/db.bin": b"sealed", "top.txt": b"t"})
                target = self.unlocked / "sub" / "db.bin"

                def swap():
                    os.rename(target, self.tmp / "taken-away")
                    target.write_bytes(b"a newer file")

                (count, left), shown = self._seal_with_a_swap(swap, descriptor)
                self.assertEqual((count, left), (2, 1))
                self.assertEqual(target.read_bytes(), b"a newer file")
                self.assertEqual([p.name for p in (self.unlocked / "sub").iterdir()], ["db.bin"])
                self.assertIn("sub/db.bin", shown)
                shutil.rmtree(self.unlocked)
                os.unlink(self.tmp / "taken-away")
                self.unlocked.mkdir()

    def test_where_it_cannot_be_put_back_it_is_kept_and_named(self):
        """No hard links (FAT): never renamed back over a name - the file
        stays under the name it was set aside to, and that is said."""
        for descriptor in self._ways():
            with self.subTest(descriptor=descriptor):
                self._write({"sub/db.bin": b"sealed", "top.txt": b"t"})
                target = self.unlocked / "sub" / "db.bin"

                def swap():
                    os.rename(target, self.tmp / "taken-away")
                    target.write_bytes(b"a newer file")

                with mock.patch.object(
                    usb_creator.os, "link", side_effect=PermissionError(1, "no hard links")
                ):
                    (count, left), shown = self._seal_with_a_swap(swap, descriptor)
                self.assertEqual((count, left), (2, 1))
                names = [p.name for p in (self.unlocked / "sub").iterdir()]
                self.assertEqual(len(names), 1)
                self.assertNotEqual(names, ["db.bin"])
                self.assertEqual((self.unlocked / "sub" / names[0]).read_bytes(), b"a newer file")
                self.assertIn(names[0], shown)
                shutil.rmtree(self.unlocked)
                os.unlink(self.tmp / "taken-away")
                self.unlocked.mkdir()

    def test_a_name_that_exists_is_never_replaced_on_the_way_back(self):
        for descriptor in self._ways():
            with self.subTest(descriptor=descriptor):
                self._write({"sub/db.bin": b"sealed", "top.txt": b"t"})
                target = self.unlocked / "sub" / "db.bin"
                real_link = os.link

                def swap():
                    os.rename(target, self.tmp / "taken-away")
                    target.write_bytes(b"a newer file")

                def link_after_a_third_file(src, dst, **kwargs):
                    target.write_bytes(b"yet another file")
                    return real_link(src, dst, **kwargs)

                with mock.patch.object(usb_creator.os, "link", link_after_a_third_file):
                    (count, left), shown = self._seal_with_a_swap(swap, descriptor)
                self.assertEqual(count, 2)
                self.assertEqual(left, 2)
                self.assertEqual(target.read_bytes(), b"yet another file")
                contents = sorted(p.read_bytes() for p in (self.unlocked / "sub").iterdir())
                self.assertEqual(contents, [b"a newer file", b"yet another file"])
                shutil.rmtree(self.unlocked)
                os.unlink(self.tmp / "taken-away")
                self.unlocked.mkdir()

    def test_an_untouched_file_leaves_no_trace(self):
        for descriptor in self._ways():
            with self.subTest(descriptor=descriptor):
                self._write({"sub/db.bin": b"sealed", "top.txt": b"t"})
                (count, left), shown = self._seal_with_a_swap(lambda: None, descriptor)
                self.assertEqual((count, left), (2, 0))
                self.assertEqual(shown, "")
                self.assertFalse(self.unlocked.exists())
                self.unlocked.mkdir()

    @unittest.skipUnless(POSIX, "needs a FIFO")
    def test_what_is_no_regular_file_is_not_opened(self):
        for descriptor in self._ways():
            with self.subTest(descriptor=descriptor):
                self._write({"db.bin": b"sealed"})
                target = self.unlocked / "db.bin"
                real = self.creator._seal_workspace_vault
                real_open = os.open
                opened = []

                def seal(*args, **kwargs):
                    result = real(*args, **kwargs)
                    target.unlink()
                    os.mkfifo(target)
                    return result

                def watching_open(path, *args, **kwargs):
                    if os.fspath(path) in ("db.bin", str(target)):
                        opened.append(path)
                    return real_open(path, *args, **kwargs)

                err = io.StringIO()
                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
                ), mock.patch.object(self.creator, "_seal_workspace_vault", seal):
                    with contextlib.redirect_stderr(err):
                        count, left = self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
                    # (the walk itself opens the file: only the clean-up is watched)
                self.assertEqual((count, left), (1, 1))
                self.assertIn("db.bin", err.getvalue())
                shutil.rmtree(self.unlocked)
                self.unlocked.mkdir()
                self._write({"db.bin": b"sealed"})
                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
                ):
                    sealed, directories, kept = [], {}, []
                    self.creator._build_workspace_vault(
                        self.unlocked, KEY, sealed=sealed, directories=directories
                    )
                    target.unlink()
                    os.mkfifo(target)
                    with mock.patch.object(usb_creator.os, "open", watching_open):
                        if descriptor:
                            self.creator._remove_sealed_by_descriptor(
                                self.unlocked, sealed, directories, kept
                            )
                        else:
                            self.creator._remove_sealed_by_path(
                                self.unlocked, sealed, directories, kept
                            )
                self.assertEqual(kept, ["db.bin"])
                self.assertEqual(opened, [])
                shutil.rmtree(self.unlocked)
                self.unlocked.mkdir()


class TestTheBufferIsCapped(_Drive):
    def test_a_file_that_does_not_fit_is_refused_before_it_is_read(self):
        """The header and padding count: 4400 bytes need 5120 in the archive."""
        self._write({"a.bin": b"a" * 4400})
        added = []
        real = tarfile.TarFile.addfile

        def addfile(archive, info, fileobj=None):
            added.append(info.name)
            return real(archive, info, fileobj)

        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_VAULT_CLEARTEXT_BYTES", 5000):
            with mock.patch.object(tarfile.TarFile, "addfile", addfile):
                with self.assertRaises(USBCreationError) as caught:
                    self.creator._build_workspace_vault(self.unlocked, KEY)
        self.assertIn("more than a vault can", str(caught.exception))
        self.assertEqual(added, [])

    def test_the_allocation_is_capped_with_a_carried_vault(self):
        self._write({"old.bin": b"o" * 3000})
        self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        blob = self.vault.read_bytes()
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        carried = io.BytesIO(AESGCM(KEY).decrypt(blob[:12], blob[12:], None))
        self.unlocked.mkdir()
        self._write({f"new{i}.bin": b"n" * 100_000 for i in range(5)})
        sizes = []
        real = io.BytesIO

        class Watched(real):
            def write(self, data):
                written = super().write(data)
                sizes.append(len(self.getbuffer()))
                return written

        limit = 20_000
        try:
            with mock.patch.object(
                usb_creator.USBDriveCreator, "_MAX_VAULT_CLEARTEXT_BYTES", limit
            ), mock.patch("io.BytesIO", Watched):
                with self.assertRaises(USBCreationError) as caught:
                    self.creator._build_workspace_vault(self.unlocked, KEY, carried=carried)
        finally:
            self.creator._wipe_buffer(carried)
        self.assertIn("more than a vault can", str(caught.exception))
        self.assertTrue(sizes)
        self.assertLessEqual(max(sizes), limit + 2 * 10240)
        self.assertEqual(len(set(sizes)), 1)


class TestTheWalkByPathChecksTheDirectoryTwice(_Drive):
    def test_a_directory_replaced_while_it_is_listed(self):
        self._write({"sub/a.txt": b"a", "top.txt": b"t"})
        other = self.tmp / "other"
        other.mkdir()
        (other / "host.txt").write_bytes(b"another directory")
        real = usb_creator.USBDriveCreator._bounded_listing
        done = []

        def listing(where, budget):
            names = real(where, budget)
            if os.path.basename(os.fspath(where)) == "sub" and not done:
                done.append(1)
                os.rename(self.unlocked / "sub", self.tmp / "moved")
                os.rename(other, self.unlocked / "sub")
            return names

        with mock.patch.object(
            usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=False
        ), mock.patch.object(
            usb_creator.USBDriveCreator, "_bounded_listing", staticmethod(listing)
        ):
            with self.assertRaises(USBCreationError) as caught:
                self.creator._seal_and_clear(self.unlocked, self.vault, KEY)
        self.assertIn("sub was replaced while it was listed", str(caught.exception))
        self.assertFalse(self.vault.exists())
        self.assertTrue((self.unlocked / "top.txt").exists())


class TestThePreviousSaltOfADrive(unittest.TestCase):
    """create-usb keeps the old salt until the new pair is CONFIRMED."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = self.tmp / "usb"
        self.usb.mkdir()
        self.creator = usb_creator.USBDriveCreator()
        self.portable = self.usb / self.creator.PORTABLE_DIR
        self.config = self.portable / self.creator.CONFIG_DIR
        self.data = self.portable / self.creator.DATA_DIR
        self.salt = self.config / self.creator.SALT_FILE
        self.previous = self.config / self.creator.PREVIOUS_SALT_FILE
        self.vault = self.data / self.creator.VAULT_FILENAME
        usb_creator._durability_warning_given = False
        self.addCleanup(setattr, usb_creator, "_durability_warning_given", False)

    def _create(self):
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(
                str(self.usb), USB_PASSWORD, force=True, hash_config={"sha256": 3}
            )

    def _key(self):
        return self.creator._derive_encryption_key(
            usb_creator.SecureBytes(USB_PASSWORD.encode()), {"sha256": 3}, self.salt.read_bytes()
        )

    def _seal_a_file(self):
        unlocked = self.data / "unlocked"
        unlocked.mkdir(parents=True)
        (unlocked / "notes.txt").write_bytes(b"sealed notes")
        self.creator._seal_and_clear(unlocked, self.vault, self._key())

    def test_kept_when_the_drive_did_not_confirm(self):
        self._create()
        self._seal_a_file()
        old_salt = self.salt.read_bytes()
        err = io.StringIO()
        with mock.patch.object(
            usb_creator.os, "fsync", side_effect=OSError(errno.EINVAL, "no")
        ), contextlib.redirect_stderr(err):
            with self.assertLogs(usb_creator.logger, level="WARNING") as logs:
                self._create()
        self.assertEqual(self.previous.read_bytes(), old_salt)
        self.assertNotEqual(self.salt.read_bytes(), old_salt)
        self.assertTrue(any(self.creator.PREVIOUS_SALT_FILE in line for line in logs.output))
        # the next write that is confirmed removes it
        self._create()
        self.assertFalse(self.previous.exists())
        dest = self.tmp / "out"
        self.creator._unlock_workspace_vault(self.vault, dest, self._key())
        self.assertEqual((dest / "notes.txt").read_bytes(), b"sealed notes")

    def test_removed_when_it_did(self):
        self._create()
        self._seal_a_file()
        self._create()
        self.assertFalse(self.previous.exists())


if __name__ == "__main__":
    unittest.main()
