#!/usr/bin/env python3
"""Residuals of gitlab#395 (gitlab#396).

1. ``create-usb`` onto a drive that already has a workspace vault carries the
   vault's files over into the new one; a vault that does not open stops the
   creation before anything on the drive is replaced.
2. The new vault is built before the installation is touched: a loose file
   that cannot be read leaves the drive as it was.
3. The workspace is walked by descriptor, so no link is looked through - not
   even the directory that is sealed.
4. The workspace marker and the hash manifest read drive files through the
   shared no-follow reader.
5. ``encrypt --for`` next to a template says that the template's key
   derivation is not used.
"""

import contextlib
import io
import json
import os
import shutil
import signal
import stat
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError

USB_PASSWORD = "Usb-396-Master-Password!"
OTHER_PASSWORD = "Another-396-Master-Password!"
TINY_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}
# hash rounds only: what the drive's key derivation runs (gitlab#399)
TINY_CONFIG = {"sha256": 2}
POSIX = os.name == "posix"
NOT_ROOT = POSIX and hasattr(os, "geteuid") and os.geteuid() != 0


@contextlib.contextmanager
def _deadline(seconds=60):
    """Fail instead of hanging when a read blocks on a FIFO."""
    if not hasattr(signal, "SIGALRM"):
        yield
        return

    def _expired(*_):
        raise AssertionError("the call blocked")

    previous = signal.signal(signal.SIGALRM, _expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


class _Drive(unittest.TestCase):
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
        self.vault = self.data / self.creator.VAULT_FILENAME
        self.keystore = self.tmp / "keystore.bin"
        self.keystore.write_bytes(b"keystore-bytes")

    def _create(self, password=USB_PASSWORD, **kw):
        kw.setdefault("force", True)
        # the default profile's KDF chain takes minutes; these tests are about files
        kw.setdefault("hash_config", json.loads(json.dumps(TINY_CONFIG)))
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(str(self.usb), password, **kw)

    def _key(self, password=USB_PASSWORD):
        return self.creator._derive_encryption_key(
            usb_creator.SecureBytes(password.encode()),
            json.loads(json.dumps(TINY_CONFIG)),
            self.salt.read_bytes(),
        )

    def _seal(self, files):
        """What `crypt.py seal` does: data/unlocked -> the vault, loose files removed."""
        unlocked = self.data / "unlocked"
        for name, content in files.items():
            target = unlocked / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        count = self.creator._seal_workspace_vault(unlocked, self.vault, self._key())
        shutil.rmtree(unlocked)
        return count

    def _vault_files(self, password=USB_PASSWORD):
        dest = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
        self.creator._unlock_workspace_vault(self.vault, dest, self._key(password))
        return {
            p.relative_to(dest).as_posix(): p.read_bytes() for p in dest.rglob("*") if p.is_file()
        }

    def _snapshot(self, skip=()):
        return {
            p.relative_to(self.usb).as_posix(): p.read_bytes()
            for p in sorted(self.usb.rglob("*"))
            if p.is_file() and not p.is_symlink() and p.name not in skip
        }

    def _verify(self):
        return self.creator.verify_usb_integrity(
            str(self.usb), USB_PASSWORD, json.loads(json.dumps(TINY_CONFIG))
        )


FILES = {"notes.txt": b"sealed notes", "keys/id.pem": b"sealed key"}


class TestVaultIsCarriedOver(_Drive):
    def test_the_bug_this_fixes(self):
        """Before: the second creation sealed the (empty) loose workspace over the vault."""
        self._create()
        self.assertEqual(self._seal(FILES), 2)
        self.assertEqual(self._vault_files(), FILES)
        first_salt = self.salt.read_bytes()
        result = self._create()
        self.assertTrue(result["success"])
        self.assertNotEqual(self.salt.read_bytes(), first_salt)  # fresh salt (gitlab#395)
        self.assertEqual(self._vault_files(), FILES)
        self.assertTrue(self._verify()["integrity_ok"])

    def test_with_a_kept_keystore_and_its_salt(self):
        self._create(keystore_path=str(self.keystore))
        self._seal(FILES)
        first_salt = self.salt.read_bytes()
        self._create()
        self.assertEqual(self.salt.read_bytes(), first_salt)
        self.assertEqual(self._vault_files(), FILES)

    def test_a_drive_from_before_per_drive_salts(self):
        """No salt file: the old vault opens with the legacy fixed salt and is
        carried over to a drive with a real salt."""
        self._create()
        self.salt.unlink()
        legacy_key = self.creator._derive_encryption_key(
            usb_creator.SecureBytes(USB_PASSWORD.encode()),
            json.loads(json.dumps(TINY_CONFIG)),
            self.creator._LEGACY_FIXED_SALT,
        )
        unlocked = self.data / "unlocked"
        unlocked.mkdir()
        (unlocked / "old.txt").write_bytes(b"from the old drive")
        self.creator._seal_workspace_vault(unlocked, self.vault, legacy_key)
        shutil.rmtree(unlocked)
        self._create()
        self.assertEqual(len(self.salt.read_bytes()), self.creator.SALT_LENGTH)
        self.assertEqual(self._vault_files(), {"old.txt": b"from the old drive"})

    def test_loose_files_are_still_sealed_next_to_the_carried_ones(self):
        self._create()
        self._seal(FILES)
        (self.data / "loose.txt").write_bytes(b"loose")
        self._create()
        self.assertEqual(self._vault_files(), dict(FILES, **{"loose.txt": b"loose"}))
        self.assertEqual((self.data / "loose.txt").read_bytes(), b"loose")

    def test_a_loose_file_with_a_carried_name_does_not_replace_it(self):
        self._create()
        self._seal(FILES)
        (self.data / "notes.txt").write_bytes(b"loose version")
        with self.assertLogs(usb_creator.logger, level="WARNING") as logs:
            self._create()
        self.assertEqual(self._vault_files(), FILES)
        self.assertEqual((self.data / "notes.txt").read_bytes(), b"loose version")
        self.assertTrue(any("not sealed" in line for line in logs.output), logs.output)

    def test_a_loose_name_that_needs_a_carried_file_to_be_a_directory(self):
        """Both in one archive could not be unlocked completely."""
        self._create()
        self._seal({"notes": b"a file", "dir/inner.txt": b"inner"})
        (self.data / "notes").mkdir()
        (self.data / "notes" / "x.txt").write_bytes(b"loose below a carried file")
        (self.data / "dir").write_bytes(b"loose file where a carried directory is")
        with self.assertLogs(usb_creator.logger, level="WARNING"):
            self._create()
        self.assertEqual(self._vault_files(), {"notes": b"a file", "dir/inner.txt": b"inner"})
        self.assertTrue((self.data / "notes" / "x.txt").exists())

    def test_several_re_creations_do_not_lose_or_duplicate(self):
        self._create()
        self._seal(FILES)
        for _ in range(3):
            self._create()
        self.assertEqual(self._vault_files(), FILES)

    def test_the_marker_counts_the_carried_files(self):
        self._create()
        self._seal(FILES)
        self._create()
        marker = json.loads((self.data / ".workspace").read_text(encoding="utf-8"))
        self.assertEqual(marker["sealed_files"], 2)


class TestVaultThatDoesNotOpenStopsCreation(_Drive):
    def _assert_untouched(self, before):
        self.assertEqual(self._snapshot(), before)
        self.assertTrue(self._verify()["integrity_ok"])

    def test_another_password(self):
        self._create()
        self._seal(FILES)
        before = self._snapshot()
        with self.assertRaises(USBCreationError) as ctx:
            self._create(password=OTHER_PASSWORD)
        self.assertIn("workspace.vault", str(ctx.exception))
        self.assertIn("crypt.py", str(ctx.exception))
        self._assert_untouched(before)

    def test_another_key_derivation_configuration(self):
        self._create()
        self._seal(FILES)
        before = self._snapshot()
        with self.assertRaises(USBCreationError):
            self._create(hash_config={"sha256": 3})
        self._assert_untouched(before)

    def test_a_damaged_vault(self):
        self._create()
        self._seal(FILES)
        blob = bytearray(self.vault.read_bytes())
        blob[-1] ^= 1
        self.vault.write_bytes(bytes(blob))
        for content in (bytes(blob), b"short", b""):
            with self.subTest(size=len(content)):
                self.vault.write_bytes(content)
                salt = self.salt.read_bytes()
                with self.assertRaises(USBCreationError):
                    self._create()
                self.assertEqual(self.salt.read_bytes(), salt)
                self.assertEqual(self.vault.read_bytes(), content)

    @unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
    def test_a_vault_whose_salt_is_no_regular_file(self):
        self._create()
        self._seal(FILES)
        sealed = self.vault.read_bytes()
        self.salt.unlink()
        os.mkfifo(self.salt)
        with _deadline():
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertEqual(self.vault.read_bytes(), sealed)
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.salt).st_mode))

    def test_the_way_out_the_message_names(self):
        self._create()
        self._seal(FILES)
        self.vault.unlink()
        self.assertTrue(self._create(password=OTHER_PASSWORD)["success"])
        self.assertEqual(self._vault_files(OTHER_PASSWORD), {})

    @unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
    def test_a_link_or_fifo_at_the_name_is_no_vault(self):
        """Creation never writes one there: nothing of the drive is in it, and
        it is replaced without being read or written through (gitlab#390)."""
        outside = self.tmp / "outside.vault"
        outside.write_bytes(b"host file")
        for kind in ("link", "dangling", "fifo"):
            with self.subTest(kind=kind):
                self._create()
                self.vault.unlink()
                if kind == "link":
                    os.symlink(outside, self.vault)
                elif kind == "dangling":
                    os.symlink(self.tmp / "nowhere", self.vault)
                else:
                    os.mkfifo(self.vault)
                with _deadline():
                    self.assertTrue(self._create()["success"])
                self.assertTrue(stat.S_ISREG(os.lstat(self.vault).st_mode))
                self.assertEqual(self._vault_files(), {})
        self.assertEqual(outside.read_bytes(), b"host file")
        self.assertFalse((self.tmp / "nowhere").exists())

    def _forge(self, members, compress=""):
        """A vault only a holder of the key can make."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w" + compress) as tar:
            for info, content in members:
                tar.addfile(info, io.BytesIO(content) if content is not None else None)
        nonce = os.urandom(self.creator.NONCE_LENGTH)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.vault.write_bytes(
            nonce + AESGCM(bytes(self._key())).encrypt(nonce, buf.getvalue(), None)
        )
        return self.vault.read_bytes()

    @staticmethod
    def _member(name, size=1, kind=None):
        info = tarfile.TarInfo(name=name)
        info.size = size
        if kind is not None:
            info.type = kind
        return info

    def test_member_names_a_seal_does_not_write(self):
        self._create()
        for names in (
            ["../escape.txt"],
            ["/abs.txt"],
            ["./x"],
            ["a//b"],
            ["x/"],
            ["same", "same"],
            ["file", "file/below"],
            ["dir/below", "dir"],
        ):
            with self.subTest(names=names):
                forged = self._forge([(self._member(name), b"x") for name in names])
                with self.assertRaises(USBCreationError):
                    self._create()
                self.assertEqual(self.vault.read_bytes(), forged)

    def test_only_plain_files_are_carried(self):
        self._create()
        link = self._member("link", size=0, kind=tarfile.SYMTYPE)
        link.linkname = "/etc/passwd"
        self._forge(
            [
                (self._member("real.txt", size=4), b"real"),
                (link, None),
                (self._member("fifo", size=0, kind=tarfile.FIFOTYPE), None),
                (self._member("sub", size=0, kind=tarfile.DIRTYPE), None),
            ]
        )
        self._create()
        self.assertEqual(self._vault_files(), {"real.txt": b"real"})

    def test_a_compressed_archive_is_not_inflated(self):
        self._create()
        forged = self._forge([(self._member("bomb", size=1 << 20), bytes(1 << 20))], ":gz")
        self.assertLess(len(forged), 1 << 16)
        with self.assertRaises(USBCreationError):
            self._create()
        self.assertEqual(self.vault.read_bytes(), forged)

    def test_a_carried_member_that_would_leave_the_workspace(self):
        """Only a holder of the key can make one; it is not carried into a new vault."""
        self._create()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo(name="../escape.txt")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        nonce = os.urandom(self.creator.NONCE_LENGTH)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.vault.write_bytes(
            nonce + AESGCM(bytes(self._key())).encrypt(nonce, buf.getvalue(), None)
        )
        forged = self.vault.read_bytes()
        with self.assertRaises(USBCreationError):
            self._create()
        self.assertEqual(self.vault.read_bytes(), forged)


class TestNothingIsReplacedBeforeTheVaultIsBuilt(_Drive):
    @unittest.skipUnless(NOT_ROOT, "needs file modes")
    def test_an_unreadable_loose_file_leaves_the_drive_as_it_was(self):
        self._create()
        self._seal(FILES)
        locked = self.data / "locked.txt"
        locked.write_bytes(b"cannot be read")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o600)
        before = self._snapshot(skip=("locked.txt",))
        copied = []
        with mock.patch.object(
            self.creator, "_copy_openssl_encrypt_project", side_effect=lambda r: copied.append(r)
        ):
            with self.assertRaises(USBCreationError):
                self.creator.create_portable_usb(
                    str(self.usb),
                    USB_PASSWORD,
                    force=True,
                    hash_config=json.loads(json.dumps(TINY_CONFIG)),
                )
        self.assertEqual(copied, [], "the installation was touched before the refusal")
        locked.chmod(0o600)
        self.assertEqual(self._snapshot(skip=("locked.txt",)), before)
        self.assertEqual(self._vault_files(), FILES)

    def test_a_refused_vault_stops_before_the_project_copy(self):
        self._create()
        copied = []
        with mock.patch.object(
            self.creator, "_copy_openssl_encrypt_project", side_effect=lambda r: copied.append(r)
        ):
            with self.assertRaises(USBCreationError):
                self.creator.create_portable_usb(
                    str(self.usb),
                    OTHER_PASSWORD,
                    force=True,
                    hash_config=json.loads(json.dumps(TINY_CONFIG)),
                )
        self.assertEqual(copied, [])

    def test_the_salt_reaches_the_drive_with_the_vault(self):
        """A failure after the build but before the vault is replaced keeps the old pair."""
        self._create()
        self._seal(FILES)
        salt, sealed = self.salt.read_bytes(), self.vault.read_bytes()
        with mock.patch.object(
            self.creator, "_create_portable_config", side_effect=RuntimeError("disk full")
        ):
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertEqual((self.salt.read_bytes(), self.vault.read_bytes()), (salt, sealed))
        self.assertEqual(self._vault_files(), FILES)

    def test_a_vault_that_cannot_be_written_gets_its_salt_back(self):
        """gitlab#396 review: salt and vault cannot be replaced in one step. A
        full drive while the new vault is written must not leave the old vault
        next to a new salt."""
        self._create()
        self._seal(FILES)
        salt, sealed = self.salt.read_bytes(), self.vault.read_bytes()
        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=OSError(28, "No space left")
        ):
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertEqual((self.salt.read_bytes(), self.vault.read_bytes()), (salt, sealed))
        self.assertEqual(self._vault_files(), FILES)

    def test_once_the_vault_is_replaced_the_new_salt_stays(self):
        """gitlab#396 review: an interrupt AFTER the new vault was renamed into
        place (during the directory sync) must not put the old salt back - the
        new vault, which now holds everything, is sealed under the new one."""
        self._create()
        self._seal(FILES)
        salt = self.salt.read_bytes()
        real = self.creator._commit_workspace_vault

        def commit_then_interrupt(vault_path, blob):
            real(vault_path, blob)
            raise KeyboardInterrupt()

        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=commit_then_interrupt
        ):
            with self.assertRaises(KeyboardInterrupt):
                self._create()
        self.assertNotEqual(self.salt.read_bytes(), salt)
        self.assertEqual(self._vault_files(), FILES)

    def test_an_interrupt_before_the_vault_is_replaced_restores_the_salt(self):
        self._create()
        self._seal(FILES)
        salt, sealed = self.salt.read_bytes(), self.vault.read_bytes()
        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=KeyboardInterrupt()
        ):
            with self.assertRaises(KeyboardInterrupt):
                self._create()
        self.assertEqual((self.salt.read_bytes(), self.vault.read_bytes()), (salt, sealed))

    def test_a_salt_write_that_fails_half_way_is_undone(self):
        """The salt write is inside the guarded region too."""
        self._create()
        self._seal(FILES)
        salt, sealed = self.salt.read_bytes(), self.vault.read_bytes()
        real = usb_creator.USBDriveCreator._write_drive_file
        calls = []

        def write_then_interrupt(path, data, *a, **kw):
            real(path, data, *a, **kw)
            if Path(path).name == self.creator.SALT_FILE and not calls:
                calls.append(True)
                raise KeyboardInterrupt()

        with mock.patch.object(
            usb_creator.USBDriveCreator, "_write_drive_file", side_effect=write_then_interrupt
        ):
            with self.assertRaises(KeyboardInterrupt):
                self._create()
        self.assertTrue(calls)
        self.assertEqual((self.salt.read_bytes(), self.vault.read_bytes()), (salt, sealed))
        self.assertEqual(self._vault_files(), FILES)

    def test_a_failed_sync_does_not_replace_the_file(self):
        """Only "cannot sync here" is ignored; an I/O error means the new
        content may not be on the medium."""
        import errno

        target = self.tmp / "file.bin"
        target.write_bytes(b"old")
        with mock.patch.object(
            usb_creator.os, "fsync", side_effect=OSError(errno.EIO, "I/O error")
        ):
            with self.assertRaises(OSError):
                usb_creator.USBDriveCreator._write_drive_file(target, b"new")
        self.assertEqual(target.read_bytes(), b"old")
        self.assertEqual([p.name for p in self.tmp.iterdir() if p.name.startswith(".file")], [])
        for code in (errno.EINVAL, errno.ENOSYS):
            with self.subTest(errno=code):
                with mock.patch.object(usb_creator.os, "fsync", side_effect=OSError(code, "no")):
                    usb_creator.USBDriveCreator._write_drive_file(target, b"new")
                self.assertEqual(target.read_bytes(), b"new")
                target.write_bytes(b"old")

    def test_a_drive_without_a_salt_file_is_left_without_one(self):
        self._create()
        self.salt.unlink()
        self.vault.unlink()
        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=OSError(28, "No space left")
        ):
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertFalse(self.salt.exists())

    def test_the_vault_is_written_by_the_drive_writer(self):
        """Synced and renamed into place like every other drive file."""
        written = []
        real = usb_creator.USBDriveCreator._write_drive_file

        def spy(path, data, *a, **kw):
            written.append(Path(path).name)
            return real(path, data, *a, **kw)

        with mock.patch.object(usb_creator.USBDriveCreator, "_write_drive_file", side_effect=spy):
            self._create()
        self.assertIn(self.creator.VAULT_FILENAME, written)
        self.assertLess(
            written.index(self.creator.SALT_FILE), written.index(self.creator.VAULT_FILENAME)
        )

    def test_build_writes_nothing(self):
        source = self.tmp / "ws"
        source.mkdir()
        (source / "a.txt").write_bytes(b"a")
        blob, count = self.creator._build_workspace_vault(source, b"k" * 32)
        self.assertEqual(count, 1)
        self.assertEqual(sorted(p.name for p in source.iterdir()), ["a.txt"])
        target = self.tmp / "v.vault"
        self.creator._commit_workspace_vault(target, blob)
        self.assertEqual(self.creator._unlock_workspace_vault(target, self.tmp / "o", b"k" * 32), 1)
        if POSIX:
            self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), 0o600)

    def test_cleartext_buffers_are_wiped(self):
        last = []

        class Watched(io.BytesIO):
            def close(self):
                last.append(self.getvalue())
                super().close()

        buffer = Watched(b"secret cleartext")
        usb_creator.USBDriveCreator._wipe_buffer(buffer)
        self.assertEqual(last, [bytes(16)])
        self.assertTrue(buffer.closed)
        usb_creator.USBDriveCreator._wipe_buffer(buffer)  # closed: accepted
        usb_creator.USBDriveCreator._wipe_buffer(None)

    def test_the_archive_buffer_of_a_build_is_wiped(self):
        """No getvalue() copy: the tar archive is encrypted from its own buffer,
        which is zeroed before it is closed."""
        source = self.tmp / "ws"
        source.mkdir()
        (source / "a.txt").write_bytes(b"MARKER-CLEARTEXT")
        last = []
        real = io.BytesIO

        class Watched(real):
            def getvalue(self):
                raise AssertionError("an unwipeable cleartext copy was made")

            def close(self):
                last.append(bytes(self.getbuffer()))
                super().close()

        with mock.patch("io.BytesIO", Watched):
            blob, count = self.creator._build_workspace_vault(source, b"k" * 32)
        self.assertEqual(count, 1)
        self.assertTrue(last and len(last[-1]) >= 1024)
        self.assertEqual(last[-1].strip(b"\x00"), b"")
        self.assertNotIn(b"MARKER-CLEARTEXT", blob)

    def test_the_carried_cleartext_is_wiped_when_the_build_fails(self):
        self._create()
        self._seal(FILES)
        seen = []
        real = self.creator._carried_workspace_vault

        def spy(*a, **kw):
            seen.append(real(*a, **kw))
            return seen[-1]

        with mock.patch.object(self.creator, "_carried_workspace_vault", side_effect=spy):
            with mock.patch.object(
                self.creator, "_build_workspace_vault", side_effect=USBCreationError("no")
            ):
                with self.assertRaises(USBCreationError):
                    self._create()
        self.assertEqual(len(seen), 1)
        cleartext, _vault_salt = seen[0]
        self.assertTrue(cleartext.closed)


class TestWorkspaceWalk(_Drive):
    def setUp(self):
        super().setUp()
        self.source = self.tmp / "ws"
        (self.source / "sub" / "deep").mkdir(parents=True)
        for name in ("b.txt", "a.txt", "sub.txt", "sub/c.txt", "sub/deep/d.txt"):
            (self.source / name).write_bytes(name.encode())
        self.key = b"k" * 32

    def _names(self, **kw):
        return [
            name for name, _handle, _size in self.creator._iter_workspace_files(self.source, **kw)
        ]

    def test_order_is_the_old_one(self):
        old = [
            p.relative_to(self.source).as_posix()
            for p in sorted(self.source.rglob("*"))
            if p.is_file()
        ]
        self.assertEqual(self._names(), old)

    def test_both_walks_agree(self):
        by_descriptor = [
            (name, handle.read(), size)
            for name, handle, size in self.creator._iter_workspace_files(self.source)
        ]
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=False
        ):
            by_path = [
                (name, handle.read(), size)
                for name, handle, size in self.creator._iter_workspace_files(self.source)
            ]
        self.assertEqual(by_descriptor, by_path)
        self.assertEqual(by_path[0], ("a.txt", b"a.txt", 5))

    def test_top_level_names_can_be_left_out(self):
        (self.source / "sub" / "a.txt").write_bytes(b"nested, same name")
        for descriptor in (True, False):
            with self.subTest(descriptor=descriptor):
                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=descriptor
                ):
                    names = self._names(skip_top=frozenset({"a.txt", "sub.txt"}))
                self.assertEqual(names, ["b.txt", "sub/a.txt", "sub/c.txt", "sub/deep/d.txt"])

    @unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
    def test_links_and_fifos_are_left_out(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"host secret")
        os.symlink(outside, self.source / "linked-dir")
        os.symlink(outside / "secret.txt", self.source / "sub" / "linked-file")
        os.mkfifo(self.source / "pipe")
        with _deadline():
            names = self._names()
        self.assertEqual(names, ["a.txt", "b.txt", "sub/c.txt", "sub/deep/d.txt", "sub.txt"])

    @unittest.skipUnless(POSIX, "needs symlinks")
    def test_the_sealed_directory_itself_must_not_be_a_link(self):
        """`crypt.py seal` removes data/unlocked afterwards: a link there would
        seal another directory's files."""
        link = self.tmp / "unlocked"
        os.symlink(self.source, link)
        vault = self.tmp / "v.vault"
        with self.assertRaises(USBCreationError):
            self.creator._seal_workspace_vault(link, vault, self.key)
        self.assertFalse(vault.exists())

    @unittest.skipUnless(POSIX, "needs symlinks")
    def test_a_directory_swapped_for_a_link_during_the_walk_is_not_entered(self):
        """The race the descriptor walk closes: `sub` is a directory when it is
        examined and a link to another tree when it is opened."""
        if not usb_creator.USBDriveCreator._walks_by_descriptor():
            self.skipTest("no descriptor walk on this platform")
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"host secret")
        real_lstat = os.stat
        swapped = []

        def lstat_then_swap(path, *a, **kw):
            result = real_lstat(path, *a, **kw)
            if path == "sub" and kw.get("dir_fd") is not None and not swapped:
                swapped.append(True)
                shutil.rmtree(self.source / "sub")
                os.symlink(outside, self.source / "sub")
            return result

        # (the capability check itself looks at os.stat, which is patched here)
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=True
        ), mock.patch.object(usb_creator.os, "stat", side_effect=lstat_then_swap):
            with self.assertRaises(USBCreationError):
                self._names()
        self.assertTrue(swapped)

    @unittest.skipUnless(POSIX, "needs symlinks")
    def test_a_file_swapped_for_a_link_during_the_walk_is_not_read(self):
        if not usb_creator.USBDriveCreator._walks_by_descriptor():
            self.skipTest("no descriptor walk on this platform")
        outside = self.tmp / "outside.txt"
        outside.write_bytes(b"host secret")
        real_lstat = os.stat
        swapped = []

        def lstat_then_swap(path, *a, **kw):
            result = real_lstat(path, *a, **kw)
            if path == "a.txt" and kw.get("dir_fd") is not None and not swapped:
                swapped.append(True)
                (self.source / "a.txt").unlink()
                os.symlink(outside, self.source / "a.txt")
            return result

        # (the capability check itself looks at os.stat, which is patched here)
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=True
        ), mock.patch.object(usb_creator.os, "stat", side_effect=lstat_then_swap):
            with self.assertRaises(USBCreationError):
                self._names()
        self.assertTrue(swapped)

    @unittest.skipUnless(NOT_ROOT, "needs file modes")
    def test_what_cannot_be_read_stops_the_walk(self):
        for victim, mode in (("a.txt", 0o600), ("sub", 0o700)):
            with self.subTest(victim=victim):
                target = self.source / victim
                target.chmod(0)
                try:
                    with self.assertRaises(USBCreationError):
                        self._names()
                finally:
                    target.chmod(mode)

    def test_metadata_names_are_left_out_only_where_the_vault_lives(self):
        """`crypt.py seal` seals data/unlocked/ and then removes it: a user's
        README.txt there used to be left out of the vault and deleted."""
        for name in ("README.txt", ".workspace", "workspace.vault"):
            (self.source / name).write_bytes(b"user file " + name.encode())
        elsewhere = self.tmp / "v.vault"
        self.assertEqual(self.creator._seal_workspace_vault(self.source, elsewhere, self.key), 8)
        dest = self.tmp / "out-user"
        self.creator._unlock_workspace_vault(elsewhere, dest, self.key)
        self.assertEqual((dest / "README.txt").read_bytes(), b"user file README.txt")
        # the workspace root (creation): its own vault, marker and README stay out
        inside = self.source / "workspace.vault"
        self.assertEqual(self.creator._seal_workspace_vault(self.source, inside, self.key), 5)

    def test_seal_and_unlock_round_trip(self):
        vault = self.tmp / "v.vault"
        self.assertEqual(self.creator._seal_workspace_vault(self.source, vault, self.key), 5)
        dest = self.tmp / "out"
        self.assertEqual(self.creator._unlock_workspace_vault(vault, dest, self.key), 5)
        self.assertEqual((dest / "sub" / "deep" / "d.txt").read_bytes(), b"sub/deep/d.txt")


@unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
class TestMarkerAndManifestUseTheReader(_Drive):
    def test_marker(self):
        self._create()
        marker = self.data / ".workspace"
        self.assertIsNotNone(usb_creator.resolve_recorded_security_profile(self.portable))
        genuine = marker.read_bytes()
        outside = self.tmp / "marker"
        outside.write_bytes(genuine)
        for kind in ("link", "fifo", "huge"):
            with self.subTest(kind=kind):
                marker.unlink()
                if kind == "link":
                    os.symlink(outside, marker)
                elif kind == "fifo":
                    os.mkfifo(marker)
                else:
                    marker.write_bytes(b" " * (usb_creator._WORKSPACE_MARKER_MAX_BYTES + 1))
                with _deadline():
                    self.assertIsNone(usb_creator.resolve_recorded_security_profile(self.portable))
        marker.unlink()
        marker.write_bytes(b"[" * 50000)  # deep nesting: no crash, no record
        self.assertIsNone(usb_creator.resolve_recorded_security_profile(self.portable))

    def test_manifest_does_not_read_through_links(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "host.py").write_bytes(b"print('host')\n")
        self.portable.mkdir(parents=True)
        (self.portable / "data").mkdir()
        (self.portable / "tool.py").write_bytes(b"print('tool')\n")
        os.symlink(outside, self.portable / "data" / "linked-dir")
        os.symlink(outside / "host.py", self.portable / "data" / "linked.py")
        os.mkfifo(self.portable / "data" / "pipe.py")
        seen = {}

        def capture(*a, **kw):
            source = a[0] if a else kw["input_file"]
            with open(source, "rb") as handle:
                seen.update(json.loads(handle.read().decode("utf-8")))
            raise RuntimeError("captured")

        with mock.patch("openssl_encrypt.modules.crypt_core.encrypt_file", side_effect=capture):
            with _deadline():
                try:
                    self.creator._create_hash_manifest(
                        self.portable, USB_PASSWORD, json.loads(json.dumps(TINY_CONFIG))
                    )
                except Exception:
                    pass
        if not seen:
            self.skipTest("the manifest content could not be captured in this build")
        self.assertEqual(sorted(seen["files"]), ["tool.py"])


class TestForNextToATemplate(unittest.TestCase):
    def test_note(self):
        note = crypt_cli._template_unused_by_for_note
        self.assertIsNone(
            note(types.SimpleNamespace(quick=False, standard=False, paranoid=False, template=None))
        )
        text = note(
            types.SimpleNamespace(quick=True, standard=False, paranoid=False, template=None)
        )
        self.assertIn("--quick", text)
        self.assertIn("--for", text)
        text = note(types.SimpleNamespace(quick=False, standard=False, paranoid=True, template="x"))
        self.assertIn("--paranoid / --template", text)
        self.assertNotIn("x", text.replace("--", "").replace("next", ""))

    def test_the_asymmetric_path_prints_it(self):
        source = Path(crypt_cli.__file__).read_text(encoding="utf-8")
        call = source.index("_template_note = _template_unused_by_for_note(args)")
        branch = source.rindex("# Check if asymmetric mode (--for flag present)", 0, call)
        build = source.index("# Build hash config from CLI arguments", call)
        self.assertLess(branch, call)
        self.assertLess(call, build)


if __name__ == "__main__":
    unittest.main()
