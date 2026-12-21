#!/usr/bin/env python3
"""gitlab#418: unlocking a drive never writes the vault's cleartext through a link.

``data/unlocked`` (library unlock) and ``data/decrypted`` (the drive's
``crypt.py decrypt -o <relative>``) were created with ``mkdir(exist_ok=True)``
and then resolved, so a link planted under one of these names sent the
decrypted files wherever it pointed - and ``verify-usb`` does not look below
``data/``.
"""

import os
import stat
import sys
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError
from openssl_encrypt.unittests.test_residuals_391 import USB_PASSWORD, _Drive

POSIX = os.name == "posix"


class _Vault(_Drive):
    def setUp(self):
        super().setUp()
        self.key = bytes(range(32))
        self.source = self.tmp / "source"
        (self.source / "sub" / "deeper").mkdir(parents=True)
        (self.source / "a.txt").write_bytes(b"alpha")
        (self.source / "sub" / "b.txt").write_bytes(b"beta")
        (self.source / "sub" / "deeper" / "c.txt").write_bytes(b"gamma")
        self.vault = self.tmp / self.creator.VAULT_FILENAME
        self.assertEqual(self.creator._seal_workspace_vault(self.source, self.vault, self.key), 3)
        self.data = self.tmp / "data"
        self.data.mkdir()
        self.dest = self.data / "unlocked"
        self.outside = self.tmp / "outside"
        self.outside.mkdir()

    def unlock(self):
        return self.creator._unlock_workspace_vault(self.vault, self.dest, self.key)

    def everything_outside(self):
        return sorted(str(p.relative_to(self.outside)) for p in self.outside.rglob("*"))


class TestTheDestinationItself(_Vault):
    def test_a_new_destination_is_created_and_filled(self):
        self.assertEqual(self.unlock(), 3)
        self.assertEqual((self.dest / "a.txt").read_bytes(), b"alpha")
        self.assertEqual((self.dest / "sub" / "deeper" / "c.txt").read_bytes(), b"gamma")
        if POSIX:
            self.assertEqual(stat.S_IMODE(os.lstat(self.dest / "sub" / "b.txt").st_mode) & 0o077, 0)

    def test_an_existing_real_destination_is_used(self):
        self.dest.mkdir()
        (self.dest / "kept.txt").write_bytes(b"mine")
        self.assertEqual(self.unlock(), 3)
        self.assertEqual((self.dest / "kept.txt").read_bytes(), b"mine")

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_linked_destination_is_refused_and_nothing_goes_through_it(self):
        os.symlink(self.outside, self.dest)
        with self.assertRaises(USBCreationError) as ctx:
            self.unlock()
        self.assertIn("link", str(ctx.exception))
        self.assertEqual(self.everything_outside(), [])

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_dangling_link_is_refused_and_its_target_not_created(self):
        os.symlink(self.tmp / "not-there", self.dest)
        with self.assertRaises(USBCreationError):
            self.unlock()
        self.assertFalse((self.tmp / "not-there").exists())

    def test_a_file_at_the_destination_is_refused(self):
        self.dest.write_bytes(b"a file")
        with self.assertRaises(USBCreationError):
            self.unlock()
        self.assertEqual(self.dest.read_bytes(), b"a file")

    def test_a_junction_is_refused(self):
        self.dest.mkdir()
        real_lstat = os.lstat

        def fake_lstat(path, *a, **kw):
            entry = real_lstat(path, *a, **kw)
            if Path(path) == self.dest:
                return mock.Mock(
                    st_mode=entry.st_mode,
                    st_file_attributes=0x400 | 0x10,
                    st_reparse_tag=0xA0000003,
                    st_dev=entry.st_dev,
                    st_ino=entry.st_ino,
                )
            return entry

        with mock.patch.object(usb_creator.os, "lstat", side_effect=fake_lstat):
            with self.assertRaises(USBCreationError):
                self.unlock()
        self.assertEqual(list(self.dest.iterdir()), [])


class TestDirectoriesOnTheWay(_Vault):
    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_linked_directory_below_the_destination_is_refused(self):
        self.dest.mkdir()
        os.symlink(self.outside, self.dest / "sub")
        with self.assertRaises(USBCreationError):
            self.unlock()
        self.assertEqual(self.everything_outside(), [])

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_link_back_into_the_destination_is_refused_too(self):
        """The old check resolved the link and accepted it when it stayed inside."""
        self.dest.mkdir()
        (self.dest / "elsewhere").mkdir()
        os.symlink(self.dest / "elsewhere", self.dest / "sub")
        with self.assertRaises(USBCreationError):
            self.unlock()
        self.assertEqual(list((self.dest / "elsewhere").iterdir()), [])

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_deeper_linked_directory_is_refused(self):
        (self.dest / "sub").mkdir(parents=True)
        os.symlink(self.outside, self.dest / "sub" / "deeper")
        with self.assertRaises(USBCreationError):
            self.unlock()
        self.assertEqual(self.everything_outside(), [])

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_directory_swapped_for_a_link_after_the_check_is_not_followed(self):
        """Walk by descriptor: what was opened is what is written into."""
        if not self.creator._extracts_by_descriptor():
            self.skipTest("no dir_fd on this platform")
        self.dest.mkdir()
        (self.dest / "sub").mkdir()
        real_open = os.open
        swapped = []

        def racing_open(path, flags, *a, **kw):
            # the moment b.txt's temporary file is created inside the opened
            # "sub": the attacker has replaced the path "sub" by a link meanwhile
            if kw.get("dir_fd") is not None and str(path).startswith(".b.txt.") and not swapped:
                swapped.append(True)
                os.rename(self.dest / "sub", self.dest / "sub.real")
                os.symlink(self.outside, self.dest / "sub")
            return real_open(path, flags, *a, **kw)

        # (a patched os.open is not in os.supports_dir_fd: keep the answer)
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_extracts_by_descriptor", staticmethod(lambda: True)
        ), mock.patch.object(usb_creator.os, "open", side_effect=racing_open):
            try:
                self.unlock()
            except USBCreationError:
                pass
        self.assertTrue(swapped)
        self.assertEqual(self.everything_outside(), [])
        # b.txt went into the directory that was opened, not through the link
        self.assertEqual((self.dest / "sub.real" / "b.txt").read_bytes(), b"beta")

    def test_the_path_walk_refuses_the_same_links(self):
        if not POSIX:
            self.skipTest("symbolic links")
        self.dest.mkdir()
        os.symlink(self.outside, self.dest / "sub")
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_extracts_by_descriptor", staticmethod(lambda: False)
        ):
            with self.assertRaises(USBCreationError):
                self.unlock()
        self.assertEqual(self.everything_outside(), [])

    def test_the_path_walk_extracts(self):
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_extracts_by_descriptor", staticmethod(lambda: False)
        ):
            self.assertEqual(self.unlock(), 3)
        self.assertEqual((self.dest / "sub" / "deeper" / "c.txt").read_bytes(), b"gamma")


class TestVerifyUsbSeesTheLinks(_Drive):
    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_link_at_unlocked_or_decrypted_is_a_finding(self):
        self._create()
        config = {"sha256": 2}
        good = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, config)
        self.assertTrue(good["integrity_ok"], good)
        data = self.portable / self.creator.DATA_DIR
        outside = self.tmp / "outside"
        outside.mkdir()
        for name in ("unlocked", "decrypted"):
            with self.subTest(name=name):
                link = data / name
                if link.exists() and not link.is_symlink():
                    import shutil

                    shutil.rmtree(link)
                os.symlink(outside, link)
                result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, config)
                self.assertFalse(result["integrity_ok"], result)
                self.assertIn(os.path.join(self.creator.DATA_DIR, name), result["added_file_list"])
                link.unlink()
        again = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, config)
        self.assertTrue(again["integrity_ok"], again)

    def test_real_directories_there_are_no_finding(self):
        self._create()
        data = self.portable / self.creator.DATA_DIR
        for name in ("unlocked", "decrypted"):
            (data / name).mkdir(exist_ok=True)
            (data / name / "note.txt").write_bytes(b"x")
        result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, {"sha256": 2})
        self.assertTrue(result["integrity_ok"], result)


class TestVerifyDoesNotPassAFileItHashedInPart(_Drive):
    def test_a_listed_file_beyond_the_hashing_bound_fails_verification(self):
        self._create()
        config = {"sha256": 2}
        listed = self.portable / "crypt.py"
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_MAX_HASH_BYTES", listed.stat().st_size
        ):
            good = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, config)
            self.assertTrue(good["integrity_ok"], good)
            with open(listed, "ab") as handle:
                handle.write(b"# appended beyond the part that is hashed")
            result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, config)
        self.assertFalse(result["integrity_ok"], result)
        self.assertIn("crypt.py", result["tampered_files"])


class TestTheDrivesOwnScript(_Drive):
    def _namespace(self):
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        namespace = {"__name__": "drive_script", "__file__": str(self.portable / "crypt.py")}
        exec(compile(script, "crypt.py", "exec"), namespace)  # nosec B102 - the generated script
        return namespace

    def test_the_script_claims_its_output_directory(self):
        namespace = self._namespace()
        claim = namespace["_claim_workspace_dir"]
        data = self.portable / self.creator.DATA_DIR
        target = data / "decrypted"
        if target.exists():
            target.rmdir()
        claim(target)
        self.assertTrue(target.is_dir() and not target.is_symlink())
        claim(target)  # an existing real directory is fine

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_the_script_refuses_a_linked_output_directory(self):
        namespace = self._namespace()
        claim = namespace["_claim_workspace_dir"]
        data = self.portable / self.creator.DATA_DIR
        outside = self.tmp / "outside"
        outside.mkdir()
        target = data / "decrypted"
        if target.exists():
            target.rmdir()
        os.symlink(outside, target)
        with self.assertRaises(SystemExit) as ctx:
            claim(target)
        self.assertEqual(ctx.exception.code, 1)
        # a relative output below a linked sub-directory
        target.unlink()
        target.mkdir()
        os.symlink(outside, target / "sub")
        with self.assertRaises(SystemExit):
            namespace["_claim_workspace_output"](target, "sub/out.txt")
        self.assertEqual(list(outside.iterdir()), [])

    def test_the_script_uses_the_claim_on_both_paths(self):
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        self.assertNotIn("decrypted_dir.mkdir(exist_ok=True)", script)
        self.assertIn('_claim_workspace_output(workspace_dir / "decrypted", output_file)', script)
        self.assertIn("_claim_workspace_dir(unlocked)", script)
        self.assertLess(
            script.index("_claim_workspace_dir(unlocked)"),
            script.index("creator._unlock_workspace_vault(vault_path, unlocked, key)"),
        )


if __name__ == "__main__":
    unittest.main()
