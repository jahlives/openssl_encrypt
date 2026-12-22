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


class TestFilesLargerThanADigestCovers(_Drive):
    """A digest covers the first ``_MAX_HASH_BYTES`` of a file (1 GiB)."""

    CONFIG = {"sha256": 2}
    BOUND = 1024 * 1024  # stands in for 1 GiB; every tool file is smaller

    def _bound(self):
        return mock.patch.object(usb_creator.USBDriveCreator, "_MAX_HASH_BYTES", self.BOUND)

    def test_a_file_handed_in_is_refused_before_anything_is_written(self):
        big = self.tmp / "big-executable"
        big.write_bytes(b"x" * (self.BOUND + 1))
        with self._bound():
            with self.assertRaises(USBCreationError) as ctx:
                self._create(executable_path=str(big))
        self.assertIn("larger than", str(ctx.exception))
        self.assertFalse(self.portable.exists())

    def test_a_file_at_the_bound_is_accepted(self):
        exact = self.tmp / "exact-executable"
        exact.write_bytes(b"x" * self.BOUND)
        with self._bound():
            self._create(executable_path=str(exact))
            result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)
        self.assertTrue(result["integrity_ok"], result)
        self.assertEqual(result["partially_covered_files"], [])

    def _drive_with_a_large_file_already_on_it(self):
        """As an earlier release left it: the file is on the drive, listed by
        the digest of its first part."""
        self._create()
        extra = self.portable / "config" / "extra.bin"
        extra.write_bytes(b"x" * (self.BOUND + 4096))
        return extra

    def test_creation_over_such_a_drive_completes_and_says_so(self):
        extra = self._drive_with_a_large_file_already_on_it()
        err = []
        with self._bound(), mock.patch.object(
            usb_creator, "eprint", lambda *a, **k: err.append(str(a[0]))
        ):
            self._create()
            result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)
        self.assertTrue(any("only that first part" in line for line in err), err)
        self.assertTrue(extra.exists())
        self.assertTrue(result["integrity_ok"], result)

    def test_verification_compares_what_was_recorded_and_reports_the_part(self):
        extra = self._drive_with_a_large_file_already_on_it()
        rel = os.path.join("config", "extra.bin")
        with self._bound():
            self._create()
            err = []
            with mock.patch.object(usb_creator, "eprint", lambda *a, **k: err.append(str(a[0]))):
                result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)
            self.assertTrue(result["integrity_ok"], result)
            self.assertIn(rel, result["partially_covered_files"])
            self.assertTrue(any("only that first part" in line for line in err), err)
            # a change inside the covered part is still tampering
            with open(extra, "r+b") as handle:
                handle.write(b"y")
            result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)
            self.assertFalse(result["integrity_ok"], result)
            self.assertIn(rel, result["tampered_files"])

    def test_root_autorun_files_follow_the_same_rule(self):
        """Creation rewrites the autorun files, so none is ever large; the
        rule is wired for them all the same (recorded and verified through
        the same two helpers)."""
        self._create()
        seen = []
        real = usb_creator.USBDriveCreator._note_partial_coverage

        def spy(creator, path, shown, results):
            seen.append(shown)
            return real(creator, path, shown, results)

        with mock.patch.object(usb_creator.USBDriveCreator, "_note_partial_coverage", spy):
            self._create()
            recorded = set(seen)
            del seen[:]
            result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)
        self.assertTrue(result["integrity_ok"], result)
        present = [n for n in self.creator._ROOT_AUTORUN_NAMES if (self.usb / n).is_file()]
        self.assertTrue(present)
        for name in present:
            self.assertIn(name, recorded)
            self.assertIn(name, seen)

    def test_the_note_names_the_file_and_the_part(self):
        big = self.tmp / "big"
        big.write_bytes(b"x" * 2048)
        results = {}
        err = []
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_HASH_BYTES", 1024):
            with mock.patch.object(usb_creator, "eprint", lambda *a, **k: err.append(str(a[0]))):
                self.creator._note_partial_coverage(big, "big\x1b[0m", results)
                self.creator._note_partial_coverage(self.tmp / "missing", "missing", results)
        self.assertEqual(results["partially_covered_files"], ["big\x1b[0m"])
        self.assertEqual(len(err), 1)
        self.assertNotIn("\x1b", err[0])
        self.assertIn("1024", err[0])


class TestRefusalsSayWhatToDo(_Vault):
    @unittest.skipUnless(POSIX, "symbolic links")
    def test_the_refusal_names_the_way_out(self):
        os.symlink(self.outside, self.dest)
        with self.assertRaises(USBCreationError) as ctx:
            self.unlock()
        text = str(ctx.exception)
        self.assertIn("remove the link", text)
        self.assertIn("real directory on the drive", text)

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_linked_workspace_directory_is_refused(self):
        self.data.rmdir()
        real = self.tmp / "real-data"
        real.mkdir()
        os.symlink(real, self.data)
        with self.assertRaises(USBCreationError):
            self.unlock()
        self.assertEqual(list(real.iterdir()), [])

    def test_member_names_are_escaped_in_the_refusal(self):
        import io
        import tarfile

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo("../evil\x1b[31m")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        nonce = b"\x02" * self.creator.NONCE_LENGTH
        vault = self.tmp / "crafted.vault"
        vault.write_bytes(nonce + AESGCM(self.key).encrypt(nonce, buffer.getvalue(), None))
        with self.assertRaises(USBCreationError) as ctx:
            self.creator._unlock_workspace_vault(vault, self.dest, self.key)
        self.assertNotIn("\x1b", str(ctx.exception))

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_the_path_walk_says_when_a_swap_was_seen_after_the_write(self):
        self.dest.mkdir()
        (self.dest / "sub").mkdir()
        real_write = usb_creator.USBDriveCreator._write_drive_file.__func__
        done = []

        def racing_write(cls, path, data, mode=0o600):
            result = real_write(cls, path, data, mode)
            if Path(path).name == "b.txt" and not done:
                done.append(True)
                os.rename(self.dest / "sub", self.dest / "sub.real")
                os.symlink(self.outside, self.dest / "sub")
            return result

        with mock.patch.object(
            usb_creator.USBDriveCreator, "_extracts_by_descriptor", staticmethod(lambda: False)
        ), mock.patch.object(
            usb_creator.USBDriveCreator, "_write_drive_file", classmethod(racing_write)
        ):
            with self.assertRaises(USBCreationError) as ctx:
                self.unlock()
        self.assertTrue(done)
        self.assertIn("OUTSIDE", str(ctx.exception))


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

    def test_the_script_refuses_names_that_are_no_plain_relative_path(self):
        namespace = self._namespace()
        data = self.portable / self.creator.DATA_DIR
        target = data / "decrypted"
        for name in ("../out.txt", "a/../../b", "C:out.txt", "out.txt:stream", "bad\x00name"):
            with self.subTest(name=name):
                with self.assertRaises(SystemExit) as ctx:
                    namespace["_claim_workspace_output"](target, name)
                self.assertEqual(ctx.exception.code, 1)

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


class TestConfirmationReview(_Drive):
    CONFIG = {"sha256": 2}
    BOUND = 1024 * 1024

    def _bound(self):
        return mock.patch.object(usb_creator.USBDriveCreator, "_MAX_HASH_BYTES", self.BOUND)

    def test_a_large_file_the_hash_manifest_would_read_is_refused_up_front(self):
        """The hash manifest reads *.py, *.sh, *.conf ... in full; it used to
        stop on a large one after the drive had been rewritten."""
        self._create()
        big = self.portable / "data" / "notes.conf"
        big.write_bytes(b"x" * (self.BOUND + 1))
        integrity = self.portable / self.creator.INTEGRITY_FILE
        before = (integrity.read_bytes(), self.salt.read_bytes())
        with self._bound():
            with self.assertRaises(USBCreationError) as ctx:
                self._create()
        self.assertIn("notes.conf", str(ctx.exception))
        self.assertIn("hash manifest", str(ctx.exception))
        self.assertEqual((integrity.read_bytes(), self.salt.read_bytes()), before)
        self.assertTrue(big.exists())

    def test_a_large_file_no_manifest_pattern_matches_does_not_stop_the_creation(self):
        self._create()
        (self.portable / "data" / "movie.bin").write_bytes(b"x" * (self.BOUND + 1))
        with self._bound():
            self._create()

    def test_the_size_of_every_listed_file_is_recorded_and_checked(self):
        self._create()
        listed = self.portable / "crypt.py"
        good = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)
        self.assertTrue(good["integrity_ok"], good)
        # appended behind the part a digest would cover (bound = the file's size)
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_MAX_HASH_BYTES", listed.stat().st_size
        ):
            with open(listed, "ab") as handle:
                handle.write(b"# appended")
            result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)
        self.assertFalse(result["integrity_ok"], result)
        self.assertIn("crypt.py", result["tampered_files"])

    def test_a_manifest_without_sizes_is_verified_as_before(self):
        self.assertFalse(usb_creator.USBDriveCreator._size_differs(Path(__file__), None))
        self.assertFalse(usb_creator.USBDriveCreator._size_differs(Path(__file__), True))
        self.assertFalse(usb_creator.USBDriveCreator._size_differs(Path(__file__), "12"))
        size = os.lstat(__file__).st_size
        self.assertFalse(usb_creator.USBDriveCreator._size_differs(Path(__file__), size))
        self.assertTrue(usb_creator.USBDriveCreator._size_differs(Path(__file__), size + 1))
        # end to end: a drive whose manifest has no sizes (as 1.4.9 wrote it)
        real_dumps = usb_creator.json.dumps

        def without_sizes(value, *a, **k):
            if isinstance(value, dict) and "checksums" in value:
                value = {k_: v for k_, v in value.items() if k_ not in ("sizes", "root_sizes")}
            return real_dumps(value, *a, **k)

        with mock.patch.object(usb_creator.json, "dumps", without_sizes):
            self._create()
        result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)
        self.assertTrue(result["integrity_ok"], result)

    def test_the_script_claims_the_workspace_directory_itself(self):
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        self.assertNotIn("workspace_dir.mkdir(exist_ok=True)", script)
        self.assertIn("_claim_workspace_dir(workspace_dir)", script)
        self.assertLess(
            script.index("_claim_workspace_dir(workspace_dir)"),
            script.index("if operation in ("),
        )


class TestTheUnlockClaim(_Vault):
    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_dangling_link_at_the_workspace_directory_is_a_refusal_not_a_crash(self):
        self.data.rmdir()
        os.symlink(self.tmp / "nowhere", self.data)
        with self.assertRaises(USBCreationError):
            self.unlock()
        self.assertFalse((self.tmp / "nowhere").exists())

    def test_only_the_workspace_level_is_created(self):
        dest = self.tmp / "missing-a" / "missing-b" / "unlocked"
        with self.assertRaises(USBCreationError):
            self.creator._unlock_workspace_vault(self.vault, dest, self.key)
        self.assertFalse((self.tmp / "missing-a").exists())
        # one missing level (data/) is created
        dest = self.tmp / "fresh-data" / "unlocked"
        self.assertEqual(self.creator._unlock_workspace_vault(self.vault, dest, self.key), 3)


if __name__ == "__main__":
    unittest.main()
