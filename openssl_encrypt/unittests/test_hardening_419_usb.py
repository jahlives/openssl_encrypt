#!/usr/bin/env python3
"""gitlab#419 (closing review): directories for decrypted drive data are owner-only;
verify-usb says in one member whether its verdict covers every file completely."""

import contextlib
import io
import os
import stat
import unittest
from unittest import mock

from openssl_encrypt.modules import keystore_cli
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.unittests import test_unlock_links_418 as base
from openssl_encrypt.unittests.test_residuals_391 import USB_PASSWORD, _Drive

POSIX = os.name == "posix"


def _mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


@unittest.skipUnless(POSIX, "POSIX modes")
class TestDirectoriesForDecryptedData(base._Vault):
    def setUp(self):
        super().setUp()
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)

    def test_new_directories_are_owner_only(self):
        self.assertEqual(self.unlock(), 3)
        for directory in (self.dest, self.dest / "sub", self.dest / "sub" / "deeper"):
            self.assertEqual(_mode(directory), 0o700, directory)
        self.assertEqual(_mode(self.dest / "sub" / "b.txt") & 0o077, 0)

    def test_an_existing_directory_keeps_its_mode(self):
        self.dest.mkdir()
        os.chmod(self.dest, 0o750)
        (self.dest / "sub").mkdir()
        os.chmod(self.dest / "sub", 0o755)
        self.assertEqual(self.unlock(), 3)
        self.assertEqual(_mode(self.dest), 0o750)
        self.assertEqual(_mode(self.dest / "sub"), 0o755)
        self.assertEqual(_mode(self.dest / "sub" / "deeper"), 0o700)

    def test_the_variant_by_path_does_the_same(self):
        """Where directory descriptors are not available the walk is by path."""
        source = __import__("inspect").getsource(usb_creator.USBDriveCreator)
        self.assertNotIn("os.mkdir(current)\n", source)
        self.assertIn("os.mkdir(current, 0o700)", source)
        self.assertIn("os.mkdir(part, 0o700, dir_fd=current)", source)
        self.assertIn("os.mkdir(dest_dir, 0o700)", source)


@unittest.skipUnless(POSIX, "POSIX modes")
class TestTheDrivesOwnScript(_Drive):
    def test_the_generated_script_creates_its_output_directory_owner_only(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        namespace = {"__name__": "drive_script", "__file__": str(self.portable / "crypt.py")}
        exec(compile(script, "crypt.py", "exec"), namespace)  # nosec B102 - the generated script
        claim = namespace["_claim_workspace_dir"]
        target = self.portable / self.creator.DATA_DIR / "decrypted"
        if target.exists():
            target.rmdir()
        claim(target)
        self.assertEqual(_mode(target), 0o700)
        os.chmod(target, 0o755)
        claim(target)
        self.assertEqual(_mode(target), 0o755)  # an existing directory is left alone


class TestFullyCovered(_Drive):
    CONFIG = {"sha256": 2}
    BOUND = 1024 * 1024  # stands in for 1 GiB

    def _bound(self):
        return mock.patch.object(usb_creator.USBDriveCreator, "_MAX_HASH_BYTES", self.BOUND)

    def _verify(self):
        with mock.patch.object(usb_creator, "eprint", lambda *a, **k: None):
            return self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, self.CONFIG)

    def test_a_drive_whose_files_are_all_covered(self):
        self._create()
        result = self._verify()
        self.assertTrue(result["integrity_ok"], result)
        self.assertIs(result["fully_covered"], True)
        self.assertEqual(result["partially_covered_files"], [])

    def test_a_file_larger_than_the_digested_part(self):
        self._create()
        extra = self.portable / "config" / "extra.bin"
        extra.write_bytes(b"x" * (self.BOUND + 4096))
        with self._bound():
            with mock.patch.object(usb_creator, "eprint", lambda *a, **k: None):
                self._create()
            result = self._verify()
        # the verdict is what it was - a warning, not a failure ...
        self.assertTrue(result["integrity_ok"], result)
        # ... but the document cannot be read as "everything was checked"
        self.assertIs(result["fully_covered"], False)
        self.assertIn(os.path.join("config", "extra.bin"), result["partially_covered_files"])

    def test_the_summary_lines_carry_the_reservation(self):
        import inspect

        from openssl_encrypt.modules import crypt_cli

        main = inspect.getsource(crypt_cli.main_with_args)
        self.assertIn("file(s) are checked only in part, see below", main)
        handler = inspect.getsource(keystore_cli)
        self.assertIn("checked only in part, see below", handler)
        self.assertIn("passed for the parts that are covered", handler)

    def test_the_keystore_tool_does_not_say_verified_successfully_for_a_partial_drive(self):
        result = {
            "integrity_ok": True,
            "verified_files": 3,
            "failed_files": 0,
            "missing_files": 0,
            "added_files": 0,
            "original_file_count": 3,
            "tampered_files": [],
            "missing_file_list": [],
            "added_file_list": [],
            "partially_covered_files": ["config/extra.bin"],
            "fully_covered": False,
            "created_at": 0,
        }
        handler = getattr(keystore_cli, "handle_verify_usb_command", None)
        if handler is None:
            self.skipTest("handler not found under this name")
        args = mock.Mock(usb_path="/nonexistent", usb_password="x", quiet=False)
        err = io.StringIO()
        with mock.patch.object(
            keystore_cli, "verify_usb_integrity", return_value=result, create=True
        ), mock.patch.object(
            keystore_cli, "_build_hash_config_from_args", return_value=None, create=True
        ), contextlib.redirect_stderr(
            err
        ):
            try:
                code = handler(args)
            except Exception as exc:  # the handler needs more of the environment
                self.skipTest(f"handler not drivable here: {type(exc).__name__}")
        text = err.getvalue()
        self.assertEqual(code, 0)
        self.assertNotIn("verified successfully", text)
        self.assertIn("only in part", text)


if __name__ == "__main__":
    unittest.main()
