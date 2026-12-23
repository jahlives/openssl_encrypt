#!/usr/bin/env python3
"""gitlab#419: the keystore tool's ``create-usb`` uses the drive default of the main CLI.

Without hash options it passed no hash configuration, so the drive key came
from the PBKDF2-HMAC-SHA256 fallback at 100 000 iterations, while
``crypt.py create-usb`` records ``default_usb_hash_config()`` since
gitlab#205. It also told the user that "all workspace files are automatically
encrypted", which is not what a drive does (gitlab#263).
"""

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import keystore_cli
from openssl_encrypt.modules.portable_media import usb_creator

PASSWORD = "Keystore-Tool-Drive-419!"


def _run(argv):
    err = []
    with mock.patch.object(sys, "argv", ["keystore_cli", *argv]), mock.patch.object(
        keystore_cli, "eprint", lambda *a, **k: err.append(" ".join(map(str, a)))
    ):
        try:
            code = keystore_cli.main()
        except SystemExit as exit_:
            code = exit_.code
    return code, "\n".join(err)


@unittest.skipUnless(getattr(keystore_cli, "USB_AVAILABLE", False), "portable media not available")
class TestCreateUsbDefault(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = os.path.join(self.tmp, "usb")
        os.mkdir(self.usb)
        self.pwfile = os.path.join(self.tmp, "pw")
        with open(self.pwfile, "w") as handle:
            handle.write(PASSWORD)

    def _create(self, *more):
        seen = {}
        real = keystore_cli.create_portable_usb

        def spy(path, password, **kw):
            seen.update(kw)
            with mock.patch.object(
                usb_creator.USBDriveCreator, "_copy_openssl_encrypt_project", return_value={}
            ):
                return real(path, password, **kw)

        with mock.patch.object(keystore_cli, "create_portable_usb", spy):
            code, err = _run(["create-usb", self.usb, "--password-file", self.pwfile, *more])
        return code, err, seen

    def test_no_hash_option_records_the_drive_default(self):
        code, err, seen = self._create()
        self.assertEqual(code, 0, err)
        self.assertEqual(seen["hash_config"], usb_creator.default_usb_hash_config())
        self.assertNotIn("PBKDF2", err)
        self.assertIn("600000", err.replace("_", "").replace(",", "").replace(" ", ""))

        # the drive carries its parameters: verification needs no option
        code, err = _run(["verify-usb", self.usb, "--password-file", self.pwfile])
        self.assertEqual(code, 0, err)
        self.assertIn("PASSED", err)

    def test_the_default_grows_with_the_security_profile(self):
        """No profile gets less work than the PBKDF2 fallback gave it before
        (100 000 / 500 000 / 1 000 000 iterations)."""
        standard = usb_creator.default_usb_hash_config("standard")["sha512"]
        high = usb_creator.default_usb_hash_config("high-security")["sha512"]
        paranoid = usb_creator.default_usb_hash_config("paranoid")["sha512"]
        self.assertEqual(standard, usb_creator.default_usb_hash_config()["sha512"])
        self.assertGreater(high, standard)
        self.assertGreater(paranoid, high)
        self.assertGreaterEqual(paranoid, 2 * 1_000_000)
        self.assertLessEqual(paranoid, usb_creator.USBDriveCreator._MAX_HASH_CONFIG_ROUNDS)
        self.assertEqual(
            usb_creator.default_usb_hash_config(usb_creator.USBSecurityProfile.PARANOID),
            usb_creator.default_usb_hash_config("paranoid"),
        )
        code, err, seen = self._create("--security-profile", "high-security")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen["hash_config"], usb_creator.default_usb_hash_config("high-security"))
        self.assertTrue(seen["default_hash_config"])
        code, err = _run(["verify-usb", self.usb, "--password-file", self.pwfile])
        self.assertEqual(code, 0, err)
        self.assertIn("PASSED", err)

    def _drive_as_the_earlier_keystore_tool_made_it(self):
        """No hash configuration: the PBKDF2 fallback, nothing stored on the drive."""
        creator = usb_creator.USBDriveCreator()
        with mock.patch.object(creator, "_copy_openssl_encrypt_project", return_value={}):
            creator.create_portable_usb(self.usb, PASSWORD, hash_config=None, force=True)
        portable = os.path.join(self.usb, creator.PORTABLE_DIR)
        self.assertFalse(os.path.lexists(os.path.join(portable, "config", "hash_config.json")))
        # something in the vault, so that it has to open on the next run
        unlocked = os.path.join(portable, creator.DATA_DIR, "unlocked")
        os.makedirs(unlocked, exist_ok=True)
        with open(os.path.join(unlocked, "note.txt"), "wb") as handle:
            handle.write(b"kept")
        key = creator._derive_encryption_key(
            usb_creator.SecureBytes(PASSWORD.encode()),
            None,
            creator._load_or_create_salt(usb_creator.Path(portable), create=False),
        )
        creator._seal_and_clear(
            usb_creator.Path(unlocked),
            usb_creator.Path(portable) / creator.DATA_DIR / creator.VAULT_FILENAME,
            bytes(key),
        )
        # The keystore tool has no --yes: it refuses a drive that still has its
        # autorun files (as 1.4.9 did). Without them the run goes on - which is
        # also what the main CLI's create-usb --yes reaches on such a drive.
        for name in creator._ROOT_AUTORUN_NAMES:
            try:
                os.unlink(os.path.join(self.usb, name))
            except FileNotFoundError:
                pass
        return creator, portable

    def test_an_existing_drive_without_stored_configuration_can_be_created_again(self):
        creator, portable = self._drive_as_the_earlier_keystore_tool_made_it()
        notes = []
        with mock.patch.object(usb_creator, "eprint", lambda *a, **k: notes.append(str(a[0]))):
            code, err, seen = self._create()
        self.assertEqual(code, 0, err)
        self.assertTrue(any("the drive keeps it" in note for note in notes), notes)
        # the drive kept its derivation: still nothing stored, and it verifies and opens
        self.assertFalse(os.path.lexists(os.path.join(portable, "config", "hash_config.json")))
        code, err = _run(["verify-usb", self.usb, "--password-file", self.pwfile])
        self.assertEqual(code, 0, err)
        self.assertIn("PASSED", err)
        key = creator._derive_encryption_key(
            usb_creator.SecureBytes(PASSWORD.encode()),
            None,
            creator._load_or_create_salt(usb_creator.Path(portable), create=False),
        )
        dest = usb_creator.Path(self.tmp) / "out"
        vault = usb_creator.Path(portable) / creator.DATA_DIR / creator.VAULT_FILENAME
        self.assertEqual(creator._unlock_workspace_vault(vault, dest, bytes(key)), 1)
        self.assertEqual((dest / "note.txt").read_bytes(), b"kept")

    def test_a_wrong_password_on_such_a_drive_is_still_refused(self):
        self._drive_as_the_earlier_keystore_tool_made_it()
        other = os.path.join(self.tmp, "other-pw")
        with open(other, "w") as handle:
            handle.write("Another-Password-For-419!")
        code, err = _run(["create-usb", self.usb, "--password-file", other])
        self.assertEqual(code, 1, err)

    def test_explicit_options_on_such_a_drive_are_not_replaced(self):
        self._drive_as_the_earlier_keystore_tool_made_it()
        code, err, seen = self._create("--sha256-rounds", "3")
        self.assertEqual(code, 1, err)  # the vault does not open under the given options
        self.assertFalse(seen.get("default_hash_config"))

    def test_an_explicit_hash_option_is_used_as_given(self):
        code, err, seen = self._create("--sha256-rounds", "3")
        self.assertEqual(code, 0, err)
        self.assertEqual(seen["hash_config"]["sha256"], 3)
        self.assertNotEqual(seen["hash_config"], usb_creator.default_usb_hash_config())

    def test_the_notes_say_what_a_drive_protects(self):
        code, err, _ = self._create("--sha256-rounds", "3")
        self.assertEqual(code, 0, err)
        self.assertNotIn("automatically encrypted", err)
        self.assertIn("NOT encrypted", err)
        self.assertIn("seal", err)


@unittest.skipUnless(getattr(keystore_cli, "USB_AVAILABLE", False), "portable media not available")
class TestKeptDerivationIsReported(TestCreateUsbDefault):
    def _recreate(self):
        result = {}
        real = keystore_cli.create_portable_usb

        def spy(path, password, **kw):
            with mock.patch.object(
                usb_creator.USBDriveCreator, "_copy_openssl_encrypt_project", return_value={}
            ):
                result.update(real(path, password, **kw))
            return result

        with mock.patch.object(keystore_cli, "create_portable_usb", spy), mock.patch.object(
            usb_creator, "eprint", lambda *a, **k: None
        ):
            code, err = _run(["create-usb", self.usb, "--password-file", self.pwfile])
        return code, err, result

    def test_a_new_drive_reports_the_default(self):
        code, err, result = self._recreate()
        self.assertEqual(code, 0, err)
        self.assertFalse(result["key_derivation_kept"])
        self.assertEqual(result["key_derivation"], usb_creator.default_usb_hash_config())
        self.assertIn("Used the default key derivation", err)

    def test_a_kept_derivation_is_in_the_result_and_the_default_is_not_claimed(self):
        self._drive_as_the_earlier_keystore_tool_made_it()
        code, err, result = self._recreate()
        self.assertEqual(code, 0, err)
        self.assertTrue(result["key_derivation_kept"])
        self.assertIsNone(result["key_derivation"])
        self.assertNotIn("sha512 x", err)
        self.assertIn("kept the key derivation", err)
        self.assertIn("PBKDF2", err)

    def test_an_ignored_configuration_file_is_a_refusal_not_the_fallback(self):
        creator, portable = self._drive_as_the_earlier_keystore_tool_made_it()
        planted = os.path.join(portable, "config", "hash_config.json")
        with open(planted, "w") as handle:
            handle.write("{ not json")
        code, err, result = self._recreate()
        self.assertEqual(code, 1, err)
        self.assertTrue(os.path.exists(planted))

    def test_the_refusal_names_the_profile_the_fallback_was_tried_with(self):
        self._drive_as_the_earlier_keystore_tool_made_it()  # made with "standard"
        code, err = _run(
            [
                "create-usb",
                self.usb,
                "--password-file",
                self.pwfile,
                "--security-profile",
                "paranoid",
            ]
        )
        self.assertEqual(code, 1, err)
        self.assertIn("'paranoid' security profile", err)


@unittest.skipUnless(getattr(keystore_cli, "USB_AVAILABLE", False), "portable media not available")
class TestVerifySummary(unittest.TestCase):
    def test_partially_covered_files_are_named_after_the_verdict(self):
        err = []
        with mock.patch.object(keystore_cli, "eprint", lambda *a, **k: err.append(str(a[0]))):
            keystore_cli._report_partially_covered({"partially_covered_files": []})
            self.assertEqual(err, [])
            keystore_cli._report_partially_covered(
                {"partially_covered_files": ["tool/big\x1b[2Jname.exe"]}
            )
        text = "\n".join(err)
        self.assertIn("Not fully covered", text)
        self.assertIn("first 1 GiB", text)
        self.assertNotIn("\x1b", text)

    def test_both_command_lines_report_them(self):
        from pathlib import Path as _Path

        modules = _Path(keystore_cli.__file__).parent
        self.assertIn(
            "_report_partially_covered(result)", (modules / "keystore_cli.py").read_text()
        )
        main_cli = (modules / "crypt_cli.py").read_text(encoding="utf-8")
        self.assertIn('result.get("partially_covered_files")', main_cli)
        self.assertIn("Not fully covered", main_cli)


if __name__ == "__main__":
    unittest.main()
