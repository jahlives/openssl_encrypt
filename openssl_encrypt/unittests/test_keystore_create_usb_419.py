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


if __name__ == "__main__":
    unittest.main()
