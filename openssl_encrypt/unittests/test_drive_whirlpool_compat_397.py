#!/usr/bin/env python3
"""1.4.x: a drive with Whirlpool rounds that 1.4.9 made without the whirlpool module still opens.

Releases up to 1.4.9 silently put SHA-512 in the place of Whirlpool rounds
when the whirlpool module was missing; a drive created on such a machine was
sealed under that key and opened again there. The hash chain refuses the
substitution now (gitlab#294), which would have left such a drive unopenable
on the 1.4 line. Opening reproduces it, with a warning; creating a drive
never does (gitlab#397 / gitlab#399; maintainer rule: nothing 1.4.9 opens may
stop opening on 1.4.x).
"""

import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError

USB_PASSWORD = "Usb-397-Whirlpool-Password!"
CONFIG = {"sha256": 2, "whirlpool": 3}


@unittest.skipUnless(
    "whirlpool" in crypt_core.MULTI_HASH_PASSWORD_STAGES, "this line does not run whirlpool"
)
class TestWhirlpoolDriveFromAMachineWithoutTheModule(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = self.tmp / "usb"
        self.usb.mkdir()
        self.creator = usb_creator.USBDriveCreator()
        self.pw = usb_creator.SecureBytes(USB_PASSWORD.encode())

    def _create_as_1_4_9_did(self):
        """No whirlpool module: SHA-512 in its place, silently."""
        real = usb_creator.USBDriveCreator._hash_chain_key

        def substituting(creator, password, hash_config, salt, legacy_whirlpool_sha512=False):
            return real(creator, password, hash_config, salt, legacy_whirlpool_sha512=True)

        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False):
            with mock.patch.object(usb_creator.USBDriveCreator, "_hash_chain_key", substituting):
                with mock.patch.object(
                    usb_creator.USBDriveCreator, "_refuse_unrun_drive_stages"
                ), mock.patch.object(
                    # the manifest is a file encryption; it has its own gate today
                    self.creator,
                    "_create_hash_manifest",
                    return_value={"created": True},
                ):
                    with mock.patch.object(
                        self.creator, "_copy_openssl_encrypt_project", return_value={}
                    ):
                        self.creator.create_portable_usb(
                            str(self.usb), USB_PASSWORD, force=True, hash_config=dict(CONFIG)
                        )

    def _verify(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, dict(CONFIG))
        return result, err.getvalue()

    def test_the_substituted_key_is_another_key(self):
        salt = bytes(range(32))
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False):
            substituted = bytes(
                self.creator._hash_chain_key(
                    self.pw, dict(CONFIG), salt, legacy_whirlpool_sha512=True
                )
            )
            with self.assertRaises(Exception):
                self.creator._hash_chain_key(self.pw, dict(CONFIG), salt)
        if crypt_core.WHIRLPOOL_AVAILABLE:
            real = bytes(self.creator._hash_chain_key(self.pw, dict(CONFIG), salt))
            self.assertNotEqual(real, substituted)

    def test_such_a_drive_still_opens_without_the_module(self):
        self._create_as_1_4_9_did()
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False):
            result, err = self._verify()
        self.assertTrue(result["integrity_ok"], result)
        self.assertIn("SHA-512", err)
        self.assertIn("Re-create", err)

    def test_the_environment_is_not_touched(self):
        import os

        self._create_as_1_4_9_did()
        before = os.environ.get(crypt_core._WHIRLPOOL_FALLBACK_ENV)
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False):
            self._verify()
        self.assertEqual(os.environ.get(crypt_core._WHIRLPOOL_FALLBACK_ENV), before)

    def test_creating_never_substitutes(self):
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False):
            with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
                with self.assertRaises(USBCreationError):
                    self.creator.create_portable_usb(
                        str(self.usb), USB_PASSWORD, force=True, hash_config=dict(CONFIG)
                    )
            with self.assertRaises(USBCreationError):
                self.creator._derive_encryption_key(self.pw, dict(CONFIG), bytes(range(32)))

    @unittest.skipUnless(crypt_core.WHIRLPOOL_AVAILABLE, "needs the whirlpool module")
    def test_a_drive_made_with_the_module_is_unchanged(self):
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            self.creator.create_portable_usb(
                str(self.usb), USB_PASSWORD, force=True, hash_config=dict(CONFIG)
            )
        result, err = self._verify()
        self.assertTrue(result["integrity_ok"], result)
        self.assertNotIn("SHA-512", err)


if __name__ == "__main__":
    unittest.main()


class TestWhirlpoolFilesDecryptAsOn149(unittest.TestCase):
    """A FILE with Whirlpool rounds written on a system without the module (by a
    release up to 1.4.9: SHA-512 in its place) decrypts again without a
    setting, with a warning; writing stays refused (gitlab#294)."""

    def _config(self, **marker):
        config = {"whirlpool": 2, "sha256": 1}
        config.update(marker)
        return config

    def test_decryption_substitutes_with_a_warning(self):
        import contextlib
        import io

        salt = b"0123456789abcdef"
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False), mock.patch.dict(
            os.environ, {}, clear=False
        ):
            os.environ.pop("OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK", None)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                read = bytes(
                    crypt_core.multi_hash_password(
                        b"pw", salt, self._config(_is_from_decryption_metadata=True), quiet=True
                    )
                )
            self.assertIn("Whirlpool", err.getvalue())
            self.assertIn("1.4.9", err.getvalue())
            legacy = bytes(
                crypt_core.multi_hash_password(
                    b"pw", salt, self._config(), quiet=True, legacy_whirlpool_sha512=True
                )
            )
        self.assertEqual(read, legacy)

    def test_the_environment_variable_never_reaches_a_written_key(self):
        """gitlab#294's variable is honoured for decryption only: the rekey fast
        path's NEW key (decryption marker AND the deny marker) and a plain
        write are refused with it set."""
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False), mock.patch.dict(
            os.environ, {"OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK": "1"}
        ):
            with self.assertRaises(Exception):
                crypt_core.multi_hash_password(
                    b"pw",
                    b"0123456789abcdef",
                    self._config(
                        _is_from_decryption_metadata=True, _deny_dropped_stage_recovery=True
                    ),
                    quiet=True,
                )
            with self.assertRaises(Exception):
                crypt_core.multi_hash_password(
                    b"pw", b"0123456789abcdef", self._config(), quiet=True
                )

    def test_warning_is_printed_once_per_derivation(self):
        import contextlib
        import io

        config = self._config(_is_from_decryption_metadata=True)
        config["whirlpool"] = 25
        err = io.StringIO()
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False):
            os.environ.pop("OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK", None)
            with contextlib.redirect_stderr(err):
                crypt_core.multi_hash_password(b"pw", b"0123456789abcdef", config, quiet=True)
        self.assertEqual(err.getvalue().count("records Whirlpool rounds"), 1)

    def test_multi_hash_password_kept_its_timing_decorator(self):
        self.assertTrue(hasattr(crypt_core.multi_hash_password, "__wrapped__"))
        self.assertFalse(hasattr(crypt_core._whirlpool_sha512_substitution_allowed, "__wrapped__"))

    def test_writing_stays_refused(self):
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False):
            os.environ.pop("OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK", None)
            with self.assertRaises(Exception):
                crypt_core.multi_hash_password(
                    b"pw", b"0123456789abcdef", self._config(), quiet=True
                )
            with self.assertRaises(Exception):
                crypt_core.multi_hash_password(
                    b"pw",
                    b"0123456789abcdef",
                    self._config(
                        _is_from_decryption_metadata=True, _deny_dropped_stage_recovery=True
                    ),
                    quiet=True,
                )
