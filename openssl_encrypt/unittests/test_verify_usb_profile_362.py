#!/usr/bin/env python3
"""
Regression tests for gitlab#362 — ``verify-usb`` must verify with the security
profile the drive was created with, not always STANDARD.

The PBKDF2 fallback (used when no hash_config can be recovered) keys its
iteration count off the creator's profile, so verifying a HIGH_SECURITY or
PARANOID drive with a STANDARD creator derived the wrong key and reported a
good drive as tampered. The drive already records its profile in
``data/.workspace``; verification now reads it back, and ``--security-profile``
on ``verify-usb`` overrides it for drives created before the marker existed.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import (
    USBDriveCreator,
    USBSecurityProfile,
    resolve_recorded_security_profile,
    verify_usb_integrity,
)


class TestRecordedProfileResolution(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / USBDriveCreator.PORTABLE_DIR
        (self.root / "data").mkdir(parents=True)

    def _marker(self, payload):
        (self.root / "data" / ".workspace").write_text(payload, encoding="utf-8")

    def test_missing_marker_is_none(self):
        self.assertIsNone(resolve_recorded_security_profile(self.root))

    def test_recorded_profile_is_returned(self):
        self._marker(json.dumps({"security_profile": "high-security"}))
        self.assertEqual(
            resolve_recorded_security_profile(self.root), USBSecurityProfile.HIGH_SECURITY
        )

    def test_unknown_or_malformed_values_are_ignored(self):
        for payload in (
            '{"security_profile": "ultra"}',
            "not json",
            '{"security_profile": 7}',
            "[]",
        ):
            with self.subTest(payload=payload):
                self._marker(payload)
                self.assertIsNone(resolve_recorded_security_profile(self.root))

    def test_oversized_marker_is_ignored(self):
        self._marker(json.dumps({"security_profile": "paranoid", "pad": "x" * 70000}))
        self.assertIsNone(resolve_recorded_security_profile(self.root))


class TestVerifyUsesTheRightProfile(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / USBDriveCreator.PORTABLE_DIR
        (self.root / "data").mkdir(parents=True)

    def _verify(self, **kw):
        fake = mock.MagicMock()
        fake.verify_usb_integrity.return_value = {"status": "ok"}
        with mock.patch.object(usb_creator, "USBDriveCreator", return_value=fake) as cls:
            verify_usb_integrity(str(self.tmp), "pw", None, **kw)
        return cls.call_args[0][0] if cls.call_args[0] else cls.call_args[1]["security_profile"]

    def test_recorded_profile_is_used(self):
        (self.root / "data" / ".workspace").write_text(
            json.dumps({"security_profile": "paranoid"}), encoding="utf-8"
        )
        self.assertEqual(self._verify(), USBSecurityProfile.PARANOID)

    def test_explicit_override_wins(self):
        (self.root / "data" / ".workspace").write_text(
            json.dumps({"security_profile": "paranoid"}), encoding="utf-8"
        )
        self.assertEqual(
            self._verify(security_profile="high-security"), USBSecurityProfile.HIGH_SECURITY
        )

    def test_no_marker_and_no_override_is_standard(self):
        self.assertEqual(self._verify(), USBSecurityProfile.STANDARD)

    def test_invalid_override_is_refused(self):
        with self.assertRaises(ValueError):
            verify_usb_integrity(str(self.tmp), "pw", None, security_profile="ultra")


class TestGeneratedHelperUsesTheBoundedReader(unittest.TestCase):
    def test_template_reads_the_marker_through_resolve_recorded_security_profile(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            root = tmp / "portable"
            root.mkdir()
            USBDriveCreator()._create_transparent_encryption_helpers(root)
            source = (root / "crypt.py").read_text(encoding="utf-8")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertIn("resolve_recorded_security_profile(script_dir)", source)
        self.assertNotIn("marker_path.read_text", source)


class TestCliWiring(unittest.TestCase):
    def test_verify_usb_passes_the_option_and_create_usb_keeps_its_default(self):
        from openssl_encrypt.modules import crypt_cli

        src = Path(crypt_cli.__file__).read_text(encoding="utf-8")
        self.assertIn('security_profile=getattr(args, "security_profile", None)', src)
        self.assertIn('getattr(args, "security_profile", None) or "standard"', src)


if __name__ == "__main__":
    unittest.main()
