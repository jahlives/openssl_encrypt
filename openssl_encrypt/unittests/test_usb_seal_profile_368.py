#!/usr/bin/env python3
"""
Regression tests for gitlab#368 — the portable ``crypt.py`` seal/unlock key
derivation must not trust the drive's recorded security profile blindly.

``data/.workspace`` (the profile marker) and ``config/hash_config.json`` live
in the integrity-EXCLUDED subtree, so an evil maid can lower the recorded
profile and drop ``hash_config`` to make the next ``seal`` derive the vault
key at a weaker KDF setting. The helper now proves the derived key by
opening ``.integrity`` (sealed under the real key) and requires the profile
recorded inside it to match the one it derived with; any mismatch, missing
or unreadable integrity file, or wrong password refuses before the vault is
touched.
"""

import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules.portable_media.usb_creator import (
    USBDriveCreator,
    USBSecurityProfile,
)
from openssl_encrypt.modules.secure_memory import SecureBytes

PASSWORD = "unit-test-usb-master-password-368"


def _load_helper(script: Path):
    """exec the generated crypt.py without leaking its module-level side effects
    (sys.dont_write_bytecode, PYTHONDONTWRITEBYTECODE, the sys.path insert)."""
    saved_path = list(sys.path)
    saved_flag = sys.dont_write_bytecode
    saved_env = os.environ.get("PYTHONDONTWRITEBYTECODE")
    spec = importlib.util.spec_from_file_location(f"crypt_helper_368_{id(script)}", script)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_flag
        if saved_env is None:
            os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
        else:
            os.environ["PYTHONDONTWRITEBYTECODE"] = saved_env
    return module


class _DriveBase(unittest.TestCase):
    """A minimal PBKDF2-fallback drive sealed under HIGH_SECURITY."""

    PROFILE = USBSecurityProfile.HIGH_SECURITY

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / USBDriveCreator.PORTABLE_DIR
        self.root.mkdir()
        (self.root / "data").mkdir()
        self.creator = USBDriveCreator(self.PROFILE)
        self.creator._create_transparent_encryption_helpers(self.root)
        self.salt = self.creator._load_or_create_salt(self.root, create=True)
        key = self.creator._derive_encryption_key(
            SecureBytes(PASSWORD.encode("utf-8")), None, self.salt
        )
        self.creator._create_integrity_file(self.root, key, None)
        self._marker(self.PROFILE.value)
        self.helper = _load_helper(self.root / "crypt.py")
        self.env = mock.patch.dict(os.environ, {"CRYPT_PASSWORD": PASSWORD})
        self.env.start()
        self.addCleanup(self.env.stop)

    def _marker(self, profile_value):
        (self.root / "data" / ".workspace").write_text(
            json.dumps({"security_profile": profile_value}), encoding="utf-8"
        )

    def _load_key(self):
        saved = list(sys.path)
        try:
            return self.helper._load_workspace_key(self.root)
        finally:
            sys.path[:] = saved

    def _refused(self):
        with self.assertRaises(SystemExit) as cm, mock.patch.object(
            sys, "stderr", new_callable=lambda: __import__("io").StringIO()
        ) as fake_err:
            self._load_key()
        self.assertEqual(cm.exception.code, 1)
        return fake_err.getvalue()

    def _loaded_with_stderr(self):
        with mock.patch.object(
            sys, "stderr", new_callable=lambda: __import__("io").StringIO()
        ) as fake_err:
            creator, key = self._load_key()
        return creator, key, fake_err.getvalue()


class TestHonestDrive(_DriveBase):
    def test_honest_drive_derives_the_sealing_key(self):
        creator, key = self._load_key()
        self.assertEqual(creator.security_profile, self.PROFILE)
        self.assertEqual(creator._authenticated_security_profile(self.root, key), self.PROFILE)

    def test_fallback_iterations_differ_per_profile(self):
        """The downgrade is only meaningful if STANDARD derives a different key."""
        weak = USBDriveCreator(USBSecurityProfile.STANDARD)._derive_encryption_key(
            SecureBytes(PASSWORD.encode("utf-8")), None, self.salt
        )
        strong = self.creator._derive_encryption_key(
            SecureBytes(PASSWORD.encode("utf-8")), None, self.salt
        )
        self.assertNotEqual(bytes(weak), bytes(strong))


class TestTamperedDriveIsRefused(_DriveBase):
    def test_lowered_marker_is_refused(self):
        """The attack: marker says STANDARD -> weaker PBKDF2 -> key cannot open .integrity."""
        self._marker(USBSecurityProfile.STANDARD.value)
        msg = self._refused()
        self.assertIn("Refusing", msg)
        self.assertIn("tampered", msg)

    def test_removed_marker_is_refused(self):
        (self.root / "data" / ".workspace").unlink()
        self.assertIn("Refusing", self._refused())

    def test_missing_integrity_file_is_refused(self):
        (self.root / USBDriveCreator.INTEGRITY_FILE).unlink()
        self.assertIn("Refusing", self._refused())

    def test_corrupted_integrity_file_is_refused(self):
        path = self.root / USBDriveCreator.INTEGRITY_FILE
        blob = bytearray(path.read_bytes())
        blob[-1] ^= 0x01
        path.write_bytes(bytes(blob))
        self.assertIn("Refusing", self._refused())

    def test_integrity_symlink_is_refused(self):
        path = self.root / USBDriveCreator.INTEGRITY_FILE
        real = self.tmp / "elsewhere.integrity"
        path.rename(real)
        os.symlink(real, path)
        self.assertIn("Refusing", self._refused())

    def test_wrong_password_is_refused_without_echo(self):
        os.environ["CRYPT_PASSWORD"] = "not-the-password-368"
        msg = self._refused()
        self.assertIn("Refusing", msg)
        self.assertNotIn("not-the-password-368", msg)

    def test_authenticated_key_with_disagreeing_marker_adopts_the_sealed_profile(self):
        """The key is proven, so the sealed profile wins over the unauthenticated
        marker: a loud WARNING, not a refusal (review of gitlab#368)."""
        fake = USBSecurityProfile.PARANOID
        with mock.patch.object(
            USBDriveCreator, "_authenticated_security_profile", return_value=fake
        ):
            creator, key, msg = self._loaded_with_stderr()
        self.assertEqual(creator.security_profile, USBSecurityProfile.PARANOID)
        self.assertTrue(key)
        self.assertIn("WARNING", msg)
        self.assertIn("sealed with 'paranoid'", msg)
        self.assertIn("'high-security'", msg)

    def test_refusal_message_leads_with_the_password_hint(self):
        self._marker(USBSecurityProfile.STANDARD.value)
        self.assertIn("Check the password first", self._refused())


class TestLegacyIntegrityWithoutProfile(_DriveBase):
    def test_legacy_integrity_without_profile_field_still_unlocks(self):
        """A real .integrity sealed under the right key but without the
        security_profile member (pre-profile drives) is accepted silently."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key = self.creator._derive_encryption_key(
            SecureBytes(PASSWORD.encode("utf-8")), None, self.salt
        )
        nonce = os.urandom(self.creator.NONCE_LENGTH)
        blob = AESGCM(bytes(key)).encrypt(nonce, json.dumps({"version": "legacy"}).encode(), None)
        (self.root / USBDriveCreator.INTEGRITY_FILE).write_bytes(nonce + blob)
        creator, key, msg = self._loaded_with_stderr()
        self.assertEqual(creator.security_profile, self.PROFILE)
        self.assertTrue(key)
        self.assertEqual(msg, "")


class TestHashConfigDriveWithLoweredMarker(unittest.TestCase):
    """The realistic 1.5.x/1.4.x drive: create-usb always stores a hash_config, so
    the key does NOT depend on the profile. Lowering the marker then leaves the
    key valid and only the sealed-vs-marker profile disagrees: the helper must
    adopt the sealed profile and warn, never refuse."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / USBDriveCreator.PORTABLE_DIR
        (self.root / "data").mkdir(parents=True)
        (self.root / "config").mkdir()
        self.creator = USBDriveCreator(USBSecurityProfile.PARANOID)
        self.creator._create_transparent_encryption_helpers(self.root)
        salt = self.creator._load_or_create_salt(self.root, create=True)
        self.hash_config = {"sha256": 1000}
        (self.root / "config" / "hash_config.json").write_text(json.dumps(self.hash_config))
        key = self.creator._derive_encryption_key(
            SecureBytes(PASSWORD.encode("utf-8")), self.hash_config, salt
        )
        self.creator._create_integrity_file(self.root, key, self.hash_config)
        self.helper = _load_helper(self.root / "crypt.py")
        self.env = mock.patch.dict(os.environ, {"CRYPT_PASSWORD": PASSWORD})
        self.env.start()
        self.addCleanup(self.env.stop)

    def _load(self, marker_value):
        (self.root / "data" / ".workspace").write_text(
            json.dumps({"security_profile": marker_value}), encoding="utf-8"
        )
        with mock.patch.object(
            sys, "stderr", new_callable=lambda: __import__("io").StringIO()
        ) as fake_err:
            creator, key = self.helper._load_workspace_key(self.root)
        return creator, key, fake_err.getvalue()

    def test_honest_marker_is_silent(self):
        creator, key, msg = self._load("paranoid")
        self.assertEqual(creator.security_profile, USBSecurityProfile.PARANOID)
        self.assertEqual(msg, "")

    def test_lowered_marker_is_overridden_by_the_sealed_profile_with_a_warning(self):
        creator, key, msg = self._load("standard")
        self.assertEqual(creator.security_profile, USBSecurityProfile.PARANOID)
        self.assertTrue(key)
        self.assertIn("WARNING", msg)
        self.assertIn("sealed with 'paranoid'", msg)


if __name__ == "__main__":
    unittest.main()
