#!/usr/bin/env python3
"""
Regression tests for gitlab#324 — HMAC-SHA1 challenge-response pepper hardening.

Before the fix the YubiKey and OnlyKey plugins returned the raw 20-byte
HMAC-SHA1 response as ``hsm_pepper`` (no domain separation, no length
normalisation — the PIV plugin already HKDF-normalises) and always used the
first enumerated device, while file metadata recorded only the slot. With two
devices inserted the pepper silently came from whichever enumerated first.

The fix:

* ``openssl_encrypt.modules.hsm_cr_pepper`` — one helper shared by both
  plugins: the response is run through HKDF-SHA256 (salt = the challenge,
  fixed domain-separation label) into a 32-byte pepper when the caller
  requests ``pepper_derivation = "hkdf-sha256-v1"``; the legacy ``"raw"``
  derivation keeps every existing file decryptable.
* The derivation and the YubiKey serial are recorded under
  ``encryption.hsm_config`` and handed back to the plugin on decrypt, so the
  bound device is selected. More than one device without a usable binding is
  refused instead of silently using ``devices[0]``.
* Identity protection records the derivation too (new identities HKDF,
  existing identities raw).

The ykman / yubikit imports are mocked at ``sys.modules`` level like the
existing plugin tests, so these run without the hardware libraries.
"""

import base64
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from unittest.mock import MagicMock, patch

sys.modules.setdefault("ykman", MagicMock())
sys.modules.setdefault("ykman.device", MagicMock())
sys.modules.setdefault("yubikit", MagicMock())
sys.modules.setdefault("yubikit.core", MagicMock())
sys.modules.setdefault("yubikit.core.otp", MagicMock())
sys.modules.setdefault("yubikit.yubiotp", MagicMock())

from openssl_encrypt.modules import crypt_core  # noqa: E402
from openssl_encrypt.modules import hsm_cr_pepper  # noqa: E402
from openssl_encrypt.modules.crypt_core import (  # noqa: E402
    EncryptionAlgorithm,
    create_metadata_v5,
    create_metadata_v6,
    create_metadata_v8,
    decrypt_file,
    encrypt_file,
)
from openssl_encrypt.modules.hsm_cr_pepper import (  # noqa: E402
    CR_PEPPER_DERIVATION_HKDF_V1,
    CR_PEPPER_DERIVATION_RAW,
    CR_PEPPER_LENGTH,
    normalise_cr_pepper,
    requested_derivation,
    select_bound_device,
)
from openssl_encrypt.modules.plugin_system.plugin_base import (  # noqa: E402
    PluginSecurityContext,
)
from openssl_encrypt.plugins.hsm.onlykey_challenge_response import (  # noqa: E402
    OnlykeyHSMPlugin,
)
from openssl_encrypt.plugins.hsm.yubikey_challenge_response import (  # noqa: E402
    YubikeyHSMPlugin,
)

SALT = bytes(range(16))
# RFC 2202 HMAC-SHA1 test case 1: key = 0x0b * 20, data = "Hi There"
RESPONSE = bytes.fromhex("b617318655057264e28bc0b6fb378c8ef146be00")
# HKDF-SHA256(ikm=RESPONSE, salt=SALT, info=<label>, L=32) — the FORMAT.md vector
KAT_PEPPER = bytes.fromhex("1f99a1fa6a7c748ebec300885a8be622da5b1fff0c4d7b52e527d14972fcdf3d")

TEST_PASSWORD = b"hsm-cr-pepper-324-password"
BASIC_HASH_CONFIG = {"sha256": 10, "pbkdf2_iterations": 1000}


# --------------------------------------------------------------------------- #
# helper module
# --------------------------------------------------------------------------- #


class TestNormaliseCrPepper(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(CR_PEPPER_DERIVATION_RAW, "raw")
        self.assertEqual(CR_PEPPER_DERIVATION_HKDF_V1, "hkdf-sha256-v1")
        self.assertEqual(CR_PEPPER_LENGTH, 32)

    def test_raw_returns_the_response_unchanged(self):
        self.assertEqual(normalise_cr_pepper(RESPONSE, SALT, CR_PEPPER_DERIVATION_RAW), RESPONSE)

    def test_raw_rejects_a_response_that_is_not_an_hmac_sha1(self):
        for bad in (b"", b"\x01" * 19, b"\x01" * 21, b"\x01" * 32):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError):
                    normalise_cr_pepper(bad, SALT, CR_PEPPER_DERIVATION_RAW)

    def test_hkdf_known_answer(self):
        pepper = normalise_cr_pepper(RESPONSE, SALT, CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertEqual(pepper, KAT_PEPPER)
        self.assertEqual(len(pepper), CR_PEPPER_LENGTH)

    def test_hkdf_is_deterministic_and_differs_from_raw(self):
        a = normalise_cr_pepper(RESPONSE, SALT, CR_PEPPER_DERIVATION_HKDF_V1)
        b = normalise_cr_pepper(RESPONSE, SALT, CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertEqual(a, b)
        self.assertNotEqual(a[:20], RESPONSE)
        self.assertNotIn(RESPONSE, a)

    def test_hkdf_binds_the_challenge(self):
        a = normalise_cr_pepper(RESPONSE, SALT, CR_PEPPER_DERIVATION_HKDF_V1)
        b = normalise_cr_pepper(RESPONSE, b"\x00" * 16, CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertNotEqual(a, b)

    def test_hkdf_different_responses_give_different_peppers(self):
        a = normalise_cr_pepper(RESPONSE, SALT, CR_PEPPER_DERIVATION_HKDF_V1)
        b = normalise_cr_pepper(b"\x42" * 20, SALT, CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertNotEqual(a, b)

    def test_hkdf_rejects_a_response_that_is_not_an_hmac_sha1(self):
        with self.assertRaises(ValueError):
            normalise_cr_pepper(b"\x01" * 19, SALT, CR_PEPPER_DERIVATION_HKDF_V1)

    def test_unknown_derivation_is_refused(self):
        with self.assertRaises(ValueError):
            normalise_cr_pepper(RESPONSE, SALT, "hkdf-sha256-v2")
        with self.assertRaises(ValueError):
            normalise_cr_pepper(RESPONSE, SALT, None)


class TestRequestedDerivation(unittest.TestCase):
    def test_absent_means_raw(self):
        self.assertEqual(requested_derivation({}), CR_PEPPER_DERIVATION_RAW)

    def test_none_means_raw(self):
        self.assertEqual(
            requested_derivation({"pepper_derivation": None}), CR_PEPPER_DERIVATION_RAW
        )

    def test_known_values_pass_through(self):
        for value in (CR_PEPPER_DERIVATION_RAW, CR_PEPPER_DERIVATION_HKDF_V1):
            self.assertEqual(requested_derivation({"pepper_derivation": value}), value)

    def test_unknown_or_non_string_is_refused(self):
        for bad in ("hkdf", "HKDF-SHA256-V1", 1, b"raw", ["raw"]):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    requested_derivation({"pepper_derivation": bad})


class TestSelectBoundDevice(unittest.TestCase):
    def test_no_devices(self):
        with self.assertRaises(RuntimeError) as cm:
            select_bound_device([], None, "YubiKey")
        self.assertIn("No YubiKey device found", str(cm.exception))

    def test_single_device_without_binding(self):
        dev = object()
        self.assertEqual(select_bound_device([(dev, 111)], None, "YubiKey"), (dev, 111))

    def test_single_device_without_serial(self):
        dev = object()
        self.assertEqual(select_bound_device([(dev, None)], None, "OnlyKey"), (dev, None))

    def test_multiple_devices_without_binding_are_refused(self):
        with self.assertRaises(RuntimeError) as cm:
            select_bound_device([(object(), 111), (object(), 222)], None, "YubiKey")
        msg = str(cm.exception)
        self.assertIn("2 YubiKey devices", msg)
        self.assertIn("only the device", msg)

    def test_bound_serial_selects_the_matching_device(self):
        d1, d2 = object(), object()
        self.assertEqual(select_bound_device([(d1, 111), (d2, 222)], 222, "YubiKey"), (d2, 222))

    def test_bound_serial_absent_single_device_is_used(self):
        # fleet case: another device holding the same secret
        dev = object()
        self.assertEqual(select_bound_device([(dev, 111)], 999, "YubiKey"), (dev, 111))

    def test_bound_serial_absent_multiple_devices_are_refused(self):
        with self.assertRaises(RuntimeError) as cm:
            select_bound_device([(object(), 111), (object(), 222)], 999, "YubiKey")
        self.assertIn("999", str(cm.exception))

    def test_bound_serial_with_unreadable_serials(self):
        dev = object()
        self.assertEqual(select_bound_device([(dev, None)], 999, "YubiKey"), (dev, None))
        with self.assertRaises(RuntimeError):
            select_bound_device([(object(), None), (object(), None)], 999, "YubiKey")


# --------------------------------------------------------------------------- #
# YubiKey plugin
# --------------------------------------------------------------------------- #


def _ctx(plugin, **config):
    ctx = PluginSecurityContext(
        plugin_id=plugin.plugin_id, capabilities=plugin.get_required_capabilities()
    )
    ctx.config.update(config)
    return ctx


def _yk_device():
    device = MagicMock()
    cm = MagicMock()
    cm.__enter__ = MagicMock(return_value=MagicMock())
    cm.__exit__ = MagicMock(return_value=False)
    device.open_connection.return_value = cm
    return device


def _yk_entry(serial):
    """A ``(device, DeviceInfo)`` tuple as ykman.device.list_all_devices returns."""
    return (_yk_device(), SimpleNamespace(serial=serial))


class TestYubikeyPepperDerivation(unittest.TestCase):
    def _run(self, entries, response=RESPONSE, **config):
        plugin = YubikeyHSMPlugin()
        session = MagicMock()
        session.calculate_hmac_sha1.return_value = response
        with patch("ykman.device.list_all_devices", return_value=entries), patch(
            "yubikit.core.otp.OtpConnection"
        ), patch("yubikit.yubiotp.YubiOtpSession", return_value=session):
            result = plugin.get_hsm_pepper(SALT, _ctx(plugin, slot=1, **config))
        return result, session

    def test_hkdf_requested_returns_normalised_pepper_and_reports_binding(self):
        result, session = self._run(
            [_yk_entry(12345678)], pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1
        )
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["hsm_pepper"], KAT_PEPPER)
        self.assertEqual(result.data["pepper_derivation"], CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertEqual(result.data["device_serial"], 12345678)
        self.assertEqual(result.data["slot"], 1)
        session.calculate_hmac_sha1.assert_called_once_with(1, SALT)

    def test_legacy_request_returns_raw_response(self):
        result, _ = self._run([_yk_entry(12345678)])
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["hsm_pepper"], RESPONSE)
        self.assertEqual(result.data["pepper_derivation"], CR_PEPPER_DERIVATION_RAW)

    def test_unknown_derivation_is_an_error(self):
        result, session = self._run([_yk_entry(1)], pepper_derivation="hkdf-sha256-v9")
        self.assertFalse(result.success)
        session.calculate_hmac_sha1.assert_not_called()

    def test_short_response_is_refused(self):
        result, _ = self._run(
            [_yk_entry(1)], response=b"\x01" * 8, pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1
        )
        self.assertFalse(result.success)

    def test_bound_serial_selects_the_matching_device(self):
        first, second = _yk_entry(111), _yk_entry(222)
        result, _ = self._run(
            [first, second], pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1, device_serial=222
        )
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["device_serial"], 222)
        second[0].open_connection.assert_called_once()
        first[0].open_connection.assert_not_called()

    def test_two_devices_without_binding_are_refused(self):
        first, second = _yk_entry(111), _yk_entry(222)
        result, session = self._run([first, second])
        self.assertFalse(result.success)
        self.assertIn("device", result.message.lower())
        session.calculate_hmac_sha1.assert_not_called()
        first[0].open_connection.assert_not_called()
        second[0].open_connection.assert_not_called()

    def test_bound_serial_absent_single_device_is_used(self):
        result, _ = self._run(
            [_yk_entry(111)], pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1, device_serial=999
        )
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["device_serial"], 111)

    def test_bound_serial_absent_two_devices_are_refused(self):
        result, _ = self._run([_yk_entry(111), _yk_entry(222)], device_serial=999)
        self.assertFalse(result.success)

    def test_non_integer_bound_serial_is_refused(self):
        for bad in ("111", True, 1.5, -1):
            with self.subTest(value=bad):
                result, session = self._run([_yk_entry(111)], device_serial=bad)
                self.assertFalse(result.success)
                session.calculate_hmac_sha1.assert_not_called()

    def test_plain_device_entries_without_info_still_work(self):
        # older ykman returned bare devices, not (device, info) tuples
        device = _yk_device()
        result, _ = self._run([device], pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertTrue(result.success, result.message)
        self.assertIsNone(result.data["device_serial"])
        self.assertEqual(result.data["hsm_pepper"], KAT_PEPPER)

    def test_auto_detect_probes_the_bound_device(self):
        plugin = YubikeyHSMPlugin()
        first, second = _yk_entry(111), _yk_entry(222)
        session = MagicMock()
        session.get_config_state.return_value.is_configured.side_effect = lambda s: s == 2
        session.calculate_hmac_sha1.return_value = RESPONSE
        with patch("ykman.device.list_all_devices", return_value=[first, second]), patch(
            "yubikit.core.otp.OtpConnection"
        ), patch("yubikit.yubiotp.YubiOtpSession", return_value=session):
            result = plugin.get_hsm_pepper(
                SALT,
                _ctx(plugin, pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1, device_serial=222),
            )
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["slot"], 2)
        self.assertEqual(result.data["device_serial"], 222)
        first[0].open_connection.assert_not_called()


# --------------------------------------------------------------------------- #
# OnlyKey plugin
# --------------------------------------------------------------------------- #


class TestOnlykeyPepperDerivation(unittest.TestCase):
    def _run(self, devices, response=RESPONSE, **config):
        plugin = OnlykeyHSMPlugin()
        session = MagicMock()
        session.calculate_hmac_sha1.return_value = response
        with patch.object(plugin, "_list_onlykey_devices", return_value=devices), patch(
            "yubikit.yubiotp.YubiOtpSession", return_value=session
        ):
            result = plugin.get_hsm_pepper(SALT, _ctx(plugin, slot=1, **config))
        return result, session

    def test_hkdf_requested_returns_normalised_pepper(self):
        result, session = self._run([_yk_device()], pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["hsm_pepper"], KAT_PEPPER)
        self.assertEqual(result.data["pepper_derivation"], CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertIsNone(result.data["device_serial"])  # not exposed over the OTP protocol
        session.calculate_hmac_sha1.assert_called_once_with(1, SALT)

    def test_legacy_request_returns_raw_response(self):
        result, _ = self._run([_yk_device()])
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["hsm_pepper"], RESPONSE)
        self.assertEqual(result.data["pepper_derivation"], CR_PEPPER_DERIVATION_RAW)

    def test_unknown_derivation_is_an_error(self):
        result, session = self._run([_yk_device()], pepper_derivation="raw-v2")
        self.assertFalse(result.success)
        session.calculate_hmac_sha1.assert_not_called()

    def test_two_devices_are_refused_instead_of_using_the_first(self):
        d1, d2 = _yk_device(), _yk_device()
        result, session = self._run([d1, d2])
        self.assertFalse(result.success)
        self.assertIn("device", result.message.lower())
        session.calculate_hmac_sha1.assert_not_called()
        d1.open_connection.assert_not_called()
        d2.open_connection.assert_not_called()

    def test_low_level_call_refuses_two_devices(self):
        plugin = OnlykeyHSMPlugin()
        d1, d2 = _yk_device(), _yk_device()
        with patch.object(plugin, "_list_onlykey_devices", return_value=[d1, d2]), patch(
            "yubikit.yubiotp.YubiOtpSession"
        ):
            with self.assertRaises(RuntimeError):
                plugin._calculate_challenge_response(SALT, slot=1)
        d1.open_connection.assert_not_called()

    def test_slot_detection_refuses_two_devices(self):
        plugin = OnlykeyHSMPlugin()
        d1, d2 = _yk_device(), _yk_device()
        with patch.object(plugin, "_list_onlykey_devices", return_value=[d1, d2]), patch(
            "yubikit.yubiotp.YubiOtpSession"
        ):
            # gitlab#355: the ambiguity is reported as such, not as "no slot"
            with self.assertRaises(hsm_cr_pepper.HSMDeviceSelectionError):
                plugin._find_challenge_response_slot()
        d1.open_connection.assert_not_called()

    def test_cross_device_peppers_stay_identical(self):
        """Same secret on a YubiKey and an OnlyKey → same HKDF pepper (fleet decrypt)."""
        ok_result, _ = self._run([_yk_device()], pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1)
        yk = YubikeyHSMPlugin()
        session = MagicMock()
        session.calculate_hmac_sha1.return_value = RESPONSE
        with patch("ykman.device.list_all_devices", return_value=[_yk_entry(5)]), patch(
            "yubikit.core.otp.OtpConnection"
        ), patch("yubikit.yubiotp.YubiOtpSession", return_value=session):
            yk_result = yk.get_hsm_pepper(
                SALT, _ctx(yk, slot=1, pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1)
            )
        self.assertEqual(ok_result.data["hsm_pepper"], yk_result.data["hsm_pepper"])


# --------------------------------------------------------------------------- #
# metadata builders
# --------------------------------------------------------------------------- #


class TestMetadataBuildersRecordBinding(unittest.TestCase):
    def _build(self, builder, **kw):
        base = dict(
            salt=b"\x01" * 16,
            hash_config={"sha256": 1},
            original_hash="a" * 64,
            encrypted_hash="b" * 64,
            algorithm="aes-gcm",
            hsm_plugin_name="yubikey_hsm",
        )
        base.update(kw)
        return builder(**base)["encryption"]

    def test_binding_recorded_by_every_builder(self):
        for builder in (create_metadata_v5, create_metadata_v6, create_metadata_v8):
            with self.subTest(builder=builder.__name__):
                enc = self._build(
                    builder,
                    hsm_slot_used=1,
                    hsm_pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1,
                    hsm_device_serial=12345678,
                )
                self.assertEqual(
                    enc["hsm_config"],
                    {
                        "slot": 1,
                        "pepper_derivation": CR_PEPPER_DERIVATION_HKDF_V1,
                        "device_serial": 12345678,
                    },
                )

    def test_legacy_shape_unchanged_when_binding_absent(self):
        for builder in (create_metadata_v5, create_metadata_v6, create_metadata_v8):
            with self.subTest(builder=builder.__name__):
                enc = self._build(builder, hsm_slot_used=2)
                self.assertEqual(enc["hsm_config"], {"slot": 2})

    def test_derivation_without_slot_is_recorded(self):
        enc = self._build(create_metadata_v8, hsm_pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertEqual(enc["hsm_config"], {"pepper_derivation": CR_PEPPER_DERIVATION_HKDF_V1})

    def test_invalid_derivation_rejected(self):
        for bad in ("hkdf sha256", 1, "", "x" * 65, "HKDF-SHA256-V1"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    self._build(create_metadata_v8, hsm_slot_used=1, hsm_pepper_derivation=bad)

    def test_invalid_serial_rejected(self):
        for bad in (True, -1, "123", 2**63, 1.0):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    self._build(create_metadata_v8, hsm_slot_used=1, hsm_device_serial=bad)


# --------------------------------------------------------------------------- #
# encrypt / decrypt round trip through crypt_core
# --------------------------------------------------------------------------- #


class _RecordingHSMPlugin:
    """Stands in for a CR plugin: honours the requested derivation, records contexts."""

    plugin_id = "yubikey_hsm"
    name = "fake yubikey"

    def __init__(self, serial=12345678, legacy=False):
        self.serial = serial
        self.legacy = legacy
        self.contexts = []

    def initialize(self, config):
        return SimpleNamespace(success=True, message="")

    def get_hsm_pepper(self, salt, context):
        self.contexts.append(dict(context.config))
        if self.legacy:
            # an old plugin: raw response, no binding fields at all
            return SimpleNamespace(
                success=True, message="", data={"hsm_pepper": RESPONSE, "slot": 1}
            )
        derivation = requested_derivation(context.config)
        return SimpleNamespace(
            success=True,
            message="",
            data={
                "hsm_pepper": normalise_cr_pepper(RESPONSE, salt, derivation),
                "slot": 1,
                "pepper_derivation": derivation,
                "device_serial": self.serial,
            },
        )


class _RoundTripBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hsm324-")
        self.plain = os.path.join(self.tmp, "p.txt")
        self.enc = os.path.join(self.tmp, "p.txt.enc")
        self.dec = os.path.join(self.tmp, "p.txt.dec")
        with open(self.plain, "wb") as f:
            f.write(b"hsm cr pepper 324\n" * 32)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _encrypt(self, plugin, **kw):
        # a `legacy` plugin stands for a pre-gitlab#324 WRITER: the core neither
        # requests a derivation nor records a binding for it
        family = (
            frozenset() if getattr(plugin, "legacy", False) else crypt_core._CR_FAMILY_PLUGIN_IDS
        )
        with contextlib.redirect_stderr(io.StringIO()), mock.patch.object(
            crypt_core, "_CR_FAMILY_PLUGIN_IDS", family
        ):
            encrypt_file(
                input_file=self.plain,
                output_file=self.enc,
                password=TEST_PASSWORD,
                hash_config=dict(BASIC_HASH_CONFIG),
                quiet=True,
                algorithm=EncryptionAlgorithm.AES_GCM,
                hsm_plugin=plugin,
                **kw,
            )

    def _decrypt(self, plugin):
        with contextlib.redirect_stderr(io.StringIO()):
            decrypt_file(
                input_file=self.enc,
                output_file=self.dec,
                password=TEST_PASSWORD,
                quiet=True,
                hsm_plugin=plugin,
            )
        with open(self.dec, "rb") as f:
            return f.read()

    def _metadata(self):
        with open(self.enc, "rb") as f:
            return json.loads(base64.b64decode(f.read().split(b":", 1)[0]))

    def _rewrite_metadata(self, mutate):
        with open(self.enc, "rb") as f:
            head, rest = f.read().split(b":", 1)
        md = json.loads(base64.b64decode(head))
        mutate(md)
        with open(self.enc, "wb") as f:
            f.write(base64.b64encode(json.dumps(md).encode()) + b":" + rest)


class TestRoundTrip(_RoundTripBase):
    def test_encrypt_requests_hkdf_and_records_binding(self):
        plugin = _RecordingHSMPlugin()
        self._encrypt(plugin)
        self.assertEqual(plugin.contexts[0]["pepper_derivation"], CR_PEPPER_DERIVATION_HKDF_V1)
        hsm_config = self._metadata()["encryption"]["hsm_config"]
        self.assertEqual(hsm_config["pepper_derivation"], CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertEqual(hsm_config["device_serial"], 12345678)
        self.assertEqual(hsm_config["slot"], 1)

    def test_decrypt_hands_the_recorded_binding_to_the_plugin(self):
        self._encrypt(_RecordingHSMPlugin())
        plugin = _RecordingHSMPlugin()
        self.assertEqual(self._decrypt(plugin), b"hsm cr pepper 324\n" * 32)
        cfg = plugin.contexts[0]
        self.assertEqual(cfg["pepper_derivation"], CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertEqual(cfg["device_serial"], 12345678)
        self.assertEqual(cfg["slot"], 1)

    def test_legacy_file_decrypts_with_raw_derivation(self):
        # written by a plugin that knows nothing about the binding fields
        self._encrypt(_RecordingHSMPlugin(legacy=True))
        self.assertNotIn("pepper_derivation", self._metadata()["encryption"]["hsm_config"])
        plugin = _RecordingHSMPlugin()  # the fixed plugin reading the legacy file
        self.assertEqual(self._decrypt(plugin), b"hsm cr pepper 324\n" * 32)
        cfg = plugin.contexts[0]
        self.assertEqual(cfg["pepper_derivation"], CR_PEPPER_DERIVATION_RAW)
        self.assertNotIn("device_serial", cfg)

    def test_encrypt_round_trips_v14_and_legacy_formats(self):
        for fmt in (14, 9):
            with self.subTest(format_version=fmt):
                self._encrypt(_RecordingHSMPlugin(), format_version=fmt)
                self.assertEqual(self._decrypt(_RecordingHSMPlugin()), b"hsm cr pepper 324\n" * 32)

    def test_tampered_derivation_is_refused_before_the_device_is_asked(self):
        self._encrypt(_RecordingHSMPlugin())
        self._rewrite_metadata(
            lambda md: md["encryption"]["hsm_config"].__setitem__("pepper_derivation", "bogus")
        )
        plugin = _RecordingHSMPlugin()
        with self.assertRaises(Exception):
            self._decrypt(plugin)
        self.assertEqual(plugin.contexts, [])

    def test_tampered_serial_type_is_refused(self):
        self._encrypt(_RecordingHSMPlugin())
        self._rewrite_metadata(
            lambda md: md["encryption"]["hsm_config"].__setitem__("device_serial", "12345678")
        )
        plugin = _RecordingHSMPlugin()
        with self.assertRaises(Exception):
            self._decrypt(plugin)
        self.assertEqual(plugin.contexts, [])

    def test_file_info_shows_the_binding(self):
        self._encrypt(_RecordingHSMPlugin())
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.print_file_info(self.enc)
        out = err.getvalue()
        self.assertIn(CR_PEPPER_DERIVATION_HKDF_V1, out)
        self.assertIn("12345678", out)


# --------------------------------------------------------------------------- #
# identity protection
# --------------------------------------------------------------------------- #


class TestIdentityProtectionDerivation(unittest.TestCase):
    def test_config_round_trip_and_legacy_shape(self):
        from openssl_encrypt.modules.identity_protection import HSMProtectionConfig

        legacy = HSMProtectionConfig(hsm_type="yubikey", slot=1, challenge_salt=b"s" * 16)
        self.assertNotIn("pepper_derivation", legacy.to_dict())
        self.assertIsNone(HSMProtectionConfig.from_dict(legacy.to_dict()).pepper_derivation)

        new = HSMProtectionConfig(
            hsm_type="onlykey",
            slot=2,
            challenge_salt=b"s" * 16,
            pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1,
        )
        d = new.to_dict()
        self.assertEqual(d["pepper_derivation"], CR_PEPPER_DERIVATION_HKDF_V1)
        self.assertEqual(
            HSMProtectionConfig.from_dict(d).pepper_derivation, CR_PEPPER_DERIVATION_HKDF_V1
        )

    def test_new_cr_identities_record_hkdf(self):
        from openssl_encrypt.modules.identity_protection import (
            IdentityKeyProtectionService,
            ProtectionLevel,
        )

        for hsm_type in ("yubikey", "onlykey"):
            with self.subTest(hsm_type=hsm_type):
                svc = IdentityKeyProtectionService(hsm_type=hsm_type)
                with mock.patch.object(svc, "is_hsm_available", return_value=True):
                    protection = svc.create_protection_config(
                        ProtectionLevel.PASSWORD_AND_HSM, hsm_slot=1
                    )
                self.assertEqual(
                    protection.hsm_config.pepper_derivation, CR_PEPPER_DERIVATION_HKDF_V1
                )

    def _service_with_plugin(self, hsm_type, pepper):
        from openssl_encrypt.modules.identity_protection import IdentityKeyProtectionService

        svc = IdentityKeyProtectionService(hsm_type=hsm_type)
        plugin = MagicMock()
        plugin.plugin_id = f"{hsm_type}_hsm"
        plugin.initialize.return_value = SimpleNamespace(success=True, message="")
        plugin.get_hsm_pepper.return_value = SimpleNamespace(
            success=True, message="", data={"hsm_pepper": pepper, "slot": 1}
        )
        svc._hsm_plugin = plugin
        svc._hsm_checked = True
        return svc, plugin

    def test_hkdf_identity_requests_hkdf_and_accepts_32_bytes(self):
        from openssl_encrypt.modules.identity_protection import HSMProtectionConfig

        svc, plugin = self._service_with_plugin("yubikey", b"\x07" * 32)
        cfg = HSMProtectionConfig(
            hsm_type="yubikey",
            slot=1,
            challenge_salt=b"s" * 16,
            require_touch=False,
            pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1,
        )
        pepper = svc._get_hsm_pepper(cfg, "alice")
        self.assertEqual(bytes(pepper), b"\x07" * 32)
        ctx = plugin.get_hsm_pepper.call_args[0][1]
        self.assertEqual(ctx.config["pepper_derivation"], CR_PEPPER_DERIVATION_HKDF_V1)

    def test_legacy_identity_requests_raw_and_accepts_20_bytes_only(self):
        from openssl_encrypt.modules.identity_protection import (
            HSMNotAvailableError,
            HSMProtectionConfig,
        )

        cfg = HSMProtectionConfig(
            hsm_type="onlykey", slot=1, challenge_salt=b"s" * 16, require_touch=False
        )
        svc, plugin = self._service_with_plugin("onlykey", RESPONSE)
        self.assertEqual(bytes(svc._get_hsm_pepper(cfg, "alice")), RESPONSE)
        ctx = plugin.get_hsm_pepper.call_args[0][1]
        self.assertEqual(ctx.config["pepper_derivation"], CR_PEPPER_DERIVATION_RAW)

        svc, _ = self._service_with_plugin("onlykey", b"\x07" * 32)
        with self.assertRaises(HSMNotAvailableError):
            svc._get_hsm_pepper(cfg, "alice")

    def test_hkdf_identity_rejects_a_20_byte_pepper(self):
        from openssl_encrypt.modules.identity_protection import (
            HSMNotAvailableError,
            HSMProtectionConfig,
        )

        cfg = HSMProtectionConfig(
            hsm_type="yubikey",
            slot=1,
            challenge_salt=b"s" * 16,
            require_touch=False,
            pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1,
        )
        svc, _ = self._service_with_plugin("yubikey", RESPONSE)
        with self.assertRaises(HSMNotAvailableError):
            svc._get_hsm_pepper(cfg, "alice")


# --------------------------------------------------------------------------- #
# second review round
# --------------------------------------------------------------------------- #


class _MismatchPlugin(_RecordingHSMPlugin):
    """Reports hkdf-sha256-v1 but returns the raw 20-byte response (plugin bug)."""

    def get_hsm_pepper(self, salt, context):
        return SimpleNamespace(
            success=True,
            message="",
            data={
                "hsm_pepper": RESPONSE,
                "slot": 1,
                "pepper_derivation": CR_PEPPER_DERIVATION_HKDF_V1,
                "device_serial": 1,
            },
        )


class _ForeignPlugin(_RecordingHSMPlugin):
    """A non-family plugin that happens to use the same result keys for its own purposes."""

    plugin_id = "piv_hsm"
    name = "fake piv"

    def get_hsm_pepper(self, salt, context):
        self.contexts.append(dict(context.config))
        return SimpleNamespace(
            success=True,
            message="",
            data={
                "hsm_pepper": b"\x55" * 32,
                "slot": 1,
                "pepper_derivation": "hkdf-sha512-v1",
                "device_serial": "0123ABCD",
            },
        )


class TestSecondRound(_RoundTripBase):
    def test_derivation_length_mismatch_refused_on_encrypt(self):
        with self.assertRaises(Exception):
            self._encrypt(_MismatchPlugin())
        self.assertFalse(os.path.exists(self.enc))

    def test_foreign_plugin_binding_keys_are_ignored(self):
        self._encrypt(_ForeignPlugin())
        self.assertEqual(self._metadata()["encryption"]["hsm_config"], {"slot": 1})
        # and nothing of the contract is handed to it on decrypt either
        plugin = _ForeignPlugin()
        self.assertEqual(self._decrypt(plugin), b"hsm cr pepper 324\n" * 32)
        self.assertNotIn("pepper_derivation", plugin.contexts[0])

    def test_non_object_hsm_config_is_refused_cleanly(self):
        self._encrypt(_RecordingHSMPlugin())
        for bad in (["slot"], "slot", 7):
            with self.subTest(value=bad):
                self._rewrite_metadata(
                    lambda md, b=bad: md["encryption"].__setitem__("hsm_config", b)
                )
                plugin = _RecordingHSMPlugin()
                with self.assertRaises(Exception) as cm:
                    self._decrypt(plugin)
                self.assertEqual(plugin.contexts, [])
                self.assertNotIn("has no attribute", str(cm.exception))

    def test_null_hsm_config_is_refused_cleanly(self):
        # a JSON null is not a valid hsm_config; it must not crash the slot
        # resolver (the old `.get("hsm_config", {})` returned None for it) and
        # the AAD-bound metadata change is refused like any other tampering
        self._encrypt(_RecordingHSMPlugin(legacy=True))
        self._rewrite_metadata(lambda md: md["encryption"].__setitem__("hsm_config", None))
        plugin = _RecordingHSMPlugin()
        with self.assertRaises(Exception) as cm:
            self._decrypt(plugin)
        self.assertNotIn("has no attribute", str(cm.exception))
        self.assertNotIn("has no attribute", str(getattr(cm.exception, "details", "")))

    def test_file_info_sanitises_the_slot(self):
        self._encrypt(_RecordingHSMPlugin())
        self._rewrite_metadata(
            lambda md: md["encryption"]["hsm_config"].__setitem__("slot", "\x1b[1Ahidden")
        )
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.print_file_info(self.enc)
        self.assertNotIn("\x1b", err.getvalue())
        self.assertIn("hidden", err.getvalue())


class TestOnlykeyAutodetectRealMessages(unittest.TestCase):
    def test_autodetect_continues_past_a_rejected_slot_through_the_real_error_path(self):
        """The real rejection text contains 'button-press'; it must not abort the scan."""
        plugin = OnlykeyHSMPlugin()
        session = MagicMock()

        def calc(slot, challenge):
            if slot == 3:
                return RESPONSE
            raise Exception("No data")  # CommandRejectedError('No data')

        session.calculate_hmac_sha1.side_effect = calc
        with patch.object(plugin, "_list_onlykey_devices", return_value=[_yk_device()]), patch(
            "yubikit.yubiotp.YubiOtpSession", return_value=session
        ):
            result = plugin.get_hsm_pepper(
                SALT, _ctx(plugin, pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1)
            )
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["slot"], 3)
        self.assertEqual(result.data["hsm_pepper"], KAT_PEPPER)

    def test_autodetect_surfaces_a_locked_device_immediately(self):
        plugin = OnlykeyHSMPlugin()
        session = MagicMock()
        session.calculate_hmac_sha1.side_effect = Exception("device is locked")
        with patch.object(plugin, "_list_onlykey_devices", return_value=[_yk_device()]), patch(
            "yubikit.yubiotp.YubiOtpSession", return_value=session
        ):
            result = plugin.get_hsm_pepper(SALT, _ctx(plugin))
        self.assertFalse(result.success)
        self.assertIn("locked", result.message.lower())
        self.assertEqual(session.calculate_hmac_sha1.call_count, 1)

    def test_autodetect_surfaces_an_ambiguous_fleet_immediately(self):
        plugin = OnlykeyHSMPlugin()
        session = MagicMock()
        with patch.object(
            plugin, "_list_onlykey_devices", return_value=[_yk_device(), _yk_device()]
        ), patch("yubikit.yubiotp.YubiOtpSession", return_value=session):
            result = plugin.get_hsm_pepper(SALT, _ctx(plugin))
        self.assertFalse(result.success)
        self.assertIn("2 OnlyKey devices", result.message)
        session.calculate_hmac_sha1.assert_not_called()


class TestIntegrityAllowlistCoversTheHelper(unittest.TestCase):
    def test_protected_files_list_the_derivation_module_and_both_plugins(self):
        import openssl_encrypt

        allowlist = (
            Path(openssl_encrypt.__file__).parent / "integrity" / "protected_files.txt"
        ).read_text()
        for rel in (
            "openssl_encrypt/modules/hsm_cr_pepper.py",
            "openssl_encrypt/plugins/hsm/yubikey_challenge_response/__init__.py",
            "openssl_encrypt/plugins/hsm/onlykey_challenge_response/__init__.py",
        ):
            self.assertIn(rel, allowlist)


class TestIdentityPepperCacheIsWipeable(unittest.TestCase):
    def test_cached_pepper_is_a_bytearray_and_cleared(self):
        from openssl_encrypt.modules.identity_protection import (
            HSMProtectionConfig,
            IdentityKeyProtectionService,
        )

        svc = IdentityKeyProtectionService(hsm_type="yubikey")
        plugin = MagicMock()
        plugin.plugin_id = "yubikey_hsm"
        plugin.initialize.return_value = SimpleNamespace(success=True, message="")
        plugin.get_hsm_pepper.return_value = SimpleNamespace(
            success=True, message="", data={"hsm_pepper": b"\x07" * 32, "slot": 1}
        )
        svc._hsm_plugin = plugin
        svc._hsm_checked = True
        cfg = HSMProtectionConfig(
            hsm_type="yubikey",
            slot=1,
            challenge_salt=b"s" * 16,
            require_touch=False,
            pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1,
        )
        pepper = svc._get_hsm_pepper(cfg, "alice")
        self.assertEqual(pepper, b"\x07" * 32)
        self.assertIsInstance(svc._cached_pepper, bytearray)
        buf = svc._cached_pepper
        svc.clear_pepper_cache()
        self.assertIsNone(svc._cached_pepper)
        self.assertEqual(bytes(buf), b"\x00" * 32)


class _RawReportingPlugin(_RecordingHSMPlugin):
    """Family plugin that ignores the request and answers with the raw derivation."""

    def get_hsm_pepper(self, salt, context):
        return SimpleNamespace(
            success=True,
            message="",
            data={
                "hsm_pepper": RESPONSE,
                "slot": 1,
                "pepper_derivation": "raw",
                "device_serial": 1,
            },
        )


class _SilentPlugin(_RecordingHSMPlugin):
    """Family plugin that returns the HKDF pepper but reports no derivation."""

    def get_hsm_pepper(self, salt, context):
        return SimpleNamespace(
            success=True,
            message="",
            data={"hsm_pepper": normalise_cr_pepper(RESPONSE, salt, "hkdf-sha256-v1"), "slot": 1},
        )


class TestThirdRound(_RoundTripBase):
    def test_family_plugin_answering_raw_is_refused(self):
        with self.assertRaises(Exception):
            self._encrypt(_RawReportingPlugin())
        self.assertFalse(os.path.exists(self.enc))

    def test_family_plugin_reporting_nothing_is_refused(self):
        with self.assertRaises(Exception):
            self._encrypt(_SilentPlugin())
        self.assertFalse(os.path.exists(self.enc))

    def test_file_info_survives_a_non_object_hsm_config(self):
        self._encrypt(_RecordingHSMPlugin())
        self._rewrite_metadata(lambda md: md["encryption"].__setitem__("hsm_config", ["x"]))
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.print_file_info(self.enc)
        self.assertIn("yubikey", err.getvalue())

    def test_family_set_is_shared_with_the_compatibility_table(self):
        self.assertIn(crypt_core._CR_FAMILY_PLUGIN_IDS, crypt_core.HSM_COMPATIBLE_FAMILIES)
        self.assertIs(crypt_core._CR_FAMILY_PLUGIN_IDS, hsm_cr_pepper.CR_FAMILY_PLUGIN_IDS)


if __name__ == "__main__":
    unittest.main()
