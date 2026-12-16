#!/usr/bin/env python3
"""
gitlab#375 (monitor item): the OnlyKey challenge-response plugin reuses private
yubikey-manager HID helpers. This pins the exact symbols it depends on so a
dependency bump fails here, in CI, instead of at the user's keyboard -- and
checks that a missing symbol surfaces as a clear "unavailable with this
yubikey-manager version" error rather than an ImportError traceback.
"""

import importlib
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.plugins.hsm import onlykey_challenge_response as okp

SOURCE = Path(okp.__file__).read_text(encoding="utf-8")


class TestSymbolTableIsComplete(unittest.TestCase):
    def test_no_direct_ykman_import_bypasses_the_table(self):
        """Every ykman/yubikit use goes through _ykman_internal (listed in the table)."""
        direct = re.findall(
            r"^\s*from (ykman[\w.]*|yubikit[\w.]*) import (\w+)", SOURCE, flags=re.M
        )
        # _check_libs_available probes yubikit itself; everything else must use the table
        allowed = {("yubikit.core.otp", "OtpConnection"), ("yubikit.yubiotp", "YubiOtpSession")}
        table = set(okp._YKMAN_PRIVATE_SYMBOLS)
        for module, name in direct:
            self.assertIn((module, name), table | allowed, f"{module}.{name} not in the table")
        used = set(re.findall(r'_ykman_internal\("([\w.]+)", "(\w+)"', SOURCE))
        self.assertTrue(used, "no _ykman_internal() calls found")
        self.assertTrue(used <= table, used - table)


def _ykman_installed() -> bool:
    try:
        importlib.import_module("ykman.hid.base")
        importlib.import_module("yubikit.core")
        return True
    except Exception:
        return False


@unittest.skipUnless(_ykman_installed(), "yubikey-manager not installed")
class TestPinnedSymbolsExist(unittest.TestCase):
    def test_every_listed_symbol_imports(self):
        for module, name in okp._YKMAN_PRIVATE_SYMBOLS:
            if (
                ("macos" in module and sys.platform != "darwin")
                or ("windows" in module and sys.platform != "win32")
                or ("freebsd" in module and not sys.platform.startswith("freebsd"))
            ):
                continue  # platform modules import their native helpers
            with self.subTest(symbol=f"{module}.{name}"):
                self.assertTrue(hasattr(importlib.import_module(module), name))
        # the masquerade value itself (review): PID.YKS_OTP
        self.assertTrue(hasattr(importlib.import_module("yubikit.core").PID, "YKS_OTP"))


class TestMissingSymbolIsAClearError(unittest.TestCase):
    def test_missing_module_raises_unavailable_error(self):
        with mock.patch.dict(
            sys.modules, {"ykman": None, "ykman.hid": None, "ykman.hid.linux": None}
        ):
            with self.assertRaises(okp.OnlyKeyUnavailableError) as cm:
                okp._ykman_internal("ykman.hid.linux", "get_info")
        self.assertIn("unavailable with the installed yubikey-manager", str(cm.exception))
        self.assertIn("ykman.hid.linux.get_info", str(cm.exception))

    def test_unlisted_symbol_is_refused(self):
        with self.assertRaises(okp.OnlyKeyUnavailableError):
            okp._ykman_internal("os", "system")

    def test_missing_member_raises_unavailable_error(self):
        fake_mod = mock.MagicMock()
        fake_mod.PID = mock.MagicMock(spec=[])
        with mock.patch.dict(sys.modules, {"yubikit": fake_mod, "yubikit.core": fake_mod}):
            with self.assertRaises(okp.OnlyKeyUnavailableError) as cm:
                okp._ykman_internal("yubikit.core", "PID", "YKS_OTP")
        self.assertIn("PID.YKS_OTP", str(cm.exception))

    def test_slot_detection_without_yubikit_is_an_error_not_no_slot(self):
        plugin = okp.OnlykeyHSMPlugin()
        with mock.patch.dict(
            sys.modules, {"yubikit": None, "yubikit.core": None, "yubikit.core.otp": None}
        ):
            with self.assertRaises(okp.OnlyKeyUnavailableError) as cm:
                plugin._find_challenge_response_slot()
        self.assertIn("yubikit.core.otp.OtpConnection", str(cm.exception))

    def test_slot_detection_surfaces_the_unavailable_error(self):
        plugin = okp.OnlykeyHSMPlugin()
        # the yubikit symbols resolve, so the error under test is the one from
        # device selection (not the missing-library one covered above)
        with mock.patch.object(okp, "_ykman_internal", return_value=mock.MagicMock()):
            with mock.patch.object(
                plugin, "_select_device", side_effect=okp.OnlyKeyUnavailableError("select")
            ):
                with self.assertRaises(okp.OnlyKeyUnavailableError) as cm:
                    plugin._find_challenge_response_slot()
        self.assertEqual(str(cm.exception), "select")

    def test_identity_slot_detection_surfaces_the_install_hint(self):
        from openssl_encrypt.modules.identity_protection import IdentityKeyProtectionService

        svc = IdentityKeyProtectionService(hsm_type="onlykey")
        plugin = mock.MagicMock()
        plugin._find_challenge_response_slot.side_effect = okp.OnlyKeyUnavailableError("hint")
        with mock.patch.object(svc, "_get_hsm_plugin", return_value=plugin):
            from openssl_encrypt.modules.identity_protection import HSMNotAvailableError

            with self.assertRaises(HSMNotAvailableError) as cm:
                svc.detect_hsm_slot()
        self.assertIn("hint", str(cm.exception))

    def test_missing_attribute_raises_unavailable_error(self):
        fake = mock.MagicMock(spec=[])  # no attributes at all
        with mock.patch.dict(
            sys.modules, {"ykman": fake, "ykman.hid": fake, "ykman.hid.base": fake}
        ):
            with self.assertRaises(okp.OnlyKeyUnavailableError):
                okp._ykman_internal("ykman.hid.base", "OtpYubiKeyDevice")

    @unittest.skipUnless(sys.platform == "linux", "linux enumeration path")
    def test_enumeration_without_ykman_is_a_clear_error_not_a_traceback(self):
        plugin = okp.OnlykeyHSMPlugin()
        with mock.patch.dict(
            sys.modules, {"ykman": None, "ykman.hid": None, "ykman.hid.linux": None}
        ):
            with self.assertRaises(okp.OnlyKeyUnavailableError):
                plugin._list_onlykey_devices()


if __name__ == "__main__":
    unittest.main()
