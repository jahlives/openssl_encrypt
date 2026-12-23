#!/usr/bin/env python3
"""
gitlab#342 / github#197: two plugin-loading defects found by the 2026-12-13
venv investigation.

1. ``plugins/hsm/fido2_pepper`` guarded its ``fido2`` imports but used the
   imported names in method annotations, which are evaluated at class
   definition -- so without ``fido2`` the module died with ``NameError``
   instead of loading and reporting "FIDO2 library not available".
2. The HSM auto-load in ``decrypt_file`` imported EVERY discovered plugin to
   find the one HSM plugin named in the file metadata; on 1.4.x that also
   re-registered the steganography plugin on every HSM decrypt ("already
   registered, replacing").
"""

import logging
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from openssl_encrypt.modules.crypt_core import _auto_load_hsm_plugin
from openssl_encrypt.modules.plugin_system.plugin_base import (
    BasePlugin,
    PluginResult,
    PluginType,
)
from openssl_encrypt.modules.plugin_system.plugin_config import PluginConfigManager
from openssl_encrypt.modules.plugin_system.plugin_manager import PluginManager

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestFido2PluginImportsWithoutFido2(unittest.TestCase):
    def test_module_imports_and_reports_missing_library(self):
        """Blocked in a child process so this interpreter's fido2 state is untouched."""
        code = r"""
import sys
for m in list(sys.modules):
    if m == "fido2" or m.startswith("fido2."):
        del sys.modules[m]
sys.modules["fido2"] = None  # import fido2 -> ImportError
import importlib
mod = importlib.import_module("openssl_encrypt.plugins.hsm.fido2_pepper")
print("FIDO2_AVAILABLE", mod.FIDO2_AVAILABLE)
plugin = mod.FIDO2HSMPlugin()
res = plugin.initialize({})
print("INIT_SUCCESS", res.success)
print("INIT_MESSAGE", res.message)
"""
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "PYTHONPATH": REPO_ROOT},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        self.assertIn("FIDO2_AVAILABLE False", proc.stdout)
        self.assertIn("INIT_SUCCESS False", proc.stdout)
        self.assertIn("FIDO2 library not available", proc.stdout)
        self.assertNotIn("NameError", proc.stderr)


class _StubManager:
    """Records load order; resolves the HSM plugin once a given file is loaded."""

    def __init__(self, discovered, provides=None):
        self._discovered = list(discovered)
        self._provides = provides or {}  # file -> (hsm name, plugin object)
        self.loaded = []
        self._found = {}

    def discover_plugins(self):
        return list(self._discovered)

    def load_plugin(self, file_path):
        self.loaded.append(file_path)
        if file_path in self._provides:
            name, plugin = self._provides[file_path]
            self._found[name] = plugin
        return PluginResult.success_result("ok")

    def get_hsm_plugin(self, name):
        return self._found.get(name)


class TestAutoLoadLoadsOnlyWhatIsNeeded(unittest.TestCase):
    PEPPER = "/pkg/plugins/pepper/__init__.py"
    STEGO = "/pkg/plugins/steganography/__init__.py"
    YUBI = "/pkg/plugins/hsm/yubikey_challenge_response/__init__.py"
    ONLY = "/pkg/plugins/hsm/onlykey_challenge_response/__init__.py"
    TELE = "/pkg/plugins/telemetry/__init__.py"
    USER_HSM = "/home/u/.openssl_encrypt/plugins/my_token.py"

    def test_hsm_candidates_first_and_early_stop(self):
        sentinel = object()
        mgr = _StubManager(
            [self.PEPPER, self.STEGO, self.YUBI, self.ONLY, self.TELE],
            provides={self.YUBI: ("yubikey_hsm", sentinel)},
        )
        plugin = _auto_load_hsm_plugin(mgr, "yubikey_hsm")
        self.assertIs(plugin, sentinel)
        # Only hsm/ candidates were touched, in order, and loading stopped at the match.
        self.assertEqual(mgr.loaded, [self.ONLY, self.YUBI])
        self.assertNotIn(self.STEGO, mgr.loaded)
        self.assertNotIn(self.PEPPER, mgr.loaded)

    def test_falls_back_to_other_directories(self):
        sentinel = object()
        mgr = _StubManager(
            [self.PEPPER, self.YUBI, self.USER_HSM],
            provides={self.USER_HSM: ("my_token", sentinel)},
        )
        plugin = _auto_load_hsm_plugin(mgr, "my_token")
        self.assertIs(plugin, sentinel)
        self.assertEqual(mgr.loaded[0], self.YUBI, "hsm/ candidates are tried first")
        self.assertIn(self.USER_HSM, mgr.loaded)

    def test_not_found_returns_none_after_all_candidates(self):
        mgr = _StubManager([self.PEPPER, self.YUBI, self.TELE])
        self.assertIsNone(_auto_load_hsm_plugin(mgr, "nonexistent_hsm"))
        self.assertEqual(sorted(mgr.loaded), sorted([self.PEPPER, self.YUBI, self.TELE]))


class _MiniPlugin(BasePlugin):
    def __init__(self, plugin_id="mini_plugin"):
        super().__init__(plugin_id=plugin_id, name="Mini", version="1.0")

    def get_plugin_type(self):
        return PluginType.HSM

    def get_required_capabilities(self):
        return set()

    def get_description(self):
        return "test plugin"

    def execute(self, context):
        return PluginResult.success_result("ok")


class _OtherPlugin(_MiniPlugin):
    pass


class TestRegisterPluginIdempotentForSameClass(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.manager = PluginManager(config_manager=PluginConfigManager(config_dir=self.tmp))

    def test_same_class_second_registration_is_a_quiet_no_op(self):
        first = self.manager._register_loaded_plugin(_MiniPlugin(), "/a/mini/__init__.py")
        logger = logging.getLogger("openssl_encrypt.modules.plugin_system.plugin_manager")
        with self.assertNoLogs(logger, level="WARNING"):
            second = self.manager._register_loaded_plugin(_MiniPlugin(), "/a/mini/stego_plugin.py")
        self.assertIs(second, first, "the existing registration is kept")
        self.assertEqual(len(self.manager.plugins), 1)

    def test_different_class_under_same_id_still_warns_and_replaces(self):
        self.manager._register_loaded_plugin(_MiniPlugin(), "/a/mini/__init__.py")
        logger = logging.getLogger("openssl_encrypt.modules.plugin_system.plugin_manager")
        with self.assertLogs(logger, level="WARNING") as cm:
            self.manager._register_loaded_plugin(_OtherPlugin(), "/b/other.py")
        self.assertTrue(any("already registered" in m for m in cm.output))
        self.assertIsInstance(self.manager.plugins["mini_plugin"].plugin, _OtherPlugin)


if __name__ == "__main__":
    unittest.main()
