#!/usr/bin/env python3
"""
Regression tests for gitlab#376 — built-in plugin trust is a per-line code fact.

The plugin manager's allow-list of built-in packages named ``steganography``
on both maintenance lines although that package ships on 1.4.x only, so on
1.5.x a directory planted under that name would have inherited built-in trust
(no signature, AST or TOCTOU gate). The list is now exactly the set of
packages this line ships, matched by exact on-disk name, and is pinned here
against the shipped tree: a drift is a test failure, never a runtime probe of
the very directory an attacker can write to.
"""

import inspect
import os
import shutil
import tempfile
import unittest

from openssl_encrypt.modules.plugin_system import plugin_manager as pm
from openssl_encrypt.modules.plugin_system.plugin_config import PluginConfigManager
from openssl_encrypt.modules.plugin_system.plugin_manager import (
    _BUILTIN_PLUGIN_PACKAGES,
    PluginManager,
)

PLUGINS_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(pm.__file__)), "..", "..", "plugins")
)


def _ships(name: str) -> bool:
    """A shipped plugin package: a directory with an ``__init__.py`` -- the loader's
    own definition (discover_plugins), and what every declared name has."""
    return os.path.isfile(os.path.join(PLUGINS_DIR, name, "__init__.py"))


@unittest.skipUnless(os.path.isdir(PLUGINS_DIR), "needs the shipped plugins tree")
class TestAllowListIsPinnedToTheShippedTree(unittest.TestCase):
    def test_every_declared_package_ships_on_this_line(self):
        for name in _BUILTIN_PLUGIN_PACKAGES:
            self.assertTrue(_ships(name), f"{name} is declared built-in but does not ship here")

    def test_steganography_is_declared_exactly_where_it_ships(self):
        """1.4.x ships it; 1.5.x only carries a stale __pycache__ tree (not a package)."""
        self.assertEqual("steganography" in _BUILTIN_PLUGIN_PACKAGES, _ships("steganography"))

    def test_names_are_exact_on_disk_spellings(self):
        for name in _BUILTIN_PLUGIN_PACKAGES:
            self.assertIn(name, os.listdir(PLUGINS_DIR))


class TestAllowListIsNotDerivedFromDisk(unittest.TestCase):
    def test_no_runtime_probe_of_the_plugins_directory(self):
        src = inspect.getsource(pm)
        for probe in (
            "_shipped_builtin_packages",
            "_SHIPPED_PLUGINS_DIR",
            "_package_ships_python_source",
        ):
            self.assertNotIn(probe, src)
        self.assertIsInstance(_BUILTIN_PLUGIN_PACKAGES, tuple)

    def test_is_builtin_consults_the_tuple_by_exact_name(self):
        src = inspect.getsource(PluginManager._is_builtin_plugin)
        self.assertIn("parts[0] in _BUILTIN_PLUGIN_PACKAGES", src)
        self.assertNotIn("casefold()", src)


class TestPlantedDirectories(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.mgr = PluginManager(config_manager=PluginConfigManager())
        self.mgr.builtin_plugin_root = os.path.realpath(self.root)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def _make(self, *parts):
        path = os.path.join(self.root, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("# plugin\n")
        return os.path.realpath(path)

    def test_declared_packages_are_builtin(self):
        for name in _BUILTIN_PLUGIN_PACKAGES:
            self.assertTrue(self.mgr._is_builtin_plugin(self._make(name, "p.py")), name)

    def test_steganography_follows_the_per_line_fact(self):
        self.assertEqual(
            self.mgr._is_builtin_plugin(self._make("steganography", "__init__.py")),
            "steganography" in _BUILTIN_PLUGIN_PACKAGES,
        )

    def test_variant_casing_of_a_shipped_name_is_not_builtin(self):
        for name in ("HSM", "Pepper", "KEYSERVER", "Hsm"):
            self.assertFalse(self.mgr._is_builtin_plugin(self._make(name, "p.py")), name)

    def test_kelvin_sign_lookalike_is_not_builtin(self):
        self.assertFalse(self.mgr._is_builtin_plugin(self._make("Keyserver", "p.py")))

    def test_undeclared_name_with_source_is_not_builtin(self):
        self.assertFalse(self.mgr._is_builtin_plugin(self._make("planted", "__init__.py")))
        self.assertFalse(self.mgr._is_builtin_plugin(self._make("planted", "deep", "mod.py")))


if __name__ == "__main__":
    unittest.main()
