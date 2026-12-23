#!/usr/bin/env python3
"""
gitlab#341 / github#196: a file-independent report of which supported
algorithms this environment can actually run.

Background: a venv missing the locally built Threefish extension derived the
right key and then failed with the (deliberately generic) decryption error.
The decrypt path is correct and untouched; what was missing is an honest,
actionable catalogue. ``list-algorithms`` already printed a ✓/✗ per registered
algorithm, but the ✗ note named no package, there was no summary or exit
status, the JSON view dropped the ✗ information, HSM backends were invisible,
and ``check-argon2`` reported "NOT AVAILABLE" while Argon2 worked.

These tests simulate a missing library by blocking its import
(``sys.modules[name] = None``) and resetting the registry availability caches.
"""

import contextlib
import io
import json
import sys
import unittest
from unittest import mock

from openssl_encrypt.modules.registry import dependencies as deps
from openssl_encrypt.modules.registry.base import AlgorithmBase
from openssl_encrypt.modules.registry.cipher_registry import CipherRegistry
from openssl_encrypt.modules.registry.cli_helpers import (
    format_algorithm_help,
    validate_algorithm_name,
)
from openssl_encrypt.modules.registry.hash_registry import HashRegistry
from openssl_encrypt.modules.registry.kdf_registry import KDFRegistry
from openssl_encrypt.modules.registry.kem_registry import KEMRegistry
from openssl_encrypt.modules.registry.signature_registry import SignatureRegistry

REGISTRIES = {
    "ciphers": CipherRegistry.default(),
    "hashes": HashRegistry.default(),
    "kdfs": KDFRegistry.default(),
    "kems": KEMRegistry.default(),
    "signatures": SignatureRegistry.default(),
}
THREEFISH = ("threefish-512", "threefish-1024")


@contextlib.contextmanager
def _blocked(*module_names):
    """Make ``import <name>`` fail for the duration of the block."""
    saved = {m: sys.modules.get(m) for m in module_names}
    try:
        for m in module_names:
            sys.modules[m] = None
        deps.reset_probe_caches()
        yield
    finally:
        for m, old in saved.items():
            if old is None:
                sys.modules.pop(m, None)
            else:
                sys.modules[m] = old
        deps.reset_probe_caches()


def _run_cli(argv):
    """Run the CLI in-process; return (stdout, stderr, exit_code)."""
    from openssl_encrypt.modules import json_output
    from openssl_encrypt.modules.crypt_cli import main

    json_output.reset_emitted()
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with mock.patch("sys.argv", ["crypt.py"] + argv):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                main()
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    return out.getvalue(), err.getvalue(), code


# --------------------------------------------------------------------------- #
# 1. The dependency table
# --------------------------------------------------------------------------- #
class TestDependencyTable(unittest.TestCase):
    def test_entries_are_well_formed_and_unique(self):
        keys = [d.key for d in deps.DEPENDENCIES]
        self.assertEqual(len(keys), len(set(keys)), "duplicate dependency keys")
        for d in deps.DEPENDENCIES:
            with self.subTest(dep=d.key):
                self.assertTrue(d.import_name)
                self.assertTrue(d.package, "every dependency names its distribution package")
                self.assertTrue(d.install, "every dependency carries an install step")
                self.assertIn(d.kind, ("algorithm", "hsm"))
                if d.kind == "algorithm":
                    self.assertTrue(d.algorithms or d.categories)

    # Registry classes that memoize an availability probe but only depend on
    # hard requirements (``cryptography``) or in-tree code; they need no entry.
    CORE_BACKED = {"scrypt", "balloon", "hkdf"}

    def test_every_optional_algorithm_is_covered(self):
        """Any registry class with an availability probe maps to a dependency."""
        for cat, reg in REGISTRIES.items():
            for name in reg.list_names():
                cls = reg.get_class(name)
                optional = "_available" in vars(cls) or cat in ("kems", "signatures")
                if optional and name not in self.CORE_BACKED:
                    with self.subTest(category=cat, algorithm=name):
                        self.assertIsNotNone(
                            deps.dependency_for_algorithm(name, cat),
                            f"{name} has an optional dependency but no table entry",
                        )

    def test_table_algorithms_exist_in_registries(self):
        registered = {n for reg in REGISTRIES.values() for n in reg.list_names()}
        for d in deps.active_dependencies():
            for algo in d.algorithms:
                with self.subTest(dep=d.key, algorithm=algo):
                    self.assertIn(algo, registered)

    def test_threefish_and_hsm_entries(self):
        tf = deps.dependency_for_algorithm("threefish-1024", "ciphers")
        self.assertEqual(tf.package, "openssl-encrypt-threefish")
        self.assertIn("threefish_native", tf.install)
        hsm = {d.key for d in deps.DEPENDENCIES if d.kind == "hsm"}
        self.assertTrue({"yubikey-manager", "fido2", "python-pkcs11"} <= hsm)

    def test_probe_reports_a_missing_module(self):
        with _blocked("threefish_native"):
            st = deps.probe(deps.dependency_by_key("threefish_native"))
            self.assertFalse(st.available)
            self.assertIsNone(st.version)
        st = deps.probe(deps.dependency_by_key("blake3"))
        self.assertIsInstance(st.available, bool)


# --------------------------------------------------------------------------- #
# 2. The listing names the missing package and install step
# --------------------------------------------------------------------------- #
class TestListingText(unittest.TestCase):
    def test_missing_note_names_package_and_install_step(self):
        with _blocked("threefish_native"):
            text = format_algorithm_help("cipher")
        for algo in THREEFISH:
            self.assertIn(f"✗ {algo}", text)
        self.assertIn("openssl-encrypt-threefish", text)
        self.assertIn("pip install ./threefish_native", text)
        self.assertNotIn("(requires additional package)", text)

    def test_validate_message_names_package(self):
        with _blocked("threefish_native"):
            ok, msg = validate_algorithm_name("threefish-512", "cipher")
        self.assertFalse(ok)
        self.assertIn("openssl-encrypt-threefish", msg)

    def test_summary_counts(self):
        total = sum(len(reg.list_names()) for reg in REGISTRIES.values())
        with _blocked("threefish_native"):
            available, n_total, missing = deps.supported_algorithm_summary()
        self.assertEqual(n_total, total)
        self.assertEqual(available, total - len(THREEFISH) - self._other_missing(missing))
        for algo in THREEFISH:
            self.assertIn(algo, missing)

    @staticmethod
    def _other_missing(missing):
        return len([m for m in missing if m not in THREEFISH])


# --------------------------------------------------------------------------- #
# 3. CLI: sections, summary line, --check exit status
# --------------------------------------------------------------------------- #
class TestListAlgorithmsCli(unittest.TestCase):
    def test_text_has_libraries_hsm_and_summary(self):
        out, err, code = _run_cli(["list-algorithms"])
        self.assertEqual(code, 0)
        self.assertEqual(out, "", "human listing stays off stdout")
        self.assertIn("Libraries:", err)
        self.assertIn("HSM backends:", err)
        for lib in ("openssl-encrypt-threefish", "argon2-cffi", "openssl-encrypt-randomx"):
            self.assertIn(lib, err)
        for backend in ("yubikey-manager", "fido2", "python-pkcs11"):
            self.assertIn(backend, err)
        self.assertRegex(err, r"\d+ of \d+ supported algorithms available")

    def test_check_exits_nonzero_when_something_is_missing(self):
        with _blocked("threefish_native"):
            _, err, code = _run_cli(["list-algorithms", "--check"])
        self.assertEqual(code, 1)
        self.assertIn("threefish-1024", err)
        self.assertIn("pip install ./threefish_native", err)

    def test_check_passes_when_nothing_missing(self):
        available, total, missing = deps.supported_algorithm_summary()
        if missing:
            self.skipTest(f"environment lacks {missing}")
        _, _, code = _run_cli(["list-algorithms", "--check"])
        self.assertEqual(code, 0)

    def test_without_check_missing_is_not_an_error(self):
        with _blocked("threefish_native"):
            _, _, code = _run_cli(["list-algorithms"])
        self.assertEqual(code, 0)


# --------------------------------------------------------------------------- #
# 4. JSON views
# --------------------------------------------------------------------------- #
class TestJsonViews(unittest.TestCase):
    def _data(self, argv):
        out, err, code = _run_cli(argv)
        doc = json.loads(out)
        self.assertEqual(doc["status"], "ok", err[-300:])
        return doc["data"], code

    def test_list_algorithms_json_keeps_old_keys_and_adds_availability(self):
        from openssl_encrypt.modules.capabilities import _JSON_FIELDS

        with _blocked("threefish_native"):
            data, code = self._data(["list-algorithms", "--json"])
        self.assertEqual(code, 0)
        self.assertLessEqual(set(data), set(_JSON_FIELDS["list-algorithms"]))
        for key in ("ciphers", "hashes", "kdfs", "kems", "signatures"):
            self.assertIsInstance(data[key], list)
        tf = data["algorithms"]["ciphers"]["threefish-512"]
        self.assertFalse(tf["available"])
        self.assertEqual(tf["missing_dependency"]["package"], "openssl-encrypt-threefish")
        self.assertIn("install", tf["missing_dependency"])
        aes = data["algorithms"]["ciphers"]["aes-256-gcm"]
        self.assertTrue(aes["available"])
        self.assertIsNone(aes["missing_dependency"])
        self.assertIn("threefish_native", data["libraries"])
        self.assertFalse(data["libraries"]["threefish_native"]["available"])
        self.assertIn("yubikey-manager", data["hsm_backends"])
        self.assertEqual(set(data["summary"]), {"available", "total", "missing"})
        self.assertIn("threefish-512", data["summary"]["missing"])

    def test_list_algorithms_json_check_exit(self):
        with _blocked("threefish_native"):
            out, _, code = _run_cli(["list-algorithms", "--json", "--check"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["status"], "ok", "document is still emitted")

    def test_list_available_algorithms_libraries_carry_install_hints(self):
        out, _, code = _run_cli(["list-available-algorithms"])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        for key in ("threefish_native", "blake3", "argon2-cffi", "randomx", "liboqs"):
            self.assertIn(key, doc["libraries"])
            self.assertIn("install", doc["libraries"][key])
            self.assertIn("required_for", doc["libraries"][key])


# --------------------------------------------------------------------------- #
# 5. check-argon2 must agree with reality
# --------------------------------------------------------------------------- #
class TestCheckArgon2(unittest.TestCase):
    def test_check_argon2_support_matches_import_state(self):
        from openssl_encrypt.modules import crypt_core

        available, version, variants = crypt_core.check_argon2_support()
        self.assertEqual(available, crypt_core.ARGON2_AVAILABLE)
        if available:
            self.assertIsNotNone(version)
            self.assertIn("id", variants)

    def test_check_argon2_cli_agrees(self):
        from openssl_encrypt.modules import crypt_core

        out, _, code = _run_cli(["check-argon2", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)["data"]
        self.assertEqual(data["available"], crypt_core.ARGON2_AVAILABLE)


# --------------------------------------------------------------------------- #
# 6. The check-* commands and list-available-algorithms read the SAME table
# --------------------------------------------------------------------------- #
class TestSingleSourceOfTruth(unittest.TestCase):
    def test_check_argon2_regression_metadata_path(self):
        """Pre-fix, ``argon2`` was imported only in the metadata-fallback
        branch; a successful importlib.metadata lookup therefore raised
        NameError at ``argon2.low_level`` and the blanket handler returned
        ``(False, None, [])`` for a working Argon2. Pin the metadata path."""
        from openssl_encrypt.modules import crypt_core

        if not crypt_core.ARGON2_AVAILABLE:
            self.skipTest("argon2-cffi not installed")
        with mock.patch("importlib.metadata.version", return_value="9.9.9"):
            available, version, variants = crypt_core.check_argon2_support()
        self.assertTrue(available)
        self.assertEqual(version, "9.9.9")
        self.assertIn("id", variants)

    def test_check_pqc_hint_comes_from_table(self):
        liboqs = deps.dependency_by_key("liboqs")
        with mock.patch(
            "openssl_encrypt.modules.pqc.check_pqc_support", return_value=(False, None, [])
        ):
            out, err, code = _run_cli(["check-pqc"])
        self.assertEqual(code, 0)
        self.assertEqual(out, "", "human output stays off stdout")
        self.assertIn("NOT AVAILABLE", err)
        self.assertIn(liboqs.install, err)
        self.assertIn(liboqs.package, err)
        self.assertNotIn("pip install liboqs-python", err)

    def test_check_argon2_hint_comes_from_table(self):
        argon2 = deps.dependency_by_key("argon2-cffi")
        with mock.patch(
            "openssl_encrypt.modules.crypt_cli.check_argon2_support",
            return_value=(False, None, []),
        ):
            out, err, code = _run_cli(["check-argon2"])
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertIn("NOT AVAILABLE", err)
        self.assertIn(argon2.install, err)

    def test_list_available_algorithms_required_library_matches_table(self):
        """Every non-null ``required_library`` is a key of ``libraries`` and
        equals the table's verdict (the hand-written mapping used to miss
        whirlpool on 1.4.x: a listed library nothing pointed at)."""
        out, _, code = _run_cli(["list-available-algorithms"])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        libraries = set(doc["libraries"])
        checked = 0
        for cat in ("ciphers", "hashes", "kdfs", "kems", "signatures"):
            for name, entry in doc[cat].items():
                with self.subTest(category=cat, algorithm=name):
                    dep = deps.dependency_for_algorithm(name, cat)
                    expected = dep.key if dep is not None else None
                    self.assertEqual(entry["required_library"], expected)
                    if expected is not None:
                        self.assertIn(expected, libraries)
                        checked += 1
        self.assertGreater(checked, 0)


if __name__ == "__main__":
    unittest.main()
