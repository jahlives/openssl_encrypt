#!/usr/bin/env python3
"""
Regression tests for gitlab#372 — configuration templates (JSON and YAML) are
held to one schema, every shipped template passes it, and a template that
configures no key-derivation stage is refused.

Before the fix the YAML branch of ``load_template_file`` was a bare
``yaml.safe_load`` (no schema, no size/structure limits), the schema required
``pbkdf2_iterations`` although the shipped ``quick.json`` dropped it on purpose
(gitlab#271) -- so ``encrypt --template quick`` exited 1 -- and the schema had
no bounds for balloon/hkdf/randomx or the other hash stages the core honours.
"""

import contextlib
import glob
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from openssl_encrypt.modules import crypt_cli
from openssl_encrypt.modules.crypt_cli import (
    _template_configures_a_kdf_stage,
    get_template_config,
    load_template_file,
)
from openssl_encrypt.modules.json_validator import (
    JSONSecurityError,
    JSONValidationError,
    secure_template_loads,
    secure_template_validate,
)

PACKAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(crypt_cli.__file__)))
REPO_ROOT = Path(PACKAGE_DIR).parent
TEMPLATE_DIR = os.path.join(PACKAGE_DIR, "templates")


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                crypt_cli.main()
                code = 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


class TestShippedTemplatesPassTheSchema(unittest.TestCase):
    def test_every_shipped_json_template_validates(self):
        paths = sorted(glob.glob(os.path.join(TEMPLATE_DIR, "*.json")))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=os.path.basename(path)):
                with open(path) as f:
                    secure_template_loads(f.read())

    def test_shipped_templates_use_no_unapplied_hash_stage(self):
        # the core refuses rounds on stages it does not apply (gitlab#294); the
        # schema pins them to 0 and every shipped template must comply
        from openssl_encrypt.modules import crypt_core

        schema = json.loads(
            (REPO_ROOT / "openssl_encrypt" / "schemas" / "config_template_schema.json").read_text()
        )
        props = schema["properties"]["hash_config"]["properties"]
        for stage in getattr(crypt_core, "UNAPPLIED_HASH_STAGES", ()):
            self.assertIn(stage, props, f"{stage} must be pinned to 0 in the schema")
            self.assertEqual(props[stage]["maximum"], 0, stage)
        for path in glob.glob(os.path.join(TEMPLATE_DIR, "*.json")):
            with open(path) as f:
                cfg = json.load(f)["hash_config"]
            for stage in getattr(crypt_core, "UNAPPLIED_HASH_STAGES", ()):
                self.assertFalse(cfg.get(stage), f"{os.path.basename(path)} sets {stage}")

    def test_no_unshipped_yaml_twins_remain(self):
        # MANIFEST.in ships *.json only; the .yml twins were weaker and unreachable
        self.assertEqual(glob.glob(os.path.join(TEMPLATE_DIR, "*.yml")), [])
        self.assertEqual(glob.glob(os.path.join(TEMPLATE_DIR, "*.yaml")), [])

    def test_quick_template_loads_through_the_cli_loader(self):
        for name in ("quick", "standard", "paranoid"):
            with self.subTest(name=name):
                cfg = get_template_config(name)
                self.assertIn("hash_config", cfg)
                self.assertTrue(_template_configures_a_kdf_stage(cfg["hash_config"]))

    def test_encrypt_with_template_quick_succeeds_end_to_end(self):
        tmp = tempfile.mkdtemp(prefix="tmpl372-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        src = os.path.join(tmp, "in.txt")
        with open(src, "w") as f:
            f.write("template 372\n")
        enc = os.path.join(tmp, "in.enc")
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": "Quick-Template-372!long"}):
            code, _, err = _run_cli(
                ["encrypt", "-i", src, "-o", enc, "--template", "quick", "--force-password"]
            )
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.getsize(enc) > 0)


class TestSchemaBounds(unittest.TestCase):
    def _valid(self):
        return {
            "hash_config": {
                "argon2": {"enabled": True, "memory_cost": 65536, "time_cost": 3},
                "type": "id",
                "algorithm": "aes-gcm",
            }
        }

    def test_pbkdf2_is_optional(self):
        secure_template_validate(self._valid())

    def test_balloon_hkdf_randomx_are_bounded(self):
        for stage, bad in (
            ("balloon", {"enabled": True, "space_cost": 10**9}),
            ("balloon", {"enabled": True, "time_cost": 0}),
            ("hkdf", {"enabled": True, "algorithm": "md5"}),
            ("hkdf", {"enabled": True, "info": "x" * 300}),
            ("randomx", {"enabled": True, "mode": "turbo"}),
            ("randomx", {"enabled": True, "rounds": 0}),
            ("randomx", {"enabled": "yes"}),
        ):
            with self.subTest(stage=stage, bad=bad):
                cfg = self._valid()
                cfg["hash_config"][stage] = bad
                with self.assertRaises(JSONValidationError):
                    secure_template_validate(cfg)

    def test_extra_hash_stages_are_bounded(self):
        from openssl_encrypt.modules import crypt_core

        unapplied = set(getattr(crypt_core, "UNAPPLIED_HASH_STAGES", ()))
        for key in ("sha384", "sha224", "sha3_384", "sha3_224", "blake3", "shake128"):
            with self.subTest(key=key):
                cfg = self._valid()
                cfg["hash_config"][key] = -1
                with self.assertRaises(JSONValidationError):
                    secure_template_validate(cfg)
                cfg["hash_config"][key] = 10**9
                with self.assertRaises(JSONValidationError):
                    secure_template_validate(cfg)
                cfg["hash_config"][key] = 1000
                if key in unapplied:
                    # the core refuses rounds on a stage it does not apply: so does the schema
                    with self.assertRaises(JSONValidationError):
                        secure_template_validate(cfg)
                else:
                    secure_template_validate(cfg)

    def test_parsed_object_validation_applies_structure_limits(self):
        with self.assertRaises(JSONValidationError):
            secure_template_validate(["not", "a", "mapping"])
        deep = cur = {}
        for _ in range(40):
            cur["x"] = {}
            cur = cur["x"]
        cfg = self._valid()
        cfg["deep"] = deep
        with self.assertRaises(JSONSecurityError):
            secure_template_validate(cfg)


class TestYamlTemplatesAreValidated(unittest.TestCase):
    """YAML files go through the same schema as JSON (planted in a temp template dir)."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="tmpl372-dir-")
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)
        patcher = mock.patch.object(crypt_cli, "_template_dir", return_value=self.tmpdir)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _plant(self, name, data, raw=None):
        path = os.path.join(self.tmpdir, name + ".yml")
        with open(path, "w") as f:
            if raw is not None:
                f.write(raw)
            else:
                yaml.safe_dump(data, f)
        return name

    def _load(self, name):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                return load_template_file(name), err.getvalue()
            except SystemExit as exc:
                return exc, err.getvalue()

    def test_valid_yaml_template_loads(self):
        name = self._plant(
            "t372_ok",
            {
                "hash_config": {
                    "argon2": {"enabled": True, "memory_cost": 65536},
                    "type": "id",
                    "algorithm": "aes-gcm",
                }
            },
        )
        result, _ = self._load(name)
        self.assertIsInstance(result, dict)

    def test_yaml_template_violating_the_schema_is_refused(self):
        name = self._plant(
            "t372_bad",
            {
                "hash_config": {
                    "argon2": {"enabled": True, "memory_cost": 8},
                    "type": "id",
                    "algorithm": "aes-gcm",
                }
            },
        )
        result, err = self._load(name)
        self.assertIsInstance(result, SystemExit)
        self.assertIn("Invalid template YAML", err)

    def test_yaml_template_without_required_keys_is_refused(self):
        name = self._plant("t372_nokeys", {"hash_config": {"sha256": 1000}})
        result, err = self._load(name)
        self.assertIsInstance(result, SystemExit)

    def test_yaml_top_level_list_is_refused(self):
        name = self._plant("t372_list", [{"hash_config": {}}])
        result, err = self._load(name)
        self.assertIsInstance(result, SystemExit)

    def test_template_without_any_kdf_stage_is_refused_by_the_cli_loader(self):
        name = self._plant(
            "t372_nostage",
            {
                "hash_config": {
                    "argon2": {"enabled": False},
                    "scrypt": {"enabled": False},
                    "pbkdf2_iterations": 0,
                    "type": "id",
                    "algorithm": "aes-gcm",
                }
            },
        )
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit):
                get_template_config(name)
        self.assertIn("no key derivation stage", err.getvalue())

    def test_yaml_aliases_are_refused(self):
        bomb = "a: &a [x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a]\nhash_config: {type: id, algorithm: aes-gcm, argon2: {enabled: true}}\n"
        name = self._plant("t372_alias", None, raw=bomb)
        result, err = self._load(name)
        self.assertIsInstance(result, SystemExit)
        self.assertIn("anchors/aliases", err)

    def test_forbidden_hash_config_keys_are_refused(self):
        for key in ("derivation_config", "_is_from_decryption_metadata", "pbkdf2", "kdf_config"):
            with self.subTest(key=key):
                name = self._plant(
                    "t372_forbidden_" + key.strip("_"),
                    {
                        "hash_config": {
                            "argon2": {"enabled": True, "memory_cost": 65536},
                            "type": "id",
                            "algorithm": "aes-gcm",
                            key: {} if key != "_is_from_decryption_metadata" else True,
                        }
                    },
                )
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    with self.assertRaises(SystemExit):
                        get_template_config(name)
                self.assertIn("may not set", err.getvalue())

    def test_oversized_template_is_refused(self):
        name = self._plant(
            "t372_big", None, raw="hash_config: {}\n" + "#" * (1024 * 1024 + 10) + "\n"
        )
        result, err = self._load(name)
        self.assertIsInstance(result, SystemExit)
        self.assertIn("exceeds", err)


class TestKdfStagePredicate(unittest.TestCase):
    def test_pbkdf2_counts_as_a_stage_only_where_it_is_applied(self):
        from openssl_encrypt.modules import crypt_core

        applied_on_this_line = "pbkdf2" not in getattr(
            crypt_core, "UNAPPLIED_HASH_STAGES", ()
        ) and any("pbkdf2" in line and "def " in line for line in [""])
        # 1.5.x removed the PBKDF2 chain stage: a pbkdf2-only template is NOT stretched there
        if hasattr(crypt_core, "_check_removed_pbkdf2_stage") or not hasattr(
            crypt_core, "PBKDF2HMAC"
        ):
            self.assertFalse(_template_configures_a_kdf_stage({"pbkdf2_iterations": 600000}))
        else:
            self.assertTrue(_template_configures_a_kdf_stage({"pbkdf2_iterations": 1}))

    def test_predicate(self):
        self.assertTrue(_template_configures_a_kdf_stage({"sha256": 1}))
        self.assertTrue(_template_configures_a_kdf_stage({"balloon": {"enabled": True}}))
        self.assertFalse(_template_configures_a_kdf_stage({"balloon": {"enabled": "true"}}))
        self.assertFalse(_template_configures_a_kdf_stage({"pbkdf2_iterations": True}))
        self.assertEqual(
            crypt_cli._template_forbidden_keys({"derivation_config": {}, "_x": 1, "sha256": 1}),
            ["_x", "derivation_config"],
        )
        self.assertFalse(
            _template_configures_a_kdf_stage({"sha256": 0, "argon2": {"enabled": False}})
        )
        self.assertFalse(_template_configures_a_kdf_stage("nope"))


if __name__ == "__main__":
    unittest.main()
