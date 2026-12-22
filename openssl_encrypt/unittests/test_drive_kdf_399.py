#!/usr/bin/env python3
"""The portable drive's key was SHA-256(password || salt) (gitlab#399).

The drive key is derived with ``multi_hash_password``, which runs hash rounds
only and silently skips every other entry of the configuration. A drive made
with ``keystore create-usb --enable-argon2`` (reproduced on the released
v1.4.9) was therefore sealed under one SHA-256 of password and salt.

1. Creation refuses a configuration that asks for a stage the drive
   derivation does not run, or to which no stage applies.
2. Opening a drive that an earlier release made that way still works, with a
   warning that says what the key is worth.
"""

import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError

USB_PASSWORD = "Usb-399-Master-Password!"
SALT = bytes(range(32))
ARGON2 = {
    "enabled": True,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "type": 2,
    "rounds": 10,
}
OFF = {"enabled": False, "rounds": 0}
UNSTRETCHED = hashlib.sha256(USB_PASSWORD.encode() + SALT).digest()


def _keystore_cli_shape(**enabled):
    """The dict ``keystore create-usb`` builds: every name present, zeros and
    disabled sub-dicts for what was not asked for."""
    config = {name: 0 for name in ("sha512", "sha256", "sha3_256", "sha3_512", "blake2b")}
    config.update({name: 0 for name in ("sha384", "sha224", "shake128", "pbkdf2_iterations")})
    for name in ("argon2", "scrypt", "balloon", "hkdf"):
        config[name] = dict(OFF)
    config["type"] = "id"
    config.update(enabled)
    return config


class TestWhatTheDerivationRuns(unittest.TestCase):
    """Keeps MULTI_HASH_PASSWORD_STAGES in step with multi_hash_password."""

    PW = b"pw-399"
    CANDIDATES = (
        "sha512",
        "sha384",
        "sha256",
        "sha224",
        "sha3_512",
        "sha3_384",
        "sha3_256",
        "sha3_224",
        "blake2b",
        "blake2s",
        "blake3",
        "shake256",
        "shake128",
        "whirlpool",
        "argon2",
        "scrypt",
        "balloon",
        "hkdf",
        "randomx",
        "pbkdf2_iterations",
    )

    def _derive(self, config):
        return bytes(crypt_core.multi_hash_password(self.PW, SALT, config, quiet=True))

    def test_the_constant_is_what_changes_the_result(self):
        untouched = self._derive({})
        self.assertEqual(untouched, self.PW + SALT)
        runs = set()
        for name in self.CANDIDATES:
            try:
                changed = self._derive({name: 1}) != untouched
            except Exception:
                changed = True  # the stage was entered (an optional module is missing)
            if changed:
                runs.add(name)
        self.assertEqual(runs, set(crypt_core.MULTI_HASH_PASSWORD_STAGES))

    def test_a_kdf_sub_dict_changes_nothing(self):
        self.assertEqual(self._derive({"argon2": dict(ARGON2)}), self.PW + SALT)


class TestConfigurationRule(unittest.TestCase):
    rule = staticmethod(usb_creator.USBDriveCreator._unrun_drive_stages)

    def test_hash_rounds_are_fine(self):
        self.assertEqual(self.rule({"sha512": 600000}), ([], True))
        self.assertEqual(self.rule({"sha256": 2, "blake2b": {"rounds": 3}}), ([], True))
        self.assertEqual(self.rule(_keystore_cli_shape(sha512=1000)), ([], True))
        self.assertEqual(self.rule(None), ([], True))

    def test_metadata_entries_are_no_request(self):
        self.assertEqual(self.rule({"sha256": 2, "type": "id", "algorithm": "aes-gcm"}), ([], True))

    def test_enabled_kdfs_are_named(self):
        for name in ("argon2", "scrypt", "balloon", "hkdf", "randomx"):
            with self.subTest(kdf=name):
                self.assertEqual(self.rule({"sha256": 2, name: dict(ARGON2)}), ([name], True))
                self.assertEqual(self.rule({name: dict(ARGON2)}), ([name], False))
        self.assertEqual(
            self.rule(_keystore_cli_shape(argon2=dict(ARGON2), scrypt={"enabled": True})),
            (["argon2", "scrypt"], False),
        )

    def test_disabled_kdfs_and_zero_rounds_are_no_request(self):
        self.assertEqual(self.rule(_keystore_cli_shape()), ([], False))
        self.assertEqual(self.rule({"sha256": 2, "argon2": dict(OFF), "sha384": 0}), ([], True))

    def test_a_sub_dict_without_enabled_counts_by_its_rounds(self):
        self.assertEqual(self.rule({"sha256": 1, "scrypt": {"rounds": 2}}), (["scrypt"], True))
        self.assertEqual(self.rule({"sha256": 1, "scrypt": {"rounds": 0}}), ([], True))

    def test_hash_names_without_a_branch_and_pbkdf2(self):
        for name in ("sha384", "sha224", "sha3_384", "sha3_224", "blake2s", "shake128"):
            with self.subTest(name=name):
                self.assertEqual(self.rule({name: 100000}), ([name], False))
        self.assertEqual(
            self.rule({"sha256": 1, "pbkdf2_iterations": 100000}), (["pbkdf2_iterations"], True)
        )
        self.assertEqual(self.rule({"sha256": 1, "made-up": 5}), (["made-up"], True))

    def test_nothing_applies(self):
        self.assertEqual(self.rule({}), ([], False))
        self.assertEqual(self.rule({"sha256": 0, "type": "id"}), ([], False))

    def test_the_nested_shape(self):
        nested = {
            "derivation_config": {
                "hash_config": {"sha512": 3},
                "kdf_config": {"argon2": dict(ARGON2), "scrypt": dict(OFF)},
            }
        }
        self.assertEqual(self.rule(nested), (["argon2"], True))
        nested["derivation_config"]["kdf_config"]["argon2"] = dict(OFF)
        self.assertEqual(self.rule(nested), ([], True))
        # with the nested hash rounds present the flat ones are not read
        nested["sha256"] = 1000
        self.assertEqual(self.rule(nested), (["sha256"], True))

    def test_a_round_count_that_is_no_integer_is_not_dropped_quietly(self):
        """A supported stage with 5.0 or "5" rounds: the chain cannot run it.
        Reducing the configuration to what runs must not lose it without a word."""
        for odd in (5.0, "5", [5]):
            with self.subTest(value=odd):
                self.assertEqual(self.rule({"sha512": 1000, "sha256": odd}), (["sha256"], True))
                self.assertEqual(self.rule({"sha256": {"rounds": odd}}), (["sha256"], False))

    def test_values_that_are_no_numbers(self):
        self.assertEqual(self.rule({"sha256": True}), ([], True))
        self.assertEqual(self.rule({"sha256": 1, "sha384": "many"}), (["sha384"], True))
        self.assertEqual(self.rule({"sha256": 1, "sha384": None}), ([], True))
        self.assertEqual(self.rule("sha512"), ([], True))


class _Drive(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = self.tmp / "usb"
        self.usb.mkdir()
        self.creator = usb_creator.USBDriveCreator()
        self.portable = self.usb / self.creator.PORTABLE_DIR
        self.pw = usb_creator.SecureBytes(USB_PASSWORD.encode())

    def _create(self, hash_config, **kw):
        kw.setdefault("force", True)
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(
                str(self.usb), USB_PASSWORD, hash_config=hash_config, **kw
            )


class TestWhatIsStoredIsWhatRuns(_Drive):
    running = staticmethod(usb_creator.USBDriveCreator._running_drive_stages)

    def test_reduction(self):
        self.assertIsNone(self.running(None))
        self.assertEqual(self.running({"sha512": 5}), {"sha512": 5})
        self.assertEqual(self.running(_keystore_cli_shape(sha512=7)), {"sha512": 7})
        self.assertEqual(
            self.running({"blake2b": {"rounds": 2}, "sha256": True, "sha3_256": 0, "type": "id"}),
            {"blake2b": 2, "sha256": 1},
        )
        nested = {"derivation_config": {"hash_config": {"sha3_512": 4}}, "sha256": 9}
        self.assertEqual(self.running(nested), {"sha3_512": 4})

    def test_order_is_kept(self):
        """The stages run in the order of the configuration."""
        config = {"sha256": 2, "sha512": 3, "blake2b": 1}
        self.assertEqual(list(self.running(config)), ["sha256", "sha512", "blake2b"])
        self.assertEqual(
            list(self.running(dict(reversed(list(config.items()))))),
            ["blake2b", "sha512", "sha256"],
        )

    def test_the_key_is_the_same(self):
        full = _keystore_cli_shape(sha512=3, sha256=2)
        with contextlib.redirect_stderr(io.StringIO()):
            before = bytes(self.creator._derive_encryption_key(self.pw, dict(full), SALT))
        after = bytes(self.creator._derive_encryption_key(self.pw, self.running(full), SALT))
        self.assertEqual(before, after)

    def test_what_a_drive_stores(self):
        self._create(_keystore_cli_shape(sha512=3))
        stored = json.loads((self.portable / "config" / "hash_config.json").read_text())
        self.assertEqual({k: v for k, v in stored.items() if k != "type"}, {"sha512": 3})
        self.assertIsNotNone(self.creator._validated_drive_hash_config(stored))

    def test_rounds_a_drive_would_not_accept_back(self):
        too_many = usb_creator.USBDriveCreator._MAX_HASH_CONFIG_ROUNDS + 1
        with mock.patch.object(self.creator, "_derive_encryption_key") as derive:
            with self.assertRaises(USBCreationError) as ctx:
                self._create({"sha512": too_many})
        derive.assert_not_called()
        self.assertIn("could not be opened again", str(ctx.exception))

    def test_whirlpool_without_its_module(self):
        if "whirlpool" not in crypt_core.MULTI_HASH_PASSWORD_STAGES:
            self.skipTest("this line does not run whirlpool (it is refused as a name)")
        with mock.patch.object(crypt_core, "WHIRLPOOL_AVAILABLE", False):
            with self.assertRaises(USBCreationError) as ctx:
                self._create({"whirlpool": 2})
        self.assertIn("whirlpool", str(ctx.exception).lower())


class TestCreationRefuses(_Drive):
    def _refused(self, hash_config, *needles):
        with mock.patch.object(self.creator, "_derive_encryption_key") as derive:
            with self.assertRaises(USBCreationError) as ctx:
                self._create(hash_config)
        derive.assert_not_called()
        for needle in needles:
            self.assertIn(needle, str(ctx.exception))
        self.assertEqual(list(self.usb.iterdir()), [], "written before the refusal")

    def test_what_keystore_create_usb_enable_argon2_builds(self):
        self._refused(_keystore_cli_shape(argon2=dict(ARGON2)), "argon2", "--sha512-rounds")

    def test_every_kdf(self):
        for name in ("scrypt", "balloon", "hkdf", "randomx"):
            with self.subTest(kdf=name):
                self._refused({"sha256": 2, name: {"enabled": True, "rounds": 1}}, name)

    def test_hash_names_that_do_not_run(self):
        self._refused({"sha384": 100000}, "sha384")
        self._refused({"sha512": 10, "shake128": 5}, "shake128")

    def test_a_configuration_no_stage_applies_to(self):
        for config in ({}, _keystore_cli_shape(), {"sha256": 0}):
            with self.subTest(config=sorted(config)):
                self._refused(config, "single SHA-256")

    def test_a_round_count_that_is_no_integer(self):
        self._refused({"sha512": 1000, "sha256": 5.0}, "sha256")

    def test_blake3_without_the_module(self):
        with mock.patch.object(crypt_core, "BLAKE3_AVAILABLE", False):
            self._refused({"blake3": 2}, "blake3")
            self._refused({"sha256": 1, "blake3": {"rounds": 2}}, "BLAKE2b")

    def test_hash_rounds_create_a_drive_that_is_not_unstretched(self):
        result = self._create({"sha256": 2})
        self.assertTrue(result["success"])
        salt = (self.portable / "config" / "salt.bin").read_bytes()
        blob = (self.portable / ".integrity").read_bytes()
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        weak = hashlib.sha256(USB_PASSWORD.encode() + salt).digest()
        with self.assertRaises(InvalidTag):
            AESGCM(weak).decrypt(blob[:12], blob[12:], None)

    def test_no_configuration_is_still_the_pbkdf2_derivation(self):
        self.assertTrue(self._create(None)["success"])

    def test_the_manifest_configuration_is_not_judged_by_this_rule(self):
        """The manifest is encrypted like a file, with real KDF stages."""
        tiny = dict(ARGON2, time_cost=1, memory_cost=8192, parallelism=1, rounds=1)
        result = self._create(
            {"sha256": 2},
            manifest_password="Manifest-399-Password!",
            manifest_hash_config={"sha256": 2, "argon2": tiny},
        )
        self.assertTrue(result["success"])


class TestOpeningADriveMadeThatWay(_Drive):
    def _derive(self, config):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            key = bytes(self.creator._derive_encryption_key(self.pw, config, SALT))
        return key, err.getvalue()

    def test_the_key_is_the_one_the_drive_was_sealed_with(self):
        """Nobody is locked out: the derivation is what it was."""
        for config in (
            _keystore_cli_shape(argon2=dict(ARGON2)),
            {"argon2": dict(ARGON2)},
            {"sha384": 100000},
            {},
        ):
            with self.subTest(config=sorted(config)):
                key, err = self._derive(config)
                self.assertEqual(key, UNSTRETCHED)
                self.assertIn("WARNING", err)
                self.assertIn("single SHA-256", err)
                self.assertIn("gitlab#399", err)

    def test_the_warning_names_what_was_ignored(self):
        _key, err = self._derive(_keystore_cli_shape(argon2=dict(ARGON2)))
        self.assertIn("argon2", err)
        self.assertIn("Re-create", err)
        _key, err = self._derive({"sha256": 5, "scrypt": {"enabled": True}})
        self.assertIn("scrypt", err)
        self.assertNotIn("single SHA-256", err)  # the hash rounds do run

    def test_a_sound_configuration_is_quiet(self):
        key, err = self._derive({"sha256": 5})
        self.assertEqual(err, "")
        self.assertNotEqual(key, UNSTRETCHED)

    def test_the_warning_carries_nothing_of_the_values(self):
        hostile = {"sha256": 1, "argon2": {"enabled": True, "note": "\x1b[2J$(id) s3cret"}}
        _key, err = self._derive(hostile)
        self.assertNotIn("s3cret", err)
        self.assertNotIn("\x1b", err)

    def test_verify_opens_an_old_drive_and_warns(self):
        """A drive as v1.4.9 made it: created with the refusal out of the way."""
        config = _keystore_cli_shape(argon2=dict(ARGON2))
        with mock.patch.object(usb_creator.USBDriveCreator, "_refuse_unrun_drive_stages"):
            with contextlib.redirect_stderr(io.StringIO()):
                self._create(json.loads(json.dumps(config)))
        salt = (self.portable / "config" / "salt.bin").read_bytes()
        blob = (self.portable / ".integrity").read_bytes()
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        # the bug: the integrity seal opens with one SHA-256
        AESGCM(hashlib.sha256(USB_PASSWORD.encode() + salt).digest()).decrypt(
            blob[:12], blob[12:], None
        )
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = self.creator.verify_usb_integrity(
                str(self.usb), USB_PASSWORD, json.loads(json.dumps(config))
            )
        self.assertTrue(result["integrity_ok"], result)
        self.assertIn("NOT protected", err.getvalue())

    def test_re_creating_it_with_the_same_options_is_refused(self):
        config = _keystore_cli_shape(argon2=dict(ARGON2))
        with mock.patch.object(usb_creator.USBDriveCreator, "_refuse_unrun_drive_stages"):
            with contextlib.redirect_stderr(io.StringIO()):
                self._create(json.loads(json.dumps(config)))
        with self.assertRaises(USBCreationError) as ctx:
            self._create(json.loads(json.dumps(config)))
        self.assertIn("argon2", str(ctx.exception))


class TestKeystoreCommand(unittest.TestCase):
    """The command line that made such drives."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = self.tmp / "usb"
        self.usb.mkdir()
        (self.tmp / "pw").write_text(USB_PASSWORD, encoding="utf-8")

    def _run(self, *options):
        from openssl_encrypt.modules import keystore_cli

        argv = [
            "keystore_cli.py",
            "create-usb",
            "--password-file",
            str(self.tmp / "pw"),
            *options,
            str(self.usb),
        ]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", argv):
            with mock.patch.object(
                usb_creator.USBDriveCreator, "_copy_openssl_encrypt_project", return_value={}
            ):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    try:
                        code = keystore_cli.main()
                    except SystemExit as exc:
                        code = exc.code
        return code, out.getvalue() + err.getvalue()

    def test_enable_argon2_is_refused(self):
        code, text = self._run("--enable-argon2", "--argon2-rounds", "10")
        self.assertNotIn(code, (0, None), text)
        self.assertFalse((self.usb / "openssl_encrypt_portable" / ".integrity").exists())

    def test_hash_rounds_work_and_the_drive_opens_with_its_own_configuration(self):
        """gitlab#399 review: the keystore command builds an entry for every
        stage (switched-off KDF sub-dicts, zeros); stored like that, the
        drive's own reader rejected the configuration and derived with PBKDF2 -
        the drive did not open. What is stored is what runs."""
        code, text = self._run("--sha512-rounds", "3")
        self.assertIn(code, (0, None), text)
        portable = self.usb / "openssl_encrypt_portable"
        stored = json.loads((portable / "config" / "hash_config.json").read_text())
        self.assertEqual({k: v for k, v in stored.items() if k != "type"}, {"sha512": 3})
        creator = usb_creator.USBDriveCreator()
        # the drive's script and verify-usb read the configuration from the drive
        from_drive = creator._read_hash_config_from_integrity(portable, USB_PASSWORD)
        self.assertIsNotNone(from_drive)
        key = creator._derive_encryption_key(
            usb_creator.SecureBytes(USB_PASSWORD.encode()),
            from_drive,
            (portable / "config" / "salt.bin").read_bytes(),
        )
        self.assertIsNotNone(creator._authenticated_security_profile(portable, key))
        result = creator.verify_usb_integrity(str(self.usb), USB_PASSWORD)
        self.assertTrue(result["integrity_ok"], result)

    def test_the_default_message_names_what_runs(self):
        code, text = self._run()
        self.assertIn(code, (0, None), text)
        # gitlab#419: without a hash option the keystore tool records the
        # drive default of the main CLI (it used to run - and, since
        # gitlab#399, name - the PBKDF2 fallback).
        self.assertIn("sha512 x 600000", text)
        self.assertNotIn("PBKDF2", text)


if __name__ == "__main__":
    unittest.main()
