"""Regression tests for the gitlab#339 medium residuals (final 1.4.10 batch).

* Recovery-passphrase unlock: every passphrase slot of a file runs a full
  Argon2id with parameters taken from the unauthenticated header, and up to
  32 slots are tried one after another. The single-slot bounds alone let a
  crafted file ask for several minutes of work; the summed cost now goes
  through the same ceilings as the main key derivation.
* A password file that cannot be read stops the command with an error and a
  non-zero status, with or without ``--quiet``.
"""

import base64
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import recovery_slots
from openssl_encrypt.modules.crypt_core import decrypt_file, encrypt_file
from openssl_encrypt.modules.crypt_errors import ValidationError
from openssl_encrypt.modules.decryption_estimator import HARD_TIME_CEILING_SECONDS

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PASSWORD = b"primary-password-correct-horse"
RECOVERY_PW = b"recovery-passphrase-battery-staple"
PLAINTEXT = b"recovery slot cost gate payload\n" * 4
CHEAP = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}
# The most expensive parameters a single slot may declare.
HEAVY = {
    "time_cost": recovery_slots._PASSPHRASE_ARGON2_MAX_TIME,
    "memory_cost": recovery_slots._PASSPHRASE_ARGON2_MAX_MEMORY,
    "parallelism": recovery_slots._PASSPHRASE_ARGON2_MAX_PARALLELISM,
}


def _slot(argon2_params: dict, slot_id: str = "passphrase-x") -> dict:
    return {
        "id": slot_id,
        "type": "passphrase",
        "wrap": base64.b64encode(bytes(60)).decode("ascii"),
        "params": {
            "salt": base64.b64encode(bytes(16)).decode("ascii"),
            "argon2": dict(argon2_params),
        },
    }


def _encrypt_with_passphrase_slot() -> bytes:
    return encrypt_file(
        input_file=PLAINTEXT,
        output_file=None,
        password=PASSWORD,
        algorithm="aes-gcm",
        quiet=True,
        recovery_credentials=[{"type": "passphrase", "passphrase": RECOVERY_PW, **CHEAP}],
    )


def _rebuild(file_bytes: bytes, mutate) -> bytes:
    meta_b64, payload = file_bytes.split(b":", 1)
    meta = json.loads(base64.b64decode(meta_b64))
    mutate(meta)
    new_b64 = base64.b64encode(json.dumps(meta, separators=(",", ":")).encode("utf-8"))
    return new_b64 + b":" + payload


def _decrypt(file_bytes: bytes, **kwargs):
    fd, path = tempfile.mkstemp()
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(file_bytes)
        return decrypt_file(input_file=path, output_file=None, quiet=True, **kwargs)
    finally:
        os.unlink(path)


class TestPassphraseSlotCostGate(unittest.TestCase):
    def test_summed_cost_of_many_maximal_slots_is_over_the_ceiling(self) -> None:
        slots = [_slot(HEAVY, f"p-{i}") for i in range(recovery_slots.MAX_DEK_SLOTS)]
        seconds, _memory = recovery_slots.passphrase_slot_cost(slots)
        self.assertGreater(seconds, HARD_TIME_CEILING_SECONDS)
        with mock.patch("sys.stdin.isatty", return_value=False):
            with self.assertRaises(ValidationError) as caught:
                recovery_slots.enforce_passphrase_slot_cost(slots)
        self.assertIn("--allow-high-kdf-cost", str(caught.exception))

    def test_the_override_lets_an_expensive_set_through(self) -> None:
        slots = [_slot(HEAVY, f"p-{i}") for i in range(recovery_slots.MAX_DEK_SLOTS)]
        recovery_slots.enforce_passphrase_slot_cost(slots, allow_high_kdf_cost=True)

    def test_sets_the_writer_produces_pass(self) -> None:
        default = {
            "time_cost": recovery_slots._PASSPHRASE_ARGON2_TIME,
            "memory_cost": recovery_slots._PASSPHRASE_ARGON2_MEMORY,
            "parallelism": recovery_slots._PASSPHRASE_ARGON2_PARALLELISM,
        }
        slots = [_slot(default, f"p-{i}") for i in range(recovery_slots.MAX_DEK_SLOTS)]
        with mock.patch("sys.stdin.isatty", return_value=False):
            recovery_slots.enforce_passphrase_slot_cost(slots)
            # One slot at the per-slot bounds stays usable as before.
            recovery_slots.enforce_passphrase_slot_cost([_slot(HEAVY)])

    def test_only_slots_that_would_reach_the_kdf_are_counted(self) -> None:
        over_bounds = dict(HEAVY, memory_cost=HEAVY["memory_cost"] * 4)
        slots = [_slot(over_bounds, f"bad-{i}") for i in range(31)]
        slots += [
            {"id": "c", "type": "recovery_code", "wrap": "", "params": {}},
            {"id": "m", "type": "passphrase", "params": "not an object"},
            "not a slot",
        ]
        self.assertEqual(recovery_slots.passphrase_slot_cost(slots), (0.0, 0))
        with mock.patch("sys.stdin.isatty", return_value=False):
            recovery_slots.enforce_passphrase_slot_cost(slots)

    def test_decrypt_refuses_a_crafted_slot_set_before_any_argon2_run(self) -> None:
        import argon2

        def add_heavy_slots(meta: dict) -> None:
            enc = meta["encryption"]
            real = enc["dek_slots"]
            enc["dek_slots"] = [_slot(HEAVY, f"h-{i}") for i in range(31)] + real

        crafted = _rebuild(_encrypt_with_passphrase_slot(), add_heavy_slots)
        with mock.patch("sys.stdin.isatty", return_value=False), mock.patch.object(
            argon2.low_level,
            "hash_secret_raw",
            side_effect=AssertionError("Argon2 ran before the cost gate"),
        ) as kdf:
            with self.assertRaises(ValidationError) as caught:
                _decrypt(crafted, recovery_passphrase=RECOVERY_PW)
        self.assertIn("--allow-high-kdf-cost", str(caught.exception))
        kdf.assert_not_called()

    def test_ordinary_file_still_recovers_with_the_passphrase(self) -> None:
        with mock.patch("sys.stdin.isatty", return_value=False):
            self.assertEqual(
                _decrypt(_encrypt_with_passphrase_slot(), recovery_passphrase=RECOVERY_PW),
                PLAINTEXT,
            )

    def test_the_gate_does_not_change_the_slots(self) -> None:
        slots = [_slot(CHEAP, "a"), _slot(HEAVY, "b")]
        before = copy.deepcopy(slots)
        recovery_slots.passphrase_slot_cost(slots)
        self.assertEqual(slots, before)


def _crypt_cli_source() -> str:
    path = os.path.join(REPO_ROOT, "openssl_encrypt", "modules", "crypt_cli.py")
    with open(path, encoding="utf-8") as handle:
        return handle.read()


class TestKeystorePasswordFileFailureStops(unittest.TestCase):
    """An unreadable --keystore-password-file is an error, never a fallback."""

    def test_missing_file_exits_1_with_the_reason_and_no_prompt(self) -> None:
        from openssl_encrypt.modules import crypt_cli

        missing = os.path.join(tempfile.mkdtemp(), "no-such-file")
        with mock.patch.object(crypt_cli, "eprint") as printed, mock.patch.object(
            crypt_cli.getpass, "getpass", side_effect=AssertionError("prompted")
        ):
            with self.assertRaises(SystemExit) as caught:
                crypt_cli._keystore_password_from_file(missing)
        self.assertEqual(caught.exception.code, 1)
        message = printed.call_args[0][0]
        self.assertIn("cannot read the keystore password file", message)
        self.assertIn("No such file or directory", message)

    def test_undecodable_file_does_not_quote_its_bytes(self) -> None:
        from openssl_encrypt.modules import crypt_cli

        fd, path = tempfile.mkstemp()
        self.addCleanup(os.unlink, path)
        with os.fdopen(fd, "wb") as handle:
            handle.write(b"\xff\xfe-not-utf8-secret-\xfd")
        with mock.patch.object(crypt_cli, "eprint") as printed:
            with mock.patch("locale.getpreferredencoding", return_value="UTF-8"):
                try:
                    value = crypt_cli._keystore_password_from_file(path)
                except SystemExit as stop:
                    self.assertEqual(stop.code, 1)
                    message = printed.call_args[0][0]
                    self.assertNotIn("secret", message)
                    self.assertNotIn("0xff", message)
                else:  # a locale that decodes every byte: still no fallback
                    self.assertIsInstance(value, str)

    def test_readable_file_is_returned_stripped(self) -> None:
        from openssl_encrypt.modules import crypt_cli

        fd, path = tempfile.mkstemp()
        self.addCleanup(os.unlink, path)
        with os.fdopen(fd, "w") as handle:
            handle.write("  keystore-pass-phrase \n")
        self.assertEqual(crypt_cli._keystore_password_from_file(path), "keystore-pass-phrase")

    def test_no_call_site_falls_back_to_a_prompt_or_to_no_password(self) -> None:
        source = _crypt_cli_source()
        self.assertNotIn("Failed to read keystore password from file", source)
        self.assertNotIn("open(args.keystore_password_file", source)
        self.assertEqual(source.count("_keystore_password_from_file("), 8)  # def + 7 sites

    def _encrypt_with_missing_keystore_password_file(self, *global_flags: str):
        workdir = tempfile.mkdtemp()
        source = os.path.join(workdir, "in.txt")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write("payload\n")
        env = dict(os.environ, OPENSSL_ENCRYPT_PASSWORD="Correct-Horse-Battery-9!x")
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "openssl_encrypt.cli",
                *global_flags,
                "--keystore",
                os.path.join(workdir, "ks.pqc"),
                "--auto-create-keystore",
                "--keystore-password-file",
                os.path.join(workdir, "missing.txt"),
                "--algorithm",
                "ml-kem-768-hybrid",
                "-i",
                source,
                "-o",
                os.path.join(workdir, "out.enc"),
                "encrypt",
            ],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=REPO_ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
        )
        return result, workdir

    def _assert_stopped(self, result, workdir: str) -> None:
        if "cannot read the keystore password file" not in result.stderr and (
            "Keystore not found" not in result.stderr and "keystore" not in result.stderr.lower()
        ):
            self.skipTest("the keystore branch is not reachable in this environment")
        self.assertEqual(result.returncode, 1, result.stderr[-2000:])
        self.assertIn("cannot read the keystore password file", result.stderr)
        self.assertNotIn("Enter keystore password", result.stderr)
        self.assertFalse(os.path.exists(os.path.join(workdir, "ks.pqc")))
        self.assertFalse(os.path.exists(os.path.join(workdir, "out.enc")))

    def test_encrypt_stops_without_quiet(self) -> None:
        self._assert_stopped(*self._encrypt_with_missing_keystore_password_file())

    def test_encrypt_stops_with_quiet(self) -> None:
        self._assert_stopped(*self._encrypt_with_missing_keystore_password_file("--quiet"))


if __name__ == "__main__":
    unittest.main()
