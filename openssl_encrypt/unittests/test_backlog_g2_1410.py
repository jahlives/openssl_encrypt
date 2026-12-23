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
import re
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


def _is_14_line() -> bool:
    """The 1.4 line keeps 1.4.9's prompt after an unreadable keystore password file."""
    from openssl_encrypt.modules import pqc as pqc_module

    return hasattr(pqc_module, "W24_AES_GCM_ALIAS_LABELS")


def _crypt_cli_source() -> str:
    path = os.path.join(REPO_ROOT, "openssl_encrypt", "modules", "crypt_cli.py")
    with open(path, encoding="utf-8") as handle:
        return handle.read()


class TestKeystorePasswordFileFailureStops(unittest.TestCase):
    """An unreadable --keystore-password-file is an error, never a fallback."""

    def test_missing_file_exits_1_with_the_reason_and_no_prompt(self) -> None:
        from openssl_encrypt.modules import crypt_cli, crypt_utils

        missing = os.path.join(tempfile.mkdtemp(), "no-such-file")
        if _is_14_line():
            from types import SimpleNamespace

            # 1.4.9 warned and prompted; a run that worked there keeps working
            with mock.patch.object(crypt_cli, "eprint") as printed, mock.patch.object(
                crypt_cli.getpass, "getpass", return_value="typed-in"
            ) as prompt:
                value = crypt_cli._keystore_password_from_file(
                    missing, SimpleNamespace(quiet=False)
                )
            self.assertEqual(value, "typed-in")
            prompt.assert_called_once_with("Enter keystore password: ")
            message = printed.call_args[0][0]
            self.assertTrue(message.startswith("Warning: cannot read the keystore password file"))
            # under --quiet 1.4.9 went on without a password and failed mutely
            with mock.patch.object(crypt_cli, "eprint") as printed, mock.patch.object(
                crypt_cli.getpass, "getpass", side_effect=AssertionError("prompted")
            ):
                with self.assertRaises(SystemExit) as caught:
                    crypt_cli._keystore_password_from_file(missing, SimpleNamespace(quiet=True))
            self.assertEqual(caught.exception.code, 1)
            self.assertIn("cannot read the keystore password file", printed.call_args[0][0])
            return
        with mock.patch.object(crypt_utils, "eprint") as printed, mock.patch.object(
            crypt_cli.getpass, "getpass", side_effect=AssertionError("prompted")
        ):
            with self.assertRaises(SystemExit) as caught:
                crypt_cli._keystore_password_from_file(missing)
        self.assertEqual(caught.exception.code, 1)
        message = printed.call_args[0][0]
        self.assertIn("cannot read the keystore password file", message)
        self.assertIn("No such file or directory", message)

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
        # Skipped only when this environment states that it cannot run the
        # algorithm at all; a run that went on without a keystore password and
        # failed for another reason is a failure of this test, not a skip.
        if "cannot read the keystore password file" not in result.stderr and re.search(
            r"liboqs|not available|not supported|unsupported algorithm", result.stderr, re.I
        ):
            self.skipTest("ML-KEM is not available in this environment")
        self.assertEqual(result.returncode, 1, result.stderr[-2000:])
        self.assertIn("cannot read the keystore password file", result.stderr)
        self.assertNotIn("Enter keystore password", result.stderr)
        self.assertFalse(os.path.exists(os.path.join(workdir, "ks.pqc")))
        self.assertFalse(os.path.exists(os.path.join(workdir, "out.enc")))

    def test_encrypt_stops_without_quiet(self) -> None:
        result, workdir = self._encrypt_with_missing_keystore_password_file()
        if _is_14_line():
            # as on 1.4.9: a warning, then the prompt (which finds no terminal
            # here and ends the run); the reason is the sanitised one
            if "cannot read the keystore password file" not in result.stderr and re.search(
                r"liboqs|not available|not supported|unsupported algorithm", result.stderr, re.I
            ):
                self.skipTest("ML-KEM is not available in this environment")
            self.assertIn("Warning: cannot read the keystore password file", result.stderr)
            self.assertNotIn("Failed to read keystore password from file", result.stderr)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(workdir, "out.enc")))
            return
        self._assert_stopped(result, workdir)

    def test_encrypt_stops_with_quiet(self) -> None:
        self._assert_stopped(*self._encrypt_with_missing_keystore_password_file("--quiet"))

    def test_a_quiet_decrypt_goes_on_without_the_password_on_the_14_line(self) -> None:
        """1.4.9 let a quiet decryption continue with no keystore password."""
        from types import SimpleNamespace

        from openssl_encrypt.modules import crypt_cli

        if not _is_14_line():
            self.skipTest("the 1.5 line stops at every reader")
        missing = os.path.join(tempfile.mkdtemp(), "no-such-file")
        with mock.patch.object(crypt_cli, "eprint") as printed, mock.patch.object(
            crypt_cli.getpass, "getpass", side_effect=AssertionError("prompted")
        ):
            value = crypt_cli._keystore_password_from_file(
                missing, SimpleNamespace(quiet=True), decrypting=True
            )
        self.assertIsNone(value)
        message = printed.call_args[0][0]
        self.assertTrue(message.startswith("Warning: cannot read the keystore password file"))
        # the three decrypt readers say so; the four encrypt readers do not
        self.assertEqual(_crypt_cli_source().count("args, decrypting=True\n"), 3)

    def test_a_quiet_decrypt_of_a_file_that_needs_no_keystore_key(self) -> None:
        """Whole command: the 1.4 line decrypts, the 1.5 line stops with the reason."""
        workdir = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, workdir, True)
        plain = os.path.join(workdir, "p.txt")
        with open(plain, "w", encoding="utf-8") as handle:
            handle.write("quiet keystore password file\n")
        enc, out = os.path.join(workdir, "p.enc"), os.path.join(workdir, "p.out")
        password = "Str0ng!Pass#Phrase-1410-xyz"
        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)

        def run(*argv: str):
            return subprocess.run(
                [sys.executable, "-m", "openssl_encrypt.cli", *argv],
                capture_output=True,
                text=True,
                timeout=300,
                cwd=REPO_ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
            )

        made = run(
            "encrypt",
            "-i",
            plain,
            "-o",
            enc,
            "--password",
            password,
            "--algorithm",
            "aes-gcm",
            "--quiet",
        )
        self.assertEqual(made.returncode, 0, made.stderr[-2000:])
        result = run(
            "decrypt",
            "-i",
            enc,
            "-o",
            out,
            "--password",
            password,
            "--keystore",
            os.path.join(workdir, "none.pqc"),
            "--keystore-password-file",
            os.path.join(workdir, "missing.txt"),
            "--quiet",
        )
        self.assertIn("cannot read the keystore password file", result.stderr)
        if _is_14_line():
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            with open(out, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "quiet keystore password file\n")
        else:
            self.assertEqual(result.returncode, 1, result.stderr[-2000:])
            self.assertFalse(os.path.exists(out))


class TestRecoverCommandCarriesTheOverride(unittest.TestCase):
    """`recover` is the only command line route to a recovery-passphrase unlock."""

    def _crafted_file(self) -> str:
        def add_heavy_slots(meta: dict) -> None:
            enc = meta["encryption"]
            enc["dek_slots"] = enc["dek_slots"] + [_slot(HEAVY, f"h-{i}") for i in range(31)]

        tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        path = os.path.join(tmp, "crafted.enc")
        with open(path, "wb") as handle:
            handle.write(_rebuild(_encrypt_with_passphrase_slot(), add_heavy_slots))
        return path

    def _recover(self, path: str, *flags: str):
        import argon2

        from openssl_encrypt.modules.crypt_cli_subparser import build_subparser

        args = build_subparser().parse_args(
            ["recover", "-i", path, "-o", path + ".out", "--recovery-passphrase", *flags]
        )
        marker = RuntimeError("argon2 reached")
        with mock.patch("sys.stdin.isatty", return_value=False), mock.patch(
            "getpass.getpass", return_value=RECOVERY_PW.decode()
        ), mock.patch.object(
            argon2.low_level, "hash_secret_raw", side_effect=marker
        ) as kdf, mock.patch.dict(
            os.environ
        ):
            for name in list(os.environ):
                if name.startswith("OPENSSL_ENCRYPT_RECOVERY"):
                    del os.environ[name]
            try:
                recovery_slots.recover_cli(args)
            except BaseException as error:  # noqa: B902 - the outcome is the result
                return error, kdf
        return None, kdf

    def test_the_parser_accepts_the_flag_the_refusal_names(self) -> None:
        from openssl_encrypt.modules.crypt_cli_subparser import build_subparser

        parser = build_subparser()
        base = ["recover", "-i", "a", "-o", "b", "--recovery-passphrase"]
        self.assertFalse(parser.parse_args(base).allow_high_kdf_cost)
        self.assertTrue(parser.parse_args(base + ["--allow-high-kdf-cost"]).allow_high_kdf_cost)

    def test_without_the_flag_an_unattended_run_is_refused_before_any_kdf(self) -> None:
        error, kdf = self._recover(self._crafted_file())
        self.assertIsInstance(error, ValidationError)
        self.assertIn("--allow-high-kdf-cost", str(error))
        kdf.assert_not_called()

    def test_with_the_flag_the_slots_are_tried(self) -> None:
        error, kdf = self._recover(self._crafted_file(), "--allow-high-kdf-cost")
        # every slot KDF was replaced by a failing stand-in, so the recovery
        # itself cannot succeed; what matters is that the gate let it through
        self.assertTrue(kdf.called)
        self.assertNotIn("--allow-high-kdf-cost", str(error))


class TestRecoverEnvelopeDekIsGated(unittest.TestCase):
    def _meta(self) -> dict:
        def add_heavy_slots(meta: dict) -> None:
            enc = meta["encryption"]
            enc["dek_slots"] = [_slot(HEAVY, f"h-{i}") for i in range(31)] + enc["dek_slots"]

        crafted = _rebuild(_encrypt_with_passphrase_slot(), add_heavy_slots)
        return json.loads(base64.b64decode(crafted.split(b":", 1)[0]))

    def test_the_api_route_refuses_before_any_kdf_and_honours_the_override(self) -> None:
        import argon2

        from openssl_encrypt.modules import crypt_core

        marker = RuntimeError("argon2 reached")
        meta = self._meta()
        with mock.patch("sys.stdin.isatty", return_value=False), mock.patch.object(
            argon2.low_level, "hash_secret_raw", side_effect=marker
        ) as kdf:
            with self.assertRaises(ValidationError) as caught:
                crypt_core._recover_envelope_dek(
                    copy.deepcopy(meta), recovery_passphrase=RECOVERY_PW
                )
            self.assertIn("--allow-high-kdf-cost", str(caught.exception))
            kdf.assert_not_called()
            with self.assertRaises(Exception) as caught:
                crypt_core._recover_envelope_dek(
                    copy.deepcopy(meta), recovery_passphrase=RECOVERY_PW, allow_high_kdf_cost=True
                )
            self.assertTrue(kdf.called)
            self.assertNotIn("--allow-high-kdf-cost", str(caught.exception))


class TestEveryKeystorePasswordFileReaderStops(unittest.TestCase):
    """gitlab#339 review: the keystore helpers had their own readers."""

    def _unreadable(self) -> str:
        fd, path = tempfile.mkstemp()
        self.addCleanup(os.unlink, path)
        with os.fdopen(fd, "wb") as handle:
            handle.write(b"\xff\xfe-not-utf8-secret-\xfd")
        return path

    def test_an_undecodable_file_is_reported_without_its_bytes(self) -> None:
        from openssl_encrypt.modules import crypt_utils

        with self.assertRaises(crypt_utils.PasswordFileUnreadable) as caught:
            crypt_utils.keystore_password_file_text(self._unreadable(), encoding="utf-8")
        message = str(caught.exception)
        self.assertIn("the content is not valid text", message)
        for fragment in ("secret", "0xff", "\\xff", "position", "codec"):
            self.assertNotIn(fragment, message)
        self.assertIsNone(caught.exception.__cause__)

    def test_the_stopping_reader_exits_1_whatever_quiet_says(self) -> None:
        from openssl_encrypt.modules import crypt_utils

        with mock.patch.object(crypt_utils, "eprint") as printed:
            with self.assertRaises(SystemExit) as caught:
                crypt_utils.read_keystore_password_file(self._unreadable(), encoding="utf-8")
        self.assertEqual(caught.exception.code, 1)
        self.assertNotIn("secret", printed.call_args[0][0])

    def test_get_keystore_password_does_not_prompt_after_a_failed_read(self) -> None:
        from types import SimpleNamespace

        from openssl_encrypt.modules import crypt_utils, keystore_utils

        missing = os.path.join(tempfile.mkdtemp(), "no-such-file")
        for quiet in (False, True):
            args = SimpleNamespace(
                keystore_password=None, keystore_password_file=missing, quiet=quiet
            )
            if _is_14_line():
                # 1.4.9 warned (unless --quiet) and prompted on this path, which
                # is the one decryption takes: it keeps doing so
                with self.subTest(quiet=quiet), mock.patch.object(
                    keystore_utils, "eprint"
                ) as printed, mock.patch.object(
                    keystore_utils.getpass, "getpass", return_value="typed-in"
                ):
                    self.assertEqual(keystore_utils.get_keystore_password(args), "typed-in")
                    if quiet:
                        printed.assert_not_called()
                    else:
                        message = printed.call_args[0][0]
                        self.assertTrue(
                            message.startswith("Warning: cannot read the keystore password file")
                        )
                continue
            with self.subTest(quiet=quiet), mock.patch.object(
                crypt_utils, "eprint"
            ) as printed, mock.patch.object(
                keystore_utils.getpass, "getpass", side_effect=AssertionError("prompted")
            ):
                with self.assertRaises(SystemExit) as caught:
                    keystore_utils.get_keystore_password(args)
                self.assertEqual(caught.exception.code, 1)
                self.assertIn("cannot read the keystore password file", printed.call_args[0][0])

    def test_get_keystore_password_still_reads_a_good_file(self) -> None:
        from types import SimpleNamespace

        from openssl_encrypt.modules import keystore_utils

        fd, path = tempfile.mkstemp()
        self.addCleanup(os.unlink, path)
        with os.fdopen(fd, "w") as handle:
            handle.write(" keystore-pass-phrase\n")
        args = SimpleNamespace(keystore_password=None, keystore_password_file=path, quiet=True)
        self.assertEqual(keystore_utils.get_keystore_password(args), "keystore-pass-phrase")

    def test_the_keystore_command_reports_the_reason_only(self) -> None:
        from openssl_encrypt.modules import keystore_cli

        missing = os.path.join(tempfile.mkdtemp(), "no-such-file")
        argv = ["keystore", "--keystore-password-file", missing, "list-keys"]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            keystore_cli, "eprint"
        ) as printed, mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
            self.assertEqual(keystore_cli.main(), 1)
        message = printed.call_args[0][0]
        self.assertIn("cannot read the keystore password file", message)
        self.assertIn("No such file or directory", message)

    def test_a_fallback_warning_never_quotes_the_file(self) -> None:
        """Both lines: whatever is printed for an undecodable file holds no byte of it."""
        from types import SimpleNamespace

        from openssl_encrypt.modules import crypt_utils, keystore_utils

        real_open = open

        def utf8_open(path, mode="r", *args, **kwargs):
            if mode == "r" and "encoding" in kwargs and kwargs["encoding"] is None:
                kwargs["encoding"] = "utf-8"
            return real_open(path, mode, *args, **kwargs)

        args = SimpleNamespace(
            keystore_password=None, keystore_password_file=self._unreadable(), quiet=False
        )
        printed = []
        with mock.patch.object(crypt_utils, "open", utf8_open, create=True), mock.patch.object(
            crypt_utils, "eprint", printed.append
        ), mock.patch.object(keystore_utils, "eprint", printed.append), mock.patch.object(
            keystore_utils.getpass, "getpass", return_value="typed-in"
        ):
            try:
                keystore_utils.get_keystore_password(args)
            except SystemExit:
                pass
        text = "\n".join(str(item) for item in printed)
        self.assertIn("the content is not valid text", text)
        for fragment in ("secret", "0xff", "\\xff", "position", "codec"):
            self.assertNotIn(fragment, text)

    def test_the_other_password_files_use_the_same_reader(self) -> None:
        from openssl_encrypt.modules import crypt_utils

        with self.assertRaises(crypt_utils.PasswordFileUnreadable) as caught:
            crypt_utils.password_file_text(self._unreadable(), "key password", encoding="utf-8")
        message = str(caught.exception)
        self.assertIn("cannot read the key password file", message)
        for fragment in ("secret", "0xff", "\\xff", "position", "codec"):
            self.assertNotIn(fragment, message)
        path = os.path.join(REPO_ROOT, "openssl_encrypt", "modules", "keystore_cli.py")
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("open(args.key_password_file", source)
        self.assertNotIn("open(args.password_file", source)
        self.assertEqual(source.count("password_file_text(args.key_password_file"), 3)
        self.assertEqual(source.count("password_file_text(args.password_file"), 2)

    def test_a_usb_password_file_that_cannot_be_read_ends_the_command(self) -> None:
        from types import SimpleNamespace

        from openssl_encrypt.modules import keystore_cli

        if not getattr(keystore_cli, "USB_AVAILABLE", False):
            self.skipTest("USB helper not available")
        args = SimpleNamespace(
            password=None,
            password_file=self._unreadable(),
            usb_path=os.path.join(tempfile.mkdtemp(), "usb"),
            security_profile="standard",
            force_password=True,
            quiet=True,
        )
        real_reader = keystore_cli.password_file_text
        printed = []
        with mock.patch.object(
            keystore_cli,
            "password_file_text",
            lambda path, what="password": real_reader(path, what, encoding="utf-8"),
        ), mock.patch.object(keystore_cli, "eprint", printed.append), mock.patch(
            "getpass.getpass", side_effect=AssertionError("prompted")
        ):
            self.assertEqual(keystore_cli.handle_verify_usb_command(args), 1)
        text = "\n".join(str(item) for item in printed)
        self.assertIn("cannot read the USB password file", text)
        self.assertNotIn("secret", text)

    def test_no_module_reads_the_file_on_its_own(self) -> None:
        modules = os.path.join(REPO_ROOT, "openssl_encrypt", "modules")
        for directory, _subdirs, files in os.walk(modules):
            for name in files:
                if not name.endswith(".py"):
                    continue
                with open(os.path.join(directory, name), encoding="utf-8") as handle:
                    source = handle.read()
                with self.subTest(module=name):
                    self.assertNotIn("open(args.keystore_password_file", source)
                    self.assertNotIn("Failed to read keystore password from file", source)
                    self.assertNotIn("Error reading keystore password file", source)


if __name__ == "__main__":
    unittest.main()
