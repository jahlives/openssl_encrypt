#!/usr/bin/env python3
"""Residuals of gitlab#391 / gitlab#394 (gitlab#395).

1. ``derive-password``: an enabled argon2 / scrypt / balloon / randomx stage
   without rounds runs zero times. The 1.5 line refuses it; the 1.4 line keeps
   deriving the value of its earlier releases and warns. Argon2 flags the
   action never applied are refused on both.
2. ``create-usb`` onto an existing drive draws a fresh salt unless a
   ``config/keystore.encrypted`` sealed under the old one stays on the drive.
3. ``config/hash_config.json``, ``.integrity``, the workspace marker and the
   workspace vault are read as regular files only (no link followed, no FIFO
   blocking).
4. ``rekey_file`` refuses a KDF configuration the re-encryption would refuse
   before the old password is tried.
5. The envelope fast-path rekey does not re-emit a sequential header with an
   enabled stage that never ran.
6. The workspace seal does not look through a Windows junction.
7. ``--argon2-preset`` with a built-in template says that it is ignored.
8. The generated drive script prints values, not ``{expression}`` text.
"""

import contextlib
import io
import json
import os
import shutil
import signal
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file
from openssl_encrypt.modules.crypt_errors import RekeyError
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError

USB_PASSWORD = "Usb-395-Master-Password!"
PASSWORD = b"Residuals-395-Strong-Password!"
NEW_PASSWORD = b"Residuals-395-Other-Password!"
PLAINTEXT = b"gitlab#395\n"
SALT_HEX = "00112233445566778899aabbccddeeff"
TINY_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}
TINY_CONFIG = {"sha256": 2, "argon2": dict(TINY_ARGON2)}
# hash rounds only: what the drive's key derivation runs (gitlab#399)
DRIVE_CONFIG = {"sha256": 2}
POSIX = os.name == "posix"


@contextlib.contextmanager
def _deadline(seconds=30):
    """Fail instead of hanging when a read blocks on a FIFO."""
    if not hasattr(signal, "SIGALRM"):
        yield
        return

    def _expired(*_):
        raise AssertionError("the call blocked")

    previous = signal.signal(signal.SIGALRM, _expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def _run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)
    patched.update(env or {})
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with mock.patch.dict(os.environ, patched, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    crypt_cli.main()
                    code = 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


# --------------------------------------------------------------------------
# 1. derive-password
# --------------------------------------------------------------------------


def _derive(*extra):
    return _run_cli(
        ["--quiet", "derive-password", "--force-password", "--salt", SALT_HEX, *extra],
        {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()},
    )


def _args(**kw):
    base = dict(
        enable_argon2=False,
        enable_scrypt=False,
        enable_balloon=False,
        enable_randomx=False,
        argon2_rounds=0,
        scrypt_rounds=0,
        balloon_rounds=0,
        randomx_rounds=0,
        argon2_time=3,
        argon2_memory=65536,
        argon2_hash_len=32,
        argon2_type="id",
        argon2_preset=None,
        argon2_parallelism=4,
        enable_hkdf=False,
        hkdf_rounds=1,
        scrypt_n=None,
        kdf_rounds=0,
    )
    base.update(kw)
    return types.SimpleNamespace(**base)


REFUSES = crypt_cli.DERIVE_PASSWORD_REFUSES_ZERO_ROUND_STAGES
HAS_PBKDF2_OPTION = any(
    attr == "pbkdf2_iterations" for attr, _flag in crypt_cli._DERIVE_PASSWORD_NEVER_APPLIED
)
REPO_ROOT = Path(__file__).resolve().parents[2]
# Measured on the v1.4.9 tag (one process per run) with PASSWORD, SALT_HEX and
# ``--sha256-rounds 2``:
V149_NO_STAGE = "192cb8d3b727f7629b301703473abf242459412dad0499e92bcf5d1edba13b1e"
V149_ZERO_ROUND_STAGE = "ddf0c2fe2bb97dbed11fcaa9f2830864305eff886dff821718fef804e371753b"
V149_ARGON2_ONE_ROUND = "9889798209011a4a4f54551e2f88307734383ab50ad238b5e2ab0247f70a6b0b"


def _derive_fresh(*extra):
    """One process per run: the derivation keeps module state between runs."""
    import subprocess  # nosec B404 - runs this repository's own CLI

    env = dict(os.environ)
    env.pop("PYTEST_CURRENT_TEST", None)
    env["OPENSSL_ENCRYPT_PASSWORD"] = PASSWORD.decode()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    done = subprocess.run(  # nosec B603 - fixed argv, no shell
        [
            sys.executable,
            "-m",
            "openssl_encrypt.crypt",
            "--quiet",
            "derive-password",
            "--force-password",
            "--salt",
            SALT_HEX,
            "--sha256-rounds",
            "2",
            *extra,
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=600,
    )
    return done.returncode, done.stdout.strip(), done.stderr


def _staged(**kw):
    """Like _args, with one stage that really runs (derive-password refuses to
    run without a password-stretching stage on the 1.5 line, gitlab#397) - one
    the options under test do not belong to."""
    stage = (
        "balloon" if any(key.startswith(("scrypt", "enable_scrypt")) for key in kw) else "scrypt"
    )
    base = {f"enable_{stage}": True, f"{stage}_rounds": 1}
    if stage == "scrypt":
        base["scrypt_n"] = 16384  # no cost factor, no scrypt stage (gitlab#397)
    base.update(kw)
    return _args(**base)


# the same on a command line
SCRYPT_STAGE = ("--enable-scrypt", "--scrypt-rounds", "1", "--scrypt-n", "16384")
BALLOON_STAGE = (
    "--enable-balloon",
    "--balloon-rounds",
    "1",
    "--balloon-space-cost",
    "16",
    "--balloon-time-cost",
    "1",
)


class TestDerivePasswordRule(unittest.TestCase):
    def test_nothing_enabled_is_fine(self):
        self.assertEqual(crypt_cli._derive_password_zero_round_stages(_staged()), [])
        self.assertIsNone(crypt_cli._derive_password_kdf_refusal(_staged()))

    def test_an_enabled_stage_needs_a_real_round_count(self):
        for stage in ("argon2", "scrypt", "balloon", "randomx", "hkdf"):
            for rounds in (0, -1, None, True, "2", 1.0):
                with self.subTest(stage=stage, rounds=rounds):
                    args = _args(**{f"enable_{stage}": True, f"{stage}_rounds": rounds})
                    self.assertEqual(crypt_cli._derive_password_zero_round_stages(args), [stage])
                    text = crypt_cli._derive_password_zero_round_message([stage], args)
                    self.assertIn(f"--{stage}-rounds 1", text)
                    self.assertIn(f"--enable-{stage}", text)
                    refusal = crypt_cli._derive_password_kdf_refusal(args)
                    if REFUSES:
                        self.assertEqual(refusal, text)
                    else:
                        self.assertIsNone(refusal)
            for rounds in (1, 7):
                with self.subTest(stage=stage, rounds=rounds):
                    real = {f"enable_{stage}": True, f"{stage}_rounds": rounds}
                    if stage == "scrypt":
                        real["scrypt_n"] = 16384
                    args = _staged(**real)
                    self.assertEqual(crypt_cli._derive_password_zero_round_stages(args), [])
                    self.assertIsNone(crypt_cli._derive_password_kdf_refusal(args))

    def test_several_stages_are_named_together(self):
        args = _args(enable_scrypt=True, enable_balloon=True, enable_argon2=True, argon2_rounds=2)
        self.assertEqual(crypt_cli._derive_password_zero_round_stages(args), ["scrypt", "balloon"])
        text = crypt_cli._derive_password_zero_round_message(["scrypt", "balloon"])
        for needle in ("--enable-scrypt", "--enable-balloon", "--scrypt-rounds 1"):
            self.assertIn(needle, text)

    def test_the_fallback_is_claimed_only_where_it_runs(self):
        """1.4 line: the PBKDF2 fallback runs only when a KDF was asked for and
        none ran - not next to a stage that runs, not with a zero-round RandomX
        stage (it marks the key as stretched)."""
        if REFUSES:
            self.skipTest("the 1.5 line refuses and describes no fallback of its own")
        message = crypt_cli._derive_password_zero_round_message
        alone = _args(enable_argon2=True)
        self.assertIn("PBKDF2 fallback", message(["argon2"], alone))
        both = _args(enable_argon2=True, enable_scrypt=True)
        self.assertIn("PBKDF2 fallback", message(["argon2", "scrypt"], both))
        mixed = _args(enable_argon2=True, argon2_rounds=2, enable_scrypt=True)
        self.assertNotIn("PBKDF2", message(["scrypt"], mixed))
        self.assertNotIn("PBKDF2", message(["randomx"], _args(enable_randomx=True)))
        self.assertNotIn(
            "PBKDF2",
            message(["argon2", "randomx"], _args(enable_argon2=True, enable_randomx=True)),
        )
        self.assertNotIn("PBKDF2", message(["hkdf"], _args(enable_hkdf=True, hkdf_rounds=0)))

    def test_stage_options_without_the_enable_flag_are_refused(self):
        """gitlab#395 review: they do nothing at all here - the implicit enables
        of the encrypt path come after this action."""
        for kw, flag in (
            ({"argon2_rounds": 5}, "--argon2-rounds"),
            ({"argon2_time": 6}, "--argon2-time"),
            ({"argon2_preset": "paranoid"}, "--argon2-preset"),
            ({"argon2_parallelism": 2}, "--argon2-parallelism"),
            ({"scrypt_rounds": 3}, "--scrypt-rounds"),
            ({"scrypt_n": 16384}, "--scrypt-n"),
            ({"balloon_rounds": 2}, "--balloon-rounds"),
            ({"randomx_rounds": 2}, "--randomx-rounds"),
            ({"randomx_mode": "fast"}, "--randomx-mode"),
            ({"hkdf_rounds": 3}, "--hkdf-rounds"),
            ({"hkdf_algorithm": "sha512"}, "--hkdf-algorithm"),
            ({"kdf_rounds": 4}, "--kdf-rounds"),
            ({"pbkdf2_iterations": 100000}, "--pbkdf2-iterations"),
            ({"balloon_hash_len": 64}, "--balloon-hash-len"),
            ({"use_balloon": True}, "--use-balloon"),
            ({"quick": True}, "--quick"),
            ({"template": "paranoid"}, "--template"),
            (
                {"enable_balloon": True, "balloon_rounds": 1, "balloon_hash_len": 64},
                "--balloon-hash-len",
            ),
        ):
            if flag == "--pbkdf2-iterations" and not HAS_PBKDF2_OPTION:
                continue  # the option does not exist on the 1.5 line
            with self.subTest(flag=flag):
                text = crypt_cli._derive_password_kdf_refusal(_staged(**kw))
                self.assertIsNotNone(text)
                self.assertIn(flag, text)

    def test_absent_options_are_not_mistaken_for_given_ones(self):
        """The two parsers use None, 0 or the default for an option that was not given."""
        for kw in (
            {"scrypt_n": 0},
            {"scrypt_n": None},
            {"argon2_preset": None},
            {"kdf_rounds": None},
        ):
            with self.subTest(**kw):
                self.assertIsNone(crypt_cli._derive_password_kdf_refusal(_staged(**kw)))
        # with the stage enabled its options are that stage's business
        self.assertIsNone(
            crypt_cli._derive_password_kdf_refusal(
                _args(enable_argon2=True, argon2_rounds=2, argon2_parallelism=2)
            )
        )

    def test_argon2_flags_that_are_not_applied(self):
        for attr, flag, value in (
            ("argon2_time", "--argon2-time", 1),
            ("argon2_memory", "--argon2-memory", 8192),
            ("argon2_hash_len", "--argon2-hash-len", 64),
            ("argon2_type", "--argon2-type", "d"),
            ("argon2_preset", "--argon2-preset", "low"),
        ):
            with self.subTest(flag=flag):
                text = crypt_cli._derive_password_kdf_refusal(
                    _args(enable_argon2=True, argon2_rounds=1, **{attr: value})
                )
                self.assertIsNotNone(text)
                self.assertIn(flag, text)

    def test_the_values_that_really_run_are_accepted(self):
        self.assertIsNone(
            crypt_cli._derive_password_kdf_refusal(_args(enable_argon2=True, argon2_rounds=2))
        )


class TestDerivePasswordCommand(unittest.TestCase):
    HASH = ("--sha256-rounds", "2")

    def test_without_a_stretching_stage(self):
        """gitlab#397: hash rounds (and HKDF) do not slow down guessing. 1.5:
        refused. 1.4: the value of v1.4.9, with a warning."""
        for extra in ((), ("--enable-hkdf",)):
            with self.subTest(extra=extra):
                code, out, err = _derive_fresh(*extra)
                self.assertIn("password-stretching stage", err)
                self.assertIn("--enable-argon2", err)
                if REFUSES:
                    self.assertEqual((code, out), (1, ""), err)
                    self.assertIn("Error:", err)
                else:
                    self.assertEqual(code, 0, err)
                    self.assertIn("WARNING:", err)
                    if not extra:
                        self.assertEqual(out, V149_NO_STAGE)

    def test_no_stretching_rule(self):
        lacks = crypt_cli._derive_password_lacks_stretching
        self.assertTrue(lacks(_args()))
        self.assertTrue(lacks(_args(enable_hkdf=True)))
        for stage in ("argon2", "scrypt", "balloon", "randomx"):
            self.assertFalse(lacks(_args(**{f"enable_{stage}": True})))
        refusal = crypt_cli._derive_password_kdf_refusal(_args())
        if REFUSES:
            self.assertEqual(refusal, crypt_cli._derive_password_no_stretching_message())
        else:
            self.assertIsNone(refusal)

    def test_a_stage_keeps_the_run_quiet(self):
        code, out, err = _derive(*self.HASH, *SCRYPT_STAGE)
        self.assertEqual(code, 0, err)
        self.assertNotIn("password-stretching", err)

    def test_enabled_stage_without_rounds(self):
        """1.5: refused (the 1.4 value cannot be derived there). 1.4: the value
        of v1.4.9 with a warning that --quiet does not suppress."""
        for stage in ("argon2", "scrypt", "balloon"):
            with self.subTest(stage=stage):
                code, out, err = _derive_fresh(f"--enable-{stage}")
                self.assertIn(f"--{stage}-rounds 1", err)
                if REFUSES:
                    self.assertEqual((code, out), (1, ""), err)
                    self.assertIn("Error:", err)
                else:
                    self.assertEqual((code, out), (0, V149_ZERO_ROUND_STAGE), err)
                    self.assertIn("WARNING:", err)
                    self.assertIn("PBKDF2 fallback", err)

    def test_kdf_rounds_does_not_fill_it_either(self):
        code, out, err = _derive(*self.HASH, "--enable-argon2", "--kdf-rounds", "2")
        self.assertIn("--argon2-rounds 1", err)
        if REFUSES:
            self.assertEqual((code, out), (1, ""), err)
        else:
            # ... and the 1.4 line derives what 1.4.9 derived: the stage does
            # not run (two warnings: the ignored option, the stage)
            self.assertEqual(code, 0, err)
            self.assertIn("--kdf-rounds", err)
            _code, plain, _err = _derive(*self.HASH, "--enable-argon2")
            self.assertEqual(out, plain)

    def test_stage_options_without_the_enable_flag(self):
        for extra, flag in (
            (("--argon2-rounds", "5"), "--argon2-rounds"),
            (("--argon2-preset", "paranoid"), "--argon2-preset"),
            (("--scrypt-rounds", "3"), "--scrypt-rounds"),
            (("--balloon-rounds", "2"), "--balloon-rounds"),
            (("--kdf-rounds", "4"), "--kdf-rounds"),
        ):
            with self.subTest(flag=flag):
                stage = BALLOON_STAGE if flag.startswith("--scrypt") else SCRYPT_STAGE
                code, out, err = _derive(*self.HASH, *stage, *extra)
                self.assertIn(flag, err)
                if REFUSES:
                    self.assertEqual((code, out), (1, ""), err)
                else:
                    # 1.4 line: what derived a value on 1.4.9 keeps deriving it -
                    # the value without the option, with a warning
                    _code, plain, _err = _derive(*self.HASH, *stage)
                    self.assertEqual((code, out), (0, plain), err)
                    self.assertIn("WARNING:", err)
                    self.assertIn("1.5.0 refuses", err)

    def test_such_options_never_changed_the_value(self):
        """The message's promise ("remove the option - the value stays"): with
        the refusal out of the way the run derives the value without them."""
        with mock.patch.object(crypt_cli, "_derive_password_kdf_refusal", lambda a: None):
            for extra in (("--argon2-rounds", "5"), ("--balloon-rounds", "2")):
                with self.subTest(flag=extra[0]):
                    code, out, err = _derive(*self.HASH, *extra)
                    self.assertEqual((code, out.strip()), (0, V149_NO_STAGE), err)

    def test_zero_hkdf_rounds(self):
        code, out, err = _derive(*self.HASH, "--enable-hkdf", "--hkdf-rounds", "0")
        self.assertIn("--hkdf-rounds 1", err)
        if REFUSES:
            self.assertEqual((code, out), (1, ""), err)
        else:
            self.assertEqual(code, 0, err)
            self.assertIn("WARNING:", err)

    @unittest.skipUnless(REFUSES, "the 1.4 line warns and derives")
    def test_refused_before_the_password_is_asked_for(self):
        with mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
            code, _out, err = _run_cli(
                [
                    "--quiet",
                    "derive-password",
                    "--salt",
                    SALT_HEX,
                    *SCRYPT_STAGE,
                    "--argon2-rounds",
                    "5",
                ]
            )
        self.assertEqual(code, 1, err)
        self.assertIn("--argon2-rounds", err)

    def test_a_real_round_derives_what_v149_derived_and_says_nothing(self):
        code, out, err = _derive_fresh("--enable-argon2", "--argon2-rounds", "1")
        self.assertEqual((code, out), (0, V149_ARGON2_ONE_ROUND), err)
        self.assertNotIn("WARNING: --enable", err)
        self.assertNotIn("Error:", err)

    def test_ignored_argon2_flags_are_refused(self):
        """Removing the flag keeps the value: v1.4.9 derived V149_ARGON2_ONE_ROUND
        with and without them (measured), and so does this code without the flag
        (test above)."""
        base = (*self.HASH, "--enable-argon2", "--argon2-rounds", "1")
        for extra in (
            ("--argon2-time", "1"),
            ("--argon2-memory", "8192"),
            ("--argon2-hash-len", "64"),
            ("--argon2-type", "d"),
            ("--argon2-preset", "low"),
        ):
            with self.subTest(flag=extra[0]):
                code, out, err = _derive(*base, *extra)
                self.assertIn(extra[0], err)
                if REFUSES:
                    self.assertEqual((code, out), (1, ""), err)
                else:
                    _code, plain, _err = _derive(*base)
                    self.assertEqual((code, out), (0, plain), err)
                    self.assertIn("WARNING:", err)

    def test_the_ignored_flags_never_reached_the_derivation(self):
        """What the refusal message rests on: with the refusal out of the way the
        Argon2 call gets the same parameters whatever the flags say."""
        from openssl_encrypt.modules import crypt_core as core

        seen = []
        real = core.argon2.low_level.hash_secret_raw

        def spy(*a, **kw):
            seen.append((kw.get("time_cost"), kw.get("memory_cost"), kw.get("type")))
            return real(*a, **kw)

        base = (*self.HASH, "--enable-argon2", "--argon2-rounds", "1")
        with mock.patch.object(crypt_cli, "_derive_password_kdf_refusal", lambda a: None):
            with mock.patch.object(core.argon2.low_level, "hash_secret_raw", spy):
                _derive(*base)
                _derive(*base, "--argon2-time", "1", "--argon2-memory", "8192")
                _derive(*base, "--argon2-type", "d", "--argon2-hash-len", "64")
        self.assertEqual(len(seen), 3, seen)
        self.assertEqual(len(set(seen)), 1, seen)
        self.assertEqual(seen[0][:2], (3, 65536))

    def test_every_stage_with_real_rounds_is_accepted(self):
        """No false refusal: --enable-balloon itself sets the legacy use_balloon
        attribute before this action runs."""
        for extra in (
            ("--enable-balloon", "--balloon-rounds", "1", "--balloon-space-cost", "16384"),
            ("--enable-scrypt", "--scrypt-rounds", "1", "--scrypt-n", "16384"),
            (*SCRYPT_STAGE, "--enable-hkdf"),
            (*SCRYPT_STAGE, "--enable-hkdf", "--hkdf-rounds", "2", "--hkdf-algorithm", "sha512"),
            (
                "--enable-argon2",
                "--argon2-rounds",
                "1",
                "--enable-balloon",
                "--balloon-rounds",
                "1",
                "--balloon-space-cost",
                "16",
                "--balloon-time-cost",
                "1",
            ),
        ):
            with self.subTest(extra=extra):
                code, out, err = _derive(*self.HASH, *extra)
                self.assertEqual(code, 0, err)
                self.assertEqual(len(out.strip()), 64)
                self.assertNotIn("does not apply", err)

    def test_flags_that_are_applied_still_work(self):
        code, other, err = _derive_fresh(
            "--enable-argon2", "--argon2-rounds", "1", "--argon2-parallelism", "2"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(len(other), 64)
        self.assertNotEqual(other, V149_ARGON2_ONE_ROUND)

    def test_refused_before_a_secret_is_derived(self):
        with mock.patch.object(crypt_core, "generate_key") as derive:
            code, _out, _err = _derive(
                *self.HASH, "--enable-argon2", "--argon2-rounds", "1", "--argon2-time", "9"
            )
        if not REFUSES:
            derive.assert_called()  # the 1.4 line warns and derives
            return
        self.assertEqual(code, 1)
        derive.assert_not_called()
        if REFUSES:
            with mock.patch.object(crypt_core, "generate_key") as derive:
                code, _out, _err = _derive(*self.HASH, "--enable-balloon")
            self.assertEqual(code, 1)
            derive.assert_not_called()


# --------------------------------------------------------------------------
# 2. / 3. / 6. the drive
# --------------------------------------------------------------------------


class _Drive(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = self.tmp / "usb"
        self.usb.mkdir()
        self.creator = usb_creator.USBDriveCreator()
        self.portable = self.usb / self.creator.PORTABLE_DIR
        self.config = self.portable / self.creator.CONFIG_DIR
        self.salt = self.config / self.creator.SALT_FILE
        self.keystore = self.tmp / "keystore.bin"
        self.keystore.write_bytes(b"keystore-bytes")

    def _create(self, **kw):
        kw.setdefault("force", True)
        # the default profile's KDF chain takes minutes; these tests are about files
        kw.setdefault("hash_config", dict(DRIVE_CONFIG))
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(str(self.usb), USB_PASSWORD, **kw)

    def _verify(self):
        return self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, dict(DRIVE_CONFIG))


class TestSaltOnReCreation(_Drive):
    def test_a_second_creation_draws_a_fresh_salt(self):
        self._create()
        first = self.salt.read_bytes()
        self._create()
        second = self.salt.read_bytes()
        self.assertEqual(len(second), self.creator.SALT_LENGTH)
        self.assertNotEqual(second, first)
        self.assertTrue(self._verify()["integrity_ok"])

    def test_a_planted_salt_is_not_adopted(self):
        self.config.mkdir(parents=True)
        planted = b"P" * 32
        self.salt.write_bytes(planted)
        self._create()
        self.assertNotEqual(self.salt.read_bytes(), planted)

    def test_a_keystore_that_stays_keeps_its_salt(self):
        """config/keystore.encrypted of the earlier run is sealed under the old
        salt; a run that brings no keystore leaves it on the drive."""
        self._create(keystore_path=str(self.keystore))
        first = self.salt.read_bytes()
        sealed = (self.config / "keystore.encrypted").read_bytes()
        with self.assertLogs(usb_creator.logger, level="WARNING") as logs:
            self._create()
        self.assertEqual(self.salt.read_bytes(), first)
        self.assertEqual((self.config / "keystore.encrypted").read_bytes(), sealed)
        self.assertTrue(any("existing salt" in line for line in logs.output), logs.output)
        # ... and it still opens with the key of the new run
        key = self.creator._derive_encryption_key(
            usb_creator.SecureBytes(USB_PASSWORD.encode()),
            dict(DRIVE_CONFIG),
            first,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = sealed[: self.creator.NONCE_LENGTH]
        self.assertEqual(
            AESGCM(bytes(key)).decrypt(nonce, sealed[self.creator.NONCE_LENGTH :], None),
            b"keystore-bytes",
        )

    def test_a_kept_keystore_that_does_not_open_stops_the_creation(self):
        """A fresh salt would overwrite the only copy of the salt it was sealed
        with; nothing is written."""
        self._create(keystore_path=str(self.keystore))
        first = self.salt.read_bytes()
        sealed = (self.config / "keystore.encrypted").read_bytes()
        integrity = (self.portable / self.creator.INTEGRITY_FILE).read_bytes()
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            with self.assertRaises(USBCreationError) as ctx:
                self.creator.create_portable_usb(
                    str(self.usb),
                    "Another-395-Master-Password!",
                    force=True,
                    hash_config=dict(DRIVE_CONFIG),
                )
        self.assertIn("--keystore-to-include", str(ctx.exception))
        self.assertEqual(self.salt.read_bytes(), first)
        self.assertEqual((self.config / "keystore.encrypted").read_bytes(), sealed)
        self.assertEqual((self.portable / self.creator.INTEGRITY_FILE).read_bytes(), integrity)
        self.assertTrue(self._verify()["integrity_ok"])

    def test_a_planted_pair_does_not_choose_the_salt(self):
        self.config.mkdir(parents=True)
        self.salt.write_bytes(b"P" * 32)
        (self.config / "keystore.encrypted").write_bytes(os.urandom(64))
        with self.assertRaises(USBCreationError):
            self._create()
        self.assertEqual(self.salt.read_bytes(), b"P" * 32)
        # the way out the message names
        self._create(keystore_path=str(self.keystore))
        self.assertNotEqual(self.salt.read_bytes(), b"P" * 32)

    def test_a_kept_keystore_without_a_usable_salt_stops_the_creation(self):
        """A drive from before per-drive salts, or a truncated file."""
        self._create(keystore_path=str(self.keystore))
        for content in (None, b"short", b""):
            with self.subTest(content=content):
                if content is None:
                    self.salt.unlink()
                else:
                    self.salt.write_bytes(content)
                with self.assertRaises(USBCreationError):
                    self._create()

    def test_the_probe_does_not_keep_the_keystore_content(self):
        """It authenticates into a buffer that is wiped."""
        self._create(keystore_path=str(self.keystore))
        wiped = []
        real = usb_creator.secure_memzero

        def spy(buffer, *a, **kw):
            wiped.append(bytes(buffer))
            return real(buffer, *a, **kw)

        with mock.patch.object(usb_creator, "secure_memzero", spy):
            self._create()
        self.assertTrue(any(b"keystore-bytes" in item for item in wiped), "content not wiped")

    @unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
    def test_a_kept_keystore_that_is_no_regular_file_is_not_read(self):
        self._create()
        first = self.salt.read_bytes()
        os.mkfifo(self.config / "keystore.encrypted")
        with _deadline():
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.config / "keystore.encrypted").st_mode))
        self.assertEqual(self.salt.read_bytes(), first)

    def test_a_run_that_fails_early_leaves_the_old_salt(self):
        """The new salt is written with the files sealed under it: until then the
        old vault and .integrity keep the salt they were sealed with."""
        self._create()
        first = self.salt.read_bytes()
        with mock.patch.object(
            self.creator, "_create_portable_config", side_effect=RuntimeError("disk full")
        ):
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertEqual(self.salt.read_bytes(), first)
        self.assertTrue(self._verify()["integrity_ok"])

    def test_a_keystore_that_is_replaced_gets_a_fresh_salt(self):
        self._create(keystore_path=str(self.keystore))
        first = self.salt.read_bytes()
        self._create(keystore_path=str(self.keystore))
        self.assertNotEqual(self.salt.read_bytes(), first)
        self.assertTrue(self._verify()["integrity_ok"])

    def test_a_directory_at_the_salt_name_still_stops_creation(self):
        self.config.mkdir(parents=True)
        self.salt.mkdir()
        with self.assertRaises(USBCreationError):
            self._create()

    @unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
    def test_an_entry_that_is_no_regular_file_is_replaced_without_reading_it(self):
        self.config.mkdir(parents=True)
        outside = self.tmp / "outside"
        outside.write_bytes(b"A" * 32)
        for kind in ("link", "fifo"):
            with self.subTest(kind=kind):
                if self.salt.is_symlink() or self.salt.exists():
                    self.salt.unlink()
                # no vault of an earlier run: it could not be carried over
                # without its salt (gitlab#396)
                vault = self.portable / self.creator.DATA_DIR / self.creator.VAULT_FILENAME
                if vault.exists():
                    vault.unlink()
                if kind == "link":
                    os.symlink(outside, self.salt)
                else:
                    os.mkfifo(self.salt)
                with _deadline():
                    self._create()
                self.assertTrue(stat.S_ISREG(os.lstat(self.salt).st_mode))
                self.assertNotEqual(self.salt.read_bytes(), b"A" * 32)
        self.assertEqual(outside.read_bytes(), b"A" * 32)

    def test_default_of_the_loader_is_a_fresh_salt(self):
        self._create()
        first = self.salt.read_bytes()
        again = self.creator._load_or_create_salt(self.portable, create=True)
        self.assertNotEqual(again, first)
        self.assertEqual(self.salt.read_bytes(), again)
        self.assertEqual(self.creator._load_or_create_salt(self.portable), again)


@unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
class TestDriveFilesAreReadAsRegularFiles(_Drive):
    def _plant(self, path, kind, content=b""):
        if path.is_symlink() or path.exists():
            path.unlink()
        if kind == "fifo":
            os.mkfifo(path)
        elif kind == "link":
            target = self.tmp / ("outside-" + path.name.strip("."))
            target.write_bytes(content)
            os.symlink(target, path)

    def test_reader(self):
        target = self.tmp / "file"
        target.write_bytes(b"x" * 10)
        read = usb_creator.USBDriveCreator._read_drive_file
        self.assertEqual(read(target, 10), b"x" * 10)
        self.assertEqual(read(target, None), b"x" * 10)
        self.assertIsNone(read(self.tmp / "missing", 10))
        with self.assertRaises(USBCreationError):
            read(target, 9)
        for kind in ("link", "fifo"):
            with self.subTest(kind=kind):
                victim = self.tmp / f"victim-{kind}"
                self._plant(victim, kind, b"secret")
                with _deadline():
                    with self.assertRaises(USBCreationError):
                        read(victim, 100)
        with self.assertRaises(USBCreationError):
            read(self.tmp, 100)  # a directory

    def test_reader_takes_a_large_file_in_steps(self):
        target = self.tmp / "big"
        target.write_bytes(os.urandom(5000))
        with mock.patch.object(usb_creator.USBDriveCreator, "_DRIVE_READ_STEP", 512):
            self.assertEqual(
                usb_creator.USBDriveCreator._read_drive_file(target, None), target.read_bytes()
            )
            self.assertEqual(
                usb_creator.USBDriveCreator._read_drive_file(target, 5000), target.read_bytes()
            )
            with self.assertRaises(USBCreationError):
                usb_creator.USBDriveCreator._read_drive_file(target, 4999)

    def test_hash_config_json_is_not_followed_and_does_not_block(self):
        self._create()
        stored = self.config / "hash_config.json"
        genuine = stored.read_bytes()
        self.assertEqual(
            self.creator._read_hash_config_from_integrity(self.portable, USB_PASSWORD),
            self.creator._validated_drive_hash_config(json.loads(genuine)),
        )
        for kind in ("link", "fifo"):
            with self.subTest(kind=kind):
                self._plant(stored, kind, genuine)
                with _deadline():
                    self.assertIsNone(
                        self.creator._read_hash_config_from_integrity(self.portable, USB_PASSWORD)
                    )

    def test_integrity_file_is_not_followed_and_does_not_block(self):
        self._create()
        integrity = self.portable / self.creator.INTEGRITY_FILE
        genuine = integrity.read_bytes()
        self.assertTrue(self._verify()["integrity_ok"])
        salt = self.salt.read_bytes()
        key = self.creator._derive_encryption_key(
            usb_creator.SecureBytes(USB_PASSWORD.encode()),
            dict(DRIVE_CONFIG),
            salt,
        )
        self.assertIsNotNone(self.creator._authenticated_security_profile(self.portable, key))
        for kind in ("link", "fifo"):
            with self.subTest(kind=kind):
                # a link to a byte-identical copy: the content would verify
                self._plant(integrity, kind, genuine)
                with _deadline():
                    with self.assertRaises(USBCreationError):
                        self.creator._authenticated_security_profile(self.portable, key)
                    with self.assertRaises(USBCreationError):
                        self.creator._read_integrity_blob(integrity)
                    try:
                        result = self._verify()
                    except USBCreationError:
                        result = {"integrity_ok": False}
                    self.assertFalse(result.get("integrity_ok"), result)
                    # the PBKDF2 fallback probe of the same file
                    (self.config / "hash_config.json").unlink()
                    self.assertIsNone(
                        self.creator._read_hash_config_from_integrity(self.portable, USB_PASSWORD)
                    )
                    (self.config / "hash_config.json").write_bytes(b"{}")

    def test_a_missing_integrity_file_is_still_file_not_found(self):
        """The drive script tells this case apart by the exception type."""
        self._create()
        (self.portable / self.creator.INTEGRITY_FILE).unlink()
        with self.assertRaises(FileNotFoundError):
            self.creator._authenticated_security_profile(self.portable, b"k" * 32)

    def test_workspace_marker_does_not_block(self):
        self._create()
        marker = self.portable / "data" / ".workspace"
        self.assertIsNotNone(usb_creator.resolve_recorded_security_profile(self.portable))
        for kind in ("link", "fifo"):
            with self.subTest(kind=kind):
                self._plant(marker, kind, b'{"security_profile": "paranoid"}')
                with _deadline():
                    self.assertIsNone(usb_creator.resolve_recorded_security_profile(self.portable))

    def test_vault_is_not_followed_and_does_not_block(self):
        key = b"k" * 32
        source = self.tmp / "ws"
        source.mkdir()
        (source / "a.txt").write_bytes(b"one")
        vault = self.tmp / "workspace.vault"
        self.assertEqual(self.creator._seal_workspace_vault(source, vault, key), 1)
        genuine = vault.read_bytes()
        self.assertEqual(self.creator._unlock_workspace_vault(vault, self.tmp / "out", key), 1)
        for kind in ("link", "fifo"):
            with self.subTest(kind=kind):
                self._plant(vault, kind, genuine)
                with _deadline():
                    with self.assertRaises(USBCreationError):
                        self.creator._unlock_workspace_vault(vault, self.tmp / f"out-{kind}", key)
        vault.unlink()
        with self.assertRaises(FileNotFoundError):
            self.creator._unlock_workspace_vault(vault, self.tmp / "out-none", key)

    def test_generated_drive_script_uses_the_reader(self):
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        compile(script, "crypt.py", "exec")
        self.assertIn("creator._read_drive_file(hc_path", script)
        self.assertNotIn("open(hc_path", script)

    def test_drive_script_names_a_planted_integrity_file(self):
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        namespace = {"__name__": "drive_script", "__file__": str(self.portable / "crypt.py")}
        saved_path = list(sys.path)
        integrity = self.portable / self.creator.INTEGRITY_FILE
        genuine = integrity.read_bytes()
        try:
            exec(compile(script, "crypt.py", "exec"), namespace)  # nosec B102 - own output
            self._plant(integrity, "link", genuine)
            err = io.StringIO()
            with mock.patch.dict(os.environ, {"CRYPT_PASSWORD": USB_PASSWORD}):
                with contextlib.redirect_stderr(err), _deadline(120):
                    with self.assertRaises(SystemExit) as ctx:
                        namespace["_load_workspace_key"](self.portable)
            self.assertEqual(ctx.exception.code, 1)
            self.assertIn("integrity file", err.getvalue())
            self.assertNotIn("Check the password", err.getvalue())
        finally:
            sys.path[:] = saved_path

    def test_drive_script_refuses_a_planted_hash_config(self):
        """Run the generated script's key loader against a drive whose
        hash_config.json is a link / a FIFO."""
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        namespace = {"__name__": "drive_script", "__file__": str(self.portable / "crypt.py")}
        saved_path = list(sys.path)
        try:
            exec(compile(script, "crypt.py", "exec"), namespace)  # nosec B102 - own output
            stored = self.config / "hash_config.json"
            genuine = stored.read_bytes()
            for kind in ("link", "fifo"):
                with self.subTest(kind=kind):
                    self._plant(stored, kind, genuine)
                    err = io.StringIO()
                    with mock.patch.dict(os.environ, {"CRYPT_PASSWORD": USB_PASSWORD}):
                        with contextlib.redirect_stderr(err), _deadline():
                            with self.assertRaises(SystemExit) as ctx:
                                namespace["_load_workspace_key"](self.portable)
                    self.assertEqual(ctx.exception.code, 1)
                    self.assertIn("hash_config.json", err.getvalue())
        finally:
            sys.path[:] = saved_path


class TestGeneratedDriveScriptMessages(_Drive):
    def test_no_doubled_braces_reach_the_script(self):
        """1.4.x builds the script from a plain string: braces doubled as in an
        f-string template printed ``{Path(input_file).name}`` as text."""
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        compile(script, "crypt.py", "exec")
        self.assertNotIn("{{", script)
        self.assertNotIn("}}", script)
        self.assertIn('eprint(f"✗ {operation.title()} failed: {e}")', script)


class TestSealDoesNotLookThroughLinks(_Drive):
    REPARSE = 0x400  # stat.FILE_ATTRIBUTE_REPARSE_POINT
    JUNCTION = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT

    def setUp(self):
        super().setUp()
        self.source = self.tmp / "ws"
        (self.source / "sub" / "deep").mkdir(parents=True)
        (self.source / "b.txt").write_bytes(b"b")
        (self.source / "a.txt").write_bytes(b"a")
        (self.source / "sub" / "c.txt").write_bytes(b"c")
        (self.source / "sub" / "deep" / "d.txt").write_bytes(b"d")
        self.key = b"k" * 32
        self.vault = self.tmp / "workspace.vault"

    def _names(self, dest):
        return sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file())

    def test_walk_matches_the_old_enumeration(self):
        old = [p for p in sorted(self.source.rglob("*")) if p.is_file()]
        self.assertEqual(self.creator._workspace_regular_files(self.source), old)

    def test_seal_and_unlock_round_trip(self):
        self.assertEqual(self.creator._seal_workspace_vault(self.source, self.vault, self.key), 4)
        dest = self.tmp / "out"
        self.creator._unlock_workspace_vault(self.vault, dest, self.key)
        self.assertEqual(self._names(dest), ["a.txt", "b.txt", "sub/c.txt", "sub/deep/d.txt"])
        self.assertEqual((dest / "sub" / "deep" / "d.txt").read_bytes(), b"d")

    def test_a_junction_is_not_entered(self):
        """Windows: a junction is a directory to S_ISDIR and no symlink to is_symlink()."""
        junction = str(self.source / "sub")
        real_lstat = os.lstat

        def fake_lstat(path, *a, **kw):
            result = real_lstat(path, *a, **kw)
            if str(path) == junction:
                return types.SimpleNamespace(
                    st_mode=result.st_mode,
                    st_ino=result.st_ino,
                    st_dev=result.st_dev,
                    st_file_attributes=self.REPARSE,
                    st_reparse_tag=self.JUNCTION,
                )
            return result

        with mock.patch.object(usb_creator.os, "lstat", side_effect=fake_lstat):
            files = self.creator._workspace_regular_files(self.source)
        self.assertEqual([p.name for p in files], ["a.txt", "b.txt"])

    @unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
    def test_links_and_fifos_are_left_out(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"host secret")
        os.symlink(outside, self.source / "linked-dir")
        os.symlink(outside / "secret.txt", self.source / "linked-file")
        os.mkfifo(self.source / "pipe")
        with _deadline():
            self.assertEqual(
                self.creator._seal_workspace_vault(self.source, self.vault, self.key), 4
            )
        dest = self.tmp / "out"
        self.creator._unlock_workspace_vault(self.vault, dest, self.key)
        self.assertEqual(self._names(dest), ["a.txt", "b.txt", "sub/c.txt", "sub/deep/d.txt"])

    @unittest.skipUnless(POSIX, "needs symlinks")
    # the walk by path (Windows); the descriptor walk has no gap between
    # examining and opening a file (gitlab#396, test_residuals_396)
    @mock.patch.object(
        usb_creator.USBDriveCreator, "_walks_by_descriptor", new=staticmethod(lambda: False)
    )
    def test_a_file_swapped_for_a_link_after_the_walk_stops_the_seal(self):
        """Not skipped: the caller deletes the loose files after a seal."""
        outside = self.tmp / "outside.txt"
        outside.write_bytes(b"host secret")
        real_walk = self.creator._workspace_regular_files

        def walk_then_swap(source_dir, **kwargs):
            files = real_walk(source_dir, **kwargs)
            (self.source / "a.txt").unlink()
            os.symlink(outside, self.source / "a.txt")
            return files

        with mock.patch.object(
            usb_creator.USBDriveCreator, "_workspace_regular_files", side_effect=walk_then_swap
        ):
            with self.assertRaises(USBCreationError):
                self.creator._seal_workspace_vault(self.source, self.vault, self.key)
        self.assertFalse(self.vault.exists())
        self.assertEqual((self.source / "b.txt").read_bytes(), b"b")

    # the walk by path (Windows); the descriptor walk has no gap between
    # examining and opening a file (gitlab#396, test_residuals_396)
    @mock.patch.object(
        usb_creator.USBDriveCreator, "_walks_by_descriptor", new=staticmethod(lambda: False)
    )
    def test_a_file_that_vanished_after_the_walk_is_no_error(self):
        real_walk = self.creator._workspace_regular_files

        def walk_then_remove(source_dir, **kwargs):
            files = real_walk(source_dir, **kwargs)
            # the tree is walked twice (sizes first, gitlab#398)
            (self.source / "a.txt").unlink(missing_ok=True)
            return files

        with mock.patch.object(
            usb_creator.USBDriveCreator, "_workspace_regular_files", side_effect=walk_then_remove
        ):
            self.assertEqual(
                self.creator._seal_workspace_vault(self.source, self.vault, self.key), 3
            )

    @unittest.skipUnless(POSIX and hasattr(os, "geteuid") and os.geteuid() != 0, "needs modes")
    def test_an_unreadable_directory_stops_the_seal(self):
        locked = self.source / "sub"
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o700)
        with self.assertRaises(USBCreationError):
            self.creator._seal_workspace_vault(self.source, self.vault, self.key)
        self.assertFalse(self.vault.exists())

    @unittest.skipUnless(POSIX and hasattr(os, "geteuid") and os.geteuid() != 0, "needs modes")
    def test_an_unreadable_file_stops_the_seal(self):
        """gitlab#395 review: skipping it would let `seal` delete it unsealed."""
        locked = self.source / "a.txt"
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o600)
        with self.assertRaises(USBCreationError) as ctx:
            self.creator._seal_workspace_vault(self.source, self.vault, self.key)
        self.assertIn("a.txt", str(ctx.exception))
        self.assertFalse(self.vault.exists())
        self.assertTrue(locked.exists())


# --------------------------------------------------------------------------
# 4. / 5. rekey
# --------------------------------------------------------------------------


def _stage(name, rounds):
    cfg = {"enabled": True, "rounds": rounds}
    if name == "scrypt":
        cfg.update(n=64, r=1, p=1)
    elif name == "balloon":
        cfg.update(time_cost=1, space_cost=8, parallelism=1)
    elif name == "hkdf":
        cfg.update(algorithm="sha256", info="openssl_encrypt_hkdf")
    return {"sha256": 2, "argon2": dict(TINY_ARGON2), name: cfg}


class _Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as fh:
            fh.write(PLAINTEXT)

    def _out(self, name):
        return os.path.join(self.tmp, name)

    def _encrypted(self, name, hash_config, **kw):
        out = self._out(name)
        kw.setdefault("algorithm", EncryptionAlgorithm.AES_GCM)
        encrypt_file(self.src, out, PASSWORD, hash_config=hash_config, quiet=True, **kw)
        return out

    def _plain(self, path, password):
        decrypt_file(path, path + ".dec", password, quiet=True)
        with open(path + ".dec", "rb") as fh:
            return fh.read()


class TestRekeyApiRefusesBeforeDecrypting(_Files):
    def test_zero_round_sequential_configuration(self):
        source = self._encrypted(
            "seq.enc", _stage("scrypt", 1), format_version=13, xor_mode="sequential"
        )
        before = Path(source).read_bytes()
        for name in ("scrypt", "balloon", "hkdf", "argon2"):
            with self.subTest(stage=name):
                config = _stage(name, 0)
                if name == "argon2":
                    config = {"sha256": 2, "argon2": dict(TINY_ARGON2, rounds=0)}
                with mock.patch.object(crypt_core, "decrypt_file") as decrypt:
                    with mock.patch.object(crypt_core, "_rekey_envelope_fast") as fast:
                        with self.assertRaises(RekeyError) as ctx:
                            crypt_core.rekey_file(
                                source,
                                self._out("new.enc"),
                                PASSWORD,
                                NEW_PASSWORD,
                                quiet=True,
                                hash_config=config,
                            )
                decrypt.assert_not_called()
                fast.assert_not_called()
                self.assertIn("gitlab#391", str(ctx.exception))
                self.assertFalse(os.path.exists(self._out("new.enc")))
        self.assertEqual(Path(source).read_bytes(), before)

    def test_rounds_the_independent_path_does_not_apply(self):
        source = self._encrypted("ind.enc", json.loads(json.dumps(TINY_CONFIG)))
        with mock.patch.object(crypt_core, "decrypt_file") as decrypt:
            with self.assertRaises(RekeyError) as ctx:
                crypt_core.rekey_file(
                    source,
                    self._out("new.enc"),
                    PASSWORD,
                    NEW_PASSWORD,
                    quiet=True,
                    hash_config=_stage("scrypt", 5),
                )
        decrypt.assert_not_called()
        self.assertIn("gitlab#337", str(ctx.exception))

    def test_a_wrong_old_password_is_not_even_tried(self):
        """The refusal does not depend on the old password: no oracle, no token touch."""
        source = self._encrypted(
            "seq.enc", _stage("scrypt", 1), format_version=13, xor_mode="sequential"
        )
        with self.assertRaises(RekeyError) as ctx:
            crypt_core.rekey_file(
                source,
                None,
                b"not the password",
                NEW_PASSWORD,
                quiet=True,
                hash_config=_stage("hkdf", 0),
            )
        self.assertIn("gitlab#391", str(ctx.exception))

    def test_an_accepted_configuration_still_rekeys(self):
        source = self._encrypted(
            "seq.enc", _stage("scrypt", 1), format_version=13, xor_mode="sequential"
        )
        out = self._out("new.enc")
        self.assertTrue(
            crypt_core.rekey_file(
                source, out, PASSWORD, NEW_PASSWORD, quiet=True, hash_config=_stage("scrypt", 2)
            )
        )
        meta = crypt_core.extract_file_metadata(out)["metadata"]
        self.assertEqual(meta["derivation_config"]["kdf_config"]["scrypt"]["rounds"], 2)
        self.assertEqual(self._plain(out, NEW_PASSWORD), PLAINTEXT)

    def test_without_a_configuration_nothing_is_judged(self):
        source = self._encrypted("ind.enc", json.loads(json.dumps(TINY_CONFIG)))
        out = self._out("new.enc")
        self.assertTrue(crypt_core.rekey_file(source, out, PASSWORD, NEW_PASSWORD, quiet=True))
        self.assertEqual(self._plain(out, NEW_PASSWORD), PLAINTEXT)


class TestFastPathDoesNotReEmitAStageThatNeverRan(_Files):
    def _zero_round_source(self, stage="scrypt"):
        with mock.patch.object(crypt_core, "_reject_zero_pass_kdf_rounds"):
            return self._encrypted(
                "legacy.enc",
                _stage(stage, 0),
                format_version=13,
                xor_mode="sequential",
                envelope=True,
            )

    def test_source_is_what_the_test_needs(self):
        source = self._zero_round_source()
        meta = crypt_core.extract_file_metadata(source)["metadata"]
        self.assertEqual((meta["format_version"], meta.get("xor_mode")), (13, "sequential"))
        self.assertEqual(meta["derivation_config"]["kdf_config"]["scrypt"]["rounds"], 0)
        self.assertIn("wrapped_dek", meta["encryption"])
        self.assertEqual(self._plain(source, PASSWORD), PLAINTEXT)

    def test_fast_path_declines(self):
        for stage in ("scrypt", "hkdf", "balloon"):
            with self.subTest(stage=stage):
                source = self._zero_round_source(stage)
                with mock.patch.object(crypt_core, "_derive_envelope_kek") as derive:
                    self.assertFalse(
                        crypt_core._rekey_envelope_fast(
                            source, self._out("x.enc"), PASSWORD, NEW_PASSWORD, in_place=False
                        )
                    )
                derive.assert_not_called()

    def test_rekey_writes_a_header_whose_stages_run(self):
        source = self._zero_round_source()
        out = self._out("rekeyed.enc")
        self.assertTrue(crypt_core.rekey_file(source, out, PASSWORD, NEW_PASSWORD, quiet=True))
        meta = crypt_core.extract_file_metadata(out)["metadata"]
        # nothing enabled that would run zero times - the gate accepts the new header
        crypt_core._reject_zero_pass_kdf_rounds({"derivation_config": meta["derivation_config"]})
        self.assertEqual(self._plain(out, NEW_PASSWORD), PLAINTEXT)
        # the source is left as it was and still opens with the old password
        self.assertEqual(self._plain(source, PASSWORD), PLAINTEXT)

    def test_in_place(self):
        source = self._zero_round_source()
        self.assertTrue(crypt_core.rekey_file(source, None, PASSWORD, NEW_PASSWORD, quiet=True))
        meta = crypt_core.extract_file_metadata(source)["metadata"]
        crypt_core._reject_zero_pass_kdf_rounds({"derivation_config": meta["derivation_config"]})
        self.assertEqual(self._plain(source, NEW_PASSWORD), PLAINTEXT)

    def test_a_sequential_source_with_real_rounds_keeps_the_fast_path(self):
        source = self._encrypted(
            "seq.enc", _stage("scrypt", 2), format_version=13, xor_mode="sequential", envelope=True
        )
        out = self._out("fast.enc")
        self.assertTrue(
            crypt_core._rekey_envelope_fast(source, out, PASSWORD, NEW_PASSWORD, in_place=False)
        )
        meta = crypt_core.extract_file_metadata(out)["metadata"]
        self.assertEqual(meta["derivation_config"]["kdf_config"]["scrypt"]["rounds"], 2)
        self.assertEqual(self._plain(out, NEW_PASSWORD), PLAINTEXT)

    def test_the_independent_path_is_not_judged_by_this_rule(self):
        """There rounds 0 is one pass (gitlab#390) and the gitlab#389 normaliser applies."""
        source = self._encrypted("ind.enc", _stage("scrypt", 0), envelope=True)
        out = self._out("fast.enc")
        self.assertTrue(
            crypt_core._rekey_envelope_fast(source, out, PASSWORD, NEW_PASSWORD, in_place=False)
        )
        self.assertEqual(self._plain(out, NEW_PASSWORD), PLAINTEXT)


# --------------------------------------------------------------------------
# 7. --argon2-preset next to a template
# --------------------------------------------------------------------------


class TestArgon2PresetNextToATemplate(_Files):
    ENV = {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()}

    def _argon2(self, path):
        meta = crypt_core.extract_file_metadata(path)["metadata"]
        return meta["derivation_config"]["kdf_config"]["argon2"]

    def test_the_template_decides_and_the_message_says_so(self):
        alone = self._out("quick.enc")
        code, _o, err = _run_cli(["encrypt", "-i", self.src, "-o", alone, "--quick"], self.ENV)
        self.assertEqual(code, 0, err)
        both = self._out("both.enc")
        code, _o, err = _run_cli(
            ["encrypt", "-i", self.src, "-o", both, "--quick", "--argon2-preset", "paranoid"],
            self.ENV,
        )
        self.assertEqual(code, 0, err)
        # the claim of the note: the preset changed nothing
        self.assertEqual(self._argon2(both), self._argon2(alone))
        self.assertIn("--argon2-preset is ignored", err)
        self.assertNotIn("Using Argon2 preset", err)

    def test_a_named_template_counts_too(self):
        out = self._out("template.enc")
        code, _o, err = _run_cli(
            ["encrypt", "-i", self.src, "-o", out, "--template", "quick", "--argon2-preset", "low"],
            self.ENV,
        )
        if code != 0 and "--argon2-preset" not in err:
            self.skipTest("no template named quick here")
        self.assertIn("--argon2-preset is ignored", err)
        self.assertNotIn("Using Argon2 preset", err)

    def test_the_preset_alone_is_still_announced(self):
        out = self._out("preset.enc")
        code, _o, err = _run_cli(
            ["encrypt", "-i", self.src, "-o", out, "--argon2-preset", "low"], self.ENV
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Using Argon2 preset 'low'", err)
        self.assertNotIn("is ignored", err)


if __name__ == "__main__":
    unittest.main()
