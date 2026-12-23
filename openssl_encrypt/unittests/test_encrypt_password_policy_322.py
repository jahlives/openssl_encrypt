#!/usr/bin/env python3
"""
Regression tests for gitlab#322 — the default ``encrypt`` route applied no
password policy, and ``rekey --password-policy`` was accepted but ignored.

``setup_encrypt_parser`` declared ``--force-password`` ("force acceptance of
weak passwords") but none of the policy options; the compatibility layer then
set ``password_policy = "none"`` for the subcommand, so every policy gate was
skipped for ``-p``, the environment variable, ``--password-file`` and the
prompt. ``rekey`` declared ``--password-policy`` (default standard) and never
validated the new password.

Pinned contract:

* ``encrypt`` has the password-policy option group; the default is
  ``standard``; ``none`` is not a choice (``--force-password`` is the single,
  auditable override, as for ``add-recovery``);
* a weak password on the default encrypt route is refused before anything is
  written; ``--force-password`` accepts it;
* ``rekey`` validates the NEW password against the policy on both the
  argument and the prompt path, with the same override;
* under ``--json`` a refusal is exactly one error document.

The CLI skips its gates when ``PYTEST_CURRENT_TEST`` is set (a test-suite
convenience); these tests remove that variable so the gates are exercised.
"""

import contextlib
import getpass
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli

WEAK = "zq7weakpw"  # distinctive marker: must never appear in any output
STRONG = "Str0ng-Passw0rd!2026xyz"
PLAINTEXT = "policy payload 322\n"


def _run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)  # exercise the real gates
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


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.plain = os.path.join(self.tmp, "p.txt")
        with open(self.plain, "w") as f:
            f.write(PLAINTEXT)
        self.enc = os.path.join(self.tmp, "p.enc")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _encrypt(self, password, *extra):
        argv = [
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.enc,
            "--algorithm",
            "fernet",
            "--argon2-rounds",
            "1",
            *extra,
        ]
        return _run_cli(argv, env={"OPENSSL_ENCRYPT_PASSWORD": password})


class TestEncryptDefaultRoute(_Base):
    def test_weak_password_is_refused_before_writing(self):
        code, out, err = self._encrypt(WEAK)
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.enc))
        self.assertIn("--force-password", err)

    def test_force_password_accepts_a_weak_password(self):
        code, out, err = self._encrypt(WEAK, "--force-password")
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(self.enc))

    def test_strong_password_passes_the_default_policy(self):
        code, out, err = self._encrypt(STRONG)
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(self.enc))

    def test_none_is_not_a_policy_choice_for_encrypt(self):
        code, out, err = self._encrypt(WEAK, "--password-policy", "none")
        self.assertEqual(code, 2)
        self.assertFalse(os.path.exists(self.enc))

    def test_policy_options_are_declared_on_encrypt(self):
        code, out, err = _run_cli(["encrypt", "--help"])
        self.assertEqual(code, 0)
        for opt in (
            "--password-policy",
            "--min-password-length",
            "--min-password-entropy",
            "--strict-strength",
            "--disable-common-password-check",
        ):
            self.assertIn(opt, out, opt)

    def test_paranoid_rejects_a_common_long_password(self):
        code, out, err = self._encrypt("password12345678", "--password-policy", "paranoid")
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.enc))

    def test_json_refusal_is_one_error_document(self):
        code, out, err = self._encrypt(WEAK, "--json")
        self.assertNotEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["status"], "error")
        self.assertNotIn(WEAK, out)
        self.assertNotIn(WEAK, err)


class TestExistingCredentialsAreNotGated(_Base):
    """The gates live in a block shared with decrypt and the rekey OLD
    password: an existing credential must never be refused by a policy."""

    def test_decrypt_of_a_weak_password_file_needs_no_override(self):
        code, out, err = self._encrypt(WEAK, "--force-password")
        self.assertEqual(code, 0, err)
        out_file = os.path.join(self.tmp, "back.txt")
        code, out, err = _run_cli(
            ["decrypt", "-i", self.enc, "-o", out_file], env={"OPENSSL_ENCRYPT_PASSWORD": WEAK}
        )
        self.assertEqual(code, 0, err)
        with open(out_file) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_decrypt_via_crypt_password_env_needs_no_override(self):
        code, out, err = self._encrypt(WEAK, "--force-password")
        self.assertEqual(code, 0, err)
        out_file = os.path.join(self.tmp, "back2.txt")
        code, out, err = _run_cli(
            ["decrypt", "-i", self.enc, "-o", out_file], env={"CRYPT_PASSWORD": WEAK}
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(out_file))

    def test_rekey_old_weak_password_is_accepted_new_strong(self):
        code, out, err = self._encrypt(WEAK, "--force-password")
        self.assertEqual(code, 0, err)
        code, out, err = _run_cli(
            ["rekey", "-i", self.enc, "--rekey-password", STRONG],
            env={"OPENSSL_ENCRYPT_PASSWORD": WEAK},
        )
        self.assertEqual(code, 0, err)


class TestOtherEncryptRoutesAndQuiet(_Base):
    def test_crypt_password_env_route_is_gated(self):
        argv = [
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.enc,
            "--algorithm",
            "fernet",
            "--argon2-rounds",
            "1",
        ]
        code, out, err = _run_cli(argv, env={"CRYPT_PASSWORD": WEAK})
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.enc))

    def test_quiet_refusal_still_names_the_reason_and_override(self):
        argv = [
            "--quiet",
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.enc,
            "--algorithm",
            "fernet",
            "--argon2-rounds",
            "1",
        ]
        code, out, err = _run_cli(argv, env={"OPENSSL_ENCRYPT_PASSWORD": WEAK})
        self.assertNotEqual(code, 0)
        self.assertIn("validation failed", err)
        self.assertIn("--force-password", err)
        self.assertNotIn(WEAK, err)

    def test_invalid_policy_tokens_are_not_echoed(self):
        secret = "MyS3cret-token-xyz"
        for opt in ("--password-policy", "--min-password-length", "--min-password-entropy"):
            with self.subTest(opt=opt):
                code, out, err = _run_cli(
                    ["encrypt", "-i", self.plain, "-o", self.enc, opt, secret]
                )
                self.assertEqual(code, 2)
                self.assertNotIn(secret, err)
                self.assertNotIn(secret, out)


class TestLegacyRouteAndQuietPrompt(_Base):
    def test_legacy_parser_none_is_refused_for_encrypt(self):
        """The monolithic parser still offers --password-policy none; for
        encrypt it must not disable the gates (the subparser has no none)."""
        argv = [
            "--password-policy",
            "none",
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.enc,
            "--algorithm",
            "fernet",
            "--argon2-rounds",
            "1",
        ]
        code, out, err = _run_cli(argv, env={"OPENSSL_ENCRYPT_PASSWORD": WEAK})
        # Either the explicit refusal (1.5.x legacy router) or argparse's
        # rejection of the token as a command (1.4.x router): never a file.
        self.assertEqual(code, 2)
        self.assertFalse(os.path.exists(self.enc))

    def test_quiet_single_prompt_is_gated(self):
        argv = [
            "--quiet",
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.enc,
            "--algorithm",
            "fernet",
            "--argon2-rounds",
            "1",
        ]
        with mock.patch.object(getpass, "getpass", return_value=WEAK):
            code, out, err = _run_cli(argv)
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.enc))
        self.assertIn("--force-password", err)
        self.assertNotIn(WEAK, err + out)

    def test_quiet_single_prompt_strong_password_passes(self):
        argv = [
            "--quiet",
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.enc,
            "--algorithm",
            "fernet",
            "--argon2-rounds",
            "1",
        ]
        with mock.patch.object(getpass, "getpass", return_value=STRONG):
            code, out, err = _run_cli(argv)
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isfile(self.enc))

    def test_policy_minimums_must_be_positive(self):
        for opt, bad in (
            ("--min-password-length", "0"),
            ("--min-password-length", "-3"),
            ("--min-password-entropy", "nan"),
            ("--min-password-entropy", "-1"),
        ):
            with self.subTest(opt=opt, bad=bad):
                code, out, err = _run_cli(["encrypt", "-i", self.plain, "-o", self.enc, opt, bad])
                self.assertEqual(code, 2)

    def test_check_password_invalid_level_is_not_echoed(self):
        secret = "MyS3cret-token-xyz"
        code, out, err = _run_cli(["check-password", "--password-policy", secret])
        self.assertEqual(code, 2)
        self.assertNotIn(secret, err + out)


class TestOverridesAreEffective(_Base):
    """``--min-password-length`` / ``--min-password-entropy`` /
    ``--disable-common-password-check`` were accepted by every CLI and
    discarded by ``PasswordPolicy.__init__`` whenever a level was set (always)."""

    COMPLIANT_14 = "Qf7#vLp2!xRd9m"  # 14 chars: passes standard (12), fails a minimum of 20

    def test_min_length_override_is_enforced(self):
        code, out, err = self._encrypt(self.COMPLIANT_14, "--min-password-length", "20")
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.enc))
        code, out, err = self._encrypt(self.COMPLIANT_14)
        self.assertEqual(code, 0, err)

    def test_min_entropy_override_is_enforced(self):
        code, out, err = self._encrypt(STRONG, "--min-password-entropy", "500")
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.enc))

    def test_policy_engine_applies_explicit_overrides_on_top_of_the_level(self):
        from openssl_encrypt.modules.password_policy import PasswordPolicy

        p = PasswordPolicy(policy_level="standard", min_length=20, min_entropy=500)
        self.assertEqual(p.min_length, 20)
        self.assertEqual(p.min_entropy, 500)
        p = PasswordPolicy(policy_level="paranoid", check_common_passwords=False)
        self.assertFalse(p.check_common_passwords)
        self.assertIsNone(p.common_password_checker)
        p = PasswordPolicy(policy_level="paranoid")
        self.assertTrue(p.check_common_passwords)

    def test_policy_engine_defaults_without_a_level(self):
        from openssl_encrypt.modules.password_policy import PasswordPolicy

        for level in (None, ""):
            p = PasswordPolicy(policy_level=level)
            self.assertEqual(p.min_length, 12)
            self.assertEqual(p.min_entropy, PasswordPolicy.ENTROPY_MODERATE)
            self.assertTrue(p.check_common_passwords)

    def test_random_password_failing_an_override_is_reported(self):
        pw_out = os.path.join(self.tmp, "pw.txt")
        argv = [
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.enc,
            "--algorithm",
            "fernet",
            "--argon2-rounds",
            "1",
            "--random",
            "16",
            "--random-password-out",
            pw_out,
            "--min-password-entropy",
            "500",
        ]
        code, out, err = _run_cli(argv)
        self.assertNotEqual(code, 0)
        self.assertIn("does not meet the requested policy", err)
        self.assertFalse(os.path.exists(self.enc))
        self.assertFalse(os.path.exists(pw_out), "no orphan password file on refusal")

    def test_refusal_prints_reasons_but_no_entropy_figure(self):
        code, out, err = self._encrypt(WEAK)
        self.assertNotEqual(code, 0)
        self.assertNotIn("entropy:", err)
        self.assertIn("Password validation failed:", err)
        self.assertNotIn("Security validation check failed", err)

    def test_add_recovery_invalid_level_is_not_echoed(self):
        secret = "MyS3cret-token-xyz"
        code, out, err = _run_cli(["add-recovery", "--password-policy", secret])
        self.assertEqual(code, 2)
        self.assertNotIn(secret, err + out)

    def test_derive_password_invalid_tokens_are_not_echoed(self):
        secret = "MyS3cret-token-xyz"
        for opt in ("--password-policy", "--min-password-length", "--min-password-entropy"):
            with self.subTest(opt=opt):
                code, out, err = _run_cli(["derive-password", opt, secret])
                self.assertEqual(code, 2)
                self.assertNotIn(secret, err + out)
        # 1.4 line (gitlab#401): what 1.4.9 accepted and ignored is still
        # accepted - "strict" and out-of-range minimums included - and the
        # action says that the options do nothing
        code, out, err = _run_cli(
            [
                "derive-password",
                "--password-policy",
                "strict",
                "--min-password-length",
                "0",
                "--password",
                "x",
                "--salt",
                "00112233445566778899aabbccddeeff",
                "--sha256-rounds",
                "1",
            ]
        )
        self.assertNotIn("expected", err)
        self.assertIn("no effect", err)

    def test_generate_password_min_length_override(self):
        code, out, err = _run_cli(["generate-password", "8", "--min-password-length", "20"])
        self.assertEqual(code, 0, err)
        self.assertIn("to 20", err)


class TestLegacyParserTypes(_Base):
    def test_legacy_route_invalid_tokens_are_not_echoed(self):
        secret = "MyS3cret-token-xyz"
        for opt in ("--password-policy", "--min-password-length", "--min-password-entropy"):
            with self.subTest(opt=opt):
                code, out, err = _run_cli(
                    [opt, secret, "encrypt", "-i", self.plain, "-o", self.enc]
                )
                self.assertEqual(code, 2)
                if "argument command: invalid choice" in err:
                    # 1.4.x router: argparse rejects the token in the COMMAND
                    # position and echoes it there (pre-existing, outside #322).
                    continue
                self.assertNotIn(secret, err + out)

    def test_legacy_none_refusal_under_json_is_one_error_document(self):
        argv = ["--password-policy", "none", "encrypt", "-i", self.plain, "-o", self.enc, "--json"]
        code, out, err = _run_cli(argv, env={"OPENSSL_ENCRYPT_PASSWORD": WEAK})
        self.assertEqual(code, 2)
        if "argument command: invalid choice" in err:
            return  # 1.4.x router (see above)
        doc = json.loads(out)
        self.assertEqual(doc["status"], "error")


class TestGeneratePasswordPolicy(unittest.TestCase):
    def test_short_length_is_raised_to_the_policy_minimum(self):
        code, out, err = _run_cli(["generate-password", "8"])
        self.assertEqual(code, 0, err)
        self.assertIn("Increasing password length", err)

    def test_force_password_keeps_the_requested_length(self):
        code, out, err = _run_cli(["generate-password", "8", "--force-password"])
        self.assertEqual(code, 0, err)
        self.assertNotIn("Increasing password length", err)


class TestRekeyNewPasswordPolicy(_Base):
    def setUp(self):
        super().setUp()
        code, out, err = self._encrypt(STRONG)
        self.assertEqual(code, 0, err)
        with open(self.enc, "rb") as f:
            self.before = hashlib.sha256(f.read()).hexdigest()

    def _rekey(self, *extra, env=None):
        base = {"OPENSSL_ENCRYPT_PASSWORD": STRONG}
        base.update(env or {})
        return _run_cli(["rekey", "-i", self.enc, *extra], env=base)

    def _unchanged(self):
        with open(self.enc, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest() == self.before

    def test_weak_new_password_argument_is_refused(self):
        code, out, err = self._rekey("--rekey-password", WEAK)
        self.assertNotEqual(code, 0)
        self.assertTrue(self._unchanged())
        self.assertIn("--force-password", err)
        self.assertNotIn(WEAK, err + out)

    def test_weak_new_password_json_refusal_is_one_error_document(self):
        code, out, err = self._rekey("--rekey-password", WEAK, "--json")
        self.assertNotEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["status"], "error")
        self.assertNotIn(WEAK, err + out)

    def test_weak_new_password_via_env_is_refused(self):
        code, out, err = self._rekey(env={"OPENSSL_ENCRYPT_REKEY_PASSWORD": WEAK})
        self.assertNotEqual(code, 0)
        self.assertTrue(self._unchanged())

    def test_weak_new_password_prompt_is_refused(self):
        with mock.patch.object(getpass, "getpass", return_value=WEAK):
            code, out, err = self._rekey()
        self.assertNotEqual(code, 0)
        self.assertTrue(self._unchanged())

    def test_force_password_allows_a_weak_new_password(self):
        code, out, err = self._rekey("--rekey-password", WEAK, "--force-password")
        self.assertEqual(code, 0, err)
        self.assertFalse(self._unchanged())

    def test_strong_new_password_is_accepted(self):
        code, out, err = self._rekey("--rekey-password", STRONG + "-new")
        self.assertEqual(code, 0, err)
        self.assertFalse(self._unchanged())

    def test_rekey_rejects_the_bogus_strict_level(self):
        """``strict`` was offered but unknown to PasswordPolicy (silently
        behaved like the defaults); the real levels are the only choices."""
        code, out, err = self._rekey("--rekey-password", STRONG, "--password-policy", "strict")
        self.assertEqual(code, 2)
        self.assertTrue(self._unchanged())


class TestSourcePins(unittest.TestCase):
    def test_compat_default_is_standard(self):
        import re
        from pathlib import Path

        src = Path(crypt_cli.__file__).read_text()
        self.assertIsNone(re.search(r'"password_policy":\s*"none"', src))
        self.assertIsNotNone(re.search(r'"password_policy":\s*"standard"', src))


if __name__ == "__main__":
    unittest.main()
