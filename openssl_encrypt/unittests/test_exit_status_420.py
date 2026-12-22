#!/usr/bin/env python3
"""gitlab#420: a failed run ends with a non-zero exit status and leaves no output.

Failures inside the dispatch of ``main_with_args`` used to ``return 1``. The
return skipped the ``sys.exit`` at the end, left ``exit_code`` at 0 (so the
empty reservation of ``-o`` was kept as if it were the result), and the entry
points discarded the returned value: the process ended with status 0.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLI = os.path.join(ROOT, "openssl_encrypt", "modules", "crypt_cli.py")
PASSWORD = "Correct-Horse-Battery-Staple-9!x"
ENTRY_POINTS = (
    ["-m", "openssl_encrypt"],
    ["-m", "openssl_encrypt.cli"],
    ["-m", "openssl_encrypt.crypt"],
)


def _run(entry, *argv, cwd=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
    env.pop("CRYPT_PASSWORD", None)
    return subprocess.run(
        [sys.executable, *entry, *argv],
        capture_output=True,
        text=True,
        cwd=cwd,
        env=env,
        timeout=300,
    )


class TestNoFailureReturnsInTheDispatch(unittest.TestCase):
    def test_source_has_no_non_zero_return_inside_the_dispatch(self):
        lines = open(CLI, encoding="utf-8").read().split("\n")
        start = next(
            i
            for i, line in enumerate(lines)
            if line == "    exit_code = 0" and lines[i + 1] == "    _dispatch_failed = False"
        )
        end = max(i for i, line in enumerate(lines) if line == "    sys.exit(exit_code)")
        offenders = [
            f"{number + 1}: {lines[number].strip()}"
            for number in range(start, end)
            if re.match(r"^\s+return\s+(?!0\b|None\b)\S", lines[number])
        ]
        self.assertEqual(offenders, [], "a failure must raise, not return, inside the dispatch")

    def test_the_failure_is_no_exception_subclass(self):
        from openssl_encrypt.modules import crypt_cli

        self.assertFalse(issubclass(crypt_cli._DispatchFailed, Exception))
        self.assertTrue(issubclass(crypt_cli._DispatchFailed, BaseException))


class TestExitStatus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "w", encoding="utf-8") as handle:
            handle.write("gitlab#420\n")
        self.pw = os.path.join(self.tmp, "pw")
        with open(self.pw, "w", encoding="utf-8") as handle:
            handle.write(PASSWORD)
        self.out = os.path.join(self.tmp, "out.enc")

    def _unknown_cipher(self, entry, *extra):
        return _run(
            entry,
            "encrypt",
            "-i",
            self.src,
            "-o",
            self.out,
            "--cascade",
            "--algorithm",
            "aes-256-gcm,chacha20-poly1035",
            "--password-file",
            self.pw,
            *extra,
        )

    def test_unknown_cipher_in_a_chain_fails_through_every_entry_point(self):
        for entry in ENTRY_POINTS:
            with self.subTest(entry=entry):
                done = self._unknown_cipher(entry, "--quiet")
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertFalse(os.path.exists(self.out), "the empty reservation was kept")
                # --quiet does not silence the reason of a failed run
                self.assertIn("chacha20-poly1035", done.stderr)

    def test_one_error_document_under_json(self):
        done = self._unknown_cipher(ENTRY_POINTS[0], "--quiet", "--json")
        self.assertEqual(done.returncode, 1, done.stderr)
        documents = [line for line in done.stdout.splitlines() if line.strip()]
        self.assertEqual(len(documents), 1, done.stdout)
        self.assertEqual(json.loads(documents[0])["status"], "error")
        self.assertFalse(os.path.exists(self.out))

    def test_a_chain_of_one_cipher_family_fails_under_strict_diversity(self):
        done = _run(
            ENTRY_POINTS[0],
            "encrypt",
            "-i",
            self.src,
            "-o",
            self.out,
            "--cascade",
            "--algorithm",
            "aes-256-gcm,aes-gcm-siv",
            "--strict-diversity",
            "--password-file",
            self.pw,
            "--quiet",
        )
        if done.returncode == 2:
            self.skipTest("--strict-diversity is not an option of this line")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertFalse(os.path.exists(self.out))
        self.assertIn("diversity", done.stderr.lower())

    def test_verify_usb_without_a_path_fails_through_every_entry_point(self):
        for entry in ENTRY_POINTS:
            with self.subTest(entry=entry):
                done = _run(entry, "verify-usb")
                self.assertNotEqual(done.returncode, 0, done.stderr)

    def test_a_successful_run_exits_zero_and_keeps_its_output(self):
        for entry in ENTRY_POINTS:
            with self.subTest(entry=entry):
                if os.path.exists(self.out):
                    os.unlink(self.out)
                done = _run(
                    entry,
                    "encrypt",
                    "-i",
                    self.src,
                    "-o",
                    self.out,
                    "--algorithm",
                    "aes-gcm",
                    "--enable-argon2",
                    "--argon2-rounds",
                    "1",
                    "--password-file",
                    self.pw,
                    "--quiet",
                )
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertGreater(os.path.getsize(self.out), 0)

    def test_help_and_version_exit_zero(self):
        self.assertEqual(_run(ENTRY_POINTS[0], "--help").returncode, 0)
        self.assertEqual(_run(ENTRY_POINTS[0], "version").returncode, 0)


if __name__ == "__main__":
    unittest.main()
