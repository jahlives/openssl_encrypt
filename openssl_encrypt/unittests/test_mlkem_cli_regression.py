"""
Regression test: ML-KEM hybrid encryption via the real CLI entry point.

The ml_kem_patch module rewrites ``--algorithm ml-kem-*-hybrid`` in sys.argv
to the legacy ``kyber*-hybrid`` names before crypt_cli.main() runs. The
v1.2.0 deprecation policy hard-blocks *encryption* with kyber names. The
exemption for "user actually typed the ML-KEM name" existed only for the
advisory warning, not for the hard block — so every CLI hybrid encryption
failed regardless of spelling:

    ERROR: Encryption with algorithm 'kyber768-hybrid' is no longer
    supported in version 1.2.0. Please use ml-kem-768-hybrid instead.

These tests drive the CLI through ``python -m openssl_encrypt.crypt`` in a
subprocess because the bug only manifests via the crypt.py entry point
(where ml_kem_patch monkey-patches main and rewrites sys.argv); calling
library functions directly bypasses the broken path.
"""

import os
import subprocess
import sys
import tempfile
import unittest

try:
    import oqs  # noqa: F401

    LIBOQS_AVAILABLE = True
except ImportError:
    LIBOQS_AVAILABLE = False


def _run_cli(*cli_args: str) -> subprocess.CompletedProcess:
    """Run the real CLI entry point in a subprocess.

    Args:
        *cli_args: Arguments appended after ``python -m openssl_encrypt.crypt``.

    Returns:
        The completed process with captured stdout/stderr.
    """
    # fixture passwords, not policy tests (the suite no longer runs with the
    # password policy switched off, gitlab#351)
    if "encrypt" in cli_args and "--force-password" not in cli_args:
        cli_args = tuple(cli_args) + ("--force-password",)
    return subprocess.run(
        [sys.executable, "-m", "openssl_encrypt.crypt", *cli_args],
        capture_output=True,
        text=True,
        timeout=300,
    )


@unittest.skipUnless(LIBOQS_AVAILABLE, "liboqs not available")
class TestMlKemCliEncryption(unittest.TestCase):
    """ML-KEM hybrid names must be usable for encryption via the CLI."""

    def setUp(self):
        fd, self.plain = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w") as f:
            f.write("ml-kem cli regression payload\n")
        self.encrypted = self.plain + ".enc"
        self.decrypted = self.plain + ".dec"

    def tearDown(self):
        for path in (self.plain, self.encrypted, self.decrypted):
            if os.path.exists(path):
                os.remove(path)

    def test_mlkem_768_hybrid_cli_roundtrip(self):
        """Encrypting with ml-kem-768-hybrid via the CLI must work end-to-end."""
        result = _run_cli(
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.encrypted,
            "--password",
            "testpw123",
            "--algorithm",
            "ml-kem-768-hybrid",
            "--pqc-store-key",
            "-q",
        )
        self.assertEqual(
            result.returncode,
            0,
            f"encrypt failed: stdout={result.stdout!r} stderr={result.stderr!r}",
        )
        self.assertNotIn("no longer supported", result.stderr)
        self.assertTrue(os.path.getsize(self.encrypted) > 0)

        result = _run_cli(
            "decrypt",
            "-i",
            self.encrypted,
            "-o",
            self.decrypted,
            "--password",
            "testpw123",
            "-q",
        )
        self.assertEqual(
            result.returncode,
            0,
            f"decrypt failed: stdout={result.stdout!r} stderr={result.stderr!r}",
        )
        with open(self.plain) as f_in, open(self.decrypted) as f_out:
            self.assertEqual(f_in.read(), f_out.read())

    def test_legacy_kyber_name_still_blocked_for_encryption(self):
        """Typing the deprecated kyber name directly must remain blocked."""
        result = _run_cli(
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.encrypted,
            "--password",
            "testpw123",
            "--algorithm",
            "kyber768-hybrid",
            "--pqc-store-key",
            "-q",
        )
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertIn("kyber768-hybrid", combined)
        self.assertFalse(os.path.exists(self.encrypted))


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(LIBOQS_AVAILABLE, "liboqs not available")
class TestMlKemSpellingsWithTemplates(unittest.TestCase):
    """gitlab#383: ``--algorithm ml-kem-N-hybrid`` (space-separated) failed
    together with a template such as ``--quick``: the entry-point wrapper
    rewrote it to the legacy kyber name, which the core refuses to encrypt
    with. Both spellings must take the same route."""

    PASSWORD = "Mlkem-383-Strong-Password!"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.plain = os.path.join(self.tmp, "in.txt")
        with open(self.plain, "w") as handle:
            handle.write("gitlab#383\n")

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _round_trip(self, *algorithm_args, template=None):
        encrypted = os.path.join(self.tmp, "out.enc")
        decrypted = os.path.join(self.tmp, "out.dec")
        for path in (encrypted, decrypted):
            if os.path.exists(path):
                os.remove(path)
        env = dict(os.environ, OPENSSL_ENCRYPT_PASSWORD=self.PASSWORD)
        env.pop("PYTEST_CURRENT_TEST", None)
        extra = [template] if template else []
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "openssl_encrypt.crypt",
                "encrypt",
                "-i",
                self.plain,
                "-o",
                encrypted,
                *algorithm_args,
                "--pqc-store-key",
                *extra,
                "-q",
            ],
            capture_output=True,
            text=True,
            timeout=300,
            env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr[-600:])
        result = subprocess.run(
            [sys.executable, "-m", "openssl_encrypt.crypt", "decrypt", "-i", encrypted]
            + ["-o", decrypted, "-q"],
            capture_output=True,
            text=True,
            timeout=300,
            env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr[-600:])
        with open(decrypted) as handle:
            self.assertEqual(handle.read(), "gitlab#383\n")

    def test_space_separated_with_a_template(self):
        self._round_trip("--algorithm", "ml-kem-768-hybrid", template="--quick")

    def test_both_spellings_for_every_level(self):
        for level in ("512", "768", "1024"):
            for args in (
                ("--algorithm", f"ml-kem-{level}-hybrid"),
                (f"--algorithm=ml-kem-{level}-hybrid",),
            ):
                with self.subTest(args=args):
                    self._round_trip(*args, template="--quick")

    def test_nothing_is_rewritten_any_more(self):
        """The wrapper passes the command line on as it was typed."""
        from unittest import mock

        from openssl_encrypt.modules import crypt_cli, ml_kem_patch

        seen = []
        with mock.patch.object(crypt_cli, "main", lambda: seen.append(list(sys.argv))):
            ml_kem_patch.apply_patches()
            patched = crypt_cli.main
            argv = ["crypt.py", "encrypt", "--algorithm", "ml-kem-768-hybrid", "--quick"]
            with mock.patch.object(sys, "argv", list(argv)):
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("OPENSSL_ENCRYPT_ORIGINAL_MLKEM_ALGORITHM", None)
                    patched()
                    self.assertNotIn("OPENSSL_ENCRYPT_ORIGINAL_MLKEM_ALGORITHM", os.environ)
        self.assertEqual(seen, [argv])
