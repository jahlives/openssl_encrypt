"""Regression tests for the final 1.4.10 backlog batch (gitlab#338 / #403)."""

import os
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _read(relative_path: str) -> str:
    with open(os.path.join(REPO_ROOT, relative_path), encoding="utf-8") as handle:
        return handle.read()


def test_declared_license_is_the_same_everywhere() -> None:
    """gitlab#338: the version module and the package metadata name one license."""
    assert '__license__ = "Hippocratic-3.0"' in _read("openssl_encrypt/version.py.template")
    assert 'license="Hippocratic-3.0"' in _read("setup.py")


def test_keyserver_import_has_no_option_to_skip_the_trust_confirmation() -> None:
    """gitlab#403: --no-trust-prompt is gone instead of silently doing nothing."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "openssl_encrypt.cli",
            "keyserver",
            "import",
            "nobody@example.invalid",
            "--no-trust-prompt",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=REPO_ROOT,
    )
    assert result.returncode == 2
    assert "unrecognized arguments: --no-trust-prompt" in result.stderr
    assert "--no-trust-prompt" not in _read("openssl_encrypt/modules/crypt_cli_subparser.py")
