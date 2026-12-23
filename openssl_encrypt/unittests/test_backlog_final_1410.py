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


REMOVED_MODULES = (
    "openssl_encrypt/modules/hsm_cli.py",
    "openssl_encrypt/modules/pqc_keystore.py",
    "openssl_encrypt/modules/crypt_settings.py",
    "openssl_encrypt/crypt_gui.py",
)


def test_unreachable_modules_and_the_tkinter_gui_are_gone() -> None:
    """gitlab#338: dead modules are not shipped, listed or imported any more."""
    protected = _read("openssl_encrypt/integrity/protected_files.txt")
    for relative_path in REMOVED_MODULES:
        assert not os.path.exists(os.path.join(REPO_ROOT, relative_path)), relative_path
        assert relative_path not in protected, relative_path
    package = os.path.join(REPO_ROOT, "openssl_encrypt")
    for directory, _subdirs, files in os.walk(package):
        if "unittests" in directory.split(os.sep):
            continue
        for name in files:
            if not name.endswith(".py"):
                continue
            with open(os.path.join(directory, name), encoding="utf-8") as handle:
                source = handle.read()
            for module in ("hsm_cli", "pqc_keystore", "crypt_settings", "crypt_gui"):
                assert f"import {module}" not in source, (name, module)
                assert f".{module} import" not in source, (name, module)
            assert "import tkinter" not in source, name


def test_the_legacy_gui_flag_says_that_the_interface_was_removed() -> None:
    """gitlab#338: --gui-legacy reports the removal instead of a usage error."""
    result = subprocess.run(
        [sys.executable, "-m", "openssl_encrypt.cli", "--gui-legacy"],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=REPO_ROOT,
    )
    assert result.returncode == 2
    assert "legacy tkinter interface was removed" in result.stderr
    assert result.stdout == ""
