#!/usr/bin/env python3
"""The Rust crates of the native extensions are locked (gitlab#388).

``threefish_native`` carries the Threefish cipher's own dependencies (pyo3,
threefish, poly1305, subtle, zeroize, rand). Its ``Cargo.lock`` used to be
git-ignored and every build ran plain ``maturin build``, so a clean build
resolved the newest semver-compatible crates from crates.io: unreviewed, not
reproducible, and a freshly published malicious patch release of any of them
would have been compiled into the cipher. The lockfile is now tracked,
``locked = true`` in the crate's pyproject.toml covers every maturin build
and the scripted build sites pass ``--locked`` explicitly (cargo then refuses
to build when the lockfile is missing or does not match ``Cargo.toml``, and
verifies each crate against the checksum recorded in it). A bare
``cargo build`` typed by hand is not forced to be locked.

``openssl-encrypt-randomx`` ships its own ``Cargo.lock`` inside its sdist,
which the Flatpak installs hash-checked; ``MATURIN_PEP517_ARGS=--locked``
makes that build use exactly that lockfile.

Run by path in CI on a bare python image (stdlib only).
"""

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CRATE = REPO_ROOT / "threefish_native"
CARGO_TOML = CRATE / "Cargo.toml"
CARGO_LOCK = CRATE / "Cargo.lock"
MANIFEST = REPO_ROOT / "flatpak" / "com.opensslencrypt.OpenSSLEncrypt.json"
BUILD_FILES = [
    REPO_ROOT / ".gitlab-ci.yml",
    CRATE / ".gitlab-ci.yml",
    MANIFEST,
    REPO_ROOT / "openssl_encrypt" / "docs" / "INSTALLATION.md",
]
# explicit --locked wherever a build is scripted; `maturin develop` and `pip install
# ./threefish_native` are covered by `locked = true` in the crate's pyproject.toml
_MATURIN_BUILD_RE = re.compile(r"(?:maturin build|cargo (?:build|test|bench))[^\n;&|\"#]*")
_PACKAGE_RE = re.compile(r"\[\[package\]\]\n(.*?)(?=\n\[\[package\]\]|\Z)", re.S)


def _lock_packages() -> list:
    """Every ``[[package]]`` table of the lockfile as ``{key: value}``."""
    packages = []
    for body in _PACKAGE_RE.findall(CARGO_LOCK.read_text()):
        packages.append(dict(re.findall(r'^(\w+) = "([^"]*)"$', body, re.M)))
    return packages


def _direct_dependencies() -> dict:
    """``{crate: requirement}`` of ``[dependencies]`` in Cargo.toml."""
    section = re.search(r"^\[dependencies\]\n(.*?)(?=^\[)", CARGO_TOML.read_text(), re.S | re.M)
    deps = {}
    for line in section.group(1).splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        name, value = (part.strip() for part in line.split("=", 1))
        version = re.search(r'"([^"]+)"', value).group(1)
        deps[name] = version
    return deps


class TestThreefishLockfileIsTracked(unittest.TestCase):
    def test_lockfile_exists_and_is_not_ignored(self):
        self.assertTrue(CARGO_LOCK.is_file(), "threefish_native/Cargo.lock must be committed")
        root_ignore = (REPO_ROOT / ".gitignore").read_text().splitlines()
        self.assertIn("!threefish_native/Cargo.lock", root_ignore)
        self.assertGreater(
            root_ignore.index("!threefish_native/Cargo.lock"),
            root_ignore.index("Cargo.lock"),
            "the exception must come after the general Cargo.lock rule",
        )
        crate_ignore = (CRATE / ".gitignore").read_text().splitlines()
        self.assertNotIn("Cargo.lock", crate_ignore)

    def test_lockfile_covers_the_declared_dependencies(self):
        """Each direct dependency is locked at a version inside its declared major.minor line."""
        locked = {}
        for package in _lock_packages():
            locked.setdefault(package["name"], []).append(package["version"])
        deps = _direct_dependencies()
        self.assertGreaterEqual(set(deps), {"pyo3", "threefish", "poly1305", "subtle", "zeroize"})
        for name, requirement in deps.items():
            self.assertIn(name, locked, f"{name} is not in Cargo.lock")
            want = [int(p) for p in requirement.split(".")]
            ok = False
            for version in locked[name]:
                have = [int(p) for p in re.match(r"\d+(\.\d+)*", version).group(0).split(".")]
                # caret semantics: same major (same minor when major is 0), not older
                same_line = have[0] == want[0] and (want[0] != 0 or have[1] == want[1])
                ok = ok or (same_line and have[: len(want)] >= want)
            self.assertTrue(ok, f"{name} {locked[name]} does not satisfy ^{requirement}")
        self.assertIn("openssl-encrypt-threefish", locked)

    def test_every_registry_crate_carries_a_checksum(self):
        packages = _lock_packages()
        self.assertGreater(len(packages), 20)
        for package in packages:
            if package["name"] == "openssl-encrypt-threefish":
                self.assertNotIn("source", package)
                continue
            self.assertEqual(
                package.get("source"),
                "registry+https://github.com/rust-lang/crates.io-index",
                f"{package['name']}: only crates.io sources are expected",
            )
            self.assertRegex(package.get("checksum", ""), r"^[0-9a-f]{64}$", package["name"])


class TestEveryBuildUsesTheLockfile(unittest.TestCase):
    def test_maturin_build_sites_pass_locked(self):
        found = 0
        for path in BUILD_FILES:
            for match in _MATURIN_BUILD_RE.finditer(path.read_text()):
                found += 1
                self.assertIn("--locked", match.group(0), f"{path.name}: {match.group(0)!r}")
        self.assertGreaterEqual(found, 10, "expected the CI, Flatpak and documented build sites")

    def test_maturin_is_locked_by_default(self):
        """``[tool.maturin] locked = true``: PEP 517 builds and ``maturin develop`` too."""
        pyproject = (CRATE / "pyproject.toml").read_text()
        section = pyproject.split("[tool.maturin]", 1)[1].split("\n[", 1)[0]
        self.assertRegex(section, r"(?m)^locked = true$")

    def test_lockfile_is_integrity_protected(self):
        protected = (
            REPO_ROOT / "openssl_encrypt" / "integrity" / "protected_files.txt"
        ).read_text()
        self.assertIn("\nthreefish_native/Cargo.lock\n", protected)
        hook = (REPO_ROOT / ".pre-commit-config.yaml").read_text()
        self.assertIn("Cargo\\.lock", hook, "a lockfile change must refresh the signed manifest")

    def test_flatpak_source_builds_are_locked(self):
        modules = {m["name"]: m for m in json.loads(MANIFEST.read_text())["modules"]}
        env = modules["python3-dependencies"]["build-options"]["env"]
        self.assertEqual(
            env.get("MATURIN_PEP517_ARGS"),
            "--locked",
            "the openssl-encrypt-randomx sdist build must use the Cargo.lock it ships",
        )
        threefish = [c for c in modules["openssl-encrypt"]["build-commands"] if "maturin" in c]
        self.assertEqual(len(threefish), 1)
        self.assertIn("maturin build --release --strip --manylinux off --locked", threefish[0])


if __name__ == "__main__":
    unittest.main()
