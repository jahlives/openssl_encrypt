#!/usr/bin/env python3
"""
Flatpak manifest pins must match requirements-prod.txt.

The flatpak manifest installs production dependencies with its own
hard-coded `pip3 install 'pkg==version'` commands, which historically
drifted behind requirements-prod.txt (at one point three different
version sets existed across branches, including a cryptography pinned
two minors behind a CVE fix). This check fails whenever a package pinned
in BOTH files disagrees on the version.

Packages that appear in only one of the files are ignored: the manifest
legitimately carries GUI-only dependencies, and not every production
dependency ships in the flatpak.
"""

import json
import re
import shlex
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "flatpak" / "com.opensslencrypt.OpenSSLEncrypt.json"
REQUIREMENTS = REPO_ROOT / "requirements-prod.txt"

_PIN_RE = re.compile(r"'([A-Za-z0-9_.-]+)==([^']+)'")
_REQ_RE = re.compile(r"^([A-Za-z0-9_.\[\]-]+)==(\S+)", re.M)


def _normalize(name: str) -> str:
    """PEP 503 package-name normalization (Pillow == pillow, RandomX == randomx)."""
    return re.sub(r"[-_.]+", "-", name.split("[")[0]).lower()


def flatpak_pins(manifest_text: str) -> dict:
    """Extract {normalized_name: version} from pip install commands in the manifest.

    Args:
        manifest_text: Raw JSON text of the flatpak manifest.

    Returns:
        Mapping of normalized package name to pinned version string.
    """
    pins = {}
    manifest = json.loads(manifest_text)
    for module in manifest.get("modules", []):
        for command in module.get("build-commands", []):
            if "pip3 install" in command or "pip install" in command:
                for name, version in _PIN_RE.findall(command):
                    pins[_normalize(name)] = version
    return pins


def requirements_pins(requirements_text: str) -> dict:
    """Extract {normalized_name: version} from a pinned requirements file.

    Args:
        requirements_text: Raw text of requirements-prod.txt.

    Returns:
        Mapping of normalized package name to pinned version string.
    """
    pins = {}
    for name, version in _REQ_RE.findall(requirements_text):
        # Strip environment markers ("1 ; python_version >= ...")
        pins[_normalize(name)] = version.split(";")[0].strip()
    return pins


def find_mismatches(manifest_text: str, requirements_text: str) -> list:
    """Compare both pin sets; return mismatches for packages present in both.

    Returns:
        List of (package, manifest_version, requirements_version) tuples.
    """
    fp = flatpak_pins(manifest_text)
    rp = requirements_pins(requirements_text)
    return [(pkg, fp[pkg], rp[pkg]) for pkg in sorted(fp.keys() & rp.keys()) if fp[pkg] != rp[pkg]]


class TestPinExtraction(unittest.TestCase):
    """The parsers must handle name normalization and markers."""

    def test_flatpak_parser_normalizes_names(self):
        manifest = json.dumps(
            {
                "modules": [
                    {
                        "build-commands": [
                            "pip3 install --prefix=x 'Pillow==12.2.0'",
                            "pip3 install --prefix=x 'PyYAML==6.0.2' 'RandomX==1.1.10.post3'",
                        ]
                    }
                ]
            }
        )
        pins = flatpak_pins(manifest)
        self.assertEqual(pins["pillow"], "12.2.0")
        self.assertEqual(pins["pyyaml"], "6.0.2")
        self.assertEqual(pins["randomx"], "1.1.10.post3")

    def test_requirements_parser_strips_extras_and_markers(self):
        text = "qrcode[pil]==8.2\nwhirlpool-py311==1 ; python_version >= '3.11'\npillow==12.2.0\n"
        pins = requirements_pins(text)
        self.assertEqual(pins["qrcode"], "8.2")
        self.assertEqual(pins["whirlpool-py311"], "1")
        self.assertEqual(pins["pillow"], "12.2.0")

    def test_mismatch_detection(self):
        manifest = json.dumps(
            {"modules": [{"build-commands": ["pip3 install 'Pillow==12.1.0' 'idna==3.15'"]}]}
        )
        reqs = "pillow==12.2.0\nidna==3.15\nonly-in-reqs==1.0\n"
        self.assertEqual(find_mismatches(manifest, reqs), [("pillow", "12.1.0", "12.2.0")])

    def test_packages_in_only_one_file_are_ignored(self):
        manifest = json.dumps(
            {"modules": [{"build-commands": ["pip3 install 'gui-only-dep==1.0'"]}]}
        )
        self.assertEqual(find_mismatches(manifest, "prod-only==2.0\n"), [])


class TestRealFilesConsistent(unittest.TestCase):
    """The actual manifest must agree with the actual requirements-prod.txt."""

    def test_manifest_matches_requirements_prod(self):
        mismatches = find_mismatches(MANIFEST.read_text(), REQUIREMENTS.read_text())
        self.assertEqual(
            mismatches,
            [],
            msg="Flatpak manifest pins disagree with requirements-prod.txt "
            "(package, manifest, requirements): " + repr(mismatches),
        )

    def test_check_has_teeth(self):
        """The real files must share enough packages for the check to mean anything."""
        common = flatpak_pins(MANIFEST.read_text()).keys() & requirements_pins(
            REQUIREMENTS.read_text()
        )
        self.assertGreaterEqual(
            len(common),
            10,
            msg="Fewer than 10 packages pinned in both files — parsing likely broke.",
        )


class TestRandomXProjectBinding(unittest.TestCase):
    """RandomX ships as the project-owned openssl-encrypt-randomx binding on
    every arch (gitlab#285/#293), replacing the abandoned PyPI `RandomX`
    package and the aarch64 fork workaround (gitlab#282/#284 history).

    RandomX is a password-KDF stage: a tampered or diverging build could
    silently weaken derived keys, so neither legacy install source may creep
    back in, and every install surface must pin the SAME version — a partial
    bump would hand flatpak users a different RandomX binary than pip users.
    """

    # The retired fork (jahlives/RandomX-Python) — must not reappear anywhere.
    FORK_RE = re.compile(r"RandomX-Python")
    # A legacy `RandomX`/`randomx` pin or git install. The leading
    # (?<![\w-]) keeps `openssl-encrypt-randomx==...` from matching.
    LEGACY_RE = re.compile(r"(?i)(?<![\w-])randomx\s*(?:==|>=|@)")

    PIN_FILES = [
        MANIFEST,
        REPO_ROOT / "requirements.txt",
        REPO_ROOT / "requirements-prod.in",
        REPO_ROOT / "requirements-prod.txt",
        REPO_ROOT / "requirements-dev.txt",
        REPO_ROOT / "README.md",
        REPO_ROOT / "setup.py",
    ]

    def test_no_fork_or_legacy_randomx_references(self):
        offenders = {}
        for path in self.PIN_FILES:
            text = path.read_text()
            hits = self.FORK_RE.findall(text) + self.LEGACY_RE.findall(text)
            if hits:
                offenders[path.name] = hits
        self.assertEqual(
            offenders,
            {},
            msg="Legacy RandomX/fork install references must not reappear "
            "(gitlab#293 retired them): " + repr(offenders),
        )

    def test_project_binding_pinned_same_version_everywhere(self):
        versions = {}
        install_files = [
            MANIFEST,
            # requirements.txt is a pure include of the prod lockfile since
            # gitlab#301 and carries no pins of its own.
            REPO_ROOT / "requirements-prod.in",
            REPO_ROOT / "requirements-prod.txt",
            REPO_ROOT / "requirements-dev.txt",
        ]
        for path in install_files:
            text = path.read_text()
            pins = flatpak_pins(text) if path == MANIFEST else requirements_pins(text)
            version = pins.get("openssl-encrypt-randomx")
            self.assertIsNotNone(
                version,
                msg=f"{path.name}: expected an exact openssl-encrypt-randomx "
                "pin (the RandomX KDF binding must ship on every arch)",
            )
            versions.setdefault(version, []).append(path.name)
        self.assertEqual(
            len(versions),
            1,
            msg="All install surfaces must pin the SAME "
            "openssl-encrypt-randomx version: " + repr(versions),
        )

    def test_manifest_module_covers_all_arches(self):
        modules = json.loads(MANIFEST.read_text()).get("modules", [])
        randomx_modules = [
            module
            for module in modules
            for command in module.get("build-commands", [])
            if "openssl-encrypt-randomx" in command
        ]
        self.assertEqual(
            len(randomx_modules),
            1,
            msg="Expected exactly one flatpak module installing " "openssl-encrypt-randomx",
        )
        module = randomx_modules[0]
        self.assertNotIn(
            "only-arches",
            module,
            msg="The openssl-encrypt-randomx module must serve every arch",
        )
        self.assertNotIn(
            "exclude-arches",
            module,
            msg="The openssl-encrypt-randomx module must serve every arch",
        )

    def test_setup_py_requires_project_binding(self):
        text = (REPO_ROOT / "setup.py").read_text()
        self.assertIn(
            "openssl-encrypt-randomx",
            text,
            msg="setup.py install_requires must carry the project-owned " "RandomX binding",
        )


# gitlab#373: every manifest install must be an exact pin (or a commit-pinned git
# source) and every package must be declared in a requirements file -- the
# comparison above only looks at packages present in BOTH files.
# only the quoted specifier directly after the pip options, not a later echo string
# Build tooling that legitimately has no requirements entry: maturin only builds the
# threefish_native wheel inside the sandbox (it is pinned in the manifest AND in
# .gitlab-ci.yml; keep the two in sync). Everything else the manifest installs must be
# declared in requirements-prod.txt or requirements-hsm.txt -- on both lines.
_DECLARED_ELSEWHERE = {"maturin"}
_SHELL_OPERATORS = {"&&", "||", ";", "|"}
_PIP_TOKEN_RE = re.compile(r"^(python3?(\.\d+)?\s+-m\s+)?pip3?(\.\d+)?$")


def _iter_modules(modules):
    for module in modules:
        if not isinstance(module, dict):
            continue  # an included module file: nothing to parse here
        yield module
        yield from _iter_modules(module.get("modules", []))


def _install_specs_of(command: str) -> list:
    """Every argument of every ``pip install`` in a shell command (shlex-based).

    Handles several specs per command, unquoted specs, ``python -m pip`` and
    ``pip3.11`` spellings, and stops at a shell operator.
    """
    tokens = shlex.split(command)
    specs = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        is_pip = bool(_PIP_TOKEN_RE.match(tok))
        is_python_m_pip = (
            tok.startswith("python")
            and i + 2 < len(tokens)
            and tokens[i + 1] == "-m"
            and _PIP_TOKEN_RE.match(tokens[i + 2])
        )
        if is_python_m_pip:
            i += 2
            is_pip = True
        if is_pip and i + 1 < len(tokens) and tokens[i + 1] == "install":
            i += 2
            while i < len(tokens) and tokens[i] not in _SHELL_OPERATORS:
                arg = tokens[i]
                if arg.startswith("-"):
                    # value-taking options without '=' (e.g. ``-r file``) consume the next token
                    if arg in (
                        "-r",
                        "--requirement",
                        "-c",
                        "--constraint",
                        "--prefix",
                        "--target",
                        "-t",
                    ) and i + 1 < len(tokens):
                        i += 1
                else:
                    specs.append(arg)
                i += 1
            continue
        i += 1
    return specs


def manifest_specs(manifest_text: str) -> list:
    """Return every pip install argument in the manifest (quoted or not)."""
    specs = []
    for module in _iter_modules(json.loads(manifest_text).get("modules", [])):
        for command in module.get("build-commands", []):
            specs.extend(_install_specs_of(command))
    return specs


def _is_local_path(spec: str) -> bool:
    return (
        spec in (".", "..")
        or spec.startswith(("./", "../", "/", "target/"))
        or spec.endswith(".whl")
    )


def hsm_specifiers(requirements_hsm_text: str) -> dict:
    """``{normalized name: specifier string}`` of requirements-hsm.txt."""
    out = {}
    for line in requirements_hsm_text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*(.*)$", line)
        if match:
            out[_normalize(match.group(1))] = match.group(3).split(";", 1)[0].strip()
    return out


class TestManifestPinsAreExactAndDeclared(unittest.TestCase):
    def setUp(self):
        self.manifest = (
            REPO_ROOT / "flatpak" / "com.opensslencrypt.OpenSSLEncrypt.json"
        ).read_text()
        self.specs = manifest_specs(self.manifest)

    def test_parser_has_teeth(self):
        # a regex or quoting change must not turn the guard into a no-op
        self.assertGreaterEqual(len(self.specs), 20, self.specs)
        self.assertEqual(
            _install_specs_of(
                "pip3 install --prefix=/app 'a==1' b>=2 && pip install -r x.txt . && echo 'c==3'"
            ),
            ["a==1", "b>=2", "."],
        )
        self.assertEqual(
            _install_specs_of("python3 -m pip install --no-deps target/wheels/x.whl"),
            ["target/wheels/x.whl"],
        )
        self.assertEqual(_install_specs_of("pip3.11 install 'd==4'"), ["d==4"])

    def test_every_install_is_an_exact_pin_or_commit_pinned_git(self):
        loose = []
        for spec in self.specs:
            if spec.startswith("git+"):
                if not re.search(r"@[0-9a-f]{40}$", spec):
                    loose.append(spec)
            elif _is_local_path(spec):
                continue
            elif "==" not in spec or re.search(r"[<>~!]", spec):
                loose.append(spec)
        self.assertEqual(loose, [], f"floating or unpinned installs: {loose}")

    def test_every_manifest_package_is_declared_in_a_requirements_file(self):
        declared = set(requirements_pins((REPO_ROOT / "requirements-prod.txt").read_text()))
        declared |= set(hsm_specifiers((REPO_ROOT / "requirements-hsm.txt").read_text()))
        declared |= {_normalize(n) for n in _DECLARED_ELSEWHERE}
        undeclared = []
        for spec in self.specs:
            if spec.startswith("git+") or _is_local_path(spec):
                continue
            name = _normalize(re.split(r"[=<>!~\[]", spec, maxsplit=1)[0])
            if name not in declared:
                undeclared.append(spec)
        self.assertEqual(undeclared, [], f"installed but declared nowhere: {undeclared}")

    def test_hsm_pins_satisfy_the_declared_specifiers(self):
        from packaging.specifiers import SpecifierSet
        from packaging.version import Version

        hsm = hsm_specifiers((REPO_ROOT / "requirements-hsm.txt").read_text())
        checked = 0
        for spec in self.specs:
            if "==" not in spec or spec.startswith("git+"):
                continue
            name, version = spec.split("==", 1)
            name = _normalize(re.sub(r"\[.*\]", "", name))
            if name in hsm and hsm[name]:
                checked += 1
                self.assertTrue(
                    SpecifierSet(hsm[name]).contains(Version(version), prereleases=True),
                    f"{spec} violates requirements-hsm.txt ({hsm[name]})",
                )
        self.assertGreaterEqual(checked, 2, "yubikey-manager and fido2 must be cross-checked")

    def test_ci_builds_threefish_with_the_same_maturin_pin(self):
        manifest_maturin = [s for s in self.specs if s.startswith("maturin==")]
        self.assertEqual(len(set(manifest_maturin)), 1, manifest_maturin)
        ci = (REPO_ROOT / ".gitlab-ci.yml").read_text()
        ci_installs = re.findall(r"pip install (maturin\S*)", ci)
        self.assertTrue(ci_installs, "CI no longer installs maturin?")
        for inst in ci_installs:
            self.assertEqual(
                inst,
                manifest_maturin[0],
                f"CI installs {inst}, manifest pins {manifest_maturin[0]}",
            )


if __name__ == "__main__":
    unittest.main()
