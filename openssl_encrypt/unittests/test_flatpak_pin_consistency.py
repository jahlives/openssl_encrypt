#!/usr/bin/env python3
"""
Flatpak manifest pins must match requirements-prod.txt.

The flatpak manifest used to install production dependencies with its own
hard-coded `pip3 install 'pkg==version'` commands, which historically
drifted behind requirements-prod.txt (at one point three different
version sets existed across branches, including a cryptography pinned
two minors behind a CVE fix). Since gitlab#378 the manifest carries no
versions of its own: every PyPI package is installed from a hash-pinned
lockfile with ``--require-hashes --no-deps``:

- flatpak/requirements-flatpak-build.txt -- the build backends (maturin,
  setuptools, wheel, swig), installed first;
- flatpak/requirements-flatpak.txt -- the complete runtime closure: the
  production set of requirements-prod.in re-resolved for the Flatpak
  runtime's Python, constrained to the pins of requirements-prod.txt, plus
  the HSM libraries. It is installed with ``--no-build-isolation`` so the
  two source builds use the hash-checked backends instead of unhashed ones
  pip would download into an isolated build environment.

requirements-prod.txt itself is NOT installed: it is compiled on the
maintainers' Python and lacks the marker-gated dependencies of the
runtime's interpreter (typing-extensions), which ``--no-deps`` would not
pull in. This module checks those invariants and the consistency between
the lockfiles, requirements-hsm.txt, the build script and CI.

Run by path in CI on a bare python image (stdlib + pip only).
"""

import datetime
import hashlib
import json
import re
import shlex
import unittest
from pathlib import Path

try:
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version

    def _satisfies(version: str, specifier: str) -> bool:
        return SpecifierSet(specifier).contains(Version(version), prereleases=True)

except ImportError:  # bare python image (stdlib only): plain-release PEP 440 subset
    _OPS = {
        ">=": lambda a, b: a >= b,
        "<=": lambda a, b: a <= b,
        "==": lambda a, b: a == b,
        "!=": lambda a, b: a != b,
        ">": lambda a, b: a > b,
        "<": lambda a, b: a < b,
    }

    def _release(version: str) -> tuple:
        parts = tuple(int(p) for p in re.match(r"^\d+(\.\d+)*", version).group(0).split("."))
        return parts + (0,) * (4 - len(parts))

    def _satisfies(version: str, specifier: str) -> bool:
        """Evaluate ``>=,<,<=,>,==,!=,~=`` clauses on the release segment only."""
        for clause in filter(None, (c.strip() for c in specifier.split(","))):
            op, _, operand = re.match(r"^(~=|>=|<=|==|!=|>|<)(\s*)(.+)$", clause).groups()
            if op == "~=":  # ``~=1.4`` is ``>=1.4, ==1.*``: drop the last part, bump the previous
                low = _release(operand)
                n = len(operand.split("."))
                high = low[: n - 2] + (low[n - 2] + 1,)
                if not (low <= _release(version) < high + (0,) * (4 - len(high))):
                    return False
            elif not _OPS[op](_release(version), _release(operand)):
                return False
        return True


REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "flatpak" / "com.opensslencrypt.OpenSSLEncrypt.json"
REQUIREMENTS = REPO_ROOT / "requirements-prod.txt"
REQUIREMENTS_HSM = REPO_ROOT / "requirements-hsm.txt"
FLATPAK_LOCK = REPO_ROOT / "flatpak" / "requirements-flatpak.txt"
FLATPAK_IN = REPO_ROOT / "flatpak" / "requirements-flatpak.in"
FLATPAK_BUILD_LOCK = REPO_ROOT / "flatpak" / "requirements-flatpak-build.txt"
FLATPAK_BUILD_IN = REPO_ROOT / "flatpak" / "requirements-flatpak-build.in"
BUILD_SCRIPT = REPO_ROOT / "flatpak" / "build-flatpak.sh"
REQUIREMENTS_IN = REPO_ROOT / "requirements-prod.in"
# The Flatpak runtime and the Python it ships. The lockfiles are resolved for
# exactly this interpreter; bumping the runtime means regenerating both locks
# with the new --python-version and updating this pair.
EXPECTED_RUNTIME_VERSION = "26.08"
EXPECTED_RUNTIME_PYTHON = "3.14"
CI_FILE = REPO_ROOT / ".gitlab-ci.yml"

_PIN_RE = re.compile(r"'([A-Za-z0-9_.-]+)==([^']+)'")
_REQ_RE = re.compile(r"^([A-Za-z0-9_.\[\]-]+)==(\S+)", re.M)
# gitlab#378: every manifest command list that flatpak-builder executes in the sandbox
_COMMAND_KEYS = ("build-commands", "post-install", "cleanup-commands", "test-commands")
# pip options that take a value as the NEXT token (``--opt=value`` needs no handling)
_VALUE_OPTIONS = {
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--prefix",
    "--target",
    "-t",
    "--root",
    "--exists-action",
    "--platform",
    "--python-version",
    "--implementation",
    "--abi",
    "--only-binary",
    "--no-binary",
}
_SHELL_OPERATORS = {"&&", "||", ";", "|", ";;", "(", ")", "&"}
# shell redirections (``>``, ``>>``, ``<``, ``2>``, ``&>``); an UNQUOTED ``pkg>=1`` is one
_REDIRECT_RE = re.compile(r"^(\d*|&)(>>?|<)$")
_PIP_TOKEN_RE = re.compile(r"^pip3?(\.\d+)?$")


def _normalize(name: str) -> str:
    """PEP 503 package-name normalization (Pillow == pillow, RandomX == randomx)."""
    return re.sub(r"[-_.]+", "-", name.split("[")[0]).lower()


def requirements_pins(requirements_text: str) -> dict:
    """Extract {normalized_name: version} from a pinned requirements file.

    Args:
        requirements_text: Raw text of a ``pkg==version`` requirements/lock file.

    Returns:
        Mapping of normalized package name to pinned version string.
    """
    pins = {}
    for name, version in _REQ_RE.findall(requirements_text):
        # Strip environment markers ("1 ; python_version >= ...")
        pins[_normalize(name)] = version.split(";")[0].strip()
    return pins


_MANIFEST_COMMENT_RE = re.compile(r"^true #[^\n\r]*$")


def _is_manifest_comment(command: str) -> bool:
    """A ``true # ...`` one-liner: the manifest's way of writing a comment."""
    return bool(_MANIFEST_COMMENT_RE.match(command))


def _shell_tokens(command: str) -> list:
    """Tokenize a shell command; operators (``;``, ``&&`` ...) become their own tokens.

    ``shlex`` would treat a ``#`` anywhere - even inside a word - as the start
    of a comment and drop the rest of the line, while the shell only does so
    at the start of a word: ``echo a#b; pip3 install x`` would hide the
    install. Comment handling is therefore switched off; the manifest's own
    comments are whole ``true # ...`` commands (:func:`_is_manifest_comment`).
    """
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


def pip_installs_of(command: str) -> list:
    """Every ``pip install`` invocation in a shell command.

    Handles several specs per command, unquoted specs, ``python -m pip``,
    ``pip3.11`` spellings and ``pkg;`` (shell operators glued to a word), and
    stops at a shell operator.

    Args:
        command: One manifest command string.

    Returns:
        List of ``{"options": [...], "specs": [...], "requirements": [...],
        "values": {option: value}}``
        dicts, one per ``pip install``; ``requirements`` are the ``-r`` targets.
    """
    if _is_manifest_comment(command):
        return []
    tokens = _shell_tokens(command)
    installs = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        is_pip = bool(_PIP_TOKEN_RE.match(tok))
        if (
            tok.startswith("python")
            and i + 2 < len(tokens)
            and tokens[i + 1] == "-m"
            and _PIP_TOKEN_RE.match(tokens[i + 2])
        ):
            i += 2
            is_pip = True
        if is_pip and i + 1 < len(tokens) and tokens[i + 1] == "install":
            install = {"options": [], "specs": [], "requirements": [], "values": {}}
            i += 2
            while i < len(tokens) and tokens[i] not in _SHELL_OPERATORS:
                arg = tokens[i]
                if _REDIRECT_RE.match(arg):
                    i += 2  # a redirection and its target are not pip arguments
                    continue
                if arg.startswith("-"):
                    if arg in ("-r", "--requirement") and i + 1 < len(tokens):
                        install["requirements"].append(tokens[i + 1])
                        i += 1
                    elif arg.startswith("--requirement="):
                        install["requirements"].append(arg.split("=", 1)[1])
                    elif arg.startswith("-r") and not arg.startswith("--"):
                        install["requirements"].append(arg[2:])  # ``-rfile.txt``
                    elif arg in _VALUE_OPTIONS and i + 1 < len(tokens):
                        install["values"][arg] = tokens[i + 1]
                        i += 1
                    elif "=" in arg:
                        install["values"][arg.split("=", 1)[0]] = arg.split("=", 1)[1]
                    install["options"].append(arg.split("=", 1)[0])
                else:
                    install["specs"].append(arg)
                i += 1
            installs.append(install)
            continue
        i += 1
    return installs


def _iter_modules(modules):
    """Yield every module dict, recursing into nested ``modules``.

    Raises:
        ValueError: on a string entry (an included module file); its commands
            cannot be checked here, so it must not be skipped silently.
    """
    for module in modules:
        if not isinstance(module, dict):
            raise ValueError(
                f"manifest module entry {module!r} is not an inline module -- "
                "included module files are not parsed; inline it or extend this check"
            )
        yield module
        yield from _iter_modules(module.get("modules", []))


def _module_commands(module: dict):
    for key in _COMMAND_KEYS:
        for command in module.get(key, []):
            yield command


def manifest_installs(manifest_text: str) -> list:
    """Every ``pip install`` in the manifest, with its module name attached.

    Args:
        manifest_text: Raw JSON text of the flatpak manifest.

    Returns:
        List of install dicts (see :func:`pip_installs_of`) plus ``"module"``.
    """
    installs = []
    for module in _iter_modules(json.loads(manifest_text).get("modules", [])):
        for command in _module_commands(module):
            for install in pip_installs_of(command):
                install["module"] = module.get("name", "?")
                installs.append(install)
    return installs


def manifest_specs(manifest_text: str) -> list:
    """Return every positional pip install argument in the manifest (quoted or not)."""
    return [spec for inst in manifest_installs(manifest_text) for spec in inst["specs"]]


def _file_sources(module: dict) -> dict:
    """``{basename: source path}`` of a module's ``type: file`` sources."""
    out = {}
    for source in module.get("sources", []):
        if isinstance(source, dict) and source.get("type") == "file" and "path" in source:
            out[Path(source["path"]).name] = source["path"]
    return out


def manifest_requirement_files(manifest_text: str, manifest_dir: Path = None) -> dict:
    """``{basename as installed: resolved Path}`` of every ``-r`` file the manifest installs.

    A ``-r`` target must be a ``type: file`` source of the same module (that is
    how it reaches the build sandbox); anything else raises.
    """
    manifest_dir = manifest_dir or MANIFEST.parent
    out = {}
    for module in _iter_modules(json.loads(manifest_text).get("modules", [])):
        sources = _file_sources(module)
        for command in _module_commands(module):
            for install in pip_installs_of(command):
                for req in install["requirements"]:
                    if req not in sources:
                        raise ValueError(
                            f"module {module.get('name')!r} installs -r {req} but has no "
                            "matching 'file' source"
                        )
                    out[req] = (manifest_dir / sources[req]).resolve()
    return out


def flatpak_pins(manifest_text: str, manifest_dir: Path = None) -> dict:
    """Extract {normalized_name: version} of everything the manifest installs.

    Inline ``'pkg==version'`` specs are read directly; ``-r lockfile`` installs
    contribute every pin of the referenced lockfile (resolved via the module's
    ``file`` sources relative to ``manifest_dir``).

    Args:
        manifest_text: Raw JSON text of the flatpak manifest.
        manifest_dir: Directory the manifest lives in (defaults to the real one).

    Returns:
        Mapping of normalized package name to pinned version string.
    """
    pins = {}
    for spec in manifest_specs(manifest_text):
        for name, version in _PIN_RE.findall(f"'{spec}'"):
            pins[_normalize(name)] = version
    for path in manifest_requirement_files(manifest_text, manifest_dir).values():
        if path.exists():
            pins.update(requirements_pins(path.read_text()))
    return pins


def find_mismatches(manifest_text: str, requirements_text: str, manifest_dir: Path = None) -> list:
    """Compare both pin sets; return mismatches for packages present in both.

    Returns:
        List of (package, manifest_version, requirements_version) tuples.
    """
    fp = flatpak_pins(manifest_text, manifest_dir)
    rp = requirements_pins(requirements_text)
    return [(pkg, fp[pkg], rp[pkg]) for pkg in sorted(fp.keys() & rp.keys()) if fp[pkg] != rp[pkg]]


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


def lock_entries(lock_text: str) -> dict:
    """Parse a pip-compile/uv style lockfile.

    Returns:
        ``{normalized name: {"version": str, "hashes": [str], "via": [str]}}`` where
        ``via`` lists the ``# via`` origins (``-r file``, ``-c file`` or a package).
    """
    entries = {}
    current = None
    for raw in lock_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        pin = _REQ_RE.match(line)
        if pin:
            current = entries.setdefault(
                _normalize(pin.group(1)),
                {
                    "version": pin.group(2).split(";")[0].strip().rstrip("\\").strip(),
                    "hashes": [],
                    "via": [],
                },
            )
            continue
        if current is None:
            continue
        if line.startswith("--hash="):
            current["hashes"].append(line.split("=", 1)[1].rstrip("\\").strip())
        elif line.startswith("# via"):
            rest = line[len("# via") :].strip()
            if rest:
                current["via"].append(rest)
        elif line.startswith("#") and current["via"] is not None and line[1:].strip():
            # continuation lines of a multi-origin "# via" block
            current["via"].append(line[1:].strip())
    return entries


def _is_local_path(spec: str) -> bool:
    return (
        spec in (".", "..")
        or spec.startswith(("./", "../", "/", "target/"))
        or spec.endswith(".whl")
    )


class TestPinExtraction(unittest.TestCase):
    """The parsers must handle name normalization and markers."""

    def test_flatpak_parser_normalizes_names(self):
        """Package names in pip commands normalize per PEP 503."""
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

    def test_flatpak_parser_reads_lockfiles_installed_with_r(self):
        """``-r lock`` installs contribute the lockfile's pins (resolved via file sources)."""
        manifest = json.dumps(
            {
                "modules": [
                    {
                        "name": "deps",
                        "build-commands": ["pip3 install --require-hashes --no-deps -r lock.txt"],
                        "sources": [{"type": "file", "path": "lock.txt"}],
                    }
                ]
            }
        )
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "lock.txt").write_text("Pillow==12.2.0 \\\n    --hash=sha256:ab\n")
            pins = flatpak_pins(manifest, Path(tmp))
        self.assertEqual(pins, {"pillow": "12.2.0"})

    def test_requirements_parser_strips_extras_and_markers(self):
        """Extras and environment markers are stripped from pins."""
        text = "qrcode[pil]==8.2\nwhirlpool-py311==1 ; python_version >= '3.11'\npillow==12.2.0\n"
        pins = requirements_pins(text)
        self.assertEqual(pins["qrcode"], "8.2")
        self.assertEqual(pins["whirlpool-py311"], "1")
        self.assertEqual(pins["pillow"], "12.2.0")

    def test_mismatch_detection(self):
        """A version disagreement on a shared package is reported."""
        manifest = json.dumps(
            {"modules": [{"build-commands": ["pip3 install 'Pillow==12.1.0' 'idna==3.15'"]}]}
        )
        reqs = "pillow==12.2.0\nidna==3.15\nonly-in-reqs==1.0\n"
        self.assertEqual(find_mismatches(manifest, reqs), [("pillow", "12.1.0", "12.2.0")])

    def test_packages_in_only_one_file_are_ignored(self):
        """Packages pinned in only one file produce no mismatch."""
        manifest = json.dumps(
            {"modules": [{"build-commands": ["pip3 install 'gui-only-dep==1.0'"]}]}
        )
        self.assertEqual(find_mismatches(manifest, "prod-only==2.0\n"), [])


class TestRealFilesConsistent(unittest.TestCase):
    """The actual manifest must agree with the actual requirements-prod.txt."""

    def test_manifest_matches_requirements_prod(self):
        """Every shared pin agrees between manifest (incl. its lockfiles) and requirements-prod.txt.

        A bump of any requirements-prod.txt pin fails here until
        flatpak/requirements-flatpak.txt is regenerated (gitlab#378 staleness
        signal): the Flatpak lock carries every production package.
        """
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
        FLATPAK_LOCK,
        FLATPAK_IN,
        REPO_ROOT / "requirements.txt",
        REPO_ROOT / "requirements-prod.in",
        REPO_ROOT / "requirements-prod.txt",
        REPO_ROOT / "requirements-dev.txt",
        REPO_ROOT / "README.md",
        REPO_ROOT / "setup.py",
    ]

    def test_no_fork_or_legacy_randomx_references(self):
        """No file references the retired fork or the abandoned PyPI pin."""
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
        """Every install surface pins the same binding version."""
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
        """Exactly one flatpak module installs the binding, unrestricted.

        Since gitlab#378 the binding reaches the Flatpak through the
        flatpak/requirements-flatpak.txt lockfile, so the module installing that
        file is the one that must serve every arch (and must have the rust-stable SDK
        extension on its path for the sdist fallback).
        """
        modules = json.loads(MANIFEST.read_text()).get("modules", [])
        randomx_modules = [
            module
            for module in _iter_modules(modules)
            for command in _module_commands(module)
            for install in pip_installs_of(command)
            if "requirements-flatpak.txt" in install["requirements"]
            or any("openssl-encrypt-randomx" in spec for spec in install["specs"])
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
        self.assertIn(
            "rust-stable",
            module.get("build-options", {}).get("append-path", ""),
            msg="The module installing openssl-encrypt-randomx needs the rust-stable "
            "SDK extension on its path (maturin sdist fallback where no wheel exists)",
        )

    def test_setup_py_requires_project_binding(self):
        """The published metadata declares the project-owned binding."""
        text = (REPO_ROOT / "setup.py").read_text()
        self.assertIn(
            "openssl-encrypt-randomx",
            text,
            msg="setup.py install_requires must carry the project-owned " "RandomX binding",
        )


# gitlab#373 / gitlab#378: the manifest carries no versions of its own. Every PyPI
# package is installed from a hash-pinned lockfile with --require-hashes --no-deps;
# the only non-lockfile installs are the commit-pinned liboqs-python git source and
# the two local builds (threefish_native wheel, the project itself).
LIBOQS_PYTHON_GIT = (
    "git+https://github.com/open-quantum-safe/liboqs-python.git"
    "@7906e7879a099fa34217035957d977314f99757d"
)
# (requirement files, positional specs) of every pip install, in manifest order
EXPECTED_INSTALLS = [
    (("requirements-flatpak-build.txt",), ()),
    (("requirements-flatpak.txt",), ()),
    ((), (LIBOQS_PYTHON_GIT,)),
    ((), ("target/wheels/*.whl",)),
    ((), (".",)),
]
# Direct entries of flatpak/requirements-flatpak.in besides `-r ../requirements-prod.in`:
# the HSM libraries declared in requirements-hsm.txt (whose ranges constrain the lock
# via `-c ../requirements-hsm.txt`). Any other direct entry is a review item.
EXPECTED_FLATPAK_EXTRAS = {"yubikey-manager", "fido2"}
_DECLARED_ELSEWHERE = set()
# Direct entries of flatpak/requirements-flatpak-build.in: the build backends of the
# source builds (maturin: openssl-encrypt-randomx + threefish_native; setuptools/wheel:
# pyscard, liboqs-python; swig: pyscard). The project itself builds with the SDK's setuptools.
EXPECTED_BUILD_BACKENDS = {"maturin", "setuptools", "wheel", "swig"}
# The only packages of the runtime lock that are built from source (no usable wheel for
# the runtime's Python); everything else must install as a wheel (--only-binary :all:).
EXPECTED_SOURCE_BUILDS = {"openssl-encrypt-randomx", "pyscard", "whirlpool-py311"}
EXPECTED_NO_BINARY = "openssl-encrypt-randomx,pyscard,whirlpool-py311"
# Raw-text guard next to the tokenizer: constructs that can hide an installer from it.
_HIDDEN_INSTALLER_RE = re.compile(
    r"(sh|bash)\s+-c\b|\beval\b|`|\$\(|/pip|-mpip|easy_install|setup\.py\s+install"
    r"|\buv\b|\bcurl\b|\bwget\b|cargo\s+install|pip3?(\.\d+)?\s+(?!install\b)\S"
    # gitlab#388: no manifest command passes an option to an interpreter
    # (``python -I -m pip``, ``python -c``), names it by path, or puts a variable in
    # front of ``install`` (``$P install``)
    r"|\bpython[0-9.]*\s+-|/python|\$\{?\w+[^}\s]*\}?\s+install\b"
)
# sha256 over json.dumps([build-commands, post-install]) of the ``openssl-encrypt``
# module (gitlab#388): its commands are pinned as a whole. A change there is legitimate
# only after review - then update this digest (the failing test prints the new one).
EXPECTED_PROJECT_MODULE_DIGEST = "7698a620edc8e69e4179eade4af7450fff7c753042cb296ed091594276ec331f"
_ALLOWED_BUILD_OPTION_KEYS = {"build-args", "append-path", "env"}
# build-options.env keys a module may set (anything PIP_* / CARGO_* else could redirect
# or reconfigure an installer behind the tested command lines)
_ALLOWED_ENV = {"CARGO_HOME", "PYTHONPATH", "RUST_BACKTRACE", "MATURIN_PEP517_ARGS"}
# The review marker in flatpak/requirements-flatpak.in. The digest is the first 16 hex
# digits of sha256(requirements-hsm.txt): any range bump there fails the test until the
# HSM pins are re-reviewed (lock regenerated) and the marker is refreshed.
_REVIEW_MARKER_RE = re.compile(
    r"^#\s*pinned-reviewed:\s*(\d{4}-\d{2}-\d{2})\s+requirements-hsm\.txt\s+sha256:([0-9a-f]{16})\s*$",
    re.M,
)


def _hsm_digest() -> str:
    return hashlib.sha256(REQUIREMENTS_HSM.read_bytes()).hexdigest()[:16]


class TestManifestParser(unittest.TestCase):
    """The shlex-based parser must not silently miss an install."""

    def test_parser_handles_quoting_operators_and_pip_spellings(self):
        installs = pip_installs_of(
            "pip3 install --prefix=/app 'a==1' 'b>=2' && pip install -r x.txt . && echo 'c==3'"
        )
        self.assertEqual([i["specs"] for i in installs], [["a==1", "b>=2"], ["."]])
        self.assertEqual(installs[1]["requirements"], ["x.txt"])
        # an unquoted range is a shell redirection, not a spec -- exactly as the shell sees it
        self.assertEqual(
            pip_installs_of("pip3 install a==1 b>=2 c==3")[0]["specs"], ["a==1", "b", "c==3"]
        )
        self.assertEqual(
            pip_installs_of("python3 -m pip install --no-deps target/wheels/x.whl")[0]["specs"],
            ["target/wheels/x.whl"],
        )
        self.assertEqual(pip_installs_of("pip3.11 install 'd==4'")[0]["specs"], ["d==4"])

    def test_parser_splits_glued_shell_operators(self):
        """``pkg;`` must yield ``pkg`` -- the operator is not part of the spec."""
        installs = pip_installs_of("pip3 install 'pkg==1';echo done;pip install other==2|cat")
        self.assertEqual([i["specs"] for i in installs], [["pkg==1"], ["other==2"]])

    def test_parser_records_options_and_requirement_files(self):
        install = pip_installs_of(
            "pip3 install --prefix=${FLATPAK_DEST} --require-hashes --no-deps -r lock.txt"
        )[0]
        self.assertEqual(install["requirements"], ["lock.txt"])
        self.assertIn("--require-hashes", install["options"])
        self.assertIn("--no-deps", install["options"])
        self.assertEqual(install["specs"], [])

    def test_string_module_entries_are_loud(self):
        """An included module file cannot be checked here and must not be skipped."""
        manifest = json.dumps({"modules": ["python3-modules.json"]})
        with self.assertRaises(ValueError):
            manifest_specs(manifest)

    def test_post_install_and_cleanup_commands_are_scanned(self):
        manifest = json.dumps(
            {
                "modules": [
                    {
                        "name": "m",
                        "build-commands": ["echo build"],
                        "post-install": ["pip3 install 'late==1'"],
                        "cleanup-commands": ["pip install --no-deps 'later==2'"],
                        "modules": [{"name": "nested", "build-commands": ["pip3 install 'n==3'"]}],
                    }
                ]
            }
        )
        self.assertEqual(sorted(manifest_specs(manifest)), ["late==1", "later==2", "n==3"])

    def test_requirement_file_must_be_a_file_source(self):
        manifest = json.dumps(
            {"modules": [{"name": "m", "build-commands": ["pip3 install -r lock.txt"]}]}
        )
        with self.assertRaises(ValueError):
            manifest_requirement_files(manifest)

    def test_lock_parser(self):
        text = (
            "# header\n"
            "cffi==2.0.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n"
            "    # via\n    #   -c requirements-prod.txt\n    #   cryptography\n"
            "fido2==2.3.0 \\\n    --hash=sha256:cc\n    # via -r flatpak/requirements-flatpak.in\n"
        )
        entries = lock_entries(text)
        self.assertEqual(entries["cffi"]["version"], "2.0.0")
        self.assertEqual(entries["cffi"]["hashes"], ["sha256:aa", "sha256:bb"])
        self.assertEqual(entries["cffi"]["via"], ["-c requirements-prod.txt", "cryptography"])
        self.assertEqual(entries["fido2"]["via"], ["-r flatpak/requirements-flatpak.in"])


class TestManifestInstallsOnlyHashLockedPackages(unittest.TestCase):
    """gitlab#378: no version in the manifest, every PyPI install hash-checked."""

    def setUp(self):
        self.manifest = MANIFEST.read_text()
        self.installs = manifest_installs(self.manifest)

    def test_exact_install_set(self):
        """The manifest performs exactly the expected pip installs, in order."""
        actual = [(tuple(i["requirements"]), tuple(i["specs"])) for i in self.installs]
        self.assertEqual(
            actual,
            EXPECTED_INSTALLS,
            "manifest pip installs changed -- every new package belongs in "
            "requirements-prod.txt or flatpak/requirements-flatpak.in, never inline",
        )

    def test_no_inline_pypi_spec(self):
        """Inline ``pkg==version`` installs are gone: they bypass hash checking."""
        inline = [
            spec
            for inst in self.installs
            for spec in inst["specs"]
            if not spec.startswith("git+") and not _is_local_path(spec)
        ]
        self.assertEqual(inline, [], f"inline PyPI installs bypass --require-hashes: {inline}")

    def test_every_install_is_no_deps(self):
        """Nothing resolves transitive dependencies at build time."""
        offenders = [
            (inst["module"], inst["requirements"] or inst["specs"])
            for inst in self.installs
            if "--no-deps" not in inst["options"]
        ]
        self.assertEqual(offenders, [], f"pip installs without --no-deps: {offenders}")

    def test_lockfile_installs_require_hashes(self):
        offenders = [
            inst["requirements"]
            for inst in self.installs
            if inst["requirements"] and "--require-hashes" not in inst["options"]
        ]
        self.assertEqual(offenders, [], f"lockfile installs without --require-hashes: {offenders}")

    def test_git_installs_are_commit_pinned(self):
        for inst in self.installs:
            for spec in inst["specs"]:
                if spec.startswith("git+"):
                    self.assertRegex(
                        spec, r"@[0-9a-f]{40}$", f"git install not commit-pinned: {spec}"
                    )

    def test_requirement_files_are_module_file_sources_that_exist(self):
        files = manifest_requirement_files(self.manifest)
        self.assertEqual(
            set(files), {"requirements-flatpak-build.txt", "requirements-flatpak.txt"}, repr(files)
        )
        for name, path in files.items():
            self.assertTrue(path.is_file(), f"{name} -> {path} does not exist")
        self.assertEqual(files["requirements-flatpak-build.txt"], FLATPAK_BUILD_LOCK.resolve())
        self.assertEqual(files["requirements-flatpak.txt"], FLATPAK_LOCK.resolve())

    def test_installed_lockfiles_are_fully_hashed(self):
        """Every entry of every installed lockfile carries at least one --hash."""
        for name, path in manifest_requirement_files(self.manifest).items():
            entries = lock_entries(path.read_text())
            self.assertGreaterEqual(len(entries), 1, f"{name}: no pins parsed")
            unhashed = sorted(pkg for pkg, e in entries.items() if not e["hashes"])
            self.assertEqual(unhashed, [], f"{name}: entries without --hash: {unhashed}")
            self.assertEqual(
                set(entries),
                set(requirements_pins(path.read_text())),
                f"{name}: parser disagreement",
            )

    def test_source_builds_use_the_hash_checked_backends(self):
        """No pip install may fetch an unhashed build backend or build an unexpected sdist.

        pip does not hash-check what it downloads into an isolated build
        environment. So: the build lock installs wheels only; the runtime lock
        installs wheels only except the named source builds, which run with
        ``--no-build-isolation --check-build-dependencies`` against the build
        lock's backends; the git install does the same.
        """
        by_target = {(tuple(i["requirements"]), tuple(i["specs"])): i for i in self.installs}
        build = by_target[(("requirements-flatpak-build.txt",), ())]
        self.assertNotIn("--no-build-isolation", build["options"])
        self.assertEqual(build["values"].get("--only-binary"), ":all:")
        self.assertNotIn("--no-binary", build["values"])

        runtime = by_target[(("requirements-flatpak.txt",), ())]
        self.assertEqual(runtime["values"].get("--only-binary"), ":all:")
        self.assertEqual(
            set(runtime["values"].get("--no-binary", "").split(",")), EXPECTED_SOURCE_BUILDS
        )
        lock = lock_entries(FLATPAK_LOCK.read_text())
        self.assertLessEqual(EXPECTED_SOURCE_BUILDS, set(lock))

        git = by_target[((), (LIBOQS_PYTHON_GIT,))]
        for inst in (runtime, git):
            self.assertIn("--no-build-isolation", inst["options"])
            self.assertIn("--check-build-dependencies", inst["options"])

    def test_installs_into_app_ignore_preinstalled_packages(self):
        """A package the SDK already ships must not satisfy (and so skip) a hashed entry."""
        dependency_installs = [i for i in self.installs if i["module"] == "python3-dependencies"]
        self.assertEqual(len(dependency_installs), 3)
        for inst in dependency_installs:
            self.assertIn("--ignore-installed", inst["options"], inst)

    def test_build_tools_are_importable_for_the_source_builds(self):
        """PYTHONPATH of the module points at the prefix step 1 installs into."""
        module = next(
            m
            for m in _iter_modules(json.loads(self.manifest)["modules"])
            if m["name"] == "python3-dependencies"
        )
        self.assertEqual(
            module["build-options"]["env"].get("PYTHONPATH"),
            f"/app/lib/python{EXPECTED_RUNTIME_PYTHON}/site-packages",
        )

    def test_no_construct_can_hide_an_installer(self):
        """Raw-text guard: nested shells, substitutions, other installers, odd pip spellings."""
        manifest = json.loads(self.manifest)
        offenders = []
        for module in _iter_modules(manifest["modules"]):
            for command in _module_commands(module):
                if _is_manifest_comment(command):
                    continue
                self.assertNotRegex(
                    command, r"[\n\r#]", f"{module['name']}: multi-line command or inline comment"
                )
                match = _HIDDEN_INSTALLER_RE.search(command)
                if match:
                    offenders.append((module["name"], match.group(0)))
            for source in module.get("sources", []):
                self.assertIsInstance(source, dict, f"{module['name']}: included source file")
                self.assertIn(
                    source.get("type"),
                    {"archive", "file", "dir"},
                    f"{module['name']}: source type {source.get('type')!r} can run commands "
                    "or is not pinned by this check",
                )
            extra_env = set(module.get("build-options", {}).get("env", {})) - _ALLOWED_ENV
            self.assertEqual(extra_env, set(), f"{module['name']}: unexpected build env")
        self.assertEqual(offenders, [])
        top = manifest.get("build-options", {})
        self.assertEqual(set(top.get("env", {})) - _ALLOWED_ENV, set())
        self.assertNotIn("--share=network", top.get("build-args", []))

    def test_comment_tricks_cannot_hide_an_install(self):
        """``#`` inside a word is not a comment for the shell; a second line is a command."""
        hidden = pip_installs_of("echo a#b; pip3 install 'evil==1'")
        self.assertEqual([i["specs"] for i in hidden], [["evil==1"]])
        self.assertFalse(_is_manifest_comment("true # c\nsh -c 'pip3 install x'"))
        self.assertTrue(_is_manifest_comment("true # it's a comment; pip3 install x"))
        self.assertEqual(pip_installs_of("true # it's a comment; pip3 install x"), [])

    def test_dependency_module_commands_are_pinned_word_for_word(self):
        """Golden list: the three installs of the dependency module, exactly."""
        module = next(
            m
            for m in _iter_modules(json.loads(self.manifest)["modules"])
            if m["name"] == "python3-dependencies"
        )
        commands = [c for c in module["build-commands"] if not _is_manifest_comment(c)]
        common = "pip3 install --prefix=${FLATPAK_DEST}"
        self.assertEqual(
            commands,
            [
                f"{common} --require-hashes --no-deps --ignore-installed --only-binary :all: "
                "-r requirements-flatpak-build.txt",
                f"{common} --require-hashes --no-deps --ignore-installed --only-binary :all: "
                f"--no-binary {EXPECTED_NO_BINARY} --no-build-isolation "
                "--check-build-dependencies -r requirements-flatpak.txt",
                f"{common} --no-deps --ignore-installed --no-build-isolation "
                f"--check-build-dependencies '{LIBOQS_PYTHON_GIT}'",
            ],
        )
        self.assertEqual(set(EXPECTED_NO_BINARY.split(",")), EXPECTED_SOURCE_BUILDS)
        for key in ("post-install", "cleanup-commands", "test-commands"):
            self.assertNotIn(key, module)

    def test_locks_do_not_replace_the_installer(self):
        for path in (FLATPAK_BUILD_LOCK, FLATPAK_LOCK):
            self.assertNotIn("pip", lock_entries(path.read_text()), path.name)

    def test_project_module_commands_are_pinned(self):
        """The module that builds threefish_native and installs the project, as a whole."""
        module = next(
            m
            for m in _iter_modules(json.loads(self.manifest)["modules"])
            if m["name"] == "openssl-encrypt"
        )
        payload = json.dumps([module["build-commands"], module["post-install"]], ensure_ascii=False)
        digest = hashlib.sha256(payload.encode()).hexdigest()
        self.assertEqual(
            digest,
            EXPECTED_PROJECT_MODULE_DIGEST,
            "the openssl-encrypt module's commands changed: review them, then set "
            f"EXPECTED_PROJECT_MODULE_DIGEST = {digest!r}",
        )
        self.assertEqual(module["sources"], [{"type": "dir", "path": ".."}])
        for key in ("cleanup-commands", "test-commands"):
            self.assertNotIn(key, module)

    def test_build_options_carry_nothing_unexpected(self):
        """No per-arch environment, no path put in front of the hash-checked tools."""
        manifest = json.loads(self.manifest)
        holders = [("<top level>", manifest)] + [
            (m["name"], m) for m in _iter_modules(manifest["modules"])
        ]
        for name, holder in holders:
            options = holder.get("build-options", {})
            self.assertLessEqual(set(options), _ALLOWED_BUILD_OPTION_KEYS, f"{name}: {options}")
            if "append-path" in options:
                self.assertEqual(options["append-path"], "/usr/lib/sdk/rust-stable/bin", name)
            self.assertLessEqual(set(options.get("build-args", [])), {"--share=network"}, name)
            self.assertLessEqual(set(options.get("env", {})), _ALLOWED_ENV, name)
            if "MATURIN_PEP517_ARGS" in options.get("env", {}):
                self.assertEqual(options["env"]["MATURIN_PEP517_ARGS"], "--locked", name)

    def test_guard_regex_has_teeth(self):
        for command in (
            "python3 -I -m pip install foo",
            "/usr/bin/python3 -m pip install foo",
            "python3 -c 'import subprocess'",
            "P=pip3; $P install foo",
            "${PIP:-pip3} install foo",
            "sh -c 'pip3 install foo'",
            "/usr/bin/pip3 install foo",
            "python3 -mpip install foo",
            "pip3 --no-cache-dir install foo",
            "pip3 download foo",
            "echo $(pip3 install foo)",
            "uv pip sync x.txt",
            "curl https://example.invalid/i.sh",
            "python3 setup.py install",
        ):
            self.assertIsNotNone(_HIDDEN_INSTALLER_RE.search(command), command)
        for command in (
            "pip3 install --prefix=${FLATPAK_DEST} --require-hashes --no-deps -r x.txt",
            "install -Dm755 openssl-encrypt /app/bin/openssl-encrypt",
        ):
            self.assertIsNone(_HIDDEN_INSTALLER_RE.search(command), command)

    def test_lockfile_sources_cannot_be_substituted(self):
        """The dependency module has exactly the two lockfiles as plain file sources."""
        module = next(
            m
            for m in _iter_modules(json.loads(self.manifest)["modules"])
            if m["name"] == "python3-dependencies"
        )
        self.assertEqual(
            module["sources"],
            [
                {"type": "file", "path": "requirements-flatpak-build.txt"},
                {"type": "file", "path": "requirements-flatpak.txt"},
            ],
        )

    def test_build_backends_are_installed_first(self):
        order = [tuple(i["requirements"]) for i in self.installs if i["requirements"]]
        self.assertEqual(
            order, [("requirements-flatpak-build.txt",), ("requirements-flatpak.txt",)]
        )
        modules = {i["module"] for i in self.installs if i["requirements"]}
        self.assertEqual(len(modules), 1, "both lockfiles are installed by one module")

    def test_network_access_is_limited_to_the_module_that_needs_it(self):
        """Only the dependency module downloads; the project module builds offline."""
        modules = json.loads(self.manifest)["modules"]
        networked = sorted(
            m["name"]
            for m in _iter_modules(modules)
            if "--share=network" in m.get("build-options", {}).get("build-args", [])
        )
        self.assertEqual(networked, ["openssl-encrypt", "python3-dependencies"])

    def test_ci_builds_threefish_with_the_same_maturin_pin(self):
        maturin = lock_entries(FLATPAK_BUILD_LOCK.read_text()).get("maturin")
        self.assertIsNotNone(maturin, "flatpak/requirements-flatpak-build.txt must pin maturin")
        ci_installs = re.findall(r"pip install (maturin\S*)", CI_FILE.read_text())
        self.assertTrue(ci_installs, "CI no longer installs maturin?")
        for inst in ci_installs:
            self.assertEqual(
                inst,
                f"maturin=={maturin['version']}",
                f"CI installs {inst}, flatpak build lock pins maturin=={maturin['version']}",
            )


class TestFlatpakBuildLock(unittest.TestCase):
    """flatpak/requirements-flatpak-build.{in,txt}: the hash-pinned build backends."""

    def setUp(self):
        self.in_text = FLATPAK_BUILD_IN.read_text()
        self.lock_text = FLATPAK_BUILD_LOCK.read_text()
        self.lock = lock_entries(self.lock_text)

    def test_direct_entries(self):
        direct = set()
        for line in self.in_text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                self.assertFalse(line.startswith("-"), f"unexpected option line: {line!r}")
                direct.add(_normalize(re.match(r"^[A-Za-z0-9_.-]+", line).group(0)))
        self.assertEqual(direct, EXPECTED_BUILD_BACKENDS)
        roots = {
            name
            for name, entry in self.lock.items()
            if any(
                v.startswith("-r ") and v.endswith("requirements-flatpak-build.in")
                for v in entry["via"]
            )
        }
        self.assertEqual(roots, EXPECTED_BUILD_BACKENDS, "regenerate the build lock")

    def test_fully_hashed_and_disjoint_from_the_runtime_lock(self):
        unhashed = sorted(pkg for pkg, e in self.lock.items() if not e["hashes"])
        self.assertEqual(unhashed, [])
        runtime = lock_entries(FLATPAK_LOCK.read_text())
        clash = {
            n: (e["version"], runtime[n]["version"])
            for n, e in self.lock.items()
            if n in runtime and runtime[n]["version"] != e["version"]
        }
        self.assertEqual(clash, {}, "a package pinned differently in the two Flatpak locks")

    def test_lockfiles_carry_no_pip_options(self):
        """Only pins, ``--hash`` continuations and comments: no ``--index-url``, ``-r``, ``-f``."""
        for path in (FLATPAK_BUILD_LOCK, FLATPAK_LOCK):
            for lineno, raw in enumerate(path.read_text().splitlines(), 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                self.assertRegex(
                    line,
                    r"^([A-Za-z0-9_.\[\]-]+==\S+ \\|--hash=sha256:[0-9a-f]{64}( \\)?)$",
                    f"{path.name}:{lineno}: unexpected line",
                )

    def test_resolved_for_the_runtime_python(self):
        for text in (self.lock_text, FLATPAK_LOCK.read_text()):
            header = text.split("\n\n", 1)[0]
            self.assertIn("--generate-hashes", header)
            self.assertIn(f"--python-version {EXPECTED_RUNTIME_PYTHON}", header)


class TestRuntimeVersion(unittest.TestCase):
    """The runtime the locks were resolved for is the one that gets built and installed."""

    def test_manifest_runtime(self):
        manifest = json.loads(MANIFEST.read_text())
        self.assertEqual(
            manifest["runtime-version"],
            EXPECTED_RUNTIME_VERSION,
            "runtime bumped: regenerate both Flatpak lockfiles for its Python and update "
            "EXPECTED_RUNTIME_VERSION / EXPECTED_RUNTIME_PYTHON",
        )
        self.assertIn(EXPECTED_RUNTIME_VERSION, FLATPAK_IN.read_text())
        self.assertIn(f"--python-version {EXPECTED_RUNTIME_PYTHON}", FLATPAK_IN.read_text())

    def test_ci_installs_the_manifest_runtime(self):
        """Every runtime the CI file installs is the one the manifest builds against."""
        refs = re.findall(r"org\.freedesktop\.[A-Za-z.\-]+//(\S+)", CI_FILE.read_text())
        self.assertGreaterEqual(len(refs), 3)
        self.assertEqual(set(refs), {EXPECTED_RUNTIME_VERSION})

    def test_build_script_runs_from_its_own_directory(self):
        """Manifest, build-dir and the --force cleanup are relative to the script (gitlab#388)."""
        lines = BUILD_SCRIPT.read_text().splitlines()
        cd = lines.index('cd "$SCRIPT_DIR"')
        first_use = min(
            i for i, line in enumerate(lines) if "flatpak-builder " in line or "rm -rf " in line
        )
        self.assertLess(cd, first_use)
        self.assertLess(cd, 12, "the cd belongs right after SCRIPT_DIR is set")

    def test_build_script_installs_the_manifest_runtime(self):
        """build-flatpak.sh derives the runtime from the manifest (it once hardcoded another)."""
        script = BUILD_SCRIPT.read_text()
        hardcoded = re.findall(r"org\.freedesktop\.[A-Za-z.\-]+//\d+\.\d+", script)
        self.assertEqual(hardcoded, [], "runtime version hardcoded in build-flatpak.sh")
        self.assertIn('["runtime-version"]', script)
        self.assertIn(
            "python3 -I -c", script, "isolated mode: no import from the working directory"
        )
        ci_job = CI_FILE.read_text().split("\nflatpak-build:\n", 1)[1].split("\n\n", 1)[0]
        self.assertRegex(
            ci_job, r"dnf install [^\n]*\bpython3\b", "the CI image must provide python3"
        )
        self.assertNotIn("open('$SCRIPT_DIR", script, "path must be passed as an argument")
        for ref in ("Platform", "Sdk", "Sdk.Extension.rust-stable"):
            self.assertIn(f"org.freedesktop.{ref}//${{RUNTIME_VERSION}}", script)


class TestFlatpakExtrasLock(unittest.TestCase):
    """flatpak/requirements-flatpak.{in,txt}: the Flatpak's complete runtime closure."""

    def setUp(self):
        self.in_text = FLATPAK_IN.read_text()
        self.lock = lock_entries(FLATPAK_LOCK.read_text())
        self.hsm = hsm_specifiers(REQUIREMENTS_HSM.read_text())

    def _direct_entries(self) -> dict:
        """``{normalized name: specifier}`` of the non-option lines of the .in file."""
        out = {}
        for line in self.in_text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*(.*)$", line)
            self.assertIsNotNone(match, f"unparseable .in line: {line!r}")
            out[_normalize(match.group(1))] = match.group(3).strip()
        return out

    def test_in_file_declares_exactly_the_expected_extras(self):
        self.assertEqual(set(self._direct_entries()), EXPECTED_FLATPAK_EXTRAS)

    def test_hsm_ranges_have_one_source_of_truth(self):
        """HSM entries are bare names constrained by requirements-hsm.txt, not re-typed ranges."""
        self.assertRegex(
            self.in_text,
            r"(?m)^-c \.\./requirements-hsm\.txt\s*$",
            "flatpak/requirements-flatpak.in must constrain on ../requirements-hsm.txt",
        )
        for name, spec in self._direct_entries().items():
            if name in self.hsm:
                self.assertEqual(spec, "", f"{name}: range belongs in requirements-hsm.txt only")

    def test_direct_entries_are_declared(self):
        """Every direct .in entry is declared in requirements-hsm.txt (or allow-listed)."""
        undeclared = sorted(
            n for n in self._direct_entries() if n not in self.hsm and n not in _DECLARED_ELSEWHERE
        )
        self.assertEqual(undeclared, [], f"declared nowhere: {undeclared}")

    def test_lock_top_level_matches_in_file(self):
        """The lock was generated from the .in: its ``-r`` roots are exactly the .in entries."""
        roots = {
            name
            for name, entry in self.lock.items()
            if any(
                v.startswith("-r ") and v.endswith("requirements-flatpak.in") for v in entry["via"]
            )
        }
        self.assertEqual(
            roots, EXPECTED_FLATPAK_EXTRAS, "regenerate flatpak/requirements-flatpak.txt"
        )
        self.assertRegex(self.in_text, r"(?m)^-r \.\./requirements-prod\.in\s*$")

    def test_lock_contains_the_whole_production_lock(self):
        """Every requirements-prod.txt package is in the Flatpak lock (same pin: see below)."""
        prod = requirements_pins(REQUIREMENTS.read_text())
        missing = sorted(set(prod) - set(self.lock))
        self.assertEqual(missing, [], f"regenerate flatpak/requirements-flatpak.txt: {missing}")

    def test_lock_roots_cover_the_declared_production_dependencies(self):
        """Each non-Windows entry of requirements-prod.in is a root of the Flatpak lock."""
        declared = set()
        for line in REQUIREMENTS_IN.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("-") or "sys_platform == 'win32'" in line:
                continue
            declared.add(_normalize(re.match(r"^[A-Za-z0-9_.\[\]-]+", line).group(0)))
        roots = {
            name
            for name, entry in self.lock.items()
            if any(v.startswith("-r ") and v.endswith("requirements-prod.in") for v in entry["via"])
        }
        self.assertEqual(roots, declared)

    def test_lock_is_resolved_for_the_runtime_python(self):
        """The reason this lock exists: dependencies gated on the runtime's Python.

        referencing needs typing-extensions only for python_version < "3.13", so
        its presence would mean the lock was resolved for an older Python than
        the runtime's (freedesktop 26.08 = Python 3.14).
        """
        self.assertNotIn("typing-extensions", self.lock)
        self.assertNotIn("typing-extensions", requirements_pins(REQUIREMENTS.read_text()))
        self.assertNotIn("python-pkcs11", self.lock, "PIV backend is not shipped in the Flatpak")

    def test_hsm_pins_satisfy_the_declared_specifiers(self):
        checked = 0
        for name, entry in self.lock.items():
            if name in self.hsm and self.hsm[name]:
                checked += 1
                self.assertTrue(
                    _satisfies(entry["version"], self.hsm[name]),
                    f"{name}=={entry['version']} violates requirements-hsm.txt ({self.hsm[name]})",
                )
        self.assertGreaterEqual(checked, 2, "yubikey-manager and fido2 must be cross-checked")

    def test_specifier_fallback_semantics(self):
        """The specifier check behaves the same with or without ``packaging``."""
        self.assertTrue(_satisfies("2.3.0", ">=2.0.0,<3.0.0"))
        self.assertFalse(_satisfies("1.1.0", ">=2.0.0,<3.0.0"))
        self.assertFalse(_satisfies("3.0.0", ">=2.0.0,<3.0.0"))
        self.assertTrue(_satisfies("5.9.2", ">=5.0.0,<6.0.0"))
        self.assertFalse(_satisfies("6.0.0", ">=5.0.0,<6.0.0"))
        self.assertTrue(_satisfies("1.16.0", "==1.16.0"))
        self.assertTrue(_satisfies("1.16.0", "~=1.4"))
        self.assertFalse(_satisfies("2.0.0", "~=1.4"))

    def test_lock_agrees_with_prod_lock_on_shared_packages(self):
        """Every package shared with requirements-prod.txt carries the identical pin."""
        prod = requirements_pins(REQUIREMENTS.read_text())
        mismatches = [
            (n, e["version"], prod[n])
            for n, e in sorted(self.lock.items())
            if n in prod and e["version"] != prod[n]
        ]
        self.assertEqual(
            mismatches, [], f"regenerate flatpak/requirements-flatpak.txt: {mismatches}"
        )
        self.assertIn("cryptography", self.lock, "the HSM stack depends on cryptography")

    def test_review_marker_is_current(self):
        """The dated marker must carry the digest of the current requirements-hsm.txt."""
        match = _REVIEW_MARKER_RE.search(self.in_text)
        self.assertIsNotNone(
            match,
            "flatpak/requirements-flatpak.in needs a line "
            "'# pinned-reviewed: YYYY-MM-DD requirements-hsm.txt sha256:<16 hex>'",
        )
        reviewed = datetime.date.fromisoformat(match.group(1))
        self.assertLessEqual(reviewed, datetime.date.today(), "review date in the future")
        self.assertEqual(
            match.group(2),
            _hsm_digest(),
            "requirements-hsm.txt changed since the Flatpak HSM pins were reviewed: "
            "regenerate flatpak/requirements-flatpak.txt (command in the .in header), "
            f"then set the marker to today's date and sha256:{_hsm_digest()}",
        )

    def test_lock_declares_how_it_was_generated(self):
        self.assertIn("--generate-hashes", FLATPAK_LOCK.read_text().split("\n\n", 1)[0])
        self.assertIn("--generate-hashes", self.in_text)


# gitlab#378 (4): the in-app install hints must quote the SAME fido2 range as
# requirements-hsm.txt (they said `fido2>=1.1.0` long after the floor moved to 2.0).
_HINT_FILES = [
    *sorted((REPO_ROOT / "openssl_encrypt").rglob("*.py")),
    *sorted((REPO_ROOT / "openssl_encrypt" / "docs").rglob("*.md")),
    REPO_ROOT / "README.md",
]
_FIDO2_HINT_RE = re.compile(r"(?<![\w-])fido2((?:[<>=!~][^'\"\s)]*))")


class TestFido2InstallHints(unittest.TestCase):
    def test_every_fido2_hint_matches_requirements_hsm(self):
        expected = hsm_specifiers(REQUIREMENTS_HSM.read_text())["fido2"]
        self.assertTrue(expected, "requirements-hsm.txt must constrain fido2")
        offenders = []
        hits = 0
        for path in _HINT_FILES:
            if path.name == Path(__file__).name or "unittests" in path.parts:
                continue
            for lineno, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                for match in _FIDO2_HINT_RE.finditer(line):
                    hits += 1
                    if match.group(1) != expected:
                        offenders.append(
                            f"{path.relative_to(REPO_ROOT)}:{lineno}: fido2{match.group(1)}"
                        )
        self.assertEqual(
            offenders, [], f"install hints disagree with requirements-hsm.txt ({expected})"
        )
        self.assertGreaterEqual(hits, 3, "expected the CLI, plugin and guide hints to be found")


class TestLockRegenerationCheck(unittest.TestCase):
    """scripts/check_flatpak_locks.py and its CI jobs (gitlab#388)."""

    @classmethod
    def setUpClass(cls):
        import importlib.util

        path = REPO_ROOT / "scripts" / "check_flatpak_locks.py"
        spec = importlib.util.spec_from_file_location("check_flatpak_locks", path)
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def test_parser_agrees_with_this_module(self):
        for path in (FLATPAK_LOCK, FLATPAK_BUILD_LOCK):
            text = path.read_text()
            theirs = self.mod.lock_entries(text)
            ours = lock_entries(text)
            self.assertEqual(set(theirs), set(ours))
            for name, (version, hashes) in theirs.items():
                self.assertEqual(version, ours[name]["version"])
                self.assertEqual(len(hashes), len(ours[name]["hashes"]))

    def test_differences(self):
        h1, h2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
        base = {"a": ("1.0", frozenset({h1}))}
        diff = self.mod.differences
        self.assertEqual(diff(base, base), [])
        self.assertEqual(len(diff(base, {})), 1)  # entry the resolver does not produce
        self.assertEqual(len(diff({}, base)), 1)  # entry missing from the lock
        self.assertEqual(len(diff(base, {"a": ("1.1", frozenset({h1}))})), 1)  # version
        self.assertEqual(len(diff(base, {"a": ("1.0", frozenset({h2}))})), 1)  # foreign hash
        self.assertEqual(len(diff(base, {"a": ("1.0", frozenset({h1, h2}))})), 1)  # hash set

    def test_cutoff_marker(self):
        """Both inputs record one resolution cut-off, not in the future, also in the command."""
        cutoffs = set()
        for path in (FLATPAK_IN, FLATPAK_BUILD_IN):
            text = path.read_text()
            cutoff = self.mod.recorded_cutoff(text)
            cutoffs.add(cutoff)
            self.assertIn(f"--exclude-newer {cutoff}", text, f"{path.name}: command and marker")
        self.assertEqual(len(cutoffs), 1, "both lockfiles are resolved at the same cut-off")
        with self.assertRaises(ValueError):
            self.mod.recorded_cutoff("# no marker here\n")
        with self.assertRaises(ValueError):  # a future cut-off excludes nothing
            self.mod.recorded_cutoff("# resolved-before: 2999-01-01T00:00:00Z\n")
        with self.assertRaises(ValueError):
            self.mod.lock_entries("a==1 \\\n    --hash=sha256:" + "1" * 64 + "\na==2\n")
        with self.assertRaises(ValueError):
            self.mod.recorded_cutoff(
                "# resolved-before: 2026-01-01T00:00:00Z\n# resolved-before: 2026-01-02T00:00:00Z\n"
            )

    def test_resolver_cannot_be_redirected(self):
        """No configuration file, a fixed index, no UV_* / PIP_* environment."""
        argv = self.mod.compile_command("x.in", (), "x.txt", "2026-01-01T00:00:00Z")
        self.assertIn("--no-config", argv)
        self.assertEqual(argv[argv.index("--default-index") + 1], "https://pypi.org/simple")
        self.assertEqual(argv[argv.index("--exclude-newer") + 1], "2026-01-01T00:00:00Z")
        self.assertNotIn("--exclude-newer", self.mod.compile_command("x.in", (), "x.txt"))
        env = self.mod.resolver_environment(
            {"PATH": "/bin", "UV_INDEX_URL": "x", "uv_constraint": "y", "PIP_INDEX_URL": "z"}
        )
        self.assertEqual(env, {"PATH": "/bin"})
        for name in ("uv.toml", ".uv.toml"):
            self.assertFalse((REPO_ROOT / name).exists(), f"{name} would configure the resolver")

    def test_commands_match_the_documented_ones(self):
        self.assertEqual(self.mod.RUNTIME_PYTHON, EXPECTED_RUNTIME_PYTHON)
        locks = {lock: (source, constraints) for lock, source, constraints in self.mod.LOCKS}
        self.assertEqual(
            locks,
            {
                "flatpak/requirements-flatpak.txt": (
                    "flatpak/requirements-flatpak.in",
                    ("requirements-prod.txt",),
                ),
                "flatpak/requirements-flatpak-build.txt": (
                    "flatpak/requirements-flatpak-build.in",
                    (),
                ),
            },
        )
        for lock, (source, constraints) in locks.items():
            cutoff = self.mod.recorded_cutoff((REPO_ROOT / source).read_text())
            argv = self.mod.compile_command(source, constraints, lock, cutoff)
            self.assertEqual(argv[:3], ["uv", "pip", "compile"])
            skip = {"--quiet", "--refresh", "--default-index", self.mod.INDEX_URL}
            documented = " ".join(a for a in argv if a not in skip)
            header = (REPO_ROOT / lock).read_text().split("\n", 2)[1]
            self.assertEqual(header, f"#    {documented}", f"{lock}: header vs check script")

    def test_resolver_is_hash_pinned_and_ci_runs_the_check(self):
        resolver = lock_entries((REPO_ROOT / "flatpak" / "requirements-lockcheck.txt").read_text())
        self.assertEqual(set(resolver), {"uv"})
        self.assertTrue(resolver["uv"]["hashes"])
        ci = CI_FILE.read_text()
        for job, command in (
            ("flatpak-lock-check", "python scripts/check_flatpak_locks.py"),
            ("flatpak-lock-freshness", "python scripts/check_flatpak_locks.py --fresh"),
        ):
            block = ci.split(f"\n{job}:\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn(
                "pip install --require-hashes --no-deps -r flatpak/requirements-lockcheck.txt",
                block,
            )
            self.assertIn(f"    - {command}\n", block)
        blocking = ci.split("\nflatpak-lock-check:\n", 1)[1].split("\n\n", 1)[0]
        self.assertNotIn("allow_failure", blocking, "the integrity check must block")
        # unconditional on the long-lived and release refs; `changes:` only narrows
        # feature-branch and merge-request pipelines
        rules = re.findall(
            r"    - if: ([^\n]+)\n((?:      [^\n]+\n|        [^\n]+\n)*)", blocking + "\n"
        )
        conditional = {cond for cond, extra in rules if "changes:" in extra}
        self.assertEqual(len(rules), 8)
        self.assertEqual(len(conditional), 2)
        for cond, extra in rules:
            if "changes:" not in extra:
                self.assertEqual(extra, "", f"{cond}: must stay unconditional")
        for cond in conditional:
            self.assertTrue("feature" in cond or "merge_request_event" in cond, cond)


if __name__ == "__main__":
    unittest.main()
