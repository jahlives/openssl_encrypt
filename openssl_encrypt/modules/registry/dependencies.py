#!/usr/bin/env python3
"""
Optional-dependency table for the algorithm registries (gitlab#341, github#196).

Several supported algorithms are backed by libraries that a plain
``pip install -r requirements.txt`` may not provide (a locally built Rust
extension, a C library built from source, HSM client libraries). Each registry
class already answers ``is_available()``; this module adds the ONE place that
says *what* is missing and *how to install it*, so ``list-algorithms``,
``list-available-algorithms`` and the ``check-*`` commands report the same
facts and a fresh environment can be validated without touching any file.

Nothing here runs on the encrypt or decrypt path: the report is file-independent
by design, so it cannot become an oracle about a file's contents or a password.
"""

import importlib
import importlib.metadata
import re
import subprocess  # nosec B404 - the RandomX probe isolates a native import in a child
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

HSM_INSTALL = "pip install -r requirements-hsm.txt"


@dataclass(frozen=True)
class OptionalDependency:
    """One optional library and what it enables.

    Attributes:
        key: Stable identifier (also the key in the JSON ``libraries`` block).
        import_name: Module whose import proves the library is usable.
        package: Distribution (pip) name shown to the user.
        install: The exact install step; a shell command the user can copy.
        algorithms: Canonical algorithm names this library enables.
        categories: Registry categories whose EVERY algorithm needs this
            library (used for liboqs: all KEMs and signatures).
        kind: ``"algorithm"`` (backs registry algorithms) or ``"hsm"``
            (backs a hardware-token backend; no registry entry).
        backends: For ``kind == "hsm"``, the HSM backend names enabled.
        dist_name: Distribution name for ``importlib.metadata.version``;
            defaults to ``package``.
    """

    key: str
    import_name: str
    package: str
    install: str
    algorithms: Tuple[str, ...] = ()
    categories: Tuple[str, ...] = ()
    kind: str = "algorithm"
    backends: Tuple[str, ...] = ()
    dist_name: Optional[str] = None
    extra_import_names: Tuple[str, ...] = field(default=())


@dataclass(frozen=True)
class DependencyStatus:
    """Probe result for one dependency."""

    dependency: OptionalDependency
    available: bool
    version: Optional[str]


DEPENDENCIES: Tuple[OptionalDependency, ...] = (
    OptionalDependency(
        key="threefish_native",
        import_name="threefish_native",
        package="openssl-encrypt-threefish",
        install="pip install ./threefish_native   # builds the Rust extension with maturin (Rust toolchain required)",
        algorithms=("threefish-512", "threefish-1024"),
    ),
    OptionalDependency(
        key="argon2-cffi",
        import_name="argon2",
        package="argon2-cffi",
        install="pip install argon2-cffi",
        algorithms=("argon2id", "argon2i", "argon2d"),
    ),
    OptionalDependency(
        key="blake3",
        import_name="blake3",
        package="blake3",
        install="pip install blake3",
        algorithms=("blake3",),
    ),
    OptionalDependency(
        key="whirlpool",
        import_name="whirlpool",
        package="whirlpool-py311",
        install="pip install whirlpool-py311   # source build: needs python3-dev and a C compiler",
        algorithms=("whirlpool",),
    ),
    OptionalDependency(
        key="randomx",
        import_name="randomx_native",
        extra_import_names=("randomx",),
        package="openssl-encrypt-randomx",
        install="pip install openssl-encrypt-randomx",
        algorithms=("randomx",),
    ),
    OptionalDependency(
        key="liboqs",
        import_name="oqs",
        package="liboqs-python",
        install="scripts/build_local_deps.sh   # builds liboqs 0.12.0 + the pinned liboqs-python commit",
        categories=("kems", "signatures"),
    ),
    OptionalDependency(
        key="yubikey-manager",
        import_name="ykman",
        package="yubikey-manager",
        install=HSM_INSTALL,
        kind="hsm",
        backends=("yubikey", "onlykey"),
    ),
    OptionalDependency(
        key="fido2",
        import_name="fido2",
        package="fido2",
        install=HSM_INSTALL,
        kind="hsm",
        backends=("fido2",),
    ),
    OptionalDependency(
        key="python-pkcs11",
        import_name="pkcs11",
        package="python-pkcs11",
        install=HSM_INSTALL,
        kind="hsm",
        backends=("piv",),
    ),
)

_CATEGORY_ALIASES = {
    "cipher": "ciphers",
    "hash": "hashes",
    "kdf": "kdfs",
    "kem": "kems",
    "signature": "signatures",
}

_probe_cache: Dict[str, DependencyStatus] = {}


def _registries():
    """Return the five default registries keyed by plural category name."""
    from .cipher_registry import CipherRegistry
    from .hash_registry import HashRegistry
    from .kdf_registry import KDFRegistry
    from .kem_registry import KEMRegistry
    from .signature_registry import SignatureRegistry

    return {
        "ciphers": CipherRegistry.default(),
        "hashes": HashRegistry.default(),
        "kdfs": KDFRegistry.default(),
        "kems": KEMRegistry.default(),
        "signatures": SignatureRegistry.default(),
    }


def _registered_names() -> Dict[str, List[str]]:
    return {cat: reg.list_names() for cat, reg in _registries().items()}


def dependency_by_key(key: str) -> OptionalDependency:
    """Return the table entry with ``key``.

    Raises:
        KeyError: If no such dependency exists.
    """
    for dep in DEPENDENCIES:
        if dep.key == key:
            return dep
    raise KeyError(key)


def active_dependencies() -> List[OptionalDependency]:
    """Dependencies relevant on this line: HSM entries always; algorithm
    entries only when at least one of their algorithms is registered here
    (e.g. whirlpool exists on 1.4.x only)."""
    names = _registered_names()
    registered = {n for lst in names.values() for n in lst}
    out = []
    for dep in DEPENDENCIES:
        if dep.kind == "hsm":
            out.append(dep)
        elif dep.categories and any(names.get(c) for c in dep.categories):
            out.append(dep)
        elif any(a in registered for a in dep.algorithms):
            out.append(dep)
    return out


def dependency_for_algorithm(name: str, category: Optional[str] = None):
    """Return the dependency behind ``name``, or ``None`` if it needs none.

    Args:
        name: Canonical algorithm name.
        category: Optional registry category (singular or plural form);
            needed to resolve the category-wide liboqs entry.
    """
    cat = _CATEGORY_ALIASES.get(category, category) if category else None
    for dep in DEPENDENCIES:
        if name in dep.algorithms:
            return dep
    for dep in DEPENDENCIES:
        if dep.categories:
            if cat is not None and cat in dep.categories:
                return dep
            if cat is None:
                names = _registered_names()
                if any(name in names.get(c, []) for c in dep.categories):
                    return dep
    return None


def missing_dependency_note(name: str, category: Optional[str] = None) -> str:
    """Human note appended to an unavailable algorithm's listing line."""
    dep = dependency_for_algorithm(name, category)
    if dep is None:
        return "(not available in this environment)"
    return f"(missing: {dep.install.split('   #')[0].strip()} -- package {dep.package})"


def _dist_version(dep: OptionalDependency) -> Optional[str]:
    try:
        return importlib.metadata.version(dep.dist_name or dep.package)
    except importlib.metadata.PackageNotFoundError:
        return None


def _module_version(module) -> Optional[str]:
    v = getattr(module, "__version__", None)
    return str(v) if v else None


def _sanitize(text: Optional[str]) -> Optional[str]:
    if text is None:
        return None
    return re.sub(r"[^\x20-\x7e]", "?", str(text))[:64]


def _probe_randomx(dep: OptionalDependency) -> DependencyStatus:
    """RandomX bindings are native code that can die with SIGILL on import,
    so the registry probes them in a child process; reuse that verdict and
    read the version the same way (scrubbed child environment, gitlab#88)."""
    from .kdf_registry import KDFRegistry

    available = KDFRegistry.default().is_available("randomx")
    version = None
    if available:
        try:
            from ..randomx import _get_python_executable, _get_subprocess_env

            python_exe = _get_python_executable()
        except Exception:
            python_exe = None
        if python_exe is not None:
            for module_name in (dep.import_name, *dep.extra_import_names):
                try:
                    proc = subprocess.run(  # nosec B603 - fixed argv, scrubbed env
                        [
                            python_exe,
                            "-c",
                            f"import {module_name} as m; print(getattr(m, '__version__', 'installed'))",
                        ],
                        capture_output=True,
                        timeout=10,
                        check=False,
                        env=_get_subprocess_env(),
                    )
                except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
                    continue
                if proc.returncode == 0:
                    raw = proc.stdout.decode(errors="replace").strip()
                    version = f"{_sanitize(raw)} ({module_name})"
                    break
    return DependencyStatus(dep, available, version)


def _probe_liboqs(dep: OptionalDependency) -> DependencyStatus:
    try:
        oqs = importlib.import_module(dep.import_name)
    except Exception:
        return DependencyStatus(dep, False, None)
    version = None
    for attr in ("get_version", "oqs_version", "OQS_VERSION"):
        candidate = getattr(oqs, attr, None)
        if candidate is None:
            continue
        try:
            version = candidate() if callable(candidate) else candidate
        except Exception:
            continue
        break
    return DependencyStatus(dep, True, _sanitize(version) or _dist_version(dep) or "installed")


def probe(dep: OptionalDependency) -> DependencyStatus:
    """Probe one dependency (cached until :func:`reset_probe_caches`)."""
    cached = _probe_cache.get(dep.key)
    if cached is not None:
        return cached
    if dep.key == "randomx":
        status = _probe_randomx(dep)
    elif dep.key == "liboqs":
        status = _probe_liboqs(dep)
    else:
        try:
            module = importlib.import_module(dep.import_name)
        except Exception:
            status = DependencyStatus(dep, False, None)
        else:
            version = _dist_version(dep) or _module_version(module) or "installed"
            status = DependencyStatus(dep, True, _sanitize(version))
    _probe_cache[dep.key] = status
    return status


def reset_probe_caches() -> None:
    """Forget cached probe results, including the registry classes' own
    ``_available`` memo, so a test can simulate a missing library."""
    _probe_cache.clear()
    for reg in _registries().values():
        for name in reg.list_names():
            cls = reg.get_class(name)
            if "_available" in vars(cls):
                cls._available = None


def _status_dict(status: DependencyStatus) -> Dict:
    dep = status.dependency
    d = {
        "available": status.available,
        "version": status.version,
        "package": dep.package,
        "install": dep.install,
    }
    if dep.kind == "hsm":
        d["backends"] = list(dep.backends)
    else:
        algos = list(dep.algorithms)
        if dep.categories:
            names = _registered_names()
            for c in dep.categories:
                algos.extend(names.get(c, []))
        d["required_for"] = algos
    return d


def dependency_report() -> Dict[str, Dict]:
    """Return ``{"libraries": {...}, "hsm_backends": {...}}`` for this line."""
    libraries: Dict[str, Dict] = {}
    hsm: Dict[str, Dict] = {}
    for dep in active_dependencies():
        entry = _status_dict(probe(dep))
        (hsm if dep.kind == "hsm" else libraries)[dep.key] = entry
    return {"libraries": libraries, "hsm_backends": hsm}


def algorithm_availability(categories: Optional[List[str]] = None) -> Dict[str, Dict[str, Dict]]:
    """Per-algorithm availability for the JSON view.

    Returns:
        ``{category: {name: {"available", "security_level", "missing_dependency"}}}``
        where ``missing_dependency`` is ``None`` or ``{"package", "install"}``.
    """
    regs = _registries()
    wanted = [_CATEGORY_ALIASES.get(c, c) for c in (categories or regs.keys())]
    out: Dict[str, Dict[str, Dict]] = {}
    for cat in wanted:
        reg = regs[cat]
        cat_out: Dict[str, Dict] = {}
        for name, (info, available) in sorted(reg.list_all().items()):
            missing = None
            if not available:
                dep = dependency_for_algorithm(name, cat)
                missing = {"package": dep.package, "install": dep.install} if dep else {}
            cat_out[name] = {
                "available": bool(available),
                "security_level": info.security_level.name.lower(),
                "missing_dependency": missing,
            }
        out[cat] = cat_out
    return out


def supported_algorithm_summary(
    categories: Optional[List[str]] = None,
) -> Tuple[int, int, List[str]]:
    """Return ``(available, total, missing_names)`` over the given categories
    (all five by default)."""
    availability = algorithm_availability(categories)
    total = available = 0
    missing: List[str] = []
    for cat_out in availability.values():
        for name, entry in cat_out.items():
            total += 1
            if entry["available"]:
                available += 1
            else:
                missing.append(name)
    return available, total, sorted(missing)


def format_dependency_sections() -> str:
    """Human-readable Libraries / HSM backends sections for ``list-algorithms``."""
    report = dependency_report()
    lines = ["Libraries:", "=" * len("Libraries:"), ""]
    for key, entry in report["libraries"].items():
        mark = "✓" if entry["available"] else "✗"
        version = f" {entry['version']}" if entry["available"] and entry["version"] else ""
        line = f"  {mark} {entry['package']:25s}{version}"
        if not entry["available"]:
            line += f"  (missing: {entry['install']})"
        enables = ", ".join(entry["required_for"][:6])
        if len(entry["required_for"]) > 6:
            enables += ", ..."
        lines.append(line)
        lines.append(f"      enables: {enables}")
    lines += ["", "HSM backends:", "=" * len("HSM backends:"), ""]
    for key, entry in report["hsm_backends"].items():
        mark = "✓" if entry["available"] else "✗"
        version = f" {entry['version']}" if entry["available"] and entry["version"] else ""
        line = f"  {mark} {entry['package']:25s}{version}  backends: {', '.join(entry['backends'])}"
        if not entry["available"]:
            line += f"  (missing: {entry['install']})"
        lines.append(line)
    return "\n".join(lines)


def format_summary(categories: Optional[List[str]] = None) -> str:
    """One-line summary plus, when something is missing, the fix per algorithm."""
    available, total, missing = supported_algorithm_summary(categories)
    lines = [f"{available} of {total} supported algorithms available in this environment."]
    if missing:
        lines.append("Missing:")
        for name in missing:
            lines.append(f"  ✗ {name:25s} {missing_dependency_note(name)}")
    return "\n".join(lines)


__all__ = [
    "DEPENDENCIES",
    "DependencyStatus",
    "OptionalDependency",
    "active_dependencies",
    "algorithm_availability",
    "dependency_by_key",
    "dependency_for_algorithm",
    "dependency_report",
    "format_dependency_sections",
    "format_summary",
    "missing_dependency_note",
    "probe",
    "reset_probe_caches",
    "supported_algorithm_summary",
]
