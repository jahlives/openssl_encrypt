#!/usr/bin/env python3
"""Re-derive the Flatpak lockfiles and compare them with the committed ones (gitlab#388).

``test_flatpak_pin_consistency.py`` checks the lockfiles against each other
and against the manifest, but it cannot tell whether an entry or a hash in
them is what the package index really serves: a hand-edited hash, an added
entry with a plausible ``# via`` comment or a pin swapped for another real
release passes it. This script asks the resolver again.

Each ``.in`` file records a cut-off (``# resolved-before: <UTC timestamp>``);
the resolver ignores every file uploaded after it, which makes the
resolution reproducible.

Modes:

* default (integrity): resolve with the recorded cut-off. The result must be
  the committed lockfile: same packages, same versions, same hashes. A
  difference means the lockfile was not produced from its inputs (or a file
  it pins was removed from the index).
* ``--fresh``: resolve without the cut-off and report what a regeneration
  today would change (new upstream releases, files added to pinned
  versions). A staleness signal, not an integrity check.

Not covered: a compromise of the index itself; ``requirements-prod.txt``, which
is taken as a fixed input (it is on the integrity-protected file list); and a
cut-off moved back in time together with an honestly regenerated lockfile,
which yields genuine but older releases wherever the inputs leave a range -
a change of the ``# resolved-before:`` line deserves the same review as a pin.

Needs network access and ``uv`` (pinned in flatpak/requirements-lockcheck.txt).
The resolver runs with ``--no-config`` against the default index and without
``UV_*`` / ``PIP_*`` environment variables, so neither a configuration file in
the checkout nor the CI environment can redirect it.
Run from anywhere; paths are resolved against the repository root.

Exit status: 0 reproduced, 1 differences, 2 the check could not run.
"""

import argparse
import datetime
import os
import re
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_PYTHON = "3.14"
INDEX_URL = "https://pypi.org/simple"
_CUTOFF_RE = re.compile(r"^# resolved-before: (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s*$", re.M)
# (lockfile, input file, extra constraint files) - mirrors the commands documented in
# the .in headers and recorded in the lockfile headers.
LOCKS: List[Tuple[str, str, Tuple[str, ...]]] = [
    (
        "flatpak/requirements-flatpak.txt",
        "flatpak/requirements-flatpak.in",
        ("requirements-prod.txt",),
    ),
    ("flatpak/requirements-flatpak-build.txt", "flatpak/requirements-flatpak-build.in", ()),
]
_ENTRY_SPLIT_RE = re.compile(r"(?m)^(?=[A-Za-z0-9])")
_PIN_RE = re.compile(r"^([A-Za-z0-9_.\[\]-]+)==(\S+)")
_HASH_RE = re.compile(r"--hash=(sha256:[0-9a-f]{64})")

Entries = Dict[str, Tuple[str, frozenset]]


def lock_entries(text: str) -> Entries:
    """Parse a hashed lockfile.

    Args:
        text: Content of a ``pkg==version \\ --hash=...`` lockfile.

    Returns:
        ``{normalized name: (version, frozenset of sha256 hashes)}``.

    Raises:
        ValueError: If a package is pinned more than once.
    """
    entries: Entries = {}
    for block in _ENTRY_SPLIT_RE.split(text):
        match = _PIN_RE.match(block)
        if match:
            name = re.sub(r"[-_.]+", "-", match.group(1).split("[")[0]).lower()
            if name in entries:
                raise ValueError(f"{name} is pinned more than once")
            entries[name] = (match.group(2), frozenset(_HASH_RE.findall(block)))
    return entries


def recorded_cutoff(input_text: str) -> str:
    """The ``# resolved-before:`` timestamp of an ``.in`` file.

    Args:
        input_text: Content of the ``.in`` file.

    Returns:
        The UTC timestamp string.

    Raises:
        ValueError: If the file has no (or more than one) marker, or the
            timestamp lies in the future (nothing would be excluded).
    """
    found = _CUTOFF_RE.findall(input_text)
    if len(found) != 1:
        raise ValueError(f"expected exactly one '# resolved-before:' marker, found {len(found)}")
    when = datetime.datetime.strptime(found[0], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc
    )
    if when > datetime.datetime.now(datetime.timezone.utc):
        raise ValueError(f"'# resolved-before: {found[0]}' lies in the future")
    return found[0]


def resolver_environment(environ: Dict[str, str]) -> Dict[str, str]:
    """The environment the resolver runs with: no ``UV_*`` / ``PIP_*`` settings.

    Args:
        environ: The current process environment.

    Returns:
        A copy without variables that configure uv or pip (index, constraints,
        overrides, cut-off, ...).
    """
    return {k: v for k, v in environ.items() if not k.upper().startswith(("UV_", "PIP_"))}


def differences(committed: Entries, derived: Entries) -> List[str]:
    """Describe the differences between two parsed lockfiles.

    Args:
        committed: Entries of the lockfile in the repository.
        derived: Entries the resolver produced now.

    Returns:
        Human-readable difference lines (empty when nothing differs).
    """
    out = []
    for name in sorted(set(committed) | set(derived)):
        if name not in derived:
            out.append(f"{name}: in the committed lockfile but not produced by the resolver")
        elif name not in committed:
            out.append(f"{name}: produced by the resolver but missing from the committed lockfile")
        elif committed[name][0] != derived[name][0]:
            out.append(f"{name}: committed {committed[name][0]}, resolver {derived[name][0]}")
        elif committed[name][1] != derived[name][1]:
            extra = sorted(committed[name][1] - derived[name][1])
            missing = sorted(derived[name][1] - committed[name][1])
            out.append(
                f"{name}=={committed[name][0]}: hashes differ "
                f"(only committed: {extra or '-'}; only on the index: {missing or '-'})"
            )
    return out


def compile_command(
    input_file: str, constraints: Tuple[str, ...], output: str, cutoff: str = ""
) -> List[str]:
    """The resolver invocation for one lockfile.

    Args:
        input_file: Repository-relative ``.in`` file.
        constraints: Repository-relative constraint files.
        output: Path the resolver writes to.
        cutoff: ``--exclude-newer`` timestamp; empty for a fresh resolution.

    Returns:
        The argv list (run with the repository root as working directory).
    """
    command = [
        "uv",
        "pip",
        "compile",
        "--quiet",
        "--default-index",
        INDEX_URL,
        "--refresh",
        "--no-config",
        "--generate-hashes",
        "--python-version",
        RUNTIME_PYTHON,
        "--python-platform",
        "linux",
    ]
    if cutoff:
        command += ["--exclude-newer", cutoff]
    for constraint in constraints:
        command += ["--constraint", constraint]
    return command + ["--output-file", output, input_file]


def main() -> int:
    """Run the check.

    Returns:
        0 when every lockfile is reproduced, 1 on differences, 2 when the
        check could not run (resolver missing or failing, unreadable input).
    """
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="resolve without the recorded cut-off (staleness report)",
    )
    args = parser.parse_args()
    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        for index, (lock, input_file, constraints) in enumerate(LOCKS):
            output = str(Path(tmp) / f"derived-{index}.txt")
            try:
                committed = lock_entries((REPO_ROOT / lock).read_text())
                input_text = (REPO_ROOT / input_file).read_text()
                if not committed:
                    raise ValueError("the committed lockfile has no entries")
            except (OSError, ValueError) as exc:
                print(f"{lock}: cannot read the lockfile or its input: {exc}")
                return 2
            try:
                cutoff = "" if args.fresh else recorded_cutoff(input_text)
                subprocess.run(  # nosec B603
                    compile_command(input_file, constraints, output, cutoff),
                    cwd=REPO_ROOT,
                    env=resolver_environment(dict(os.environ)),
                    check=True,
                )
            except FileNotFoundError:
                print(
                    "uv not found: pip install --require-hashes -r flatpak/requirements-lockcheck.txt"
                )
                return 2
            except (subprocess.CalledProcessError, ValueError) as exc:
                print(f"{lock}: the resolver could not reproduce the inputs: {exc}")
                return 2
            diffs = differences(committed, lock_entries(Path(output).read_text()))
            if diffs:
                failed = True
                print(f"{lock}: {len(diffs)} difference(s)")
                for line in diffs:
                    print(f"  {line}")
            else:
                print(f"{lock}: reproduced ({len(committed)} entries)")
    if failed and args.fresh:
        print("A regeneration would change the lockfiles: review the new releases, regenerate.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
