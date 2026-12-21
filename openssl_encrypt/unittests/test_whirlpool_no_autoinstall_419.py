#!/usr/bin/env python3
"""gitlab#419: nothing is installed, downloaded or linked when the package is imported.

Importing ``crypt_core`` without an importable ``whirlpool`` module ran
``pip install whirlpool-py311`` (or ``whirlpool-py313`` / ``Whirlpool``, the
first after asking pypi.org without a timeout) - no version, no hash, no
question - and, where a build for another interpreter was found, created a
link or a copy inside site-packages. Both now only happen in the explicit
``whirlpool-setup`` command, and the installation not at all: the command
names what to install.
"""

import json
import os
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import setup_whirlpool

ROOT = Path(__file__).resolve().parents[2]

PROBE = textwrap.dedent("""
    import glob, json, os, shutil, socket, subprocess, sys
    calls = []
    for name in ("whirlpool", "whirlpool_py311", "pywhirlpool"):
        sys.modules[name] = None  # importing it raises ImportError
    def refused(cmd, *a, **k):
        calls.append(["subprocess"] + [str(c) for c in cmd])
        raise subprocess.CalledProcessError(1, cmd)
    subprocess.check_call = refused
    def no_network(address, *a, **k):
        calls.append(["network", str(address)])
        raise OSError("blocked by the test")
    socket.create_connection = no_network
    os.symlink = lambda *a, **k: calls.append(["symlink"] + [str(x) for x in a])
    shutil.copy2 = lambda *a, **k: calls.append(["copy"] + [str(x) for x in a])
    if MODE == "no-build":
        real_glob = glob.glob
        glob.glob = lambda p, *a, **k: [] if "hirlpool" in str(p) else real_glob(p, *a, **k)
    elif MODE == "foreign-build":
        real_glob = glob.glob
        glob.glob = lambda p, *a, **k: (
            ["/nonexistent/whirlpool-py311.cpython-39-x86_64-linux-gnu.so"]
            if "hirlpool" in str(p) else real_glob(p, *a, **k)
        )
    import openssl_encrypt.modules.crypt_core as core
    print("PROBE " + json.dumps({"available": core.WHIRLPOOL_AVAILABLE, "calls": calls}))
    """)


def _probe(mode):
    env = dict(os.environ, PYTHONPATH=str(ROOT), PQC_QUIET="true")
    env.pop("FLATPAK_ID", None)
    env.pop("FLATPAK_DEST", None)
    done = subprocess.run(  # nosec B603 - this interpreter, a fixed script
        [sys.executable, "-c", f"MODE = {mode!r}\n" + PROBE],
        capture_output=True,
        text=True,
        env=env,
        timeout=300,
    )
    lines = [line for line in done.stdout.splitlines() if line.startswith("PROBE ")]
    assert lines, done.stdout[-2000:] + done.stderr[-2000:]
    return json.loads(lines[-1][len("PROBE ") :])


class TestImportingThePackageChangesNothing(unittest.TestCase):
    def test_no_whirlpool_build_at_all(self):
        report = _probe("no-build")
        self.assertEqual(report["calls"], [])
        self.assertFalse(report["available"])

    def test_a_build_for_another_interpreter(self):
        report = _probe("foreign-build")
        self.assertEqual(report["calls"], [])


class TestTheSetupModule(unittest.TestCase):
    def test_the_source_starts_no_installer_and_asks_no_server(self):
        source = Path(setup_whirlpool.__file__).read_text(encoding="utf-8")
        for needle in ("check_call", "pypi.org", "requests", "import subprocess", "urlopen"):
            self.assertNotIn(needle, source, needle)

    def test_install_whirlpool_installs_nothing_and_names_the_package(self):
        with mock.patch("subprocess.check_call") as check_call, mock.patch(
            "subprocess.run"
        ) as run, self.assertLogs("setup_whirlpool", level="WARNING") as logs:
            self.assertFalse(setup_whirlpool.install_whirlpool())
        check_call.assert_not_called()
        run.assert_not_called()
        text = "\n".join(logs.output)
        self.assertIn("whirlpool-py311", text)
        self.assertIn("--require-hashes", text)

    def _without_whirlpool(self):
        return mock.patch.dict(sys.modules, {"whirlpool": None, "whirlpool_py311": None})

    def test_setup_whirlpool_links_nothing_unless_asked(self):
        with self._without_whirlpool(), mock.patch.object(
            setup_whirlpool, "create_whirlpool_symlink", return_value=True
        ) as link:
            self.assertFalse(setup_whirlpool.setup_whirlpool())
            link.assert_not_called()
            self.assertTrue(setup_whirlpool.setup_whirlpool(make_link=True))
            link.assert_called_once()

    def test_the_explicit_command_may_link_but_never_installs(self):
        with self._without_whirlpool(), mock.patch.object(
            setup_whirlpool, "find_whirlpool_modules", return_value=[]
        ), mock.patch.object(
            setup_whirlpool, "is_flatpak_environment", return_value=False
        ), mock.patch(
            "subprocess.check_call"
        ) as check_call:
            self.assertEqual(setup_whirlpool.main(), 1)
        check_call.assert_not_called()

    def test_an_importable_module_needs_nothing(self):
        fake = mock.Mock()
        with mock.patch.dict(sys.modules, {"whirlpool": fake}), mock.patch.object(
            setup_whirlpool, "create_whirlpool_symlink"
        ) as link:
            self.assertTrue(setup_whirlpool.setup_whirlpool())
            link.assert_not_called()

    def test_whirlpool_py311_is_still_aliased(self):
        fake = mock.Mock()
        with mock.patch.dict(sys.modules, {"whirlpool": None, "whirlpool_py311": fake}):
            self.assertTrue(setup_whirlpool.setup_whirlpool())
            self.assertIs(sys.modules["whirlpool"], fake)


class TestWiring(unittest.TestCase):
    def test_console_script_and_post_install_are_the_explicit_callers(self):
        setup_py = (ROOT / "setup.py").read_text(encoding="utf-8")
        self.assertIn("whirlpool-setup=openssl_encrypt.modules.setup_whirlpool:main", setup_py)
        post_install = (ROOT / "openssl_encrypt" / "post_install.py").read_text(encoding="utf-8")
        self.assertIn("setup_whirlpool(make_link=True)", post_install)

    def test_crypt_core_does_not_ask_for_a_link(self):
        source = (ROOT / "openssl_encrypt" / "modules" / "crypt_core.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("setup_result = setup_whirlpool()", source)
        self.assertNotIn("setup_whirlpool(make_link", source)


if __name__ == "__main__":
    unittest.main()
