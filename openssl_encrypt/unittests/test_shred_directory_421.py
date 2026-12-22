#!/usr/bin/env python3
"""gitlab#421: ``shred`` of a directory without ``--recursive`` destroys nothing.

The action asked "Only empty directories will be removed. Continue?" and, on
"y", handed the directory to ``secure_shred_file``, which walks the tree and
overwrites and unlinks every file below it.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _shred(*argv, stdin="y\n"):
    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "openssl_encrypt", "shred", *argv],
        capture_output=True,
        text=True,
        input=stdin,
        env=env,
        timeout=300,
    )


class TestShredDirectoryWithoutRecursive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.tree = os.path.join(self.tmp, "tree")
        os.makedirs(os.path.join(self.tree, "sub"))
        self.files = [
            os.path.join(self.tree, "a.txt"),
            os.path.join(self.tree, "sub", "b.txt"),
        ]
        for path in self.files:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("keep me\n")

    def _untouched(self):
        for path in self.files:
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "keep me\n")

    def test_a_populated_directory_is_refused_and_left_alone(self):
        for extra in ((), ("--quiet",)):
            with self.subTest(extra=extra):
                done = _shred("-i", self.tree, *extra)
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn("--recursive", done.stderr)
                self._untouched()

    def test_an_empty_directory_is_removed(self):
        empty = os.path.join(self.tmp, "empty")
        os.mkdir(empty)
        done = _shred("-i", empty, "--quiet")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(os.path.exists(empty))

    def test_a_link_with_a_trailing_separator_is_not_followed(self):
        """``islink("link/")`` is False: with --recursive the tree behind the
        link was shredded (release 1.4.9 too)."""
        link = os.path.join(self.tmp, "link")
        try:
            os.symlink(self.tree, link)
        except (OSError, NotImplementedError):
            self.skipTest("no symbolic links here")
        for extra in (("--recursive",), ("--recursive", "--quiet"), ()):
            with self.subTest(extra=extra):
                done = _shred("-i", link + os.sep, *extra)
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn("link to a directory", done.stderr)
                self.assertTrue(os.path.islink(link))
                self._untouched()

    def test_the_tree_itself_is_still_shredded_with_a_trailing_separator(self):
        done = _shred("-i", self.tree + os.sep, "--recursive", "--quiet")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(os.path.exists(self.tree))

    def test_a_link_to_a_directory_is_not_followed(self):
        """Without --recursive and answered with "y", release 1.4.9 followed
        the link and destroyed the tree behind it (measured)."""
        link = os.path.join(self.tmp, "link")
        try:
            os.symlink(self.tree, link)
        except (OSError, NotImplementedError):
            self.skipTest("no symbolic links here")
        done = _shred("-i", link)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertTrue(os.path.islink(link))
        self._untouched()

    def test_recursive_still_shreds_the_tree(self):
        done = _shred("-i", self.tree, "--recursive", "--quiet")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(os.path.exists(self.tree))

    def test_the_helper_never_calls_the_shredder(self):
        with mock.patch.object(crypt_cli, "secure_shred_file") as shredder:
            self.assertFalse(crypt_cli._remove_empty_directory_only(self.tree, True))
        shredder.assert_not_called()
        self._untouched()

    def test_the_name_is_shown_escaped(self):
        odd = os.path.join(self.tmp, "odd\x1b[31mname")
        os.makedirs(os.path.join(odd, "x"))
        done = _shred("-i", odd)
        self.assertEqual(done.returncode, 1)
        self.assertNotIn("\x1b[31m", done.stderr)


if __name__ == "__main__":
    unittest.main()
