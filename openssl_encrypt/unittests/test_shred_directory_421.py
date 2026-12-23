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

    def test_other_spellings_of_a_link_are_that_link(self):
        """``link/.``, ``link/./`` and ``link/sub/..``: islink() says False for
        each, and the walk descended into the tree behind the link (closing
        review; release 1.4.9 shredded it with status 0)."""
        link = os.path.join(self.tmp, "link")
        try:
            os.symlink(self.tree, link)
        except (OSError, NotImplementedError):
            self.skipTest("no symbolic links here")
        for spelling in (
            os.path.join(link, "."),
            os.path.join(link, ".", ""),
            os.path.join(link, "sub", ".."),
            os.path.join(link, ".", "sub", "..", "."),
        ):
            for extra in (("--recursive", "--quiet"), ("--quiet",)):
                with self.subTest(spelling=spelling, extra=extra):
                    done = _shred("-i", spelling, *extra)
                    self.assertEqual(done.returncode, 1, done.stderr)
                    self.assertTrue(os.path.islink(link))
                    self._untouched()

    def test_the_shredder_itself_refuses_those_spellings(self):
        from openssl_encrypt.modules import crypt_utils

        link = os.path.join(self.tmp, "link")
        try:
            os.symlink(self.tree, link)
        except (OSError, NotImplementedError):
            self.skipTest("no symbolic links here")
        for spelling in (
            link,
            link + os.sep,
            os.path.join(link, "."),
            os.path.join(link, "sub", ".."),
        ):
            with self.subTest(spelling=spelling):
                self.assertFalse(crypt_utils.secure_shred_file(spelling, 1, True))
                self._untouched()

    def test_stepping_back_out_of_a_link_is_refused(self):
        """``inner/..`` where ``inner`` is a link: the normalised name is
        another entry than the one the operating system reaches."""
        from openssl_encrypt.modules import crypt_utils

        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.makedirs(os.path.join(elsewhere, "deep"))
        holder = os.path.join(self.tmp, "holder")
        os.mkdir(holder)
        with open(os.path.join(holder, "mine.txt"), "w", encoding="utf-8") as handle:
            handle.write("keep me\n")
        try:
            os.symlink(os.path.join(elsewhere, "deep"), os.path.join(holder, "inner"))
        except (OSError, NotImplementedError):
            self.skipTest("no symbolic links here")
        # the OS reaches "elsewhere"; normalising gives "holder"
        spelling = os.path.join(holder, "inner", "..")
        _path, reason = crypt_utils.shred_target(spelling)
        self.assertIsNotNone(reason)
        self.assertFalse(crypt_utils.secure_shred_file(spelling, 1, True))
        self.assertTrue(os.path.isdir(elsewhere))
        self.assertTrue(os.path.exists(os.path.join(holder, "mine.txt")))

    def test_stepping_back_out_of_a_link_to_a_name_that_exists_only_here(self):
        """link -> elsewhere/d, no elsewhere/x: the system reaches nothing with
        ``link/../x``, the normalised name is the user's own ``./x`` - which
        was wiped."""
        from openssl_encrypt.modules import crypt_utils

        work = os.path.join(self.tmp, "work")
        os.makedirs(os.path.join(self.tmp, "elsewhere", "d"))
        os.mkdir(work)
        mine = os.path.join(work, "x")
        with open(mine, "w", encoding="utf-8") as handle:
            handle.write("keep me\n")
        try:
            os.symlink(os.path.join(self.tmp, "elsewhere", "d"), os.path.join(work, "link"))
        except (OSError, NotImplementedError):
            self.skipTest("no symbolic links here")
        spelling = os.path.join(work, "link", "..", "x")
        self.assertFalse(os.path.lexists(spelling))
        _path, reason = crypt_utils.shred_target(spelling)
        self.assertIsNotNone(reason)
        self.assertFalse(crypt_utils.secure_shred_file(spelling, 1, True))
        done = _shred("-i", spelling, "--quiet")
        self.assertNotEqual(done.returncode, 0)
        with open(mine, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "keep me\n")
        # a ".." that removes an ordinary directory is fine
        os.mkdir(os.path.join(work, "plain"))
        self.assertIsNone(crypt_utils.shred_target(os.path.join(work, "plain", "..", "x"))[1])

    def test_dot_spellings_of_a_real_directory_still_work(self):
        done = _shred("-i", os.path.join(self.tree, "."), "--recursive", "--quiet")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(os.path.exists(self.tree))

    def test_a_file_with_other_names(self):
        """The overwrite reaches every name of the file. 1.5 refuses; the 1.4
        line wipes it as release 1.4.9 did, with a warning."""
        import inspect

        from openssl_encrypt.modules import crypt_utils

        first = os.path.join(self.tmp, "one-name")
        second = os.path.join(self.tmp, "another-name")
        with open(first, "w", encoding="utf-8") as handle:
            handle.write("shared content\n")
        try:
            os.link(first, second)
        except (OSError, NotImplementedError):
            self.skipTest("no hard links here")
        refuses = (
            "Refusing to shred"
            in inspect.getsource(crypt_utils.secure_shred_file).split("st_nlink > 1")[1][:400]
        )
        done = _shred("-i", first, "--quiet")
        if refuses:
            self.assertEqual(done.returncode, 1, done.stderr)
            self.assertIn("other names", done.stderr)
            with open(second, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "shared content\n")
            # the input of the run itself is still wiped
            self.assertTrue(crypt_utils.secure_shred_file(first, 1, True, own_input=True))
            self.assertFalse(os.path.exists(first))
        else:
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("other names", done.stderr)  # not silenced by --quiet
            self.assertFalse(os.path.exists(first))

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
