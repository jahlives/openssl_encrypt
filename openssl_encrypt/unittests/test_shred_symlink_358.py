#!/usr/bin/env python3
"""
Regression tests for gitlab#358 — ``secure_shred_file`` must never follow a
symbolic link, and must propagate ``secure_mode`` when it recurses.

Before the fix the function canonicalised its argument with ``realpath()``
first, so a symlink given as the shred target shredded whatever it pointed at
(a link planted in a shared directory, or an input the user merely linked to
and then encrypted with ``--shred``). Inside a directory walk, symlinked
members were treated the same way, and the recursive call dropped the
``secure_mode`` flag.
"""

import os
import shutil
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_utils
from openssl_encrypt.modules.crypt_utils import secure_shred_file

PAYLOAD = b"victim data that must survive\n" * 8


class TestShredNeverFollowsSymlinks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shred358-")
        self.outside = os.path.join(self.tmp, "outside")
        os.mkdir(self.outside)
        self.victim = os.path.join(self.outside, "victim.bin")
        with open(self.victim, "wb") as f:
            f.write(PAYLOAD)
        self.victim_dir = os.path.join(self.outside, "victim_dir")
        os.mkdir(self.victim_dir)
        self.victim_dir_file = os.path.join(self.victim_dir, "keep.txt")
        with open(self.victim_dir_file, "wb") as f:
            f.write(PAYLOAD)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _victim_intact(self):
        with open(self.victim, "rb") as f:
            self.assertEqual(f.read(), PAYLOAD)

    def test_symlink_given_as_target_is_refused_and_target_intact(self):
        link = os.path.join(self.tmp, "link")
        os.symlink(self.victim, link)
        self.assertFalse(secure_shred_file(link, passes=1, quiet=True))
        self._victim_intact()
        self.assertTrue(os.path.islink(link), "the link itself is left alone when refused")

    def test_dangling_symlink_is_refused(self):
        link = os.path.join(self.tmp, "dangling")
        os.symlink(os.path.join(self.tmp, "nowhere"), link)
        self.assertFalse(secure_shred_file(link, passes=1, quiet=True))
        self.assertTrue(os.path.islink(link))

    def test_symlink_inside_directory_is_unlinked_not_followed(self):
        tree = os.path.join(self.tmp, "tree")
        os.mkdir(tree)
        with open(os.path.join(tree, "own.txt"), "wb") as f:
            f.write(b"own data")
        os.symlink(self.victim, os.path.join(tree, "link_to_victim"))
        self.assertTrue(secure_shred_file(tree, passes=1, quiet=True))
        self.assertFalse(os.path.exists(tree))
        self._victim_intact()

    def test_symlinked_directory_inside_tree_is_unlinked_not_followed(self):
        tree = os.path.join(self.tmp, "tree2")
        os.mkdir(tree)
        os.symlink(self.victim_dir, os.path.join(tree, "link_to_dir"))
        self.assertTrue(secure_shred_file(tree, passes=1, quiet=True))
        self.assertFalse(os.path.exists(tree))
        with open(self.victim_dir_file, "rb") as f:
            self.assertEqual(f.read(), PAYLOAD)

    def test_regular_file_is_still_shredded(self):
        path = os.path.join(self.tmp, "plain.bin")
        with open(path, "wb") as f:
            f.write(PAYLOAD)
        self.assertTrue(secure_shred_file(path, passes=1, quiet=True))
        self.assertFalse(os.path.exists(path))

    def test_secure_mode_propagates_to_the_recursion(self):
        tree = os.path.join(self.tmp, "tree3")
        os.makedirs(os.path.join(tree, "sub"))
        for name in ("a.bin", os.path.join("sub", "b.bin")):
            with open(os.path.join(tree, name), "wb") as f:
                f.write(PAYLOAD)
        seen = []
        real = crypt_utils.safe_open_file

        def spy(path, mode, *args, **kwargs):
            seen.append(kwargs.get("secure_mode"))
            return real(path, mode, *args, **kwargs)

        with mock.patch.object(crypt_utils, "safe_open_file", side_effect=spy):
            self.assertTrue(secure_shred_file(tree, passes=1, quiet=True, secure_mode=True))
        self.assertTrue(seen, "no file was overwritten")
        self.assertTrue(all(seen), f"secure_mode dropped somewhere: {seen}")

    def test_overwrite_opens_with_nofollow_even_without_secure_mode(self):
        path = os.path.join(self.tmp, "plain2.bin")
        with open(path, "wb") as f:
            f.write(PAYLOAD)
        seen = []
        real = crypt_utils.safe_open_file

        def spy(p, mode, *args, **kwargs):
            seen.append(kwargs.get("secure_mode"))
            return real(p, mode, *args, **kwargs)

        with mock.patch.object(crypt_utils, "safe_open_file", side_effect=spy):
            self.assertTrue(secure_shred_file(path, passes=1, quiet=True))
        self.assertTrue(seen and all(seen), f"overwrite must refuse symlinks at open: {seen}")


class TestShredReportsHonestly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shred358b-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_refused_overwrite_is_not_reported_as_a_shred(self):
        path = os.path.join(self.tmp, "f.bin")
        with open(path, "wb") as f:
            f.write(PAYLOAD)
        with mock.patch.object(crypt_utils, "safe_open_file", side_effect=OSError("refused")):
            self.assertFalse(secure_shred_file(path, passes=1, quiet=True))

    def test_non_regular_file_is_refused(self):
        fifo = os.path.join(self.tmp, "fifo")
        os.mkfifo(fifo)
        self.assertFalse(secure_shred_file(fifo, passes=1, quiet=True))
        self.assertTrue(os.path.exists(fifo))

    def test_empty_file_that_cannot_be_removed_is_reported(self):
        path = os.path.join(self.tmp, "empty.bin")
        open(path, "wb").close()
        with mock.patch.object(crypt_utils.os, "unlink", side_effect=OSError("busy")):
            self.assertFalse(secure_shred_file(path, passes=1, quiet=True))

    def test_mode_change_happens_on_the_descriptor_not_the_path(self):
        path = os.path.join(self.tmp, "ro2.bin")
        with open(path, "wb") as f:
            f.write(PAYLOAD)
        os.chmod(path, 0o400)
        with mock.patch.object(crypt_utils.os, "chmod", side_effect=AssertionError("path chmod")):
            self.assertTrue(secure_shred_file(path, passes=1, quiet=True))

    def test_read_only_file_is_still_shredded(self):
        path = os.path.join(self.tmp, "ro.bin")
        with open(path, "wb") as f:
            f.write(PAYLOAD)
        os.chmod(path, 0o400)
        self.assertTrue(secure_shred_file(path, passes=1, quiet=True))
        self.assertFalse(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
