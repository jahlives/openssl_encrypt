#!/usr/bin/env python3
"""Small hardening items from the residual issues gitlab#339 and gitlab#381."""

import os
import stat
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_utils
from openssl_encrypt.modules.secure_ops import constant_time_compare


class TestConstantTimeCompareNone(unittest.TestCase):
    """gitlab#339: ``None`` compared equal to an empty value."""

    def test_none_against_empty_is_not_equal(self):
        self.assertFalse(constant_time_compare(None, b""))
        self.assertFalse(constant_time_compare(b"", None))
        self.assertFalse(constant_time_compare(None, ""))

    def test_other_results_are_unchanged(self):
        self.assertTrue(constant_time_compare(None, None))
        self.assertTrue(constant_time_compare(b"abc", b"abc"))
        self.assertTrue(constant_time_compare("abc", b"abc"))
        self.assertFalse(constant_time_compare(b"abc", b"abd"))
        self.assertFalse(constant_time_compare(b"abc", None))
        self.assertIs(constant_time_compare(b"", b""), True)


@unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "needs POSIX modes and a non-root user")
class TestShredRestoresTheModeItWidened(unittest.TestCase):
    """gitlab#381: a protected file whose overwrite failed was left in place -
    with owner read/write added."""

    def test_mode_is_put_back_when_the_overwrite_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "protected.bin")
            with open(path, "wb") as handle:
                handle.write(b"x" * 4096)
            os.chmod(path, 0o040)
            with mock.patch.object(crypt_utils.os, "fsync", side_effect=OSError("disk gone")):
                removed = crypt_utils.secure_shred_file(path, passes=1, quiet=True)
            self.assertFalse(removed)
            self.assertTrue(os.path.exists(path))
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o040)
            os.chmod(path, 0o600)


if __name__ == "__main__":
    unittest.main()
