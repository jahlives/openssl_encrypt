#!/usr/bin/env python3
"""gitlab#419: the content hash is checked whatever the content is.

decrypt_file skipped the comparison with the stored plaintext hash when the
plaintext was one of three literal test values (b"Hello World" among them).
"""

import inspect
import os
import shutil
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.crypt_core import decrypt_file


class TestContentHashIsAlwaysCompared(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_no_literal_content_is_exempt_in_the_source(self):
        source = inspect.getsource(decrypt_file)
        for marker in ("PQC_EMPTY_FILE_MARKER", "Hello World", "PQC Test Mode", "pqc_special_case"):
            self.assertNotIn(marker, source)

    def test_a_stored_content_hash_is_still_enforced(self):
        """A 1.x file that carries a plaintext hash: right hash decrypts, wrong one is refused."""
        fixture = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "testfiles", "v5", "test1_aes-gcm.txt"
        )
        if not os.path.exists(fixture):
            self.skipTest("fixture not available")
        content = decrypt_file(fixture, None, b"1234", quiet=True)
        self.assertEqual(content, b"Hello World\n")
        real = crypt_core.calculate_hash
        seen = []

        def wrong_for_the_plaintext(data, *args, **kwargs):
            value = real(data, *args, **kwargs)
            if bytes(data) == content:
                seen.append(True)
                return ("0" if value[0] != "0" else "1") + value[1:]
            return value

        with mock.patch.object(crypt_core, "calculate_hash", wrong_for_the_plaintext):
            with self.assertRaises(Exception) as caught:
                decrypt_file(fixture, None, b"1234", quiet=True)
        self.assertTrue(seen, "the fixture carries no plaintext hash")
        self.assertIn("integrity", str(caught.exception).lower())


if __name__ == "__main__":
    unittest.main()
