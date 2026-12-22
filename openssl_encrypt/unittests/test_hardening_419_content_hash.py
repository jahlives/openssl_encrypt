#!/usr/bin/env python3
"""gitlab#419: the stored content hash is compared whatever the content is.

Up to 1.4.9 decrypt_file skipped the comparison for three literal contents
of the early PQC code. The 1.4 line now compares them too; a mismatch for
one of them is reported (also under --quiet, and in the JSON document) and
the content is returned as 1.4.9 returned it, every other mismatch is an
error.
"""

import contextlib
import inspect
import io
import os
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_core, json_output
from openssl_encrypt.modules.crypt_core import decrypt_file

MARKERS = (
    b"PQC_EMPTY_FILE_MARKER",
    b"Hello World",
    b"[PQC Test Mode - Original Content Not Recoverable]",
)


class TestStoredContentHash(unittest.TestCase):
    def setUp(self):
        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)

    def _holds(self, content, stored):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = crypt_core._stored_content_hash_holds(content, stored)
        return result, err.getvalue()

    def test_the_legacy_list_is_exactly_what_1_4_9_exempted(self):
        self.assertEqual(crypt_core._LEGACY_UNCHECKED_CONTENTS, MARKERS)

    def test_matching_hash_holds_silently_for_every_content(self):
        for content in (*MARKERS, b"other content", b""):
            with self.subTest(content=content):
                result, err = self._holds(content, crypt_core.calculate_hash(content))
                self.assertEqual(result, (True, False))
                self.assertEqual(err, "")
        self.assertEqual(json_output._warnings, [])

    def test_marker_content_with_a_wrong_hash_is_returned_with_a_warning(self):
        for content in MARKERS:
            with self.subTest(content=content):
                json_output.reset_emitted()
                result, err = self._holds(content, crypt_core.calculate_hash(b""))
                self.assertEqual(result, (True, True))
                self.assertIn("WARNING", err)
                self.assertIn("does not match the decrypted content", err)
                self.assertEqual(len(json_output._warnings), 1)

    def test_any_other_content_with_a_wrong_hash_does_not_hold(self):
        for content in (b"Hello World\n", b"hello world", b"other", b"", b"PQC_EMPTY_FILE_MARKER "):
            with self.subTest(content=content):
                result, err = self._holds(content, crypt_core.calculate_hash(b"something else"))
                self.assertEqual(result, (False, False))
                self.assertEqual(err, "")

    def test_a_stored_value_that_cannot_be_a_hash_is_a_mismatch_before_any_comparison(self):
        from openssl_encrypt.modules import crypt_errors

        for stored in (7, 10**9, b"abc", ["a"], {"x": 1}, 1.5, True, "a" * 129, "f" * 100000):
            with self.subTest(stored=type(stored).__name__):
                with mock.patch.object(
                    crypt_errors,
                    "constant_time_compare",
                    side_effect=AssertionError("must not be compared"),
                ):
                    result, err = self._holds(b"other content", stored)
                    self.assertEqual(result, (False, False))
                    json_output.reset_emitted()
                    result, err = self._holds(b"Hello World", stored)
                    self.assertEqual(result, (True, True))
                    self.assertIn("WARNING", err)

    def test_no_green_check_after_a_reported_mismatch(self):
        source = inspect.getsource(decrypt_file)
        self.assertIn('eprint("⚠️" if _mismatch_reported else "✅")', source)

    def test_decrypt_file_uses_it_and_no_longer_skips_the_comparison(self):
        source = inspect.getsource(decrypt_file)
        self.assertIn("_stored_content_hash_holds(decrypted_data, original_hash)", source)
        self.assertNotIn("pqc_special_case", source)
        self.assertNotIn("PQC test mode", source)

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
