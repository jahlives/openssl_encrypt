#!/usr/bin/env python3
"""
gitlab#346: the RF-1 payload decoder is implemented explicitly, not borrowed from the stdlib.

FORMAT.md section 3.3 (``payload_decode``, RF-1) states the reader rule for the Base64
payload after the first ':' of a non-streaming standard container. The production
reader used to call ``base64.b64decode`` without ``validate`` and relied on the stdlib
decoder's historical leniency for step 3 ("bytes after the padded final quantum are
ignored"). CPython 3.13.x point releases narrowed that decoder, so the same inputs
that 3.11 accepted now raise "Incorrect padding after the padded final quantum" there.
These tests pin ``crypt_core.payload_decode`` to the written rule on every interpreter:
each tolerated input is also shown to be refused by the STRICT stdlib decoder, proving
the tolerance comes from the explicit rule and not from ``validate=False``.
"""

import base64
import binascii
import os
import tempfile
import unittest

from openssl_encrypt.modules.crypt_core import decrypt_file, payload_decode

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_DIR = os.path.join(HERE, "testfiles", "format_spec")
PW = b"spec-vector-password"

BLOB_ONE_PAD = b"fourteen bytes"  # 14 % 3 == 2 -> one '='
BLOB_TWO_PAD = b"thirteen byte"  # 13 % 3 == 1 -> two '='
BLOB_NO_PAD = b"fifteen bytes.."  # 15 % 3 == 0 -> no pad


def _strict_rejects(text: bytes) -> bool:
    try:
        base64.b64decode(text, validate=True)
    except binascii.Error:
        return True
    return False


class TestPayloadDecodeRule(unittest.TestCase):
    def setUp(self):
        self.one = base64.b64encode(BLOB_ONE_PAD)
        self.two = base64.b64encode(BLOB_TWO_PAD)
        self.none = base64.b64encode(BLOB_NO_PAD)
        self.assertTrue(self.one.endswith(b"=") and not self.one.endswith(b"=="))
        self.assertTrue(self.two.endswith(b"=="))
        self.assertFalse(self.none.endswith(b"="))

    # --- step 3: bytes after the padded final quantum (the inputs strict 3.13 refuses) ---
    def test_bytes_after_the_padded_final_quantum_are_ignored(self):
        for text in (
            self.one + b"=",
            self.one + b"AAAA",
            self.one + b"=\n",
            self.two + b"=",
            self.two + b"AAAA",
            self.two + b"=AAAA\n",
        ):
            with self.subTest(text=text):
                expected = BLOB_ONE_PAD if text.startswith(self.one) else BLOB_TWO_PAD
                self.assertEqual(payload_decode(text), expected)
                # The strict stdlib decoder refuses the very same input: the tolerance is
                # the explicit rule's, not inherited from a lenient b64decode.
                self.assertTrue(_strict_rejects(text), text)

    def test_unpadded_payload_decodes_every_alphabet_character(self):
        self.assertEqual(payload_decode(self.none), BLOB_NO_PAD)
        self.assertEqual(payload_decode(self.none + b"\n"), BLOB_NO_PAD)

    # --- step 1: non-alphabet bytes are discarded wherever they occur ---
    def test_non_alphabet_bytes_are_discarded_anywhere(self):
        for text in (
            self.one + b"\n",
            self.one + b"\r\n",
            self.one + b"\n\n\n",
            self.one + b" ",
            self.one + b"\t",
            b" " + self.one,
            b"\n" + self.one,
            self.one[:8] + b"\n" + self.one[8:],
            self.one + b"\x00",
            self.one + b"!",
            self.one[:8] + b"!" + self.one[8:],
            self.one[:8] + b"\xff\xfe" + self.one[8:],
        ):
            with self.subTest(text=text):
                self.assertEqual(payload_decode(text), BLOB_ONE_PAD)
                self.assertTrue(_strict_rejects(text), text)

    # --- step 2: the final quantum must be complete and correctly padded ---
    def test_missing_pad_is_rejected(self):
        for text in (self.one.rstrip(b"="), self.two.rstrip(b"="), self.two[:-1], b"AAA"):
            with self.subTest(text=text):
                with self.assertRaises(binascii.Error):
                    payload_decode(text)

    def test_misplaced_pad_is_rejected(self):
        """'=' is the one non-data character step 1 keeps; outside the pad positions of a
        complete quantum it is refused, not silently skipped (the lenient stdlib decoder
        ignored a '=' in the first two positions of a quantum)."""
        for text in (
            b"AAAAB=CD",  # pad in position 2 of a quantum, data after it
            b"AAAA=",  # stray pad after an unpadded payload: incomplete final quantum
            b"A=AA",
            b"AA=A",
            b"A===",
            b"====",
            self.none + b"=",
        ):
            with self.subTest(text=text):
                with self.assertRaises(binascii.Error):
                    payload_decode(text)

    def test_canonical_input_round_trips(self):
        for blob in (
            b"",
            b"a",
            b"ab",
            b"abc",
            os.urandom(1024),
            os.urandom(1025),
            os.urandom(1026),
        ):
            with self.subTest(n=len(blob)):
                self.assertEqual(payload_decode(base64.b64encode(blob)), blob)

    def test_matches_the_spec_fixtures(self):
        """Every non-streaming format_spec container decodes to the same blob as the
        historical reader did (the fixtures are canonical Base64, 15 with one trailing LF)."""
        import json

        seen = 0
        for dirpath, _dirs, files in os.walk(SPEC_DIR):
            for name in files:
                if not name.endswith((".enc", ".txt")):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, "rb") as fh:
                    raw = fh.read()
                if b":" not in raw:
                    continue
                head, payload = raw.split(b":", 1)
                try:
                    meta = json.loads(base64.b64decode(head, validate=True))
                except Exception:
                    continue  # not a standard container (plaintext, hidden, armored ...)
                if meta.get("streaming", {}).get("enabled", False):
                    continue
                with self.subTest(fixture=os.path.relpath(path, SPEC_DIR)):
                    # the expected value must not come from the decoder under
                    # test nor from the version-dependent lenient stdlib path:
                    # strip the whitespace the corpora carry, decode strictly
                    expected = base64.b64decode(payload.translate(None, b"\r\n\t "), validate=True)
                    self.assertEqual(payload_decode(payload), expected)
                seen += 1
        self.assertGreater(seen, 30)


class TestConstantVectors(unittest.TestCase):
    """Pinned vectors: the rule, not the interpreter, defines the result."""

    def test_vectors(self):
        for region, expected in (
            (b"QUJD", b"ABC"),
            (b"QUJD\n", b"ABC"),
            (b"QUI=\n", b"AB"),
            (b"QQ==\n\n", b"A"),
            (b"QUI=QUJD", b"AB"),  # bytes after the padded quantum are ignored
            (b"Q\nU\nJ\nD", b"ABC"),  # embedded non-alphabet bytes are discarded
            (b"QUI=\x00", b"AB"),
        ):
            with self.subTest(region=region):
                self.assertEqual(payload_decode(region), expected)

    def test_rejections(self):
        import binascii

        for region in (b"QUI", b"Q===", b"QU=J", b"=UJD", b"AAAA=", b"AAAAB=CD"):
            with self.subTest(region=region):
                with self.assertRaises(binascii.Error):
                    payload_decode(region)


class TestReaderUsesTheExplicitRule(unittest.TestCase):
    """The production reader goes through payload_decode on both decoder lines."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(SPEC_DIR, "v14_aesgcm_min.enc"), "rb") as fh:
            cls.head, cls.payload = fh.read().split(b":", 1)
        with open(os.path.join(SPEC_DIR, "plain.txt"), "rb") as fh:
            cls.plain = fh.read()
        cls.tmp = tempfile.mkdtemp()

    def _decrypt(self, payload):
        path = os.path.join(self.tmp, "variant.enc")
        with open(path, "wb") as fh:
            fh.write(self.head + b":" + payload)
        return decrypt_file(path, None, PW, quiet=True)

    def test_strict_3_13_inputs_still_decrypt(self):
        self.assertTrue(self.payload.endswith(b"="))
        for tail in (b"=", b"AAAA", b"\n"):
            with self.subTest(tail=tail):
                self.assertTrue(_strict_rejects(self.payload + tail))
                self.assertEqual(self._decrypt(self.payload + tail), self.plain)

    def test_misplaced_pad_is_refused_by_the_reader(self):
        # decrypt_file wraps the decoder error in its own ValidationError hierarchy.
        with self.assertRaises(Exception):
            self._decrypt(self.payload[:8] + b"=" + self.payload[8:])


if __name__ == "__main__":
    unittest.main()
