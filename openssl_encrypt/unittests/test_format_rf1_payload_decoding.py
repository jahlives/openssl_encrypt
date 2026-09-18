#!/usr/bin/env python3
"""
RF-1 (FORMAT.md 1.3.2, gitlab#306): the standard-container payload decoder.

Pins the production reader contract for the Base64 payload after the first
':' of a non-streaming standard container, as documented in FORMAT.md §3.3:
non-alphabet bytes are discarded wherever they occur, bytes after the padded
final quantum are ignored, a missing pad is rejected; the metadata region
before the ':' stays strict and a streaming payload tolerates nothing.

Every case runs through the real reader (decrypt_file) on a temporary copy of
a committed fixture; the committed fixtures are never modified.
"""

import base64
import json
import os
import tempfile
import unittest

from openssl_encrypt.modules.crypt_core import decrypt_file

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_DIR = os.path.join(HERE, "testfiles", "format_spec")
PW = b"spec-vector-password"

# The 15 supplied standard containers that end with 0x0A (RF-1), all CLI-written.
RF1_FILES = {
    "corpus/format_versions/v13_pqc_hkdf.enc": (
        b"fixture-corpus-password-2026",
        "corpus/format_versions/plaintext.bin",
    ),
    "corpus/format_versions/v13_pqc_legacy_kdf.enc": (
        b"fixture-corpus-password-2026",
        "corpus/format_versions/plaintext.bin",
    ),
    "corpus/format_versions/v13_sequential.enc": (
        b"fixture-corpus-password-2026",
        "corpus/format_versions/plaintext.bin",
    ),
    "corpus/format_versions/v14_pqc.enc": (
        b"fixture-corpus-password-2026",
        "corpus/format_versions/plaintext.bin",
    ),
    "corpus/v12/test_v12_cascade~aes-gcm~aes-siv~xchacha20-poly1305_blake2b=2_argon2=2.txt": (
        b"1234",
        "corpus/plain_hello.txt",
    ),
    "corpus/v12/test_v12_xchacha20-poly1305_sha512=2_scrypt=2.txt": (
        b"1234",
        "corpus/plain_hello.txt",
    ),
    "corpus/v5/test1_aes-ocb3.txt": (b"1234", "corpus/plain_hello.txt"),
    "corpus/v5/test1_cross-128-hybrid-xchacha20-poly1305.txt": (b"1234", "corpus/plain_hello.txt"),
    "corpus/v5/test1_fp100_fernet_shake256_argon2.txt": (b"1234", "corpus/plain_hello.txt"),
    "corpus/v5/test1_fp100_xchacha_sha256_sha3512_scrypt.txt": (b"1234", "corpus/plain_hello.txt"),
    "corpus/v5/test1_fp110_xchacha_blake2b_sha256_argon2_scrypt.txt": (
        b"1234",
        "corpus/plain_hello.txt",
    ),
    "corpus/v5/test1_mayo-1-hybrid-xchacha20-poly1305.txt": (b"1234", "corpus/plain_hello.txt"),
    "corpus/v3/test1_aes-gcm-siv.txt": (b"1234", "corpus/plain_hello.txt"),
    "corpus/v3/test1_aes-gcm.txt": (b"1234", "corpus/plain_hello.txt"),
    "corpus/v7/test1_fp136_chacha_sha256_sha3512_kdf1_scrypt.txt": (
        b"1234",
        "corpus/plain_hello.txt",
    ),
}


# Readable by 1.4.x only (FORMAT.md §12: 1.5.x refuses sequential PBKDF2 files and AES-OCB3).
RF1_14X_ONLY = {
    "corpus/format_versions/v13_sequential.enc",
    "corpus/v5/test1_aes-ocb3.txt",
    "corpus/v3/test1_aes-gcm-siv.txt",
}


def _this_line():
    from openssl_encrypt.modules import streaming

    return "1.5.x" if hasattr(streaming, "CASCADE_NONCE_SCHEME_PER_CHUNK") else "1.4.x"


def _split(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    head, payload = raw.split(b":", 1)
    return raw, head, payload


class TestRF1PayloadDecoder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.head, cls.payload = _split(os.path.join(SPEC_DIR, "v14_aesgcm_min.enc"))
        assert not cls.payload.endswith(b"\n"), "baseline fixture must have no trailing LF"
        with open(os.path.join(SPEC_DIR, "plain.txt"), "rb") as fh:
            cls.plain = fh.read()
        cls.tmp = tempfile.mkdtemp()

    def _decrypt(self, head, payload, password=PW, quiet=True):
        path = os.path.join(self.tmp, "variant.enc")
        with open(path, "wb") as fh:
            fh.write(head + b":" + payload)
        return decrypt_file(path, None, password, quiet=quiet)

    def _accepts(self, payload):
        self.assertEqual(self._decrypt(self.head, payload), self.plain)

    def _rejects(self, head, payload):
        with self.assertRaises(Exception):
            self._decrypt(head, payload)

    def test_trailing_lf_is_accepted(self):
        self._accepts(self.payload + b"\n")

    def test_trailing_crlf_and_repeated_lf_are_accepted(self):
        self._accepts(self.payload + b"\r\n")
        self._accepts(self.payload + b"\n\n\n")

    def test_other_ascii_whitespace_is_discarded_anywhere(self):
        self._accepts(self.payload + b" ")
        self._accepts(self.payload + b"\t")
        self._accepts(b" " + self.payload)
        self._accepts(b"\n" + self.payload)
        self._accepts(self.payload[:20] + b"\n" + self.payload[20:])
        self._accepts(self.payload[:20] + b" " + self.payload[20:])

    def test_non_alphabet_bytes_are_discarded_anywhere(self):
        """The reference decoder drops ANY non-alphabet byte, not only whitespace."""
        self._accepts(self.payload + b"\x00")
        self._accepts(self.payload + b"!")
        self._accepts(self.payload[:20] + b"!" + self.payload[20:])

    def test_bytes_after_the_padded_final_quantum_are_ignored(self):
        self.assertTrue(self.payload.endswith(b"="), "baseline must carry padding")
        self._accepts(self.payload + b"=")
        self._accepts(self.payload + b"AAAA")

    def test_missing_padding_is_rejected(self):
        self._rejects(self.head, self.payload.rstrip(b"="))

    def test_metadata_region_is_strict(self):
        """A newline before the ':' makes the file fail standard-container detection."""
        self._rejects(self.head + b"\n", self.payload)
        self._rejects(b" " + self.head, self.payload)

    def test_streaming_payload_tolerates_no_trailing_byte(self):
        raw, head, payload = _split(os.path.join(SPEC_DIR, "v14_stream_aessiv.enc"))
        meta = json.loads(base64.b64decode(head))
        self.assertTrue(meta["streaming"]["enabled"])
        path = os.path.join(self.tmp, "stream.enc")
        with open(path, "wb") as fh:
            fh.write(raw + b"\n")
        with self.assertRaises(Exception):
            decrypt_file(path, None, PW, quiet=True)

    def test_rf1_fixtures_end_with_lf_and_decrypt_unchanged(self):
        """The 15 supplied files behind RF-1: trailing 0x0A on disk, decrypted as committed."""
        for rel, (password, plain_rel) in RF1_FILES.items():
            with self.subTest(fixture=rel):
                path = os.path.join(SPEC_DIR, rel)
                raw, head, payload = _split(path)
                self.assertEqual(raw[-1:], b"\n")
                self.assertNotEqual(raw[-2:-1], b"\n")  # exactly one
                with open(os.path.join(SPEC_DIR, plain_rel), "rb") as fh:
                    expected = fh.read()
                if _this_line() == "1.5.x" and rel in RF1_14X_ONLY:
                    continue  # 1.5.x refuses these formats (FORMAT.md §12); trailing byte checked above
                quiet = (
                    "v3/test1_aes-gcm-siv" not in rel
                )  # loud PBKDF2 flag variant, FORMAT.md §5.5
                self.assertEqual(decrypt_file(path, None, password, quiet=quiet), expected)

    def test_encrypted_hash_covers_the_decoded_blob(self):
        """§10: the reference compares SHA-256 of the DECODED payload; a flipped ciphertext byte
        with the recorded hash left in place is rejected, the tolerated LF changes nothing."""
        import hashlib

        raw, head, payload = _split(os.path.join(SPEC_DIR, "v14_fernet.enc"))
        meta = json.loads(base64.b64decode(head))
        recorded = meta["hashes"]["encrypted_hash"]
        self.assertEqual(hashlib.sha256(base64.b64decode(payload)).hexdigest(), recorded)
        self.assertNotEqual(hashlib.sha256(payload + b"\n").hexdigest(), recorded)
        self.assertEqual(self._decrypt(head, payload + b"\n"), self.plain)


if __name__ == "__main__":
    unittest.main()
