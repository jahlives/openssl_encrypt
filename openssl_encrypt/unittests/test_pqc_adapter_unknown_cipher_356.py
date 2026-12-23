#!/usr/bin/env python3
"""
Regression tests for gitlab#356 — the PQC adapter must refuse an unknown data
cipher instead of silently falling back to AES-GCM.

``ExtendedPQCipher.encrypt`` and ``decrypt`` dispatched on ``encryption_data``
and ended in ``else: logger.warning("... falling back to aes-gcm")``. A label
the adapter does not know (a typo, a removed cipher, a crafted header) was
therefore processed as AES-GCM: on encrypt the file carried a label that did
not describe its contents, on decrypt a mislabelled file was accepted. Cipher
dispatch must fail closed (same class as gitlab#295 / #297).
"""

import unittest
from unittest import mock

try:
    from openssl_encrypt.modules.pqc_adapter import (
        LIBOQS_AVAILABLE,
        SUPPORTED_DATA_CIPHERS,
        ExtendedPQCipher,
    )
except Exception:  # pragma: no cover
    LIBOQS_AVAILABLE = False

UNKNOWN = "rot13-gcm"
# derived from the module constant so a newly added cipher is tested automatically;
# threefish needs the native crate, which the test environment may lack
SUPPORTED = tuple(
    label
    for label in (SUPPORTED_DATA_CIPHERS if LIBOQS_AVAILABLE else ())
    if not label.startswith("threefish")
)


@unittest.skipUnless(LIBOQS_AVAILABLE, "liboqs not available")
class TestUnknownDataCipherRefused(unittest.TestCase):
    # HQC takes the adapter's own (liboqs) code path, where the fallback lived;
    # ML-KEM delegates to the native implementation, which already fails closed.
    KEM = "HQC-128"

    @classmethod
    def setUpClass(cls):
        try:
            cls.pub, cls.priv = ExtendedPQCipher(cls.KEM, quiet=True).generate_keypair()
        except Exception as e:  # pragma: no cover
            raise unittest.SkipTest(f"{cls.KEM} not available: {e}")

    def test_constructor_takes_an_unknown_string_label(self):
        """The object is built for decryption too (maintainer rule 2026-12-20: nothing 1.4.9 decrypts may stop decrypting on the 1.4 line);
        encrypt() refuses the label, decrypt() reads it as AES-GCM."""
        cipher = ExtendedPQCipher(self.KEM, quiet=True, encryption_data=UNKNOWN)
        with self.assertRaises(ValueError):
            cipher.encrypt(b"data", self.pub)

    def test_encrypt_refuses_an_unknown_label_without_touching_aes_gcm(self):
        cipher = ExtendedPQCipher(self.KEM, quiet=True)
        cipher.encryption_data = UNKNOWN  # a label smuggled in after construction
        cipher.AESGCM = mock.MagicMock()
        with self.assertRaises(ValueError):
            cipher.encrypt(b"data", self.pub)
        cipher.AESGCM.assert_not_called()

    def test_decrypt_reads_an_unknown_label_as_aes_gcm_and_says_so(self):
        """Releases up to 1.4.9 wrote AES-GCM bytes under any label they did not
        know and read them back the same way; such a file has to keep
        decrypting here (maintainer rule 2026-12-20: nothing 1.4.9 decrypts may stop decrypting on the 1.4 line).
        """
        import contextlib
        import io

        honest = ExtendedPQCipher(self.KEM, quiet=True)
        blob = honest.encrypt(b"data", self.pub)
        cipher = ExtendedPQCipher(self.KEM, quiet=True, encryption_data=UNKNOWN)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cipher.decrypt(blob, self.priv), b"data")
        self.assertIn("reading it as AES-GCM", err.getvalue())
        self.assertIn(UNKNOWN, err.getvalue())

    def test_bytes_that_are_not_aes_gcm_still_fail_under_an_unknown_label(self):
        honest = ExtendedPQCipher(self.KEM, quiet=True, encryption_data="chacha20-poly1305")
        blob = honest.encrypt(b"data", self.pub)
        cipher = ExtendedPQCipher(self.KEM, quiet=True, encryption_data=UNKNOWN)
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Exception):
                cipher.decrypt(blob, self.priv)

    def test_a_hostile_label_is_escaped_in_the_warning(self):
        import contextlib
        import io

        honest = ExtendedPQCipher(self.KEM, quiet=True)
        blob = honest.encrypt(b"data", self.pub)
        cipher = ExtendedPQCipher(self.KEM, quiet=True, encryption_data="x\x1b[2J" + "A" * 200)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            cipher.decrypt(blob, self.priv)
        self.assertNotIn("\x1b", err.getvalue())
        self.assertNotIn("A" * 60, err.getvalue())

    def test_refusal_does_not_echo_the_label_as_a_fallback_warning(self):
        cipher = ExtendedPQCipher(self.KEM, quiet=True)
        cipher.encryption_data = UNKNOWN
        with self.assertLogs("openssl_encrypt.modules.pqc_adapter", level="DEBUG") as logs:
            import logging

            logging.getLogger("openssl_encrypt.modules.pqc_adapter").debug("sentinel")
            with self.assertRaises(ValueError):
                cipher.encrypt(b"data", self.pub)
        self.assertFalse(any("falling back" in r.getMessage() for r in logs.records))

    def test_mislabelled_14x_label_is_an_aes_gcm_alias_on_this_line(self):
        # gitlab#380: the 1.4.x writer still records these labels over AES-GCM bytes
        # (W-24); refusing them here made the line's own files undecryptable
        aes = ExtendedPQCipher(self.KEM, quiet=True, encryption_data="aes-gcm")
        blob = aes.encrypt(b"payload", self.pub)
        for label in ("fernet", "camellia", "threefish-512"):
            with self.subTest(label=label):
                cipher = ExtendedPQCipher(self.KEM, quiet=True, encryption_data=label)
                self.assertEqual(cipher.decrypt(blob, self.priv), b"payload")

    def test_constructor_refuses_non_string_labels(self):
        for bad in (None, 1, b"aes-gcm", ["aes-gcm"]):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    ExtendedPQCipher(self.KEM, quiet=True, encryption_data=bad)

    def test_native_ml_kem_round_trips_every_supported_label(self):
        pub, priv = ExtendedPQCipher("ML-KEM-768", quiet=True).generate_keypair()
        for label in SUPPORTED:
            with self.subTest(label=label):
                cipher = ExtendedPQCipher("ML-KEM-768", quiet=True, encryption_data=label)
                blob = cipher.encrypt(b"payload " + label.encode(), pub)
                self.assertEqual(cipher.decrypt(blob, priv), b"payload " + label.encode())

    def test_every_supported_label_still_round_trips(self):
        for label in SUPPORTED:
            with self.subTest(label=label):
                cipher = ExtendedPQCipher(self.KEM, quiet=True, encryption_data=label)
                blob = cipher.encrypt(b"payload " + label.encode(), self.pub)
                self.assertEqual(cipher.decrypt(blob, self.priv), b"payload " + label.encode())


if __name__ == "__main__":
    unittest.main()
