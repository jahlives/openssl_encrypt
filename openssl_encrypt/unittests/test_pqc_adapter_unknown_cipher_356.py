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

    def test_constructor_refuses_an_unknown_label(self):
        with self.assertRaises(ValueError):
            ExtendedPQCipher(self.KEM, quiet=True, encryption_data=UNKNOWN)

    def test_encrypt_refuses_an_unknown_label_without_touching_aes_gcm(self):
        cipher = ExtendedPQCipher(self.KEM, quiet=True)
        cipher.encryption_data = UNKNOWN  # a label smuggled in after construction
        cipher.AESGCM = mock.MagicMock()
        with self.assertRaises(ValueError):
            cipher.encrypt(b"data", self.pub)
        cipher.AESGCM.assert_not_called()

    def test_decrypt_refuses_an_unknown_label_without_touching_aes_gcm(self):
        honest = ExtendedPQCipher(self.KEM, quiet=True)
        blob = honest.encrypt(b"data", self.pub)
        cipher = ExtendedPQCipher(self.KEM, quiet=True)
        cipher.encryption_data = UNKNOWN  # e.g. taken from a crafted header
        cipher.AESGCM = mock.MagicMock()
        with self.assertRaises(ValueError):
            cipher.decrypt(blob, self.priv)
        cipher.AESGCM.assert_not_called()

    def test_refusal_does_not_echo_the_label_as_a_fallback_warning(self):
        cipher = ExtendedPQCipher(self.KEM, quiet=True)
        cipher.encryption_data = UNKNOWN
        with self.assertLogs("openssl_encrypt.modules.pqc_adapter", level="DEBUG") as logs:
            import logging

            logging.getLogger("openssl_encrypt.modules.pqc_adapter").debug("sentinel")
            with self.assertRaises(ValueError):
                cipher.encrypt(b"data", self.pub)
        self.assertFalse(any("falling back" in r.getMessage() for r in logs.records))

    def test_mislabelled_14x_label_gets_a_pointed_hint(self):
        for label in ("fernet", "camellia"):
            with self.subTest(label=label):
                with self.assertRaises(ValueError) as ctx:
                    ExtendedPQCipher(self.KEM, quiet=True, encryption_data=label)
                self.assertIn("1.4.9", str(ctx.exception))
                self.assertIn("AES-GCM", str(ctx.exception))

    def test_constructor_refuses_non_string_labels(self):
        for bad in (None, 1, b"aes-gcm", ["aes-gcm"]):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    ExtendedPQCipher(self.KEM, quiet=True, encryption_data=bad)

    def test_native_ml_kem_round_trips_every_supported_label(self):
        pub, priv = ExtendedPQCipher(self.KEM, quiet=True).generate_keypair()
        for label in SUPPORTED:
            with self.subTest(label=label):
                cipher = ExtendedPQCipher(self.KEM, quiet=True, encryption_data=label)
                blob = cipher.encrypt(b"payload " + label.encode(), pub)
                self.assertEqual(cipher.decrypt(blob, priv), b"payload " + label.encode())

    def test_mislabelled_14x_label_gets_a_pointed_hint(self):
        for label in ("fernet", "camellia"):
            with self.subTest(label=label):
                with self.assertRaises(ValueError) as ctx:
                    ExtendedPQCipher(self.KEM, quiet=True, encryption_data=label)
                self.assertIn("1.4.9", str(ctx.exception))
                self.assertIn("AES-GCM", str(ctx.exception))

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
