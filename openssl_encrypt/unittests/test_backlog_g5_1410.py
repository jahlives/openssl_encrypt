"""Regression tests for the G5 residual batch (gitlab#384 / #385 / #388)."""

import os
import unittest
from unittest import mock

import pytest

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules import pqc as pqc_module

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LINE_IS_15 = not hasattr(pqc_module, "W24_AES_GCM_ALIAS_LABELS")

needs_liboqs = pytest.mark.skipif(not pqc_module.LIBOQS_AVAILABLE, reason="liboqs not available")


def _read(relative_path: str) -> str:
    with open(os.path.join(REPO_ROOT, relative_path), encoding="utf-8") as handle:
        return handle.read()


@needs_liboqs
class TestNativeXChaChaIsNeverReplaced(unittest.TestCase):
    """gitlab#385 item 2: no silent ChaCha20-Poly1305 in place of XChaCha."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cipher = pqc_module.PQCipher(
            "ML-KEM-768", quiet=True, encryption_data="xchacha20-poly1305"
        )
        cls.public_key, cls.private_key = cls.cipher.generate_keypair()
        cls.blob = cls.cipher.encrypt(b"payload", cls.public_key)

    def _without_xchacha(self):
        implementation = crypt_core.XChaCha20Poly1305
        patcher = mock.patch.object(crypt_core, "XChaCha20Poly1305", implementation)
        patcher.start()
        self.addCleanup(patcher.stop)
        del crypt_core.XChaCha20Poly1305

    def test_roundtrip_with_the_real_implementation(self) -> None:
        self.assertEqual(self.cipher.decrypt(self.blob, self.private_key), b"payload")

    def test_encrypt_refuses_when_the_implementation_is_missing(self) -> None:
        self._without_xchacha()
        substitute = mock.MagicMock()
        with mock.patch.object(self.cipher, "ChaCha20Poly1305", substitute):
            with self.assertRaises(ValueError) as caught:
                self.cipher.encrypt(b"payload", self.public_key)
        self.assertIn("refusing to substitute", str(caught.exception))
        substitute.assert_not_called()

    def test_decrypt_when_the_implementation_is_missing(self) -> None:
        self._without_xchacha()
        if LINE_IS_15:
            substitute = mock.MagicMock()
            with mock.patch.object(self.cipher, "ChaCha20Poly1305", substitute):
                with self.assertRaises(ValueError) as caught:
                    self.cipher.decrypt(self.blob, self.private_key)
            self.assertIn("refusing to substitute", str(caught.exception))
            substitute.assert_not_called()
        else:
            # 1.4 line: what 1.4.9 decrypts keeps decrypting.
            self.assertEqual(self.cipher.decrypt(self.blob, self.private_key), b"payload")


@needs_liboqs
class TestUnknownDataCipherLabelIsRefusedEarly(unittest.TestCase):
    """gitlab#385 item 6: the refusal comes before any KEM operation."""

    def test_refused_before_the_kem_step(self) -> None:
        kem = mock.MagicMock(side_effect=AssertionError("KEM used before the refusal"))
        if LINE_IS_15:
            with mock.patch.object(pqc_module.oqs, "KeyEncapsulation", kem):
                with self.assertRaises(ValueError) as caught:
                    pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="rot13-gcm")
        else:
            cipher = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="rot13-gcm")
            with mock.patch.object(pqc_module.oqs, "KeyEncapsulation", kem):
                with self.assertRaises(ValueError) as caught:
                    cipher.encrypt(b"payload", b"\x00" * 1184)
        self.assertIn("Unsupported encryption_data cipher 'rot13-gcm'", str(caught.exception))
        kem.assert_not_called()

    def test_label_text_is_escaped_and_cut(self) -> None:
        label = "\x1b[2Jevil" + "x" * 100
        if LINE_IS_15:
            with self.assertRaises(ValueError) as caught:
                pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data=label)
        else:
            cipher = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data=label)
            with self.assertRaises(ValueError) as caught:
                cipher.encrypt(b"payload", b"\x00" * 1184)
        self.assertNotIn("\x1b", str(caught.exception))
        self.assertNotIn("x" * 60, str(caught.exception))

    def test_non_string_label_is_refused(self) -> None:
        if LINE_IS_15:
            with self.assertRaises(ValueError):
                pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data=None)
        else:
            cipher = pqc_module.PQCipher("ML-KEM-768", quiet=True)
            cipher.encryption_data = None
            with self.assertRaises(ValueError):
                cipher.encrypt(b"payload", b"\x00" * 1184)

    @unittest.skipIf(LINE_IS_15, "1.4 line only")
    def test_14x_decryption_of_an_unknown_label_is_unchanged(self) -> None:
        writer = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="aes-gcm")
        public_key, private_key = writer.generate_keypair()
        blob = writer.encrypt(b"payload", public_key)
        reader = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="rot13-gcm")
        self.assertEqual(reader.decrypt(blob, private_key), b"payload")
