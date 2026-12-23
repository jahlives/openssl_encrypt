#!/usr/bin/env python3
"""1.4.x: no new PQC hybrid file under a data-cipher label that is AES-GCM in disguise (gitlab#315).

The 1.4.x PQC hybrid writer has no Threefish / Fernet / Camellia data cipher;
asked for one it wrote AES-256-GCM and recorded the requested name
(WRITER_SPEC_RESOLUTION W-24). Writing is refused now. Reading is untouched:
the labels stay AES-GCM aliases for the reader (gitlab#380), so every file
written that way keeps decrypting (covered with a real file in
test_format_writer_kats::test_w_pqc_threefish_encryption_data).
"""

import os
import shutil
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_core, pqc
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, encrypt_file

PASSWORD = b"W24-315-Strong-Password!"


class TestRule(unittest.TestCase):
    check = staticmethod(crypt_core._reject_w24_pqc_data_cipher)

    def test_the_w24_labels_with_a_hybrid(self):
        self.assertTrue(pqc.W24_AES_GCM_ALIAS_LABELS)
        for label in sorted(pqc.W24_AES_GCM_ALIAS_LABELS):
            for algorithm in (
                EncryptionAlgorithm.ML_KEM_768_HYBRID,
                "ml-kem-1024-hybrid",
                "ml-kem-768-chacha20",  # same cipher classes, no "-hybrid" in the name
            ):
                with self.subTest(label=label, algorithm=str(algorithm)):
                    with self.assertRaises(ValueError) as ctx:
                        self.check(algorithm, label)
                    self.assertIn("gitlab#315", str(ctx.exception))
                    self.assertIn("aes-gcm", str(ctx.exception))

    def test_real_data_ciphers_are_accepted(self):
        for label in pqc.PQC_DATA_CIPHERS:
            self.check(EncryptionAlgorithm.ML_KEM_768_HYBRID, label)

    def test_other_algorithms_are_not_judged(self):
        """encryption_data only means something for a hybrid."""
        for label in sorted(pqc.W24_AES_GCM_ALIAS_LABELS):
            self.check(EncryptionAlgorithm.AES_GCM, label)
            self.check("fernet", label)
        self.check(None, "threefish-512")

    def test_any_other_value_is_no_data_cipher_either(self):
        for odd in ("rot13-gcm", "", None, 7):
            with self.subTest(value=odd):
                with self.assertRaises(ValueError):
                    self.check(EncryptionAlgorithm.ML_KEM_768_HYBRID, odd)

    def test_the_reader_keeps_the_aliases(self):
        """What keeps existing files decryptable: the dispatch still takes the
        labels as AES-GCM on decryption."""
        cipher = pqc.PQCipher.__new__(pqc.PQCipher)
        cipher.encryption_data = "threefish-512"
        made = []
        cipher.AESGCM = lambda key: made.append(key) or "aes-gcm-cipher"
        self.assertEqual(
            cipher._aes_gcm_for_w24_alias_or_refuse(b"k" * 32, "decryption"), "aes-gcm-cipher"
        )
        self.assertEqual(made, [b"k" * 32])


class TestEncryptFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(b"gitlab#315\n")

    def test_refused_before_anything_is_written(self):
        out = os.path.join(self.tmp, "out.enc")
        with mock.patch.object(crypt_core, "generate_key") as derive:
            with self.assertRaises(Exception) as ctx:
                encrypt_file(
                    self.src,
                    out,
                    PASSWORD,
                    quiet=True,
                    algorithm=EncryptionAlgorithm.ML_KEM_768_HYBRID,
                    encryption_data="threefish-512",
                    pqc_store_private_key=True,  # gitlab#410: no key pair is passed
                )
        derive.assert_not_called()
        self.assertIn("gitlab#315", str(ctx.exception))
        self.assertEqual(os.listdir(self.tmp), ["plain"])


if __name__ == "__main__":
    unittest.main()
