#!/usr/bin/env python3
"""A KEM encryption without a key pair never returns success for an unreadable file (gitlab#410).

``encrypt_file(..., algorithm="ml-kem-768-hybrid")`` without ``pqc_keypair``
generated a pair inside the cipher step and lost it: the header carried
neither key, the call returned True and nobody could decrypt the file. Now

* with ``pqc_store_private_key`` / ``pqc_dual_encrypt_key`` the pair is
  generated where the header code sees it, and the file decrypts with the
  password;
* without either the call is refused before anything is written;
* ``encrypt_file_with_keystore(..., key_id=..., dual_encryption=True)``
  without the key pair of that keystore key is refused as well.
"""

import contextlib
import io
import os
import shutil
import tempfile
import unittest
import uuid

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.crypt_core import decrypt_file, encrypt_file, extract_file_metadata
from openssl_encrypt.modules.crypt_errors import RefusalError
from openssl_encrypt.modules.keystore_wrapper import encrypt_file_with_keystore

PASSWORD = b"Kem-Keypair-410-Password!"
KEYSTORE_PASSWORD = "Kem-Keypair-410-Keystore!"
ALGORITHM = "ml-kem-768-hybrid"
PLAINTEXT = b"gitlab#410\n"


def _quiet(call):
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        return call()


@unittest.skipUnless(crypt_core.PQC_AVAILABLE, "post-quantum support is not installed")
class TestKemEncryptionWithoutAKeyPair(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(PLAINTEXT)
        self.enc = os.path.join(self.tmp, "out.enc")
        self.out = os.path.join(self.tmp, "back")

    def _encrypt(self, **kwargs):
        return _quiet(
            lambda: encrypt_file(
                self.src,
                self.enc,
                PASSWORD,
                hash_config={"sha256": 10},
                quiet=True,
                algorithm=ALGORITHM,
                **kwargs,
            )
        )

    def _assert_round_trip(self):
        encryption = extract_file_metadata(self.enc)["metadata"]["encryption"]
        self.assertIn("pqc_public_key", encryption)
        self.assertIn("pqc_private_key", encryption)
        self.assertTrue(encryption.get("pqc_key_encrypted"))
        self.assertTrue(_quiet(lambda: decrypt_file(self.enc, self.out, PASSWORD, quiet=True)))
        with open(self.out, "rb") as handle:
            self.assertEqual(handle.read(), PLAINTEXT)
        os.unlink(self.out)
        with self.assertRaises(Exception):
            _quiet(lambda: decrypt_file(self.enc, self.out, b"another-password-410", quiet=True))
        self.assertFalse(os.path.exists(self.out) and os.path.getsize(self.out))

    def test_store_private_key_generates_and_stores_the_pair(self):
        self.assertTrue(self._encrypt(pqc_store_private_key=True))
        self._assert_round_trip()

    def test_dual_encrypt_key_generates_and_stores_the_pair(self):
        self.assertTrue(self._encrypt(pqc_dual_encrypt_key=True))
        self._assert_round_trip()

    def test_without_a_way_to_keep_the_private_key_nothing_is_written(self):
        with self.assertRaises(RefusalError) as caught:
            self._encrypt()
        self.assertIn("pqc_keypair", str(caught.exception))
        self.assertIn("pqc_store_private_key", str(caught.exception))
        self.assertFalse(os.path.exists(self.enc))

    def test_the_keystore_wrapper_with_a_key_id_and_no_key_pair_is_refused(self):
        keystore = os.path.join(self.tmp, "keys.pqc")
        for flag in ("dual_encryption", "pqc_dual_encryption"):
            with self.subTest(flag=flag):
                with self.assertRaises(ValueError) as caught:
                    _quiet(
                        lambda: encrypt_file_with_keystore(
                            self.src,
                            self.enc,
                            PASSWORD,
                            hash_config={"sha256": 10},
                            quiet=True,
                            algorithm=ALGORITHM,
                            keystore_file=keystore,
                            keystore_password=KEYSTORE_PASSWORD,
                            key_id=str(uuid.uuid4()),
                            **{flag: True},
                        )
                    )
                self.assertIn("pqc_keypair", str(caught.exception))
                self.assertFalse(os.path.exists(self.enc))
                self.assertFalse(os.path.exists(keystore))

    def test_a_given_key_pair_is_used_as_before(self):
        from openssl_encrypt.modules.pqc import PQCAlgorithm, PQCipher

        public_key, private_key = PQCipher(PQCAlgorithm.ML_KEM_768, quiet=True).generate_keypair()
        self.assertTrue(
            self._encrypt(pqc_keypair=(public_key, private_key), pqc_store_private_key=True)
        )
        self._assert_round_trip()
        os.unlink(self.enc)
        # a public key alone (the private key is kept elsewhere) stays allowed
        self.assertTrue(self._encrypt(pqc_keypair=(public_key, None)))
        encryption = extract_file_metadata(self.enc)["metadata"]["encryption"]
        self.assertNotIn("pqc_private_key", encryption)
        self.assertTrue(
            _quiet(
                lambda: decrypt_file(
                    self.enc, self.out, PASSWORD, quiet=True, pqc_private_key=private_key
                )
            )
        )

    def test_helper(self):
        settle = crypt_core._kem_keypair_for_encryption
        pair = (b"public", b"private")
        self.assertIs(settle("aes-gcm", None, False, True), None)
        self.assertIs(settle("aes-gcm", pair, False, True), pair)
        self.assertIs(settle(ALGORITHM, pair, False, True), pair)
        with self.assertRaises(ValueError):
            settle(ALGORITHM, None, False, True)
        with self.assertRaises(ValueError):
            settle(ALGORITHM, (None, b"private"), False, True)
        generated = settle(ALGORITHM, None, True, True)
        self.assertEqual(len(generated), 2)
        self.assertTrue(generated[0] and generated[1])


if __name__ == "__main__":
    unittest.main()
