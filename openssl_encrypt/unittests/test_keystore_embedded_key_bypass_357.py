#!/usr/bin/env python3
"""
Regression tests for gitlab#357 — the keystore decrypt path must not hand an
embedded PQC private key to ``decrypt_file`` as an explicit key.

gitlab#229 made ``decrypt_file`` refuse a file that embeds an unencrypted PQC
private key (such a file decrypts under ANY password, because for the hybrid
modes the bulk key derives from that key alone). The gate is skipped when an
explicit ``pqc_private_key`` is supplied, on the assumption that an explicit
key comes from the user. ``keystore_utils.get_pqc_key_for_decryption`` broke
that assumption: when the key id resolved to the ``EMBEDDED_PRIVATE_KEY``
sentinel -- which it read from the file's OWN metadata -- it returned the
embedded key verbatim, unencrypted or not, and ``decrypt_file_with_keystore``
passed it on as the explicit key. With ``--keystore --key-id`` the crafted
file therefore slipped past the gate.

The helper now never returns an embedded key: the core's own embedded-key
handling (password-decrypted when marked encrypted, refused otherwise) is the
only consumer.
"""

import base64
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import keystore_wrapper
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, encrypt_file
from openssl_encrypt.modules.keystore_cli import PQCKeystore
from openssl_encrypt.modules.keystore_utils import get_pqc_key_for_decryption
from openssl_encrypt.modules.keystore_wrapper import decrypt_file_with_keystore

_GUARD_MARKER = "unencrypted post-quantum private key"
ATTACKER_PRIVATE_KEY = b"attacker-private-key-bytes-00000"
HASH_CONFIG = {"sha256": 10, "pbkdf2_iterations": 1000}


def _split_header(path):
    with open(path, "rb") as f:
        content = f.read()
    colon = content.find(b":")
    return json.loads(base64.b64decode(content[:colon])), content[colon + 1 :]


def _write_header(path, metadata, payload):
    with open(path, "wb") as f:
        f.write(base64.b64encode(json.dumps(metadata).encode()) + b":" + payload)


class _Args:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class TestKeystorePathHonoursTheEmbeddedKeyGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ks357-")
        self.password = b"correct horse battery staple"
        self.plaintext = b"keystore bypass 357\n"
        self.src = os.path.join(self.tmp, "plain.txt")
        self.enc = os.path.join(self.tmp, "file.enc")
        self.out = os.path.join(self.tmp, "out.txt")
        with open(self.src, "wb") as f:
            f.write(self.plaintext)
        encrypt_file(
            self.src,
            self.enc,
            self.password,
            dict(HASH_CONFIG),
            algorithm=EncryptionAlgorithm.AES_GCM,
            quiet=True,
        )
        # a real keystore with one (opaque) key the attacker's --key-id names
        self.keystore = os.path.join(self.tmp, "ks.pqc")
        self.keystore_password = "KeystorePassword123!"
        ks = PQCKeystore(self.keystore)
        ks.create_keystore(self.keystore_password)
        self.honest_priv = os.urandom(64)
        self.key_id = ks.add_key("ML-KEM-768", os.urandom(64), self.honest_priv, "honest key")
        ks.save_keystore()  # add_key only mutates memory

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _craft(self):
        """The gitlab#229 attacker file plus the key-id sentinel in the metadata
        the keystore helper trusts."""
        metadata, payload = _split_header(self.enc)
        enc = metadata["encryption"]
        enc["pqc_public_key"] = base64.b64encode(b"attacker-public-key").decode()
        enc["pqc_private_key"] = base64.b64encode(ATTACKER_PRIVATE_KEY).decode()
        enc.pop("pqc_key_encrypted", None)
        metadata.setdefault("derivation_config", {}).setdefault("kdf_config", {})[
            "pqc_keystore_key_id"
        ] = "EMBEDDED_PRIVATE_KEY"
        _write_header(self.enc, metadata, payload)

    def _decrypt(self, password, key_id=None):
        return decrypt_file_with_keystore(
            self.enc,
            self.out,
            password,
            quiet=True,
            keystore_file=self.keystore,
            keystore_password=self.keystore_password,
            key_id=key_id,
        )

    def test_helper_never_returns_the_embedded_key(self):
        self._craft()
        metadata, _ = _split_header(self.enc)
        args = _Args(
            keystore=self.keystore,
            keystore_password=self.keystore_password,
            input=self.enc,
            password=self.password,
            quiet=True,
            verbose=False,
        )
        keypair, private_key, key_id = get_pqc_key_for_decryption(args, None, metadata)
        self.assertIsNone(private_key)
        self.assertIsNone(keypair)
        self.assertEqual(key_id, "EMBEDDED_PRIVATE_KEY")

    def test_crafted_file_is_refused_by_the_gate_with_the_correct_password(self):
        self._craft()
        with self.assertRaises(Exception) as ctx:
            self._decrypt(self.password)
        self.assertIn(_GUARD_MARKER, str(ctx.exception).lower())
        self.assertFalse(os.path.exists(self.out))

    def test_crafted_file_is_refused_by_the_gate_with_a_wrong_password(self):
        self._craft()
        with self.assertRaises(Exception) as ctx:
            self._decrypt(b"any wrong password")
        self.assertIn(_GUARD_MARKER, str(ctx.exception).lower())
        self.assertFalse(os.path.exists(self.out))

    def test_core_is_never_handed_the_embedded_bytes_as_an_explicit_key(self):
        self._craft()
        seen = []

        def spy(*args, **kwargs):
            seen.append(kwargs.get("pqc_private_key"))
            raise RuntimeError("stop here")

        with mock.patch.object(keystore_wrapper, "original_decrypt_file", side_effect=spy):
            for key_id in (None, self.key_id):
                with self.assertRaises(Exception):
                    self._decrypt(self.password, key_id)
        self.assertEqual(len(seen), 2, "decrypt_file was not reached")
        self.assertNotIn(ATTACKER_PRIVATE_KEY, seen)
        # without --key-id nothing explicit is handed over (the gate then fires in the
        # core); with --key-id the KEYSTORE's key is -- never the file's own
        self.assertEqual(seen, [None, self.honest_priv])

    def test_honest_file_still_decrypts_through_the_keystore_path(self):
        # no crafting: the keystore flags must not break an ordinary file
        self.assertTrue(self._decrypt(self.password))
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)


class TestHonestEmbeddedEncryptedKeyStillWorks(unittest.TestCase):
    """A hybrid file with a legitimately embedded (password-encrypted) key decrypts
    through the keystore path via the core's own embedded-key handling."""

    def setUp(self):
        try:
            from openssl_encrypt.modules.crypt_core import PQCipher

            self.pub, self.priv = PQCipher("ML-KEM-768", quiet=True).generate_keypair()
        except Exception as e:  # pragma: no cover - environment without liboqs
            self.skipTest(f"ML-KEM not available: {e}")
        self.tmp = tempfile.mkdtemp(prefix="ks357h-")
        self.password = b"hybrid password 357"
        self.plaintext = b"hybrid keystore 357\n"
        self.src = os.path.join(self.tmp, "p")
        self.enc = os.path.join(self.tmp, "e")
        self.out = os.path.join(self.tmp, "o")
        with open(self.src, "wb") as f:
            f.write(self.plaintext)
        encrypt_file(
            self.src,
            self.enc,
            self.password,
            dict(HASH_CONFIG),
            algorithm="ml-kem-768-hybrid",
            quiet=True,
            pqc_keypair=(self.pub, self.priv),
            pqc_store_private_key=True,
        )
        self.keystore = os.path.join(self.tmp, "ks.pqc")
        self.keystore_password = "KeystorePassword123!"
        ks = PQCKeystore(self.keystore)
        ks.create_keystore(self.keystore_password)
        self.key_id = ks.add_key("ML-KEM-768", os.urandom(64), os.urandom(64), "other key")
        ks.save_keystore()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _decrypt(self, password, key_id):
        return decrypt_file_with_keystore(
            self.enc,
            self.out,
            password,
            quiet=True,
            keystore_file=self.keystore,
            keystore_password=self.keystore_password,
            key_id=key_id,
        )

    def test_encrypted_embedded_key_decrypts_with_the_password(self):
        metadata, _ = _split_header(self.enc)
        self.assertTrue(metadata["encryption"]["pqc_key_encrypted"])
        self.assertTrue(self._decrypt(self.password, None))
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)

    def test_wrong_password_yields_no_plaintext(self):
        with self.assertRaises(Exception):
            self._decrypt(b"wrong password", None)
        self.assertFalse(os.path.exists(self.out))

    def test_sentinel_in_metadata_with_unencrypted_key_is_refused_even_for_hybrid(self):
        # the gitlab#229 shape on a real hybrid file: raw key, flag removed,
        # sentinel planted, keystore flags given -> gate, regardless of password
        metadata, payload = _split_header(self.enc)
        enc = metadata["encryption"]
        enc["pqc_private_key"] = base64.b64encode(self.priv).decode()
        enc.pop("pqc_key_encrypted", None)
        enc.pop("pqc_key_salt", None)
        metadata["derivation_config"]["kdf_config"]["pqc_keystore_key_id"] = "EMBEDDED_PRIVATE_KEY"
        _write_header(self.enc, metadata, payload)
        for password in (self.password, b"any wrong password"):
            with self.subTest(password=password, key_id=None):
                with self.assertRaises(Exception) as ctx:
                    self._decrypt(password, None)
                self.assertIn(_GUARD_MARKER, str(ctx.exception).lower())
                self.assertFalse(os.path.exists(self.out))
            with self.subTest(password=password, key_id="honest"):
                # an explicit keystore key is used INSTEAD of the embedded one: it
                # cannot decapsulate the attacker's ciphertext, so no plaintext
                with self.assertRaises(Exception):
                    self._decrypt(password, self.key_id)
                self.assertFalse(os.path.exists(self.out))


if __name__ == "__main__":
    unittest.main()
