#!/usr/bin/env python3
"""
FORMAT.md 1.4.3 (FORMAT_1_4_3_RECIPIENT_KEY_ID.md): asymmetric ``key_id`` values are the
identity fingerprints, not arbitrary labels (gitlab#312).

Pins, against the production writer and reader:
1. the writer's ``recipients[].key_id`` equals the recipient identity fingerprint and
   ``sender.key_id`` the sender's, and both equal the §9.2 v2 construction recomputed
   from the identities' public keys with a from-the-spec implementation;
2. a placeholder such as ``"aabbcc"`` is never emitted;
3. recipient selection is an exact string match — a file whose ``key_id`` is a
   placeholder fails at recipient lookup even though its cryptography is intact;
4. the committed recipient vectors carry fingerprint-shaped key_ids.
"""

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
KAT_DIR = os.path.join(HERE, "testfiles", "format_spec", "writer_kat")
HAS_OQS = importlib.util.find_spec("oqs") is not None


def spec_fingerprint_v2(kem_alg: str, kem_pk: bytes, sig_alg: str, sig_pk: bytes) -> str:
    """§9.2 [1.4.3], implemented from the specification text only."""

    def lp(b: bytes) -> bytes:
        return len(b).to_bytes(4, "big") + b

    material = (
        b"openssl_encrypt-identity-fingerprint-v2\x00"
        + lp(kem_alg.encode("utf-8"))
        + lp(kem_pk)
        + lp(sig_alg.encode("utf-8"))
        + lp(sig_pk)
    )
    h = hashlib.sha256(material).hexdigest()
    return ":".join(h[i : i + 2] for i in range(0, 64, 2))


@unittest.skipUnless(HAS_OQS, "liboqs-python not installed")
class TestRecipientKeyIdIsFingerprint(unittest.TestCase):
    PLAINTEXT = b"The quick brown fox jumps over the lazy dog.\n"

    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.crypt_core import encrypt_file_asymmetric
        from openssl_encrypt.modules.identity import Identity

        cls.tmp = tempfile.mkdtemp()
        cls.sender = Identity.generate("Sender", "s@example.invalid", "sender-pass")
        cls.recipient = Identity.generate("Recipient", "r@example.invalid", "rcpt-pass")
        cls.plain = os.path.join(cls.tmp, "p.txt")
        with open(cls.plain, "wb") as fh:
            fh.write(cls.PLAINTEXT)
        cls.enc = os.path.join(cls.tmp, "r.enc")
        encrypt_file_asymmetric(
            cls.plain, cls.enc, recipients=[cls.recipient], sender=cls.sender, quiet=True
        )
        with open(cls.enc, "rb") as fh:
            cls.meta = json.loads(base64.b64decode(fh.read().split(b":", 1)[0]))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_writer_key_ids_are_the_identity_fingerprints(self):
        a = self.meta["asymmetric"]
        self.assertEqual(a["recipients"][0]["key_id"], self.recipient.fingerprint)
        self.assertEqual(a["sender"]["key_id"], self.sender.fingerprint)

    def test_fingerprint_matches_the_spec_construction(self):
        for ident in (self.recipient, self.sender):
            self.assertEqual(
                ident.fingerprint,
                spec_fingerprint_v2(
                    ident.encryption_algorithm,
                    ident.encryption_public_key,
                    ident.signing_algorithm,
                    ident.signing_public_key,
                ),
            )
        # 32 lowercase hex pairs joined by ':' = 95 characters
        self.assertRegex(self.recipient.fingerprint, r"^([0-9a-f]{2}:){31}[0-9a-f]{2}$")

    def test_no_placeholder_key_id_is_emitted(self):
        a = self.meta["asymmetric"]
        for k in [a["recipients"][0]["key_id"], a["sender"]["key_id"]]:
            self.assertNotIn(k, ("aabbcc", "ddeeff", ""))
            self.assertEqual(len(k), 95)

    def test_recipient_selection_is_an_exact_match(self):
        """The same ciphertext with only key_id replaced by a placeholder fails at lookup."""
        from openssl_encrypt.modules.crypt_core import decrypt_file_asymmetric

        out = os.path.join(self.tmp, "ok.txt")
        decrypt_file_asymmetric(
            input_file=self.enc,
            output_file=out,
            recipient=self.recipient,
            sender_public_key=self.sender.signing_public_key,
            quiet=True,
        )
        with open(out, "rb") as fh:
            self.assertEqual(fh.read(), self.PLAINTEXT)
        patched = json.loads(json.dumps(self.meta))
        patched["asymmetric"]["recipients"][0]["key_id"] = "aabbcc"
        with open(self.enc, "rb") as fh:
            payload = fh.read().split(b":", 1)[1]
        bad = os.path.join(self.tmp, "bad.enc")
        with open(bad, "wb") as fh:
            fh.write(base64.b64encode(json.dumps(patched).encode()) + b":" + payload)
        with self.assertRaises(Exception):
            decrypt_file_asymmetric(
                input_file=bad,
                output_file=os.path.join(self.tmp, "bad.txt"),
                recipient=self.recipient,
                sender_public_key=self.sender.signing_public_key,
                quiet=True,
                skip_verification=True,
            )

    def test_committed_recipient_vectors_carry_fingerprints(self):
        for name in ("wk25_v7_recipient_14x", "wk31_v7_recipient_15x"):
            with open(os.path.join(KAT_DIR, name + ".enc"), "rb") as fh:
                meta = json.loads(base64.b64decode(fh.read().split(b":", 1)[0]))
            for k in [
                meta["asymmetric"]["recipients"][0]["key_id"],
                meta["asymmetric"]["sender"]["key_id"],
            ]:
                self.assertRegex(k, r"^([0-9a-f]{2}:){31}[0-9a-f]{2}$", name)


if __name__ == "__main__":
    unittest.main()
