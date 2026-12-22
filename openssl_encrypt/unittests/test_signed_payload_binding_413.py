#!/usr/bin/env python3
"""gitlab#413: the signature of an asymmetric file has to cover its content.

``encrypt_file_asymmetric`` signs the metadata, and the metadata carries
``hashes.encrypted_hash`` = SHA-256 over nonce and ciphertext. The reader never
compared it, and the payload is encrypted without associated data. Every
recipient of a file unwraps the same random password and can derive the same
key, so a co-recipient could keep the signed metadata byte for byte, replace the
payload, and the other recipient was told "Signature verified" for content the
signer never wrote. Files of releases up to 1.4.8 are protected by the signed
``original_hash``; release 1.4.9 stopped writing it.
"""

import base64
import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import unittest.mock

try:
    from openssl_encrypt.modules import crypt_core, json_output
    from openssl_encrypt.modules.asymmetric_core import MetadataCanonicalizer, PasswordWrapper
    from openssl_encrypt.modules.crypt_core import (
        decrypt_file_asymmetric,
        encrypt_file_asymmetric,
        generate_key,
    )
    from openssl_encrypt.modules.crypto_secure_memory import CryptoKey
    from openssl_encrypt.modules.identity import Identity
    from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE, PQCSigner
    from openssl_encrypt.modules.secure_memory import SecureBytes
except Exception:  # pragma: no cover
    LIBOQS_AVAILABLE = False

FIXTURES = pathlib.Path(__file__).parent / "testfiles" / "asymmetric_wrap"
V149_FILE = FIXTURES / "v149_signed_encrypted_hash_only.enc"
V149_PLAINTEXT = FIXTURES / "v149_signed_plaintext.txt"

GENUINE = b"what the signer wrote\n" * 20
FORGED = b"what the other recipient wants the reader to believe\n" * 20

# a derivation that costs nothing: the tests are about the payload, not the KDF
CHEAP = {"sha256": 2}


def _capture(identity):
    """Copy the private keys of an identity (its buffers are wiped after one use)."""
    with identity.encryption_private_key as key:
        encryption = bytes(key.get_bytes())
    with identity.signing_private_key as key:
        signing = bytes(key.get_bytes())
    return encryption, signing


def _arm(identity, keys):
    """Give ``identity`` usable private keys again."""
    identity.encryption_private_key = CryptoKey(key_data=keys[0])
    identity.signing_private_key = CryptoKey(key_data=keys[1])
    return identity


def _split(path):
    """Return (metadata dict, payload bytes) of a standard recipient-mode file."""
    with open(path, "rb") as handle:
        content = handle.read()
    head, _, body = content.partition(b":")
    return json.loads(base64.b64decode(head)), base64.b64decode(body)


def _join(path, metadata, payload):
    with open(path, "wb") as handle:
        handle.write(
            base64.b64encode(json.dumps(metadata).encode("utf-8"))
            + b":"
            + base64.b64encode(payload)
        )


def _key_as_recipient(metadata, identity):
    """Derive the payload key with nothing but what one recipient of the file has."""
    entry = next(
        r for r in metadata["asymmetric"]["recipients"] if r["key_id"] == identity.fingerprint
    )
    wrapper = PasswordWrapper(entry["kem_algorithm"])
    encapsulated = base64.b64decode(entry["encapsulated_key"])
    with identity.encryption_private_key as private_key:
        shared = wrapper.decapsulate(encapsulated, private_key.get_bytes())
    with SecureBytes(shared) as secret:
        password = wrapper.unwrap_password(
            base64.b64decode(entry["encrypted_password"]),
            secret,
            encapsulated_key=encapsulated,
            wrap_version=entry.get("wrap_version"),
        )
    derivation = metadata["derivation_config"]
    hash_config = {
        name: value["rounds"]
        for name, value in derivation.get("hash_config", {}).items()
        if isinstance(value, dict) and "rounds" in value
    }
    for name, value in derivation.get("kdf_config", {}).items():
        if name == "pbkdf2":
            hash_config["pbkdf2_iterations"] = value.get("rounds", 0)
        else:
            hash_config[name] = value
    hash_config["_is_from_decryption_metadata"] = True
    key, _, _ = generate_key(
        password=bytes(password),
        salt=base64.b64decode(derivation["salt"]),
        hash_config=hash_config,
        quiet=True,
        format_version=7,
    )
    return bytes(key[:32])


def _forged_payload(key, content):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, content, None)


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sender = Identity.generate("Alice", "alice@example.com", "alice-pass")
        cls.bob = Identity.generate("Bob", "bob@example.com", "bob-pass")
        cls.mallory = Identity.generate("Mallory", "mallory@example.com", "mallory-pass")
        cls.keys = {who: _capture(getattr(cls, who)) for who in ("sender", "bob", "mallory")}

    def _arm_all(self):
        for who, keys in self.keys.items():
            _arm(getattr(self, who), keys)

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.src = os.path.join(self.dir, "message.txt")
        with open(self.src, "wb") as handle:
            handle.write(GENUINE)
        self.enc = os.path.join(self.dir, "message.enc")
        self.out = os.path.join(self.dir, "message.out")
        json_output.reset_emitted()

    def _encrypt(self, recipients=None, **options):
        self._arm_all()
        encrypt_file_asymmetric(
            input_file=self.src,
            output_file=self.enc,
            recipients=recipients or [self.bob, self.mallory],
            sender=self.sender,
            hash_config=dict(CHEAP),
            quiet=True,
            **options,
        )

    def _decrypt(self, quiet=True, **options):
        options.setdefault("sender_public_key", self.sender.signing_public_key)
        self._arm_all()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = decrypt_file_asymmetric(
                input_file=self.enc,
                output_file=self.out,
                recipient=self.bob,
                quiet=quiet,
                **options,
            )
        return result, stderr.getvalue()

    def _resign(self, metadata):
        """Sign ``metadata`` again as the sender (a file the SENDER wrote that way)."""
        metadata.pop("signature", None)
        self._arm_all()
        signer = PQCSigner("ML-DSA-65", quiet=True)
        with self.sender.signing_private_key as key:
            value = signer.sign(MetadataCanonicalizer.canonicalize(metadata), key.get_bytes())
        metadata["signature"] = {
            "algorithm": "ML-DSA-65",
            "value": base64.b64encode(value).decode("ascii"),
        }
        return metadata

    def assertNothingWritten(self):
        self.assertFalse(os.path.exists(self.out), "plaintext was written")
        self.assertEqual(sorted(os.listdir(self.dir)), ["message.enc", "message.txt"])


class TestCoRecipientCannotReplaceTheContent(_Base):
    def _forge_as_mallory(self):
        metadata, _ = _split(self.enc)
        self._arm_all()
        key = _key_as_recipient(metadata, self.mallory)
        # the signed metadata stays byte for byte; only the payload changes
        with open(self.enc, "rb") as handle:
            head = handle.read().partition(b":")[0]
        with open(self.enc, "wb") as handle:
            handle.write(head + b":" + base64.b64encode(_forged_payload(key, FORGED)))

    def test_the_genuine_file_decrypts(self):
        self._encrypt()
        result, _ = self._decrypt()
        self.assertEqual(result, GENUINE)
        with open(self.out, "rb") as handle:
            self.assertEqual(handle.read(), GENUINE)

    def test_a_replaced_payload_is_refused_under_a_valid_signature(self):
        self._encrypt()
        self._forge_as_mallory()
        with self.assertRaises(Exception) as caught:
            self._decrypt()
        self.assertNotIn(FORGED[:20].decode(), str(caught.exception))
        self.assertIn("does not match", str(caught.exception))
        self.assertNothingWritten()

    def test_a_replaced_payload_is_refused_without_verification_too(self):
        self._encrypt()
        self._forge_as_mallory()
        with self.assertRaises(Exception) as caught:
            self._decrypt(skip_verification=True, sender_public_key=None)
        self.assertIn("does not match", str(caught.exception))
        self.assertNothingWritten()

    def test_the_refusal_comes_before_the_key_is_derived(self):
        self._encrypt()
        self._forge_as_mallory()
        calls = []
        real = crypt_core.generate_key

        def spy(*args, **kwargs):
            calls.append(1)
            return real(*args, **kwargs)

        with unittest.mock.patch.object(crypt_core, "generate_key", spy):
            with self.assertRaises(Exception):
                self._decrypt()
        self.assertEqual(calls, [])

    def test_a_flipped_payload_bit_is_refused(self):
        self._encrypt()
        metadata, payload = _split(self.enc)
        _join(self.enc, metadata, payload[:-1] + bytes([payload[-1] ^ 1]))
        with self.assertRaises(Exception) as caught:
            self._decrypt()
        self.assertIn("does not match", str(caught.exception))
        self.assertNothingWritten()

    def test_a_hidden_header_file_is_bound_the_same_way(self):
        self._encrypt(hidden_header=True)
        result, _ = self._decrypt()
        self.assertEqual(result, GENUINE)
        with open(self.enc, "rb") as handle:
            content = bytearray(handle.read())
        content[-1] ^= 1  # last byte of the raw body
        with open(self.enc, "wb") as handle:
            handle.write(bytes(content))
        os.remove(self.out)
        with self.assertRaises(Exception):
            self._decrypt()
        self.assertNothingWritten()


class TestAFileWithoutAUsableDigest(_Base):
    """The signer's metadata carries no digest of the payload (no release wrote
    such a file; the reader still has to say what the signature is worth)."""

    CASES = {
        "missing": lambda hashes: hashes.pop("encrypted_hash"),
        "no hashes": None,
        "empty": lambda hashes: hashes.update(encrypted_hash=""),
        "short": lambda hashes: hashes.update(encrypted_hash="ab" * 16),
        "not hex": lambda hashes: hashes.update(encrypted_hash="z" * 64),
        "number": lambda hashes: hashes.update(encrypted_hash=7),
        "list": lambda hashes: hashes.update(encrypted_hash=["a" * 64]),
    }

    def _write(self, case):
        self._encrypt(recipients=[self.bob])
        metadata, payload = _split(self.enc)
        change = self.CASES[case]
        if change is None:
            del metadata["hashes"]
        else:
            change(metadata["hashes"])
        _join(self.enc, self._resign(metadata), payload)

    def test_with_verification(self):
        for case in self.CASES:
            with self.subTest(case=case):
                json_output.reset_emitted()
                if os.path.exists(self.out):
                    os.remove(self.out)
                self._write(case)
                if crypt_core.SIGNED_FILE_WITHOUT_PAYLOAD_DIGEST_REFUSED:
                    with self.assertRaises(Exception) as caught:
                        self._decrypt()
                    self.assertIn("does not cover the content", str(caught.exception))
                    self.assertFalse(os.path.exists(self.out))
                else:
                    # the 1.4 line: what release 1.4.9 decrypted keeps
                    # decrypting, and the reader is told what it is worth
                    result, err = self._decrypt(quiet=True)
                    self.assertEqual(result, GENUINE)
                    self.assertIn("does not cover the content", err)
                    self.assertTrue(
                        any("does not cover the content" in w for w in json_output._warnings),
                        json_output._warnings,
                    )

    def test_without_verification_nothing_is_claimed(self):
        self._write("missing")
        result, err = self._decrypt(skip_verification=True, sender_public_key=None)
        self.assertEqual(result, GENUINE)
        self.assertNotIn("does not cover the content", err)

    def test_an_upper_case_digest_is_the_same_digest(self):
        self._encrypt(recipients=[self.bob])
        metadata, payload = _split(self.enc)
        metadata["hashes"]["encrypted_hash"] = metadata["hashes"]["encrypted_hash"].upper()
        _join(self.enc, self._resign(metadata), payload)
        result, err = self._decrypt()
        self.assertEqual(result, GENUINE)
        self.assertNotIn("does not cover", err)


class TestTheSignatureAlgorithmIsTheSendersOwn(_Base):
    """``signature.algorithm`` is not signature-covered; the identity says which
    algorithm its key belongs to."""

    def test_the_identitys_algorithm_is_accepted(self):
        self._encrypt(recipients=[self.bob])
        result, _ = self._decrypt(sender_signing_algorithm=self.sender.signing_algorithm)
        self.assertEqual(result, GENUINE)

    def test_the_legacy_name_of_the_same_algorithm_is_accepted(self):
        self._encrypt(recipients=[self.bob])
        result, _ = self._decrypt(sender_signing_algorithm="Dilithium3")
        self.assertEqual(result, GENUINE)

    def test_another_algorithm_in_the_header_is_refused_before_any_check(self):
        self._encrypt(recipients=[self.bob])
        metadata, payload = _split(self.enc)
        metadata["signature"]["algorithm"] = "ML-DSA-87"
        _join(self.enc, metadata, payload)
        with self.assertRaises(Exception) as caught:
            self._decrypt(sender_signing_algorithm=self.sender.signing_algorithm)
        self.assertIn("signature algorithm", str(caught.exception))
        self.assertNothingWritten()

    def test_without_an_identity_algorithm_the_header_decides_as_before(self):
        self._encrypt(recipients=[self.bob])
        result, _ = self._decrypt()
        self.assertEqual(result, GENUINE)


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
@unittest.skipUnless(V149_FILE.exists(), "fixture of the 1.4 line")
class TestAFileOfRelease149(unittest.TestCase):
    """Written by the v1.4.9 tag (only ``encrypted_hash`` in the signed metadata)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.recipient = Identity.load(
            FIXTURES / "recipient_identity", passphrase="fixture-recipient-pass"
        )
        self.sender = Identity.load(FIXTURES / "sender_identity", passphrase="fixture-sender-pass")
        self.recipient_keys = _capture(self.recipient)
        self.enc = os.path.join(self.dir, "in.enc")
        self.out = os.path.join(self.dir, "out.txt")
        shutil.copy(V149_FILE, self.enc)

    def _decrypt(self):
        _arm(self.recipient, self.recipient_keys)
        return decrypt_file_asymmetric(
            input_file=self.enc,
            output_file=self.out,
            recipient=self.recipient,
            sender_public_key=self.sender.signing_public_key,
            sender_signing_algorithm=self.sender.signing_algorithm,
            quiet=True,
        )

    def test_the_fixture_is_what_it_says(self):
        metadata, payload = _split(self.enc)
        self.assertEqual(sorted(metadata["hashes"]), ["encrypted_hash"])
        self.assertEqual(metadata["hashes"]["encrypted_hash"], hashlib.sha256(payload).hexdigest())

    def test_it_decrypts_without_a_warning(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(self._decrypt(), V149_PLAINTEXT.read_bytes())
        self.assertNotIn("does not cover", stderr.getvalue())

    def test_its_payload_cannot_be_replaced(self):
        metadata, _ = _split(self.enc)
        key = _key_as_recipient(metadata, _arm(self.recipient, self.recipient_keys))
        with open(self.enc, "rb") as handle:
            head = handle.read().partition(b":")[0]
        with open(self.enc, "wb") as handle:
            handle.write(head + b":" + base64.b64encode(_forged_payload(key, FORGED)))
        with self.assertRaises(Exception) as caught:
            self._decrypt()
        self.assertIn("does not match", str(caught.exception))
        self.assertFalse(os.path.exists(self.out))


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
class TestAnOlderFileWithBothDigests(unittest.TestCase):
    """Releases 1.4.0 to 1.4.8 signed ``original_hash`` as well; the fixture of
    the wrap tests is such a file and has to keep decrypting."""

    def test_the_wrap_fixture_still_decrypts(self):
        fixture = FIXTURES / "v7_wrap_v2_prefix.enc"
        if not fixture.exists():
            self.skipTest("fixture not in this tree")
        metadata, payload = _split(fixture)
        digest = metadata.get("hashes", {}).get("encrypted_hash")
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())


class TestTheCommandLinePassesTheIdentitysAlgorithm(unittest.TestCase):
    def test_both_decrypt_call_sites(self):
        import inspect

        from openssl_encrypt.modules import crypt_cli

        source = inspect.getsource(crypt_cli)
        self.assertEqual(source.count("sender_signing_algorithm=sender_signing_algorithm,"), 2)
        self.assertEqual(
            source.count("sender_signing_algorithm = getattr("),
            source.count("sender_public_key = sender.signing_public_key"),
        )


if __name__ == "__main__":
    unittest.main()
