#!/usr/bin/env python3
"""gitlab#427: recipient mode and the algorithms of the identities it is given.

``encrypt_file_asymmetric`` wraps the bulk password with ML-KEM-768 and signs
with ML-DSA-65, whatever the identities are: ``identity create`` accepts other
algorithms. An ML-KEM-1024 recipient or an ML-DSA-87 signer ended in a library
error; an ML-KEM-512 recipient was written a file it cannot decrypt, and its
800-byte key was handed to the ML-KEM-768 encapsulation, which reads 1184
bytes. Identities are checked before any native call now, and the wrappers
check key lengths themselves.
"""

import base64
import contextlib
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import unittest.mock

try:
    from openssl_encrypt.modules import asymmetric_core, crypt_core, pqc_signing
    from openssl_encrypt.modules.asymmetric_core import PasswordWrapper, PasswordWrapperError
    from openssl_encrypt.modules.crypt_core import decrypt_file_asymmetric, encrypt_file_asymmetric
    from openssl_encrypt.modules.crypto_secure_memory import CryptoKey
    from openssl_encrypt.modules.identity import Identity
    from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE, PQCSigner, SignatureError
except Exception:  # pragma: no cover
    LIBOQS_AVAILABLE = False

PASS = "kT9#vLq2!xWz7@Rb5$Mn"
CONTENT = b"recipient mode, gitlab#427\n" * 8
CHEAP = {"sha256": 2}
FIXTURES = pathlib.Path(__file__).parent / "testfiles" / "asymmetric_wrap"
MIXED_149 = FIXTURES / "v149_mixed_512_and_768_recipients.enc"


def _capture(identity):
    with identity.encryption_private_key as key:
        encryption = bytes(key.get_bytes())
    with identity.signing_private_key as key:
        signing = bytes(key.get_bytes())
    return encryption, signing


def _arm(identity, keys):
    identity.encryption_private_key = CryptoKey(key_data=keys[0])
    identity.signing_private_key = CryptoKey(key_data=keys[1])
    return identity


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
class _Base(unittest.TestCase):
    KINDS = {
        "k768": ("ML-KEM-768", "ML-DSA-65"),
        "other768": ("ML-KEM-768", "ML-DSA-65"),
        "k512": ("ML-KEM-512", "ML-DSA-65"),
        "k1024": ("ML-KEM-1024", "ML-DSA-65"),
        "s44": ("ML-KEM-768", "ML-DSA-44"),
        "s87": ("ML-KEM-768", "ML-DSA-87"),
    }

    @classmethod
    def setUpClass(cls):
        cls.ids, cls.keys = {}, {}
        for name, (kem, sig) in cls.KINDS.items():
            identity = Identity.generate(name, None, PASS, kem_algorithm=kem, sig_algorithm=sig)
            cls.ids[name], cls.keys[name] = identity, _capture(identity)

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.src = os.path.join(self.dir, "m.txt")
        with open(self.src, "wb") as handle:
            handle.write(CONTENT)
        self.enc = os.path.join(self.dir, "m.enc")
        self.out = os.path.join(self.dir, "m.out")

    def _id(self, name):
        return _arm(self.ids[name], self.keys[name])

    def _encrypt(self, recipients, sender="k768"):
        with contextlib.redirect_stderr(io.StringIO()):
            return encrypt_file_asymmetric(
                input_file=self.src,
                output_file=self.enc,
                recipients=[self._id(name) for name in recipients],
                sender=self._id(sender),
                hash_config=dict(CHEAP),
                quiet=True,
            )

    def _decrypt(self, who, sender="k768", **options):
        options.setdefault("sender_public_key", self.ids[sender].signing_public_key)
        with contextlib.redirect_stderr(io.StringIO()):
            return decrypt_file_asymmetric(
                input_file=self.enc,
                output_file=self.out,
                recipient=self._id(who),
                quiet=True,
                **options,
            )


@contextlib.contextmanager
def _no_native_call():
    """Fail the test if a liboqs object is created inside the block."""
    import oqs

    made = []

    def record(kind):
        def factory(*args, **kwargs):
            made.append((kind, args[:1]))
            raise AssertionError(f"native {kind} created: {args[:1]}")

        return factory

    with unittest.mock.patch.object(
        oqs, "KeyEncapsulation", record("KeyEncapsulation")
    ), unittest.mock.patch.object(oqs, "Signature", record("Signature")):
        yield made


class TestTheWriterChecksTheIdentitiesFirst(_Base):
    def _refused(self, recipients, sender, *expected):
        # the lengths the wrappers compare with are read once, outside the guard
        PasswordWrapper("ML-KEM-768", quiet=True).key_lengths()
        PQCSigner("ML-DSA-65", quiet=True).key_lengths()
        with _no_native_call() as made:
            with self.assertRaises(ValueError) as caught:
                self._encrypt(recipients, sender)
        self.assertEqual(made, [])
        text = str(caught.exception)
        for part in expected:
            self.assertIn(part, text)
        self.assertFalse(os.path.exists(self.enc))
        self.assertEqual(sorted(os.listdir(self.dir)), ["m.txt"])

    def test_the_supported_pair_round_trips(self):
        self._encrypt(["k768", "other768"])
        self.assertEqual(self._decrypt("other768"), CONTENT)

    def test_a_recipient_with_another_kem(self):
        self._refused(["k512"], "k768", "'k512'", "ML-KEM-512", "ML-KEM-768")
        self._refused(["k1024"], "k768", "'k1024'", "ML-KEM-1024", "ML-KEM-768")

    def test_one_such_recipient_among_others(self):
        self._refused(["k768", "k512"], "k768", "'k512'", "ML-KEM-512")
        self._refused(["k512", "k768"], "k768", "'k512'", "ML-KEM-512")

    def test_a_signer_with_another_signature_algorithm(self):
        self._refused(["k768"], "s44", "'s44'", "ML-DSA-44", "ML-DSA-65")
        self._refused(["k768"], "s87", "'s87'", "ML-DSA-87", "ML-DSA-65")

    def test_a_key_of_the_wrong_length_under_the_right_name(self):
        liar = self._id("other768")
        real = liar.encryption_public_key
        liar.encryption_public_key = self.ids["k512"].encryption_public_key  # 800 bytes
        self.addCleanup(setattr, liar, "encryption_public_key", real)
        self._refused(["other768"], "k768", "'other768'", "800", "1184")

    def test_a_signing_key_of_the_wrong_length_under_the_right_name(self):
        liar = self._id("other768")
        real = liar.signing_public_key
        liar.signing_public_key = self.ids["s44"].signing_public_key  # 1312 bytes
        self.addCleanup(setattr, liar, "signing_public_key", real)
        self._refused(["k768"], "other768", "'other768'", "1312", "1952")

    def test_the_stored_spelling_of_the_algorithm_does_not_matter(self):
        identity = self.ids["other768"]
        real = (identity.encryption_algorithm, identity.signing_algorithm)
        self.addCleanup(setattr, identity, "encryption_algorithm", real[0])
        self.addCleanup(setattr, identity, "signing_algorithm", real[1])
        for kem, sig in (("ml-kem-768\n", "ml-dsa-65"), (" ML-KEM-768 ", "Dilithium3")):
            with self.subTest(kem=kem, sig=sig):
                identity.encryption_algorithm, identity.signing_algorithm = kem, sig
                if os.path.exists(self.enc):
                    os.remove(self.enc)
                self._encrypt(["other768"], sender="other768")
                self.assertTrue(os.path.exists(self.enc))

    def test_the_name_in_the_message_is_made_safe(self):
        identity = self.ids["k512"]
        self.addCleanup(setattr, identity, "name", "k512")
        identity.name = "evil\x1b[2J"
        with self.assertRaises(ValueError) as caught:
            self._encrypt(["k512"])
        self.assertNotIn("\x1b", str(caught.exception))


class TestTheReader(_Base):
    def test_an_entry_made_for_another_kem_is_a_clean_refusal(self):
        # what releases up to 1.4.9 wrote for an ML-KEM-512 recipient: an
        # entry labelled ML-KEM-768 that its key cannot open
        self._encrypt(["k768"])
        with open(self.enc, "rb") as handle:
            head, _, body = handle.read().partition(b":")
        metadata = json.loads(base64.b64decode(head))
        metadata["asymmetric"]["recipients"][0]["key_id"] = self.ids["k512"].fingerprint
        with open(self.enc, "wb") as handle:
            handle.write(base64.b64encode(json.dumps(metadata).encode()) + b":" + body)
        PasswordWrapper("ML-KEM-768", quiet=True).key_lengths()
        with _no_native_call() as made:
            with self.assertRaises(Exception) as caught:
                self._decrypt("k512", skip_verification=True, sender_public_key=None)
        self.assertEqual(made, [])
        self.assertIn("ML-KEM-768", str(caught.exception))
        self.assertIn("'k512'", str(caught.exception))
        self.assertFalse(os.path.exists(self.out))

    def test_a_sender_key_of_another_algorithm_is_a_clean_refusal(self):
        self._encrypt(["k768"])
        PQCSigner("ML-DSA-65", quiet=True).key_lengths()
        with _no_native_call() as made:
            with self.assertRaises(Exception) as caught:
                self._decrypt("k768", sender="s44")
        self.assertEqual(made, [])
        self.assertIn("ML-DSA-65", str(caught.exception))
        self.assertFalse(os.path.exists(self.out))

    def test_a_file_of_release_149_with_a_512_recipient_beside_a_768_one(self):
        """Release 1.4.9 wrote this without complaint; the ML-KEM-768
        recipient could read it and has to keep reading it on the 1.4 line."""
        if crypt_core.SIGNED_FILE_WITHOUT_PAYLOAD_DIGEST_REFUSED:
            self.skipTest("the fixture's identities and PBKDF2 chain are the 1.4 line's")
        self.assertTrue(MIXED_149.exists(), MIXED_149)  # missing is a failure here
        recipient = Identity.load(
            FIXTURES / "recipient_identity", passphrase="fixture-recipient-pass"
        )
        sender = Identity.load(FIXTURES / "sender_identity", passphrase="fixture-sender-pass")
        with open(MIXED_149, "rb") as handle:
            metadata = json.loads(base64.b64decode(handle.read().partition(b":")[0]))
        self.assertEqual(len(metadata["asymmetric"]["recipients"]), 2)
        with contextlib.redirect_stderr(io.StringIO()):
            plaintext = decrypt_file_asymmetric(
                input_file=str(MIXED_149),
                output_file=self.out,
                recipient=recipient,
                sender_public_key=sender.signing_public_key,
                sender_signing_algorithm=sender.signing_algorithm,
                quiet=True,
            )
        self.assertEqual(plaintext, (FIXTURES / "v149_signed_plaintext.txt").read_bytes())


class TestTheWrappersCheckLengthsThemselves(_Base):
    def test_encapsulate(self):
        wrapper = PasswordWrapper("ML-KEM-768", quiet=True)
        self.assertEqual(wrapper.key_lengths()[:2], (1184, 2400))
        for name in ("k512", "k1024"):
            with self.subTest(key=name), _no_native_call() as made:
                with self.assertRaises(PasswordWrapperError) as caught:
                    wrapper.encapsulate(self.ids[name].encryption_public_key)
                self.assertIn("1184", str(caught.exception))
                self.assertEqual(made, [])

    def test_decapsulate(self):
        wrapper = PasswordWrapper("ML-KEM-768", quiet=True)
        encapsulated, _secret = wrapper.encapsulate(self.ids["k768"].encryption_public_key)
        good_key = self.keys["k768"][0]
        for ciphertext, key in (
            (encapsulated, self.keys["k512"][0]),
            (encapsulated, self.keys["k1024"][0]),
            (encapsulated[:-1], good_key),
            (encapsulated + b"\x00", good_key),
            (b"", good_key),
        ):
            with self.subTest(ct=len(ciphertext), key=len(key)), _no_native_call() as made:
                with self.assertRaises(PasswordWrapperError):
                    wrapper.decapsulate(ciphertext, key)
                self.assertEqual(made, [])
        self.assertEqual(len(wrapper.decapsulate(encapsulated, good_key)), 32)

    def test_sign(self):
        signer = PQCSigner("ML-DSA-65", quiet=True)
        self.assertEqual(signer.key_lengths()[0], 1952)
        for name in ("s44", "s87"):
            with self.subTest(key=name), _no_native_call() as made:
                with self.assertRaises(SignatureError) as caught:
                    signer.sign(b"message", self.keys[name][1])
                self.assertIn("ML-DSA-65", str(caught.exception))
                self.assertEqual(made, [])
        self.assertTrue(signer.sign(b"message", self.keys["k768"][1]))

    def test_verify(self):
        signer = PQCSigner("ML-DSA-65", quiet=True)
        signature = signer.sign(b"message", self.keys["k768"][1])
        good = self.ids["k768"].signing_public_key
        self.assertTrue(signer.verify(b"message", signature, good))
        for sig, key in (
            (signature, self.ids["s44"].signing_public_key),  # shorter: was zero-padded
            (signature, self.ids["s87"].signing_public_key),
            (signature, good[:-1]),
            (signature, b""),
            (signature + b"\x00", good),
        ):
            with self.subTest(sig=len(sig), key=len(key)), _no_native_call() as made:
                self.assertFalse(signer.verify(b"message", sig, key))
                self.assertEqual(made, [])


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
class TestIdentityCreateSaysWhatTheIdentityIsFor(unittest.TestCase):
    def test_the_note(self):
        from openssl_encrypt.modules import identity_cli

        note = identity_cli.recipient_mode_note
        self.assertIsNone(note("ML-KEM-768", "ML-DSA-65"))
        self.assertIsNone(note("ml-kem-768\n", "Dilithium3"))
        for kem, sig, named in (
            ("ML-KEM-512", "ML-DSA-65", "ML-KEM-512"),
            ("ML-KEM-1024", "ML-DSA-65", "ML-KEM-1024"),
            ("ML-KEM-768", "ML-DSA-87", "ML-DSA-87"),
            ("ML-KEM-768", "ML-DSA-44", "ML-DSA-44"),
        ):
            with self.subTest(kem=kem, sig=sig):
                text = note(kem, sig)
                self.assertIn(named, text)
                self.assertIn("ML-KEM-768", text)
                self.assertIn("ML-DSA-65", text)
                self.assertNotIn("\n", text)


def _run_cli(argv):
    import sys

    from openssl_encrypt.modules import crypt_cli, json_output

    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    try:
        json_output.reset_emitted()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                crypt_cli.main()
                code = 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
class TestHiddenRecipientFilesThroughTheCommandLine(unittest.TestCase):
    """Part 2: ``encrypt --for-identity`` writes the hidden-header container
    (the default of the 1.5 line, ``--hidden-header`` on the 1.4 line); the
    decrypt command looked for the plain container only and fell through to
    the password path (``cannot access local variable 'password'``)."""

    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.identity import IdentityStore

        cls.tmp = tempfile.mkdtemp()
        cls.store_dir = os.path.join(cls.tmp, "store")
        store = IdentityStore(base_path=pathlib.Path(cls.store_dir))
        for name in ("alice427", "bob427"):
            store.add_identity(Identity.generate(name, None, PASS), PASS)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        import getpass

        self.dir = tempfile.mkdtemp(dir=self.tmp)
        env = unittest.mock.patch.dict(
            os.environ, {"OPENSSL_ENCRYPT_IDENTITY_STORE": self.store_dir}
        )
        env.start()
        self.addCleanup(env.stop)
        prompt = unittest.mock.patch.object(getpass, "getpass", return_value=PASS)
        prompt.start()
        self.addCleanup(prompt.stop)
        self.src = os.path.join(self.dir, "m.txt")
        with open(self.src, "wb") as handle:
            handle.write(CONTENT)
        self.enc = os.path.join(self.dir, "m.enc")
        self.out = os.path.join(self.dir, "m.out")

    def _encrypt(self, *extra):
        code, _, err = _run_cli(
            [
                "encrypt",
                "-i",
                self.src,
                "-o",
                self.enc,
                "--for-identity",
                "bob427",
                "--sign-with",
                "alice427",
                "--sha256-rounds",
                "2",
                *extra,
            ]
        )
        self.assertEqual(code, 0, err)

    def _is_hidden(self):
        from openssl_encrypt.modules.hidden_header import is_hidden_format

        with open(self.enc, "rb") as handle:
            return is_hidden_format(handle.read())

    def _round_trips(self, *decrypt_options):
        if os.path.exists(self.out):
            os.remove(self.out)
        code, _, err = _run_cli(["decrypt", "-i", self.enc, "-o", self.out, *decrypt_options])
        self.assertEqual(code, 0, err)
        self.assertNotIn("local variable", err)
        with open(self.out, "rb") as handle:
            self.assertEqual(handle.read(), CONTENT)
        return err

    DECRYPTS = (
        ("--with-key", "bob427", "--verify-from", "alice427"),
        ("--with-key", "bob427"),
        ("--with-key", "bob427", "--no-verify"),
        (),  # the identity is found by the file's recipient list
    )

    def test_a_hidden_container(self):
        self._encrypt("--hidden-header")
        self.assertTrue(self._is_hidden())
        for options in self.DECRYPTS:
            with self.subTest(options=options):
                err = self._round_trips(*options)
                if "--no-verify" not in options:
                    self.assertIn("Signature verified from: alice427", err)

    def test_the_default_options_of_this_line(self):
        self._encrypt()
        for options in self.DECRYPTS:
            with self.subTest(options=options, hidden=self._is_hidden()):
                self._round_trips(*options)

    def test_the_plain_container(self):
        self._encrypt("--legacy-format")
        self.assertFalse(self._is_hidden())
        for options in self.DECRYPTS:
            with self.subTest(options=options):
                self._round_trips(*options)

    def test_a_keyed_hidden_container(self):
        second = "sEcond#Pw9!xWz7@Rb5$Mn"
        self._encrypt("--hidden-header", "--second-password", second)
        self.assertTrue(self._is_hidden())
        for options in self.DECRYPTS[:3]:  # with --with-key
            with self.subTest(options=options):
                self._round_trips(*options, "--second-password", second)

    def test_a_replaced_payload_under_a_hidden_header_is_still_refused(self):
        self._encrypt("--hidden-header")
        with open(self.enc, "rb") as handle:
            content = bytearray(handle.read())
        content[-1] ^= 1
        with open(self.enc, "wb") as handle:
            handle.write(bytes(content))
        code, _, err = _run_cli(["decrypt", "-i", self.enc, "-o", self.out, "--with-key", "bob427"])
        self.assertEqual(code, 1)
        self.assertIn("does not match", err)
        self.assertFalse(os.path.exists(self.out) and os.path.getsize(self.out))


if __name__ == "__main__":
    unittest.main()
