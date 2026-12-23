#!/usr/bin/env python3
"""gitlab#425: recipient mode always encrypts the content with AES-256-GCM.

``encrypt_file_asymmetric`` took ``algorithm`` / ``encryption_data`` and wrote
them into the header as labels, while the payload was AES-256-GCM whatever they
said; the reader never looks at the labels. The command line passed
``--algorithm`` / ``--encryption-data`` on as such a label, and the gitlab#411
note told the user the data cipher "is chosen with --encryption-data". The
header now says what was used, and a request for another cipher is refused on
the 1.5 line and warned about on the 1.4 line.
"""

import base64
import contextlib
import getpass
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
import unittest.mock

try:
    from openssl_encrypt.modules import crypt_cli, crypt_core, json_output
    from openssl_encrypt.modules.asymmetric_core import MetadataCanonicalizer
    from openssl_encrypt.modules.crypt_core import decrypt_file_asymmetric, encrypt_file_asymmetric
    from openssl_encrypt.modules.crypto_secure_memory import CryptoKey
    from openssl_encrypt.modules.identity import Identity, IdentityStore
    from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE, PQCSigner
except Exception:  # pragma: no cover
    LIBOQS_AVAILABLE = False

PASS = "identity-pass-425"
CONTENT = b"recipient mode content\n" * 10
CHEAP = {"sha256": 2}
OTHER = "chacha20-poly1305"
SAYS = "always encrypts the content with AES-256-GCM"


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


def _header(path):
    from openssl_encrypt.modules.hidden_header import is_hidden_format, unwrap_hidden

    with open(path, "rb") as handle:
        content = handle.read()
    if is_hidden_format(content):  # the 1.5 line's command line writes this by default
        return json.loads(unwrap_hidden(content, second_password=None)[0])
    return json.loads(base64.b64decode(content.partition(b":")[0]))


def _run_cli(argv):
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
class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.store_dir = os.path.join(cls.tmp, "store")
        store = IdentityStore(base_path=pathlib.Path(cls.store_dir))
        cls.alice = Identity.generate("alice425", None, PASS)
        cls.bob = Identity.generate("bob425", None, PASS)
        for identity in (cls.alice, cls.bob):
            store.add_identity(identity, PASS)
        cls.keys = {who: _capture(getattr(cls, who)) for who in ("alice", "bob")}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=self.tmp)
        env = unittest.mock.patch.dict(
            os.environ, {"OPENSSL_ENCRYPT_IDENTITY_STORE": self.store_dir}
        )
        env.start()
        self.addCleanup(env.stop)
        prompt = unittest.mock.patch.object(getpass, "getpass", return_value=PASS)
        prompt.start()
        self.addCleanup(prompt.stop)
        self.src = os.path.join(self.dir, "message.txt")
        with open(self.src, "wb") as handle:
            handle.write(CONTENT)
        self.enc = os.path.join(self.dir, "message.enc")
        self.out = os.path.join(self.dir, "message.out")
        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)

    def _arm_all(self):
        for who, keys in self.keys.items():
            _arm(getattr(self, who), keys)

    def _api_encrypt(self, **options):
        self._arm_all()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            encrypt_file_asymmetric(
                input_file=self.src,
                output_file=self.enc,
                recipients=[self.bob],
                sender=self.alice,
                hash_config=dict(CHEAP),
                quiet=True,
                **options,
            )
        return err.getvalue()

    def _api_decrypt(self):
        self._arm_all()
        with contextlib.redirect_stderr(io.StringIO()):
            return decrypt_file_asymmetric(
                input_file=self.enc,
                output_file=self.out,
                recipient=self.bob,
                sender_public_key=self.alice.signing_public_key,
                quiet=True,
            )

    def assertHonestLabels(self):
        encryption = _header(self.enc)["encryption"]
        self.assertEqual(encryption, {"algorithm": "aes-gcm", "encryption_data": "aes-gcm"})


class TestTheWriter(_Base):
    def test_the_header_names_the_cipher_that_was_used(self):
        self.assertEqual(self._api_encrypt(), "")
        self.assertHonestLabels()
        self.assertEqual(self._api_decrypt(), CONTENT)

    def test_aes_gcm_asked_for_is_what_is_written(self):
        self.assertEqual(self._api_encrypt(algorithm="aes-gcm", encryption_data="aes-gcm"), "")
        self.assertHonestLabels()

    def test_another_cipher_asked_for(self):
        for options in (
            dict(algorithm=OTHER),
            dict(encryption_data=OTHER),
            dict(algorithm="xchacha20-poly1305", encryption_data=OTHER),
        ):
            with self.subTest(options=options):
                json_output.reset_emitted()
                if os.path.exists(self.enc):
                    os.remove(self.enc)
                if crypt_core.RECIPIENT_MODE_OTHER_CIPHER_REFUSED:
                    with self.assertRaises(Exception) as caught:
                        self._api_encrypt(**options)
                    self.assertIn(SAYS, str(caught.exception))
                    self.assertFalse(os.path.exists(self.enc))
                else:
                    # the 1.4 line: accepted as in 1.4.9, said, and labelled truthfully
                    err = self._api_encrypt(**options)
                    self.assertIn(SAYS, err)
                    self.assertTrue(any(SAYS in text for text in json_output.pending_warnings()))
                    self.assertHonestLabels()
                    if os.path.exists(self.out):
                        os.remove(self.out)
                    self.assertEqual(self._api_decrypt(), CONTENT)


class TestAFileWithAnOlderLabel(_Base):
    """Earlier releases could label the payload with a cipher that was never
    used; the reader does not look at the labels."""

    def test_it_still_decrypts(self):
        self._api_encrypt()
        with open(self.enc, "rb") as handle:
            head, _, body = handle.read().partition(b":")
        metadata = json.loads(base64.b64decode(head))
        metadata["encryption"] = {"algorithm": OTHER, "encryption_data": "aes-gcm"}
        metadata.pop("signature")
        self._arm_all()
        with self.alice.signing_private_key as key:
            value = PQCSigner("ML-DSA-65", quiet=True).sign(
                MetadataCanonicalizer.canonicalize(metadata), key.get_bytes()
            )
        metadata["signature"] = {
            "algorithm": "ML-DSA-65",
            "value": base64.b64encode(value).decode("ascii"),
        }
        with open(self.enc, "wb") as handle:
            handle.write(base64.b64encode(json.dumps(metadata).encode()) + b":" + body)
        self.assertEqual(self._api_decrypt(), CONTENT)


class TestTheCommandLine(_Base):
    REFUSED = crypt_cli.EXPLICIT_ALGORITHM_WITH_FOR_REFUSED if LIBOQS_AVAILABLE else None

    def _encrypt(self, *extra):
        return _run_cli(
            [
                "encrypt",
                "-i",
                self.src,
                "-o",
                self.enc,
                "--for-identity",
                "bob425",
                "--sign-with",
                "alice425",
                "--sha256-rounds",
                "2",
                *extra,
            ]
        )

    def test_without_a_cipher_option(self):
        code, _, err = self._encrypt()
        self.assertEqual(code, 0, err)
        self.assertNotIn(SAYS, err)
        self.assertHonestLabels()
        self.assertEqual(self._api_decrypt(), CONTENT)

    def test_aes_gcm_given(self):
        code, _, err = self._encrypt("--algorithm", "aes-gcm", "--encryption-data", "aes-gcm")
        self.assertEqual(code, 0, err)
        self.assertNotIn(SAYS, err)
        self.assertHonestLabels()

    def test_another_cipher_given(self):
        for extra in (
            ("--algorithm", OTHER),
            ("--encryption-data", OTHER),
            ("--algorithm", "xchacha20-poly1305"),
            ("--algorithm", "aes-gcm", "--encryption-data", OTHER),
            ("--quiet", "--algorithm", OTHER),
        ):
            with self.subTest(extra=extra):
                for path in (self.enc, self.out):
                    if os.path.exists(path):
                        os.remove(path)
                code, _, err = self._encrypt(*extra)
                self.assertIn(SAYS, err)
                self.assertNotIn("is chosen with --encryption-data", err)
                if self.REFUSED:
                    self.assertEqual(code, 1, err)
                    self.assertFalse(os.path.exists(self.enc))
                else:
                    self.assertEqual(code, 0, err)
                    self.assertEqual(err.count(SAYS), 1, err)
                    self.assertHonestLabels()
                    self.assertEqual(self._api_decrypt(), CONTENT)

    def test_the_warning_is_recorded_for_the_json_document_on_the_line_that_accepts(self):
        if self.REFUSED:
            self.skipTest("refused on this line")
        code, _, err = self._encrypt("--quiet", "--algorithm", OTHER)
        self.assertEqual(code, 0, err)
        self.assertTrue(any(SAYS in text for text in json_output.pending_warnings()))

    def test_the_help_does_not_promise_a_choice(self):
        import inspect

        from openssl_encrypt.modules import crypt_cli_subparser

        source = inspect.getsource(crypt_cli_subparser) + inspect.getsource(crypt_cli)
        self.assertNotIn("is chosen with --encryption-data", source)
        self.assertNotIn("It is chosen with", source)


class TestAnAliasNextToARecipient(unittest.TestCase):
    """A security level or use case stands for a template and a default cipher.
    Next to a recipient its template applies and its cipher is no request for
    another one: the user typed no cipher option. (The command line cannot
    combine the two - see the last test - so this is the settlement as a
    program reaches it with a namespace of its own.)"""

    REFUSED = crypt_cli.EXPLICIT_ALGORITHM_WITH_FOR_REFUSED

    def _settle(self, **given):
        import types

        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)
        values = dict(
            action="encrypt",
            for_identity=["bob"],
            algorithm="fernet",
            cascade=None,
            encryption_data=None,
            json=False,
            quiet=False,
        )
        values.update(given)
        args = types.SimpleNamespace(**values)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                crypt_cli._settle_requested_algorithm(args)
                code = 0
            except SystemExit as exc:
                code = exc.code
        return code, err.getvalue(), json_output.pending_warnings()

    @staticmethod
    def _alias(algorithm, **flags):
        return dict(
            algorithm=algorithm, algorithm_explicit=True, algorithm_from_alias=True, **flags
        )

    def test_a_level_or_use_case_is_no_request_for_a_cipher(self):
        for flag, shown, given in (
            ("max_security", "--max-security", self._alias("xchacha20-poly1305")),
            ("for_business", "--for-business", self._alias("xchacha20-poly1305")),
            (
                "for_business",
                "--for-business",
                # a data cipher the alias filled in is none the user typed
                self._alias("xchacha20-poly1305", encryption_data="xchacha20-poly1305"),
            ),
        ):
            with self.subTest(flag=flag, given=given):
                code, err, warnings = self._settle(**{flag: True}, **given)
                self.assertEqual(code, 0, err)
                self.assertIn(f"Note: {shown}: its key-derivation settings apply", err)
                self.assertIn("encrypted with AES-256-GCM", err)
                self.assertNotIn("--algorithm", err)
                self.assertNotIn("cannot be honoured", err)
                self.assertEqual(err.count("\n"), 1, err)
                self.assertTrue(any(shown in text for text in warnings))

    def test_an_alias_whose_cipher_is_aes_gcm_needs_no_word(self):
        for flag in ("secure", "fast", "for_personal"):
            with self.subTest(flag=flag):
                code, err, warnings = self._settle(**{flag: True}, **self._alias("aes-gcm"))
                self.assertEqual((code, err, warnings), (0, "", []))

    def test_quiet_keeps_the_note_off_the_terminal(self):
        code, err, warnings = self._settle(
            max_security=True, quiet=True, **self._alias("xchacha20-poly1305")
        )
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(any("--max-security" in text for text in warnings))

    def test_an_alias_that_only_names_a_cipher_is_a_request(self):
        code, err, warnings = self._settle(
            crypto_family="chacha", **self._alias("chacha20-poly1305")
        )
        self.assertIn("--crypto-family chacha cannot be honoured", err)
        self.assertIn(SAYS, err)
        self.assertNotIn("--algorithm", err)
        self.assertEqual(code, 1 if self.REFUSED else 0, err)

    def test_a_typed_algorithm_decides_next_to_an_alias(self):
        # typed: the alias leaves the algorithm alone and records nothing
        code, err, _ = self._settle(
            max_security=True, algorithm="chacha20-poly1305", algorithm_explicit=True
        )
        self.assertIn("--algorithm chacha20-poly1305 cannot be honoured", err)
        self.assertNotIn("--max-security", err)
        self.assertEqual(code, 1 if self.REFUSED else 0, err)

    def test_a_typed_data_cipher_decides_next_to_an_alias(self):
        code, err, _ = self._settle(
            max_security=True,
            encryption_data="chacha20-poly1305",
            encryption_data_explicit=True,
            **self._alias("xchacha20-poly1305"),
        )
        self.assertIn("--encryption-data chacha20-poly1305 cannot be honoured", err)
        self.assertEqual(code, 1 if self.REFUSED else 0, err)

    @unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
    def test_the_command_line_cannot_combine_them(self):
        # as on release 1.4.9: the parser that knows the aliases has no
        # --for-identity, and the encrypt sub-command has no aliases
        for argv in (
            ["--max-security", "encrypt", "-i", "x", "--for-identity", "bob"],
            ["encrypt", "-i", "x", "--for-identity", "bob", "--max-security"],
            ["--for-business", "encrypt", "-i", "x", "--for-identity", "bob"],
        ):
            with self.subTest(argv=argv):
                code, _, err = _run_cli(argv)
                self.assertEqual(code, 2, err)
                self.assertIn("unrecognized arguments", err)


if __name__ == "__main__":
    unittest.main()
