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
        # a pair with a private key and no public key is never replaced by a new one
        for keeps in (False, True):
            with self.assertRaises(ValueError) as caught:
                settle(ALGORITHM, (None, b"private"), keeps, True)
            self.assertIn("no public key", str(caught.exception))
        with self.assertRaises(ValueError):
            settle(ALGORITHM, (b"", b"private"), True, True)
        with self.assertRaises(ValueError):
            settle(ALGORITHM, 7, True, True)
        refuse = crypt_core._reject_kem_without_key_pair
        self.assertIsNone(refuse("aes-gcm", None, False))
        self.assertIsNone(refuse(ALGORITHM, None, True))
        self.assertIsNone(refuse(ALGORITHM, (b"public", None), False))
        for name in ("ml-kem-512-hybrid", "ml-kem-1024-chacha20"):
            self.assertIsNotNone(crypt_core._kem_for_generation(name), name)
        self.assertIsNone(crypt_core._kem_for_generation("aes-gcm"))
        # a KEM name this release cannot generate a pair for is refused, not passed on
        with self.assertRaises(ValueError) as caught:
            settle("ml-kem-4096-hybrid", None, True, True)
        self.assertIn("cannot generate", str(caught.exception))
        generated = settle(ALGORITHM, None, True, True)
        self.assertEqual(len(generated), 2)
        self.assertTrue(generated[0] and generated[1])


@unittest.skipUnless(crypt_core.PQC_AVAILABLE, "post-quantum support is not installed")
class TestRefusedBeforeAnythingRuns(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(PLAINTEXT)
        self.enc = os.path.join(self.tmp, "out.enc")

    def test_no_plugin_runs_for_a_refused_request(self):
        from unittest import mock

        manager = mock.MagicMock()
        with self.assertRaises(RefusalError):
            _quiet(
                lambda: encrypt_file(
                    self.src,
                    self.enc,
                    PASSWORD,
                    hash_config={"sha256": 10},
                    quiet=True,
                    algorithm=ALGORITHM,
                    enable_plugins=True,
                    plugin_manager=manager,
                )
            )
        manager.get_plugins_by_type.assert_not_called()
        manager.execute_plugin.assert_not_called()
        self.assertFalse(os.path.exists(self.enc))

    def _cli(self, *options):
        import sys
        from unittest import mock

        from openssl_encrypt.modules import crypt_cli
        from openssl_encrypt.modules.json_output import reset_emitted

        out, err = io.StringIO(), io.StringIO()
        argv = ["crypt.py", "encrypt", "-i", self.src, "-o", self.enc, "--force-password"]
        argv += ["--algorithm", ALGORITHM, "--sha256-rounds", "10", *options]
        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)
        env["CRYPT_PASSWORD"] = PASSWORD.decode()
        reset_emitted()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, env, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    crypt_cli.main()
                    code = 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        return code, out.getvalue(), err.getvalue()

    def test_the_command_line_without_a_place_for_the_private_key(self):
        for options in ((), ("--quiet",)):
            with self.subTest(options=options):
                code, _stdout, err = self._cli(*options)
                self.assertEqual(code, 1, err)
                for flag in ("--pqc-store-key", "--pqc-keyfile", "--keystore"):
                    self.assertIn(flag, err)
                self.assertFalse(os.path.exists(self.enc))

    def test_under_json_it_is_one_error_document(self):
        import json

        code, stdout, err = self._cli("--json")
        self.assertEqual(code, 1, err)
        lines = [line for line in stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, stdout)
        self.assertEqual(json.loads(lines[0])["status"], "error")
        self.assertFalse(os.path.exists(self.enc))

    def test_with_the_key_stored_in_the_file_it_round_trips(self):
        code, _stdout, err = self._cli("--pqc-store-key")
        self.assertEqual(code, 0, err)
        back = os.path.join(self.tmp, "back")
        self.assertTrue(_quiet(lambda: decrypt_file(self.enc, back, PASSWORD, quiet=True)))
        with open(back, "rb") as handle:
            self.assertEqual(handle.read(), PLAINTEXT)


class TestTheKeystoreExemptionOfTheCommandLine(unittest.TestCase):
    """Re-review: a keystore keeps the pair for the ml-kem algorithms only."""

    def _refused(self, **given):
        import types

        from openssl_encrypt.modules import crypt_cli

        values = dict(pqc_store_key=False, keystore=None, json=False)
        values.update(given)
        args = types.SimpleNamespace(**values)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                crypt_cli._refuse_discarded_kem_private_key(args)
            except SystemExit as exc:
                self.assertEqual(exc.code, 1)
                return err.getvalue()
        return None

    def test_which_requests_go_on(self):
        self.assertIsNone(self._refused(algorithm="ml-kem-768-hybrid", keystore="/k.pqc"))
        self.assertIsNone(self._refused(algorithm="ml-kem-1024-chacha20", keystore="/k.pqc"))
        self.assertIsNone(self._refused(algorithm="hqc-128-hybrid", pqc_store_key=True))
        for algorithm in ("hqc-128-hybrid", "hqc-256-hybrid", "kyber768-hybrid"):
            text = self._refused(algorithm=algorithm, keystore="/k.pqc")
            self.assertIsNotNone(text, algorithm)
            self.assertIn("--pqc-store-key", text)
        self.assertIsNotNone(self._refused(algorithm="ml-kem-768-hybrid"))

    @unittest.skipUnless(crypt_core.PQC_AVAILABLE, "post-quantum support is not installed")
    def test_hqc_with_a_keystore_is_refused_on_the_command_line(self):
        import sys
        from unittest import mock

        from openssl_encrypt.modules import crypt_cli
        from openssl_encrypt.modules.json_output import reset_emitted

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        src, out = os.path.join(tmp, "plain"), os.path.join(tmp, "out.enc")
        with open(src, "wb") as handle:
            handle.write(PLAINTEXT)
        argv = ["crypt.py", "encrypt", "-i", src, "-o", out, "--force-password"]
        argv += ["--algorithm", "hqc-128-hybrid", "--sha256-rounds", "10"]
        argv += ["--keystore", os.path.join(tmp, "k.pqc"), "--keystore-password", KEYSTORE_PASSWORD]
        argv += ["--auto-create-keystore"]
        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)
        env["CRYPT_PASSWORD"] = PASSWORD.decode()
        reset_emitted()
        err = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, env, clear=True):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                try:
                    crypt_cli.main()
                    code = 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        self.assertNotEqual(code, 0, err.getvalue())
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
