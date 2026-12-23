#!/usr/bin/env python3
"""
Regression tests for gitlab#325 — the keystore auto-generation helper.

The headline of gitlab#325 (an embedded PQC private key handed to the
decryptor as an explicit key) was closed by gitlab#357. Two residuals stayed
in ``keystore_utils.auto_generate_pqc_key`` and its two CLI call sites:

* the helper wrote the RAW private key into ``hash_config`` when
  ``--pqc-store-key`` was set. The core's metadata builder happens to drop
  it, so no file carried it, but an unencrypted private key had no business
  in the structure that becomes the file header;
* both call sites discarded the helper's return value. The key the helper
  added to the keystore (and whose id the file records) was therefore NOT the
  key the file was encrypted to — the file went to a throw-away key pair
  generated earlier, whose private key was stored nowhere. ``encrypt
  --keystore`` reported success and produced a file nothing could decrypt;
* a keystore that could not be opened made the helper fall back to a
  throw-away key silently, with the same outcome.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from openssl_encrypt.modules.crypt_errors import KeystoreError
from openssl_encrypt.modules.keystore_cli import PQCKeystore
from openssl_encrypt.modules.keystore_utils import auto_generate_pqc_key

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_KEYSTORE_PASSWORD = "Ks!Passw0rd#325xyzQ"
_FILE_PASSWORD = "Str0ng!Passw0rd#325xyz"


class _Args:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _private_key_fields(config):
    """Every place the helper used to put a private key or its marker."""
    found = []
    for scope_name, scope in (("root", config), ("encryption", config.get("encryption", {}))):
        for field in ("pqc_private_key", "pqc_private_key_embedded"):
            if field in scope:
                found.append(f"{scope_name}.{field}")
    return found


class _MlKemCase(unittest.TestCase):
    def setUp(self):
        try:
            from openssl_encrypt.modules.pqc import PQCipher

            PQCipher("ML-KEM-768", quiet=True).generate_keypair()
        except Exception as e:  # pragma: no cover - environment without liboqs
            self.skipTest(f"ML-KEM not available: {e}")
        self.tmp = tempfile.mkdtemp(prefix="ks325-")
        self.keystore = os.path.join(self.tmp, "ks.pqc")

    def tearDown(self):
        shutil.rmtree(getattr(self, "tmp", ""), ignore_errors=True)

    def _args(self, **kw):
        base = dict(
            algorithm="ml-kem-768-hybrid",
            keystore=self.keystore,
            keystore_password=_KEYSTORE_PASSWORD,
            pqc_store_key=False,
            quiet=True,
            verbose=False,
        )
        base.update(kw)
        return _Args(**base)


class TestHelperNeverPutsAPrivateKeyInTheConfig(_MlKemCase):
    def test_keystore_branch_with_store_key(self):
        for format_version in (3, 4, 5, 6):
            with self.subTest(format_version=format_version):
                config = {}
                auto_generate_pqc_key(self._args(pqc_store_key=True), config, format_version)
                self.assertEqual(_private_key_fields(config), [])

    def test_ephemeral_branch_with_store_key(self):
        for format_version in (3, 4, 5, 6):
            with self.subTest(format_version=format_version):
                config = {}
                keypair, private_key = auto_generate_pqc_key(
                    self._args(keystore=None, pqc_store_key=True), config, format_version
                )
                self.assertEqual(_private_key_fields(config), [])
                # the caller still gets the pair, so the core can embed the
                # private key ENCRYPTED via its own pqc_store_private_key path
                self.assertEqual(keypair[1], private_key)
                self.assertTrue(private_key)


class TestHelperReturnsTheKeystoreKey(_MlKemCase):
    def test_returned_pair_is_the_key_recorded_in_the_config(self):
        config = {}
        keypair, private_key = auto_generate_pqc_key(self._args(), config)
        key_id = config["pqc_keystore_key_id"]

        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        stored_public, stored_private = ks.get_key(key_id)
        self.assertEqual(bytes(keypair[0]), bytes(stored_public))
        self.assertEqual(bytes(keypair[1]), bytes(stored_private))
        self.assertEqual(bytes(private_key), bytes(stored_private))

    def test_second_call_reuses_the_stored_key(self):
        first_config, second_config = {}, {}
        first, _ = auto_generate_pqc_key(self._args(), first_config)
        second, _ = auto_generate_pqc_key(self._args(), second_config)
        self.assertEqual(first_config["pqc_keystore_key_id"], second_config["pqc_keystore_key_id"])
        self.assertEqual(bytes(first[1]), bytes(second[1]))


class TestHelperFailsClosedOnAnUnusableKeystore(_MlKemCase):
    def test_wrong_keystore_password_raises_and_records_nothing(self):
        auto_generate_pqc_key(self._args(), {})  # creates the keystore
        config = {}
        with self.assertRaises(KeystoreError):
            auto_generate_pqc_key(self._args(keystore_password="not the password 325"), config)
        self.assertNotIn("pqc_keystore_key_id", config)
        self.assertNotIn("pqc_public_key", config)

    def test_corrupt_keystore_raises(self):
        with open(self.keystore, "wb") as f:
            f.write(b"this is not a keystore")
        with self.assertRaises(KeystoreError):
            auto_generate_pqc_key(self._args(), {})

    def test_error_text_does_not_carry_the_keystore_password(self):
        auto_generate_pqc_key(self._args(), {})
        wrong = "not the password 325"
        with self.assertRaises(KeystoreError) as ctx:
            auto_generate_pqc_key(self._args(keystore_password=wrong), {})
        self.assertNotIn(wrong, str(ctx.exception))
        self.assertNotIn(_KEYSTORE_PASSWORD, str(ctx.exception))


class TestDualEncryptionIsNeverSilentlyDropped(_MlKemCase):
    def test_dual_without_a_file_password_raises(self):
        config = {}
        with self.assertRaises(KeystoreError):
            auto_generate_pqc_key(self._args(dual_encrypt_key=True), config)
        self.assertFalse(os.path.exists(self.keystore))
        self.assertNotIn("pqc_keystore_key_id", config)

    def test_dual_key_needs_the_file_password_to_come_back_out(self):
        for file_password in ("file password 325", b"file password 325", bytearray(b"fp 325")):
            with self.subTest(file_password=type(file_password).__name__):
                config = {}
                keypair, _ = auto_generate_pqc_key(
                    self._args(dual_encrypt_key=True), config, file_password=file_password
                )
                key_id = config["pqc_keystore_key_id"]
                ks = PQCKeystore(self.keystore)
                ks.load_keystore(_KEYSTORE_PASSWORD)
                entry = [k for k in ks.list_keys() if k["key_id"] == key_id][0]
                self.assertTrue(entry.get("dual_encryption"))
                with self.assertRaises(Exception):
                    ks.get_key(key_id)
                with self.assertRaises(Exception):
                    ks.get_key(key_id, None, "another file password")
                os.remove(self.keystore)

    def test_dual_key_is_reused_only_with_its_file_password(self):
        first, second, third = {}, {}, {}
        args = self._args(dual_encrypt_key=True)
        auto_generate_pqc_key(args, first, file_password="file password 325")
        auto_generate_pqc_key(args, second, file_password="file password 325")
        self.assertEqual(first["pqc_keystore_key_id"], second["pqc_keystore_key_id"])
        # another file password cannot unwrap the stored dual key; it gets a
        # key of its own instead of blocking the run (or reusing the entry)
        auto_generate_pqc_key(args, third, file_password="another password 325")
        self.assertNotEqual(first["pqc_keystore_key_id"], third["pqc_keystore_key_id"])
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        with self.assertRaises(Exception):
            ks.get_key(third["pqc_keystore_key_id"], None, "file password 325")

    def test_entry_with_its_own_key_password_is_skipped(self):
        from openssl_encrypt.modules.pqc import PQCipher

        auto_generate_pqc_key(self._args(), {})  # creates the keystore + one key
        public_key, private_key = PQCipher("ML-KEM-768", quiet=True).generate_keypair()
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        own = ks.add_key(
            "ml-kem-768",
            public_key,
            private_key,
            use_master_password=False,
            key_password="per key password 325",
        )
        ks.save_keystore()
        config = {}
        auto_generate_pqc_key(self._args(), config)
        self.assertNotEqual(config["pqc_keystore_key_id"], own)

    def test_non_dual_request_does_not_pick_a_dual_key(self):
        dual, plain = {}, {}
        auto_generate_pqc_key(
            self._args(dual_encrypt_key=True), dual, file_password="file password 325"
        )
        auto_generate_pqc_key(self._args(), plain)
        self.assertNotEqual(dual["pqc_keystore_key_id"], plain["pqc_keystore_key_id"])
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        by_id = {k["key_id"]: k["dual_encryption"] for k in ks.list_keys()}
        self.assertEqual(
            by_id, {dual["pqc_keystore_key_id"]: True, plain["pqc_keystore_key_id"]: False}
        )

    def test_non_utf8_file_password_is_refused_not_downgraded(self):
        with self.assertRaises(KeystoreError):
            auto_generate_pqc_key(
                self._args(dual_encrypt_key=True), {}, file_password=b"fp 325 \xff"
            )

    def test_args_password_is_still_honoured(self):
        config = {}
        auto_generate_pqc_key(
            self._args(dual_encrypt_key=True, password="file password 325"), config
        )
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        self.assertTrue(ks.list_keys()[0].get("dual_encryption"))


class TestOptionConflictsAreRefused(unittest.TestCase):
    def _check(self, **kw):
        from openssl_encrypt.modules.keystore_utils import check_keystore_encrypt_options

        base = dict(algorithm="ml-kem-768-hybrid", keystore=os.path.abspath(__file__))
        base.update(kw)
        return check_keystore_encrypt_options(_Args(**base))

    def test_plain_keystore_run_is_accepted(self):
        self._check()
        self._check(key_id="some-id")
        self._check(auto_generate_key=True, dual_encrypt_key=True)

    def test_store_key_keyfile_and_key_id_with_autogen_are_refused(self):
        for kw in (
            {"pqc_store_key": True},
            {"pqc_keyfile": "key.json"},
            {"key_id": "some-id", "auto_generate_key": True},
        ):
            with self.subTest(**kw):
                with self.assertRaises(KeystoreError) as ctx:
                    self._check(**kw)
                self.assertTrue(ctx.exception.details)

    def test_other_algorithms_are_left_alone(self):
        self._check(algorithm="aes-gcm", pqc_store_key=True, pqc_keyfile="key.json")

    def test_key_id_needs_an_existing_keystore(self):
        with self.assertRaises(KeystoreError) as ctx:
            self._check(key_id="some-id", keystore="/nonexistent/ks325.pqc")
        self.assertIn("does not exist", ctx.exception.details)

    def test_other_pqc_algorithms_are_refused_with_a_keystore(self):
        for algorithm in (
            "hqc-256-hybrid",
            "mayo-1-hybrid",
            "cross-128-hybrid",
            "ml-kem-768-chacha20",
        ):
            with self.subTest(algorithm=algorithm):
                with self.assertRaises(KeystoreError) as ctx:
                    self._check(algorithm=algorithm, key_id="some-id")
                self.assertIn("ml-kem", ctx.exception.details)


class TestExplicitKeyIdLoadsThatEntry(_MlKemCase):
    def _load(self, key_id, file_password=None, **kw):
        from openssl_encrypt.modules.keystore_utils import load_keystore_keypair_for_encryption

        return load_keystore_keypair_for_encryption(self._args(**kw), key_id, file_password)

    def test_returns_the_entry_key(self):
        config = {}
        keypair, _ = auto_generate_pqc_key(self._args(), config)
        public_key, private_key = self._load(config["pqc_keystore_key_id"])
        self.assertEqual(bytes(public_key), bytes(keypair[0]))
        self.assertEqual(bytes(private_key), bytes(keypair[1]))

    def test_unknown_id_wrong_password_and_non_string_id_are_refused(self):
        config = {}
        auto_generate_pqc_key(self._args(), config)
        for key_id, kw in (
            ("00000000-0000-4000-8000-000000000000", {}),
            (None, {}),
            (["x"], {}),
            (config["pqc_keystore_key_id"], {"keystore_password": "not the password 325"}),
            (config["pqc_keystore_key_id"], {"keystore": self.keystore + ".missing"}),
        ):
            with self.subTest(key_id=str(key_id)[:8], **{k: "x" for k in kw}):
                with self.assertRaises(KeystoreError) as ctx:
                    self._load(key_id, **kw)
                self.assertNotIn("not the password 325", str(ctx.exception.details))

    def test_other_algorithm_entry_is_refused(self):
        config = {}
        auto_generate_pqc_key(self._args(), config)
        with self.assertRaises(KeystoreError):
            self._load(config["pqc_keystore_key_id"], algorithm="ml-kem-1024-hybrid")

    def test_dual_status_must_match_the_request(self):
        plain, dual = {}, {}
        auto_generate_pqc_key(self._args(), plain)
        auto_generate_pqc_key(self._args(dual_encrypt_key=True), dual, file_password="fp 325")
        with self.assertRaises(KeystoreError):
            self._load(plain["pqc_keystore_key_id"], "fp 325", dual_encrypt_key=True)
        with self.assertRaises(KeystoreError):
            self._load(dual["pqc_keystore_key_id"], "fp 325")
        with self.assertRaises(KeystoreError):
            self._load(dual["pqc_keystore_key_id"], None, dual_encrypt_key=True)
        with self.assertRaises(KeystoreError):
            self._load(dual["pqc_keystore_key_id"], "another fp 325", dual_encrypt_key=True)
        self.assertTrue(self._load(dual["pqc_keystore_key_id"], "fp 325", dual_encrypt_key=True)[1])


class TestKeyIdIsReadFromTheRecordedField(unittest.TestCase):
    """Current formats record derivation_config.keystore_id. Both readers took it
    for v6 only; for later formats the file-level reader returned the first
    UUID-shaped string anywhere in the header."""

    DECOY = "11111111-1111-4111-8111-111111111111"
    REAL = "22222222-2222-4222-8222-222222222222"

    def _metadata(self, format_version, keystore_id=REAL):
        # the decoy comes FIRST in the serialised header
        return {
            "format_version": format_version,
            "note": self.DECOY,
            "derivation_config": {"keystore_id": keystore_id, "kdf_config": {}},
        }

    def _header_file(self, tmp, metadata):
        import base64
        import json

        path = os.path.join(tmp, f"v{metadata['format_version']}.enc")
        with open(path, "wb") as f:
            f.write(base64.b64encode(json.dumps(metadata).encode()) + b":payload")
        return path

    def test_file_reader_returns_the_recorded_id_not_the_first_uuid(self):
        from openssl_encrypt.modules.keystore_utils import extract_key_id_from_metadata

        tmp = tempfile.mkdtemp(prefix="ks325id-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for format_version in (6, 9, 14):
            with self.subTest(format_version=format_version):
                path = self._header_file(tmp, self._metadata(format_version))
                self.assertEqual(extract_key_id_from_metadata(path), self.REAL)

    def test_file_reader_drops_a_non_string_id(self):
        from openssl_encrypt.modules.keystore_utils import extract_key_id_from_metadata

        tmp = tempfile.mkdtemp(prefix="ks325id-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for bad in ({"a": 1}, ["x"], 7):
            with self.subTest(bad=type(bad).__name__):
                path = self._header_file(tmp, self._metadata(14, keystore_id=bad))
                self.assertIsNone(extract_key_id_from_metadata(path))

    def test_metadata_reader_uses_the_recorded_id(self):
        from unittest import mock

        from openssl_encrypt.modules.keystore_utils import get_pqc_key_for_decryption

        for format_version in (6, 9, 14):
            with self.subTest(format_version=format_version):
                args = _Args(
                    quiet=True, verbose=False, keystore="ks.pqc", keystore_password="x" * 12
                )
                with mock.patch(
                    "openssl_encrypt.modules.keystore_cli.get_key_from_keystore",
                    return_value=(b"public", b"private"),
                ) as lookup:
                    _, private_key, key_id = get_pqc_key_for_decryption(
                        args, None, self._metadata(format_version)
                    )
                self.assertEqual(key_id, self.REAL)
                self.assertEqual(lookup.call_args[0][1], self.REAL)
                self.assertEqual(private_key, b"private")


class TestLegacyKyberNamesAreTheSameKeyType(_MlKemCase):
    """1.4.x: the CLI hands the helpers ``kyberNNN-hybrid`` (ml_kem_patch), and
    keystore entries may carry either spelling."""

    NAMES = ("ml-kem-768-hybrid", "kyber768-hybrid")

    def _load(self, key_id, **kw):
        from openssl_encrypt.modules.keystore_utils import load_keystore_keypair_for_encryption

        return load_keystore_keypair_for_encryption(self._args(**kw), key_id, None)

    def test_option_check_and_auto_generation_accept_both_spellings(self):
        from openssl_encrypt.modules.keystore_utils import check_keystore_encrypt_options

        ids = set()
        for name in self.NAMES:
            with self.subTest(algorithm=name):
                check_keystore_encrypt_options(self._args(algorithm=name))
                with self.assertRaises(KeystoreError):
                    check_keystore_encrypt_options(self._args(algorithm=name, pqc_store_key=True))
                config = {}
                keypair, _ = auto_generate_pqc_key(self._args(algorithm=name), config)
                self.assertTrue(keypair and keypair[1])
                ids.add(config["pqc_keystore_key_id"])
        # one key type: the second spelling reuses the first spelling's entry
        self.assertEqual(len(ids), 1)

    def test_key_id_matches_across_spellings_but_not_across_parameter_sets(self):
        from openssl_encrypt.modules.pqc import PQCipher

        auto_generate_pqc_key(self._args(), {})  # creates the keystore
        public_key, private_key = PQCipher("ML-KEM-768", quiet=True).generate_keypair()
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        by_label = {
            label: ks.add_key(label, public_key, private_key)
            for label in ("ML-KEM-768", "kyber768")
        }
        ks.save_keystore()
        for label, key_id in by_label.items():
            for name in self.NAMES:
                with self.subTest(entry=label, request=name):
                    self.assertEqual(bytes(self._load(key_id, algorithm=name)[1]), private_key)
            for other in ("kyber512-hybrid", "ml-kem-1024-hybrid"):
                with self.subTest(entry=label, request=other):
                    with self.assertRaises(KeystoreError):
                        self._load(key_id, algorithm=other)

    def test_handler_selects_the_keystore_key_for_the_legacy_spelling(self):
        # what the monolithic handler sees after ml_kem_patch rewrote the name
        from openssl_encrypt.modules.crypt_cli import _keystore_keypair_for_encrypt
        from openssl_encrypt.modules.keystore_wrapper import (
            decrypt_file_with_keystore,
            encrypt_file_with_keystore,
        )

        src, enc, out = (os.path.join(self.tmp, n) for n in ("p", "e", "o"))
        with open(src, "wb") as f:
            f.write(b"kyber spelling 325\n")
        config = {"sha256": 10, "pbkdf2_iterations": 1000}
        throw_away = (b"throw-away public", b"throw-away private")
        keypair, key_id = _keystore_keypair_for_encrypt(
            self._args(algorithm="kyber768-hybrid"), config, b"file password 325", throw_away
        )
        self.assertNotEqual(keypair, throw_away)
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        self.assertEqual(bytes(ks.get_key(key_id)[1]), bytes(keypair[1]))
        # the pair is an ML-KEM-768 key: a file written under the standard
        # name (the core refuses to WRITE the legacy one) round-trips with it
        self.assertTrue(
            encrypt_file_with_keystore(
                src,
                enc,
                b"file password 325",
                hash_config=config,
                quiet=True,
                algorithm="ml-kem-768-hybrid",
                pqc_keypair=keypair,
                keystore_file=self.keystore,
                keystore_password=_KEYSTORE_PASSWORD,
                key_id=key_id,
            )
        )
        self.assertTrue(
            decrypt_file_with_keystore(
                enc,
                out,
                b"file password 325",
                quiet=True,
                keystore_file=self.keystore,
                keystore_password=_KEYSTORE_PASSWORD,
            )
        )
        with open(out, "rb") as f:
            self.assertEqual(f.read(), b"kyber spelling 325\n")


class TestDualFlagMismatchIsRefusedOnEveryFormat(_MlKemCase):
    """A file that claims dual encryption while its keystore entry is not
    dual-encrypted must not decrypt (gitlab#131 F18). The helper read the flag
    for format versions 4-6 only, so current files slipped past the gate."""

    def test_current_format_file_with_a_non_dual_entry_is_refused(self):
        from openssl_encrypt.modules.keystore_wrapper import (
            decrypt_file_with_keystore,
            encrypt_file_with_keystore,
        )

        config = {}
        keypair, _ = auto_generate_pqc_key(self._args(), config)  # NON-dual entry
        key_id = config["pqc_keystore_key_id"]
        src = os.path.join(self.tmp, "p")
        enc = os.path.join(self.tmp, "e")
        out = os.path.join(self.tmp, "o")
        with open(src, "wb") as f:
            f.write(b"mismatch 325\n")
        password = b"file password 325"
        # positive control: the same file WITHOUT the claim decrypts, so the
        # refusals below are the mismatch gate and not an unrelated failure
        control = os.path.join(self.tmp, "control.enc")
        self.assertTrue(
            encrypt_file_with_keystore(
                src,
                control,
                password,
                hash_config={"sha256": 10, "pbkdf2_iterations": 1000},
                quiet=True,
                algorithm="ml-kem-768-hybrid",
                pqc_keypair=keypair,
                keystore_file=self.keystore,
                keystore_password=_KEYSTORE_PASSWORD,
                key_id=key_id,
                dual_encryption=False,
            )
        )
        self.assertTrue(
            decrypt_file_with_keystore(
                control,
                out,
                password,
                quiet=True,
                keystore_file=self.keystore,
                keystore_password=_KEYSTORE_PASSWORD,
            )
        )
        os.remove(out)
        self.assertTrue(
            encrypt_file_with_keystore(
                src,
                enc,
                password,
                hash_config={"sha256": 10, "pbkdf2_iterations": 1000},
                quiet=True,
                algorithm="ml-kem-768-hybrid",
                pqc_keypair=keypair,
                keystore_file=self.keystore,
                keystore_password=_KEYSTORE_PASSWORD,
                key_id=key_id,
                dual_encryption=True,  # the claim the entry does not back
            )
        )
        for candidate in (password, b"some other password 325"):
            with self.subTest(candidate=candidate):
                try:
                    ok = decrypt_file_with_keystore(
                        enc,
                        out,
                        candidate,
                        quiet=True,
                        keystore_file=self.keystore,
                        keystore_password=_KEYSTORE_PASSWORD,
                    )
                except Exception:
                    ok = False
                self.assertFalse(ok)
                self.assertFalse(os.path.exists(out) and os.path.getsize(out) > 0)


class TestHandlerKeySelectionRoundTrip(_MlKemCase):
    """The encrypt handler's key selection (crypt_cli._keystore_keypair_for_encrypt)
    driven directly, then through the keystore encrypt/decrypt wrappers — the
    same calls the handler makes, independent of command-line routing."""

    HASH_CONFIG = {"sha256": 10, "pbkdf2_iterations": 1000}

    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.tmp, "plain.txt")
        self.enc = os.path.join(self.tmp, "file.enc")
        self.out = os.path.join(self.tmp, "out.txt")
        self.plaintext = b"keystore handler 325\n"
        with open(self.src, "wb") as f:
            f.write(self.plaintext)
        self.password = b"file password 325"

    def _select(self, **kw):
        from openssl_encrypt.modules.crypt_cli import _keystore_keypair_for_encrypt

        args = self._args(**kw)
        config = dict(self.HASH_CONFIG)
        throw_away = (b"throw-away public", b"throw-away private")
        keypair, key_id = _keystore_keypair_for_encrypt(args, config, self.password, throw_away)
        return args, config, keypair, key_id, throw_away

    def _encrypt(self, args, config, keypair, key_id):
        from openssl_encrypt.modules.keystore_wrapper import encrypt_file_with_keystore

        return encrypt_file_with_keystore(
            self.src,
            self.enc,
            self.password,
            hash_config=config,
            quiet=True,
            algorithm=args.algorithm,
            pqc_keypair=keypair,
            keystore_file=self.keystore,
            keystore_password=_KEYSTORE_PASSWORD,
            key_id=key_id,
            dual_encryption=getattr(args, "dual_encrypt_key", False),
        )

    def _decrypt(self, password=None, keystore_password=_KEYSTORE_PASSWORD):
        from openssl_encrypt.modules.keystore_wrapper import decrypt_file_with_keystore

        try:
            return bool(
                decrypt_file_with_keystore(
                    self.enc,
                    self.out,
                    password if password is not None else self.password,
                    quiet=True,
                    keystore_file=self.keystore,
                    keystore_password=keystore_password,
                )
            )
        except Exception:
            return False

    def _plaintext_written(self):
        return os.path.exists(self.out) and os.path.getsize(self.out) > 0

    def test_selected_pair_is_the_keystore_key_not_the_throw_away_pair(self):
        args, config, keypair, key_id, throw_away = self._select()
        self.assertNotEqual(keypair, throw_away)
        self.assertEqual(key_id, config["pqc_keystore_key_id"])
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        self.assertEqual(bytes(ks.get_key(key_id)[1]), bytes(keypair[1]))

    def test_round_trip(self):
        args, config, keypair, key_id, _ = self._select()
        self.assertTrue(self._encrypt(args, config, keypair, key_id))
        self.assertTrue(self._decrypt())
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)

    def test_wrong_keystore_password_yields_no_plaintext(self):
        args, config, keypair, key_id, _ = self._select()
        self.assertTrue(self._encrypt(args, config, keypair, key_id))
        self.assertFalse(self._decrypt(keystore_password="not the password 325"))
        self.assertFalse(self._plaintext_written())

    def test_explicit_key_id_round_trip(self):
        _, first_config, _, key_id, _ = self._select()
        args, config, keypair, selected, throw_away = self._select(key_id=key_id)
        self.assertEqual(selected, key_id)
        self.assertNotEqual(keypair, throw_away)
        self.assertTrue(self._encrypt(args, config, keypair, selected))
        self.assertTrue(self._decrypt())
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)

    def test_dual_round_trip_and_wrong_file_password(self):
        args, config, keypair, key_id, _ = self._select(dual_encrypt_key=True)
        self.assertTrue(self._encrypt(args, config, keypair, key_id))
        self.assertFalse(self._decrypt(password=b"another file password 325"))
        self.assertFalse(self._plaintext_written())
        self.assertTrue(self._decrypt())
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)

    def test_unusable_keystore_and_unknown_key_id_exit_1_with_a_reason(self):
        import contextlib
        import io

        self._select()  # creates the keystore
        for kw, reason in (
            ({"keystore_password": "not the password 325"}, "could not be opened or updated"),
            ({"key_id": "00000000-0000-4000-8000-000000000000"}, "is not in the keystore"),
        ):
            with self.subTest(case=next(iter(kw))):
                stderr = io.StringIO()
                with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stderr(stderr):
                    self._select(**kw)
                self.assertEqual(ctx.exception.code, 1)
                self.assertIn(reason, stderr.getvalue())  # printed despite quiet=True
                self.assertNotIn("not the password 325", stderr.getvalue())

    def test_non_ml_kem_algorithm_keeps_the_given_pair(self):
        args, config, keypair, key_id, throw_away = self._select(algorithm="aes-gcm")
        self.assertEqual(keypair, throw_away)
        self.assertIsNone(key_id)
        self.assertFalse(os.path.exists(self.keystore))


class TestCliKeystoreEncryptIsDecryptable(_MlKemCase):
    """End to end through the monolithic parser, the only one that exposes
    ``--keystore``. On this line it is reached when an option only that parser
    knows directly precedes the command (the routing scan then takes the
    command for that option's value); ``_monolithic`` arranges each command
    line accordingly. ``--algorithm=NAME`` is spelled with ``=`` throughout:
    on 1.4.x the space-separated form is rewritten to the legacy kyber name by
    ``ml_kem_patch`` and then refused by the core's deprecation gate (a defect
    of that line, independent of the keystore)."""

    @staticmethod
    def _monolithic(argv):
        """Return ``argv`` arranged so that this line's ``main()`` hands it to
        the monolithic parser.

        1.4.x routes with ``_find_command``: an option that scan does not know
        is assumed to take a value, so the command reaches the monolithic
        parser only when such an option directly precedes it and swallows it.
        Whether that happens depends on how the unknown options pair up, so a
        harmless monolithic-only switch is inserted before the command when
        the scan would otherwise find it. 1.5.x takes the first non-option
        token (the ``-i`` value) and needs no help.
        """
        import inspect

        from openssl_encrypt.modules import crypt_cli

        argv = list(argv)
        if "_first_command_token(sys.argv)" not in inspect.getsource(crypt_cli.main):
            return argv
        if crypt_cli._find_command(["crypt", *argv])[0] is not None:
            argv.insert(len(argv) - 1, "--no-estimate")
        assert crypt_cli._find_command(["crypt", *argv]) == (None, None), argv
        return argv

    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.tmp, "plain.txt")
        self.enc = os.path.join(self.tmp, "file.enc")
        self.out = os.path.join(self.tmp, "out.txt")
        self.plaintext = b"keystore autogen 325\n"
        with open(self.src, "wb") as f:
            f.write(self.plaintext)

    def _run(self, *argv, password=_FILE_PASSWORD, stdin_data=None):
        env = dict(os.environ)
        env["CRYPT_PASSWORD"] = password
        env["PYTHONPATH"] = _REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, "-m", "openssl_encrypt.crypt", *self._monolithic(argv)],
            cwd=_REPO_ROOT,
            env=env,
            **({"input": stdin_data} if stdin_data is not None else {"stdin": subprocess.DEVNULL}),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=180,
        )

    def _encrypt(self, *extra):
        return self._run(
            "-i",
            self.src,
            "-o",
            self.enc,
            "--algorithm=ml-kem-768-hybrid",
            "--keystore",
            self.keystore,
            "--keystore-password",
            _KEYSTORE_PASSWORD,
            *extra,
            "--quick",
            "encrypt",
        )

    def _decrypt(self, *extra, password=_FILE_PASSWORD):
        return self._run(
            "-i",
            self.enc,
            "-o",
            self.out,
            "--keystore",
            self.keystore,
            "--keystore-password",
            _KEYSTORE_PASSWORD,
            *extra,
            "decrypt",
            password=password,
        )

    def test_round_trip_through_the_keystore(self):
        enc = self._encrypt("--auto-create-keystore")
        self.assertEqual(enc.returncode, 0, enc.stderr.decode(errors="replace")[-2000:])
        dec = self._decrypt()
        self.assertEqual(dec.returncode, 0, dec.stderr.decode(errors="replace")[-2000:])
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)

    def test_second_file_reuses_the_keystore_key_and_decrypts(self):
        self.assertEqual(self._encrypt("--auto-create-keystore").returncode, 0)
        os.remove(self.enc)
        enc = self._encrypt()
        self.assertEqual(enc.returncode, 0, enc.stderr.decode(errors="replace")[-2000:])
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        self.assertEqual(len(ks.list_keys()), 1)
        dec = self._decrypt()
        self.assertEqual(dec.returncode, 0, dec.stderr.decode(errors="replace")[-2000:])
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)

    def test_wrong_keystore_password_yields_no_plaintext(self):
        # Without --dual-encrypt-key the keystore password is what protects
        # the private key (the file password is not a factor for an external
        # ML-KEM key), so this is the credential that must gate the decrypt.
        self.assertEqual(self._encrypt("--auto-create-keystore").returncode, 0)
        dec = self._run(
            "-i",
            self.enc,
            "-o",
            self.out,
            "--keystore",
            self.keystore,
            "--keystore-password",
            "not the password 325",
            "decrypt",
        )
        self.assertNotEqual(dec.returncode, 0)
        self.assertFalse(os.path.exists(self.out) and os.path.getsize(self.out) > 0)

    def test_dual_encryption_round_trip_and_wrong_file_password(self):
        enc = self._encrypt("--auto-create-keystore", "--dual-encrypt-key")
        self.assertEqual(enc.returncode, 0, enc.stderr.decode(errors="replace")[-2000:])
        self.assertNotIn(b"Disabling dual encryption", enc.stderr)
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        self.assertTrue(ks.list_keys()[0].get("dual_encryption"))

        wrong = self._decrypt(password="An0ther!Passw0rd#325abc")
        self.assertNotEqual(wrong.returncode, 0)
        self.assertFalse(os.path.exists(self.out) and os.path.getsize(self.out) > 0)

        dec = self._decrypt()
        self.assertEqual(dec.returncode, 0, dec.stderr.decode(errors="replace")[-2000:])
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)

    def test_non_dual_file_says_what_protects_it(self):
        # Pins the property the note describes: for an external ML-KEM key the
        # file password is not a factor unless --dual-encrypt-key is used.
        enc = self._encrypt("--auto-create-keystore", "--quiet")
        self.assertEqual(enc.returncode, 0)
        self.assertIn(b"file password is not needed", enc.stderr)
        dec = self._decrypt(password="An0ther!Passw0rd#325abc")
        self.assertEqual(dec.returncode, 0)

    def test_dual_file_carries_no_such_note(self):
        enc = self._encrypt("--auto-create-keystore", "--dual-encrypt-key")
        self.assertEqual(enc.returncode, 0)
        self.assertNotIn(b"file password is not needed", enc.stderr)

    def test_store_key_and_keyfile_are_refused_before_any_keystore_work(self):
        keyfile = os.path.join(self.tmp, "k.json")
        with open(keyfile, "w") as f:  # exists, so the run gets past the lookup
            f.write("{}")
        new_keyfile = os.path.join(self.tmp, "new.json")
        for extra, untouched in (
            (("--pqc-store-key",), None),
            (("--pqc-keyfile", keyfile), None),
            # must not generate and write a key file before refusing
            (("--pqc-gen-key", "--pqc-keyfile", new_keyfile), new_keyfile),
        ):
            with self.subTest(option=" ".join(extra[:1])):
                enc = self._encrypt("--auto-create-keystore", "--quiet", *extra)
                self.assertNotEqual(enc.returncode, 0)
                # the reason is printed despite --quiet
                self.assertIn(b"cannot be combined with --keystore", enc.stderr)
                self.assertFalse(os.path.exists(self.enc))
                self.assertFalse(os.path.exists(self.keystore))
                if untouched:
                    self.assertFalse(os.path.exists(untouched))

    def test_missing_keystore_aborts_with_a_failing_status(self):
        enc = self._encrypt("--quiet")  # no --auto-create-keystore, no prompt
        self.assertNotEqual(enc.returncode, 0)
        self.assertIn(b"keystore file does not exist", enc.stderr)
        self.assertFalse(os.path.exists(self.enc))
        self.assertFalse(os.path.exists(self.keystore))

    def test_stdout_encrypt_with_a_keystore_is_refused(self):
        enc = self._run(
            "-i",
            "/dev/stdin",
            "--algorithm=ml-kem-768-hybrid",
            "--keystore",
            self.keystore,
            "--keystore-password",
            _KEYSTORE_PASSWORD,
            "--auto-create-keystore",
            "--quick",
            "encrypt",
            stdin_data=self.plaintext,
        )
        self.assertNotEqual(enc.returncode, 0)
        self.assertIn(b"--keystore is not supported when encrypting to standard output", enc.stderr)
        self.assertEqual(enc.stdout, b"")
        self.assertFalse(os.path.exists(self.keystore))

    def _only_key_id(self):
        ks = PQCKeystore(self.keystore)
        ks.load_keystore(_KEYSTORE_PASSWORD)
        return [k["key_id"] for k in ks.list_keys()]

    def test_explicit_key_id_round_trip(self):
        self.assertEqual(self._encrypt("--auto-create-keystore").returncode, 0)
        os.remove(self.enc)
        (key_id,) = self._only_key_id()
        enc = self._encrypt("--key-id", key_id)
        self.assertEqual(enc.returncode, 0, enc.stderr.decode(errors="replace")[-2000:])
        self.assertEqual(self._only_key_id(), [key_id])  # nothing was added
        dec = self._decrypt()
        self.assertEqual(dec.returncode, 0, dec.stderr.decode(errors="replace")[-2000:])
        with open(self.out, "rb") as f:
            self.assertEqual(f.read(), self.plaintext)

    def test_unknown_key_id_fails_and_writes_no_file(self):
        self.assertEqual(self._encrypt("--auto-create-keystore").returncode, 0)
        os.remove(self.enc)
        enc = self._encrypt("--key-id", "00000000-0000-4000-8000-000000000000", "--quiet")
        self.assertNotEqual(enc.returncode, 0)
        self.assertIn(b"the requested --key-id is not in the keystore", enc.stderr)
        self.assertFalse(os.path.exists(self.enc))

    def test_key_id_with_auto_generate_is_refused(self):
        self.assertEqual(self._encrypt("--auto-create-keystore").returncode, 0)
        os.remove(self.enc)
        (key_id,) = self._only_key_id()
        enc = self._encrypt("--key-id", key_id, "--auto-generate-key")
        self.assertNotEqual(enc.returncode, 0)
        self.assertIn(b"--auto-generate-key", enc.stderr)
        self.assertFalse(os.path.exists(self.enc))
        self.assertEqual(self._only_key_id(), [key_id])

    def test_unusable_keystore_fails_the_encrypt_and_writes_no_file(self):
        self.assertEqual(self._encrypt("--auto-create-keystore").returncode, 0)
        os.remove(self.enc)
        enc = self._run(
            "-i",
            self.src,
            "-o",
            self.enc,
            "--algorithm=ml-kem-768-hybrid",
            "--keystore",
            self.keystore,
            "--keystore-password",
            "not the password 325",
            "--quick",
            "encrypt",
        )
        self.assertNotEqual(enc.returncode, 0)
        self.assertIn(b"keystore could not be opened or updated", enc.stderr)
        # not even the empty reservation is left behind (it would block a retry)
        self.assertFalse(os.path.exists(self.enc))
        self.assertNotIn(b"not the password 325", enc.stderr + enc.stdout)


if __name__ == "__main__":
    unittest.main()
