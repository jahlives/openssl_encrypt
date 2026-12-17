#!/usr/bin/env python3
"""Regression tests for gitlab#363.

Five findings, one theme — PQC-side knowledge duplicated and drifting:

1. ``keystore_utils.get_pqc_key_for_decryption`` unwrapped a ``--pqc-keyfile``
   with a hard-coded PBKDF2-HMAC-SHA256 100k derivation and ignored the
   keyfile's ``key_kdf`` descriptor, while the canonical writer/reader in
   ``crypt_cli`` (gitlab#131 / F16) uses Argon2id. An Argon2id-wrapped keyfile
   silently failed to load there (exception swallowed, no key); a legacy one
   was unwrapped with the weak KDF. Both callers now delegate to
   ``pqc_keyfile.derive_pqc_keyfile_key``; legacy keyfiles (no descriptor)
   must still unwrap exactly as before.
2. The PQC data-cipher set lived in three hand-maintained copies
   (``pqc_adapter.SUPPORTED_DATA_CIPHERS``, ``crypt_core._PQC_DATA_CIPHERS``,
   the refusal text in ``pqc.py``). ``pqc.PQC_DATA_CIPHERS`` is now the one
   definition and the others derive from it.
3. The 1.4.x native path (``PQCipher.encrypt``/``decrypt``) still substituted
   AES-GCM for an unknown label; it now fails closed like 1.5.x (gitlab#295),
   keeping the W-24 AES-GCM label aliases of gitlab#380 on that line.
4. The untrusted ``key_id`` echoed by ``keystore_utils`` must go through
   ``sanitize_for_display`` (pinned here; landed with gitlab#357).
5. The ``--encryption-data`` choices of the main parser and the subparser
   derive from the same set (on 1.4.x: ``pqc.PQC_CLI_DATA_CIPHERS`` for the
   main parser, ``pqc.PQC_SUBPARSER_DATA_CIPHERS`` — the same minus the
   deprecated aes-ocb3, which the subparser never offered — for the subparser).
6. ``keystore list-keys`` / ``keystore info`` printed values read from the
   keystore file unescaped (the round-5 addition on the issue).
"""

import argparse
import ast
import base64
import contextlib
import hashlib
import inspect
import io
import json
import os
import re
import secrets
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from openssl_encrypt.modules import keystore_utils, pqc_keyfile

PASSWORD = b"correct horse battery staple"
PRIVATE_KEY = b"\x42" * 2400  # ML-KEM-768 private key size
PUBLIC_KEY = b"\x24" * 1184
UNKNOWN_LABEL = "rot13-gcm"
W24_LABEL = "fernet"  # a label 1.4.x records over AES-GCM bytes (W-24)


def _this_line():
    from openssl_encrypt.modules import streaming

    return "1.5.x" if hasattr(streaming, "CASCADE_NONCE_SCHEME_PER_CHUNK") else "1.4.x"


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _write_keyfile(path, kdf, password=PASSWORD):
    """Write a wrapped .pqc keyfile; ``kdf=None`` writes a legacy (pre-F16) one."""
    salt = secrets.token_bytes(16)
    if kdf is None:
        # the exact pre-gitlab#131 computation, independent of the module under test
        key = hashlib.sha256(hashlib.pbkdf2_hmac("sha256", password, salt, 100000)).digest()
    else:
        # computed independently of the module under test, from the descriptor
        from argon2.low_level import Type, hash_secret_raw

        key = hash_secret_raw(
            secret=password,
            salt=salt,
            time_cost=kdf["time_cost"],
            memory_cost=kdf["memory_cost"],
            parallelism=kdf["parallelism"],
            hash_len=32,
            type=Type.ID,
        )
    nonce = secrets.token_bytes(12)
    doc = {
        "algorithm": "ml-kem-768-hybrid",
        "public_key": _b64(PUBLIC_KEY),
        "private_key": _b64(nonce + AESGCM(key).encrypt(nonce, PRIVATE_KEY, None)),
        "key_salt": _b64(salt),
        "key_encrypted": True,
    }
    if kdf is not None:
        doc["key_kdf"] = kdf
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)


def _args(**overrides):
    base = dict(pqc_keyfile=None, keystore=None, quiet=True, verbose=False, input=None)
    base.update(overrides)
    return SimpleNamespace(**base)


class TestKeystoreUtilsHonoursKeyfileKdf(unittest.TestCase):
    """Item 1: the keystore_utils unwrapper follows the keyfile's descriptor."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "key.pqc")

    def _load(self, password=PASSWORD):
        with mock.patch("getpass.getpass", return_value=password.decode("utf-8")):
            return keystore_utils.get_pqc_key_for_decryption(_args(pqc_keyfile=self.path))

    def test_argon2id_keyfile_loads(self):
        _write_keyfile(self.path, pqc_keyfile.new_pqc_keyfile_kdf())
        keypair, private_key, key_id = self._load()
        self.assertEqual(private_key, PRIVATE_KEY)
        self.assertEqual(keypair, (PUBLIC_KEY, PRIVATE_KEY))
        self.assertIsNone(key_id)

    def test_new_keyfile_descriptor_is_pinned(self):
        self.assertEqual(
            pqc_keyfile.new_pqc_keyfile_kdf(),
            {"type": "argon2id", "time_cost": 3, "memory_cost": 65536, "parallelism": 4},
        )

    def test_encrypted_keyfile_without_salt_is_not_read_as_unencrypted(self):
        _write_keyfile(self.path, pqc_keyfile.new_pqc_keyfile_kdf())
        with open(self.path, encoding="utf-8") as fh:
            doc = json.load(fh)
        del doc["key_salt"]
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        self.assertEqual(self._load(), (None, None, None))

    def test_keyfile_path_is_escaped_in_the_success_message(self):
        path = os.path.join(self.tmp.name, "k\x1b[2Jevil.pqc")
        _write_keyfile(path, pqc_keyfile.new_pqc_keyfile_kdf())
        err = io.StringIO()
        with (
            contextlib.redirect_stderr(err),
            mock.patch("getpass.getpass", return_value=PASSWORD.decode("utf-8")),
        ):
            result = keystore_utils.get_pqc_key_for_decryption(_args(pqc_keyfile=path, quiet=False))
        self.assertEqual(result[1], PRIVATE_KEY)
        self.assertIn("evil", err.getvalue())
        self.assertNotIn("\x1b", err.getvalue())

    def test_legacy_pbkdf2_keyfile_still_loads(self):
        _write_keyfile(self.path, None)
        keypair, private_key, _ = self._load()
        self.assertEqual(private_key, PRIVATE_KEY)
        self.assertEqual(keypair, (PUBLIC_KEY, PRIVATE_KEY))

    def test_descriptor_costs_are_honoured_not_the_defaults(self):
        # Costs that differ from new_pqc_keyfile_kdf(): the unwrapper must read
        # them from the file, not re-derive with the writer's constants.
        kdf = {"type": "argon2id", "time_cost": 1, "memory_cost": 8192, "parallelism": 1}
        self.assertNotEqual(kdf, pqc_keyfile.new_pqc_keyfile_kdf())
        _write_keyfile(self.path, kdf)
        _, private_key, _ = self._load()
        self.assertEqual(private_key, PRIVATE_KEY)

    def test_tampered_descriptor_is_refused_before_argon2_runs(self):
        _write_keyfile(self.path, pqc_keyfile.new_pqc_keyfile_kdf())
        with open(self.path, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["key_kdf"]["memory_cost"] = pqc_keyfile.PQC_KEYFILE_ARGON2_MAX_MEMORY + 1
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        with mock.patch("argon2.low_level.hash_secret_raw") as argon:
            result = self._load()
        self.assertEqual(result, (None, None, None))
        argon.assert_not_called()

    def test_wrong_password_yields_no_key(self):
        _write_keyfile(self.path, pqc_keyfile.new_pqc_keyfile_kdf())
        self.assertEqual(self._load(password=b"not the password"), (None, None, None))

    def test_failed_unwrap_is_reported_without_details(self):
        _write_keyfile(self.path, pqc_keyfile.new_pqc_keyfile_kdf())
        err = io.StringIO()
        with (
            contextlib.redirect_stderr(err),
            mock.patch("getpass.getpass", return_value="not the password"),
        ):
            result = keystore_utils.get_pqc_key_for_decryption(
                _args(pqc_keyfile=self.path, quiet=False)
            )
        self.assertEqual(result, (None, None, None))
        self.assertIn("Could not unwrap the private key", err.getvalue())
        self.assertNotIn("not the password", err.getvalue())

    def test_legacy_keyfile_with_wrong_password_yields_no_key(self):
        _write_keyfile(self.path, None)
        self.assertEqual(self._load(password=b"not the password"), (None, None, None))

    def test_unsupported_kdf_type_yields_no_key(self):
        _write_keyfile(self.path, pqc_keyfile.new_pqc_keyfile_kdf())
        with open(self.path, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["key_kdf"] = {"type": "pbkdf2", "iterations": 1}
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        self.assertEqual(self._load(), (None, None, None))

    def test_unwrapper_no_longer_carries_its_own_pbkdf2(self):
        self.assertNotIn("pbkdf2_hmac", inspect.getsource(keystore_utils))

    def test_cli_helpers_are_the_shared_implementation(self):
        from openssl_encrypt.modules import crypt_cli

        self.assertIs(crypt_cli._derive_pqc_keyfile_key, pqc_keyfile.derive_pqc_keyfile_key)
        self.assertIs(crypt_cli._new_pqc_keyfile_kdf, pqc_keyfile.new_pqc_keyfile_kdf)
        self.assertEqual(
            crypt_cli._PQC_KEYFILE_ARGON2_MAX_MEMORY, pqc_keyfile.PQC_KEYFILE_ARGON2_MAX_MEMORY
        )


class TestSingleDataCipherSet(unittest.TestCase):
    """Items 2 and 5: one definition of the PQC data-cipher set."""

    def test_pqc_defines_the_set(self):
        from openssl_encrypt.modules.pqc import PQC_DATA_CIPHERS

        self.assertIsInstance(PQC_DATA_CIPHERS, tuple)
        self.assertIn("aes-gcm", PQC_DATA_CIPHERS)
        self.assertTrue(all(isinstance(c, str) for c in PQC_DATA_CIPHERS))
        self.assertEqual(len(set(PQC_DATA_CIPHERS)), len(PQC_DATA_CIPHERS))

    def test_adapter_set_derives_from_it(self):
        from openssl_encrypt.modules import pqc_adapter
        from openssl_encrypt.modules.pqc import PQC_DATA_CIPHERS

        self.assertEqual(tuple(pqc_adapter.SUPPORTED_DATA_CIPHERS), PQC_DATA_CIPHERS)

    def test_w24_label_set_derives_from_it(self):
        from openssl_encrypt.modules import pqc_adapter
        from openssl_encrypt.modules.pqc import PQC_DATA_CIPHERS, W24_MISLABELLED_14X_LABELS

        self.assertEqual(
            pqc_adapter._MISLABELLED_14X_DATA_CIPHERS,
            W24_MISLABELLED_14X_LABELS - frozenset(PQC_DATA_CIPHERS),
        )

    def test_crypt_core_inspection_gate_derives_from_it(self):
        from openssl_encrypt.modules import crypt_core
        from openssl_encrypt.modules.pqc import PQC_DATA_CIPHERS

        gate = getattr(crypt_core, "_PQC_DATA_CIPHERS", None)
        if gate is None:
            self.skipTest("this line has no gitlab#295 inspection gate in crypt_core")
        self.assertEqual(gate, frozenset(PQC_DATA_CIPHERS))

    def test_subparser_choices_derive_from_it(self):
        from openssl_encrypt.modules.crypt_cli_subparser import setup_encrypt_parser
        from openssl_encrypt.modules.pqc import PQC_DATA_CIPHERS

        parser = argparse.ArgumentParser()
        setup_encrypt_parser(parser)
        action = next(a for a in parser._actions if a.dest == "encryption_data")
        from openssl_encrypt.modules.pqc import PQC_SUBPARSER_DATA_CIPHERS

        self.assertEqual(list(action.choices), list(PQC_SUBPARSER_DATA_CIPHERS))
        self.assertTrue(set(action.choices) <= set(PQC_DATA_CIPHERS))

    def test_cli_sets_are_unchanged_on_14x(self):
        from openssl_encrypt.modules.pqc import (
            PQC_CLI_DATA_CIPHERS,
            PQC_DATA_CIPHERS,
            PQC_SUBPARSER_DATA_CIPHERS,
        )

        # the command line surface (names and their order) is unchanged by
        # gitlab#363: the main parser offers every dispatchable cipher, the
        # subparser never offered the deprecated aes-ocb3
        self.assertEqual(set(PQC_CLI_DATA_CIPHERS), set(PQC_DATA_CIPHERS))
        self.assertEqual(
            list(PQC_CLI_DATA_CIPHERS),
            [
                "aes-gcm",
                "aes-gcm-siv",
                "aes-ocb3",
                "aes-siv",
                "chacha20-poly1305",
                "xchacha20-poly1305",
            ],
        )
        self.assertEqual(
            list(PQC_SUBPARSER_DATA_CIPHERS),
            ["aes-gcm", "aes-gcm-siv", "aes-siv", "chacha20-poly1305", "xchacha20-poly1305"],
        )

    def test_w24_alias_set_is_shared_by_adapter_and_native_path(self):
        from openssl_encrypt.modules import pqc, pqc_adapter

        self.assertIs(pqc_adapter._MISLABELLED_14X_DATA_CIPHERS, pqc.W24_AES_GCM_ALIAS_LABELS)
        self.assertEqual(
            pqc.W24_AES_GCM_ALIAS_LABELS,
            frozenset({"threefish-512", "threefish-1024", "fernet", "camellia"}),
        )

    def test_main_parser_passes_the_derived_list_as_choices(self):
        from openssl_encrypt.modules import crypt_cli

        source = inspect.getsource(crypt_cli)
        self.assertIn("choices=data_algorithms", source)

    def test_main_parser_choices_derive_from_it(self):
        from openssl_encrypt.modules import crypt_cli

        tree = ast.parse(inspect.getsource(crypt_cli))
        assigns = [
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "data_algorithms" for t in node.targets)
        ]
        self.assertTrue(assigns, "data_algorithms assignment not found; test is stale")
        for value in assigns:
            self.assertNotIsInstance(value, ast.List, "hand-maintained --encryption-data list")
            self.assertIn("PQC_CLI_DATA_CIPHERS", ast.dump(value))

    def test_native_refusal_message_lists_the_set(self):
        from openssl_encrypt.modules.pqc import LIBOQS_AVAILABLE, PQC_DATA_CIPHERS, PQCipher

        if not LIBOQS_AVAILABLE:
            self.skipTest("liboqs not available")
        public_key, _ = PQCipher("ML-KEM-768", quiet=True).generate_keypair()
        cipher = PQCipher("ML-KEM-768", quiet=True, encryption_data=UNKNOWN_LABEL)
        with self.assertRaises(ValueError) as ctx:
            cipher.encrypt(b"payload", public_key)
        self.assertIn(", ".join(PQC_DATA_CIPHERS), str(ctx.exception))


class TestNativePathFailsClosed(unittest.TestCase):
    """Item 3: PQCipher never substitutes AES-GCM for an unknown label."""

    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.pqc import LIBOQS_AVAILABLE, PQCipher

        if not LIBOQS_AVAILABLE:
            raise unittest.SkipTest("liboqs not available")
        cls.PQCipher = PQCipher
        cls.public_key, cls.private_key = PQCipher("ML-KEM-768", quiet=True).generate_keypair()
        cls.aes_gcm_blob = PQCipher("ML-KEM-768", quiet=True, encryption_data="aes-gcm").encrypt(
            b"payload", cls.public_key
        )

    def test_encrypt_refuses_unknown_label_without_touching_aes_gcm(self):
        cipher = self.PQCipher("ML-KEM-768", quiet=True, encryption_data=UNKNOWN_LABEL)
        cipher.AESGCM = mock.MagicMock()
        with self.assertRaises(ValueError) as ctx:
            cipher.encrypt(b"payload", self.public_key)
        self.assertIn("Unsupported encryption_data cipher", str(ctx.exception))
        cipher.AESGCM.assert_not_called()

    def test_decrypt_refuses_unknown_label_without_touching_aes_gcm(self):
        cipher = self.PQCipher("ML-KEM-768", quiet=True, encryption_data=UNKNOWN_LABEL)
        cipher.AESGCM = mock.MagicMock()
        with self.assertRaises(ValueError) as ctx:
            cipher.decrypt(self.aes_gcm_blob, self.private_key)
        self.assertIn("Unsupported encryption_data cipher", str(ctx.exception))
        cipher.AESGCM.assert_not_called()

    def test_refusal_is_not_announced_as_a_fallback(self):
        cipher = self.PQCipher("ML-KEM-768", quiet=False, encryption_data=UNKNOWN_LABEL)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(ValueError) as ctx:
            cipher.decrypt(self.aes_gcm_blob, self.private_key)
        self.assertIn("Unsupported encryption_data cipher", str(ctx.exception))
        self.assertNotIn("falling back", err.getvalue())

    def test_w24_label_is_handled_as_this_line_documents(self):
        cipher = self.PQCipher("ML-KEM-768", quiet=True, encryption_data=W24_LABEL)
        if _this_line() == "1.4.x":
            # gitlab#380: an explicit AES-GCM alias — the line's own files stay readable
            self.assertEqual(cipher.decrypt(self.aes_gcm_blob, self.private_key), b"payload")
        else:
            with self.assertRaises(ValueError):
                cipher.decrypt(self.aes_gcm_blob, self.private_key)

    def test_w24_alias_encrypts_as_aes_gcm_on_14x(self):
        if _this_line() != "1.4.x":
            self.skipTest("W-24 labels are refused on 1.5.x")
        blob = self.PQCipher("ML-KEM-768", quiet=True, encryption_data=W24_LABEL).encrypt(
            b"payload", self.public_key
        )
        reader = self.PQCipher("ML-KEM-768", quiet=True, encryption_data="aes-gcm")
        self.assertEqual(reader.decrypt(blob, self.private_key), b"payload")


class TestCliMlKemPathKeepsW24Aliases(unittest.TestCase):
    """The adapter hands ML-KEM to the native dispatch (the normal CLI path).

    Unknown labels are refused by the adapter constructor (gitlab#356); a W-24
    label reaches the native ``else`` branch, which must stay AES-GCM
    (gitlab#380) now that the branch fails closed for everything else.
    """

    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.pqc import LIBOQS_AVAILABLE

        if not LIBOQS_AVAILABLE:
            raise unittest.SkipTest("liboqs not available")
        from openssl_encrypt.modules.pqc_adapter import ExtendedPQCipher

        cls.Cipher = ExtendedPQCipher
        cls.public_key, cls.private_key = ExtendedPQCipher(
            "ML-KEM-768", quiet=True
        ).generate_keypair()

    def test_w24_label_round_trips_and_is_aes_gcm(self):
        for label in ("fernet", "camellia", "threefish-512", "threefish-1024"):
            with self.subTest(label=label):
                blob = self.Cipher("ML-KEM-768", quiet=True, encryption_data=label).encrypt(
                    b"payload", self.public_key
                )
                same = self.Cipher("ML-KEM-768", quiet=True, encryption_data=label)
                self.assertEqual(same.decrypt(blob, self.private_key), b"payload")

    def test_unknown_label_is_refused_by_the_adapter(self):
        with self.assertRaises(ValueError):
            self.Cipher("ML-KEM-768", quiet=True, encryption_data=UNKNOWN_LABEL)


class TestKeyIdIsSanitised(unittest.TestCase):
    """Item 4: the untrusted key_id never reaches the terminal unescaped."""

    ESCAPE = "\x1b[2J\x1b[Hevil"

    def _stderr_of(self, **kwargs):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            keystore_utils.get_pqc_key_for_decryption(_args(quiet=False), **kwargs)
        return err.getvalue()

    def _assert_escaped(self, text):
        self.assertIn("evil", text, "the key ID was not echoed at all; test is stale")
        self.assertNotIn("\x1b", text)
        self.assertIn("\\x1b", text)

    def test_v5_metadata_key_id(self):
        metadata = {
            "format_version": 5,
            "derivation_config": {"kdf_config": {"pqc_keystore_key_id": self.ESCAPE}},
        }
        self._assert_escaped(self._stderr_of(metadata=metadata))

    def test_v6_metadata_key_id(self):
        metadata = {"format_version": 6, "derivation_config": {"keystore_id": self.ESCAPE}}
        self._assert_escaped(self._stderr_of(metadata=metadata))

    def test_legacy_hash_config_key_id(self):
        self._assert_escaped(self._stderr_of(hash_config={"pqc_keystore_key_id": self.ESCAPE}))

    def test_every_key_id_echo_in_keystore_utils_is_wrapped(self):
        source = inspect.getsource(keystore_utils)
        raw = [
            line.strip() for line in source.splitlines() if re.search(r"\{(?:str\()?key_id\b", line)
        ]
        self.assertEqual(raw, [], "key_id interpolated without sanitize_for_display")
        self.assertIn("sanitize_for_display(str(key_id))", source)


class TestKeystoreCliOutputIsSanitised(unittest.TestCase):
    """Item 6: list-keys / info escape what they read from the keystore file."""

    ESCAPE = "\x1b[2J\x1b[Hevil"

    def _run(self, command):
        from openssl_encrypt.modules import keystore_cli

        fake = mock.MagicMock()
        fake.list_keys.return_value = [
            {
                "key_id": self.ESCAPE,
                "algorithm": self.ESCAPE,
                "created": self.ESCAPE,
                "description": self.ESCAPE,
                "tags": [self.ESCAPE],
                "use_master_password": self.ESCAPE,
            }
        ]
        fake.keystore_data = {
            "version": self.ESCAPE,
            "created": self.ESCAPE,
            "last_modified": self.ESCAPE,
            "security_level": self.ESCAPE,
            "defaults": {self.ESCAPE: self.ESCAPE},
        }
        err = io.StringIO()
        argv = ["keystore", "--keystore", "ks.pqc", "--keystore-password", "pw", command]
        with (
            mock.patch.object(keystore_cli, "PQCKeystore", return_value=fake),
            mock.patch("sys.argv", argv),
            contextlib.redirect_stderr(err),
        ):
            keystore_cli.main()
        return err.getvalue()

    def test_list_keys(self):
        text = self._run("list-keys")
        self.assertEqual(text.count("evil"), 6, text)
        self.assertNotIn("\x1b", text)

    def test_long_value_is_cut_with_a_marker(self):
        from openssl_encrypt.modules import keystore_cli

        shown = keystore_cli._shown("a" * 200 + "b" * 50)
        self.assertEqual(shown, "a" * 200 + "...(+50 chars)")
        self.assertNotEqual(shown, keystore_cli._shown("a" * 200 + "c" * 51))
        self.assertEqual(keystore_cli._shown("a" * 200), "a" * 200)

    def test_set_default_escapes_the_algorithm(self):
        from openssl_encrypt.modules import keystore_cli

        fake = mock.MagicMock()
        fake.list_keys.return_value = [{"key_id": "k1", "algorithm": self.ESCAPE}]
        err = io.StringIO()
        argv = [
            "keystore",
            "--keystore",
            "ks.pqc",
            "--keystore-password",
            "pw",
            "set-default",
            "k1",
        ]
        with (
            mock.patch.object(keystore_cli, "PQCKeystore", return_value=fake),
            mock.patch("sys.argv", argv),
            contextlib.redirect_stderr(err),
        ):
            keystore_cli.main()
        self.assertIn("evil", err.getvalue())
        self.assertNotIn("\x1b", err.getvalue())

    def test_info(self):
        text = self._run("info")
        self.assertGreaterEqual(text.count("evil"), 7, text)
        self.assertNotIn("\x1b", text)


if __name__ == "__main__":
    unittest.main()
