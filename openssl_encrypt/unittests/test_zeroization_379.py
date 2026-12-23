#!/usr/bin/env python3
"""Regression tests for gitlab#379: remaining dead ``secure_memzero`` wipes.

Follow-up to gitlab#329.  ``secure_memzero(data)`` zeroes a ``bytearray`` /
``SecureBytes`` / writable ``memoryview`` in place and returns True; for the
immutable ``bytes`` / ``str`` it can only zero a throwaway copy and returns
False.  Four leftovers:

1. ``pqc.PQCipher`` wiped the immutable ``bytes`` shared secret returned by
   ``oqs.KeyEncapsulation`` (dead wipe), converted an already wipeable
   bytearray secret BACK to bytes, and fed ``bytes(secure_shared_secret)``
   copies to the KDF / SHA-256; ``encapsulate_only`` / ``decapsulate_only``
   returned raw bytes while telling the caller to memzero them.
2. ``keystore_cli.PQCKeystore.change_master_password`` only caught
   ``KeystorePasswordError`` around the re-load: an integrity / corruption
   error left the original master key unwiped-and-unreferenced and the
   repopulated ``_key_cache`` behind.
3. ``secure_memory.secure_memzero`` caught ``BaseException`` inside the wipe
   and so swallowed a ``KeyboardInterrupt``.
4. ``identity_protection.IdentityKeyProtectionService._cached_pepper`` was a
   plain bytearray; an abandoned instance never wiped it.

Derived values, file formats, the bytes encrypted / decrypted and the
exceptions raised are unchanged; only container types, wiping and the
narrowed handler change.  Every test here fails on the pre-fix code.
"""

import gc
import hashlib
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from openssl_encrypt.modules import secure_memory  # noqa: E402
from openssl_encrypt.modules.secure_memory import SecureBytes, secure_memzero  # noqa: E402


def _fast_argon2(secret, salt, *args, **kwargs):
    """Deterministic stand-in for argon2 hash_secret_raw (keeps tests fast).

    Mirrors the cffi binding's contract (bytes secret only), as in
    test_zeroization_329.py.
    """
    if not isinstance(secret, bytes):
        raise TypeError("expected bytes secret (argon2-cffi contract)")
    hash_len = kwargs.get("hash_len", 32)
    return hashlib.sha256(bytes(secret) + bytes(salt)).digest()[:hash_len]


def _assert_wiped(testcase, buf, what):
    testcase.assertIsInstance(buf, bytearray, f"{what} must be a mutable bytearray (wipeable)")
    testcase.assertGreater(len(buf), 0, f"{what} must not be empty")
    testcase.assertEqual(bytes(buf), b"\x00" * len(buf), f"{what} must be zeroed after use")


# ---------------------------------------------------------------------------
# (3) secure_memzero: narrowed handler
# ---------------------------------------------------------------------------
class _RaisesOnWipe(bytearray):
    """bytearray whose slice assignment raises a configurable exception."""

    exc = None

    def __setitem__(self, key, value):
        raise self.exc


class TestSecureMemzeroHandler(unittest.TestCase):
    def test_keyboard_interrupt_inside_the_wipe_propagates(self):
        class _Interrupted(_RaisesOnWipe):
            exc = KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            secure_memzero(_Interrupted(b"\x01" * 8))

    def test_interrupted_wipe_is_completed_before_it_propagates(self):
        """Review: the retry after a KeyboardInterrupt must actually zero the buffer."""

        class _InterruptedOnce(bytearray):
            fired = False

            def __setitem__(self, key, value):
                if not _InterruptedOnce.fired:
                    _InterruptedOnce.fired = True
                    raise KeyboardInterrupt()
                bytearray.__setitem__(self, key, value)

        buf = _InterruptedOnce(b"\x01" * 8)
        with self.assertRaises(KeyboardInterrupt):
            secure_memzero(buf)
        self.assertFalse(any(buf))

    def test_buffer_error_is_reported_as_a_failed_wipe(self):
        class _Locked(_RaisesOnWipe):
            exc = BufferError("buffer exported")

        self.assertFalse(secure_memzero(_Locked(b"\x01" * 8)))

    def test_readonly_memoryview_returns_false(self):
        self.assertFalse(secure_memzero(memoryview(b"\x01" * 8)))

    def test_writable_memoryview_is_wiped(self):
        backing = bytearray(b"\x01" * 8)
        self.assertTrue(secure_memzero(memoryview(backing)))
        self.assertEqual(bytes(backing), b"\x00" * 8)

    def test_no_base_exception_handler_left_in_secure_memzero(self):
        import inspect

        source = inspect.getsource(secure_memory.secure_memzero)
        self.assertNotIn("except BaseException", source)


# ---------------------------------------------------------------------------
# (4) identity_protection: the pepper cache is a SecureBytes
# ---------------------------------------------------------------------------
class TestCachedPepperIsSecureBytes(unittest.TestCase):
    def _service_with_fake_plugin(self):
        from openssl_encrypt.modules.hsm_cr_pepper import CR_PEPPER_DERIVATION_HKDF_V1
        from openssl_encrypt.modules.identity_protection import (
            HSMProtectionConfig,
            IdentityKeyProtectionService,
        )

        svc = IdentityKeyProtectionService(hsm_type="yubikey")
        plugin = mock.MagicMock()
        plugin.plugin_id = "yubikey_hsm"
        plugin.initialize.return_value = SimpleNamespace(success=True, message="")
        plugin.get_hsm_pepper.return_value = SimpleNamespace(
            success=True, message="", data={"hsm_pepper": b"\x07" * 32, "slot": 1}
        )
        svc._hsm_plugin = plugin
        svc._hsm_checked = True
        cfg = HSMProtectionConfig(
            hsm_type="yubikey",
            slot=1,
            challenge_salt=b"s" * 16,
            require_touch=False,
            pepper_derivation=CR_PEPPER_DERIVATION_HKDF_V1,
        )
        return svc, cfg

    def test_cache_is_a_securebytes_and_the_caller_gets_a_copy(self):
        svc, cfg = self._service_with_fake_plugin()
        pepper = svc._get_hsm_pepper(cfg, "alice")
        self.assertIsInstance(svc._cached_pepper, SecureBytes)
        self.assertEqual(bytes(svc._cached_pepper), b"\x07" * 32)
        self.assertIsInstance(pepper, bytearray)
        self.assertIsNot(pepper, svc._cached_pepper)
        self.assertEqual(bytes(pepper), b"\x07" * 32)
        # Cache hit path returns a copy too.
        again = svc._get_hsm_pepper(cfg, "alice")
        self.assertIsNot(again, svc._cached_pepper)
        self.assertEqual(bytes(again), b"\x07" * 32)
        cached = svc._cached_pepper
        svc.clear_pepper_cache()
        _assert_wiped(self, cached, "cached HSM pepper after clear_pepper_cache()")
        self.assertIsNone(svc._cached_pepper)

    def test_abandoned_instance_wipes_its_cached_pepper(self):
        """A SecureBytes cache is wiped by its own __del__ when the service is
        dropped without clear_pepper_cache() (the gitlab#379 motivation)."""
        svc, cfg = self._service_with_fake_plugin()
        svc._get_hsm_pepper(cfg, "alice")
        cache_id = id(svc._cached_pepper)
        seen = []
        real = secure_memory.secure_memzero

        def recording(data, *a, **kw):
            seen.append((id(data), len(data)))
            return real(data, *a, **kw)

        with mock.patch.object(secure_memory, "secure_memzero", side_effect=recording):
            del svc
            gc.collect()
        self.assertIn(
            (cache_id, 32), seen, "the abandoned pepper cache must be wiped by its container"
        )


# ---------------------------------------------------------------------------
# (2) keystore_cli: change_master_password failure paths
# ---------------------------------------------------------------------------
class TestChangeMasterPasswordFailurePaths(unittest.TestCase):
    def setUp(self):
        from openssl_encrypt.modules import keystore_cli
        from openssl_encrypt.modules.crypt_errors import (
            KeystoreIntegrityError,
            KeystorePasswordError,
        )

        self.keystore_cli = keystore_cli
        self.KeystoreIntegrityError = KeystoreIntegrityError
        self.KeystorePasswordError = KeystorePasswordError
        patcher = mock.patch("argon2.low_level.hash_secret_raw", side_effect=_fast_argon2)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "ks.pqc")

    def _keystore_with_key(self):
        ks = self.keystore_cli.PQCKeystore(self.path)
        ks.create_keystore("master-pw")
        kid = ks.add_key("ML-KEM-768", b"pub" * 4, b"priv" * 8)
        ks.save_keystore()
        return ks, kid

    def _record_derivations(self, ks):
        derived = []
        real = ks._derive_master_key

        def recording(*a, **kw):
            k = real(*a, **kw)
            derived.append(k)
            return k

        return derived, mock.patch.object(ks, "_derive_master_key", side_effect=recording)

    def _assert_original_state_restored(self, ks, kid, original_key, original_data):
        self.assertIs(ks.master_key, original_key, "the original master key must be restored")
        self.assertNotEqual(bytes(original_key), b"\x00" * len(original_key))
        self.assertIs(ks.keystore_data, original_data, "the pre-call keystore data is restored")
        self.assertEqual(ks._key_cache, {}, "the key cache must be empty after a failure")
        # The restored object is usable and the on-disk file is untouched.
        self.assertEqual(ks.get_key(kid)[1], b"priv" * 8)
        ks.clear_cache()
        fresh = self.keystore_cli.PQCKeystore(self.path)
        fresh.load_keystore("master-pw")
        self.assertEqual(fresh.get_key(kid)[1], b"priv" * 8)
        fresh.close()
        with self.assertRaises(Exception):
            self.keystore_cli.PQCKeystore(self.path).load_keystore("new-pw")

    def test_integrity_error_on_reload_clears_cache_and_restores_master_key(self):
        ks, kid = self._keystore_with_key()
        ks.get_key(kid)  # populate the cache
        cached = ks._key_cache[kid][1]
        original_key, original_data = ks.master_key, ks.keystore_data
        with mock.patch.object(
            ks, "load_keystore", side_effect=self.KeystoreIntegrityError("tampered")
        ):
            with self.assertRaises(self.KeystoreIntegrityError):
                ks.change_master_password("master-pw", "new-pw")
        _assert_wiped(self, cached, "cached private key after a failed password change")
        self._assert_original_state_restored(ks, kid, original_key, original_data)
        ks.close()

    def test_tampered_file_on_reload_wipes_rederived_key_and_restores_state(self):
        ks, kid = self._keystore_with_key()
        original_key, original_data = ks.master_key, ks.keystore_data
        # Attacker edits a public key on disk: the MAC no longer matches but the
        # test_key still decrypts, so the re-load raises KeystoreIntegrityError
        # (not KeystorePasswordError) from inside _verify_integrity.
        with open(self.path, "r") as f:
            raw = json.load(f)
        raw["keys"][kid]["public_key"] = raw["keys"][kid]["public_key"][::-1]
        with open(self.path, "w") as f:
            json.dump(raw, f)
        derived, patcher = self._record_derivations(ks)
        with patcher:
            with self.assertRaises(self.KeystoreIntegrityError):
                ks.change_master_password("master-pw", "new-pw")
        self.assertEqual(len(derived), 1)
        _assert_wiped(self, derived[0], "master key re-derived from the tampered file")
        self.assertIs(ks.master_key, original_key)
        self.assertNotEqual(bytes(original_key), b"\x00" * len(original_key))
        self.assertIs(ks.keystore_data, original_data)
        self.assertEqual(ks._key_cache, {})
        self.assertEqual(ks.get_key(kid)[1], b"priv" * 8)
        ks.close()

    def test_failure_after_reload_wipes_new_keys_and_restores_original(self):
        ks, kid = self._keystore_with_key()
        original_key, original_data = ks.master_key, ks.keystore_data
        original_salt = original_data["encryption"]["salt"]
        derived, patcher = self._record_derivations(ks)
        with patcher, mock.patch.object(ks, "save_keystore", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                ks.change_master_password("master-pw", "new-pw")
        # The re-derived old key and the new key were both created and must be
        # wiped; the original key is back in place with the original data.
        self.assertEqual(len(derived), 2)
        _assert_wiped(self, derived[0], "re-derived old master key after a failed change")
        _assert_wiped(self, derived[1], "new master key after a failed change")
        self.assertEqual(ks.keystore_data["encryption"]["salt"], original_salt)
        self._assert_original_state_restored(ks, kid, original_key, original_data)
        ks.close()

    def test_wrong_old_password_keeps_its_contract_and_clears_cache(self):
        ks, kid = self._keystore_with_key()
        ks.get_key(kid)
        cached = ks._key_cache[kid][1]
        original_key, original_data = ks.master_key, ks.keystore_data
        with self.assertRaises(self.KeystorePasswordError):
            ks.change_master_password("wrong-pw", "new-pw")
        _assert_wiped(self, cached, "cached private key after a wrong old password")
        self._assert_original_state_restored(ks, kid, original_key, original_data)
        ks.close()

    def test_success_path_is_unchanged(self):
        ks, kid = self._keystore_with_key()
        first_master = ks.master_key
        derived, patcher = self._record_derivations(ks)
        with patcher:
            ks.change_master_password("master-pw", "new-pw")
        self.assertEqual(len(derived), 2)
        _assert_wiped(self, first_master, "original master key after password change")
        _assert_wiped(self, derived[0], "re-derived old master key after password change")
        self.assertIs(ks.master_key, derived[1])
        self.assertEqual(ks.get_key(kid)[1], b"priv" * 8)
        ks.close()
        ks3 = self.keystore_cli.PQCKeystore(self.path)
        ks3.load_keystore("new-pw")
        self.assertEqual(ks3.get_key(kid)[1], b"priv" * 8)
        ks3.close()


# ---------------------------------------------------------------------------
# (1) pqc.PQCipher: the KEM shared secret is held in a wipeable container
# ---------------------------------------------------------------------------
try:
    from openssl_encrypt.modules.pqc import LIBOQS_AVAILABLE
except Exception:  # pragma: no cover - import failure means no liboqs
    LIBOQS_AVAILABLE = False


class _RecordingHashlib:
    """Delegates to hashlib but records the objects handed to sha256()."""

    def __init__(self):
        self.inputs = []

    def sha256(self, data=b""):
        self.inputs.append(data)
        return hashlib.sha256(data)

    def __getattr__(self, name):
        return getattr(hashlib, name)


@unittest.skipUnless(LIBOQS_AVAILABLE, "liboqs not available")
class TestPQCipherSharedSecretWipe(unittest.TestCase):
    ALGO = "ML-KEM-768"

    def setUp(self):
        from openssl_encrypt.modules import pqc as pqc_mod

        self.pqc_mod = pqc_mod
        self.cipher = pqc_mod.PQCipher(self.ALGO, quiet=True, format_version=14)
        self.pub, self.priv = self.cipher.generate_keypair()

    def _record_derivation(self, cipher):
        seen = []
        snapshots = []
        real = cipher._derive_symmetric_key

        def recording(shared_secret, *a, **kw):
            seen.append(shared_secret)
            snapshots.append(bytes(shared_secret))
            return real(shared_secret, *a, **kw)

        patcher = mock.patch.object(cipher, "_derive_symmetric_key", side_effect=recording)
        return seen, snapshots, patcher

    def test_encrypt_derives_from_a_wipeable_secret_and_wipes_it(self):
        seen, _snap, patcher = self._record_derivation(self.cipher)
        with patcher:
            blob = self.cipher.encrypt(b"hello", self.pub)
        self.assertEqual(len(seen), 1)
        self.assertNotIsInstance(seen[0], bytes)
        _assert_wiped(self, seen[0], "KEM shared secret handed to the KDF (encrypt)")
        self.assertEqual(self.cipher.decrypt(blob, self.priv), b"hello")

    def test_decrypt_derives_from_a_wipeable_secret_and_wipes_it(self):
        blob = self.cipher.encrypt(b"hello", self.pub)
        seen, _snap, patcher = self._record_derivation(self.cipher)
        with patcher:
            self.assertEqual(self.cipher.decrypt(blob, self.priv), b"hello")
        self.assertEqual(len(seen), 1)
        self.assertNotIsInstance(seen[0], bytes)
        _assert_wiped(self, seen[0], "KEM shared secret handed to the KDF (decrypt)")

    def test_known_liboqs_secret_reaches_the_kdf_only_through_a_container(self):
        """Patch the liboqs KEM to return a known shared secret: the KDF must
        receive that value inside a wipeable container (never the raw bytes),
        and the container must be zero afterwards."""
        known = bytes(range(32))
        real_kem_cls = self.pqc_mod.oqs.KeyEncapsulation

        class _FakeKEM:
            def __init__(self, alg, secret_key=None):
                self._real = real_kem_cls(alg, secret_key)

            def __enter__(self):
                self._real.__enter__()
                return self

            def __exit__(self, *exc):
                return self._real.__exit__(*exc)

            def encap_secret(self, public_key):
                ciphertext, _real_secret = self._real.encap_secret(public_key)
                return ciphertext, known

            def decap_secret(self, ciphertext):
                self._real.decap_secret(ciphertext)
                return known

            def __getattr__(self, name):
                return getattr(self._real, name)

        seen, snapshots, patcher = self._record_derivation(self.cipher)
        with mock.patch.object(self.pqc_mod.oqs, "KeyEncapsulation", _FakeKEM), patcher:
            blob = self.cipher.encrypt(b"hello", self.pub)
            self.assertEqual(self.cipher.decrypt(blob, self.priv), b"hello")
        self.assertEqual(len(seen), 2)
        for container, snapshot in zip(seen, snapshots):
            self.assertEqual(snapshot, known, "the KDF input is the liboqs shared secret")
            self.assertIsNot(container, known)
            self.assertNotIsInstance(container, bytes)
            _assert_wiped(self, container, "KEM shared secret container")

    def test_legacy_sha256_retry_hashes_the_container_not_a_copy(self):
        """A v12 reader falling back to the legacy bare-SHA256 KEM key hashes the
        secure container directly (no bytes() copy of the shared secret)."""
        legacy_writer = self.pqc_mod.PQCipher(self.ALGO, quiet=True)  # bare SHA-256
        blob = legacy_writer.encrypt(b"hello", self.pub)
        reader = self.pqc_mod.PQCipher(self.ALGO, quiet=True, format_version=12)
        rec = _RecordingHashlib()
        with mock.patch.object(self.pqc_mod, "hashlib", rec):
            self.assertEqual(reader.decrypt(blob, self.priv), b"hello")
        secret_inputs = [d for d in rec.inputs if isinstance(d, bytearray) and len(d) == 32]
        self.assertTrue(secret_inputs, "sha256 must receive the shared-secret container")
        for buf in secret_inputs:
            _assert_wiped(self, buf, "shared secret hashed by the legacy KDF")
        self.assertFalse(
            any(isinstance(d, bytes) and len(d) == 32 for d in rec.inputs),
            "no 32-byte bytes copy of the shared secret may reach sha256",
        )

    def test_encapsulate_only_and_decapsulate_only_return_wipeable_bytearrays(self):
        shared, encapsulated = self.cipher.encapsulate_only(self.pub)
        self.assertIsInstance(shared, bytearray)
        self.assertIsInstance(encapsulated, bytes)
        recovered = self.cipher.decapsulate_only(encapsulated, self.priv)
        self.assertIsInstance(recovered, bytearray)
        self.assertEqual(bytes(shared), bytes(recovered))
        self.assertTrue(secure_memzero(shared))
        self.assertTrue(secure_memzero(recovered))
        _assert_wiped(self, shared, "encapsulate_only shared secret")
        _assert_wiped(self, recovered, "decapsulate_only shared secret")

    def test_password_wrapper_consumers_accept_the_container(self):
        """asymmetric_core wraps the returned secret in SecureBytes and now
        really wipes the original; the round trip is unchanged."""
        from openssl_encrypt.modules import asymmetric_core

        encapsulated, encrypted = asymmetric_core.wrap_password_for_recipient(
            b"pw-bytes", self.pub, self.ALGO
        )
        handed = []
        real = asymmetric_core.PasswordWrapper.decapsulate

        def recording(wrapper, *a, **kw):
            secret = real(wrapper, *a, **kw)
            handed.append(secret)
            return secret

        with mock.patch.object(asymmetric_core.PasswordWrapper, "decapsulate", recording):
            password = asymmetric_core.unwrap_password_for_recipient(
                encapsulated, encrypted, self.priv, self.ALGO
            )
        self.assertEqual(password, b"pw-bytes")
        self.assertEqual(len(handed), 1)
        _assert_wiped(self, handed[0], "shared secret returned to unwrap_password_for_recipient")


if __name__ == "__main__":
    unittest.main()
