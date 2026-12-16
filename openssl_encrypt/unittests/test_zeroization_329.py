#!/usr/bin/env python3
"""Regression tests for gitlab#329: dead ``secure_memzero`` wipes on immutable ``bytes``.

``secure_memzero(data)`` zeroes ``bytearray`` / ``SecureBytes`` / writable
``memoryview`` buffers in place and returns True; for ``bytes`` / ``str`` it
can only zero a throwaway copy and returns False.  Several call sites held key
material as ``bytes`` and then called ``secure_memzero(key)`` or
``secure_memzero(bytearray(key))`` - both are dead wipes: the original key
stays in the heap until the allocator happens to reuse the block.

The fix holds each secret in a ``bytearray`` from the moment it is created
(wrapping the KDF / AEAD output immediately), passes that bytearray to the
cipher (pyca's AEAD constructors copy the key, verified against the installed
``cryptography``), and wipes it in a ``finally``.  Derived values, file
formats, KDF parameters and the bytes that are encrypted / decrypted are
unchanged; only the container type and the wiping change.

These tests capture the actual buffer objects the code hands to the ciphers
(via recording wrappers) and assert they are mutable AND all-zero after the
operation returns.  On the pre-fix code the captured objects are ``bytes`` and
the wipe never happened, so every test here fails there.
"""

import hashlib
import inspect
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from openssl_encrypt.modules.secure_memory import secure_memzero  # noqa: E402


def _fast_argon2(secret, salt, *args, **kwargs):
    """Deterministic stand-in for argon2 hash_secret_raw (keeps tests fast).

    Mirrors the cffi binding's contract: the secret must be ``bytes`` (the
    real ``hash_secret_raw`` builds its C buffer with ``ffi.new("uint8_t[]",
    secret)``, which rejects ``bytearray``), so this fake rejects a bytearray
    too - a call site that stopped converting would break here as it would
    against the real binding.
    """
    if not isinstance(secret, bytes):
        raise TypeError("expected bytes secret (argon2-cffi contract)")
    hash_len = kwargs.get("hash_len", 32)
    return hashlib.sha256(bytes(secret) + bytes(salt)).digest()[:hash_len]


class _RecordingAEAD:
    """Wraps an AEAD class, keeping the *object* passed as key (not a copy)."""

    def __init__(self, real_cls):
        self.real_cls = real_cls
        self.keys = []

    def __call__(self, key):
        self.keys.append(key)
        return self.real_cls(key)


def _assert_wiped(testcase, buf, what):
    testcase.assertIsInstance(buf, bytearray, f"{what} must be a mutable bytearray (wipeable)")
    testcase.assertGreater(len(buf), 0, f"{what} must not be empty")
    testcase.assertEqual(bytes(buf), b"\x00" * len(buf), f"{what} must be zeroed after use")


# ---------------------------------------------------------------------------
# (e) secure_memory: zero while still locked
# ---------------------------------------------------------------------------
class TestSecureHeapFreeZeroesBeforeUnlock(unittest.TestCase):
    def test_free_zeroes_the_buffer_before_munlock(self):
        from openssl_encrypt.modules.secure_memory import SecureMemoryAllocator

        alloc = SecureMemoryAllocator()
        buf = alloc.allocate(64, zero=False)
        buf[:] = b"\xaa" * len(buf)
        seen = []

        def fake_unlock(buffer):
            seen.append(bytes(buffer))
            return True

        with mock.patch.object(alloc, "_try_unlock_memory", side_effect=fake_unlock):
            self.assertTrue(alloc.free(buf))
        self.assertEqual(len(seen), 1, "munlock must be attempted exactly once")
        self.assertEqual(
            seen[0], b"\x00" * 64, "buffer must already be zeroed when the pages are unlocked"
        )
        self.assertFalse(any(block is buf for block in alloc.allocated_blocks))


# ---------------------------------------------------------------------------
# (b) identity_protection: _derive_key returns a bytearray, callers wipe it
# ---------------------------------------------------------------------------
class TestIdentityProtectionKeyWipe(unittest.TestCase):
    def setUp(self):
        from openssl_encrypt.modules import identity_protection as ip

        self.ip = ip
        self.svc = ip.IdentityKeyProtectionService()
        self.cfg = ip.PasswordProtectionConfig(
            time_cost=1, memory_cost=8, parallelism=1, salt=b"\x01" * 16
        )
        self.protection = ip.IdentityProtection(
            level=ip.ProtectionLevel.PASSWORD_ONLY, password_config=self.cfg
        )

    def test_derive_key_returns_wipeable_bytearray(self):
        key = self.svc._derive_key(password="pw", hsm_pepper=None, password_config=self.cfg)
        self.assertIsInstance(key, bytearray)
        self.assertEqual(len(key), self.svc.KEY_SIZE)
        self.assertTrue(secure_memzero(key))

    def test_derive_key_value_is_unchanged_by_container_type(self):
        from argon2.low_level import Type, hash_secret_raw

        key = self.svc._derive_key(password="pw", hsm_pepper=b"pep", password_config=self.cfg)
        expected = hash_secret_raw(
            secret=b"pw" + b"pep",
            salt=self.cfg.salt,
            time_cost=1,
            memory_cost=8,
            parallelism=1,
            hash_len=self.svc.KEY_SIZE,
            type=Type.ID,
        )
        self.assertEqual(bytes(key), expected)

    def test_encrypt_private_key_wipes_the_key_it_used(self):
        rec = _RecordingAEAD(AESGCM)
        with mock.patch.object(self.ip, "AESGCM", rec):
            blob = self.svc.encrypt_private_key(b"secret-private-key", "pw", self.protection, "a")
        self.assertEqual(len(rec.keys), 1)
        _assert_wiped(self, rec.keys[0], "encryption key handed to AESGCM")
        # Round trip with the unpatched cipher: behaviour is unchanged.
        plain = self.svc.decrypt_private_key(blob, "pw", self.protection, "a")
        self.assertEqual(bytes(plain), b"secret-private-key")

    def test_decrypt_private_key_wipes_key_and_returns_wipeable_plaintext(self):
        blob = self.svc.encrypt_private_key(b"secret-private-key", "pw", self.protection, "a")
        rec = _RecordingAEAD(AESGCM)
        with mock.patch.object(self.ip, "AESGCM", rec):
            plain = self.svc.decrypt_private_key(blob, "pw", self.protection, "a")
        self.assertEqual(len(rec.keys), 1)
        _assert_wiped(self, rec.keys[0], "decryption key handed to AESGCM")
        self.assertIsInstance(plain, bytearray, "caller must be able to wipe the plaintext")
        self.assertEqual(bytes(plain), b"secret-private-key")

    def test_encrypt_wipes_key_even_when_cipher_raises(self):
        rec = _RecordingAEAD(AESGCM)

        class _Boom(Exception):
            pass

        def exploding(key):
            rec.keys.append(key)
            raise _Boom()

        with mock.patch.object(self.ip, "AESGCM", exploding):
            with self.assertRaises(_Boom):
                self.svc.encrypt_private_key(b"k", "pw", self.protection, "a")
        _assert_wiped(self, rec.keys[0], "encryption key on the exception path")

    def test_hsm_pepper_copy_owned_by_caller_is_wiped(self):
        """The pepper the key path works with must be a wipeable copy, and both
        it and the cached pepper must be zero after clear_pepper_cache()."""
        ip = self.ip
        svc = ip.IdentityKeyProtectionService(hsm_type="yubikey")
        svc._cached_pepper = bytearray(b"\x07" * 32)
        svc._hsm_checked = True
        pepper = svc._get_hsm_pepper(mock.Mock(), "alice")
        self.assertIsInstance(pepper, bytearray)
        self.assertIsNot(pepper, svc._cached_pepper)
        self.assertEqual(bytes(pepper), b"\x07" * 32)
        cached = svc._cached_pepper
        svc.clear_pepper_cache()
        _assert_wiped(self, cached, "cached HSM pepper")
        self.assertIsNone(svc._cached_pepper)

    def test_encrypt_with_hsm_pepper_wipes_the_pepper_copy(self):
        ip = self.ip
        svc = ip.IdentityKeyProtectionService(hsm_type="yubikey")
        svc._cached_pepper = bytearray(b"\x07" * 32)
        svc._hsm_checked = True
        hsm_cfg = ip.HSMProtectionConfig(
            hsm_type="yubikey", slot=1, challenge_salt=b"s" * 16, require_touch=False
        )
        protection = ip.IdentityProtection(
            level=ip.ProtectionLevel.PASSWORD_AND_HSM,
            password_config=self.cfg,
            hsm_config=hsm_cfg,
        )
        handed_out = []
        real_get = svc._get_hsm_pepper

        def recording_get(cfg, name):
            p = real_get(cfg, name)
            handed_out.append(p)
            return p

        rec = _RecordingAEAD(AESGCM)
        with mock.patch.object(
            svc, "_get_hsm_pepper", side_effect=recording_get
        ), mock.patch.object(ip, "AESGCM", rec):
            svc.encrypt_private_key(b"pk", "pw", protection, "alice")
        self.assertEqual(len(handed_out), 1)
        _assert_wiped(self, handed_out[0], "HSM pepper copy used by encrypt_private_key")
        _assert_wiped(self, rec.keys[0], "encryption key (password+pepper path)")
        # The cached original is wiped and dropped at the end of the operation
        # (gitlab#329 review: the service is per-call in production).
        self.assertIsNone(svc._cached_pepper)


# ---------------------------------------------------------------------------
# (c) identity.py legacy password-only helpers
# ---------------------------------------------------------------------------
class TestIdentityLegacyHelpersWipeKeys(unittest.TestCase):
    def setUp(self):
        from openssl_encrypt.modules import identity as identity_mod

        if not getattr(identity_mod, "ARGON2_AVAILABLE", False):
            self.skipTest("argon2 unavailable")
        self.identity_mod = identity_mod
        patcher = mock.patch("argon2.low_level.hash_secret_raw", side_effect=_fast_argon2)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_encrypt_private_key_wipes_derived_key(self):
        rec = _RecordingAEAD(AESGCM)
        with mock.patch.object(self.identity_mod, "AESGCM", rec):
            blob = self.identity_mod._encrypt_private_key(b"priv" * 8, "pw")
        self.assertEqual(len(rec.keys), 1)
        _assert_wiped(self, rec.keys[0], "legacy identity encryption key")
        self.assertEqual(len(blob), 16 + 12 + 32 + 16)

    def test_decrypt_private_key_wipes_key_and_plaintext_copy(self):
        blob = self.identity_mod._encrypt_private_key(b"priv" * 8, "pw")
        rec = _RecordingAEAD(AESGCM)
        real_crypto_key = self.identity_mod.CryptoKey
        wrapped = []

        def recording_crypto_key(key_data=None, **kw):
            wrapped.append(key_data)
            return real_crypto_key(key_data=key_data, **kw)

        with mock.patch.object(self.identity_mod, "AESGCM", rec), mock.patch.object(
            self.identity_mod, "CryptoKey", side_effect=recording_crypto_key
        ):
            ck = self.identity_mod._decrypt_private_key(blob, "pw")
        self.assertEqual(len(rec.keys), 1)
        _assert_wiped(self, rec.keys[0], "legacy identity decryption key")
        self.assertEqual(len(wrapped), 1)
        _assert_wiped(self, wrapped[0], "plaintext private key copy handed to CryptoKey")
        self.assertEqual(ck.get_bytes(), b"priv" * 8)

    def test_decrypt_wipes_key_on_wrong_passphrase(self):
        blob = self.identity_mod._encrypt_private_key(b"priv" * 8, "pw")
        rec = _RecordingAEAD(AESGCM)
        with mock.patch.object(self.identity_mod, "AESGCM", rec):
            with self.assertRaises(ValueError):
                self.identity_mod._decrypt_private_key(blob, "wrong")
        _assert_wiped(self, rec.keys[0], "legacy identity decryption key (failure path)")

    def test_hsm_path_wipes_the_plaintext_copy_handed_to_cryptokey(self):
        from openssl_encrypt.modules import identity_protection as ip

        cfg = ip.PasswordProtectionConfig(
            time_cost=1, memory_cost=8, parallelism=1, salt=b"\x02" * 16
        )
        # A non-PASSWORD_ONLY level routes through the protection service; the
        # service itself is faked so no HSM is touched.
        protection = ip.IdentityProtection(
            level=ip.ProtectionLevel.HSM_ONLY,
            password_config=cfg,
            hsm_config=ip.HSMProtectionConfig(
                hsm_type="yubikey", slot=1, challenge_salt=b"s" * 16, require_touch=False
            ),
        )
        returned = bytearray(b"hsm-private-key!")
        wrapped = []
        real_crypto_key = self.identity_mod.CryptoKey

        def recording_crypto_key(key_data=None, **kw):
            wrapped.append(key_data)
            return real_crypto_key(key_data=key_data, **kw)

        with mock.patch.object(
            self.identity_mod, "IdentityKeyProtectionService"
        ) as svc, mock.patch.object(
            self.identity_mod, "CryptoKey", side_effect=recording_crypto_key
        ):
            svc.return_value.decrypt_private_key.return_value = returned
            ck = self.identity_mod._decrypt_private_key(b"ct", None, protection, "alice")
        self.assertEqual(ck.get_bytes(), b"hsm-private-key!")
        self.assertEqual(len(wrapped), 1)
        _assert_wiped(self, wrapped[0], "private key returned by the protection service")


# ---------------------------------------------------------------------------
# (a) keystore_cli: master key and cached private keys are really wiped
# ---------------------------------------------------------------------------
class TestKeystoreWipesMasterKeyAndCache(unittest.TestCase):
    def setUp(self):
        from openssl_encrypt.modules import keystore_cli

        self.keystore_cli = keystore_cli
        patcher = mock.patch("argon2.low_level.hash_secret_raw", side_effect=_fast_argon2)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "ks.pqc")

    def _keystore(self):
        ks = self.keystore_cli.PQCKeystore(self.path)
        ks.create_keystore("master-pw")
        return ks

    def test_derive_key_returns_wipeable_bytearray(self):
        ks = self.keystore_cli.PQCKeystore(self.path)
        key = ks._derive_key("pw", b"\x03" * 16, self.keystore_cli.KeystoreSecurityLevel.STANDARD)
        self.assertIsInstance(key, bytearray)
        self.assertEqual(len(key), 32)
        self.assertEqual(bytes(key), _fast_argon2(b"pw", b"\x03" * 16))

    def test_derive_key_pbkdf2_fallback_returns_bytearray(self):
        ks = self.keystore_cli.PQCKeystore(self.path)
        with mock.patch.dict(sys.modules, {"argon2": None, "argon2.low_level": None}):
            key = ks._derive_key(
                "pw", b"\x03" * 16, self.keystore_cli.KeystoreSecurityLevel.STANDARD
            )
        self.assertIsInstance(key, bytearray)
        self.assertEqual(
            bytes(key),
            hashlib.pbkdf2_hmac(
                "sha256",
                b"pw",
                b"\x03" * 16,
                self.keystore_cli.PQCKeystore.SECURITY_PARAMS[
                    self.keystore_cli.KeystoreSecurityLevel.STANDARD
                ]["pbkdf2_iterations"],
                dklen=32,
            ),
        )

    def test_master_key_is_bytearray_and_zero_after_close(self):
        ks = self._keystore()
        master = ks.master_key
        self.assertIsInstance(master, bytearray)
        self.assertNotEqual(bytes(master), b"\x00" * 32)
        ks.close()
        _assert_wiped(self, master, "keystore master key")
        self.assertIsNone(ks.master_key)

    def test_cached_private_key_is_bytearray_and_zero_after_close(self):
        ks = self._keystore()
        kid = ks.add_key("ML-KEM-768", b"pub" * 4, b"priv" * 8)
        pub, priv = ks.get_key(kid)
        self.assertEqual(priv, b"priv" * 8)
        self.assertIsInstance(
            priv, bytes, "public get_key contract is unchanged (liboqs needs bytes)"
        )
        cached = ks._key_cache[kid][1]
        self.assertIsInstance(cached, bytearray)
        self.assertIsNot(cached, priv)
        ks.close()
        _assert_wiped(self, cached, "cached private key")
        self.assertEqual(ks._key_cache, {})
        self.assertEqual(priv, b"priv" * 8, "the caller's copy must not be aliased to the cache")

    def test_clear_cache_wipes_instead_of_rebinding(self):
        ks = self._keystore()
        kid = ks.add_key("ML-KEM-768", b"pub" * 4, b"priv" * 8)
        ks.get_key(kid)
        cached = ks._key_cache[kid][1]
        ks.clear_cache()
        _assert_wiped(self, cached, "cached private key after clear_cache()")
        self.assertEqual(ks._key_cache, {})
        # Cache hit after re-population still returns the right bytes.
        self.assertEqual(ks.get_key(kid)[1], b"priv" * 8)
        self.assertEqual(ks.get_key(kid)[1], b"priv" * 8)
        ks.close()

    def test_evicting_a_key_wipes_its_cached_copy(self):
        ks = self._keystore()
        kid = ks.add_key("ML-KEM-768", b"pub" * 4, b"priv" * 8)
        ks.get_key(kid)
        cached = ks._key_cache[kid][1]
        self.assertTrue(ks.remove_key(kid))
        _assert_wiped(self, cached, "cached private key after remove_key()")
        ks.close()

    def test_load_keystore_wipes_previous_cache(self):
        ks = self._keystore()
        kid = ks.add_key("ML-KEM-768", b"pub" * 4, b"priv" * 8)
        ks.save_keystore()
        ks.get_key(kid)
        cached = ks._key_cache[kid][1]
        ks.load_keystore("master-pw")
        _assert_wiped(self, cached, "cached private key after reload")
        ks.close()

    def test_wrong_password_wipes_derived_master_key(self):
        ks = self._keystore()
        ks.save_keystore()
        ks.close()
        ks2 = self.keystore_cli.PQCKeystore(self.path)
        derived = []
        real = ks2._derive_master_key

        def recording(*a, **kw):
            k = real(*a, **kw)
            derived.append(k)
            return k

        with mock.patch.object(ks2, "_derive_master_key", side_effect=recording):
            with self.assertRaises(Exception):
                ks2.load_keystore("wrong-pw")
        self.assertEqual(len(derived), 1)
        _assert_wiped(self, derived[0], "master key derived from a wrong password")
        self.assertIsNone(ks2.master_key)

    def test_change_master_password_wipes_both_old_master_keys(self):
        ks = self._keystore()
        kid = ks.add_key("ML-KEM-768", b"pub" * 4, b"priv" * 8)
        ks.save_keystore()
        first_master = ks.master_key
        derived = []
        real = ks._derive_master_key

        def recording(*a, **kw):
            k = real(*a, **kw)
            derived.append(k)
            return k

        with mock.patch.object(ks, "_derive_master_key", side_effect=recording):
            ks.change_master_password("master-pw", "new-pw")
        # change_master_password re-derives the old key (load_keystore) and the
        # new one; the original and the re-derived old key must both be wiped.
        self.assertEqual(len(derived), 2)
        _assert_wiped(self, first_master, "original master key after password change")
        _assert_wiped(self, derived[0], "re-derived old master key after password change")
        self.assertIs(ks.master_key, derived[1])
        self.assertEqual(ks.get_key(kid)[1], b"priv" * 8)
        ks.close()
        # The new keystore opens with the new password and yields the same key.
        ks3 = self.keystore_cli.PQCKeystore(self.path)
        ks3.load_keystore("new-pw")
        self.assertEqual(ks3.get_key(kid)[1], b"priv" * 8)
        ks3.close()

    def test_separate_password_key_wipes_its_kek(self):
        ks = self._keystore()
        rec = _RecordingAEAD(AESGCM)
        with mock.patch("cryptography.hazmat.primitives.ciphers.aead.AESGCM", rec):
            kid = ks.add_key(
                "ML-KEM-768", b"pub" * 4, b"priv" * 8, use_master_password=False, key_password="kp"
            )
        self.assertEqual(len(rec.keys), 1)
        _assert_wiped(self, rec.keys[0], "key-specific KEK after add_key")
        rec2 = _RecordingAEAD(AESGCM)
        with mock.patch("cryptography.hazmat.primitives.ciphers.aead.AESGCM", rec2):
            self.assertEqual(ks.get_key(kid, key_password="kp")[1], b"priv" * 8)
        _assert_wiped(self, rec2.keys[0], "key-specific KEK after get_key")
        ks.close()

    def test_dual_encryption_wipes_file_key(self):
        ks = self._keystore()
        rec = _RecordingAEAD(AESGCM)
        with mock.patch("cryptography.hazmat.primitives.ciphers.aead.AESGCM", rec):
            kid = ks.add_key(
                "ML-KEM-768",
                b"pub" * 4,
                b"priv" * 8,
                dual_encryption=True,
                file_password="fp",
            )
        # add_key: file key (dual layer) + master key (_encrypt_data). Both wiped
        # or still live as the master key -- but the file key must be zero.
        file_keys = [k for k in rec.keys if k is not ks.master_key]
        self.assertEqual(len(file_keys), 1)
        _assert_wiped(self, file_keys[0], "dual-encryption file key after add_key")
        rec2 = _RecordingAEAD(AESGCM)
        with mock.patch("cryptography.hazmat.primitives.ciphers.aead.AESGCM", rec2):
            self.assertEqual(ks.get_key(kid, file_password="fp")[1], b"priv" * 8)
        file_keys = [k for k in rec2.keys if k is not ks.master_key]
        self.assertEqual(len(file_keys), 1)
        _assert_wiped(self, file_keys[0], "dual-encryption file key after get_key")
        ks.close()

    def test_get_key_from_keystore_returns_intact_key(self):
        ks = self._keystore()
        kid = ks.add_key("ML-KEM-768", b"pub" * 4, b"priv" * 8)
        ks.save_keystore()
        ks.close()
        pub, priv = self.keystore_cli.get_key_from_keystore(self.path, kid, "master-pw", quiet=True)
        self.assertEqual((pub, priv), (b"pub" * 4, b"priv" * 8))


# ---------------------------------------------------------------------------
# (d) pqc_adapter: the shared secret handed to the derivation is wipeable
# ---------------------------------------------------------------------------
class TestPqcAdapterSharedSecretWipe(unittest.TestCase):
    ALGO = "HQC-128"

    def setUp(self):
        from openssl_encrypt.modules import pqc_adapter

        if not pqc_adapter.LIBOQS_AVAILABLE or self.ALGO not in pqc_adapter.LIBOQS_ALGORITHMS:
            self.skipTest("liboqs / HQC-128 unavailable")
        self.pqc_adapter = pqc_adapter
        self.cipher = pqc_adapter.ExtendedPQCipher(self.ALGO, quiet=True, format_version=14)
        self.assertTrue(self.cipher.use_liboqs)
        self.pub, self.priv = self.cipher.generate_keypair()

    def _record_derivation(self, cipher):
        seen = []
        real = cipher._derive_symmetric_key

        def recording(shared_secret, *a, **kw):
            seen.append(shared_secret)
            return real(shared_secret, *a, **kw)

        return seen, mock.patch.object(cipher, "_derive_symmetric_key", side_effect=recording)

    def test_encrypt_derives_from_a_wipeable_secret_and_wipes_it(self):
        seen, patcher = self._record_derivation(self.cipher)
        rec = _RecordingAEAD(AESGCM)
        with patcher, mock.patch.object(self.cipher, "AESGCM", rec):
            blob = self.cipher.encrypt(b"hello", self.pub)
        self.assertEqual(len(seen), 1)
        _assert_wiped(self, seen[0], "KEM shared secret handed to the KDF (encrypt)")
        _assert_wiped(self, rec.keys[0], "symmetric key handed to AESGCM (encrypt)")
        self.assertEqual(self.cipher.decrypt(blob, self.priv), b"hello")

    def test_decrypt_derives_from_a_wipeable_secret_and_wipes_it(self):
        blob = self.cipher.encrypt(b"hello", self.pub)
        seen, patcher = self._record_derivation(self.cipher)
        rec = _RecordingAEAD(AESGCM)
        with patcher, mock.patch.object(self.cipher, "AESGCM", rec):
            self.assertEqual(self.cipher.decrypt(blob, self.priv), b"hello")
        self.assertEqual(len(seen), 1)
        _assert_wiped(self, seen[0], "KEM shared secret handed to the KDF (decrypt)")
        _assert_wiped(self, rec.keys[0], "symmetric key handed to AESGCM (decrypt)")

    def test_derivation_input_is_not_a_fresh_bytes_copy(self):
        """The KDF must receive the secure container itself, not bytes(...)."""
        seen, patcher = self._record_derivation(self.cipher)
        with patcher:
            self.cipher.encrypt(b"hello", self.pub)
        self.assertNotIsInstance(seen[0], bytes)


# ---------------------------------------------------------------------------
# (f) file_signature: no pretend wipe of a str passphrase
# ---------------------------------------------------------------------------
class TestFileSignatureNoDeadWipe(unittest.TestCase):
    def test_cmd_sign_no_longer_calls_secure_memzero_on_a_str(self):
        from openssl_encrypt.modules import file_signature

        source = inspect.getsource(file_signature)
        self.assertFalse(
            "secure_memzero(passphrase)" in source,
            "a str passphrase cannot be wiped; the dead call must not pretend otherwise",
        )


if __name__ == "__main__":
    unittest.main()
