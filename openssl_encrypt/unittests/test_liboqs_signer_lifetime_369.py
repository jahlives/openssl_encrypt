#!/usr/bin/env python3
"""
Regression tests for gitlab#369 — liboqs ``Signature`` objects that hold a
secret key are freed exactly once, and the registry no longer pretends to wipe
a bytes copy.

``PQCSigner.generate_keypair`` and the registry classes' ``generate_keypair``
created an ``oqs.Signature``, exported the secret key and never ``free()``'d
it; liboqs-python has no ``__del__``, so the ctypes buffer holding the raw
private key was never cleansed. The long-lived registry ``self._signer`` is a
verifier and must never hold a secret key. ``free()`` is not idempotent in the
binding, so "exactly once" is the property that matters.
"""

import inspect
import unittest
from unittest import mock

try:
    import oqs

    LIBOQS = True
except Exception:  # pragma: no cover
    LIBOQS = False

from openssl_encrypt.modules import pqc_signing
from openssl_encrypt.modules.registry import signature_registry as reg

REGISTRY_CLASSES = (
    reg.MLDSA44,
    reg.MLDSA65,
    reg.MLDSA87,
    reg.SLHDSASHA2128F,
    reg.SLHDSASHA2192F,
    reg.SLHDSASHA2256F,
    reg.FNDSA512,
    reg.FNDSA1024,
    reg.MAYO1,
    reg.MAYO3,
    reg.MAYO5,
    reg.CROSS128,
    reg.CROSS192,
    reg.CROSS256,
)


class _Spy:
    """Wrap oqs.Signature so every instance records its algorithm and free() count."""

    def __init__(self):
        self.instances = []
        real = oqs.Signature
        spy = self

        class Spied(real):
            def __init__(self, alg_name, *a, **kw):
                super().__init__(alg_name, *a, **kw)
                self.alg_name_seen = alg_name
                self.free_calls = 0
                spy.instances.append(self)

            def free(self):
                self.free_calls += 1
                super().free()

        self.cls = Spied


@unittest.skipUnless(LIBOQS, "liboqs not available")
class TestSignerObjectsAreFreed(unittest.TestCase):
    def test_pqc_signer_keypair_and_size_queries_free_the_binding_object_exactly_once(self):
        spy = _Spy()
        with mock.patch.object(pqc_signing.oqs, "Signature", spy.cls):
            signer = pqc_signing.PQCSigner("ML-DSA-65", quiet=True)
            signer.generate_keypair()
            signer.get_signature_size()
            signer.get_public_key_size()
            signer.get_private_key_size()
        self.assertGreaterEqual(len(spy.instances), 4)
        self.assertEqual([i.free_calls for i in spy.instances], [1] * len(spy.instances))

    def test_registry_keypair_uses_a_freed_throwaway_object_not_the_verifier(self):
        spy = _Spy()
        with mock.patch.object(reg.oqs, "Signature", spy.cls):
            alg = reg.MLDSA65()
            verifier = alg._signer
            pub, sec = alg.generate_keypair()
        keygens = [i for i in spy.instances if i is not verifier]
        self.assertEqual(len(keygens), 1)
        self.assertEqual(keygens[0].free_calls, 1)
        self.assertEqual(verifier.free_calls, 0, "the long-lived verifier stays usable")
        self.assertFalse(
            hasattr(verifier, "secret_key"), "the verifier must never hold a secret key"
        )
        self.assertIsInstance(sec, reg.SecureBytes)
        sig = alg.sign(b"m", sec)
        self.assertTrue(alg.verify(b"m", sig, pub))

    def test_keygen_object_is_freed_exactly_once_when_export_fails(self):
        spy = _Spy()
        with mock.patch.object(reg.oqs, "Signature", spy.cls):
            alg = reg.MLDSA44()
            with mock.patch.object(spy.cls, "export_secret_key", side_effect=RuntimeError("x")):
                with self.assertRaises(RuntimeError):
                    alg.generate_keypair()
        keygens = [i for i in spy.instances if i is not alg._signer]
        self.assertEqual([k.free_calls for k in keygens], [1])

    def test_every_registry_class_uses_one_algorithm_name_everywhere(self):
        """init, keygen and sign must build the binding with the same literal."""
        seen_any = False
        enabled = set(oqs.get_enabled_sig_mechanisms())
        for cls in REGISTRY_CLASSES:
            if not cls.is_available():
                continue
            spy = _Spy()
            with mock.patch.object(reg.oqs, "Signature", spy.cls):
                try:
                    alg = cls()
                except (oqs.MechanismNotSupportedError, oqs.MechanismNotEnabledError):
                    continue  # this liboqs build lacks the mechanism
                seen_any = True
                self.assertIn(alg._alg_name, enabled, cls.__name__)
                pub, sec = alg.generate_keypair()
                alg.sign(b"m", sec)
            names = {i.alg_name_seen for i in spy.instances}
            self.assertEqual(names, {alg._alg_name}, cls.__name__)
            self.assertEqual(len(spy.instances), 3, cls.__name__)
            self.assertEqual([i.free_calls for i in spy.instances], [0, 1, 1], cls.__name__)
            # the declared sizes match the mechanism actually bound (a wrong but
            # valid name would be a silent security-level change)
            details = spy.instances[0].details
            self.assertEqual(details["length_public_key"], cls.info().public_key_size)
            # (signature sizes are variable for FN-DSA and some declared secret-key
            # sizes differ from liboqs' encoding -- tracked separately; the public
            # key size is the unambiguous parameter-set check)
        self.assertTrue(seen_any)

    def test_close_frees_the_verifier_exactly_once(self):
        spy = _Spy()
        with mock.patch.object(reg.oqs, "Signature", spy.cls):
            alg = reg.MLDSA44()
            verifier = alg._signer
            alg.close()
            alg.close()
            alg.__del__()
        self.assertEqual(verifier.free_calls, 1)
        with self.assertRaises(RuntimeError):
            alg.verify(b"m", b"s", b"p")

    def test_context_manager_closes(self):
        spy = _Spy()
        with mock.patch.object(reg.oqs, "Signature", spy.cls):
            with reg.MLDSA44() as alg:
                verifier = alg._signer
                self.assertEqual(verifier.free_calls, 0)
        self.assertEqual(verifier.free_calls, 1)

    def test_registry_covers_every_signature_class(self):
        classes = {
            c
            for c in vars(reg).values()
            if isinstance(c, type)
            and issubclass(c, reg.SignatureBase)
            and c is not reg.SignatureBase
        }
        self.assertEqual(classes, set(REGISTRY_CLASSES))

    def test_liboqs_decapsulate_frees_exactly_once_on_error(self):
        from openssl_encrypt.modules import pqc_liboqs

        kem_cls = pqc_liboqs.oqs.KeyEncapsulation
        frees = []

        class Boom(kem_cls):
            def decap_secret(self, ct):
                raise RuntimeError("native failure")

            def free(self):
                frees.append(self)
                super().free()

        enc = pqc_liboqs.PQEncapsulator(pqc_liboqs.PQAlgorithm.ML_KEM_768, quiet=True)
        pub, sec = enc.generate_keypair()
        ct, _ss = enc.encapsulate(pub)
        with mock.patch.object(pqc_liboqs.oqs, "KeyEncapsulation", Boom):
            with self.assertRaises(RuntimeError):
                enc.decapsulate(ct, sec)
        self.assertEqual(len(frees), 1)


class TestRegistrySource(unittest.TestCase):
    """Source facts that hold with or without liboqs installed."""

    def test_registry_has_one_literal_per_class(self):
        src = inspect.getsource(reg)
        self.assertNotIn("secure_memzero(bytearray(secret_key_bytes))", src)
        # every oqs.Signature(...) in the registry takes the class's recorded
        # name (directly, or as the shared signing helper's alg_name argument,
        # gitlab#381) -- never a second string literal that could drift
        import re

        self.assertEqual(re.findall(r"oqs\.Signature\(\s*[\"']", src), [])
        self.assertEqual(
            src.count("oqs.Signature("),
            src.count("oqs.Signature(self._alg_name") + src.count("oqs.Signature(alg_name"),
        )
        self.assertNotIn("secure_memzero", src, "dead import removed (review B5)")


if __name__ == "__main__":
    unittest.main()
