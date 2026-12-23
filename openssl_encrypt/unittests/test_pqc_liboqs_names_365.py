#!/usr/bin/env python3
"""
Regression tests for gitlab#365 — liboqs mechanism names and verify() errors.

``pqc_liboqs.LIBOQS_ALGORITHM_MAPPING`` mapped the ML-KEM / ML-DSA labels to
underscore names (``ML_DSA_44``) and the SLH-DSA labels to themselves; liboqs
enables only the hyphenated ML-* names and ``SPHINCS+-SHA2-*-simple``, so the
wrappers could not be constructed for those algorithms. Separately,
``pqc_signing.PQCSigner.verify`` turned every exception into ``False``, which
made a backend or mechanism error indistinguishable from a bad signature.
"""

import unittest
from unittest import mock

try:
    import oqs

    LIBOQS = True
except Exception:  # pragma: no cover
    LIBOQS = False

from openssl_encrypt.modules import pqc_signing
from openssl_encrypt.modules.pqc_liboqs import LIBOQS_ALGORITHM_MAPPING
from openssl_encrypt.modules.pqc_signing import PQCSigner, SignatureVerificationError


@unittest.skipUnless(LIBOQS, "liboqs not available")
class TestMappingNamesAreEnabledMechanisms(unittest.TestCase):
    def test_every_mapped_name_is_enabled_in_liboqs(self):
        enabled = set(oqs.get_enabled_kem_mechanisms()) | set(oqs.get_enabled_sig_mechanisms())
        for label, mech in LIBOQS_ALGORITHM_MAPPING.items():
            with self.subTest(label=label):
                self.assertIn(mech, enabled)

    def test_ml_kem_and_ml_dsa_wrappers_construct(self):
        from openssl_encrypt.modules.pqc_liboqs import PQEncapsulator, PQSigner

        kem = PQEncapsulator("ML-KEM-768", quiet=True)
        pk, sk = kem.generate_keypair()
        ct, ss = kem.encapsulate(pk)
        self.assertEqual(kem.decapsulate(ct, sk), ss)
        sig = PQSigner("ML-DSA-65", quiet=True)
        spk, ssk = sig.generate_keypair()
        self.assertTrue(sig.verify(b"m", sig.sign(b"m", ssk), spk))

    def test_slh_dsa_wrapper_constructs(self):
        from openssl_encrypt.modules.pqc_liboqs import PQSigner

        sig = PQSigner("SLH-DSA-SHA2-128F", quiet=True)
        spk, ssk = sig.generate_keypair()
        self.assertTrue(sig.verify(b"m", sig.sign(b"m", ssk), spk))


@unittest.skipUnless(LIBOQS, "liboqs not available")
class TestVerifyDistinguishesBackendErrors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = PQCSigner("ML-DSA-65", quiet=True)
        cls.pk, cls.sk = cls.signer.generate_keypair()
        cls.sig = cls.signer.sign(b"message", cls.sk)

    def test_valid_and_invalid_signatures_still_return_bool(self):
        self.assertTrue(self.signer.verify(b"message", self.sig, self.pk))
        self.assertFalse(self.signer.verify(b"other", self.sig, self.pk))
        self.assertFalse(self.signer.verify(b"message", self.sig[:-3], self.pk))
        self.assertFalse(self.signer.verify(b"message", self.sig, self.pk[:-3]))
        self.assertFalse(self.signer.verify(b"message", b"", self.pk))

    def test_over_long_public_key_is_a_bad_key_not_a_backend_error(self):
        self.assertFalse(self.signer.verify(b"message", self.sig, self.pk + b"\x00" * 8))

    def test_sign_frees_the_binding_signer(self):
        created = []
        real = pqc_signing.oqs.Signature

        class Spy(real):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                created.append(self)
                self.freed = False

            def free(self):
                self.freed = True
                super().free()

        with mock.patch.object(pqc_signing.oqs, "Signature", Spy):
            self.signer.sign(b"message", self.sk)
        self.assertTrue(created and all(s.freed for s in created))

    def test_backend_error_is_raised_not_swallowed(self):
        with mock.patch.object(
            pqc_signing.oqs, "Signature", side_effect=RuntimeError("liboqs exploded")
        ):
            with self.assertRaises(SignatureVerificationError):
                self.signer.verify(b"message", self.sig, self.pk)

    def test_backend_error_is_logged_at_warning_without_key_material(self):
        with mock.patch.object(
            pqc_signing.oqs, "Signature", side_effect=RuntimeError("liboqs exploded")
        ):
            with self.assertLogs("openssl_encrypt.modules.pqc_signing", level="WARNING") as logs:
                with self.assertRaises(SignatureVerificationError):
                    self.signer.verify(b"message", self.sig, self.pk)
        text = " ".join(r.getMessage() for r in logs.records)
        self.assertNotIn(self.pk.hex()[:16], text)
        self.assertNotIn(self.sig.hex()[:16], text)


if __name__ == "__main__":
    unittest.main()
