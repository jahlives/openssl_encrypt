#!/usr/bin/env python3
"""
gitlab#318 (GHSA-g775-3c2p-qpcp): detached-signature verification must bind
to the FULL primary-key fingerprint with exact equality.

``verify_detached`` accepted ``expected_fingerprint`` when either value was a
suffix of the other, and ``TrustAnchor`` documented 16-character key ids as
acceptable. A 64-bit key id is a tractable collision target: an attacker who
grinds a key whose fingerprint ends in a trusted anchor's short id gets a
GOODSIG/VALIDSIG that passes the anchor check -- for plugin signatures AND for
the source-integrity manifest, which share the verifier. Enrollment had
already been made exact (gitlab#136); verification now is too.

The pure comparison is unit-tested here; the gpg round trip stays in the
integration suites (test_plugin_signing.py, test_source_integrity.py).
"""

import os
import unittest

from openssl_encrypt.integrity import gpg_runner
from openssl_encrypt.integrity.gpg_runner import _fingerprint_matches

FPR = "D269D6A5D6D7CE52CE1FC71DC2DF29059ED65043"  # 40 hex chars (v4)
FPR_V5 = "A" * 64
HERE = os.path.dirname(os.path.abspath(__file__))


class TestFingerprintMatches(unittest.TestCase):
    def test_exact_full_match(self):
        self.assertTrue(_fingerprint_matches(FPR, FPR))
        self.assertTrue(_fingerprint_matches(FPR_V5, FPR_V5))

    def test_case_and_spacing_are_normalised(self):
        spaced = " ".join(FPR[i : i + 4] for i in range(0, 40, 4)).lower()
        self.assertTrue(_fingerprint_matches(spaced, FPR))
        self.assertTrue(_fingerprint_matches(FPR, spaced))

    def test_short_key_id_suffix_is_rejected(self):
        for n in (8, 16, 32, 39):
            with self.subTest(suffix_len=n):
                self.assertFalse(_fingerprint_matches(FPR[-n:], FPR))
                self.assertFalse(_fingerprint_matches(FPR, FPR[-n:]))

    def test_prefix_and_superstring_are_rejected(self):
        self.assertFalse(_fingerprint_matches(FPR[:16], FPR))
        self.assertFalse(_fingerprint_matches("00" + FPR, FPR))
        self.assertFalse(_fingerprint_matches(FPR, FPR + "00"))

    def test_malformed_values_are_rejected(self):
        for bad in ("", None, "not-hex" * 6, FPR[:-1] + "G", 12345):
            with self.subTest(bad=bad):
                self.assertFalse(_fingerprint_matches(bad, FPR))
                self.assertFalse(_fingerprint_matches(FPR, bad))

    def test_equal_but_short_values_are_rejected(self):
        """Two matching 16-char ids are still not a full-fingerprint binding."""
        short = FPR[-16:]
        self.assertFalse(_fingerprint_matches(short, short))

    def test_verify_detached_has_no_suffix_tolerance_left(self):
        src = open(gpg_runner.__file__, encoding="utf-8").read()
        self.assertNotIn("endswith(exp)", src)
        self.assertNotIn("exp.endswith(got)", src)
        self.assertIn("_fingerprint_matches(", src)

    def test_verify_detached_rejects_a_short_expected_fingerprint(self):
        """Through the real status-parsing path, with gpg mocked (as in
        test_gpg_verify_revoked_expired_232)."""
        import subprocess
        from unittest import mock

        status = (
            "[GNUPG:] GOODSIG DEADBEEF signer\n"
            f"[GNUPG:] VALIDSIG {FPR} 2026-01-01 1767225600 0 4 0 22 8 00 {FPR}\n"
        ).encode()

        def fake_run(args, home, stdin):
            if "--import" in args:
                return subprocess.CompletedProcess(["gpg"], 0, b"", b"")
            return subprocess.CompletedProcess(["gpg"], 0, status, b"")

        def verify(expected):
            with mock.patch.object(gpg_runner, "_resolve_gpg", return_value="gpg"):
                with mock.patch.object(gpg_runner, "_run", side_effect=fake_run):
                    return gpg_runner.verify_detached(
                        b"d", b"s", public_key=b"p", expected_fingerprint=expected
                    )

        self.assertTrue(verify(FPR).good)
        self.assertTrue(verify(FPR.lower()).good)
        short = verify(FPR[-16:])
        self.assertFalse(short.good)
        self.assertIn("exact match required", short.summary)
        self.assertIn("<malformed expected fingerprint>", short.summary)

    def test_trust_anchor_docs_no_longer_allow_short_ids(self):
        from openssl_encrypt.modules.plugin_system import plugin_signature

        self.assertNotIn("16-char", plugin_signature.TrustAnchor.__doc__ or "")


if __name__ == "__main__":
    unittest.main()
