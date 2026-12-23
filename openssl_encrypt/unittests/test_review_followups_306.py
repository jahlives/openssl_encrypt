#!/usr/bin/env python3
"""
Hardening follow-ups from the security review of FORMAT.md 1.2 (gitlab#306).

1. An independent-path KDF entry with ``enabled: true`` and ``rounds: 0`` used
   to fall off the rounds loop in ``compute_kdf_independent`` and crash with an
   internal ``UnboundLocalError`` from attacker-controlled metadata; it must be
   a clean ``ValidationError`` (FORMAT.md §5.1: a reader MUST reject it).
2. The USB project-copy filter excludes private keys by suffix at every depth;
   the raw test key ``*_private.bin`` added with FORMAT.md 1.2 must be covered
   by that second layer too, not only by the ``unittests`` directory rule.
"""

import unittest

from openssl_encrypt.modules.crypt_errors import ValidationError


class TestIndependentPathZeroRoundsRejected(unittest.TestCase):
    def test_argon2_zero_rounds_is_a_validation_error(self):
        from openssl_encrypt.modules.crypt_core import compute_kdf_independent

        with self.assertRaises(ValidationError):
            compute_kdf_independent(
                b"\x00" * 32,
                b"\x01" * 16,
                "argon2",
                {"enabled": True, "rounds": 0, "time_cost": 1, "memory_cost": 8, "parallelism": 1},
                32,
                quiet=True,
            )

    def test_randomx_zero_rounds_is_a_validation_error(self):
        from openssl_encrypt.modules.crypt_core import compute_kdf_independent

        with self.assertRaises(ValidationError):
            compute_kdf_independent(
                b"\x00" * 32,
                b"\x01" * 16,
                "randomx",
                {"enabled": True, "rounds": 0, "mode": "light"},
                32,
                quiet=True,
            )


class TestUsbCopyFilterCoversRawTestKeys(unittest.TestCase):
    def test_private_bin_suffix_is_excluded(self):
        from openssl_encrypt.modules.portable_media.usb_creator import USBDriveCreator

        ignored = USBDriveCreator._project_copy_ignore(
            "format_spec", ["recipient_kem_private.bin", "recipient_kem_public.bin", "plain.txt"]
        )
        self.assertIn("recipient_kem_private.bin", ignored)
        self.assertNotIn("plain.txt", ignored)


if __name__ == "__main__":
    unittest.main()
