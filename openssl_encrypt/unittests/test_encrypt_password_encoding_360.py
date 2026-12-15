#!/usr/bin/env python3
"""
Regression test for gitlab#360 (1.4.x) — the encrypt path must not echo an
unencodable password character.

A password from ``CRYPT_PASSWORD`` containing an undecodable byte reaches
Python as a lone surrogate; the strict UTF-8 encode raised a
``UnicodeEncodeError`` whose text embeds the character and its position, and
the generic error handler printed it. ``crypt_utils.password_to_bytes`` now
encodes with ``surrogateescape`` and fails with a fixed message otherwise.
"""

import os
import subprocess
import sys
import tempfile
import unittest

from openssl_encrypt.modules.crypt_utils import password_to_bytes

TIMEOUT = 300


class TestPasswordToBytes(unittest.TestCase):
    def test_round_trips_surrogateescaped_bytes(self):
        self.assertEqual(password_to_bytes("pw\udcff"), b"pw\xff")

    def test_lone_high_surrogate_gives_a_fixed_message(self):
        with self.assertRaises(ValueError) as ctx:
            password_to_bytes("pw\ud800-secret")
        text = str(ctx.exception)
        for forbidden in ("\ud800", "ud800", "position", "secret"):
            self.assertNotIn(forbidden, text)


class TestEncryptPathDoesNotEcho(unittest.TestCase):
    def test_encrypt_with_undecodable_env_password_prints_no_character(self):
        env_bytes = {
            k.encode(): v.encode("utf-8", "surrogateescape") for k, v in os.environ.items()
        }
        env_bytes[b"CRYPT_PASSWORD"] = b"pw\xff-secret-long-enough-360"
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "p.txt")
            with open(src, "w") as f:
                f.write("x")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "openssl_encrypt.crypt",
                    "encrypt",
                    "-i",
                    src,
                    "-o",
                    os.path.join(tmp, "p.enc"),
                    "--force-password",
                    "--quiet",
                ],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=TIMEOUT,
                env=env_bytes,
            )
        err = proc.stderr.decode("utf-8", "replace")
        for forbidden in ("udcff", "position", "surrogates not allowed"):
            self.assertNotIn(forbidden, err, err)
        self.assertNotIn(b"\xff", proc.stderr)


if __name__ == "__main__":
    unittest.main()
