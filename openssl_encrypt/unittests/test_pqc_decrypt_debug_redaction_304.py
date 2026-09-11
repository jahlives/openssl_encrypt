#!/usr/bin/env python3
"""
Regression test for gitlab#304 security-review finding 4: ``PQCipher.decrypt``
logged the first 50 raw bytes of the ciphertext payload at DEBUG level,
unconditionally and outside the ``debug_secret()`` redaction chokepoint.
Plain ``--debug`` sets the root logger to DEBUG (and feeds the GUI's persistent
debug log), and for legacy TESTDATA-form payloads those bytes contain the
plaintext. The head must only be logged when debug mode is on, and then only
through ``debug_secret``.
"""

import logging
import unittest

from openssl_encrypt.modules import pqc

_MARKER = b"RAW-PAYLOAD-MARKER-304"


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


class _NonKem:
    """Minimal stand-in: _decrypt_impl() must bail with ValueError right after
    the logging under test, before touching any KEM state."""

    is_kem = False
    algorithm_name = "stub"

    def __init__(self, debug):
        self.debug = debug


class TestPqcDecryptDebugRedaction(unittest.TestCase):
    def _run(self, debug):
        logger = logging.getLogger(pqc.__name__)
        handler = _Capture()
        old_level = logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        try:
            with self.assertRaises(ValueError):
                pqc.PQCipher._decrypt_impl(_NonKem(debug), _MARKER + b"\x00" * 40, b"k")
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)
        return "\n".join(handler.messages)

    def test_no_payload_bytes_logged_without_debug(self):
        out = self._run(debug=False)
        self.assertNotIn(_MARKER.decode(), out)
        self.assertNotIn("starts with", out)

    def test_debug_mode_logs_redacted_head_only(self):
        out = self._run(debug=True)
        self.assertNotIn(_MARKER.decode(), out)
        self.assertNotIn(_MARKER.hex(), out)
        self.assertIn("<redacted", out)


if __name__ == "__main__":
    unittest.main()
