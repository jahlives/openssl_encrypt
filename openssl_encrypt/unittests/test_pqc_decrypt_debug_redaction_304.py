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

import ast
import logging
import re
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


class TestNoRawBufferValuesInPqcLogging(unittest.TestCase):
    """Source-level pin (AST walk of pqc.py): no f-string may interpolate a
    subscript/slice of anything (``{data[:50]}``, ``{key[:n].hex()}``) nor a
    bare secret-named value (``{shared_secret}``, ``{private_key}``). Every
    such value goes through debug_secret(). This catches the sites a
    behavioural test cannot reach without a real KEM."""

    _SECRET_NAME = re.compile(
        r"(key|secret|password|passphrase|plaintext|ciphertext|encrypted_data|"
        r"encapsulated|nonce|salt|token|seed)",
        re.IGNORECASE,
    )
    _BENIGN_SUFFIX = re.compile(r"_(size|len|length|count|name|id|type|error)$", re.IGNORECASE)

    @classmethod
    def _offenders(cls, src):
        found = []
        for node in ast.walk(ast.parse(src)):
            if not isinstance(node, ast.JoinedStr):
                continue
            for part in node.values:
                if not isinstance(part, ast.FormattedValue):
                    continue
                expr = part.value
                text = ast.unparse(expr)
                if any(isinstance(sub, ast.Subscript) for sub in ast.walk(expr)):
                    found.append(text)
                    continue
                if isinstance(expr, (ast.Name, ast.Attribute)):
                    ident = expr.id if isinstance(expr, ast.Name) else expr.attr
                    if cls._SECRET_NAME.search(ident) and not cls._BENIGN_SUFFIX.search(ident):
                        found.append(text)
        return found

    def test_scan_reads_real_source(self):
        self.assertTrue(pqc.__file__.endswith(".py"), pqc.__file__)
        with open(pqc.__file__, "r", encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("debug_secret(", src)

    def test_no_subscript_or_secret_named_interpolations(self):
        with open(pqc.__file__, "r", encoding="utf-8") as fh:
            src = fh.read()
        self.assertEqual(self._offenders(src), [])

    def test_scanner_catches_the_original_sites(self):
        sample = (
            'logger.debug(f"head: {encrypted_data[:50]}")\n'
            'logger.debug(f"hex: {encapsulated_key[:20].hex()}")\n'
            'logger.debug(f"whole: {shared_secret}")\n'
            'logger.debug(f"ok: {len(encrypted_data)} {self.algorithm_name} {kem_ciphertext_size}")\n'
        )
        self.assertEqual(len(self._offenders(sample)), 3)


if __name__ == "__main__":
    unittest.main()
