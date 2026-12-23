#!/usr/bin/env python3
"""
Regression tests for gitlab#304 security-review finding 4: ``PQCipher``'s
decrypt path logged the first bytes of the ciphertext payload (and of the
encapsulated key) at DEBUG level outside the ``debug_secret()`` redaction
chokepoint. Plain ``--debug`` sets the root logger to DEBUG and feeds the
desktop GUI's persistent debug log, so ciphertext/key material reached logs
in the clear (on the 1.4.x line, which still reads the legacy simulation
payload format, those bytes can even be plaintext). Payload heads must only
be logged in debug mode, and then only through ``debug_secret``.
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
    """Source-level pin (AST walk of pqc.py). Rejected, anywhere in the module:

    * an f-string field whose expression contains a subscript/slice of
      anything (``{data[:50]}``, ``{key[:n].hex()}``);
    * an f-string field whose expression references a secret-named identifier
      in any form (``{shared_secret}``, ``{private_key.hex()}``,
      ``{str(pepper)}``);
    * a non-f-string logging/printing sink (``logger.*``, ``print``,
      ``eprint``) whose arguments do the same (``logger.debug("%s", key[:8])``,
      ``print(dek)``).

    Exempt: ``len(...)``/``type(...)`` of anything and ``debug_secret(...)``
    (the chokepoint), plus identifiers that only carry a size/length/count.
    Every such value goes through debug_secret(). This catches the sites a
    behavioural test cannot reach without a real KEM.
    """

    _SECRET_NAME = re.compile(
        r"(key|secret|password|passphrase|plaintext|ciphertext|encrypted_data|"
        r"encapsulated|nonce|salt|token|seed|pepper|dek|kek|master|derived|material)",
        re.IGNORECASE,
    )
    _BENIGN_SUFFIX = re.compile(r"_(size|len|length|count)$", re.IGNORECASE)
    _EXEMPT_CALLS = {"len", "type", "debug_secret"}
    _SINKS = {"print", "eprint"}

    @classmethod
    def _is_exempt_call(cls, node):
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in cls._EXEMPT_CALLS
        )

    @classmethod
    def _offending(cls, expr):
        """True if the expression exposes a subscript or a secret-named value."""
        if cls._is_exempt_call(expr):
            return False
        for sub in ast.walk(expr):
            if cls._is_exempt_call(sub):
                continue
            if isinstance(sub, ast.Subscript):
                return True
            if isinstance(sub, (ast.Name, ast.Attribute)):
                ident = sub.id if isinstance(sub, ast.Name) else sub.attr
                if cls._SECRET_NAME.search(ident) and not cls._BENIGN_SUFFIX.search(ident):
                    return True
        return False

    @classmethod
    def _is_sink(cls, call):
        func = call.func
        if isinstance(func, ast.Name):
            return func.id in cls._SINKS
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            return func.value.id in {"logger", "log", "logging"}
        return False

    @classmethod
    def _offenders(cls, src):
        found = []
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.JoinedStr):
                for part in node.values:
                    if isinstance(part, ast.FormattedValue) and cls._offending(part.value):
                        found.append(ast.unparse(part.value))
            elif isinstance(node, ast.Call) and cls._is_sink(node):
                for arg in list(node.args) + [kw.value for kw in node.keywords]:
                    if isinstance(arg, (ast.JoinedStr, ast.Constant)):
                        continue  # f-strings are handled above; literals are fine
                    if cls._offending(arg):
                        found.append(ast.unparse(arg))
        return found

    def test_scan_reads_real_source(self):
        self.assertTrue(pqc.__file__.endswith(".py"), pqc.__file__)
        with open(pqc.__file__, "r", encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("debug_secret(", src)

    def test_no_subscript_or_secret_named_values_reach_logs(self):
        with open(pqc.__file__, "r", encoding="utf-8") as fh:
            src = fh.read()
        self.assertEqual(self._offenders(src), [])

    def test_scanner_catches_original_and_wrapped_forms(self):
        sample = (
            'logger.debug(f"head: {encrypted_data[:50]}")\n'
            'logger.debug(f"hex: {encapsulated_key[:20].hex()}")\n'
            'logger.debug(f"whole: {shared_secret}")\n'
            'logger.debug(f"wrapped: {private_key.hex()} {str(pepper)}")\n'
            'logger.debug("lazy: %s", encrypted_data[:50])\n'
            "print(dek)\n"
            'eprint(f"var: {data[:n]}")\n'
        )
        self.assertEqual(len(self._offenders(sample)), 8)

    def test_scanner_accepts_sanctioned_forms(self):
        sample = (
            'logger.debug(f"ok: {len(encrypted_data)} {self.algorithm_name} {kem_ciphertext_size}")\n'
            'logger.debug(debug_secret("head", encrypted_data[:50]))\n'
            "logger.debug(f\"{debug_secret('k', private_key)} {shared_secret_len} {type(key)}\")\n"
            'logger.debug("plain literal only")\n'
            'print("count", key_count)\n'
        )
        self.assertEqual(self._offenders(sample), [])


if __name__ == "__main__":
    unittest.main()
