#!/usr/bin/env python3
"""
gitlab#343: ``DEBUG=1`` in the environment must not switch this tool into
detailed-error / raw-exception mode. ``--debug`` (``set_debug_mode(True)``)
is the only switch.

Background (2026-12-13 investigation): a generic ``DEBUG=1`` exported for an
unrelated tool silently changed SecureError messages to include the failure
details and made the secure_error_handler decorators pass raw exceptions
through, bypassing the generic-error policy that keeps an adversary from
learning which part of a decryption failed.
"""

import contextlib
import os
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_errors
from openssl_encrypt.modules.crypt_errors import (
    STANDARD_ERROR_MESSAGES,
    DecryptionError,
    ErrorCategory,
    get_debug_mode,
    is_debug_passthrough_enabled,
    reset_debug_mode,
    secure_decrypt_error_handler,
    set_debug_mode,
)
from openssl_encrypt.modules.secure_memory import SecureMemoryAllocator

GENERIC = STANDARD_ERROR_MESSAGES[ErrorCategory.DECRYPTION]
CAUSE = "the-real-cause-must-stay-hidden"


@contextlib.contextmanager
def _env(debug_value):
    """Run with DEBUG set (or unset) and WITHOUT pytest's own marker variable,
    so the production (non-test) branch of every gate is exercised."""
    environment = {k: v for k, v in os.environ.items() if k not in ("DEBUG", "PYTEST_CURRENT_TEST")}
    if debug_value is not None:
        environment["DEBUG"] = debug_value
    from openssl_encrypt.modules.crypt_errors import set_error_details

    with mock.patch.dict(os.environ, environment, clear=True):
        reset_debug_mode()
        set_error_details(False)  # the suite's conftest switches details on
        try:
            yield
        finally:
            reset_debug_mode()
            set_error_details(True)


@secure_decrypt_error_handler
def _fails():
    raise RuntimeError(CAUSE)


class TestEnvironmentVariableIsIgnored(unittest.TestCase):
    def test_get_debug_mode_ignores_env(self):
        with _env("1"):
            self.assertFalse(get_debug_mode())
            self.assertFalse(is_debug_passthrough_enabled())

    def test_secure_error_message_stays_generic(self):
        with _env("1"):
            err = DecryptionError(details=CAUSE)
        self.assertEqual(str(err), GENERIC)
        self.assertNotIn(CAUSE, str(err))

    def test_decorator_wraps_and_hides_details(self):
        with _env("1"):
            with self.assertRaises(DecryptionError) as cm:
                _fails()
        self.assertEqual(str(cm.exception), GENERIC)
        self.assertNotIn(CAUSE, str(cm.exception))

    def test_secure_memory_allocator_is_quiet(self):
        with _env("1"):
            allocator = SecureMemoryAllocator()
        self.assertFalse(allocator.debug_mode)
        self.assertTrue(allocator.quiet)

    def test_no_production_code_reads_the_variable(self):
        """The trigger is gone from the modules, not merely neutralised."""
        import glob

        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        hits = []
        for path in glob.glob(os.path.join(here, "modules", "**", "*.py"), recursive=True):
            with open(path, "r", encoding="utf-8") as fh:
                if 'environ.get("DEBUG")' in fh.read():
                    hits.append(os.path.relpath(path, here))
        self.assertEqual(hits, [])


class TestExplicitDebugFlagStillWorks(unittest.TestCase):
    def test_set_debug_mode_surfaces_details_in_message(self):
        with _env(None):
            set_debug_mode(True)
            err = DecryptionError(details=CAUSE)
            self.assertIn(CAUSE, str(err))
            self.assertTrue(get_debug_mode())

    def test_set_debug_mode_passes_raw_exception_through(self):
        with _env(None):
            set_debug_mode(True)
            with self.assertRaises(RuntimeError):
                _fails()

    def test_reset_returns_to_default(self):
        with _env(None):
            set_debug_mode(True)
            reset_debug_mode()
            self.assertFalse(get_debug_mode())
            self.assertEqual(str(DecryptionError(details=CAUSE)), GENERIC)

    def test_explicit_false_beats_everything(self):
        with _env("1"):
            set_debug_mode(False)
            self.assertFalse(get_debug_mode())
            self.assertEqual(str(DecryptionError(details=CAUSE)), GENERIC)


if __name__ == "__main__":
    unittest.main()
