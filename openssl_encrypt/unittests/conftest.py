#!/usr/bin/env python3
"""
Shared pytest fixtures for the openssl_encrypt unit-test suite.

Provides per-test isolation for process-global state that would otherwise leak
between tests sharing a pytest-xdist worker process.
"""

import os

import pytest

from openssl_encrypt.modules.crypt_errors import set_debug_mode, set_error_details
from openssl_encrypt.modules.debug_redaction import set_show_secrets

# gitlab#338: production code no longer looks at PYTEST_CURRENT_TEST. What the
# suite needs from it is requested explicitly here: error messages that carry
# their details (the assertions read them), and the named opt-in of the
# keyserver trust callback used by tests (inherited by CLI subprocesses).
set_error_details(True)
os.environ.setdefault("OPENSSL_ENCRYPT_TESTING", "1")


@pytest.fixture(autouse=True)
def _reset_debug_mode():
    """Reset process-global debug state to a clean baseline before each test.

    ``crypt_cli`` calls ``set_debug_mode(True)`` on the ``--debug`` path, enabling
    raw-exception passthrough for the lifetime of the process. xdist reuses a
    worker process across tests, so without this reset that state leaks: a later
    test sees passthrough enabled and ``secure_error_handler`` re-raises raw
    exceptions instead of translating them, producing order-dependent failures
    (e.g. ``TestCryptErrorsFixes``). Forcing passthrough off before each test
    guarantees a deterministic baseline regardless of run order; tests that need
    passthrough enable it themselves within the test body.

    The same applies to the ``--unsafe-show-secrets`` cleartext opt-in
    (``debug_redaction._show_secrets``): a leaked True would silently disable
    secret redaction for every later test on the worker, so force it back to
    the safe default too.
    """
    set_debug_mode(False)
    set_show_secrets(False)
    set_error_details(True)
    yield


@pytest.fixture(autouse=True)
def _keyserver_data_dir_is_the_temp_root(request):
    """gitlab#377 test seam, keyserver test modules only.

    ``KeyserverConfig.validate()`` and the ``clear_*`` helpers refuse a
    credential path outside the keyserver data directory; the keyserver CLI
    tests build their configs under ``tempfile.mkdtemp()``, so for those tests
    any path under the system temp root is accepted. Scoped by module name so the
    keyserver package (and ``requests``) is not imported for unrelated tests.
    """
    if "test_keyserver" not in request.node.nodeid:
        yield
        return
    import os
    import tempfile
    from pathlib import Path
    from unittest import mock

    from openssl_encrypt.plugins.keyserver import config as ks_config

    strict = ks_config._require_inside_data_dir
    temp_root = os.path.realpath(tempfile.gettempdir())

    def _relaxed(path, attr):
        parent = os.path.realpath(Path(path).expanduser().parent)
        if os.path.commonpath([temp_root, parent]) == temp_root:
            return
        strict(path, attr)  # default (HOME-based) paths still take the real check

    with mock.patch.object(ks_config, "_require_inside_data_dir", _relaxed):
        yield
