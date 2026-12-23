"""Conftest for keyserver plugin tests."""

import pytest


def pytest_addoption(parser):
    parser.addoption(
        "--live-server",
        action="store",
        default=None,
        help="Keyserver URL for live connectivity tests",
    )


@pytest.fixture
def live_server(request):
    url = request.config.getoption("--live-server")
    if url is None:
        pytest.skip("--live-server not provided")
    return url


@pytest.fixture(autouse=True)
def _keyserver_data_dir_is_the_temp_root():
    """gitlab#377 test seam.

    ``KeyserverConfig.validate()`` and the ``clear_*`` helpers refuse a
    credential path outside the keyserver data directory. The tests here build
    their configs under pytest's ``tmp_path``, so for the duration of each test
    any path under the system temp root is accepted. Production code is unchanged;
    tests of the containment rule itself patch the helper to a narrower root.
    """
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
