"""
Unit tests for CertPinningAdapter (gitlab#323 design).

The pin is enforced by the urllib3 connection class installed on the pool
manager, not by ``HTTPAdapter.cert_verify`` (which requests calls with the
connection pool before any connection exists). The live-TLS behaviour is
covered by ``openssl_encrypt/unittests/test_keyserver_pinning_binding_323.py``;
these tests cover construction and pool-class installation.
"""

import ssl
from unittest.mock import Mock, patch

import pytest
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

from openssl_encrypt.plugins.keyserver.keyserver_plugin import CertPinningAdapter

FP_A = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
FP_B = "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00"


class TestCertPinningAdapter:
    def test_adapter_initialization_normalises_pins(self):
        colon = ":".join(FP_A[i : i + 2] for i in range(0, 64, 2)).upper()
        adapter = CertPinningAdapter([colon, FP_B])
        assert adapter.expected_fingerprints == sorted([FP_A, FP_B])

    def test_adapter_initialization_empty_list_is_refused(self):
        with pytest.raises(ValueError):
            CertPinningAdapter([])

    @pytest.mark.parametrize("bad", ["aabbccdd", "zz" * 32, "", "aa:bb"])
    def test_adapter_initialization_rejects_malformed_pins(self, bad):
        with pytest.raises(ValueError):
            CertPinningAdapter([bad])

    def test_init_poolmanager_requires_certificates_and_installs_pinned_pool(self):
        adapter = CertPinningAdapter([FP_A])
        captured = {}

        def capture_init(self_, *args, **kwargs):
            captured.update(kwargs)
            self_.poolmanager = Mock()
            self_.poolmanager.pool_classes_by_scheme = {
                "http": HTTPConnectionPool,
                "https": HTTPSConnectionPool,
            }

        with patch.object(CertPinningAdapter.__bases__[0], "init_poolmanager", capture_init):
            adapter.init_poolmanager(connections=10)
        assert captured.get("cert_reqs") == ssl.CERT_REQUIRED
        https_cls = adapter.poolmanager.pool_classes_by_scheme["https"]
        assert issubclass(https_cls, HTTPSConnectionPool)
        assert https_cls is not HTTPSConnectionPool
        assert adapter.poolmanager.pool_classes_by_scheme["http"] is HTTPConnectionPool

    def test_pin_preserves_a_custom_https_pool_class(self):
        class CustomHTTPS(HTTPSConnectionPool):
            pass

        adapter = CertPinningAdapter([FP_A])
        manager = Mock()
        manager.pool_classes_by_scheme = {"http": HTTPConnectionPool, "https": CustomHTTPS}
        adapter._pin(manager)
        assert issubclass(manager.pool_classes_by_scheme["https"], CustomHTTPS)

    def test_pin_fails_closed_without_the_hook(self):
        from openssl_encrypt.plugins.keyserver.config import ConfigError

        adapter = CertPinningAdapter([FP_A])
        with pytest.raises(ConfigError):
            adapter._pin(object())

    def test_cert_verify_is_not_overridden(self):
        """The former override was the bug: requests passes the connection
        pool to cert_verify, so pinning there could never work."""
        assert "cert_verify" not in CertPinningAdapter.__dict__
