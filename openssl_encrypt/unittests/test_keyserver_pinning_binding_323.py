#!/usr/bin/env python3
"""
Regression tests for gitlab#323 — keyserver client trust.

Part A — certificate pinning. ``CertPinningAdapter.cert_verify`` read
``conn.sock``; requests hands ``cert_verify`` the connection POOL before any
connection exists, so with pinning configured every request died with
``AttributeError`` (pinning was never functional). The pin is now enforced
by the urllib3 connection itself, right after the TLS handshake, against the
peer certificate of THAT connection: a wrong pin is a TLS error, a correct
pin lets the request through, and an adapter without pins is refused.

Part B — identity binding. A bundle fetched for an identifier was verified
only by its own self-signature and then cached and returned for the
identifier, even when it named a different identity; the search endpoint's
first result was taken blindly; the cache matched fingerprints by PREFIX.
Now a fetched bundle must name the requested identifier exactly (full
fingerprint, name, or email), search results are filtered the same way, the
cache matches exactly and refuses an ambiguous name/email, and the resolver
re-checks the binding before the trust prompt.
"""

import hashlib
import http.server
import json
import os
import shutil
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import requests

from openssl_encrypt.modules.key_bundle import PublicKeyBundle
from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE
from openssl_encrypt.plugins.keyserver.config import KeyserverConfig
from openssl_encrypt.plugins.keyserver.keyserver_plugin import CertPinningAdapter, KeyserverPlugin


# --------------------------------------------------------------------------
# Part A: live TLS pinning
# --------------------------------------------------------------------------
class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def log_message(self, *args):  # silence
        pass


class _ThreadingTLSServer(socketserver.ThreadingTCPServer):
    """TLS handshake per connection on a worker thread, with a timeout, so a
    stalled client cannot wedge the whole test class."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, ctx):
        self._ctx = ctx
        super().__init__(addr, handler)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(5)
        return self._ctx.wrap_socket(sock, server_side=True), addr


class _TlsServer:
    def __init__(self, tmp):
        self.cert = os.path.join(tmp, "cert.pem")
        self.key = os.path.join(tmp, "key.pem")
        try:
            self._mkcert()
        except (subprocess.CalledProcessError, OSError) as exc:
            raise unittest.SkipTest(f"cannot create a test certificate: {exc}")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        self.srv = _ThreadingTLSServer(("127.0.0.1", 0), _Handler, ctx)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        with open(self.cert) as f:
            der = ssl.PEM_cert_to_DER_cert(f.read())
        self.fingerprint = hashlib.sha256(der).hexdigest()

    def _mkcert(self):
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                self.key,
                "-out",
                self.cert,
                "-days",
                "2",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


@unittest.skipUnless(shutil.which("openssl"), "openssl binary required")
class TestCertPinningLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.server = _TlsServer(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _get(self, fingerprints):
        s = requests.Session()
        s.trust_env = False  # a runner's HTTPS_PROXY must not route localhost
        s.mount("https://", CertPinningAdapter(fingerprints))
        return s.get(f"https://localhost:{self.server.port}/x", verify=self.server.cert, timeout=5)

    def test_correct_pin_is_accepted(self):
        r = self._get([self.server.fingerprint])
        self.assertEqual(r.status_code, 200)

    def test_colon_and_uppercase_pin_forms_are_accepted(self):
        fp = self.server.fingerprint.upper()
        colon = ":".join(fp[i : i + 2] for i in range(0, len(fp), 2))
        self.assertEqual(self._get([colon]).status_code, 200)

    def test_wrong_pin_is_a_tls_error_not_a_crash(self):
        with self.assertRaises(requests.exceptions.SSLError):
            self._get(["00" * 32])

    def test_wrong_pin_among_several_still_requires_a_match(self):
        self.assertEqual(self._get(["11" * 32, self.server.fingerprint]).status_code, 200)
        with self.assertRaises(requests.exceptions.SSLError):
            self._get(["11" * 32, "22" * 32])

    def test_pin_does_not_replace_ca_verification(self):
        """A correct pin with a CA bundle that does not contain the server
        cert is still refused: pinning is additional, not a bypass."""
        s = requests.Session()
        s.trust_env = False
        s.mount("https://", CertPinningAdapter([self.server.fingerprint]))
        with self.assertRaises(requests.exceptions.SSLError):
            s.get(f"https://localhost:{self.server.port}/x", verify=True, timeout=5)

    def test_pin_refuses_an_unverified_connection(self):
        """verify=False would create a CERT_NONE pool; the pinned connection
        refuses to be pinned-only."""
        s = requests.Session()
        s.trust_env = False
        s.mount("https://", CertPinningAdapter([self.server.fingerprint]))
        with self.assertRaises(requests.exceptions.SSLError):
            s.get(f"https://localhost:{self.server.port}/x", verify=False, timeout=5)

    def test_adapter_without_pins_is_refused(self):
        with self.assertRaises(ValueError):
            CertPinningAdapter([])

    def test_pinning_enabled_without_fingerprints_fails_closed(self):
        from openssl_encrypt.plugins.keyserver.config import ConfigError

        with self.assertRaises(ConfigError):
            KeyserverConfig(
                enabled=True,
                servers=["https://localhost"],
                cache_path=Path(self.tmp) / "c3.db",
                enable_cert_pinning=True,
                cert_fingerprints=[],
            )
        cfg = KeyserverConfig(
            enabled=True, servers=["https://localhost"], cache_path=Path(self.tmp) / "c4.db"
        )
        cfg.enable_cert_pinning = True  # bypass __post_init__, as a hand-edited file would
        cfg.cert_fingerprints = None
        with self.assertRaises(ConfigError):
            KeyserverPlugin(cfg)

    def test_pin_subclasses_the_managers_existing_https_pool_class(self):
        """A SOCKS proxy manager uses its own pool classes; pinning must wrap
        them, not replace them (and must leave http alone)."""
        from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

        class CustomHTTPS(HTTPSConnectionPool):
            pass

        class CustomHTTP(HTTPConnectionPool):
            pass

        adapter = CertPinningAdapter([self.server.fingerprint])
        fake = mock.Mock()
        fake.pool_classes_by_scheme = {"http": CustomHTTP, "https": CustomHTTPS}
        adapter._pin(fake)
        self.assertIs(fake.pool_classes_by_scheme["http"], CustomHTTP)
        self.assertTrue(issubclass(fake.pool_classes_by_scheme["https"], CustomHTTPS))
        self.assertTrue(
            issubclass(
                fake.pool_classes_by_scheme["https"].ConnectionCls, CustomHTTPS.ConnectionCls
            )
        )

    def test_pin_is_idempotent_on_a_cached_manager(self):
        """requests re-uses the cached proxy manager: pinning it again must
        not stack another subclass per request."""
        from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

        adapter = CertPinningAdapter([self.server.fingerprint])
        fake = mock.Mock()
        fake.pool_classes_by_scheme = {"http": HTTPConnectionPool, "https": HTTPSConnectionPool}
        adapter._pin(fake)
        first = fake.pool_classes_by_scheme["https"]
        adapter._pin(fake)
        self.assertIs(fake.pool_classes_by_scheme["https"], first)

    def test_config_round_trip_keeps_the_pin_configuration(self):
        cfg_path = Path(self.tmp) / "keyserver.json"
        cfg = KeyserverConfig(
            enabled=True,
            servers=["https://localhost"],
            cache_path=Path(self.tmp) / "c5.db",
            enable_cert_pinning=True,
            cert_fingerprints=[self.server.fingerprint.upper()],
        )
        cfg.to_file(cfg_path)
        loaded = KeyserverConfig.from_file(cfg_path)
        self.assertTrue(loaded.enable_cert_pinning)
        self.assertEqual(loaded.cert_fingerprints, [self.server.fingerprint])

    def test_malformed_pin_is_a_configuration_error(self):
        from openssl_encrypt.plugins.keyserver.config import ConfigError

        for bad in (["aabbccdd"], ["zz" * 32], "aa" * 32, [12345]):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError):
                    KeyserverConfig(
                        enabled=True,
                        servers=["https://localhost"],
                        cache_path=Path(self.tmp) / "c6.db",
                        enable_cert_pinning=True,
                        cert_fingerprints=bad,
                    )

    def test_credential_file_paths_must_be_absolute_and_set(self):
        from openssl_encrypt.plugins.keyserver.config import ConfigError

        for field_name in ("api_token_file", "refresh_token_file", "password_file"):
            with self.subTest(field=field_name, value="relative"):
                with self.assertRaises(ConfigError):
                    KeyserverConfig(
                        enabled=True,
                        servers=["https://localhost"],
                        cache_path=Path(self.tmp) / "c8.db",
                        **{field_name: "relative/secret"},
                    )
            with self.subTest(field=field_name, value=None):
                with self.assertRaises(ConfigError):
                    KeyserverConfig(
                        enabled=True,
                        servers=["https://localhost"],
                        cache_path=Path(self.tmp) / "c9.db",
                        **{field_name: None},
                    )

    def test_cache_path_must_be_absolute_and_set(self):
        from openssl_encrypt.plugins.keyserver.config import ConfigError

        for bad in (None, "relative/cache.db"):
            with self.subTest(cache_path=bad):
                with self.assertRaises(ConfigError):
                    KeyserverConfig(enabled=True, servers=["https://localhost"], cache_path=bad)

    def test_cli_reports_a_refused_configuration_and_exits_nonzero(self):
        import argparse
        import contextlib
        import io

        from openssl_encrypt.modules import crypt_cli
        from openssl_encrypt.plugins.keyserver.config import ConfigError

        err = io.StringIO()
        with mock.patch(
            "openssl_encrypt.plugins.keyserver.KeyserverConfig.from_file",
            side_effect=ConfigError("enable_cert_pinning is set but cert_fingerprints is empty"),
        ), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                crypt_cli.handle_keyserver_command(argparse.Namespace(keyserver_action="status"))
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("cert_fingerprints is empty", err.getvalue())

    def test_pin_failure_is_a_configuration_error(self):
        from openssl_encrypt.plugins.keyserver.config import ConfigError

        adapter = CertPinningAdapter([self.server.fingerprint])
        with self.assertRaises(ConfigError):
            adapter._pin(object())

    def test_plugin_session_never_follows_redirects(self):
        cfg = KeyserverConfig(
            enabled=True, servers=["https://localhost"], cache_path=Path(self.tmp) / "c7.db"
        )
        plugin = KeyserverPlugin(cfg)
        self.assertEqual(plugin.session.max_redirects, 0)

    def test_plugin_mounts_pinning_only_when_configured(self):
        cfg = KeyserverConfig(
            enabled=True,
            servers=["https://localhost"],
            cache_path=Path(self.tmp) / "c1.db",
            enable_cert_pinning=True,
            cert_fingerprints=[self.server.fingerprint],
        )
        plugin = KeyserverPlugin(cfg)
        self.assertIsInstance(plugin.session.get_adapter("https://localhost/x"), CertPinningAdapter)
        cfg2 = KeyserverConfig(
            enabled=True, servers=["https://localhost"], cache_path=Path(self.tmp) / "c2.db"
        )
        self.assertNotIsInstance(
            KeyserverPlugin(cfg2).session.get_adapter("https://localhost/x"), CertPinningAdapter
        )


# --------------------------------------------------------------------------
# Part B: identity binding
# --------------------------------------------------------------------------
class _Resp:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


def _bundle(name, email=None):
    from openssl_encrypt.modules.identity import Identity

    return PublicKeyBundle.from_identity(Identity.generate(name, email, None))


@unittest.skipIf(not LIBOQS_AVAILABLE, "liboqs not available")
class _BindingBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = _bundle("alice", "alice@example.com")
        cls.evil = _bundle("alice-backup", "alice.backup@example.com")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = KeyserverConfig(
            enabled=True, servers=["https://ks.example"], cache_path=Path(self.tmp) / "cache.db"
        )
        self.plugin = KeyserverPlugin(self.cfg)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _serve(self, payload, status=200):
        return mock.patch.object(self.plugin.session, "get", return_value=_Resp(status, payload))


class TestFetchKeyBinding(_BindingBase):
    def test_search_result_for_another_identity_is_refused_and_not_cached(self):
        with self._serve({"keys": [self.evil.to_dict()]}):
            self.assertIsNone(self.plugin.fetch_key("alice"))
        self.assertIsNone(self.plugin.cache.get("alice"))
        self.assertIsNone(self.plugin.cache.get(self.evil.fingerprint))

    def test_matching_result_is_picked_even_when_not_first(self):
        with self._serve({"keys": [self.evil.to_dict(), self.alice.to_dict()]}):
            got = self.plugin.fetch_key("alice")
        self.assertIsNotNone(got)
        self.assertEqual(got.fingerprint, self.alice.fingerprint)

    def test_email_identifier_binds_case_insensitively(self):
        with self._serve({"keys": [self.evil.to_dict(), self.alice.to_dict()]}):
            got = self.plugin.fetch_key("Alice@Example.com")
        self.assertIsNotNone(got)
        self.assertEqual(got.fingerprint, self.alice.fingerprint)

    def test_name_identifier_is_exact_and_case_sensitive(self):
        with self._serve({"keys": [self.alice.to_dict()]}):
            self.assertIsNone(self.plugin.fetch_key("Alice"))
            self.assertIsNone(self.plugin.fetch_key("alic"))

    def test_legacy_single_key_response_is_bound_too(self):
        with self._serve({"key": self.evil.to_dict()}):
            self.assertIsNone(self.plugin.fetch_key("alice"))

    def test_fingerprint_endpoint_result_must_carry_that_fingerprint(self):
        with self._serve({"key": self.evil.to_dict()}):
            self.assertIsNone(self.plugin.fetch_key(self.alice.fingerprint))
        with self._serve({"key": self.alice.to_dict()}):
            got = self.plugin.fetch_key(self.alice.fingerprint)
        self.assertEqual(got.fingerprint, self.alice.fingerprint)

    def test_fingerprint_prefix_is_not_an_identifier(self):
        prefix = self.alice.fingerprint[:8]
        with self._serve({"keys": [self.alice.to_dict()]}):
            self.assertIsNone(self.plugin.fetch_key(prefix))


class TestFetchRequestShape(_BindingBase):
    def test_key_fetches_do_not_follow_redirects(self):
        with self._serve({"keys": [self.alice.to_dict()]}) as get:
            self.plugin.fetch_key("alice")
        self.assertIs(get.call_args.kwargs.get("allow_redirects"), False)
        self.plugin.cache.clear_all()  # otherwise the next lookup is served from cache
        with self._serve({"key": self.alice.to_dict()}) as get:
            self.plugin.fetch_key(self.alice.fingerprint)
        self.assertIs(get.call_args.kwargs.get("allow_redirects"), False)

    def test_search_candidates_are_bounded(self):
        from openssl_encrypt.plugins.keyserver import keyserver_plugin as ksmod

        many = [self.evil.to_dict()] * 200
        with self._serve({"keys": many}), mock.patch.object(
            PublicKeyBundle, "from_dict", wraps=PublicKeyBundle.from_dict
        ) as fd:
            self.assertIsNone(self.plugin.fetch_key("alice"))
        self.assertLessEqual(fd.call_count, ksmod._MAX_SEARCH_CANDIDATES)
        with self._serve({"keys": many}), mock.patch.object(
            PublicKeyBundle, "from_dict", wraps=PublicKeyBundle.from_dict
        ) as fd:
            self.plugin.search_keys("alice")
        self.assertLessEqual(fd.call_count, ksmod._MAX_SEARCH_CANDIDATES)


class TestCacheBinding(_BindingBase):
    def test_cache_matches_fingerprint_exactly_not_by_prefix(self):
        self.plugin.cache.put(self.alice)
        self.assertIsNotNone(self.plugin.cache.get(self.alice.fingerprint))
        self.assertIsNone(self.plugin.cache.get(self.alice.fingerprint[:11]))

    def test_cache_refuses_an_ambiguous_name(self):
        twin = _bundle("alice", "other@example.com")  # same name, different key
        self.plugin.cache.put(self.alice)
        self.plugin.cache.put(twin)
        self.assertIsNone(self.plugin.cache.get("alice"))
        # the unambiguous lookups still work
        self.assertEqual(
            self.plugin.cache.get("alice@example.com").fingerprint, self.alice.fingerprint
        )
        self.assertEqual(self.plugin.cache.get(twin.fingerprint).fingerprint, twin.fingerprint)

    def test_cached_bundle_for_another_identity_is_not_returned(self):
        """Defence in depth: a row stored under a name that is not the bundle's
        own (an older cache) must not satisfy a lookup for that name."""
        self.plugin.cache.put(self.evil)
        import sqlite3

        with sqlite3.connect(self.cfg.cache_path) as conn:
            conn.execute(
                "UPDATE cache SET name = 'alice' WHERE fingerprint = ?", (self.evil.fingerprint,)
            )
        self.assertIsNone(self.plugin.cache.get("alice"))


class TestResolverBinding(_BindingBase):
    def test_resolver_refuses_a_bundle_for_another_identity_before_the_trust_prompt(self):
        from openssl_encrypt.modules.identity import IdentityStore
        from openssl_encrypt.modules.key_resolver import KeyNotFoundError, KeyResolver

        store = IdentityStore(base_path=Path(self.tmp) / "store")
        plugin = mock.Mock()
        plugin.fetch_key.return_value = self.evil
        prompted = []

        def trust(bundle):
            prompted.append(bundle)
            return True

        resolver = KeyResolver(store, plugin, trust_callback=trust)
        with self.assertRaises(KeyNotFoundError):
            resolver.resolve("alice")
        self.assertEqual(prompted, [], "trust prompt must not be shown for a mismatched bundle")
        self.assertIsNone(store.get_by_name("alice-backup", load_private_keys=False))


if __name__ == "__main__":
    unittest.main()
