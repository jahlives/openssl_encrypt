"""Regression tests for the gitlab#381 residuals (final 1.4.10 backlog, group G4)."""

import contextlib
import gzip
import http.server
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import requests

from openssl_encrypt.modules import asymmetric_core, crypt_cli
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.plugins.keyserver import config as ks_config
from openssl_encrypt.plugins.keyserver import keyserver_plugin as ksmod
from openssl_encrypt.plugins.keyserver.cache import CacheError, KeyserverCache
from openssl_encrypt.plugins.keyserver.config import ConfigError, KeyserverConfig

try:
    from openssl_encrypt.modules import interop
    from openssl_encrypt.modules.interop import age as _age
except ImportError:  # 1.4.x has no interop package
    interop = None

try:
    import oqs  # noqa: F401

    from openssl_encrypt.modules import pqc_liboqs
    from openssl_encrypt.modules.registry import kem_registry, signature_registry

    HAVE_OQS = bool(pqc_liboqs.LIBOQS_AVAILABLE)
except Exception:  # pragma: no cover - no liboqs in this environment
    HAVE_OQS = False

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MODULES = REPO_ROOT / "openssl_encrypt" / "modules"
IS_15_LINE = (MODULES / "interop").is_dir()


def _source(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                crypt_cli.main()
                code = 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


@unittest.skipIf(interop is None, "no interop package on this line")
class TestForeignDecrypt(unittest.TestCase):
    """Items 1, 4 and 5."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="g4-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.inp = os.path.join(self.tmp, "msg.age")
        with open(self.inp, "wb") as handle:
            handle.write(b"ciphertext" * 50)

    def _args(self, **overrides):
        base = dict(
            from_format="age",
            input=self.inp,
            output=None,
            age_identity=None,
            password="pw",
            shred=False,
            shred_passes=1,
            quiet=True,
            overwrite=False,
        )
        base.update(overrides)
        return SimpleNamespace(**base)

    def test_output_naming_the_input_is_never_truncated_first(self):
        """A failed write leaves the ciphertext; the old open("wb") emptied it."""
        from openssl_encrypt.modules import crypt_core

        with mock.patch.object(_age, "decrypt", return_value=b"plaintext-bytes"), mock.patch.object(
            crypt_core.os, "replace", side_effect=OSError("disk full")
        ), contextlib.redirect_stderr(io.StringIO()) as err:
            rc = interop.decrypt_foreign_cli(self._args(output=self.inp))
        self.assertEqual(rc, 1)
        self.assertIn("cannot write the output file", err.getvalue())
        with open(self.inp, "rb") as handle:
            self.assertEqual(handle.read(), b"ciphertext" * 50)
        self.assertEqual(os.listdir(self.tmp), ["msg.age"])  # no temporary left behind

    def test_output_naming_the_input_still_ends_up_with_the_plaintext(self):
        with mock.patch.object(_age, "decrypt", return_value=b"plaintext-bytes"):
            with contextlib.redirect_stderr(io.StringIO()):
                rc = interop.decrypt_foreign_cli(self._args(output=self.inp))
        self.assertEqual(rc, 0)
        with open(self.inp, "rb") as handle:
            self.assertEqual(handle.read(), b"plaintext-bytes")
        self.assertEqual(os.stat(self.inp).st_mode & 0o077, 0)

    def test_an_armored_input_named_as_output_is_not_truncated_first(self):
        """Review: after de-armoring, args.input is a temporary copy."""
        from openssl_encrypt.modules import crypt_core

        copy = os.path.join(self.tmp, "copy.dearmored")
        shutil.copy(self.inp, copy)
        args = self._args(input=copy, output=self.inp)
        args._original_input = self.inp
        with mock.patch.object(_age, "decrypt", return_value=b"plaintext-bytes"), mock.patch.object(
            crypt_core.os, "replace", side_effect=OSError("disk full")
        ), contextlib.redirect_stderr(io.StringIO()):
            rc = interop.decrypt_foreign_cli(args)
        self.assertEqual(rc, 1)
        with open(self.inp, "rb") as handle:
            self.assertEqual(handle.read(), b"ciphertext" * 50)
        with mock.patch.object(_age, "decrypt", return_value=b"plaintext-bytes"):
            with contextlib.redirect_stderr(io.StringIO()):
                rc = interop.decrypt_foreign_cli(args)
        self.assertEqual(rc, 0)
        with open(self.inp, "rb") as handle:
            self.assertEqual(handle.read(), b"plaintext-bytes")

    def test_plaintext_never_exists_under_the_mode_of_the_ciphertext(self):
        from openssl_encrypt.modules import crypt_core

        for linked in (False, True):
            with self.subTest(hard_linked=linked):
                with open(self.inp, "wb") as handle:
                    handle.write(b"ciphertext" * 50)
                os.chmod(self.inp, 0o644)
                other = os.path.join(self.tmp, "other-name")
                if linked:
                    os.link(self.inp, other)
                seen = []
                real_writer = crypt_core._write_replacement_bytes
                real_replace = os.replace

                def writer(payload, input_file, output_file):
                    seen.append(os.stat(output_file).st_mode & 0o777)
                    return real_writer(payload, input_file, output_file)

                def replace(src, dst):
                    seen.append(os.stat(src).st_mode & 0o777)
                    return real_replace(src, dst)

                with mock.patch.object(
                    _age, "decrypt", return_value=b"plaintext-bytes"
                ), mock.patch.object(
                    crypt_core, "_write_replacement_bytes", writer
                ), mock.patch.object(
                    crypt_core.os, "replace", replace
                ), contextlib.redirect_stderr(
                    io.StringIO()
                ):
                    rc = interop.decrypt_foreign_cli(self._args(output=self.inp))
                self.assertEqual(rc, 0)
                self.assertTrue(seen)
                self.assertEqual(set(seen), {0o600})
                self.assertEqual(os.stat(self.inp).st_mode & 0o777, 0o600)
                if linked:
                    os.unlink(other)

    def test_a_failed_replacement_gives_the_ciphertext_its_mode_back(self):
        from openssl_encrypt.modules import crypt_core

        os.chmod(self.inp, 0o644)
        with mock.patch.object(_age, "decrypt", return_value=b"plaintext-bytes"), mock.patch.object(
            crypt_core.os, "replace", side_effect=OSError("disk full")
        ), contextlib.redirect_stderr(io.StringIO()):
            rc = interop.decrypt_foreign_cli(self._args(output=self.inp))
        self.assertEqual(rc, 1)
        self.assertEqual(os.stat(self.inp).st_mode & 0o777, 0o644)

    def test_a_symlinked_output_is_still_refused(self):
        link = os.path.join(self.tmp, "link")
        os.symlink(self.inp, link)
        with mock.patch.object(_age, "decrypt", return_value=b"plaintext-bytes"):
            with contextlib.redirect_stderr(io.StringIO()):
                rc = interop.decrypt_foreign_cli(self._args(output=link))
        self.assertEqual(rc, 1)
        with open(self.inp, "rb") as handle:
            self.assertEqual(handle.read(), b"ciphertext" * 50)

    def test_shred_helpers_do_not_pull_in_the_command_line_module(self):
        from openssl_encrypt.modules import crypt_utils

        self.assertTrue(callable(crypt_utils._shred_input_after_success))
        self.assertTrue(callable(crypt_utils._shred_targets_the_result))
        self.assertIs(crypt_cli._shred_input_after_success, crypt_utils._shred_input_after_success)
        self.assertNotIn("crypt_cli", _source(MODULES / "interop" / "__init__.py"))

    def test_json_caller_gets_one_document_on_success(self):
        out = os.path.join(self.tmp, "plain.txt")
        with mock.patch.object(_age, "decrypt", return_value=b"plaintext-bytes"):
            code, stdout, _ = _run_cli(
                [
                    "decrypt",
                    "--from",
                    "age",
                    "-i",
                    self.inp,
                    "-o",
                    out,
                    "--password",
                    "pw",
                    "--json",
                ]
            )
        self.assertEqual(code, 0)
        document = json.loads(stdout)
        self.assertEqual(document["status"], "ok")
        self.assertEqual(document["data"]["output"], out)
        self.assertEqual(document["data"]["format"], "age")

    def test_json_caller_gets_one_document_on_failure(self):
        out = os.path.join(self.tmp, "plain.txt")
        with mock.patch.object(_age, "decrypt", side_effect=_age.AgeError("bad file")):
            code, stdout, _ = _run_cli(
                [
                    "decrypt",
                    "--from",
                    "age",
                    "-i",
                    self.inp,
                    "-o",
                    out,
                    "--password",
                    "pw",
                    "--json",
                ]
            )
        self.assertEqual(code, 1)
        document = json.loads(stdout)
        self.assertEqual(document["status"], "error")
        self.assertFalse(os.path.exists(out))


class TestUsbUnknownSealedProfile(unittest.TestCase):
    """Item 6: an authenticated but unknown profile is not a wrong password."""

    def test_unknown_profile_is_named_as_such(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        tmp = Path(tempfile.mkdtemp(prefix="g4-usb-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        creator = usb_creator.USBDriveCreator(usb_creator.USBSecurityProfile.STANDARD)
        key = bytearray(os.urandom(32))
        nonce = os.urandom(creator.NONCE_LENGTH)
        sealed = AESGCM(bytes(key)).encrypt(
            nonce, json.dumps({"security_profile": "profile-from-the-future"}).encode(), None
        )
        (tmp / creator.INTEGRITY_FILE).write_bytes(nonce + sealed)
        with self.assertRaises(usb_creator.USBCreationError) as caught:
            creator._authenticated_security_profile(tmp, key)
        self.assertIn("does not know", str(caught.exception))
        self.assertNotIn("profile-from-the-future", str(caught.exception))


class _Handler(http.server.BaseHTTPRequestHandler):
    sent = 0
    accept_encoding = None

    def log_message(self, *args):  # silence
        return

    def do_GET(self):  # noqa: N802 - http.server API
        if self.path == "/small":
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/declared":
            self.send_response(200)
            self.send_header("Content-Length", str(64 * 1024 * 1024))
            self.end_headers()
        elif self.path == "/redirect":
            self.send_response(307)
            self.send_header("Location", "/small")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/gzip":
            type(self).accept_encoding = self.headers.get("Accept-Encoding")
            body = gzip.compress(b'{"ok": true}')
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/drip":  # a byte at a time, for as long as the client listens
            self.send_response(200)
            self.end_headers()
            try:
                for _ in range(2000):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.02)
            except OSError:
                pass
        elif self.path == "/redirect-endless":
            self.send_response(302)
            self.send_header("Location", "/small")
            self.end_headers()
            block = b"x" * 65536
            try:
                for _ in range(1024):  # 64 MiB
                    self.wfile.write(block)
                    type(self).sent += len(block)
            except OSError:
                pass
        else:  # /endless: no length, the body ends only when the client goes away
            self.send_response(200)
            self.end_headers()
            block = b"x" * 65536
            try:
                for _ in range(1024):  # 64 MiB
                    self.wfile.write(block)
                    type(self).sent += len(block)
            except OSError:
                pass


class _StallingServer:
    """A raw TCP server that answers every connection with a never-ending part of a response."""

    def __init__(self, mode: str) -> None:
        import socket as socket_module

        self.mode = mode
        self.listener = socket_module.socket()
        self.listener.setsockopt(socket_module.SOL_SOCKET, socket_module.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        self.listener.settimeout(0.2)
        while not self.stop.is_set():
            try:
                connection, _address = self.listener.accept()
            except OSError:
                continue
            threading.Thread(target=self._answer, args=(connection,), daemon=True).start()

    def _answer(self, connection) -> None:
        try:
            connection.settimeout(5)
            connection.recv(65536)
            if self.mode == "header-drip":
                connection.sendall(b"HTTP/1.1 200 OK\r\n")
                while not self.stop.is_set():
                    connection.sendall(b"X-Pad: y\r\n")
                    time.sleep(0.05)
            elif self.mode == "interim":
                while not self.stop.is_set():
                    connection.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    time.sleep(0.05)
            else:  # trailers after a complete chunked body
                connection.sendall(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n"
                )
                while not self.stop.is_set():
                    connection.sendall(b"X-Trailer: y\r\n")
                    time.sleep(0.05)
        except OSError:
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop.set()
        self.thread.join(2)
        self.listener.close()


class TestKeyserverRequestHasATotalTimeBudget(unittest.TestCase):
    """Review: bytes that are not body (headers, interim responses, trailers) count too."""

    def _run(self, mode: str):
        server = _StallingServer(mode)
        self.addCleanup(server.close)
        session = ksmod._BoundedSession()
        session.trust_env = False
        self.addCleanup(session.close)
        before = {thread.ident for thread in threading.enumerate()}
        started = time.monotonic()
        with mock.patch.object(ksmod, "_request_budget_seconds", return_value=1.0):
            with self.assertRaises(requests.exceptions.Timeout) as caught:
                session.get(f"http://127.0.0.1:{server.port}/x", timeout=10)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 8, mode)
        self.assertGreaterEqual(elapsed, 0.9, mode)
        self.assertIn("time budget", str(caught.exception))
        time.sleep(0.2)
        timers = [
            thread
            for thread in threading.enumerate()
            if isinstance(thread, threading.Timer) and thread.ident not in before
        ]
        self.assertEqual(timers, [])

    def test_headers_sent_a_line_at_a_time(self):
        with mock.patch("http.client._MAXHEADERS", 10**9):
            self._run("header-drip")

    def test_an_endless_row_of_interim_responses(self):
        self._run("interim")

    def test_endless_chunked_trailers(self):
        self._run("trailers")

    def test_an_ordinary_request_is_not_disturbed(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        session = ksmod._BoundedSession()
        session.trust_env = False
        self.addCleanup(session.close)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        for _ in range(3):  # the second and third re-use the pooled connection
            self.assertEqual(session.get(base + "/small", timeout=10).content, b'{"ok": true}')

    def test_a_timer_that_fires_after_the_request_ended_shuts_nothing(self):
        """Third review: the socket may be back in the pool, serving a later request."""
        sock = mock.Mock()
        watch = ksmod._RequestWatch(3600)
        with watch:
            ksmod._RequestWatch.note(sock)
        watch._expire()  # the timer racing the end of the request
        sock.shutdown.assert_not_called()
        self.assertFalse(watch.expired)
        ksmod._RequestWatch.note(sock)  # no request is watched any more
        sock.shutdown.assert_not_called()

    def test_a_timer_that_fires_during_the_request_shuts_its_sockets(self):
        sock = mock.Mock()
        watch = ksmod._RequestWatch(3600)
        with watch:
            ksmod._RequestWatch.note(sock)
            watch._expire()
            sock.shutdown.assert_called_once()
            late = mock.Mock()
            ksmod._RequestWatch.note(late)  # a reconnect after the budget is spent
            late.shutdown.assert_called_once()
        self.assertTrue(watch.expired)

    def test_the_budget_is_connect_plus_twice_the_read_timeout(self):
        self.assertEqual(ksmod._request_budget_seconds((10, 30)), 70.0)
        self.assertEqual(ksmod._request_budget_seconds(7), 21.0)
        default = ksmod._DEFAULT_BODY_SECONDS
        self.assertEqual(ksmod._request_budget_seconds(None), 3 * default)

    def test_a_read_timeout_in_the_body_is_reported_as_a_timeout(self):
        class _Raw:
            def read1(self, amount, decode_content=False):
                raise ksmod._Urllib3ReadTimeoutError(None, "/x", "Read timed out.")

        response = mock.Mock()
        response.raw = _Raw()
        with self.assertRaises(requests.exceptions.Timeout):
            list(ksmod._body_chunks(response))

    def test_the_watch_composes_with_certificate_pinning(self):
        adapter = ksmod.CertPinningAdapter(["ab" * 32])
        ksmod._watch_adapter(adapter)
        pool_class = adapter.poolmanager.pool_classes_by_scheme["https"]
        self.assertTrue(pool_class._oe_watched)
        self.assertEqual(pool_class._oe_pins, adapter._pins)
        names = [cls.__name__ for cls in pool_class.ConnectionCls.__mro__]
        self.assertIn("WatchedConnection", names)
        self.assertIn("PinnedHTTPSConnection", names)
        ksmod._watch_adapter(adapter)  # idempotent
        self.assertIs(adapter.poolmanager.pool_classes_by_scheme["https"], pool_class)


class TestKeyserverTransferIsBounded(unittest.TestCase):
    """Item 7: the cap limits what is received, not only what is parsed."""

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.session = ksmod._BoundedSession()
        self.session.trust_env = False
        self.addCleanup(self.session.close)

    def test_a_small_body_reads_as_before(self):
        response = self.session.get(self.base + "/small", timeout=10)
        self.assertEqual(response.content, b'{"ok": true}')
        self.assertEqual(ksmod._bounded_json(response), {"ok": True})

    def test_an_endless_body_is_cut_off_at_the_cap(self):
        _Handler.sent = 0
        with self.assertRaises(requests.exceptions.RequestException) as caught:
            self.session.get(self.base + "/endless", timeout=10)
        self.assertIn("too large", str(caught.exception))
        # far less than the 64 MiB the server would have sent
        self.assertLess(_Handler.sent, 16 * 1024 * 1024)

    def test_a_declared_oversize_body_is_refused_unread(self):
        with self.assertRaises(requests.exceptions.RequestException) as caught:
            self.session.get(self.base + "/declared", timeout=10)
        self.assertIn("too large", str(caught.exception))

    def test_a_redirect_is_not_followed(self):
        with self.assertRaises(requests.exceptions.TooManyRedirects):
            self.session.get(self.base + "/redirect", timeout=10)
        response = self.session.get(self.base + "/redirect", timeout=10, allow_redirects=False)
        self.assertEqual(response.status_code, 307)

    def test_a_redirect_with_an_endless_body_is_cut_off_at_the_cap(self):
        """Review: requests drained a redirect body before max_redirects applied."""
        self.session.max_redirects = 0  # what the plugin configures
        for kwargs in ({}, {"allow_redirects": False}):
            with self.subTest(kwargs=kwargs):
                _Handler.sent = 0
                with self.assertRaises(requests.exceptions.RequestException) as caught:
                    self.session.get(self.base + "/redirect-endless", timeout=10, **kwargs)
                self.assertIn("too large", str(caught.exception))
                self.assertLess(_Handler.sent, 16 * 1024 * 1024)

    def test_requests_never_looks_for_a_redirect_target(self):
        response = self.session.get(self.base + "/redirect", timeout=10, allow_redirects=False)
        self.assertIsNone(self.session.get_redirect_target(response))
        self.assertIsNone(response.next)

    def test_a_compressed_body_is_refused_unread(self):
        with self.assertRaises(requests.exceptions.RequestException) as caught:
            self.session.get(self.base + "/gzip", timeout=10)
        self.assertIn("content encoding", str(caught.exception))
        self.assertEqual(_Handler.accept_encoding, "identity")

    def test_a_slow_drip_body_runs_into_the_time_budget(self):
        started = time.monotonic()
        with mock.patch.object(ksmod, "_body_budget_seconds", return_value=0.5):
            with self.assertRaises(requests.exceptions.RequestException) as caught:
                self.session.get(self.base + "/drip", timeout=10)
        self.assertIn("too long", str(caught.exception))
        self.assertLess(time.monotonic() - started, 10)

    def test_the_time_budget_follows_the_read_timeout(self):
        self.assertEqual(ksmod._body_budget_seconds((10, 30)), 30.0)
        self.assertEqual(ksmod._body_budget_seconds(7), 7.0)
        for value in (None, (10, None), 0, -1, float("inf"), True, "x"):
            with self.subTest(value=value):
                self.assertEqual(ksmod._body_budget_seconds(value), ksmod._DEFAULT_BODY_SECONDS)

    def test_the_plugin_uses_the_bounded_session(self):
        tmp = Path(tempfile.mkdtemp(prefix="g4-ks-")).resolve()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        patcher = mock.patch.object(ks_config, "keyserver_data_dir", return_value=tmp)
        patcher.start()
        self.addCleanup(patcher.stop)
        config = KeyserverConfig(
            enabled=True,
            servers=["https://ks.example"],
            cache_path=tmp / "cache.db",
            api_token_file=tmp / "token",
            refresh_token_file=tmp / "refresh",
            password_file=tmp / "password",
        )
        plugin = ksmod.KeyserverPlugin(config)
        self.assertIsInstance(plugin.session, ksmod._BoundedSession)


class TestKeyserverConfigAndCache(unittest.TestCase):
    """Items 8, 9 and 10."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="g4-cfg-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        patcher = mock.patch.object(ks_config, "keyserver_data_dir", return_value=self.tmp)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _config(self, **overrides):
        values = dict(
            enabled=True,
            servers=["https://ks.example"],
            cache_path=self.tmp / "cache.db",
            api_token_file=self.tmp / "token",
            refresh_token_file=self.tmp / "refresh",
            password_file=self.tmp / "password",
        )
        values.update(overrides)
        return KeyserverConfig(**values)

    def test_integer_cache_settings_are_accepted(self):
        config = self._config(cache_ttl_seconds=3600, cache_max_entries=10)
        self.assertEqual((config.cache_ttl_seconds, config.cache_max_entries), (3600, 10))

    def test_float_timeouts_stay_valid(self):
        config = self._config(connect_timeout_seconds=2.5, read_timeout_seconds=7.5)
        self.assertEqual(config.connect_timeout_seconds, 2.5)

    def test_float_cache_settings(self):
        if IS_15_LINE:
            with self.assertRaises(ConfigError):
                self._config(cache_ttl_seconds=3600.5)
            with self.assertRaises(ConfigError):
                self._config(cache_max_entries=10.0)
            return
        # 1.4.x: a configuration 1.4.9 accepted keeps loading, as integers
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            config = self._config(cache_ttl_seconds=3600.5, cache_max_entries=0.5)
        self.assertEqual(config.cache_ttl_seconds, 3600)
        self.assertIsInstance(config.cache_ttl_seconds, int)
        self.assertEqual(config.cache_max_entries, 1)
        self.assertIn("must be an integer", err.getvalue())

    def test_non_finite_cache_settings(self):
        for value in (float("nan"), float("inf")):
            with self.subTest(value=value):
                if IS_15_LINE:
                    with self.assertRaises(ConfigError):
                        self._config(cache_ttl_seconds=value)
                    continue
                # 1.4.x: 1.4.9 loaded such a file, so it keeps loading
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    config = self._config(cache_ttl_seconds=value, cache_max_entries=value)
                self.assertEqual(
                    (config.cache_ttl_seconds, config.cache_max_entries), (86400, 1000)
                )
                self.assertIn("must be an integer", err.getvalue())
        with self.assertRaises(ConfigError):
            self._config(cache_ttl_seconds=float("-inf"))

    def test_every_cache_open_refuses_a_link_swapped_in_later(self):
        cache = KeyserverCache(cache_path=self.tmp / "cache.db")
        elsewhere = self.tmp / "elsewhere.db"
        os.rename(self.tmp / "cache.db", elsewhere)
        os.symlink(elsewhere, self.tmp / "cache.db")
        for call in (
            lambda: cache.get("nobody@example.invalid"),
            cache.get_stats,
            cache.clear_all,
            cache.export_all,
        ):
            with self.assertRaises(CacheError):
                call()
        self.assertNotIn(
            "sqlite3.connect(self.cache_path) as", _source(Path(ksmod.__file__).parent / "cache.py")
        )

    def test_email_registration_shows_the_client_id_through_the_chokepoint(self):
        source = _source(MODULES / "crypt_cli.py")
        self.assertIn(
            'sanitize_for_display(debug_secret("", str(result.get("client_id", ""))))', source
        )
        # the anonymous flow no longer prints the server's value directly
        self.assertNotIn("sanitize_for_display(result['client_id'])", source)

    def test_a_client_id_from_the_server_must_look_like_one(self):
        self.assertEqual(
            ksmod._server_client_id({"client_id": "cd94f345a0067203e01212fb4fa9ff8b"}),
            "cd94f345a0067203e01212fb4fa9ff8b",
        )
        self.assertIsNone(ksmod._server_client_id({}, required=False))
        for bad in (None, "", 5, "a b", "id\x1b[2J", "x" * 256, "a/b", ["a"]):
            with self.subTest(bad=repr(bad)[:20]):
                with self.assertRaises(ksmod.NetworkError):
                    ksmod._server_client_id({"client_id": bad})
        with self.assertRaises(ksmod.NetworkError):
            ksmod._server_client_id({"client_id": "a b"}, required=False)

    def _registration(self, client_id="cd94f345a0067203e01212fb4fa9ff8b"):
        return {
            "client_id": client_id,
            "access_token": "tok",
            "expires_at": "2027-01-01T00:00:00Z",
            "token_type": "Bearer",
        }

    def test_registration_refuses_a_malformed_client_id_before_saving_tokens(self):
        plugin = ksmod.KeyserverPlugin(self._config())
        response = mock.Mock(status_code=200, headers={}, content=b"{}")
        response.json.return_value = self._registration(client_id="evil\x1b[2J")
        with mock.patch.object(plugin.session, "post", return_value=response):
            with self.assertRaises(ksmod.NetworkError):
                plugin.register()
        self.assertFalse((self.tmp / "token").exists())

    def test_the_client_id_file_is_private_and_never_overwritten(self):
        config = self._config()
        first = config.save_client_id("a" * 32)
        second = config.save_client_id("b" * 32)
        self.assertEqual(first, self.tmp / "client_id")
        self.assertEqual(second, self.tmp / "client_id.1")
        self.assertEqual(first.read_text(), "a" * 32 + "\n")
        self.assertEqual(second.read_text(), "b" * 32 + "\n")
        self.assertEqual(os.stat(first).st_mode & 0o777, 0o600)
        # a link planted under the next free name is not written through
        outside = self.tmp / "outside"
        os.symlink(outside, self.tmp / "client_id.2")
        third = config.save_client_id("c" * 32)
        self.assertEqual(third, self.tmp / "client_id.3")
        self.assertFalse(outside.exists())

    def test_the_client_id_is_not_written_into_a_directory_others_can_use(self):
        config = self._config()
        os.chmod(self.tmp, 0o777)
        try:
            with self.assertRaises(ConfigError) as caught:
                config.save_client_id("a" * 32)
        finally:
            os.chmod(self.tmp, 0o700)
        self.assertIn("accessible to other users", str(caught.exception))
        self.assertFalse((self.tmp / "client_id").exists())

    def test_the_mode_test_is_skipped_where_modes_mean_nothing(self):
        """Third review: Windows without pywin32 never reports 0700, so never saved."""
        from types import SimpleNamespace

        from openssl_encrypt.modules import file_permissions

        config = self._config()
        os.chmod(self.tmp, 0o755)
        try:
            with mock.patch.object(
                ks_config, "sys", SimpleNamespace(platform="win32")
            ), mock.patch.object(file_permissions, "_HAS_WIN32", False):
                saved = config.save_client_id("a" * 32)
            self.assertEqual(saved.read_text(), "a" * 32 + "\n")
            # with pywin32 (or on any other platform) the mode test applies
            with mock.patch.object(
                ks_config, "sys", SimpleNamespace(platform="win32")
            ), mock.patch.object(file_permissions, "_HAS_WIN32", True):
                with self.assertRaises(ConfigError):
                    config.save_client_id("b" * 32)
        finally:
            os.chmod(self.tmp, 0o700)

    def test_a_failed_write_leaves_no_partial_client_id_file(self):
        config = self._config()
        with mock.patch.object(ks_config.os, "fsync", side_effect=OSError(28, "No space left")):
            with self.assertRaises(ConfigError):
                config.save_client_id("a" * 32)
        self.assertEqual([p.name for p in self.tmp.iterdir() if p.name.startswith("client_id")], [])

    def test_an_unsaved_client_id_never_reaches_captured_output(self):
        config = self._config()
        plugin = mock.Mock()
        plugin.register.return_value = self._registration()
        args = SimpleNamespace(keyserver_action="register", server=None, email=None)
        for terminal_available in (False, True):
            with self.subTest(terminal_available=terminal_available):
                err = io.StringIO()
                err.isatty = lambda: False
                shown = []

                def show(text):
                    if terminal_available:
                        shown.append(text)
                    return terminal_available

                with mock.patch.object(
                    ksmod, "KeyserverPlugin", return_value=plugin
                ), mock.patch.object(
                    KeyserverConfig, "from_file", return_value=config
                ), mock.patch.object(
                    KeyserverConfig, "save_client_id", side_effect=ConfigError("no")
                ), mock.patch.object(
                    crypt_cli, "_show_on_terminal_only", show
                ), mock.patch.object(
                    sys, "stderr", err
                ):
                    crypt_cli.handle_keyserver_command(args)
                self.assertNotIn("cd94f345a0067203e01212fb4fa9ff8b", err.getvalue())
                if terminal_available:
                    self.assertIn("cd94f345a0067203e01212fb4fa9ff8b", shown[0])
                    self.assertIn("shown on the terminal only", err.getvalue())
                else:
                    self.assertIn("NOT SHOWN", err.getvalue())

    def test_showing_on_the_terminal_reports_whether_there_is_one(self):
        with mock.patch.object(crypt_cli.os, "open", side_effect=OSError(6, "no tty")):
            self.assertFalse(crypt_cli._show_on_terminal_only("x"))
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        with mock.patch.object(crypt_cli.os, "open", return_value=write_end):
            self.assertTrue(crypt_cli._show_on_terminal_only("hello"))
        self.assertEqual(os.read(read_end, 16), b"hello")

    def test_settings_above_the_limits(self):
        cases = {
            "connect_timeout_seconds": (10**6, 3600),
            "read_timeout_seconds": (float("inf"), 3600),
            "cache_max_entries": (10**9, 1_000_000),
        }
        for name, (value, bound) in cases.items():
            with self.subTest(name=name):
                if IS_15_LINE:
                    with self.assertRaises(ConfigError):
                        self._config(**{name: value})
                    continue
                # 1.4.x: 1.4.9 had no upper bound, so the file keeps loading
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    config = self._config(**{name: value})
                self.assertEqual(getattr(config, name), bound)
                self.assertIn("above the limit", err.getvalue())
        for name in cases:
            with self.subTest(refused=name):
                for bad in (0, -5, float("-inf")):
                    with self.assertRaises(ConfigError):
                        self._config(**{name: bad})

    def _register_anonymously(self, isatty):
        config = self._config()
        plugin = mock.Mock()
        plugin.register.return_value = self._registration()
        args = SimpleNamespace(keyserver_action="register", server=None, email=None)
        err = io.StringIO()
        err.isatty = lambda: isatty
        with mock.patch.object(ksmod, "KeyserverPlugin", return_value=plugin), mock.patch.object(
            KeyserverConfig, "from_file", return_value=config
        ), mock.patch.object(sys, "stderr", err):
            crypt_cli.handle_keyserver_command(args)
        return err.getvalue()

    def test_anonymous_registration_keeps_the_client_id_out_of_captured_output(self):
        text = self._register_anonymously(isatty=False)
        self.assertNotIn("cd94f345a0067203e01212fb4fa9ff8b", text)
        self.assertIn(str(self.tmp / "client_id"), text)
        self.assertEqual(
            (self.tmp / "client_id").read_text().strip(), "cd94f345a0067203e01212fb4fa9ff8b"
        )

    def test_anonymous_registration_shows_the_client_id_on_a_terminal(self):
        text = self._register_anonymously(isatty=True)
        self.assertIn("cd94f345a0067203e01212fb4fa9ff8b", text)
        self.assertIn(str(self.tmp / "client_id"), text)


class TestSharedSecretHandling(unittest.TestCase):
    """Items 12 and 14."""

    def test_no_immutable_copy_of_the_shared_secret_is_made(self):
        for name in ("asymmetric_core.py", "crypt_core.py", "recovery_slots.py"):
            source = _source(MODULES / name)
            self.assertNotIn("bytes(shared_secret)", source, name)
            self.assertNotIn("bytes(shared)", source, name)
            self.assertNotIn("bytes(shared_secret2)", source, name)

    def _wrapper(self):
        wrapper = asymmetric_core.PasswordWrapper.__new__(asymmetric_core.PasswordWrapper)
        wrapper.kem_algorithm = "ML-KEM-768"
        wrapper.quiet = True
        return wrapper

    def test_wrap_refuses_a_short_shared_secret(self):
        for secret in (b"", b"x" * 31, bytearray(16)):
            with self.assertRaises(asymmetric_core.PasswordWrapperError):
                self._wrapper().wrap_password(b"p" * 32, secret)

    def test_wrap_and_unwrap_accept_a_wipeable_secret(self):
        from openssl_encrypt.modules.secure_memory import SecureBytes

        wrapper = self._wrapper()
        with SecureBytes(bytearray(os.urandom(32))) as secret:
            blob = wrapper.wrap_password(b"p" * 32, secret)
            self.assertEqual(wrapper.unwrap_password(blob, secret), b"p" * 32)

    @unittest.skipUnless(IS_15_LINE, "1.4.x keeps the reader as it was in 1.4.9")
    def test_unwrap_refuses_a_short_shared_secret(self):
        blob = self._wrapper().wrap_password(b"p" * 32, b"k" * 32)
        with self.assertRaises(asymmetric_core.PasswordWrapperError):
            self._wrapper().unwrap_password(blob, b"k" * 16)

    def test_recovery_slot_kek_takes_the_wipeable_secret(self):
        from openssl_encrypt.modules import recovery_slots

        secret = bytearray(os.urandom(32))
        salt = os.urandom(16)
        self.assertEqual(
            recovery_slots._pqc_kek(secret, salt), recovery_slots._pqc_kek(bytes(secret), salt)
        )


@unittest.skipUnless(HAVE_OQS, "liboqs is not installed")
class TestLiboqsLifetimes(unittest.TestCase):
    """Items 15, 16 and 17."""

    def test_close_is_idempotent_and_runs_before_del(self):
        signer = pqc_liboqs.PQSigner("ML-DSA-44", quiet=True)
        signer.generate_keypair()
        native = signer.sig
        with mock.patch.object(native, "free", wraps=native.free) as freed:
            signer.close()
            signer.close()
            signer.__del__()
        self.assertEqual(freed.call_count, 1)
        self.assertIsNone(signer.sig)

        kem = pqc_liboqs.PQEncapsulator("ML-KEM-768", quiet=True)
        kem.generate_keypair()
        native = kem.kem
        with mock.patch.object(native, "free", wraps=native.free) as freed:
            with kem:
                pass
            kem.close()
            kem.__del__()
        self.assertEqual(freed.call_count, 1)

    def test_a_failing_free_does_not_escape_the_finalizer(self):
        signer = pqc_liboqs.PQSigner("ML-DSA-44", quiet=True)
        native = signer.sig
        with mock.patch.object(native, "free", side_effect=RuntimeError("boom")):
            signer.__del__()
        native.free()

    def test_registry_signs_with_the_callers_buffer_and_leaves_it_intact(self):
        from openssl_encrypt.modules.secure_memory import SecureBytes

        algorithm = signature_registry.MLDSA44()
        public_key, secret_key = algorithm.generate_keypair()
        self.assertIsInstance(secret_key, SecureBytes)
        before = bytes(secret_key)
        original_init = signature_registry.oqs.Signature.__init__
        with mock.patch.object(
            signature_registry.oqs.Signature, "__init__", autospec=True, side_effect=original_init
        ) as created:
            signature = algorithm.sign(b"message", secret_key)
        # the key was never handed to the binding as an immutable copy
        self.assertTrue(created.call_args_list)
        for call in created.call_args_list:
            self.assertEqual(len(call.args), 2)  # self, mechanism name
            self.assertFalse(call.kwargs)
        self.assertEqual(bytes(secret_key), before)
        self.assertTrue(algorithm.verify(b"message", signature, public_key))
        secret_key.clear() if hasattr(secret_key, "clear") else None  # buffer export released
        # an immutable key still signs (the binding's own copy path)
        signature = algorithm.sign(b"message", before)
        self.assertTrue(algorithm.verify(b"message", signature, public_key))

    def test_the_binding_still_has_the_shape_the_shared_buffer_path_relies_on(self):
        """Fails loudly when a liboqs-python upgrade changes how the key is held."""
        import inspect

        signature_class = signature_registry.oqs.Signature
        self.assertTrue(signature_registry._binding_takes_a_shared_key_buffer())
        self.assertIn("self.secret_key", inspect.getsource(signature_class.sign))
        free_source = inspect.getsource(signature_class.free)
        self.assertIn('hasattr(self, "secret_key")', free_source)
        self.assertIn("OQS_MEM_cleanse", free_source)
        self.assertNotIn("__del__", vars(signature_class))
        bare = signature_class("ML-DSA-44")
        try:
            self.assertNotIn("secret_key", vars(bare))
        finally:
            bare.free()

    def test_a_binding_of_another_shape_takes_the_constructor_path(self):
        algorithm = signature_registry.MLDSA44()
        public_key, secret_key = algorithm.generate_keypair()
        original_init = signature_registry.oqs.Signature.__init__
        for reason in ("descriptor", "finaliser"):
            with self.subTest(reason=reason):
                if reason == "descriptor":
                    patcher = mock.patch.object(
                        signature_registry.oqs.Signature, "__slots__", (), create=True
                    )
                else:
                    patcher = mock.patch.object(
                        signature_registry.oqs.Signature, "__del__", lambda self: None, create=True
                    )
                with patcher:
                    self.assertFalse(signature_registry._binding_takes_a_shared_key_buffer())
                    with mock.patch.object(
                        signature_registry.oqs.Signature,
                        "__init__",
                        autospec=True,
                        side_effect=original_init,
                    ) as created:
                        signature = algorithm.sign(b"message", secret_key)
                self.assertEqual(max(len(call.args) for call in created.call_args_list), 3)
                self.assertTrue(algorithm.verify(b"message", signature, public_key))

    def test_a_failing_sign_leaves_the_key_intact_and_frees_the_signer_once(self):
        algorithm = signature_registry.MLDSA44()
        _public_key, secret_key = algorithm.generate_keypair()
        before = bytes(secret_key)
        seen = {}
        original_free = signature_registry.oqs.Signature.free

        def free(instance):
            seen["calls"] = seen.get("calls", 0) + 1
            seen["key_attached"] = "secret_key" in vars(instance)
            return original_free(instance)

        with mock.patch.object(
            signature_registry.oqs.Signature, "sign", side_effect=RuntimeError("boom")
        ), mock.patch.object(signature_registry.oqs.Signature, "free", free):
            with self.assertRaises(RuntimeError):
                algorithm.sign(b"message", secret_key)
        self.assertEqual(seen, {"calls": 1, "key_attached": False})
        self.assertEqual(bytes(secret_key), before)
        secret_key.clear() if hasattr(secret_key, "clear") else None  # export released

    def test_a_key_of_the_wrong_length_is_refused(self):
        algorithm = signature_registry.MLDSA44()
        _public_key, secret_key = algorithm.generate_keypair()
        for bad in (bytes(secret_key)[:-1], bytearray(bytes(secret_key) + b"x"), b"", bytearray(8)):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError) as caught:
                    algorithm.sign(b"message", bad)
                self.assertIn("wrong length", str(caught.exception))

    def test_kem_decapsulation_frees_the_keyed_object(self):
        algorithm = kem_registry.MLKEM768()
        public_key, secret_key = algorithm.generate_keypair()
        ciphertext, shared = algorithm.encapsulate(public_key)
        freed = []
        original_free = kem_registry.oqs.KeyEncapsulation.free

        def free(instance):
            freed.append("secret_key" in vars(instance))
            return original_free(instance)

        with mock.patch.object(kem_registry.oqs.KeyEncapsulation, "free", free):
            for key in (secret_key, bytes(secret_key)):
                self.assertEqual(bytes(algorithm.decapsulate(ciphertext, key)), bytes(shared))
        # each call freed its keyed object, and with it the binding's key copy
        self.assertEqual(freed, [True, True])
        source = _source(MODULES / "registry" / "kem_registry.py")
        self.assertNotIn("secure_memzero(bytearray(secret_key_bytes))", source)
        self.assertEqual(source.count("oqs.KeyEncapsulation(alg_name, secret_key_bytes)"), 1)

    def test_a_mechanism_missing_from_liboqs_is_not_available(self):
        from openssl_encrypt.modules.registry.base import AlgorithmNotAvailableError

        with mock.patch.object(
            signature_registry, "_ENABLED_SIG_MECHANISMS", frozenset({"ML-DSA-44"})
        ):
            self.assertTrue(signature_registry.MLDSA44.is_available())
            self.assertFalse(signature_registry.MAYO1.is_available())
            with self.assertRaises(AlgorithmNotAvailableError):
                signature_registry.MAYO1()
        with mock.patch.object(kem_registry, "_ENABLED_KEM_MECHANISMS", frozenset({"ML-KEM-768"})):
            self.assertTrue(kem_registry.MLKEM768.is_available())
            self.assertFalse(kem_registry.HQC128.is_available())
            with self.assertRaises(AlgorithmNotAvailableError):
                kem_registry.HQC128()


class TestDocsAndCiHelper(unittest.TestCase):
    """Items 19 and 20."""

    def test_plugin_guide_shows_no_invented_top_level_directory(self):
        guide = _source(REPO_ROOT / "openssl_encrypt" / "plugins" / "PLUGIN_DEVELOPMENT.md")
        self.assertNotIn("your_organization", guide)
        self.assertIn("├── user/", guide)

    def _script(self):
        spec = importlib.util.spec_from_file_location(
            "ci_test_run_g4", REPO_ROOT / "scripts" / "ci_test_run.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_only_a_finished_job_is_a_baseline(self):
        script = self._script()
        self.assertTrue(script.baseline_status_is_usable("success"))
        self.assertTrue(script.baseline_status_is_usable("failed"))
        for status in ("canceled", "skipped", "manual", "running", "pending"):
            self.assertFalse(script.baseline_status_is_usable(status), status)

    def test_a_failed_status_lookup_is_a_warning(self):
        script = self._script()
        err = io.StringIO()
        with mock.patch.object(
            script, "_glab_api", side_effect=RuntimeError("boom")
        ), mock.patch.object(script, "_project_path", return_value="p"), contextlib.redirect_stderr(
            err
        ):
            self.assertEqual(script.baseline_job_status(7), "unknown")
        self.assertIn("unavailable", err.getvalue())
        with mock.patch.object(
            script, "_glab_api", return_value={"status": "canceled"}
        ), mock.patch.object(script, "_project_path", return_value="p"):
            self.assertEqual(script.baseline_job_status(7), "canceled")


if __name__ == "__main__":
    unittest.main()
