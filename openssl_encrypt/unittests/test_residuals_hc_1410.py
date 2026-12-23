#!/usr/bin/env python3
"""Residuals of the 1.4.10 review rounds (gitlab#405): staged plaintext of a
streamed decryption, the keyserver request watchdog, the keyserver data
directory on Windows, the trust question and a password-file message."""

import contextlib
import io
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import pytest

from openssl_encrypt.modules import streaming
from openssl_encrypt.modules.crypt_errors import DecryptionError

DATA = b"\xa5" * 5000


class _StagedCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hc-part-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        self.output = os.path.join(self.tmp, "out.bin")

    def _staged(self, dir_fd=None):
        """A staged file holding DATA, its writer closed."""
        target = "out.bin" if dir_fd is not None else self.output
        staged = streaming._StagedPlaintext(target, dir_fd)
        self.addCleanup(staged._close_kept)
        with staged.open() as handle:
            handle.write(DATA)
        part = staged.path if dir_fd is None else os.path.join(self.tmp, staged.path)
        return staged, part

    @staticmethod
    def _read(path: str) -> bytes:
        with open(path, "rb") as handle:
            return handle.read()

    @staticmethod
    def _discard(staged) -> str:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            staged.discard()
        return err.getvalue()


@unittest.skipUnless(os.name == "posix", "descriptor semantics of POSIX")
class TestInterruptedInstallNeverZeroesTheOutput(_StagedCase):
    """L1: after the rename the kept descriptor IS the output."""

    def test_unreliable_identity_and_a_file_recreated_under_the_name(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        staged._installing = True
        os.replace(part, self.output)  # the rename succeeded, then the interrupt
        with open(part, "wb") as handle:  # somebody recreates the staged name
            handle.write(b"planted")
        text = self._discard(staged)
        self.assertEqual(self._read(self.output), DATA)
        self.assertEqual(self._read(part), b"planted")
        self.assertIn("left in place", text)
        self.assertIn(os.path.basename(part), text)
        self.assertIsNone(staged._kept_fd)

    def test_the_output_reached_through_another_name_is_not_zeroed(self) -> None:
        staged, part = self._staged()
        self.assertTrue(staged._identity_reliable)
        staged._installing = True
        os.link(part, self.output)  # same file under both names
        text = self._discard(staged)
        self.assertEqual(self._read(self.output), DATA)
        self.assertIn("left in place", text)

    def test_a_rename_that_never_happened_is_still_discarded(self) -> None:
        staged, part = self._staged()
        os.link(part, os.path.join(self.tmp, "kept"))
        staged._installing = True
        text = self._discard(staged)
        self.assertEqual(text, "")
        self.assertFalse(os.path.lexists(part))
        self.assertEqual(self._read(os.path.join(self.tmp, "kept")), bytes(len(DATA)))

    def test_a_refused_rename_without_usable_identity_is_discarded(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        os.mkdir(self.output)  # the rename onto a directory is refused
        with self.assertRaises(OSError):
            staged.commit()
        text = self._discard(staged)
        self.assertEqual(text, "")
        self.assertFalse(os.path.lexists(part))

    def test_a_refused_rename_with_usable_identity_is_discarded(self) -> None:
        staged, part = self._staged()
        os.link(part, os.path.join(self.tmp, "kept"))
        os.mkdir(self.output)
        with self.assertRaises(OSError):
            staged.commit()
        text = self._discard(staged)
        self.assertEqual(text, "")
        self.assertFalse(os.path.lexists(part))
        self.assertEqual(self._read(os.path.join(self.tmp, "kept")), bytes(len(DATA)))

    def test_without_a_descriptor_a_name_that_is_ours_is_still_removed(self) -> None:
        staged, part = self._staged()
        staged._close_kept()  # as on platforms where it is closed before the rename
        staged._installing = True
        text = self._discard(staged)
        self.assertFalse(os.path.lexists(part))
        self.assertIn("without being overwritten", text)

    def test_gone_name_after_the_rename_is_silent(self) -> None:
        staged, part = self._staged()
        staged._installing = True
        os.replace(part, self.output)
        self.assertEqual(self._discard(staged), "")
        self.assertEqual(self._read(self.output), DATA)


@unittest.skipUnless(os.name == "posix", "symbolic links")
class TestCommitRequiresARegularFile(_StagedCase):
    """L2: nothing but a regular file is renamed onto the output."""

    def _swap_for_link(self, part: str) -> str:
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as handle:
            handle.write(b"somebody else's")
        os.rename(part, part + ".moved")
        os.symlink(victim, part)
        return victim

    def test_a_link_is_not_installed_without_usable_identity(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        self._swap_for_link(part)
        with self.assertRaises(DecryptionError):
            staged.commit()
        self.assertFalse(os.path.lexists(self.output))
        self._discard(staged)
        self.assertTrue(os.path.islink(part))
        self.assertEqual(self._read(os.path.join(self.tmp, "victim")), b"somebody else's")

    def test_a_directory_is_not_installed_without_usable_identity(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        os.rename(part, part + ".moved")
        os.mkdir(part)
        with self.assertRaises(DecryptionError):
            staged.commit()
        self.assertFalse(os.path.lexists(self.output))

    @unittest.skipUnless(streaming._STAGED_DIR_FD_SUPPORTED, "no dir_fd support")
    def test_a_link_is_not_installed_relative_to_a_directory(self) -> None:
        dir_fd = os.open(self.tmp, os.O_RDONLY)
        self.addCleanup(os.close, dir_fd)
        staged, part = self._staged(dir_fd)
        staged._identity_reliable = False
        self._swap_for_link(part)
        with self.assertRaises(DecryptionError):
            staged.commit()
        self.assertFalse(os.path.lexists(self.output))

    def test_a_regular_file_is_still_installed_without_usable_identity(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        staged.commit()
        self.assertEqual(self._read(self.output), DATA)
        self.assertTrue(stat.S_ISREG(os.lstat(self.output).st_mode))


@unittest.skipUnless(os.name == "posix", "descriptor semantics of POSIX")
class TestAStagedFileMovedAway(_StagedCase):
    """I3: a verified copy left under another name is reported or destroyed."""

    def test_moved_before_the_rename_is_overwritten(self) -> None:
        for reliable in (True, False):
            with self.subTest(reliable=reliable):
                staged, part = self._staged()
                staged._identity_reliable = reliable
                moved = part + f".moved{reliable}"
                os.rename(part, moved)
                with self.assertRaises((DecryptionError, OSError)):
                    staged.commit()
                text = self._discard(staged)
                self.assertFalse(os.path.lexists(self.output))
                self.assertEqual(self._read(moved), bytes(len(DATA)))
                self.assertEqual(text, "")

    def test_moved_before_the_rename_is_reported_when_it_cannot_be_overwritten(self) -> None:
        for reliable in (True, False):
            with self.subTest(reliable=reliable):
                staged, part = self._staged()
                staged._identity_reliable = reliable
                moved = part + f".moved{reliable}"
                os.rename(part, moved)
                with self.assertRaises((DecryptionError, OSError)):
                    staged.commit()
                with mock.patch.object(streaming._StagedPlaintext, "_overwrite", lambda s: False):
                    text = self._discard(staged)
                self.assertEqual(self._read(moved), DATA)
                self.assertIn("moved away", text)
                self.assertIn("another name", text)

    def test_moved_in_the_moment_of_the_rename(self) -> None:
        """The check passed, the rename itself found nothing."""
        for reliable in (True, False):
            with self.subTest(reliable=reliable):
                staged, part = self._staged()
                staged._identity_reliable = reliable
                moved = part + f".moved{reliable}"
                real_replace = os.replace

                def replace(src, dst, **kwargs):
                    os.rename(part, moved)
                    return real_replace(src, dst, **kwargs)

                with mock.patch.object(streaming.os, "replace", replace):
                    with self.assertRaises(FileNotFoundError):
                        staged.commit()
                text = self._discard(staged)
                self.assertFalse(os.path.lexists(self.output))
                if reliable:
                    # provably not the output: destroyed through the descriptor
                    self.assertEqual(self._read(moved), bytes(len(DATA)))
                    self.assertEqual(text, "")
                else:
                    self.assertEqual(self._read(moved), DATA)
                    self.assertIn("moved away", text)
                self.assertIsNone(staged._kept_fd)

    def test_moved_onto_the_output_by_somebody_else_is_left_alone(self) -> None:
        staged, part = self._staged()
        real_replace = os.replace

        def replace(src, dst, **kwargs):
            os.rename(part, self.output)
            return real_replace(src, dst, **kwargs)

        with mock.patch.object(streaming.os, "replace", replace):
            with self.assertRaises(FileNotFoundError):
                staged.commit()
        text = self._discard(staged)
        self.assertEqual(self._read(self.output), DATA)
        # no claim that it could not be installed: the output is there
        self.assertNotIn("could not be installed", text)
        self.assertIn("uncertain", text)
        self.assertIn("out.bin", text)

    def test_an_error_after_the_rename_happened_does_not_zero_the_output(self) -> None:
        """Review S1: a network filesystem may report EIO for a rename it did."""
        staged, part = self._staged()
        staged._identity_reliable = False
        real_replace = os.replace

        def replace(src, dst, **kwargs):
            real_replace(src, dst, **kwargs)
            raise OSError(5, "Input/output error")

        with mock.patch.object(streaming.os, "replace", replace):
            with self.assertRaises(OSError):
                staged.commit()
        text = self._discard(staged)
        self.assertEqual(self._read(self.output), DATA)
        self.assertIn("uncertain", text)
        self.assertIsNone(staged._kept_fd)

    def test_an_error_with_something_else_under_the_name_does_not_zero(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        real_replace = os.replace

        def replace(src, dst, **kwargs):
            real_replace(src, dst, **kwargs)
            os.symlink(self.output, part)
            raise OSError(5, "Input/output error")

        with mock.patch.object(streaming.os, "replace", replace):
            with self.assertRaises(OSError):
                staged.commit()
        self._discard(staged)
        self.assertEqual(self._read(self.output), DATA)
        self.assertTrue(os.path.islink(part))

    def test_a_name_that_cannot_be_looked_at_is_not_taken_for_moved(self) -> None:
        """Review S2: only "not found" means moved away."""
        staged, part = self._staged()
        staged._identity_reliable = False
        os.link(part, os.path.join(self.tmp, "kept"))
        real_lstat = streaming._StagedPlaintext._lstat_name
        calls = []

        def lstat(this):
            calls.append(1)
            if len(calls) == 1:
                raise PermissionError(13, "denied")
            return real_lstat(this)

        with mock.patch.object(streaming._StagedPlaintext, "_lstat_name", lstat):
            with self.assertRaises(DecryptionError):
                staged.commit()
            self.assertFalse(staged._moved_away)
            self._discard(staged)
        self.assertFalse(os.path.lexists(self.output))
        self.assertFalse(os.path.lexists(part))
        self.assertEqual(self._read(os.path.join(self.tmp, "kept")), bytes(len(DATA)))

    def test_an_old_output_of_the_same_size_is_not_named_when_proven_otherwise(self) -> None:
        """Review N3."""
        staged, part = self._staged()
        self.assertTrue(staged._identity_reliable)
        with open(self.output, "wb") as handle:
            handle.write(b"o" * len(DATA))  # an earlier output, same size
        staged._installing = True
        os.rename(part, part + ".elsewhere")
        text = self._discard(staged)
        self.assertIn("moved away", text)
        self.assertNotIn("uncertain", text)
        staged, part = self._staged()
        staged._installing = True
        staged._moved_away = True
        os.rename(part, part + ".elsewhere2")
        with mock.patch.object(streaming._StagedPlaintext, "_overwrite", lambda s: False):
            text = self._discard(staged)
        self.assertIn("moved away", text)
        self.assertNotIn("uncertain", text)

    def test_a_failed_rename_next_to_a_same_size_output_is_left_and_reported(self) -> None:
        """Review S1: the error does not prove which of the two is ours."""
        staged, part = self._staged()
        staged._identity_reliable = False
        with open(self.output, "wb") as handle:
            handle.write(b"o" * len(DATA))
        with mock.patch.object(streaming.os, "replace", side_effect=OSError(5, "EIO")):
            with self.assertRaises(OSError):
                staged.commit()
        text = self._discard(staged)
        self.assertIn("left in place", text)
        self.assertEqual(self._read(part), DATA)
        self.assertEqual(self._read(self.output), b"o" * len(DATA))

    def test_gone_after_the_rename_and_not_the_output_is_reported(self) -> None:
        """Review I1."""
        staged, part = self._staged()
        self.assertTrue(staged._identity_reliable)
        staged._installing = True
        moved = part + ".elsewhere"
        os.rename(part, moved)
        text = self._discard(staged)
        self.assertIn("moved away", text)
        self.assertEqual(self._read(moved), DATA)  # left alone
        self.assertIsNone(staged._kept_fd)


@unittest.skipUnless(os.name == "posix", "descriptor semantics of POSIX")
class TestCommitWithoutIdentityComparesWhatItCan(_StagedCase):
    """Review I2: size and link count of the file under the staged name."""

    def test_another_regular_file_of_a_different_size_is_refused(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        os.rename(part, part + ".moved")
        with open(part, "wb") as handle:
            handle.write(b"planted")
        with self.assertRaises(DecryptionError):
            staged.commit()
        self.assertFalse(os.path.lexists(self.output))

    def test_a_file_with_a_second_name_is_refused(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        os.link(part, os.path.join(self.tmp, "second"))
        with self.assertRaises(DecryptionError):
            staged.commit()
        self.assertFalse(os.path.lexists(self.output))

    def test_a_link_count_of_zero_is_not_refused(self) -> None:
        """Review N2: some filesystems report no link count."""
        staged, part = self._staged()
        staged._identity_reliable = False
        real_lstat = streaming._StagedPlaintext._lstat_name

        def lstat(this):
            st = real_lstat(this)
            if st is None:
                return None
            values = list(st)
            values[3] = 0  # st_nlink
            return os.stat_result(values)

        with mock.patch.object(streaming._StagedPlaintext, "_lstat_name", lstat):
            staged.commit()
        self.assertEqual(self._read(self.output), DATA)

    def test_without_a_descriptor_the_comparison_is_skipped(self) -> None:
        staged, part = self._staged()
        staged._identity_reliable = False
        staged._close_kept()
        staged.commit()
        self.assertEqual(self._read(self.output), DATA)

    def test_a_renumbered_file_is_still_installed(self) -> None:
        staged, part = self._staged()
        self.assertTrue(staged._identity_reliable)
        staged._identity = (staged._identity[0], staged._identity[1] + 12345)
        staged.commit()
        self.assertEqual(self._read(self.output), DATA)


class TestWatchdog(unittest.TestCase):
    """I4 and the handshake: gitlab#405."""

    def setUp(self) -> None:
        pytest.importorskip("requests")
        from openssl_encrypt.plugins.keyserver import keyserver_plugin as ksmod

        self.ksmod = ksmod

    def test_finish_disarms_and_reports(self) -> None:
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        watch = self.ksmod._RequestWatch(3600)
        with watch:
            self.ksmod._RequestWatch.note(a)
            self.assertFalse(watch.finish())
            watch._expire()  # a timer firing after the body was read
            self.assertFalse(watch.expired)
            a.sendall(b"x")  # still usable: it may be back in the pool
            self.assertEqual(b.recv(1), b"x")
            self.assertFalse(watch.finish())

    def test_finish_after_expiry_reports_it(self) -> None:
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        watch = self.ksmod._RequestWatch(3600)
        with watch:
            self.ksmod._RequestWatch.note(a)
            watch._expire()
            self.assertTrue(watch.finish())

    def test_a_connecting_socket_is_reached_through_a_second_handle(self) -> None:
        a, b = socket.socketpair()
        self.addCleanup(b.close)
        watch = self.ksmod._RequestWatch(3600)
        with watch:
            self.ksmod._RequestWatch.note_connecting(a)
            self.assertEqual(len(watch._handles), 1)
            handle = watch._handles[0]
            # what TLS wrapping does to the object it was given
            wrapped = socket.socket(fileno=a.detach())
            self.addCleanup(wrapped.close)
            watch._expire()
            self.assertEqual(b.recv(1), b"")  # the connection was shut down
        self.assertEqual(handle.fileno(), -1)  # the second handle is closed
        self.assertEqual(watch._handles, [])

    def test_handles_are_closed_without_shutting_the_connection(self) -> None:
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        watch = self.ksmod._RequestWatch(3600)
        with watch:
            self.ksmod._RequestWatch.note_connecting(a)
            handle = watch._handles[0]
        self.assertEqual(handle.fileno(), -1)
        a.sendall(b"x")
        self.assertEqual(b.recv(1), b"x")

    def test_note_connecting_outside_a_request_keeps_nothing(self) -> None:
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.ksmod._RequestWatch.note_connecting(a)  # must not leak a handle
        self.ksmod._RequestWatch.note_connecting(object())

    def test_a_stalled_tls_handshake_ends_with_the_budget(self) -> None:
        import requests

        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)
        accepted = []
        stop = threading.Event()

        def serve() -> None:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            accepted.append(conn)
            stop.wait(30)  # never answers the ClientHello

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(lambda: [c.close() for c in accepted])
        self.addCleanup(stop.set)
        session = self.ksmod._BoundedSession()
        self.addCleanup(session.close)
        session.trust_env = False
        url = f"https://127.0.0.1:{server.getsockname()[1]}/"
        started = time.monotonic()
        with mock.patch.object(self.ksmod, "_request_budget_seconds", lambda timeout: 0.5):
            with self.assertRaises(requests.exceptions.ReadTimeout):
                session.get(url, timeout=(20, 20))
        self.assertLess(time.monotonic() - started, 10)

    def test_pooled_connections_are_dropped_after_a_late_expiry(self) -> None:
        import requests

        session = self.ksmod._BoundedSession()
        self.addCleanup(session.close)
        response = requests.Response()
        response.status_code = 200
        response._content = b"{}"
        response._content_consumed = True
        closed = []

        class Adapter(requests.adapters.BaseAdapter):
            def send(self, request, **kwargs):
                # the timer fires after the body is complete
                self.watch = self_test.ksmod._RequestWatch._local.watch
                self.watch._expire()
                return response

            def close(self):
                closed.append(True)

        self_test = self
        session.mount("https://", Adapter())
        with mock.patch.object(self.ksmod, "_read_bounded_body", lambda *a, **k: None):
            with self.assertRaises(requests.exceptions.ReadTimeout):
                session.get("https://keys.invalid/x", timeout=(1, 1))
        self.assertEqual(closed, [True])

    def test_pooled_connections_are_kept_after_a_normal_request(self) -> None:
        import requests

        session = self.ksmod._BoundedSession()
        self.addCleanup(session.close)
        response = requests.Response()
        response.status_code = 200
        response._content = b"{}"
        response._content_consumed = True
        closed = []
        watches = []
        ksmod = self.ksmod

        class Adapter(requests.adapters.BaseAdapter):
            def send(self, request, **kwargs):
                watches.append(ksmod._RequestWatch._local.watch)
                return response

            def close(self):
                closed.append(True)

        session.mount("https://", Adapter())
        with mock.patch.object(self.ksmod, "_read_bounded_body", lambda *a, **k: None):
            self.assertIs(session.get("https://keys.invalid/x", timeout=(1, 1)), response)
        self.assertEqual(closed, [])
        self.assertTrue(watches[0]._finished)


class TestClientIdDirectoryThatCannotBeChecked(unittest.TestCase):
    """I5: Windows without pywin32."""

    def test_one_warning(self) -> None:
        pytest.importorskip("requests")
        from pathlib import Path

        from openssl_encrypt.modules import file_permissions
        from openssl_encrypt.plugins.keyserver import config as kscfg

        with tempfile.TemporaryDirectory(prefix="hc-ks-") as tmp:
            os.chmod(tmp, 0o700)
            cfg = kscfg.KeyserverConfig()
            cfg.api_token_file = Path(tmp) / "token"
            err = io.StringIO()
            with mock.patch.object(kscfg, "_UNCHECKED_DATA_DIR_WARNED", False), mock.patch.object(
                kscfg.sys, "platform", "win32"
            ), mock.patch.object(file_permissions, "_HAS_WIN32", False), contextlib.redirect_stderr(
                err
            ):
                first = cfg.save_client_id("a" * 32)
                second = cfg.save_client_id("b" * 32)
            self.assertNotEqual(first, second)
            text = err.getvalue()
            self.assertEqual(text.count("cannot be checked"), 1, text)
            self.assertNotIn("a" * 32, text)

    def test_token_and_password_writers_warn_too(self) -> None:
        pytest.importorskip("requests")
        from pathlib import Path

        from openssl_encrypt.modules import file_permissions
        from openssl_encrypt.plugins.keyserver import config as kscfg

        for writer in ("save_api_token", "save_refresh_token", "save_password"):
            with self.subTest(writer=writer), tempfile.TemporaryDirectory(prefix="hc-ks-") as tmp:
                os.chmod(tmp, 0o700)
                cfg = kscfg.KeyserverConfig()
                cfg.api_token_file = Path(tmp) / "token"
                cfg.refresh_token_file = Path(tmp) / "refresh"
                cfg.password_file = Path(tmp) / "password"
                err = io.StringIO()
                with mock.patch.object(
                    kscfg, "_UNCHECKED_DATA_DIR_WARNED", False
                ), mock.patch.object(kscfg.sys, "platform", "win32"), mock.patch.object(
                    file_permissions, "_HAS_WIN32", False
                ), contextlib.redirect_stderr(
                    err
                ):
                    getattr(cfg, writer)("Abc-" + "d" * 28)
                    getattr(cfg, writer)("Abc-" + "e" * 28)
                text = err.getvalue()
                self.assertEqual(text.count("cannot be checked"), 1, text)
                self.assertNotIn("d" * 28, text)

    def test_no_warning_where_the_directory_is_checked(self) -> None:
        pytest.importorskip("requests")
        from pathlib import Path

        from openssl_encrypt.plugins.keyserver import config as kscfg

        if sys.platform == "win32":
            self.skipTest("POSIX modes")
        with tempfile.TemporaryDirectory(prefix="hc-ks-") as tmp:
            os.chmod(tmp, 0o700)
            cfg = kscfg.KeyserverConfig()
            cfg.api_token_file = Path(tmp) / "token"
            err = io.StringIO()
            with mock.patch.object(
                kscfg, "_UNCHECKED_DATA_DIR_WARNED", False
            ), contextlib.redirect_stderr(err):
                cfg.save_client_id("a" * 32)
            self.assertNotIn("cannot be checked", err.getvalue())


class TestTrustQuestion(unittest.TestCase):
    """I6."""

    def test_windows_drops_pending_keys_before_reading(self) -> None:
        from openssl_encrypt.modules import key_resolver

        events = []
        pending = ["y", "\r"]

        class FakeMsvcrt:
            @staticmethod
            def putwch(character):
                events.append(("put", character))

            @staticmethod
            def kbhit():
                return bool(pending)

            @staticmethod
            def getwch():
                if pending:
                    events.append(("drop", pending.pop(0)))
                    return None
                events.append(("read", None))
                return typed.pop(0)

        class FakeStdin:
            @staticmethod
            def isatty():
                return True

            @staticmethod
            def readline():
                raise AssertionError("standard input is not the console")

        # "nx", backspace, an arrow key, "o", Enter
        typed = ["n", "x", "\b", "\xe0", "K", "o", "\r", "y"]

        source = None
        for name in dir(key_resolver):
            candidate = getattr(key_resolver, name)
            if callable(candidate) and getattr(candidate, "__code__", None) is not None:
                if "putwch" in candidate.__code__.co_names:
                    source = candidate
        self.assertIsNotNone(source)
        with mock.patch.dict(sys.modules, {"msvcrt": FakeMsvcrt}), mock.patch.object(
            key_resolver.sys, "platform", "win32"
        ), mock.patch.object(key_resolver.sys, "stdin", FakeStdin):
            answer = source("shown\n", "Trust? ")
        self.assertEqual(answer, "no")
        self.assertEqual(typed, ["y"])  # nothing read past Enter
        echoed = "".join(c for kind, c in events if kind == "put")
        self.assertTrue(echoed.endswith("nx\b \bo\r\n"), repr(echoed))
        kinds = [kind for kind, _ in events]
        self.assertEqual(kinds.count("drop"), 2)
        self.assertLess(kinds.index("drop"), kinds.index("read"))
        self.assertIn("put", kinds[: kinds.index("drop")])
        self.assertLess(max(i for i, k in enumerate(kinds) if k == "drop"), kinds.index("read"))

    def test_windows_ctrl_c_interrupts(self) -> None:
        from openssl_encrypt.modules import key_resolver

        class FakeMsvcrt:
            @staticmethod
            def putwch(character):
                pass

            @staticmethod
            def kbhit():
                return False

            @staticmethod
            def getwch():
                return "\x03"

        class FakeStdin:
            @staticmethod
            def isatty():
                return True

        with mock.patch.dict(sys.modules, {"msvcrt": FakeMsvcrt}), mock.patch.object(
            key_resolver.sys, "platform", "win32"
        ), mock.patch.object(key_resolver.sys, "stdin", FakeStdin):
            with self.assertRaises(KeyboardInterrupt):
                key_resolver._ask_on_the_terminal("Trust? ")

    def _windows_answer(self, keys):
        from openssl_encrypt.modules import key_resolver

        read = []

        class FakeMsvcrt:
            @staticmethod
            def putwch(character):
                pass

            @staticmethod
            def kbhit():
                return False

            @staticmethod
            def getwch():
                read.append(1)
                if len(read) > 100000:
                    raise AssertionError("endless loop")
                return next(keys)

        class FakeStdin:
            @staticmethod
            def isatty():
                return True

        with mock.patch.dict(sys.modules, {"msvcrt": FakeMsvcrt}), mock.patch.object(
            key_resolver.sys, "platform", "win32"
        ), mock.patch.object(key_resolver.sys, "stdin", FakeStdin):
            return key_resolver._ask_on_the_terminal("Trust? "), len(read)

    def test_windows_without_a_console_is_nobody_to_ask(self) -> None:
        """Review N1: getwch() answers U+FFFF at once when there is no console."""
        import itertools

        answer, count = self._windows_answer(itertools.repeat("\uffff"))
        self.assertIsNone(answer)
        self.assertEqual(count, 1)
        answer, count = self._windows_answer(itertools.chain("y", itertools.repeat("\uffff")))
        self.assertIsNone(answer)

    def test_windows_keys_without_end_are_not_an_answer(self) -> None:
        import itertools

        answer, count = self._windows_answer(itertools.repeat("y"))
        self.assertIsNone(answer)
        self.assertEqual(count, 4096)

    @unittest.skipUnless(os.name == "posix", "termios")
    def test_termios_is_imported_before_the_question_is_written(self) -> None:
        import inspect

        from openssl_encrypt.modules import key_resolver

        source = None
        for name in dir(key_resolver):
            candidate = getattr(key_resolver, name)
            if callable(candidate) and getattr(candidate, "__code__", None) is not None:
                if "putwch" in candidate.__code__.co_names:
                    source = inspect.getsource(candidate)
        self.assertIsNotNone(source)
        self.assertLess(source.index("import termios"), source.index("terminal.write("))


class TestPasswordFileMessage(unittest.TestCase):
    """I8: the reason matches what went wrong."""

    def test_a_name_with_a_nul_character(self) -> None:
        from openssl_encrypt.modules import crypt_utils

        with self.assertRaises(crypt_utils.PasswordFileUnreadable) as caught:
            crypt_utils.password_file_text("bad\x00name", "password")
        self.assertNotIn("not valid text", str(caught.exception))
        self.assertIn("path is not usable", str(caught.exception))

    def test_undecodable_content(self) -> None:
        from openssl_encrypt.modules import crypt_utils

        with tempfile.TemporaryDirectory(prefix="hc-pw-") as tmp:
            path = os.path.join(tmp, "pw")
            with open(path, "wb") as handle:
                handle.write(b"\xff\xfe\xfa secret")
            with self.assertRaises(crypt_utils.PasswordFileUnreadable) as caught:
                crypt_utils.password_file_text(path, "password")
        self.assertIn("not valid text", str(caught.exception))
        self.assertNotIn("secret", str(caught.exception))

    def test_a_missing_file_names_the_system_reason(self) -> None:
        from openssl_encrypt.modules import crypt_utils

        with self.assertRaises(crypt_utils.PasswordFileUnreadable) as caught:
            crypt_utils.password_file_text("/nonexistent/hc/pw", "password")
        self.assertIn("No such file", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
