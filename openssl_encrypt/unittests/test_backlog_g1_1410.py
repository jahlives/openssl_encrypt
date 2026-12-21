"""Regression tests for the bounded-parsing residuals of gitlab#339 (batch G1)."""

import base64
import io
import json
import os
import stat
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core, identity_cli, keystore_cli
from openssl_encrypt.modules.crypt_errors import ValidationError
from openssl_encrypt.modules.identity import (
    MAX_ENCODED_KEY_FIELD_CHARS,
    MAX_KEY_FILE_BYTES,
    IdentityError,
    decode_key_field,
    read_key_file,
)
from openssl_encrypt.modules.identity_protection import ProtectionLevel
from openssl_encrypt.modules.key_bundle import PublicKeyBundle
from openssl_encrypt.modules.secure_allocator import SecureHeap, SecureMemoryError


def _asymmetric_header() -> bytes:
    meta = {
        "format_version": 7,
        "mode": "asymmetric",
        "asymmetric": {"recipients": [{"key_id": "fp1"}], "sender": {"key_id": "s"}},
    }
    return base64.b64encode(json.dumps(meta).encode("utf-8"))


class TestDetectionReadsOnlyThePrefix(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "file.enc")

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_the_payload_is_not_read_for_detection(self) -> None:
        with open(self.path, "wb") as handle:
            handle.write(_asymmetric_header() + b":" + b"A" * 300000)
        with mock.patch.object(crypt_cli, "_DETECT_PREFIX_CAP", 4096):
            self.assertEqual(len(crypt_cli._read_detection_prefix(self.path)), 4096)
            info = crypt_cli.detect_encryption_type(self.path)
        self.assertEqual(info["type"], "asymmetric")
        self.assertEqual(info["recipient_fingerprints"], ["fp1"])

    def test_a_header_beyond_the_prefix_is_not_detected(self) -> None:
        with open(self.path, "wb") as handle:
            handle.write(_asymmetric_header() + b":" + b"A" * 100)
        with mock.patch.object(crypt_cli, "_DETECT_PREFIX_CAP", 16):
            info = crypt_cli.detect_encryption_type(self.path)
        self.assertEqual(info, {"type": "symmetric", "format_version": 0})

    def test_the_prefix_covers_every_header_the_bounded_parser_accepts(self) -> None:
        # 1 MiB of JSON is the parser's limit; base64 makes that 4/3 MiB.
        self.assertGreaterEqual(crypt_cli._DETECT_PREFIX_CAP, 2 * 1024 * 1024)


class TestStreamingChunkSizeIsCheckedAtTheReader(unittest.TestCase):
    def test_ordinary_sizes_pass(self) -> None:
        for size in (1024, 16384, 1024 * 1024, 64 * 1024 * 1024):
            self.assertEqual(crypt_core._checked_streaming_chunk_size(size), size)

    def test_values_that_are_not_positive_integers_are_refused(self) -> None:
        for bad in ("16384", None, 1.5, True, 0, -5, [1024]):
            with self.subTest(value=bad), self.assertRaises(ValidationError):
                crypt_core._checked_streaming_chunk_size(bad)

    def test_line_specific_bounds(self) -> None:
        self._line_specific_bounds()


class TestKeyFieldsAreBounded(unittest.TestCase):
    def test_a_valid_field_decodes(self) -> None:
        self.assertEqual(decode_key_field(base64.b64encode(b"key").decode(), "k"), b"key")

    def test_a_non_string_is_refused(self) -> None:
        for bad in (None, 5, ["QQ=="], {"a": 1}, b"QQ=="):
            with self.subTest(value=bad), self.assertRaises(IdentityError):
                decode_key_field(bad, "encryption_public_key")

    def test_an_oversized_field_is_refused_before_decoding(self) -> None:
        with self.assertRaises(IdentityError) as caught:
            decode_key_field("A" * (MAX_ENCODED_KEY_FIELD_CHARS + 4), "self_signature")
        self.assertIn("self_signature", str(caught.exception))

    def test_the_bound_leaves_room_for_the_largest_signature(self) -> None:
        largest = base64.b64encode(b"\x00" * 49856).decode()  # SLH-DSA-256f
        self.assertEqual(len(decode_key_field(largest, "self_signature")), 49856)

    def test_stray_characters(self) -> None:
        self._stray_characters()

    def test_an_oversized_key_file_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "encryption_public.pem")
            with open(path, "wb") as handle:
                handle.write(b"\x00" * (MAX_KEY_FILE_BYTES + 1))
            with self.assertRaises(IdentityError):
                read_key_file(path)
            with open(path, "wb") as handle:
                handle.write(b"\x01" * 4096)
            self.assertEqual(read_key_file(path), b"\x01" * 4096)

    def test_a_bundle_with_a_non_string_key_is_a_format_error(self) -> None:
        data = {
            "name": "alice",
            "email": None,
            "fingerprint": "ab" * 16,
            "created_at": "2026-01-01T00:00:00+00:00",
            "encryption_public_key": 12345,
            "signing_public_key": "QQ==",
            "encryption_algorithm": "ML-KEM-768",
            "signing_algorithm": "ML-DSA-65",
            "self_signature": "QQ==",
        }
        with self.assertRaises(ValueError) as caught:
            PublicKeyBundle.from_dict(data, verify=False)
        self.assertIn("encryption_public_key", str(caught.exception))


class TestChangePasswordOnAHardwareOnlyIdentity(unittest.TestCase):
    def test_it_is_refused_instead_of_reporting_success(self) -> None:
        identity = types.SimpleNamespace(
            is_own_identity=True,
            protection=types.SimpleNamespace(level=ProtectionLevel.HSM_ONLY),
        )
        store = mock.Mock()
        store.get_by_name.return_value = identity
        args = types.SimpleNamespace(identity_name="alice", identity_store=None)
        errors = io.StringIO()
        with mock.patch.object(
            identity_cli, "get_identity_store", return_value=store
        ), mock.patch.object(identity_cli, "prompt_passphrase") as prompt, redirect_stderr(errors):
            status = identity_cli.cmd_change_password(args)
        self.assertEqual(status, 1)
        prompt.assert_not_called()
        store.add_identity.assert_not_called()
        self.assertIn("hardware key only", errors.getvalue())


@unittest.skipUnless(os.name == "posix", "POSIX file modes")
class TestKeystoreReadableByOthers(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "keystore.pqc")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("{}")
        keystore_cli._EXPOSED_KEYSTORES_REPORTED.clear()

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _warned(self) -> str:
        errors = io.StringIO()
        with redirect_stderr(errors):
            keystore_cli._warn_if_keystore_is_exposed(self.path)
        return errors.getvalue()

    def test_an_owner_only_keystore_is_silent(self) -> None:
        os.chmod(self.path, 0o600)
        self.assertEqual(self._warned(), "")

    def test_a_group_or_world_readable_keystore_warns_once(self) -> None:
        os.chmod(self.path, 0o644)
        first = self._warned()
        self.assertIn("WARNING", first)
        self.assertIn("644", first)
        self.assertEqual(self._warned(), "")

    def test_loading_such_a_keystore_warns_but_is_not_refused_for_its_mode(self) -> None:
        os.chmod(self.path, 0o640)
        keystore = keystore_cli.PQCKeystore(self.path)
        errors = io.StringIO()
        with redirect_stderr(errors):
            try:
                keystore.load_keystore("irrelevant-password")
            except Exception as error:  # the empty document is refused later
                self.assertNotIn("accessible", str(error))
        self.assertIn("accessible to other users", errors.getvalue())
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o640)


class TestSecureHeapLimitIsCheckedUnderTheLock(unittest.TestCase):
    def test_space_taken_while_waiting_for_the_lock_counts(self) -> None:
        heap = SecureHeap(max_size=1024 * 1024)
        heap.quiet = True
        real_lock = heap.lock

        class LockThatLosesTheRace:
            """Another thread fills the heap just before this one gets the lock."""

            def __enter__(self_inner):
                real_lock.acquire()
                heap.current_size = heap.max_size
                return self_inner

            def __exit__(self_inner, *exc_info):
                real_lock.release()
                return False

        heap.lock = LockThatLosesTheRace()
        try:
            with self.assertRaises(SecureMemoryError):
                heap.allocate(64)
            self.assertEqual(heap.blocks, {})
        finally:
            heap.lock = real_lock
            heap.current_size = 0


def _line_specific_bounds(self) -> None:
    """1.4 line: the schema keeps the bounds; this check refuses no size itself."""
    self.assertEqual(crypt_core._checked_streaming_chunk_size(512), 512)
    self.assertEqual(crypt_core._checked_streaming_chunk_size(1 << 27), 1 << 27)


def _stray_characters(self) -> None:
    """1.4 line: characters outside the alphabet are skipped as before."""
    self.assertEqual(decode_key_field("a2V5\n", "encryption_public_key"), b"key")
    self.assertEqual(decode_key_field("a2\tV5", "encryption_public_key"), b"key")


TestStreamingChunkSizeIsCheckedAtTheReader._line_specific_bounds = _line_specific_bounds
TestKeyFieldsAreBounded._stray_characters = _stray_characters


class TestAsymmetricProbeReadsAHeaderOfAnySize(unittest.TestCase):
    """1.4 line: releases up to 1.4.9 put no size limit on an asymmetric header."""

    class _Counting(io.BytesIO):
        def __init__(self, data: bytes) -> None:
            super().__init__(data)
            self.bytes_read = 0

        def read(self, size=-1):
            data = super().read(size)
            self.bytes_read += len(data)
            return data

    def test_a_header_larger_than_the_detection_prefix_is_returned_whole(self) -> None:
        header = b"A" * (crypt_cli._DETECT_PREFIX_CAP + 12345)
        handle = self._Counting(header + b":" + b"P" * (3 * crypt_cli._DETECT_PREFIX_CAP))
        content = crypt_cli._read_header_for_asymmetric_probe(handle)
        self.assertEqual(content, header + b":")
        # the payload is not read: at most one piece beyond the header
        self.assertLessEqual(handle.bytes_read, len(header) + 1 + crypt_cli._DETECT_PREFIX_CAP // 4)

    def test_a_colon_at_a_piece_boundary_is_found(self) -> None:
        piece = crypt_cli._DETECT_PREFIX_CAP // 4
        for position in (0, 1, piece - 1, piece, piece + 1, 4 * piece - 1, 4 * piece):
            with self.subTest(position=position):
                data = b"B" * position + b":" + b"tail:more"
                content = crypt_cli._read_header_for_asymmetric_probe(io.BytesIO(data))
                self.assertEqual(content, b"B" * position + b":")

    def test_a_file_without_a_colon_is_returned_as_before(self) -> None:
        data = b'{"format_version": 3}---ENCRYPTED_DATA---payload'
        self.assertEqual(
            crypt_cli._read_header_for_asymmetric_probe(io.BytesIO(data.replace(b":", b"="))),
            data.replace(b":", b"="),
        )
        self.assertEqual(crypt_cli._read_header_for_asymmetric_probe(io.BytesIO(b"")), b"")

    def test_the_header_is_held_once(self) -> None:
        """Review: one growing buffer, not a list of pieces joined at the end."""
        import tracemalloc

        header = b"A" * (6 * 1024 * 1024)
        stream = io.BytesIO(header + b":payload")
        tracemalloc.start()
        try:
            content = crypt_cli._read_header_for_asymmetric_probe(stream)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(content), len(header) + 1)
        self.assertIsInstance(content, bytearray)
        # the header once, plus one read piece and the buffer's growth slack
        self.assertLess(peak, int(len(header) * 1.6))

    def test_an_asymmetric_header_beyond_the_prefix_still_reaches_the_asymmetric_path(
        self,
    ) -> None:
        meta = {
            "format_version": 7,
            "mode": "asymmetric",
            "asymmetric": {
                "recipients": [{"key_id": "x" * 64} for _ in range(60000)],
                "sender": {"key_id": "s"},
            },
        }
        header = base64.b64encode(json.dumps(meta).encode("utf-8"))
        self.assertGreater(len(header), crypt_cli._DETECT_PREFIX_CAP)
        content = crypt_cli._read_header_for_asymmetric_probe(io.BytesIO(header + b":payload"))
        parsed = json.loads(base64.b64decode(content[: content.index(b":")]))
        self.assertEqual((parsed["format_version"], parsed["mode"]), (7, "asymmetric"))

    def test_the_decrypt_probe_uses_it(self) -> None:
        path = os.path.join(os.path.dirname(crypt_cli.__file__), "crypt_cli.py")
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        self.assertIn("content = _read_header_for_asymmetric_probe(f)", source)
        self.assertNotIn("content = f.read(_DETECT_PREFIX_CAP)", source)


class TestDetectionPrefixBoundary(unittest.TestCase):
    def test_a_colon_on_either_side_of_the_prefix_end(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        path = os.path.join(tmp, "file.enc")
        header = _asymmetric_header()
        with open(path, "wb") as handle:
            handle.write(header + b":" + b"A" * 64)
        with mock.patch.object(crypt_cli, "_DETECT_PREFIX_CAP", len(header) + 1):
            self.assertEqual(crypt_cli.detect_encryption_type(path)["type"], "asymmetric")
        with mock.patch.object(crypt_cli, "_DETECT_PREFIX_CAP", len(header)):
            self.assertEqual(
                crypt_cli.detect_encryption_type(path), {"type": "symmetric", "format_version": 0}
            )


if __name__ == "__main__":
    unittest.main()
