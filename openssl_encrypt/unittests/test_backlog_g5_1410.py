"""Regression tests for the G5 residual batch (gitlab#384 / #385 / #388)."""

import os
import unittest
from unittest import mock

import pytest

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules import pqc as pqc_module

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LINE_IS_15 = not hasattr(pqc_module, "W24_AES_GCM_ALIAS_LABELS")

needs_liboqs = pytest.mark.skipif(not pqc_module.LIBOQS_AVAILABLE, reason="liboqs not available")


def _read(relative_path: str) -> str:
    with open(os.path.join(REPO_ROOT, relative_path), encoding="utf-8") as handle:
        return handle.read()


@needs_liboqs
class TestNativeXChaChaIsNeverReplaced(unittest.TestCase):
    """gitlab#385 item 2: no silent ChaCha20-Poly1305 in place of XChaCha."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cipher = pqc_module.PQCipher(
            "ML-KEM-768", quiet=True, encryption_data="xchacha20-poly1305"
        )
        cls.public_key, cls.private_key = cls.cipher.generate_keypair()
        cls.blob = cls.cipher.encrypt(b"payload", cls.public_key)

    def _without_xchacha(self):
        implementation = crypt_core.XChaCha20Poly1305
        patcher = mock.patch.object(crypt_core, "XChaCha20Poly1305", implementation)
        patcher.start()
        self.addCleanup(patcher.stop)
        del crypt_core.XChaCha20Poly1305

    def test_roundtrip_with_the_real_implementation(self) -> None:
        self.assertEqual(self.cipher.decrypt(self.blob, self.private_key), b"payload")

    def test_encrypt_refuses_when_the_implementation_is_missing(self) -> None:
        self._without_xchacha()
        substitute = mock.MagicMock()
        with mock.patch.object(self.cipher, "ChaCha20Poly1305", substitute):
            with self.assertRaises(ValueError) as caught:
                self.cipher.encrypt(b"payload", self.public_key)
        self.assertIn("refusing to substitute", str(caught.exception))
        substitute.assert_not_called()

    def test_decrypt_when_the_implementation_is_missing(self) -> None:
        self._without_xchacha()
        if LINE_IS_15:
            substitute = mock.MagicMock()
            with mock.patch.object(self.cipher, "ChaCha20Poly1305", substitute):
                with self.assertRaises(ValueError) as caught:
                    self.cipher.decrypt(self.blob, self.private_key)
            self.assertIn("refusing to substitute", str(caught.exception))
            substitute.assert_not_called()
        else:
            # 1.4 line: what 1.4.9 decrypts keeps decrypting.
            self.assertEqual(self.cipher.decrypt(self.blob, self.private_key), b"payload")


@needs_liboqs
class TestUnknownDataCipherLabelIsRefusedEarly(unittest.TestCase):
    """gitlab#385 item 6: the refusal comes before any KEM operation."""

    def test_refused_before_the_kem_step(self) -> None:
        kem = mock.MagicMock(side_effect=AssertionError("KEM used before the refusal"))
        if LINE_IS_15:
            with mock.patch.object(pqc_module.oqs, "KeyEncapsulation", kem):
                with self.assertRaises(ValueError) as caught:
                    pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="rot13-gcm")
        else:
            cipher = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="rot13-gcm")
            with mock.patch.object(pqc_module.oqs, "KeyEncapsulation", kem):
                with self.assertRaises(ValueError) as caught:
                    cipher.encrypt(b"payload", b"\x00" * 1184)
        self.assertIn("Unsupported encryption_data cipher 'rot13-gcm'", str(caught.exception))
        kem.assert_not_called()

    def test_label_text_is_escaped_and_cut(self) -> None:
        label = "\x1b[2Jevil" + "x" * 100
        if LINE_IS_15:
            with self.assertRaises(ValueError) as caught:
                pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data=label)
        else:
            cipher = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data=label)
            with self.assertRaises(ValueError) as caught:
                cipher.encrypt(b"payload", b"\x00" * 1184)
        self.assertNotIn("\x1b", str(caught.exception))
        self.assertNotIn("x" * 60, str(caught.exception))

    def test_non_string_label_is_refused(self) -> None:
        if LINE_IS_15:
            with self.assertRaises(ValueError):
                pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data=None)
        else:
            cipher = pqc_module.PQCipher("ML-KEM-768", quiet=True)
            cipher.encryption_data = None
            with self.assertRaises(ValueError):
                cipher.encrypt(b"payload", b"\x00" * 1184)

    @unittest.skipIf(LINE_IS_15, "1.4 line only")
    def test_14x_decryption_of_an_unknown_label_is_unchanged(self) -> None:
        writer = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="aes-gcm")
        public_key, private_key = writer.generate_keypair()
        blob = writer.encrypt(b"payload", public_key)
        reader = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="rot13-gcm")
        self.assertEqual(reader.decrypt(blob, private_key), b"payload")


def _streamed_file(directory: str, data: bytes):
    """Write ``data`` as a streamed payload; returns what a decryptor needs."""
    import base64
    import json
    import secrets

    from openssl_encrypt.modules.streaming import StreamingEncryptor

    key = secrets.token_bytes(32)
    plain = os.path.join(directory, "plain.bin")
    with open(plain, "wb") as handle:
        handle.write(data)
    encrypted = os.path.join(directory, "plain.enc")
    encryptor = StreamingEncryptor(key=key, algorithm="aes-gcm", chunk_size=1024)
    chunk_count = encryptor.get_chunk_count(len(data))
    metadata = {
        "format_version": 12,
        "streaming": {
            "enabled": True,
            "chunk_size": 1024,
            "chunk_count": chunk_count,
            "nonce_prefix": base64.b64encode(encryptor.nonce_prefix).decode("ascii"),
        },
        "encryption": {"cascade": False, "algorithm": "aes-gcm"},
    }
    metadata_b64 = base64.b64encode(json.dumps(metadata).encode("utf-8"))
    encryptor.encrypt_file(plain, encrypted, metadata_b64, chunk_count, quiet=True)
    os.unlink(plain)
    return encrypted, key, metadata_b64, encryptor.nonce_prefix, chunk_count


class TestStagedPlaintextIsDiscardedThroughItsDescriptor(unittest.TestCase):
    """gitlab#384 item 2 and its review: a discarded ``.part`` is overwritten
    through the descriptor that wrote it, and only that file is ever removed."""

    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory(prefix="g5-part-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def _failing_decrypt(self, corrupt_offset_from_end: int = 1, before_discard=None):
        """Run a streamed decryption that fails; returns (exception, stderr text, part path).

        ``before_discard(part_path)`` runs right before the staged file is
        discarded -- the moment another user of the directory would act.
        """
        import contextlib
        import io

        from openssl_encrypt.modules import streaming
        from openssl_encrypt.modules.streaming import StreamingDecryptor

        encrypted, key, metadata_b64, nonce_prefix, chunk_count = _streamed_file(
            self.tmp, b"\xa5" * 5000
        )
        with open(encrypted, "r+b") as handle:
            handle.seek(-corrupt_offset_from_end, os.SEEK_END)
            byte = handle.read(1)
            handle.seek(-1, os.SEEK_CUR)
            handle.write(bytes([byte[0] ^ 0xFF]))
        seen = []
        real_discard = streaming._StagedPlaintext.discard

        def discard(staged):
            seen.append(staged.path)
            if before_discard is not None and staged.path is not None:
                before_discard(staged.path)
            return real_discard(staged)

        output = os.path.join(self.tmp, "out.bin")
        decryptor = StreamingDecryptor(
            key=key, algorithm="aes-gcm", nonce_prefix=nonce_prefix, chunk_size=1024
        )
        err = io.StringIO()
        caught = None
        with mock.patch.object(streaming._StagedPlaintext, "discard", discard):
            with contextlib.redirect_stderr(err):
                try:
                    decryptor.decrypt_file(encrypted, output, metadata_b64, chunk_count, quiet=True)
                except BaseException as error:  # noqa: B036 - the test inspects it
                    caught = error
        self.assertFalse(os.path.exists(output))
        self.assertEqual(len(seen), 1, seen)
        self.assertTrue(seen[0].endswith(".part"))
        return caught, err.getvalue(), seen[0]

    def _keep_a_link(self, part_path: str) -> None:
        os.link(part_path, os.path.join(self.tmp, "kept"))

    def _kept(self) -> bytes:
        with open(os.path.join(self.tmp, "kept"), "rb") as handle:
            return handle.read()

    def test_the_data_is_overwritten_before_the_name_is_removed(self) -> None:
        from openssl_encrypt.modules.crypt_errors import AuthenticationError

        caught, text, _part = self._failing_decrypt(before_discard=self._keep_a_link)
        self.assertIsInstance(caught, AuthenticationError)
        self.assertEqual(self._kept(), bytes(5000))  # all staged plaintext, now zeros
        self.assertEqual(sorted(os.listdir(self.tmp)), ["kept", "plain.enc"])
        self.assertEqual(text, "")

    def test_a_mid_stream_failure_is_overwritten_too(self) -> None:
        caught, _text, _part = self._failing_decrypt(
            corrupt_offset_from_end=60, before_discard=self._keep_a_link
        )
        self.assertIsNotNone(caught)
        kept = self._kept()
        self.assertGreater(len(kept), 0)
        self.assertEqual(kept, bytes(len(kept)))
        self.assertEqual(sorted(os.listdir(self.tmp)), ["kept", "plain.enc"])

    def test_a_directory_put_under_the_name_is_not_emptied(self) -> None:
        def swap(part_path: str) -> None:
            os.rename(part_path, os.path.join(self.tmp, "kept"))
            os.mkdir(part_path)
            with open(os.path.join(part_path, "victim.txt"), "wb") as handle:
                handle.write(b"somebody else's data")

        caught, text, part = self._failing_decrypt(before_discard=swap)
        self.assertIsNotNone(caught)
        with open(os.path.join(part, "victim.txt"), "rb") as handle:
            self.assertEqual(handle.read(), b"somebody else's data")
        self.assertEqual(self._kept(), bytes(5000))  # the real staged file, wherever it went
        self.assertIn("was replaced", text)

    def test_a_link_to_another_file_is_neither_overwritten_nor_removed(self) -> None:
        victim = os.path.join(self.tmp, "victim.bin")
        with open(victim, "wb") as handle:
            handle.write(b"victim" * 1000)

        def swap(part_path: str) -> None:
            os.rename(part_path, os.path.join(self.tmp, "kept"))
            os.link(victim, part_path)

        caught, text, part = self._failing_decrypt(before_discard=swap)
        self.assertIsNotNone(caught)
        with open(victim, "rb") as handle:
            self.assertEqual(handle.read(), b"victim" * 1000)
        self.assertTrue(os.path.samefile(victim, part))
        self.assertEqual(self._kept(), bytes(5000))
        self.assertIn("was replaced", text)

    def test_a_symlink_under_the_name_is_not_followed(self) -> None:
        victim = os.path.join(self.tmp, "victim.bin")
        with open(victim, "wb") as handle:
            handle.write(b"victim")

        def swap(part_path: str) -> None:
            os.rename(part_path, os.path.join(self.tmp, "kept"))
            os.symlink(victim, part_path)

        _caught, text, part = self._failing_decrypt(before_discard=swap)
        with open(victim, "rb") as handle:
            self.assertEqual(handle.read(), b"victim")
        self.assertTrue(os.path.islink(part))
        self.assertIn("was replaced", text)

    def test_a_huge_sparse_file_under_the_name_is_not_written(self) -> None:
        size = 1 << 40

        def swap(part_path: str) -> None:
            os.rename(part_path, os.path.join(self.tmp, "kept"))
            with open(part_path, "wb") as handle:
                handle.truncate(size)

        _caught, text, part = self._failing_decrypt(before_discard=swap)
        st = os.stat(part)
        self.assertEqual(st.st_size, size)
        self.assertLess(st.st_blocks * 512, 1 << 20)
        self.assertIn("was replaced", text)

    def test_a_file_that_cannot_be_removed_is_reported_even_when_quiet(self) -> None:
        from openssl_encrypt.modules import streaming
        from openssl_encrypt.modules.crypt_errors import AuthenticationError

        real_unlink = os.unlink

        def unlink(path, *args, **kwargs):
            if str(path).endswith(".part"):
                raise PermissionError(13, "denied")
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(streaming.os, "unlink", unlink):
            caught, text, part = self._failing_decrypt()
        self.assertIsInstance(caught, AuthenticationError)  # not the PermissionError
        self.assertIn("could not be removed", text)
        self.assertIn(os.path.basename(part), text)
        with open(part, "rb") as handle:
            self.assertEqual(handle.read(), bytes(5000))  # overwritten all the same

    def test_an_interrupt_during_the_overwrite_keeps_the_original_error(self) -> None:
        from openssl_encrypt.modules import streaming
        from openssl_encrypt.modules.crypt_errors import AuthenticationError

        def pwrite(*_args, **_kwargs):
            raise KeyboardInterrupt

        with mock.patch.object(streaming.os, "pwrite", pwrite):
            caught, _text, part = self._failing_decrypt()
        self.assertIsInstance(caught, AuthenticationError)
        self.assertFalse(os.path.lexists(part))

    def test_no_descriptor_is_left_open(self) -> None:
        fd_dir = "/proc/self/fd"
        if not os.path.isdir(fd_dir):
            self.skipTest("no /proc/self/fd here")
        before = len(os.listdir(fd_dir))
        self._failing_decrypt()
        self._failing_decrypt(corrupt_offset_from_end=60)
        self.test_successful_decryption_is_unchanged()
        self.assertEqual(len(os.listdir(fd_dir)), before)

    def test_the_recursive_shredder_is_not_used(self) -> None:
        source = _read("openssl_encrypt/modules/streaming.py")
        self.assertNotIn("secure_shred_file", source)
        self.assertNotIn("_discard_staged_plaintext", source)

    def test_staging_relative_to_a_directory_descriptor(self) -> None:
        from openssl_encrypt.modules import streaming

        if not streaming._STAGED_DIR_FD_SUPPORTED:
            self.skipTest("no descriptor-relative file access here")
        private = os.path.join(self.tmp, "private")
        os.mkdir(private, 0o700)
        dir_fd = os.open(private, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, dir_fd)
        moved = os.path.join(self.tmp, "moved-away")
        decoy = private
        target = os.path.join(private, "archive.tar")

        staged = streaming._StagedPlaintext(target, dir_fd)
        with staged.open() as handle:
            handle.write(b"verified")
        # the directory's name now leads somewhere else
        os.rename(private, moved)
        os.mkdir(decoy)
        staged.commit()
        self.assertEqual(os.listdir(decoy), [])
        self.assertEqual(os.listdir(moved), ["archive.tar"])
        with open(os.path.join(moved, "archive.tar"), "rb") as handle:
            self.assertEqual(handle.read(), b"verified")

        staged = streaming._StagedPlaintext(target, dir_fd)
        with staged.open() as handle:
            handle.write(b"unverified")
        staged.discard()
        self.assertEqual(os.listdir(decoy), [])
        self.assertEqual(os.listdir(moved), ["archive.tar"])

    def test_successful_decryption_is_unchanged(self) -> None:
        from openssl_encrypt.modules.streaming import StreamingDecryptor

        data = os.urandom(5000)
        encrypted, key, metadata_b64, nonce_prefix, chunk_count = _streamed_file(self.tmp, data)
        output = os.path.join(self.tmp, "out.bin")
        decryptor = StreamingDecryptor(
            key=key, algorithm="aes-gcm", nonce_prefix=nonce_prefix, chunk_size=1024
        )
        self.assertTrue(
            decryptor.decrypt_file(encrypted, output, metadata_b64, chunk_count, quiet=True)
        )
        with open(output, "rb") as handle:
            self.assertEqual(handle.read(), data)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["out.bin", "plain.enc"])
        self.assertEqual(os.stat(output).st_mode & 0o777, 0o600)
        os.unlink(output)


class TestNothingStagedIsLeftAfterALateFailure(unittest.TestCase):
    """gitlab#384 review: failures after the last chunk discard the staged data too."""

    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory(prefix="g5-late-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        self.data = b"\x5a" * 5000

    def _decrypt(self):
        import contextlib
        import io

        from openssl_encrypt.modules.streaming import StreamingDecryptor

        encrypted, key, metadata_b64, nonce_prefix, chunk_count = _streamed_file(
            self.tmp, self.data
        )
        output = os.path.join(self.tmp, "out.bin")
        decryptor = StreamingDecryptor(
            key=key, algorithm="aes-gcm", nonce_prefix=nonce_prefix, chunk_size=1024
        )
        err = io.StringIO()
        caught = None
        with contextlib.redirect_stderr(err):
            try:
                decryptor.decrypt_file(encrypted, output, metadata_b64, chunk_count, quiet=True)
            except BaseException as error:  # noqa: B036 - the test inspects it
                caught = error
        return caught, err.getvalue(), output

    def _leftovers(self):
        return sorted(name for name in os.listdir(self.tmp) if name.endswith(".part"))

    def _open_descriptors(self):
        return set(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None

    def _capture_kept_copy(self):
        """Hard-link the staged file right before it is discarded, to read it afterwards."""
        from openssl_encrypt.modules import streaming

        real_discard = streaming._StagedPlaintext.discard
        kept = os.path.join(self.tmp, "kept")

        def discard(staged):
            if staged.path is not None and not os.path.exists(kept):
                os.link(staged.path, kept)
            return real_discard(staged)

        patcher = mock.patch.object(streaming._StagedPlaintext, "discard", discard)
        patcher.start()
        self.addCleanup(patcher.stop)
        return kept

    def test_a_failing_final_flush_discards_the_staged_data(self) -> None:
        import io

        kept = self._capture_kept_copy()
        real_close = io.BufferedWriter.close
        failed = []

        class FailingWriter(io.BufferedWriter):
            def close(self):
                if not failed:
                    failed.append(True)
                    real_close(self)
                    raise OSError(28, "No space left on device")
                return real_close(self)

        real_fdopen = os.fdopen

        def fdopen(fd, mode="r", *args, **kwargs):
            if mode == "wb":
                return FailingWriter(io.FileIO(fd, "w"))
            return real_fdopen(fd, mode, *args, **kwargs)

        before = self._open_descriptors()
        with mock.patch("openssl_encrypt.modules.streaming.os.fdopen", fdopen):
            caught, text, output = self._decrypt()
        self.assertIsInstance(caught, OSError)
        self.assertTrue(failed)
        self.assertFalse(os.path.exists(output))
        self.assertEqual(self._leftovers(), [])
        with open(kept, "rb") as handle:
            self.assertEqual(handle.read(), bytes(len(self.data)))
        if before is not None:
            self.assertEqual(self._open_descriptors(), before)

    def test_a_failing_rename_discards_the_staged_data(self) -> None:
        kept = self._capture_kept_copy()
        before = self._open_descriptors()
        with mock.patch(
            "openssl_encrypt.modules.streaming.os.replace", side_effect=OSError(13, "denied")
        ):
            caught, text, output = self._decrypt()
        self.assertIsInstance(caught, OSError)
        self.assertFalse(os.path.exists(output))
        self.assertEqual(self._leftovers(), [])
        with open(kept, "rb") as handle:
            self.assertEqual(handle.read(), bytes(len(self.data)))
        if before is not None:
            self.assertEqual(self._open_descriptors(), before)

    def test_an_interrupt_after_the_last_chunk_discards_the_staged_data(self) -> None:
        from openssl_encrypt.modules.streaming import StreamingDecryptor

        with mock.patch.object(
            StreamingDecryptor, "_derive_hmac_key", side_effect=KeyboardInterrupt()
        ):
            caught, text, output = self._decrypt()
        self.assertIsInstance(caught, KeyboardInterrupt)
        self.assertFalse(os.path.exists(output))
        self.assertEqual(self._leftovers(), [])

    def test_a_staged_file_swapped_before_the_rename_is_not_installed(self) -> None:
        from openssl_encrypt.modules import streaming
        from openssl_encrypt.modules.crypt_errors import DecryptionError

        real_commit = streaming._StagedPlaintext.commit
        planted = []

        def commit(staged):
            os.rename(staged.path, staged.path + ".moved")
            with open(staged.path, "wb") as handle:
                handle.write(b"planted by somebody else")
            planted.append(staged.path)
            return real_commit(staged)

        with mock.patch.object(streaming._StagedPlaintext, "commit", commit):
            caught, text, output = self._decrypt()
        self.assertIsInstance(caught, DecryptionError)
        self.assertFalse(os.path.exists(output))
        # the planted file is not ours: left alone and reported
        with open(planted[0], "rb") as handle:
            self.assertEqual(handle.read(), b"planted by somebody else")
        self.assertIn("was replaced by something else", text)
        # ours was overwritten through its descriptor although its name moved
        with open(planted[0] + ".moved", "rb") as handle:
            self.assertEqual(handle.read(), bytes(len(self.data)))

    def test_an_interrupt_right_after_the_rename_leaves_the_output_intact(self) -> None:
        """Third review: the kept descriptor is the installed output by then."""
        from openssl_encrypt.modules import streaming

        real_replace = os.replace

        def replace_then_interrupt(*args, **kwargs):
            real_replace(*args, **kwargs)
            raise KeyboardInterrupt()

        with mock.patch.object(streaming.os, "replace", replace_then_interrupt):
            caught, text, output = self._decrypt()
        self.assertIsInstance(caught, KeyboardInterrupt)
        with open(output, "rb") as handle:
            self.assertEqual(handle.read(), self.data)
        self.assertEqual([n for n in os.listdir(self.tmp) if n.endswith(".part")], [])

    def test_a_file_renumbered_after_its_writer_closed_still_decrypts(self) -> None:
        """Third review: our own descriptor disagreeing means "cannot tell", not "replaced"."""
        from openssl_encrypt.modules import streaming

        real_commit = streaming._StagedPlaintext.commit

        def commit(staged):
            self.assertTrue(staged._identity_reliable)
            # as if the filesystem gave the file a new number after creation:
            # both the name and our descriptor now report the same new one
            staged._identity = (staged._identity[0], staged._identity[1] + 12345)
            return real_commit(staged)

        with mock.patch.object(streaming._StagedPlaintext, "commit", commit):
            caught, text, output = self._decrypt()
        self.assertIsNone(caught, text)
        with open(output, "rb") as handle:
            self.assertEqual(handle.read(), self.data)

    def test_a_filesystem_without_stable_inode_numbers_still_decrypts(self) -> None:
        from openssl_encrypt.modules import streaming

        real_lstat = streaming._StagedPlaintext._lstat_name
        counter = [0]

        def unstable(staged):
            st = real_lstat(staged)
            if st is None:
                return None
            counter[0] += 1
            values = list(st)
            values[1] = st.st_ino + 1000 + counter[0]  # st_ino differs at every look
            return os.stat_result(values)

        with mock.patch.object(streaming._StagedPlaintext, "_lstat_name", unstable):
            caught, text, output = self._decrypt()
        self.assertIsNone(caught, text)
        with open(output, "rb") as handle:
            self.assertEqual(handle.read(), self.data)
        self.assertEqual(self._leftovers(), [])

    def test_without_a_second_descriptor_the_removal_is_reported(self) -> None:
        from openssl_encrypt.modules import streaming

        real_dup = os.dup

        def dup(fd):
            raise OSError(24, "Too many open files")

        with mock.patch("openssl_encrypt.modules.streaming.os.dup", dup):
            with mock.patch(
                "openssl_encrypt.modules.streaming.os.replace", side_effect=OSError(13, "denied")
            ):
                caught, text, output = self._decrypt()
        del real_dup
        self.assertIsInstance(caught, OSError)
        self.assertEqual(self._leftovers(), [])
        self.assertIn("removed without being overwritten", text)

    def test_the_overwrite_works_without_positional_writes(self) -> None:
        from openssl_encrypt.modules import streaming

        target = os.path.join(self.tmp, "x.bin")
        staged = streaming._StagedPlaintext(target)
        handle = staged.open()
        handle.write(b"secret" * 100)
        handle.close()
        kept = os.path.join(self.tmp, "kept")
        os.link(staged.path, kept)
        with mock.patch.object(streaming.os, "pwrite", create=True, new=None):
            # hasattr() must be False: delete the attribute for the call
            del streaming.os.pwrite
            staged.discard()
        with open(kept, "rb") as handle:
            self.assertEqual(handle.read(), bytes(600))


class TestXChaChaLabelWithATwelveByteNonce(unittest.TestCase):
    """gitlab#385 review: what releases up to 1.4.9 wrote through the ChaCha20
    fallback is the same bytes the XChaCha class produces for a 12-byte nonce,
    so those files keep decrypting on both lines."""

    def test_the_primitive_is_plain_chacha20_poly1305_for_a_12_byte_nonce(self) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        key, nonce, aad = os.urandom(32), os.urandom(12), b"header"
        expected = ChaCha20Poly1305(key).encrypt(nonce, b"payload", aad)
        self.assertEqual(
            crypt_core.XChaCha20Poly1305(key).encrypt(nonce, b"payload", aad), expected
        )
        self.assertEqual(
            crypt_core.XChaCha20Poly1305(key).decrypt(nonce, expected, aad), b"payload"
        )

    @needs_liboqs
    def test_a_file_written_through_the_old_fallback_decrypts(self) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        nonces = []

        class OldFallback:
            """What the fallback of releases up to 1.4.9 put in place of XChaCha."""

            def __init__(self, key):
                self._cipher = ChaCha20Poly1305(bytes(key))

            def encrypt(self, nonce, data, associated_data=None):
                nonces.append(len(nonce))
                return self._cipher.encrypt(nonce, data, associated_data)

        writer = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="xchacha20-poly1305")
        public_key, private_key = writer.generate_keypair()
        with mock.patch.object(crypt_core, "XChaCha20Poly1305", OldFallback):
            blob = writer.encrypt(b"written by the fallback", public_key)
        self.assertEqual(nonces, [12])
        reader = pqc_module.PQCipher("ML-KEM-768", quiet=True, encryption_data="xchacha20-poly1305")
        self.assertEqual(reader.decrypt(blob, private_key), b"written by the fallback")


class TestFlatpakBuildResiduals(unittest.TestCase):
    """gitlab#388 items 3-5: per-user runtime install, build tools cleaned up, audit job."""

    def test_flathub_remote_and_runtime_are_installed_per_user(self) -> None:
        script = _read("flatpak/build-flatpak.sh")
        relevant = [
            line.strip()
            for line in script.splitlines()
            if not line.lstrip().startswith(("#", "echo"))
            and ("flatpak remote-add" in line or "flatpak install" in line)
        ]
        self.assertGreaterEqual(len(relevant), 2)
        for line in relevant:
            self.assertIn("--user", line, line)
            self.assertNotIn("--system", line, line)

    def test_build_only_modules_do_not_ship_in_the_app(self) -> None:
        import json

        manifest = json.loads(_read("flatpak/com.opensslencrypt.OpenSSLEncrypt.json"))
        modules = {module["name"]: module for module in manifest["modules"]}
        # since the freedesktop 26.08 runtime cmake and ninja come from the SDK and are
        # no modules of the manifest; one that is built here again must not ship
        for name in ("cmake", "ninja"):
            if name in modules:
                self.assertEqual(modules[name].get("cleanup"), ["*"], name)
        self.assertEqual(manifest["sdk"], "org.freedesktop.Sdk")
        self.assertEqual(manifest["runtime-version"], "26.08")
        # modules whose files the application needs at run time keep everything
        for name in ("liboqs", "python3-dependencies", "openssl-encrypt"):
            self.assertNotIn("*", modules[name].get("cleanup", []), name)

    def test_the_flatpak_lock_is_audited_without_blocking_a_pipeline(self) -> None:
        import yaml

        pipeline = yaml.safe_load(_read(".gitlab-ci.yml"))
        job = pipeline["flatpak-dependency-audit"]
        self.assertIs(job["allow_failure"], True)
        # development branches only: never on tags or release branches
        self.assertEqual(len(job["rules"]), 1)
        self.assertIn("feature", job["rules"][0]["if"])
        for rule in job["rules"]:
            self.assertNotIn("CI_COMMIT_TAG", rule["if"])
            self.assertNotIn("releases", rule["if"])
        # the auditor is installed from its hash lock, like the resolver
        installs = [line for line in job["script"] if line.startswith("pip install")]
        self.assertEqual(
            installs, ["pip install --require-hashes --no-deps -r flatpak/requirements-audit.txt"]
        )
        lock = _read("flatpak/requirements-audit.txt")
        self.assertIn("pip-audit==", lock)
        pins = [line for line in lock.splitlines() if line and line[0].isalnum()]
        self.assertTrue(pins)
        for pin in pins:
            self.assertRegex(pin, r"^[A-Za-z0-9_.-]+==[^ ]+ \\$")
        self.assertGreaterEqual(lock.count("--hash=sha256:"), len(pins))
        audit = [line for line in job["script"] if line.startswith("pip-audit")]
        self.assertEqual(len(audit), 1)
        self.assertIn("--require-hashes", audit[0])
        self.assertIn("--disable-pip", audit[0])
        self.assertIn("flatpak/requirements-flatpak.txt", audit[0])

    def test_the_pillow_audit_override_is_narrow_and_temporary(self) -> None:
        """gitlab#429: one finding is ignored, only for the pinned Pillow, until a date."""
        import yaml

        job = yaml.safe_load(_read(".gitlab-ci.yml"))["flatpak-dependency-audit"]
        script = "\n".join(job["script"])
        self.assertEqual(script.count("--ignore-vuln"), 1, script)
        guard = [line for line in job["script"] if "--ignore-vuln" in line]
        self.assertEqual(len(guard), 1)
        # the whole line is pinned: one ID, bound to the affected pin AND to an expiry
        # date, and reset to empty first (a CI/CD variable of that name has no effect)
        self.assertEqual(
            guard[0],
            'PILLOW_AUDIT_OVERRIDE=""; '
            'if grep -q "^pillow==13\\.0\\.0 " flatpak/requirements-flatpak.txt '
            '&& [ "$(date -u +%Y%m%d)" -le 20270331 ]; '
            'then PILLOW_AUDIT_OVERRIDE="--ignore-vuln CVE-2026-137940"; fi',
        )
        audit = [line for line in job["script"] if line.startswith("pip-audit")]
        self.assertEqual(len(audit), 1)
        self.assertIn(" $PILLOW_AUDIT_OVERRIDE ", audit[0])
        self.assertLess(job["script"].index(guard[0]), job["script"].index(audit[0]))
