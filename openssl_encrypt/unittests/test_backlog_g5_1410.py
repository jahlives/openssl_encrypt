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


class TestStreamingPartIsOverwrittenBeforeRemoval(unittest.TestCase):
    """gitlab#384 item 2: a discarded ``.part`` is shredded, not just unlinked."""

    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory(prefix="g5-part-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def _decrypt_recording_discards(self, corrupt_offset_from_end: int):
        from openssl_encrypt.modules import streaming
        from openssl_encrypt.modules.streaming import StreamingDecryptor

        encrypted, key, metadata_b64, nonce_prefix, chunk_count = _streamed_file(
            self.tmp, os.urandom(5000)
        )
        with open(encrypted, "r+b") as handle:
            handle.seek(-corrupt_offset_from_end, os.SEEK_END)
            byte = handle.read(1)
            handle.seek(-1, os.SEEK_CUR)
            handle.write(bytes([byte[0] ^ 0xFF]))
        seen = []
        real_shred = streaming_shred_target()

        def recording_shred(path, passes=3, quiet=False, secure_mode=False):
            with open(path, "rb") as staged:
                seen.append((os.path.basename(path), len(staged.read()), passes, quiet))
            return real_shred(path, passes=passes, quiet=quiet, secure_mode=secure_mode)

        output = os.path.join(self.tmp, "out.bin")
        decryptor = StreamingDecryptor(
            key=key, algorithm="aes-gcm", nonce_prefix=nonce_prefix, chunk_size=1024
        )
        with mock.patch("openssl_encrypt.modules.crypt_utils.secure_shred_file", recording_shred):
            with self.assertRaises(Exception):
                decryptor.decrypt_file(encrypted, output, metadata_b64, chunk_count, quiet=True)
        self.assertTrue(hasattr(streaming, "_discard_staged_plaintext"))
        return seen, output

    def test_part_is_shredded_after_a_trailer_failure(self) -> None:
        seen, output = self._decrypt_recording_discards(corrupt_offset_from_end=1)
        self.assertEqual(len(seen), 1, seen)
        name, staged_bytes, passes, quiet = seen[0]
        self.assertTrue(name.endswith(".part"))
        self.assertEqual(staged_bytes, 5000)  # all plaintext was staged, unverified
        self.assertEqual((passes, quiet), (1, True))
        self.assertEqual(os.listdir(self.tmp), ["plain.enc"])
        self.assertFalse(os.path.exists(output))

    def test_part_is_shredded_after_a_mid_stream_failure(self) -> None:
        # a byte inside the last chunk's ciphertext: the first chunks are staged
        seen, output = self._decrypt_recording_discards(corrupt_offset_from_end=60)
        self.assertEqual(len(seen), 1, seen)
        self.assertTrue(seen[0][0].endswith(".part"))
        self.assertGreater(seen[0][1], 0)
        self.assertEqual(os.listdir(self.tmp), ["plain.enc"])
        self.assertFalse(os.path.exists(output))

    def test_part_is_removed_when_the_shredder_declines(self) -> None:
        from openssl_encrypt.modules import streaming

        staged = os.path.join(self.tmp, "x.part")
        with open(staged, "wb") as handle:
            handle.write(b"plaintext")
        with mock.patch(
            "openssl_encrypt.modules.crypt_utils.secure_shred_file", return_value=False
        ):
            streaming._discard_staged_plaintext(staged)
        self.assertFalse(os.path.exists(staged))
        streaming._discard_staged_plaintext(staged)  # already gone: no error
        streaming._discard_staged_plaintext(None)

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


def streaming_shred_target():
    """The real shredder (looked up late so the patch above can wrap it)."""
    from openssl_encrypt.modules import crypt_utils

    return crypt_utils.secure_shred_file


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
        for name in ("cmake", "ninja"):
            self.assertEqual(modules[name].get("cleanup"), ["*"], name)
        # modules whose files the application needs at run time keep everything
        for name in ("liboqs", "python3-dependencies", "openssl-encrypt"):
            self.assertNotIn("*", modules[name].get("cleanup", []), name)

    def test_the_flatpak_lock_is_audited_without_blocking_a_pipeline(self) -> None:
        import yaml

        pipeline = yaml.safe_load(_read(".gitlab-ci.yml"))
        job = pipeline["flatpak-dependency-audit"]
        self.assertIs(job["allow_failure"], True)
        self.assertEqual(job["rules"], pipeline["flatpak-lock-freshness"]["rules"])
        audit = [line for line in job["script"] if line.startswith("pip-audit")]
        self.assertEqual(len(audit), 1)
        self.assertIn("--require-hashes", audit[0])
        self.assertIn("--disable-pip", audit[0])
        self.assertIn("flatpak/requirements-flatpak.txt", audit[0])
