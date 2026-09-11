#!/usr/bin/env python3
"""
Regression tests for gitlab#304 / github#186: legacy BLAKE3 buffer sizing and
the ml-kem-*-chacha20 metadata schema allowlist.

Bug 1 — BLAKE3 buffer size for legacy formats:
    Releases before 1.3.5 allocated the password buffer in
    ``multi_hash_password`` at exactly ``len(password) + len(salt)`` and
    truncated each 64-byte keyed BLAKE3 digest into it. 1.3.5 (commit
    843ceb3d) enlarged the buffer to a zero-padded 64 bytes whenever BLAKE3
    rounds are configured, which changes the input of the first BLAKE3 round
    and therefore the derived key for every existing file. 1.4.x applied the
    enlarged buffer unconditionally, so files written by 1.0.3-1.3.3
    (format_version <= 6) with BLAKE3 rounds could no longer be decrypted.
    The fix (ported from 1.5.x commit 808693b1) keeps the exact-size buffer
    for ``format_version <= 6`` and the enlarged buffer for 7 and later.

Bug 2 — schema allowlist:
    ``ml-kem-512/768/1024-chacha20`` are implemented on this line but were
    missing from the algorithm enums of the v5-v11 metadata schemas, so older
    files using them were rejected as "invalid file format" before key
    derivation. v3/v4 are deliberately left closed: those formats predate the
    per-file data-cipher field the chacha20 variants rely on.

The Flatpak-era corpus vectors in ``testfiles/v5/test1_fp1*`` (exercised by
``test_pqc.py``) are the end-to-end regression tests: the five BLAKE3 vectors
for bug 1 and ``test1_fp103_mlkem512chacha20_blake3_sha512_scrypt.txt`` for
bug 2 (the two other ``-chacha20`` vectors stay expected-fail for an
unrelated TESTDATA payload-form reason). These unit tests pin the mechanism
so it cannot drift again.
"""

import glob
import hashlib
import json
import os
import unittest

import pytest

from openssl_encrypt.modules import crypt_core

try:
    import blake3 as _blake3

    BLAKE3_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only where blake3 is absent
    BLAKE3_AVAILABLE = False

_PASSWORD = b"1234"
_SALT = b"0123456789abcdef"  # 16 bytes, like the corpus vectors

_SCHEMAS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas")
_CHACHA20_NAMES = ("ml-kem-512-chacha20", "ml-kem-768-chacha20", "ml-kem-1024-chacha20")
_ANCHOR = "ml-kem-1024-hybrid"


def _round_key(salt, i, hashed, format_version):
    """Per-round BLAKE3 key exactly as multi_hash_password derives it."""
    if i == 0 or format_version < 7:
        return hashlib.sha256(salt + str(i).encode()).digest()[:32]
    return bytes(hashed[:32])


def _reference_blake3(password, salt, rounds, format_version):
    """Independent re-implementation of the BLAKE3 stretching stage.

    Legacy (format_version <= 6): buffer is exactly password+salt and every
    64-byte digest is truncated back into it (secure_memcpy copies
    min(len(src), len(dest)) bytes).
    Current (format_version >= 7): buffer is max(64, len) zero-padded, so the
    full 64-byte digest is kept between rounds.
    """
    initial = password + salt
    if format_version >= 7:
        hashed = initial.ljust(max(64, len(initial)), b"\x00")
    else:
        hashed = initial
    for i in range(rounds):
        key = _round_key(salt, i, hashed, format_version)
        digest = _blake3.blake3(bytes(hashed), key=key).digest(64)
        hashed = digest[: len(hashed)]
    return hashed


def _derive(rounds, format_version):
    result = crypt_core.multi_hash_password(
        _PASSWORD, _SALT, {"blake3": rounds}, quiet=True, format_version=format_version
    )
    return bytes(result)


@unittest.skipUnless(BLAKE3_AVAILABLE, "blake3 module not installed")
class TestLegacyBlake3BufferSize(unittest.TestCase):
    """format_version <= 6 must reproduce the pre-1.3.5 exact-size buffer."""

    def test_v6_single_round_matches_exact_size_reference(self):
        self.assertEqual(_derive(1, 6), _reference_blake3(_PASSWORD, _SALT, 1, 6))

    def test_v6_output_is_exact_size_not_64_bytes(self):
        out = _derive(1, 6)
        self.assertEqual(len(out), len(_PASSWORD) + len(_SALT))
        self.assertNotEqual(len(out), 64)

    def test_v6_multi_round_matches_reference(self):
        self.assertEqual(_derive(3, 6), _reference_blake3(_PASSWORD, _SALT, 3, 6))

    def test_every_legacy_version_uses_exact_size_buffer(self):
        for version in (3, 4, 5, 6):
            with self.subTest(format_version=version):
                self.assertEqual(
                    _derive(2, version), _reference_blake3(_PASSWORD, _SALT, 2, version)
                )


@unittest.skipUnless(BLAKE3_AVAILABLE, "blake3 module not installed")
class TestCurrentBlake3BufferSizeUnchanged(unittest.TestCase):
    """The gate must not touch format_version >= 7 (no downgrade of the fix)."""

    def test_v7_single_round_matches_enlarged_reference(self):
        self.assertEqual(_derive(1, 7), _reference_blake3(_PASSWORD, _SALT, 1, 7))

    def test_v7_output_is_64_bytes(self):
        self.assertEqual(len(_derive(1, 7)), 64)

    def test_current_versions_use_enlarged_buffer(self):
        for version in (7, 8, 9, 12, 14):
            with self.subTest(format_version=version):
                self.assertEqual(
                    _derive(2, version), _reference_blake3(_PASSWORD, _SALT, 2, version)
                )

    def test_boundary_v6_and_v7_differ(self):
        """The two behaviours are distinct: the gate really changes the key."""
        self.assertNotEqual(_derive(1, 6), _derive(1, 7))

    def test_without_blake3_buffer_stays_exact_size_on_current_format(self):
        """The enlargement is BLAKE3-specific; other hashes never get padding."""
        out = bytes(
            crypt_core.multi_hash_password(
                _PASSWORD, _SALT, {"sha256": 1}, quiet=True, format_version=9
            )
        )
        self.assertEqual(len(out), len(_PASSWORD) + len(_SALT))


class TestMlKemChaCha20SchemaAllowlist(unittest.TestCase):
    """Every algorithm enum that lists the ML-KEM hybrids must list the chacha20 variants."""

    @staticmethod
    def _enums_with_anchor(node, found):
        if isinstance(node, dict):
            enum = node.get("enum")
            if isinstance(enum, list) and _ANCHOR in enum:
                found.append(enum)
            for value in node.values():
                TestMlKemChaCha20SchemaAllowlist._enums_with_anchor(value, found)
        elif isinstance(node, list):
            for value in node:
                TestMlKemChaCha20SchemaAllowlist._enums_with_anchor(value, found)
        return found

    def test_all_metadata_schemas_with_algorithm_enum_accept_chacha20_names(self):
        paths = sorted(glob.glob(os.path.join(_SCHEMAS_DIR, "metadata_v*_schema.json")))
        self.assertTrue(paths)
        checked = 0
        for path in paths:
            # v3/v4 predate the per-file data-cipher field (encryption_data,
            # read for v5+ only) that the -chacha20 variants rely on; a v3/v4
            # file claiming one cannot be honoured, so those enums stay closed.
            if os.path.basename(path) in ("metadata_v3_schema.json", "metadata_v4_schema.json"):
                continue
            with open(path, "r", encoding="utf-8") as fh:
                schema = json.load(fh)
            for enum in self._enums_with_anchor(schema, []):
                checked += 1
                for name in _CHACHA20_NAMES:
                    with self.subTest(schema=os.path.basename(path), name=name):
                        self.assertIn(name, enum)
        # v5, v6 and v8-v14 carry the enum (v7 and v12 constrain algorithm as a
        # free string; v3/v4 are skipped above)
        self.assertGreaterEqual(checked, 8)

    def test_v5_metadata_with_chacha20_algorithm_validates(self):
        """End-to-end through the validator, on the schema version of the corpus vectors."""
        from openssl_encrypt.modules.json_validator import SecureJSONValidator

        with open(
            os.path.join(_SCHEMAS_DIR, "metadata_v5_schema.json"), "r", encoding="utf-8"
        ) as fh:
            schema = json.load(fh)
        validator = SecureJSONValidator()
        # Build the minimal document the schema accepts, then set the algorithm.
        doc = _minimal_v5_document(schema)
        doc["encryption"]["algorithm"] = "ml-kem-512-chacha20"
        validator.validate_metadata(json.dumps(doc))

    def test_unknown_algorithm_still_rejected(self):
        from openssl_encrypt.modules.json_validator import JSONValidationError, SecureJSONValidator

        with open(
            os.path.join(_SCHEMAS_DIR, "metadata_v5_schema.json"), "r", encoding="utf-8"
        ) as fh:
            schema = json.load(fh)
        doc = _minimal_v5_document(schema)
        doc["encryption"]["algorithm"] = "ml-kem-512-chacha20-nonexistent"
        with pytest.raises(JSONValidationError):
            SecureJSONValidator().validate_metadata(json.dumps(doc))


class TestLegacyFormatsAreReadOnly(unittest.TestCase):
    """Security review of gitlab#304, finding 1: the legacy buffer must never be
    used to WRITE a file. Two layers: encrypt_file refuses an explicit
    format_version < 7, and rekey_file upgrades an inherited legacy version to
    the current write format instead of passing it through."""

    _VECTOR = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "testfiles",
        "v5",
        "test1_fp110_fernet_blake3_shake128_scrypt.txt",
    )

    def test_encrypt_file_refuses_legacy_format_version(self):
        import tempfile

        for version in (3, 4, 5, 6):
            with self.subTest(format_version=version):
                with tempfile.TemporaryDirectory() as tmp:
                    src = os.path.join(tmp, "plain.txt")
                    dst = os.path.join(tmp, "out.enc")
                    with open(src, "wb") as fh:
                        fh.write(b"Hello World\n")
                    # encrypt_file's error decorator wraps the ValueError into
                    # the project's ValidationError; accept either.
                    from openssl_encrypt.modules.crypt_errors import ValidationError

                    with self.assertRaises((ValueError, ValidationError)) as ctx:
                        crypt_core.encrypt_file(
                            src,
                            dst,
                            b"1234",
                            hash_config={"blake3": 1},
                            quiet=True,
                            format_version=version,
                        )
                    reason = str(getattr(ctx.exception, "details", "")) or str(ctx.exception)
                    self.assertIn("Refusing to encrypt", reason)
                    self.assertIn("format_version", reason)
                    # refused before any output was produced
                    self.assertFalse(os.path.exists(dst))

    def test_encrypt_file_still_accepts_current_format(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "plain.txt")
            dst = os.path.join(tmp, "out.enc")
            with open(src, "wb") as fh:
                fh.write(b"Hello World\n")
            crypt_core.encrypt_file(
                src,
                dst,
                b"1234",
                hash_config={"blake3": 1},
                quiet=True,
                format_version=crypt_core.LATEST_STABLE_FORMAT_VERSION,
            )
            self.assertTrue(os.path.exists(dst))
            self.assertEqual(
                crypt_core.decrypt_file(dst, None, b"1234", quiet=True), b"Hello World\n"
            )

    def test_rekey_of_legacy_file_writes_current_format(self):
        """A pre-1.3.5 BLAKE3 file rekeyed without an explicit version must come
        out as the current write format, decryptable with the new password."""
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            dst = os.path.join(tmp, "rekeyed.enc")
            crypt_core.rekey_file(self._VECTOR, dst, b"1234", b"5678", quiet=True)
            meta = crypt_core.extract_file_metadata(dst)
            self.assertEqual(meta["format_version"], crypt_core.LATEST_STABLE_FORMAT_VERSION)
            self.assertEqual(
                crypt_core.decrypt_file(dst, None, b"5678", quiet=True), b"Hello World\n"
            )


class TestReviewFollowUps304(unittest.TestCase):
    """Follow-ups from the gitlab#304 confirmation review."""

    _VECTOR = TestLegacyFormatsAreReadOnly._VECTOR

    def test_rekey_refuses_bad_explicit_target_before_decrypting(self):
        """The refusal is RekeyError (the documented contract) and happens
        before any decrypt or temp file: both are stubbed to fail the test."""
        import tempfile
        from unittest import mock

        from openssl_encrypt.modules.crypt_errors import RekeyError

        def _must_not_run(*_a, **_k):  # pragma: no cover - only on regression
            raise AssertionError("rekey_file touched decrypt/tempfile before the pre-flight")

        for target, needle in (
            (5, "below 7"),
            (8, "sequential-XOR"),
            (crypt_core.LATEST_STABLE_FORMAT_VERSION + 1, "future"),
            (True, "must be an int"),
            ("14", "must be an int"),
        ):
            with self.subTest(new_format_version=target):
                with tempfile.TemporaryDirectory() as tmp:
                    dst = os.path.join(tmp, "rekeyed.enc")
                    with mock.patch.object(crypt_core, "decrypt_file", _must_not_run), mock.patch(
                        "tempfile.mkstemp", _must_not_run
                    ):
                        with self.assertRaises(RekeyError) as ctx:
                            crypt_core.rekey_file(
                                self._VECTOR,
                                dst,
                                b"1234",
                                b"5678",
                                quiet=True,
                                new_format_version=target,
                            )
                    # SecureError puts the reason into str() only under pytest/DEBUG;
                    # `.details` always carries it, so pin that (env-independent).
                    reason = str(getattr(ctx.exception, "details", "")) or str(ctx.exception)
                    self.assertIn("Refusing to rekey", reason)
                    self.assertIn(needle, reason)
                    self.assertFalse(os.path.exists(dst))

    def test_validator_rejects_non_int_and_non_object_metadata(self):
        """Only a real int 1/2 (or an absent field) is a pre-schema document;
        bool/float look-alikes and a non-object top level fail closed."""
        from openssl_encrypt.modules.json_validator import JSONValidationError, SecureJSONValidator

        validator = SecureJSONValidator()
        for doc in (
            {"format_version": True},
            {"format_version": 1.0},
            {"format_version": 2.0},
            {"format_version": "1"},
            [],
            [{"format_version": 1}],
        ):
            with self.subTest(doc=doc):
                with pytest.raises(JSONValidationError):
                    validator.validate_metadata(json.dumps(doc))

    def test_validator_still_passes_real_legacy_versions(self):
        from openssl_encrypt.modules.json_validator import SecureJSONValidator

        validator = SecureJSONValidator()
        for doc in ({"format_version": 1}, {"format_version": 2}, {}):
            with self.subTest(doc=doc):
                self.assertEqual(validator.validate_metadata(json.dumps(doc)), doc)


def _minimal_v5_document(schema):
    """Smallest metadata document the v5 schema accepts (built from the corpus vector)."""
    import base64

    vector = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "testfiles",
        "v5",
        "test1_fp100_mlkem768chacha20_sha256_scrypt.txt",
    )
    with open(vector, "rb") as fh:
        header = fh.read().split(b":", 1)[0]
    return json.loads(base64.b64decode(header))


if __name__ == "__main__":
    unittest.main()
