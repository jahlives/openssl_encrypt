#!/usr/bin/env python3
"""
Regression tests for gitlab#319: cascade envelope DEK re-wrap reused every
layer's (key, nonce).

``wrap_dek_cascade`` derived the per-layer keys AND nonces from
``HKDF(wrap_key, FIXED_SALT)``; ``wrap_key`` is a pure function of the KEK, so
re-wrapping the same DEK under the same KEK with a different AAD (add-recovery,
remove-recovery) produced two AEAD outputs under identical (key, nonce) pairs
-- a textbook nonce-reuse condition that lets an attacker holding two header
versions recover the authentication key of every layer and forge a wrap for
``dek_slot_count = 0`` (defeating the F17/F18 slot-stripping defense).

The fix gives every cascade wrap its own random 32-byte salt, written as
``encryption.cascade_wrap_salt`` (excluded from the bulk AAD like
``wrapped_dek``). A file without the field is a legacy file wrapped with the
historical fixed salt and MUST still decrypt; a file WITH the field MUST NOT
unwrap under the fixed salt (no downgrade).
"""

import base64
import json
import os
import secrets
import tempfile
import unittest

from openssl_encrypt.modules import envelope as _env
from openssl_encrypt.modules.crypt_core import (
    _derive_envelope_kek,
    add_recovery_slots,
    decrypt_file,
    encrypt_file,
    rekey_file,
    remove_recovery_slot,
)
from openssl_encrypt.modules.crypt_errors import (
    AuthenticationError,
    DecryptionError,
    ValidationError,
)
from openssl_encrypt.modules.recovery_slots import generate_recovery_code

HERE = os.path.dirname(os.path.abspath(__file__))
LEGACY_FIXTURE = os.path.join(HERE, "testfiles", "envelope_cascade_fixed_salt_legacy.enc")
WRITER_KAT_MANIFEST = os.path.join(HERE, "testfiles", "format_spec", "writer_kat", "manifest.json")

PASSWORD = b"primary-password-correct-horse-9"
PLAINTEXT = b"cascade wrap salt round-trip payload, several blocks long.\n" * 8
CHAIN = ["aes-gcm", "chacha20-poly1305"]
_FAIL = (DecryptionError, AuthenticationError, ValidationError)


def _encrypt(**kwargs) -> bytes:
    params = dict(
        input_file=PLAINTEXT,
        output_file=None,
        password=PASSWORD,
        algorithm="cascade",
        cascade=True,
        cipher_names=CHAIN,
        envelope=True,
        quiet=True,
    )
    params.update(kwargs)
    return encrypt_file(**params)


def _parse_meta(file_bytes: bytes) -> dict:
    return json.loads(base64.b64decode(file_bytes.split(b":", 1)[0]))


def _rewrite_meta(file_bytes: bytes, meta: dict) -> bytes:
    payload = file_bytes.split(b":", 1)[1]
    return base64.b64encode(json.dumps(meta).encode("utf-8")) + b":" + payload


def _to_path(file_bytes: bytes) -> str:
    fd, path = tempfile.mkstemp()
    with os.fdopen(fd, "wb") as f:
        f.write(file_bytes)
    return path


def _decrypt(file_bytes: bytes, **kwargs):
    path = _to_path(file_bytes)
    try:
        params = dict(input_file=path, output_file=None, quiet=True)
        params.update(kwargs)
        return decrypt_file(**params)
    finally:
        os.unlink(path)


def _kek_for(meta: dict) -> bytes:
    e = meta["encryption"]
    return _derive_envelope_kek(
        PASSWORD,
        meta["derivation_config"],
        "cascade" if e.get("cascade") else e.get("algorithm"),
        meta["format_version"],
        meta.get("xor_mode", "sequential"),
    )


# --------------------------------------------------------------------------- #
# 1. envelope.py primitive
# --------------------------------------------------------------------------- #
class TestCascadeWrapPrimitive(unittest.TestCase):
    def setUp(self):
        self.dek = secrets.token_bytes(32)
        self.kek = secrets.token_bytes(32)

    def test_generate_salt_is_32_random_bytes(self):
        a = _env.generate_cascade_wrap_salt()
        b = _env.generate_cascade_wrap_salt()
        self.assertIsInstance(a, bytes)
        self.assertEqual(len(a), _env.CASCADE_WRAP_SALT_SIZE)
        self.assertEqual(_env.CASCADE_WRAP_SALT_SIZE, 32)
        self.assertNotEqual(a, b)

    def test_two_wraps_same_dek_same_kek_differ(self):
        """The defect: same DEK, same KEK -> identical layer (key, nonce). Now they differ."""
        s1 = _env.generate_cascade_wrap_salt()
        s2 = _env.generate_cascade_wrap_salt()
        w1 = _env.wrap_dek_cascade(self.dek, self.kek, CHAIN, wrap_salt=s1)
        w2 = _env.wrap_dek_cascade(self.dek, self.kek, CHAIN, wrap_salt=s2)
        self.assertNotEqual(w1, w2)
        # The outermost layer prepends its nonce: it must differ between wraps.
        self.assertNotEqual(w1[:12], w2[:12])
        # Same salt reproduces the same bytes (the construction is deterministic
        # given the salt -- that is exactly why the salt must be fresh).
        self.assertEqual(w1, _env.wrap_dek_cascade(self.dek, self.kek, CHAIN, wrap_salt=s1))

    def test_roundtrip_with_matching_salt(self):
        s = _env.generate_cascade_wrap_salt()
        aad = _env.wrapped_dek_aad(1)
        w = _env.wrap_dek_cascade(self.dek, self.kek, CHAIN, aad=aad, wrap_salt=s)
        self.assertEqual(
            bytes(_env.unwrap_dek_cascade(w, self.kek, CHAIN, aad=aad, wrap_salt=s)), self.dek
        )

    def test_unwrap_with_wrong_salt_fails(self):
        s = _env.generate_cascade_wrap_salt()
        w = _env.wrap_dek_cascade(self.dek, self.kek, CHAIN, wrap_salt=s)
        with self.assertRaises(_FAIL):
            _env.unwrap_dek_cascade(w, self.kek, CHAIN, wrap_salt=_env.generate_cascade_wrap_salt())

    def test_salted_wrap_does_not_unwrap_as_legacy(self):
        """No downgrade: a file with a salt never unwraps under the fixed salt."""
        s = _env.generate_cascade_wrap_salt()
        w = _env.wrap_dek_cascade(self.dek, self.kek, CHAIN, wrap_salt=s)
        with self.assertRaises(_FAIL):
            _env.unwrap_dek_cascade(w, self.kek, CHAIN, wrap_salt=None)

    def test_legacy_fixed_salt_blob_unwraps_with_none(self):
        """Pre-fix blobs were wrapped with the fixed salt; wrap_salt=None reads them."""
        w = _env.wrap_dek_cascade(self.dek, self.kek, CHAIN, wrap_salt=_env._CASCADE_WRAP_SALT)
        self.assertEqual(
            bytes(_env.unwrap_dek_cascade(w, self.kek, CHAIN, wrap_salt=None)), self.dek
        )

    def test_wrap_requires_salt(self):
        with self.assertRaises((ValidationError, TypeError)):
            _env.wrap_dek_cascade(self.dek, self.kek, CHAIN)  # no wrap_salt

    def test_wrap_rejects_bad_salt(self):
        for bad in (b"", b"short", secrets.token_bytes(31), secrets.token_bytes(33), "x" * 32, 5):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    _env.wrap_dek_cascade(self.dek, self.kek, CHAIN, wrap_salt=bad)
        for bad in (b"", secrets.token_bytes(31), "x" * 32):
            with self.subTest(unwrap_bad=bad):
                with self.assertRaises(ValidationError):
                    _env.unwrap_dek_cascade(b"\x00" * 64, self.kek, CHAIN, wrap_salt=bad)

    def test_salt_field_excluded_from_bulk_aad(self):
        meta = {
            "format_version": 14,
            "encryption": {
                "algorithm": "cascade",
                "cascade": True,
                "cipher_chain": CHAIN,
                "wrapped_dek": "AAAA",
                "dek_slot_count": 0,
                "cascade_wrap_salt": base64.b64encode(b"\x01" * 32).decode(),
            },
        }
        a = _env.envelope_aad(meta)
        meta["encryption"]["cascade_wrap_salt"] = base64.b64encode(b"\x02" * 32).decode()
        self.assertEqual(_env.envelope_aad(meta), a)
        del meta["encryption"]["cascade_wrap_salt"]
        self.assertEqual(_env.envelope_aad(meta), a)
        self.assertIn("cascade_wrap_salt", _env._AAD_EXCLUDED_ENCRYPTION)


# --------------------------------------------------------------------------- #
# 2. encrypt_file / decrypt_file
# --------------------------------------------------------------------------- #
class TestNewFilesCarryFreshSalt(unittest.TestCase):
    def test_new_cascade_envelope_has_salt_and_decrypts(self):
        enc = _encrypt()
        e = _parse_meta(enc)["encryption"]
        self.assertIn("cascade_wrap_salt", e)
        self.assertEqual(len(base64.b64decode(e["cascade_wrap_salt"], validate=True)), 32)
        self.assertEqual(_decrypt(enc, password=PASSWORD), PLAINTEXT)

    def test_two_encryptions_draw_distinct_salts(self):
        a = _parse_meta(_encrypt())["encryption"]["cascade_wrap_salt"]
        b = _parse_meta(_encrypt())["encryption"]["cascade_wrap_salt"]
        self.assertNotEqual(a, b)

    def test_plain_envelope_has_no_cascade_salt(self):
        enc = _encrypt(algorithm="aes-gcm", cascade=False, cipher_names=None)
        self.assertNotIn("cascade_wrap_salt", _parse_meta(enc)["encryption"])
        self.assertEqual(_decrypt(enc, password=PASSWORD), PLAINTEXT)

    def test_tampered_salt_fails_closed(self):
        enc = _encrypt()
        meta = _parse_meta(enc)
        raw = bytearray(base64.b64decode(meta["encryption"]["cascade_wrap_salt"]))
        raw[0] ^= 0x01
        meta["encryption"]["cascade_wrap_salt"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(_FAIL):
            _decrypt(_rewrite_meta(enc, meta), password=PASSWORD)

    def test_stripped_salt_does_not_fall_back_to_fixed_salt(self):
        enc = _encrypt()
        meta = _parse_meta(enc)
        del meta["encryption"]["cascade_wrap_salt"]
        with self.assertRaises(_FAIL):
            _decrypt(_rewrite_meta(enc, meta), password=PASSWORD)

    def test_malformed_salt_fails_closed(self):
        enc = _encrypt()
        for bad in ("", "!!!!", base64.b64encode(b"\x00" * 31).decode(), 12, None, ["x"]):
            with self.subTest(bad=bad):
                meta = _parse_meta(enc)
                meta["encryption"]["cascade_wrap_salt"] = bad
                with self.assertRaises(_FAIL):
                    _decrypt(_rewrite_meta(enc, meta), password=PASSWORD)

    def test_recovery_code_path_honours_salt(self):
        code = generate_recovery_code()
        enc = _encrypt(recovery_credentials=[{"type": "recovery_code", "code": code}])
        self.assertEqual(_decrypt(enc, recovery_code=code), PLAINTEXT)
        self.assertEqual(_decrypt(enc, password=PASSWORD), PLAINTEXT)


# --------------------------------------------------------------------------- #
# 3. Legacy files (fixed salt, no field) keep decrypting
# --------------------------------------------------------------------------- #
class TestLegacyFixedSaltFiles(unittest.TestCase):
    def test_committed_pre_fix_vector_decrypts(self):
        """The pre-fix wk16 writer vector, preserved verbatim as a legacy fixture."""
        with open(WRITER_KAT_MANIFEST, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        password = manifest["password"].encode()
        with open(LEGACY_FIXTURE, "rb") as fh:
            data = fh.read()
        self.assertNotIn("cascade_wrap_salt", _parse_meta(data)["encryption"])
        out = _decrypt(data, password=password)
        self.assertTrue(out.startswith(b"") and len(out) > 0)

    def test_synthetic_legacy_wrap_decrypts(self):
        enc = _encrypt()
        meta = _parse_meta(enc)
        e = meta["encryption"]
        kek = _kek_for(meta)
        salt = base64.b64decode(e["cascade_wrap_salt"])
        dek = _env.unwrap_dek_cascade(
            base64.b64decode(e["wrapped_dek"]),
            kek,
            e["cipher_chain"],
            e.get("hkdf_hash", "sha256"),
            xchacha_nonce_format=e.get("xchacha_nonce_format", 1),
            aad=_env.wrapped_dek_aad(e.get("dek_slot_count")),
            wrap_salt=salt,
        )
        legacy = _env.wrap_dek_cascade(
            bytes(dek),
            kek,
            e["cipher_chain"],
            e.get("hkdf_hash", "sha256"),
            xchacha_nonce_format=e.get("xchacha_nonce_format", 1),
            aad=_env.wrapped_dek_aad(e.get("dek_slot_count")),
            wrap_salt=_env._CASCADE_WRAP_SALT,
        )
        e["wrapped_dek"] = base64.b64encode(legacy).decode("ascii")
        del e["cascade_wrap_salt"]
        self.assertEqual(_decrypt(_rewrite_meta(enc, meta), password=PASSWORD), PLAINTEXT)


# --------------------------------------------------------------------------- #
# 4. Slot management and rekey draw a fresh salt on every rewrap
# --------------------------------------------------------------------------- #
class TestRewrapDrawsFreshSalt(unittest.TestCase):
    def _slot_change_cycle(self, path):
        with open(path, "rb") as f:
            before = f.read()
        e0 = _parse_meta(before)["encryption"]
        code = generate_recovery_code()
        add_recovery_slots(
            path,
            path,
            [{"type": "recovery_code", "code": code}],
            in_place=True,
            password=PASSWORD,
        )
        with open(path, "rb") as f:
            after_add = f.read()
        e1 = _parse_meta(after_add)["encryption"]
        self.assertEqual(e1["dek_slot_count"], e0["dek_slot_count"] + 1)
        self.assertNotEqual(e1["cascade_wrap_salt"], e0["cascade_wrap_salt"])
        w0 = base64.b64decode(e0["wrapped_dek"])
        w1 = base64.b64decode(e1["wrapped_dek"])
        self.assertNotEqual(w0, w1)
        # Outer-layer nonce (prefix of the blob) differs: no (key, nonce) reuse.
        self.assertNotEqual(w0[:12], w1[:12])
        self.assertEqual(_decrypt(after_add, password=PASSWORD), PLAINTEXT)
        self.assertEqual(_decrypt(after_add, recovery_code=code), PLAINTEXT)
        # Bulk payload untouched (header-only rewrite).
        self.assertEqual(before.split(b":", 1)[1], after_add.split(b":", 1)[1])
        return code, e1

    def test_add_recovery_rewrap_fresh_salt(self):
        path = _to_path(_encrypt())
        try:
            self._slot_change_cycle(path)
        finally:
            os.unlink(path)

    def test_remove_recovery_rewrap_fresh_salt(self):
        path = _to_path(_encrypt())
        try:
            code, e1 = self._slot_change_cycle(path)
            slot_id = e1["dek_slots"][0]["id"]
            remove_recovery_slot(path, path, slot_id, in_place=True, password=PASSWORD)
            with open(path, "rb") as f:
                after_remove = f.read()
            e2 = _parse_meta(after_remove)["encryption"]
            self.assertEqual(e2["dek_slot_count"], 0)
            self.assertNotEqual(e2["cascade_wrap_salt"], e1["cascade_wrap_salt"])
            self.assertNotEqual(e2["wrapped_dek"], e1["wrapped_dek"])
            self.assertEqual(_decrypt(after_remove, password=PASSWORD), PLAINTEXT)
        finally:
            os.unlink(path)

    def test_rekey_rewrap_fresh_salt(self):
        path = _to_path(_encrypt())
        new_pw = b"rotated-password-battery-staple-2"
        try:
            with open(path, "rb") as f:
                e0 = _parse_meta(f.read())["encryption"]
            rekey_file(path, path, old_password=PASSWORD, new_password=new_pw, quiet=True)
            with open(path, "rb") as f:
                enc = f.read()
            e1 = _parse_meta(enc)["encryption"]
            self.assertNotEqual(e1["cascade_wrap_salt"], e0["cascade_wrap_salt"])
            self.assertEqual(_decrypt(enc, password=new_pw), PLAINTEXT)
        finally:
            os.unlink(path)

    def test_legacy_file_gains_salt_on_slot_change(self):
        """A pre-fix (fixed-salt) file is healed on its first add-recovery."""
        with open(WRITER_KAT_MANIFEST, "r", encoding="utf-8") as fh:
            password = json.load(fh)["password"].encode()
        with open(LEGACY_FIXTURE, "rb") as fh:
            legacy = fh.read()
        path = _to_path(legacy)
        try:
            code = generate_recovery_code()
            add_recovery_slots(
                path,
                path,
                [{"type": "recovery_code", "code": code}],
                in_place=True,
                password=password,
            )
            with open(path, "rb") as f:
                healed = f.read()
            e = _parse_meta(healed)["encryption"]
            self.assertIn("cascade_wrap_salt", e)
            self.assertEqual(len(base64.b64decode(e["cascade_wrap_salt"])), 32)
            self.assertEqual(
                _decrypt(healed, password=password), _decrypt(legacy, password=password)
            )
            self.assertEqual(
                _decrypt(healed, recovery_code=code), _decrypt(legacy, password=password)
            )
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
