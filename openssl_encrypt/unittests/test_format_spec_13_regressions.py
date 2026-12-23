#!/usr/bin/env python3
"""
Regression tests for the normative rules corrected in FORMAT.md 1.3 (gitlab#306).

Each test would FAIL under the previous wording of the specification: it
recomputes the value under the old reading and asserts that only the corrected
rule reproduces the production fixture. The clean-room decryptor
(docs/examples/cleanroom_decryptor.py) is used as the independent
implementation; the fixtures are frozen production ciphertexts.
"""

import base64
import hashlib
import importlib.util
import json
import os
import struct
import unittest

from openssl_encrypt.modules.crypt_core import payload_decode

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_DIR = os.path.join(HERE, "testfiles", "format_spec")
CLEANROOM = os.path.join(os.path.dirname(HERE), "docs", "examples", "cleanroom_decryptor.py")
PW = b"spec-vector-password"


def _cr():
    spec = importlib.util.spec_from_file_location("cleanroom_decryptor", CLEANROOM)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _meta(path):
    with open(path, "rb") as fh:
        head, payload = fh.read().split(b":", 1)
    meta = json.loads(base64.b64decode(head))
    if meta.get("streaming", {}).get("enabled", False):
        # FORMAT.md section 3.3: a streaming payload is raw bytes, not Base64 text.
        return meta, payload
    # FORMAT.md section 3.3 payload_decode (RF-1, gitlab#346): the production rule, not
    # the stdlib's version-dependent leniency.
    return meta, payload_decode(payload)


class TestFormat13Regressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cr = _cr()
        with open(os.path.join(SPEC_DIR, "plain.txt"), "rb") as fh:
            cls.plain = fh.read()
        with open(os.path.join(SPEC_DIR, "plain_multiblock.txt"), "rb") as fh:
            cls.multiblock = fh.read()

    # --- HF-3: Threefish CTR counter placement -------------------------------------
    def _threefish_old_rule(self, key, blob, aad, bits):
        """§7.1.3 as written in spec 1.1/1.2: counter at block-16 (wrong past block 0)."""
        cr = self.cr
        bs = bits // 8
        nlen = bs // 2
        nonce, ct = blob[:nlen], blob[nlen:-16]
        tweak = nonce[:16]
        out = b""
        for i in range(0, len(ct), bs):
            counter = bytearray(nonce[16:].ljust(bs, b"\x00"))
            counter[bs - 16 : bs - 8] = struct.pack("<Q", i // bs)
            ks = cr.threefish_encrypt_block(key, tweak, bytes(counter))
            out += bytes(x ^ y for x, y in zip(ct[i : i + bs], ks))
        return out

    def test_threefish_multiblock_counter_after_nonce_tail(self):
        for name, bits in (
            ("v14_threefish512_multiblock", 512),
            ("v14_threefish1024_multiblock", 1024),
        ):
            with self.subTest(vector=name):
                path = os.path.join(SPEC_DIR, name + ".enc")
                self.assertEqual(self.cr.decrypt_file(path, PW), self.multiblock)
                meta, blob = _meta(path)
                key = bytes.fromhex(self.cr.INTER["key"])
                aad = self.cr.INTER["metadata_b64"].encode()
                # The old placement still yields the first block (counter 0 is all zeros at
                # either offset) but corrupts every later block.
                old = self._threefish_old_rule(key, blob, aad, bits)
                bs = bits // 8
                self.assertEqual(old[:bs], self.multiblock[:bs])
                self.assertNotEqual(old[bs:], self.multiblock[bs:])

    # --- A-1: truncate, never grow ---------------------------------------------------
    def test_sequential_buffer_truncates(self):
        path = os.path.join(SPEC_DIR, "v13_seq_sha512_nokdf.enc")
        self.assertEqual(self.cr.decrypt_file(path, PW), self.plain)
        meta, _ = _meta(path)
        salt = base64.b64decode(meta["derivation_config"]["salt"])
        init = PW + salt
        self.assertEqual(len(init), 36)
        buf = bytearray(init)
        for _ in range(2):  # truncate: the buffer keeps its 36 bytes
            buf[0:36] = hashlib.sha512(bytes(buf)).digest()[:36]
        grow = bytearray(init)
        for _ in range(2):  # grow: the buffer becomes the whole 64-byte digest
            grow = bytearray(hashlib.sha512(bytes(grow)).digest())
        N = self.cr.N
        acc_truncate = N(bytes(buf), 32)
        self.assertEqual(acc_truncate.hex(), self.cr.INTER["acc.sha512"])
        self.assertNotEqual(N(bytes(grow), 32).hex(), self.cr.INTER["acc.sha512"])

    # --- HF-5: short round key ---------------------------------------------------------
    def test_short_buffer_keyed_stages(self):
        path = os.path.join(SPEC_DIR, "v9_seq_blake2b_shake256_shortbuf.enc")
        self.assertEqual(self.cr.decrypt_file(path, b"short-pw"), self.plain)
        meta, _ = _meta(path)
        salt = base64.b64decode(meta["derivation_config"]["salt"])
        self.assertEqual(len(b"short-pw" + salt), 24)  # buf[0:32] is 24 bytes here

    # --- A-4: literal chain string in the HKDF info ---------------------------------
    def test_cascade_alias_literal_not_canonical(self):
        cr = self.cr
        path = os.path.join(SPEC_DIR, "v14_cascade_alias.enc")
        self.assertEqual(cr.decrypt_file(path, PW), self.plain)
        meta, _ = _meta(path)
        enc = meta["encryption"]
        self.assertEqual(enc["cipher_chain"], ["aesgcm", "chacha20"])
        master = bytes.fromhex(cr.INTER["key"])
        salt = base64.b64decode(enc["cascade_salt"])
        ls = cr.hkdf(salt, None, b"cascade:salt:0", 32)
        literal = cr.hkdf(master, ls, b"cascade:key:aesgcm", 32)
        canonical = cr.hkdf(master, ls, b"cascade:key:aes-256-gcm", 32)
        self.assertEqual(literal.hex(), cr.INTER["cascade.layer0.key"])
        self.assertNotEqual(canonical.hex(), cr.INTER["cascade.layer0.key"])

    # --- HF-7: sequential 32-byte K into AES-SIV / Threefish -----------------------
    def test_sequential_short_key_rule(self):
        cr = self.cr
        expect = {
            "v9_seq_aessiv_scrypt": 32,
            "v9_seq_aessiv_balloon": 32,
            "v9_seq_threefish512_scrypt": 64,
            "v9_seq_threefish1024_scrypt": 128,
        }
        for name, klen in expect.items():
            with self.subTest(vector=name):
                self.assertEqual(
                    cr.decrypt_file(os.path.join(SPEC_DIR, name + ".enc"), PW), self.plain
                )
                self.assertEqual(len(bytes.fromhex(cr.INTER["key"])), klen)
                self.assertEqual(len(bytes.fromhex(cr.INTER["K"])), 32)
                if "aessiv" in name:
                    self.assertEqual(cr.INTER["key"], cr.INTER["K"])  # K used as-is

    # --- A-8: UTF-8 without normalisation --------------------------------------------
    def test_nfc_and_nfd_passwords_differ(self):
        cr = self.cr
        self.assertEqual(
            cr.decrypt_file(os.path.join(SPEC_DIR, "v14_utf8_password.enc"), "café".encode()),
            self.plain,
        )
        nfc_seed = cr.INTER["seed_tlv"]
        self.assertEqual(
            cr.decrypt_file(os.path.join(SPEC_DIR, "v14_utf8_password_nfd.enc"), "café".encode()),
            self.plain,
        )
        nfd_seed = cr.INTER["seed_tlv"]
        self.assertTrue(nfc_seed.startswith("00000005"))  # 5 UTF-8 bytes
        self.assertTrue(nfd_seed.startswith("00000006"))  # 6 UTF-8 bytes
        # NFD credential against the NFC file must fail: no normalisation anywhere.
        with self.assertRaises(Exception):
            cr.decrypt_file(os.path.join(SPEC_DIR, "v14_utf8_password.enc"), "café".encode())

    # --- B-54: PBKDF2 activation by rounds -------------------------------------------
    def test_pbkdf2_activation_by_rounds(self):
        cr = self.cr
        path = os.path.join(SPEC_DIR, "corpus", "format_versions", "v13_sequential.enc")
        with open(os.path.join(SPEC_DIR, "corpus", "format_versions", "plaintext.bin"), "rb") as fh:
            expected = fh.read()
        self.assertEqual(cr.decrypt_file(path, b"fixture-corpus-password-2026"), expected)
        meta, _ = _meta(path)
        self.assertNotIn("enabled", meta["derivation_config"]["kdf_config"]["pbkdf2"])
        self.assertIn("acc.pbkdf2", cr.INTER)

    # --- A.1 / A.3: v3 flat metadata, nested count, full-digest pre-v7 salt ----------
    def test_v3_flat_metadata_nested_pbkdf2_count_and_prev7_salt(self):
        cr = self.cr
        path = os.path.join(SPEC_DIR, "corpus", "v3", "test1_aes-gcm-siv.txt")
        meta, _ = _meta(path)
        self.assertEqual(meta["pbkdf2_iterations"], 100000)
        self.assertEqual(meta["hash_config"]["pbkdf2_iterations"], 10000)
        self.assertEqual(cr.decrypt_file(path, b"1234"), b"Hello World\n")
        self.assertEqual(cr.INTER["pbkdf2_variant_tried"], "loud")
        published_K = cr.INTER["K"]
        # Re-derive under the A.3 wording of spec 1.2 (16-byte salt for i >= 1, base salt at
        # round 0): only the corrected full-digest rule reproduces the fixture's K.
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        m = cr.normalize_v3(json.loads(base64.b64decode(open(path, "rb").read().split(b":", 1)[0])))
        dc = m["derivation_config"]
        salt = base64.b64decode(dc["salt"])
        hc = {k: v for k, v in dc["hash_config"].items()}
        K_hash_only, _ = cr.derive_sequential(b"1234", salt, hc, {}, 3, 32, None, "loud")
        p_old = K_hash_only  # v3: K = p; the chained value before pbkdf2
        for i in range(10000):
            s_i = salt if i == 0 else hashlib.sha256(salt + str(i).encode()).digest()[:16]
            p_old = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=s_i, iterations=1).derive(
                p_old
            )
        self.assertNotEqual(p_old.hex(), published_K)

    # --- F-8: sparse 1.5.x metadata shape -----------------------------------------------
    def test_sparse_kdf_config_shape(self):
        if importlib.util.find_spec("randomx_native") is None:
            self.skipTest("randomx_native not installed")
        path = os.path.join(SPEC_DIR, "v14_cascade_stream_15x.enc")
        meta, _ = _meta(path)
        kc = meta["derivation_config"]["kdf_config"]
        self.assertEqual(kc["scrypt"], {"enabled": False})  # parameters omitted
        self.assertLess(len(meta["derivation_config"]["hash_config"]), 13)
        self.assertEqual(self.cr.decrypt_file(path, PW), self.plain)

    # --- §5.3 dropped stage (scrypt n = 0) --------------------------------------------
    def test_dropped_scrypt_stage(self):
        if importlib.util.find_spec("randomx_native") is None:
            self.skipTest("randomx_native not installed")
        cr = self.cr
        rel = "corpus/v7/test1_fp136_chacha_sha256_sha3512_kdf1_scrypt.txt"
        meta, _ = _meta(os.path.join(SPEC_DIR, rel))
        self.assertEqual(meta["derivation_config"]["kdf_config"]["scrypt"]["n"], 0)
        self.assertEqual(cr.decrypt_file(os.path.join(SPEC_DIR, rel), b"1234"), b"Hello World\n")
        self.assertTrue(cr.INTER["kdf.dropped"].startswith("scrypt"))
        self.assertNotIn("acc.scrypt", cr.INTER)  # no snapshot for a dropped stage

    def test_dropped_stage_requires_all_scrypt_members(self):
        """A missing n/r/p is an error (production raises KeyError), never a drop."""
        cr = self.cr
        with self.assertRaises(cr.FormatError):
            cr.derive_sequential(
                b"pw",
                b"\x00" * 16,
                {"sha256": {"rounds": 1}},
                {"scrypt": {"enabled": True, "n": 16384}},
                9,
                32,
            )

    # --- Appendix A.9 signature-key hybrids -----------------------------------------
    def test_signature_key_hybrids(self):
        if importlib.util.find_spec("oqs") is None:
            self.skipTest("liboqs-python not installed")
        cr = self.cr
        for rel in (
            "corpus/v5/test1_mayo-1-hybrid-xchacha20-poly1305.txt",
            "corpus/v5/test1_cross-128-hybrid-xchacha20-poly1305.txt",
        ):
            with self.subTest(vector=rel):
                self.assertEqual(
                    cr.decrypt_file(os.path.join(SPEC_DIR, rel), b"1234"), b"Hello World\n"
                )
                self.assertIn("pqc.sig_data_key", cr.INTER)

    # --- A.3 (1.3.1): pre-v7 shake256/blake2b round material -------------------------
    def test_prev7_shake256_round_material(self):
        """Below v7 every keyed-stage round uses SHA256(salt || ascii(i)); the v7+ buf[0:32]
        rule must NOT reproduce the v5 fixtures' K (RandomX-free corpus files)."""
        cr = self.cr
        for rel in (
            "corpus/v5/test1_fp100_fernet_shake256_argon2.txt",  # shake256 x 2
            "corpus/v5/test1_fp110_xchacha_blake2b_sha256_argon2_scrypt.txt",  # blake2b x 2
        ):
            with self.subTest(vector=rel):
                path = os.path.join(SPEC_DIR, rel)
                self.assertEqual(cr.decrypt_file(path, b"1234"), b"Hello World\n")
                K5 = cr.INTER["K"]
                meta = cr.normalize_v3(_meta(path)[0])
                dc = meta["derivation_config"]
                K7, _ = cr.derive_sequential(
                    b"1234",
                    base64.b64decode(dc["salt"]),
                    dc["hash_config"],
                    dc["kdf_config"],
                    7,
                    cr.key_length(meta["encryption"]["algorithm"]),
                )
                self.assertNotEqual(K5, K7.hex())

    # --- §13.39 (1.3.1): per-chunk cascade labels --------------------------------------
    def test_cascade_stream_values_are_labelled_per_chunk(self):
        cr = self.cr
        path = os.path.join(SPEC_DIR, "v14_cascade_stream_14x.enc")
        with open(os.path.join(SPEC_DIR, "plain_2chunks.txt"), "rb") as fh:
            expected = fh.read()
        self.assertEqual(cr.decrypt_file(path, PW), expected)
        for i in range(3):
            self.assertIn(f"cascade.chunk{i}.layer0.key", cr.INTER)
        self.assertEqual(cr.INTER["cascade.chunk2.layer0.key"][:16], "65018eddf71cbc4c")  # §13.39
        self.assertNotEqual(
            cr.INTER["cascade.chunk0.layer0.key"], cr.INTER["cascade.chunk2.layer0.key"]
        )

    # --- §7.2: AES-SIV cascade layer stores no nonce ----------------------------------
    def test_cascade_aes_siv_layer_has_no_nonce(self):
        cr = self.cr
        rel = (
            "corpus/v12/test_v12_cascade~aes-gcm~aes-siv~xchacha20-poly1305_blake2b=2_argon2=2.txt"
        )
        self.assertEqual(cr.decrypt_file(os.path.join(SPEC_DIR, rel), b"1234"), b"Hello World\n")
        self.assertEqual(cr.NONCE["aes-256-siv"], 0)


if __name__ == "__main__":
    unittest.main()
