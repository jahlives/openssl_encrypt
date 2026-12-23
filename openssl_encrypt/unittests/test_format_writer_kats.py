#!/usr/bin/env python3
"""
FORMAT.md §14 — writer contract: deterministic writer KATs, refusal matrix and
the production defects the writer specification records (gitlab#312).

Three pins:

1. Every committed writer KAT under ``testfiles/format_spec/writer_kat/`` is
   byte-identical to what the production writer of this line produces from
   the manifest's injected random values and frozen clock (deterministic
   vectors), and the reference decrypts every vector (frozen PQC vectors
   included). A difference means the production writer changed its bytes:
   DO NOT regenerate the vectors to make this pass.
2. The clean-room decryptor written from FORMAT.md alone reads the writer
   output (independent reader ← production writer).
3. The writer refuses the combinations §14.15/§14.16 prohibit; the
   combinations §14.15 lists as *broken production paths* are pinned as
   ``expectedFailure`` on the desired (refusing) behaviour so that a fix
   surfaces as an unexpected success and the specification can be updated.
"""

import base64
import hashlib
import importlib.util
import json
import os
import struct
import tempfile
import unittest

from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm as EA
from openssl_encrypt.modules.crypt_core import decrypt_file, encrypt_file

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SPEC_DIR = os.path.join(HERE, "testfiles", "format_spec")
KAT_DIR = os.path.join(SPEC_DIR, "writer_kat")
KAT_SCRIPT = os.path.join(ROOT, "scripts", "format_spec_writer_kat.py")
CLEANROOM = os.path.join(ROOT, "openssl_encrypt", "docs", "examples", "cleanroom_decryptor.py")

with open(os.path.join(KAT_DIR, "manifest.json"), "r", encoding="utf-8") as fh:
    MANIFEST = json.load(fh)
PASSWORD = MANIFEST["password"].encode()
KDF = {"sha256": 2, "scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": 10}}


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _this_line():
    from openssl_encrypt.modules import streaming

    return "1.5.x" if hasattr(streaming, "CASCADE_NONCE_SCHEME_PER_CHUNK") else "1.4.x"


def _plaintext(entry):
    with open(os.path.join(SPEC_DIR, entry["plaintext_file"]), "rb") as fh:
        return fh.read()


def _readable_here(entry):
    return entry.get("readable_by") in (None, _this_line())


def _needs(name):
    if "pqc" in name or "recipient" in name:
        return "oqs"
    if "threefish" in name:
        return "threefish_native"
    return None


def _skip_if_missing(tc, name):
    dep = _needs(name)
    if dep and importlib.util.find_spec(dep) is None:
        tc.skipTest(f"{dep} not installed")


def _encrypt(tmp, plaintext=b"x" * 45, **kw):
    pin = os.path.join(tmp, "in")
    with open(pin, "wb") as fh:
        fh.write(plaintext)
    out = os.path.join(tmp, "out.enc")
    kw.setdefault("hash_config", json.loads(json.dumps(KDF)))
    kw.setdefault("quiet", True)
    # gitlab#337: the frozen vectors record scrypt rounds 10 (never applied on
    # the independent path); the writer now refuses that without this override.
    kw.setdefault("_test_only_allow_unapplied_kdf_params", True)
    encrypt_file(pin, out, PASSWORD, **kw)
    with open(out, "rb") as fh:
        return out, fh.read()


def _roundtrip(tmp, plaintext=b"x" * 45, **kw):
    out, _ = _encrypt(tmp, plaintext, **kw)
    dec = os.path.join(tmp, "dec")
    decrypt_file(out, dec, PASSWORD, quiet=True)
    with open(dec, "rb") as fh:
        return fh.read() == plaintext


def _meta(data):
    return json.loads(base64.b64decode(data.split(b":", 1)[0]))


class TestWriterKatVectors(unittest.TestCase):
    """Pin 1: the committed KATs are what the production writer emits."""

    @classmethod
    def setUpClass(cls):
        cls.kat = _load(KAT_SCRIPT, "format_spec_writer_kat")

    def test_manifest_sha256_matches_committed_bytes(self):
        for name, entry in MANIFEST["vectors"].items():
            with self.subTest(vector=name):
                with open(os.path.join(KAT_DIR, name + ".enc"), "rb") as fh:
                    data = fh.read()
                self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"])
                self.assertEqual(len(data), entry["size"])

    def test_every_section_of_14_has_a_vector(self):
        sections = {entry["section"] for entry in MANIFEST["vectors"].values()}
        for wanted in ("14.5", "14.6", "14.7", "14.8", "14.9", "14.10", "14.11", "14.12", "14.13"):
            self.assertIn(wanted, sections)

    def test_deterministic_vectors_regenerate_byte_identical(self):
        """The production writer of this line reproduces every deterministic KAT exactly."""
        line = _this_line()
        checked = 0
        for name, entry in MANIFEST["vectors"].items():
            if not entry["deterministic"]:
                continue
            if entry["written_by"] not in ("both (byte-identical)", line):
                continue
            with self.subTest(vector=name):
                _skip_if_missing(self, name)
                with open(os.path.join(KAT_DIR, name + ".enc"), "rb") as fh:
                    committed = fh.read()
                self.assertEqual(self.kat.regenerate_bytes(name), committed)
                checked += 1
        self.assertGreaterEqual(checked, 20)

    def test_reference_decrypts_every_vector(self):
        for name, entry in MANIFEST["vectors"].items():
            if not _readable_here(entry):
                continue
            with self.subTest(vector=name):
                _skip_if_missing(self, name)
                path = os.path.join(KAT_DIR, name + ".enc")
                expected = _plaintext(entry)
                with tempfile.TemporaryDirectory() as tmp:
                    dec = os.path.join(tmp, "dec")
                    if entry["options"].get("armor"):
                        # decrypt_file takes raw containers; the CLI de-armors first (§14.13).
                        from openssl_encrypt.modules.armor import dearmor

                        with open(path, "rb") as fh:
                            raw = dearmor(fh.read())
                        path = os.path.join(tmp, "raw.enc")
                        with open(path, "wb") as fh:
                            fh.write(raw)
                    if entry["options"].get("recipient"):
                        self._decrypt_recipient(path, dec, entry)
                    else:
                        kw = {}
                        if entry.get("second_password"):
                            kw["second_password"] = entry["second_password"].encode()
                        decrypt_file(path, dec, PASSWORD, quiet=True, **kw)
                    with open(dec, "rb") as fh:
                        self.assertEqual(fh.read(), expected)

    def _decrypt_recipient(self, path, dec, entry):
        from openssl_encrypt.modules.crypt_core import decrypt_file_asymmetric
        from openssl_encrypt.modules.crypto_secure_memory import CryptoKey
        from openssl_encrypt.modules.identity import Identity

        r = entry["options"]["recipient"]
        with open(os.path.join(KAT_DIR, r["private_key_file"]), "rb") as fh:
            priv = fh.read()
        with open(
            os.path.join(KAT_DIR, r["private_key_file"].replace("private", "public")), "rb"
        ) as fh:
            pub = fh.read()
        with open(os.path.join(KAT_DIR, r["sender_sig_public_file"]), "rb") as fh:
            sig_pub = fh.read()
        identity = Identity(
            name="WriterKatRecipient",
            email=None,
            fingerprint=r["key_id"],
            created_at="2026-09-19T00:00:00Z",
            encryption_algorithm=r["kem_algorithm"],
            signing_algorithm=r["sender_sig_algorithm"],
            encryption_public_key=pub,
            encryption_private_key=CryptoKey(key_data=priv),
            signing_public_key=b"",
            signing_private_key=None,
            is_own_identity=True,
        )
        decrypt_file_asymmetric(
            input_file=path,
            output_file=dec,
            recipient=identity,
            sender_public_key=sig_pub,
            quiet=True,
        )

    def test_shamir_vector_unlocks_through_its_shares(self):
        """§14.9: the share files written next to wk20 reconstruct the slot secret (1.5.x)."""
        entry = MANIFEST["vectors"].get("wk20_v14_envelope_shamir_slot")
        if entry is None or _this_line() != "1.5.x":
            self.skipTest("Shamir slots are written and unlocked by 1.5.x only")
        from openssl_encrypt.modules.recovery_slots import unlock_shamir_slot
        from openssl_encrypt.modules.secret_sharing import Share, combine_shares

        with open(os.path.join(KAT_DIR, "wk20_v14_envelope_shamir_slot.enc"), "rb") as fh:
            meta = _meta(fh.read())
        slot = meta["encryption"]["dek_slots"][0]
        self.assertEqual(slot["type"], "shamir")
        shares = []
        for fname in entry["options"]["slot"]["share_files"][:2]:
            with open(os.path.join(KAT_DIR, fname), "r", encoding="utf-8") as fh:
                shares.append(Share.from_json(fh.read()))
        secret = combine_shares(shares)
        dek = unlock_shamir_slot(slot, bytes(secret))
        self.assertEqual(len(dek), 32)
        recorded = [v for v in entry["random_values"] if v["name"] == "shamir_secret"]
        self.assertEqual(bytes(secret).hex(), recorded[0]["hex"])

    def test_shared_vectors_carry_no_line_specific_members(self):
        """A vector both lines write byte-identically cannot depend on a line-specific member."""
        for name, entry in MANIFEST["vectors"].items():
            if entry["written_by"] != "both (byte-identical)":
                continue
            with open(os.path.join(KAT_DIR, name + ".enc"), "rb") as fh:
                data = fh.read()
            if name.startswith("wk29"):
                continue  # armored
            if name.startswith("wk26") or name.startswith("wk27") or name.startswith("wk28"):
                continue  # hidden container
            meta = _meta(data)
            kc = meta["derivation_config"]["kdf_config"]
            self.assertNotIn("pbkdf2", kc, name)
            self.assertNotIn("kdf_flag_variant", kc, name)
            self.assertNotIn("cascade_nonce_scheme", meta.get("streaming", {}), name)

    def test_aes_siv_stored_nonce_is_unused(self):
        """§14.5: the 16 stored AES-SIV bytes are random filler; the reader ignores them."""
        with open(os.path.join(KAT_DIR, "wk02_v14_aessiv.enc"), "rb") as fh:
            data = fh.read()
        head, payload = data.split(b":", 1)
        blob = bytearray(base64.b64decode(payload))
        blob[0] ^= 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "x.enc")
            with open(p, "wb") as fh:
                fh.write(head + b":" + base64.b64encode(bytes(blob)))
            dec = os.path.join(tmp, "dec")
            decrypt_file(p, dec, PASSWORD, quiet=True)
            with open(dec, "rb") as fh:
                self.assertEqual(fh.read(), _plaintext(MANIFEST["vectors"]["wk02_v14_aessiv"]))

    def test_streaming_vector_framing(self):
        """§14.7: chunk_count from the size, sequential little-endian framing, trailer."""
        with open(os.path.join(KAT_DIR, "wk11_v14_stream_aesgcm.enc"), "rb") as fh:
            data = fh.read()
        head, payload = data.split(b":", 1)
        meta = _meta(data)
        self.assertEqual(meta["streaming"]["chunk_count"], 3)
        self.assertEqual(payload[:4], b"OESC")
        self.assertEqual(struct.unpack("<I", payload[4:8])[0], 1)
        off, lens = 8, []
        while off < len(payload) - 36:
            idx, ln = struct.unpack("<II", payload[off : off + 8])
            self.assertEqual(idx, len(lens))
            lens.append(ln)
            off += 8 + ln
        self.assertEqual(lens, [1040, 1040, 112 + 16])
        self.assertEqual(struct.unpack("<I", payload[-36:-32])[0], 3)


class TestWriterFollowup141(unittest.TestCase):
    """FORMAT.md 1.4.1 (FORMAT_1_4_WRITER_FOLLOWUP.md): the three writer rules the source-blind
    rehearsal exposed, pinned against the committed vectors (no fixture regenerated)."""

    def test_alias_cascade_vector_layer_info_is_canonical(self):
        """§14.6: cipher_chain keeps the literal aliases, layer_info carries canonical names."""
        with open(os.path.join(KAT_DIR, "wk10_v14_cascade_alias_siv_xchacha.enc"), "rb") as fh:
            enc = _meta(fh.read())["encryption"]
        self.assertEqual(enc["cipher_chain"], ["aes-gcm", "aes-siv", "xchacha20-poly1305"])
        self.assertEqual(
            [li["cipher"] for li in enc["layer_info"]],
            ["aes-256-gcm", "aes-256-siv", "xchacha20-poly1305"],
        )
        self.assertEqual([li["key_size"] for li in enc["layer_info"]], [32, 64, 32])

    def test_envelope_kek_is_the_finalised_key(self):
        """§14.4 / §8.1: wrap_key derives from FINAL(K), not raw K (§13.43 and §13.42 values)."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        def wrap_key(kek):
            return HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=b"openssl_encrypt.envelope.dek-wrap.v1",
            ).derive(kek)

        K = bytes.fromhex("cd0b1a16492848f7de79991a5a5f63dbf245a7ad8e688f75cb1838d90e39905b")
        key = bytes.fromhex("18beca2561e7d196912a41823f9e66a3833db473178bda0f7d084a324400ff14")
        expected = "9892f7670d35bd130d6c0787ed783716e2e122bad8e3350abe8289d2a5b070dc"
        self.assertEqual(wrap_key(key).hex(), expected)
        self.assertNotEqual(wrap_key(K).hex(), expected)
        key64 = bytes.fromhex(
            "9200212750b91648e311baa1cd80467e53d9689807b2a75d3e0f0d4c7bb81fbe"
            "e2758f7f0ffa0c3b898495b8599c5a2fe39489291a7a6233f2496ba13029342c"
        )
        self.assertEqual(
            wrap_key(key64).hex(),
            "498602ba1cfa7b6d566671bae0049b120228f231ff233cb179e8458c4a41eb04",
        )

    def test_deterministic_vector_scrypt_entry_shape(self):
        """§14.17: the default vector derivation carries scrypt rounds 10 in the metadata bytes."""
        self.assertEqual(
            MANIFEST["kdf_config"],
            {"sha256": 2, "scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": 10}},
        )
        with open(os.path.join(KAT_DIR, "wk01_v14_aesgcm.enc"), "rb") as fh:
            dc = _meta(fh.read())["derivation_config"]
        self.assertEqual(dc["hash_config"], {"sha256": {"rounds": 2}})
        self.assertEqual(
            dc["kdf_config"], {"scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": 10}}
        )

    def test_recipient_vectors_carry_round3_dilithium3_sizes(self):
        """§9.2 / §14.11 [1.4.2]: ML-DSA-65 on disk = CRYSTALS-Dilithium round 3 (pk 1952, sig 3293)."""
        for name in ("wk25_v7_recipient_14x", "wk31_v7_recipient_15x"):
            with open(os.path.join(KAT_DIR, name + ".enc"), "rb") as fh:
                meta = _meta(fh.read())
            sig = base64.b64decode(meta["signature"]["value"])
            self.assertEqual(len(sig), 3293, name)
            self.assertNotEqual(len(sig), 3309, "FIPS 204 ML-DSA-65 form must not appear")
            self.assertEqual(meta["signature"]["algorithm"], "ML-DSA-65")
            self.assertEqual(
                os.path.getsize(os.path.join(KAT_DIR, name + "_sender_sig_public.bin")), 1952
            )

    def test_shamir_created_at_text_is_not_normative(self):
        """§8.2 [1.4.2]: 'Z' and '+00:00' renderings of the same instant both parse on 1.5.x."""
        entry = MANIFEST["vectors"].get("wk20_v14_envelope_shamir_slot")
        if entry is None or _this_line() != "1.5.x":
            self.skipTest("Shamir shares are parsed by 1.5.x only")
        from openssl_encrypt.modules.secret_sharing import Share, combine_shares

        a, b = [], []
        for fname in entry["options"]["slot"]["share_files"][:2]:
            with open(os.path.join(KAT_DIR, fname), "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            self.assertEqual(doc["metadata"]["created_at"], "2026-09-19T12:00:00+00:00")
            a.append(Share.from_json(json.dumps(doc)))
            doc["metadata"]["created_at"] = "2026-09-19T12:00:00Z"
            b.append(Share.from_json(json.dumps(doc)))
        self.assertEqual(bytes(combine_shares(a)), bytes(combine_shares(b)))

    def test_shamir_share_document_whitespace_is_not_normative(self):
        """§8.2: a compact re-serialisation of a share companion parses and reconstructs identically."""
        entry = MANIFEST["vectors"].get("wk20_v14_envelope_shamir_slot")
        if entry is None or _this_line() != "1.5.x":
            self.skipTest("Shamir shares are parsed by 1.5.x only")
        from openssl_encrypt.modules.secret_sharing import Share, combine_shares

        pretty, compact = [], []
        for fname in entry["options"]["slot"]["share_files"][:2]:
            with open(os.path.join(KAT_DIR, fname), "r", encoding="utf-8") as fh:
                text = fh.read()
            pretty.append(Share.from_json(text))
            compact.append(Share.from_json(json.dumps(json.loads(text), separators=(",", ":"))))
        self.assertEqual(bytes(combine_shares(pretty)), bytes(combine_shares(compact)))


class TestCleanRoomReadsWriterOutput(unittest.TestCase):
    """Pin 2: the spec-only reader accepts the production writer's bytes."""

    @classmethod
    def setUpClass(cls):
        cls.cr = _load(CLEANROOM, "cleanroom_decryptor")

    def test_cleanroom_decrypts_writer_kats(self):
        for name, entry in MANIFEST["vectors"].items():
            with self.subTest(vector=name):
                _skip_if_missing(self, name)
                second = entry["second_password"].encode() if entry.get("second_password") else None
                rcpt = None
                if entry["options"].get("recipient"):
                    r = dict(entry["options"]["recipient"])
                    with open(os.path.join(KAT_DIR, r.pop("private_key_file")), "rb") as fh:
                        r["private_key"] = fh.read()
                    with open(os.path.join(KAT_DIR, r.pop("sender_sig_public_file")), "rb") as fh:
                        r["sender_sig_public"] = fh.read()
                    rcpt = r
                self.assertEqual(
                    self.cr.decrypt_file(
                        os.path.join(KAT_DIR, name + ".enc"), PASSWORD, second, None, rcpt
                    ),
                    _plaintext(entry),
                )


class TestWriterRefusals(unittest.TestCase):
    """Pin 3a: §14.16 — combinations a conforming writer MUST reject (the reference does)."""

    def _refuses(self, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(Exception):
                _encrypt(tmp, **kw)

    def test_envelope_refuses_fernet_and_threefish(self):
        self._refuses(algorithm=EA.FERNET, envelope=True)
        self._refuses(algorithm=EA.THREEFISH_512, envelope=True)
        self._refuses(algorithm=EA.THREEFISH_1024, envelope=True)

    def test_cascade_refuses_short_chain_and_non_aead_member(self):
        self._refuses(algorithm="cascade", cascade=True, cipher_names=["aes-256-gcm"])
        self._refuses(algorithm="cascade", cascade=True, cipher_names=["aes-256-gcm", "fernet"])
        self._refuses(algorithm="cascade", cascade=True, cipher_names=["aes-256-gcm", "camellia"])

    def test_format_version_bounds(self):
        self._refuses(algorithm=EA.AES_GCM, format_version=15)
        self._refuses(algorithm=EA.AES_GCM, format_version=6)
        self._refuses(algorithm=EA.AES_GCM, format_version=8)
        self._refuses(algorithm=EA.AES_GCM, format_version=10)
        self._refuses(algorithm=EA.AES_GCM, format_version=14, xor_mode="sequential")

    def test_sequential_selects_13_and_v13_default_is_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, data = _encrypt(tmp, algorithm=EA.AES_GCM, xor_mode="sequential")
            m = _meta(data)
            self.assertEqual((m["format_version"], m["xor_mode"]), (13, "sequential"))
            _, data = _encrypt(tmp, algorithm=EA.AES_GCM, format_version=13)
            m = _meta(data)
            self.assertEqual((m["format_version"], m["xor_mode"]), (13, "independent"))

    def test_unapplied_hash_stages_and_zero_round_kdfs(self):
        self._refuses(algorithm=EA.AES_GCM, hash_config={"sha384": 2})
        self._refuses(algorithm=EA.AES_GCM, hash_config={"blake2s": 2})
        self._refuses(
            algorithm=EA.AES_GCM,
            hash_config={
                "argon2": {
                    "enabled": True,
                    "time_cost": 1,
                    "memory_cost": 8192,
                    "parallelism": 1,
                    "rounds": 0,
                }
            },
        )
        self._refuses(
            algorithm=EA.AES_GCM,
            hash_config={"randomx": {"enabled": True, "rounds": 0, "mode": "light"}},
        )
        # HKDF alone does not stretch (§14.4).
        self._refuses(
            algorithm=EA.AES_GCM,
            hash_config={
                "hkdf": {
                    "enabled": True,
                    "rounds": 1,
                    "algorithm": "sha256",
                    "info": "openssl_encrypt_hkdf",
                }
            },
        )

    def test_sequential_no_kdf_unreachable_ciphers(self):
        """§5.5 A-2: the 44-byte text cannot key XChaCha / AES-GCM-SIV."""
        self._refuses(
            algorithm=EA.XCHACHA20_POLY1305,
            hash_config={"sha256": 2},
            format_version=13,
            xor_mode="sequential",
        )
        self._refuses(
            algorithm=EA.AES_GCM_SIV,
            hash_config={"sha256": 2},
            format_version=13,
            xor_mode="sequential",
        )

    def test_removed_and_deprecated_algorithms(self):
        for alg in ("camellia", "aes-ocb3"):
            self._refuses(algorithm=alg)
        if _this_line() == "1.5.x":
            self._refuses(algorithm="kyber768-hybrid")
            self._refuses(algorithm=EA.AES_GCM, hash_config={"whirlpool": 2})

    def test_chunk_size_outside_the_schema_bounds_is_refused(self):
        """§14.7: the reader's schema accepts 1024 .. 64 MiB; the writer validates
        before writing (gitlab#314, W-19) instead of producing an unreadable file."""
        for size in (1023, 1, -5, 64 * 1024 * 1024 + 1):
            with self.subTest(chunk_size=size):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(Exception) as ctx:
                        _encrypt(
                            tmp,
                            b"A" * 2160,
                            algorithm=EA.AES_GCM,
                            streaming_threshold=1,
                            chunk_size=size,
                        )
                    self.assertIn("gitlab#314", str(ctx.exception))
                    self.assertFalse(os.path.exists(os.path.join(tmp, "out.enc")))

    def test_chunk_size_zero_means_the_default(self):
        """0 has always meant "the default chunk size" and writes a readable file."""
        with tempfile.TemporaryDirectory() as tmp:
            out, _ = _encrypt(
                tmp, b"A" * 2160, algorithm=EA.AES_GCM, streaming_threshold=1, chunk_size=0
            )
            dec = os.path.join(tmp, "dec")
            decrypt_file(out, dec, PASSWORD, quiet=True)
            with open(dec, "rb") as handle:
                self.assertEqual(handle.read(), b"A" * 2160)

    def test_cascade_flag_without_ciphers_writes_an_ordinary_readable_file(self):
        """Every writer tests ``cascade and cipher_names``: without the ciphers the
        file is a single-cipher file and decrypts (not a W-16 case)."""
        with tempfile.TemporaryDirectory() as tmp:
            out, _ = _encrypt(tmp, b"plain", algorithm=EA.AES_GCM, cascade=True)
            dec = os.path.join(tmp, "dec")
            decrypt_file(out, dec, PASSWORD, quiet=True)
            with open(dec, "rb") as handle:
                self.assertEqual(handle.read(), b"plain")

    def test_refusal_reason_is_printed_for_the_user(self):
        """Outside debug mode the error handler shows a generic text only."""
        import contextlib
        import io

        err = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(err):
            with self.assertRaises(Exception):
                _encrypt(
                    tmp, b"A" * 2160, algorithm=EA.AES_GCM, streaming_threshold=1, chunk_size=7
                )
        self.assertIn("streaming chunk size", err.getvalue())

    def test_zero_length_input_is_never_streamed(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, data = _encrypt(
                tmp, b"", algorithm=EA.AES_GCM, streaming_threshold=1, chunk_size=1024
            )
            self.assertNotIn("streaming", _meta(data))
            _, data = _encrypt(
                tmp, b"C", algorithm=EA.AES_GCM, streaming_threshold=1, chunk_size=1024
            )
            self.assertEqual(_meta(data)["streaming"]["chunk_count"], 1)


class TestKnownWriterDefects(unittest.TestCase):
    """Pin 3b: §14.15 broken production combinations — desired behaviour is refusal.

    Each test asserts what a CONFORMING writer must do (refuse, or write
    something the reference reads back). They were expectedFailure until the
    reference did so (gitlab#309 / gitlab#313 / gitlab#314, 2026-12-20).
    """

    def _must_refuse_or_roundtrip(self, plaintext=b"x" * 45, **kw):
        """Passes only if the writer refuses OR the reference reads its own output."""
        with tempfile.TemporaryDirectory() as tmp:
            try:
                out, _ = _encrypt(tmp, plaintext, **kw)
            except Exception:
                return
            decrypt_file(out, os.path.join(tmp, "dec"), PASSWORD, quiet=True)

    def test_w_cascade_hkdf_hash_outside_schema_enum(self):
        """W-15: sha3-384 / sha3-512 / blake2s are written but the reader schema rejects them."""
        self._must_refuse_or_roundtrip(
            algorithm="cascade",
            cascade=True,
            cipher_names=["aes-256-gcm", "chacha20-poly1305"],
            cascade_hash="sha3-512",
        )

    def test_w_format_version_12_non_streaming(self):
        """W-4: an explicit format_version 12 on a non-streaming file needs the streaming block."""
        self._must_refuse_or_roundtrip(algorithm=EA.AES_GCM, format_version=12)

    def test_w_streaming_chunk_size_unvalidated(self):
        """W-19: chunk_size below the schema floor is written and then rejected on read."""
        self._must_refuse_or_roundtrip(
            b"A" * 2160, algorithm=EA.AES_GCM, streaming_threshold=1, chunk_size=1023
        )

    def test_w_cascade_flag_without_cascade_algorithm(self):
        """W-16: cascade=True with algorithm aes-gcm derives a single-cipher key for a cascade file."""
        self._must_refuse_or_roundtrip(
            algorithm=EA.AES_GCM, cascade=True, cipher_names=["aes-256-gcm", "chacha20-poly1305"]
        )

    def test_w_signature_key_hybrid_at_v14(self):
        """gitlab#309: mayo-*/cross-* are written at fv 14 and rejected by the fv 14 schema."""
        if importlib.util.find_spec("oqs") is None:
            self.skipTest("liboqs-python not installed")
        self._must_refuse_or_roundtrip(algorithm="mayo-1-hybrid")

    def test_w_hqc_hybrid_at_v14(self):
        """gitlab#313: hqc-*-hybrid is written at fv 14 and rejected by every schema above fv 6."""
        if importlib.util.find_spec("oqs") is None:
            self.skipTest("liboqs-python not installed")
        from openssl_encrypt.modules.pqc_adapter import ExtendedPQCipher

        kp = ExtendedPQCipher("HQC-128", quiet=True, format_version=14).generate_keypair()
        self._must_refuse_or_roundtrip(
            algorithm=EA.HQC_128_HYBRID, pqc_keypair=kp, pqc_store_private_key=True
        )

    def test_w_pqc_threefish_encryption_data(self):
        """W-24: 1.4.x labels the AES-GCM payload 'threefish-512'; 1.5.x writes real Threefish."""
        if (
            importlib.util.find_spec("oqs") is None
            or importlib.util.find_spec("threefish_native") is None
        ):
            self.skipTest("liboqs / threefish_native not installed")
        from openssl_encrypt.modules.pqc import PQCipher

        kp = PQCipher("ML-KEM-768", quiet=True, format_version=14).generate_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            if _this_line() == "1.4.x":
                # gitlab#315: the 1.4.x writer no longer emits the mislabelled
                # file (refused before anything is written) ...
                from unittest import mock

                from openssl_encrypt.modules import crypt_core as _core

                with self.assertRaises(Exception) as refused:
                    _encrypt(
                        tmp,
                        algorithm=EA.ML_KEM_768_HYBRID,
                        encryption_data="threefish-512",
                        pqc_keypair=kp,
                        pqc_store_private_key=True,
                    )
                self.assertIn("gitlab#315", str(refused.exception))
                # ... while a file earlier releases wrote that way still reads:
                # written here with the refusal out of the way.
                with mock.patch.object(_core, "_reject_w24_pqc_data_cipher"):
                    out, data = _encrypt(
                        tmp,
                        algorithm=EA.ML_KEM_768_HYBRID,
                        encryption_data="threefish-512",
                        pqc_keypair=kp,
                        pqc_store_private_key=True,
                    )
            else:
                out, data = _encrypt(
                    tmp,
                    algorithm=EA.ML_KEM_768_HYBRID,
                    encryption_data="threefish-512",
                    pqc_keypair=kp,
                    pqc_store_private_key=True,
                )
            payload = base64.b64decode(data.split(b":", 1)[1])
            data_part = len(payload) - 1088
            if _this_line() == "1.4.x":
                # 12-byte nonce + 45 + 16-byte tag: AES-GCM bytes under a Threefish label.
                self.assertEqual(data_part, 12 + 45 + 16)
            else:
                # 32-byte Threefish nonce + 45 + 16-byte tag; the 12-byte nonce is not stored.
                self.assertEqual(data_part, 32 + 45 + 16)
            decrypt_file(out, os.path.join(tmp, "dec"), PASSWORD, quiet=True)


if __name__ == "__main__":
    unittest.main()
