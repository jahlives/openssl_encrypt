#!/usr/bin/env python3
"""
FORMAT.md §13 worked vectors (gitlab#305).

Two pins:
1. The reference implementation decrypts every vector under
   testfiles/format_spec/ (and the fixture corpus it also cites).
2. The clean-room decryptor shipped next to the spec
   (docs/examples/cleanroom_decryptor.py), which imports nothing from
   openssl_encrypt and is written from FORMAT.md alone, decrypts the same
   vectors, the recovery-slot fixtures through their slots and the PQC
   hybrid fixtures — evidence that the document suffices for those paths
   (see the coverage matrix in FORMAT.md §13.0 for what is not exercised).

DO NOT regenerate the vectors to make a failing test pass; a failure means
the on-disk format or the spec drifted.
"""

import base64
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest

from openssl_encrypt.modules.crypt_core import decrypt_file

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_DIR = os.path.join(HERE, "testfiles", "format_spec")
CORPUS_DIR = os.path.join(HERE, "testfiles", "format_versions")
# Line-independent snapshots of the corpus / recovery-slot files FORMAT.md §13 cites (the
# per-line corpora differ between 1.4.x and 1.5.x; the published values belong to these).
SNAP_CORPUS = os.path.join(SPEC_DIR, "corpus", "format_versions")
SNAP_SLOTS = os.path.join(SPEC_DIR, "corpus", "recovery_slots")
CLEANROOM = os.path.join(os.path.dirname(HERE), "docs", "examples", "cleanroom_decryptor.py")

with open(os.path.join(SPEC_DIR, "manifest.json"), "r", encoding="utf-8") as fh:
    MANIFEST = json.load(fh)
PASSWORD = MANIFEST["password"].encode()
with open(os.path.join(SPEC_DIR, MANIFEST["plaintext_file"]), "rb") as fh:
    PLAINTEXT = fh.read()


def _load_cleanroom():
    spec = importlib.util.spec_from_file_location("cleanroom_decryptor", CLEANROOM)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _needs(name):
    """Optional dependencies a vector needs beyond the stdlib + cryptography."""
    if ("randomx" in name and "norandomx" not in name) or "cascade_stream_15x" in name:
        return "randomx_native"
    if "blake3" in name or "indep_multi" in name or "seq_multi" in name or "norandomx" in name:
        return "blake3"
    if "whirlpool" in name:
        return "whirlpool"
    if "pqc" in name or "recipient" in name:
        return "oqs"
    return None


def _password(info):
    """Per-vector password override; None means the file has no password (recipient mode)."""
    if "password" in info:
        return None if info["password"] is None else info["password"].encode("utf-8")
    return PASSWORD


def _plaintext(info):
    with open(
        os.path.join(SPEC_DIR, info.get("plaintext_file", MANIFEST["plaintext_file"])), "rb"
    ) as fh:
        return fh.read()


def _slot(info):
    """(slot_type, credential) for a vector unlocked through a recovery slot."""
    if not info.get("slot"):
        return None
    with open(os.path.join(SPEC_DIR, info["slot"]["private_key_file"]), "rb") as fh:
        return (info["slot"]["type"], fh.read())


def _identity_from_raw_keys(r):
    """Build the recipient Identity from the committed raw key files (line-independent: the
    asymmetric_wrap identities differ between the 1.4.x and 1.5.x trees)."""
    from openssl_encrypt.modules.crypto_secure_memory import CryptoKey
    from openssl_encrypt.modules.identity import Identity

    with open(os.path.join(SPEC_DIR, "recipient_kem_public.bin"), "rb") as fh:
        pub = fh.read()
    return Identity(
        name="FormatSpecRecipient",
        email=None,
        fingerprint=r["key_id"],
        created_at="2026-09-18T00:00:00Z",
        encryption_algorithm=r["kem_algorithm"],
        signing_algorithm=r["sender_sig_algorithm"],
        encryption_public_key=pub,
        encryption_private_key=CryptoKey(key_data=r["private_key"]),
        signing_public_key=b"",
        signing_private_key=None,
        is_own_identity=True,
    )


def _recipient(info):
    """§9.2 key material for a recipient-mode vector."""
    if not info.get("recipient"):
        return None
    r = dict(info["recipient"])
    with open(os.path.join(SPEC_DIR, r.pop("private_key_file")), "rb") as fh:
        r["private_key"] = fh.read()
    with open(os.path.join(SPEC_DIR, r.pop("sender_sig_public_file")), "rb") as fh:
        r["sender_sig_public"] = fh.read()
    return r


def _this_line():
    from openssl_encrypt.modules import streaming

    return "1.5.x" if hasattr(streaming, "CASCADE_NONCE_SCHEME_PER_CHUNK") else "1.4.x"


def _reference_can_read(name, info):
    """The reference on this line cannot read every vector: 1.5.x-written
    cascade-over-streaming files (scheme 2) need 1.5.x; Threefish needs the
    native extension."""
    if info.get("readable_by"):
        from openssl_encrypt.modules import streaming

        this_line = "1.5.x" if hasattr(streaming, "CASCADE_NONCE_SCHEME_PER_CHUNK") else "1.4.x"
        return info["readable_by"] == this_line
    if "threefish" in name:
        return importlib.util.find_spec("threefish_native") is not None
    return True


class TestFormatSpecVectorsReference(unittest.TestCase):
    """Pin 1: the reference implementation reads every vector."""

    def test_manifest_plaintext_hash(self):
        self.assertEqual(hashlib.sha256(PLAINTEXT).hexdigest(), MANIFEST["plaintext_sha256"])

    def test_reference_decrypts_all_vectors(self):
        for name, info in MANIFEST["vectors"].items():
            with self.subTest(vector=name):
                dep = _needs(name)
                if dep and importlib.util.find_spec(dep) is None:
                    self.skipTest(f"{dep} not installed")
                if not _reference_can_read(name, info):
                    self.skipTest("not readable by the reference implementation of this line")
                out = os.path.join(tempfile.mkdtemp(), name + ".out")
                kwargs = {"quiet": True}
                if info.get("second_password"):
                    kwargs["second_password"] = info["second_password"].encode()
                if info.get("recipient"):
                    from openssl_encrypt.modules.crypt_core import decrypt_file_asymmetric

                    r = _recipient(info)
                    decrypt_file_asymmetric(
                        os.path.join(SPEC_DIR, name + ".enc"),
                        out,
                        recipient=_identity_from_raw_keys(r),
                        sender_public_key=r["sender_sig_public"],
                        quiet=True,
                    )
                    with open(out, "rb") as fh:
                        self.assertEqual(fh.read(), _plaintext(info))
                    continue
                if "armor" in name:
                    from openssl_encrypt.modules.armor import dearmor

                    with open(os.path.join(SPEC_DIR, name + ".enc"), "rb") as fh:
                        raw = dearmor(fh.read())
                    src = os.path.join(tempfile.mkdtemp(), name + ".bin")
                    with open(src, "wb") as fh:
                        fh.write(raw)
                else:
                    src = os.path.join(SPEC_DIR, name + ".enc")
                decrypt_file(src, out, _password(info), **kwargs)
                with open(out, "rb") as fh:
                    self.assertEqual(fh.read(), _plaintext(info))


class TestFormatSpecVectorsCleanRoom(unittest.TestCase):
    """Pin 2: an implementation written from FORMAT.md alone reads the same vectors."""

    @classmethod
    def setUpClass(cls):
        cls.cr = _load_cleanroom()

    def _check(self, path, password, expected, second=None, slot=None, recipient=None):
        self.assertEqual(self.cr.decrypt_file(path, password, second, slot, recipient), expected)

    def test_cleanroom_decrypts_spec_vectors(self):
        for name, info in MANIFEST["vectors"].items():
            with self.subTest(vector=name):
                dep = _needs(name)
                if dep and importlib.util.find_spec(dep) is None:
                    self.skipTest(f"{dep} not installed")
                second = info["second_password"].encode() if info.get("second_password") else None
                pw = _password(info)
                self._check(
                    os.path.join(SPEC_DIR, name + ".enc"),
                    b"wrong-password" if info.get("slot") else (pw or b""),
                    _plaintext(info),
                    second,
                    _slot(info),
                    _recipient(info),
                )

    def test_cleanroom_decrypts_corpus_vectors(self):
        """§13.49–13.65: frozen historical corpus files promoted to vectors (line-independent snapshots)."""
        for rel, info in MANIFEST.get("corpus_vectors", {}).items():
            with self.subTest(vector=rel):
                if (
                    "randomx" in info.get("note", "").lower()
                    and importlib.util.find_spec("randomx_native") is None
                ):
                    self.skipTest("randomx_native not installed")
                if "balloon (slow)" in info.get("note", ""):
                    self.skipTest(
                        "pure-Python Balloon with space_cost 65536 (minutes); covered by the reference test"
                    )
                with open(os.path.join(SPEC_DIR, info["plaintext_file"]), "rb") as fh:
                    expected = fh.read()
                self._check(os.path.join(SPEC_DIR, rel), info["password"].encode(), expected)

    def test_reference_decrypts_corpus_vectors(self):
        for rel, info in MANIFEST.get("corpus_vectors", {}).items():
            with self.subTest(vector=rel):
                if (
                    "randomx" in info.get("note", "").lower()
                    and importlib.util.find_spec("randomx_native") is None
                ):
                    self.skipTest("randomx_native not installed")
                if "balloon (slow)" in info.get("note", ""):
                    self.skipTest("pure-Python Balloon with space_cost 65536 (minutes)")
                if info.get("readable_by") and info["readable_by"] != _this_line():
                    self.skipTest(f"readable only by {info['readable_by']}")
                with open(os.path.join(SPEC_DIR, info["plaintext_file"]), "rb") as fh:
                    expected = fh.read()
                out = os.path.join(tempfile.mkdtemp(), "corpus.out")
                # v3 files with pbkdf2 need the loud variant (FORMAT.md §5.5 trial rule).
                quiet = "loud" not in info.get("note", "")
                decrypt_file(
                    os.path.join(SPEC_DIR, rel), out, info["password"].encode(), quiet=quiet
                )
                with open(out, "rb") as fh:
                    self.assertEqual(fh.read(), expected)

    def test_cleanroom_literal_header_is_the_file_header(self):
        """§6.1: the recorded metadata_b64 is the header bytes before the first ':'."""
        name = "v14_aesgcm_min"
        path = os.path.join(SPEC_DIR, name + ".enc")
        self.cr.decrypt_file(path, PASSWORD)
        with open(path, "rb") as fh:
            head = fh.read().split(b":", 1)[0]
        self.assertEqual(self.cr.INTER["metadata_b64"], head.decode("ascii"))

    def test_cleanroom_unlocks_shamir_slot(self):
        """§8.2: Shamir share files (1.5.x) reconstructed in GF(2^8), 2-of-3 with shares 1 and 3."""
        rdir = SNAP_SLOTS
        with open(os.path.join(rdir, "plaintext.bin"), "rb") as fh:
            expected = fh.read()
        for enc, pattern in (("shamir.enc", "shamir_share_%d.json"),):
            with self.subTest(vector=enc):
                shares = []
                for k in (1, 3):
                    with open(os.path.join(rdir, pattern % k), "r", encoding="utf-8") as fh:
                        shares.append(json.load(fh))
                self._check(
                    os.path.join(rdir, enc), b"wrong-password", expected, None, ("shamir", shares)
                )

    def test_cleanroom_decrypts_xchacha_nonce_format_1(self):
        """§7.1.1 format 1: one-shot (first 12 stored bytes), cascade layer (HKDF funnel), streaming (derived)."""
        if (
            importlib.util.find_spec("randomx_native") is None
            or importlib.util.find_spec("blake3") is None
        ):
            self.skipTest("randomx_native / blake3 not installed")
        ldir = os.path.join(HERE, "testfiles", "xchacha_legacy")
        one = b"Legacy XChaCha fixture: pre-1.5 nonce format\n"
        for name, expected, rule in (
            ("oneshot_xchacha_legacy.bin", one, "one-shot: nonce = stored[0:12] of 24"),
            ("cascade_xchacha_legacy.bin", one, "cascade layer: HKDF"),
            ("streaming_xchacha_legacy.bin", one * 4000, "streaming: derived 12-byte nonce"),
        ):
            with self.subTest(vector=name):
                self._check(os.path.join(ldir, name), b"1234", expected)
                self.assertTrue(self.cr.INTER["xchacha1.rule"].startswith(rule))

    def test_cleanroom_pepper_known_answers(self):
        """§5.6 / §13.48: pepper mixing with deterministic fake pepper bytes (no device)."""
        with open(os.path.join(SPEC_DIR, "pepper_kat.json"), "r", encoding="utf-8") as fh:
            kat = json.load(fh)
        pw = kat["password"].encode()
        salt = bytes.fromhex(kat["salt_hex"])
        pepper = bytes.fromhex(kat["pepper_hex"])
        hc, kc = kat["hash_config"], kat["kdf_config"]
        cr = self.cr
        got = {}
        got["v14_independent"] = cr.finalize(
            cr.derive_independent(pw, salt, hc, kc, 14, 32, pepper), "aes-gcm", salt, True
        )
        got["v13_independent"] = cr.finalize(
            cr.derive_independent(pw, salt, hc, kc, 13, 32, pepper), "aes-gcm", salt, True
        )
        K, ks = cr.derive_sequential(pw, salt, hc, kc, 13, 32, pepper)
        got["v13_sequential"] = cr.finalize(K, "aes-gcm", salt, False, ks)
        for name, expected in kat["vectors"].items():
            with self.subTest(vector=name):
                self.assertEqual(got[name].hex(), expected)

    def test_cleanroom_rejects_unreachable_sequential_no_kdf_ciphers(self):
        """§5.5 (A-2): xchacha / aes-gcm-siv / aes-ocb3 on the unstretched sequential branch never existed."""
        for alg in ("xchacha20-poly1305", "aes-gcm-siv", "aes-ocb3"):
            with self.subTest(algorithm=alg), self.assertRaises(self.cr.FormatError):
                self.cr.finalize(b"\x00" * 32, alg, b"\x00" * 16, False, False)

    def test_cleanroom_threefish_block_known_answers(self):
        """§7.1.3: the zero-vector block known answers produced by the native extension."""
        tf = self.cr.threefish_encrypt_block
        self.assertEqual(
            tf(bytes(64), bytes(16), bytes(64)).hex(),
            "b1a2bbc6ef6025bc40eb3822161f36e375d1bb0aee3186fbd19e47c5d479947b"
            "7bc2f8586e35f0cff7e7f03084b0b7b1f1ab3961a580a3e97eb41ea14a6d7bbe",
        )
        self.assertEqual(
            tf(bytes(128), bytes(16), bytes(128)).hex(),
            "f05c3d0a3d05b304f785ddc7d1e036015c8aa76e2f217b06c6e1544c0bc1a90d"
            "f0accb9473c24e0fd54fea68057f43329cb454761d6df5cf7b2e9b3614fbd5a2"
            "0b2e4760b40603540d82eabc5482c171c832afbe68406bc39500367a592943fa"
            "9a5b4a43286ca3c4cf46104b443143d560a4b230488311df4feef7e1dfe8391e",
        )

    def test_cleanroom_decrypts_fixture_corpus(self):
        with open(os.path.join(CORPUS_DIR, "plaintext.bin"), "rb") as fh:
            expected = fh.read()
        for name in (
            "v14_default.enc",
            "v13_sequential.enc",
            "v13_independent.enc",
            "v12_streaming.enc",
            "v14_streaming.enc",
            "v11_independent.enc",
            "v9_plain.enc",
        ):
            with self.subTest(vector=name):
                self._check(
                    os.path.join(CORPUS_DIR, name), b"fixture-corpus-password-2026", expected
                )
        # The snapshots FORMAT.md cites (§13.4, §13.11, §13.12).
        with open(os.path.join(SNAP_CORPUS, "plaintext.bin"), "rb") as fh:
            expected = fh.read()
        for name in ("v13_sequential.enc", "v12_streaming.enc", "v14_streaming.enc"):
            with self.subTest(vector="corpus/" + name):
                self._check(
                    os.path.join(SNAP_CORPUS, name), b"fixture-corpus-password-2026", expected
                )

    def test_cleanroom_decrypts_envelope_password_path(self):
        path = os.path.join(SNAP_SLOTS, "passphrase.enc")
        self.assertTrue(self.cr.decrypt_file(path, b"1234"))

    def test_cleanroom_unlocks_recovery_slots_without_password(self):
        """§8.2: the DEK is recovered through the slot itself (no main password)."""
        rdir = SNAP_SLOTS
        with open(os.path.join(rdir, "plaintext.bin"), "rb") as fh:
            expected = fh.read()
        for name, slot in (
            ("passphrase.enc", ("passphrase", b"golden fixture recovery passphrase")),
            (
                "recovery_code.enc",
                ("recovery_code", b"AAAAABBBBBCCCCCDDDDDEEEEEFFFFFGGGGGHHHHHIIIIIJJJJJKK"),
            ),
        ):
            with self.subTest(vector=name):
                self.assertEqual(
                    self.cr.decrypt_file(os.path.join(rdir, name), b"wrong-password", None, slot),
                    expected,
                )

    def test_cleanroom_decrypts_pqc_hybrid_fixtures(self):
        """§9.1: v14 transcript binding, v13 HKDF key and the v13 legacy retry."""
        if importlib.util.find_spec("oqs") is None:
            self.skipTest("liboqs-python not installed")
        try:
            import oqs

            oqs.KeyEncapsulation("ML-KEM-768").generate_keypair()
        except Exception as exc:  # pragma: no cover - environment without liboqs
            self.skipTest(f"liboqs unusable: {exc}")
        with open(os.path.join(CORPUS_DIR, "plaintext.bin"), "rb") as fh:
            expected = fh.read()
        for d in (CORPUS_DIR, SNAP_CORPUS):
            for name in ("v14_pqc.enc", "v13_pqc_hkdf.enc", "v13_pqc_legacy_kdf.enc"):
                with self.subTest(vector=os.path.relpath(os.path.join(d, name), HERE)):
                    self._check(os.path.join(d, name), b"fixture-corpus-password-2026", expected)


class TestRecipientPayloadIsBoundToTheSignature(unittest.TestCase):
    """gitlab#413, FORMAT.md 1.5.1 section 9.2 step 2a: a recipient replaces the
    payload of the signed vector with one encrypted under the key every
    recipient can derive; the signed metadata stays byte for byte."""

    NAME = "v7_recipient_wrap3"

    def setUp(self):
        if importlib.util.find_spec("oqs") is None:
            self.skipTest("oqs not installed")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.info = MANIFEST["vectors"][self.NAME]
        self.cr = _load_cleanroom()
        self.genuine = os.path.join(SPEC_DIR, self.NAME + ".enc")
        self.assertEqual(
            self.cr.decrypt_file(self.genuine, b"", None, None, _recipient(self.info)),
            _plaintext(self.info),
        )
        key = bytes.fromhex(self.cr.INTER["recipient.dk"])[:32]
        nonce = os.urandom(12)
        with open(self.genuine, "rb") as fh:
            head = fh.read().partition(b":")[0]
        self.swapped = os.path.join(tempfile.mkdtemp(), "swapped.enc")
        with open(self.swapped, "wb") as fh:
            fh.write(
                head
                + b":"
                + base64.b64encode(nonce + AESGCM(key).encrypt(nonce, b"not the signer's", None))
            )

    def test_cleanroom_refuses_the_swapped_payload(self):
        with self.assertRaises(self.cr.FormatError) as caught:
            self.cr.decrypt_file(self.swapped, b"", None, None, _recipient(self.info))
        self.assertIn("payload digest", str(caught.exception))

    def test_reference_refuses_the_swapped_payload(self):
        if not _reference_can_read(self.NAME, self.info):
            self.skipTest("not readable by the reference implementation of this line")
        from openssl_encrypt.modules.crypt_core import decrypt_file_asymmetric

        r = _recipient(self.info)
        out = os.path.join(tempfile.mkdtemp(), "out")
        with self.assertRaises(Exception) as caught:
            decrypt_file_asymmetric(
                self.swapped,
                out,
                recipient=_identity_from_raw_keys(r),
                sender_public_key=r["sender_sig_public"],
                sender_signing_algorithm=r["sender_sig_algorithm"],
                quiet=True,
            )
        self.assertIn("does not match", str(caught.exception))
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
