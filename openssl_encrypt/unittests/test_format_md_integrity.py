#!/usr/bin/env python3
"""
Structural lint for docs/FORMAT.md (gitlab#305).

FORMAT.md is a normative interoperability document that has been edited by
scripts; one regex-based edit once truncated 60% of it and the truncation
shipped. This test pins the document's skeleton so an automated edit that
drops a section, an appendix, a vector the coverage matrix cites, or a large
part of the text fails CI instead of the next clean-room reviewer.

The checks are deliberately cheap and structural: headings, cross-references,
duplicate numbering, the coverage matrix's vector citations, the literal
headers against the fixtures, and a line-count floor. They say nothing about
the correctness of the normative text — that is what
test_format_spec_vectors.py and the clean-room decryptor are for.
"""

import base64
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
FORMAT_MD = os.path.join(HERE, "..", "docs", "FORMAT.md")
SPEC_DIR = os.path.join(HERE, "testfiles", "format_spec")

# Every top-level section and appendix the document must keep (spec 1.2).
REQUIRED_H2 = [
    "## 1. The decryptor in one page",
    "## 2. Notation",
    "## 3. Containers and transport encoding",
    "## 4. The metadata object",
    "## 5. Key derivation from the password",
    "## 6. Associated data (AAD) for the bulk cipher",
    "## 7. Bulk decryption",
    "## 8. Envelope files (DEK/KEK) and recovery slots",
    "## 9. Post-quantum modes",
    "## 10. After decryption: hashes and plaintext",
    "## 11. Identifier registry (as written on disk)",
    "## 12. Format-version history and line differences",
    "## 13. Worked vectors",
    "## 14. Writing / encryption",
    "## Appendix A. Legacy format versions 3–11",
    "## Appendix B. Balloon hashing as implemented",
    "## Appendix C. Where this lives in the reference implementation (maintainers)",
    "## References",
]
# Subsections that carry normative rules other sections point at.
REQUIRED_H3 = [
    "### 3.1 ",
    "### 3.2 ",
    "### 3.4 ",
    "### 5.1 ",
    "### 5.2 ",
    "### 5.3 ",
    "### 5.4 ",
    "### 5.5 ",
    "### 5.6 ",
    "### 5.7 ",
    "### 6.1 ",
    "### 6.2 ",
    "### 7.1 ",
    "#### 7.1.1 ",
    "#### 7.1.2 ",
    "#### 7.1.3 ",
    "### 7.2 ",
    "### 7.3 ",
    "### 8.1 ",
    "### 8.2 ",
    "### 9.1 ",
    "### 9.2 ",
    "### 13.0 ",
    "### 14.1 ",
    "### 14.2 ",
    "### 14.3 ",
    "### 14.4 ",
    "### 14.5 ",
    "### 14.6 ",
    "### 14.7 ",
    "### 14.8 ",
    "### 14.9 ",
    "### 14.10 ",
    "### 14.11 ",
    "### 14.12 ",
    "### 14.13 ",
    "### 14.14 ",
    "### 14.15 ",
    "### 14.16 ",
    "### 14.17 ",
    "### 14.18 ",
    "### A.1 ",
    "### A.4 ",
    "### A.5 ",
    "### A.6 ",
]
# Phrases that carry the normative resolutions of the clean-room reviews.
REQUIRED_PHRASES = [
    "buf never grows or shrinks",  # §5.3 step 2 (A-1)
    "UNREACHABLE",  # §5.5 (A-2)
    "AES-SIV chunks (A-3)",  # §7.3
    "exactly as written in the file",  # §7.2 (A-4)
    "numbers are integers only",  # §2 (A-5)
    "UTF-8 encoding with no Unicode",  # §2 (A-8)
    "active(pbkdf2)",  # §5.1 (B-54)
    "the FIRST 12 STORED BYTES",  # §7.1.1 format 1 (corrected in 1.2)
    "Dilithium3",  # §9.2
    "ossl_encrypt_share",  # §8.2 share format
    "Threefish-512-encrypt (key = 64 zero bytes",  # §7.1.3 KAT
    "SPEC_REVIEW_HANDOFF.md",  # review record
    "IMMEDIATELY AFTER the nonce tail",  # §7.1.3 counter placement (HF-3, corrected in 1.3)
    "Dropped stages (HF-14)",  # §5.3 step 3
    "1-S  one-shot file",  # §7.1.1 named constructions
    "Signature-key hybrids (fv 5–6 only; HF-8)",  # Appendix A.9
    "pbkdf2 differs [corrected in 1.3]",  # Appendix A.3
    "SPEC_REVIEW_RESOLUTION.md",  # maintainer record
    "shake256: the appended suffix m = r_i",  # A.3 pre-v7 shake256 (1.3.1)
    "those of chunk index 2, the final chunk",  # §13.39 (1.3.1)
    "`randomx.hash_len`, when present, is consumed",  # §4 (1.3.1)
    "Payload decoding (`payload_decode`, RF-1",  # §3.3 (1.3.2)
    "MUST therefore accept exactly one trailing",  # §3.3 (1.3.2)
    "rejects the file on a mismatch (constant-time compare)",  # §10 (1.3.2)
    "4. payload  = payload_decode(payload text)",  # §9.1 (1.3.2 consistency)
    "payload = payload_decode(payload text)",  # §9.2 (1.3.2 consistency; step 2a since 1.5.1)
    # --- 1.4: writer contract ---
    "the FIRST S2V component",  # §9.1 / §14.10 aes-siv PQC data cipher
    'b"-pqc-key-expansion"',  # §9.1 / §14.10 1.5.x Threefish data cipher
    "WRITER_SPEC_RESOLUTION.md",  # maintainer record
    'member separator   ", "',  # §14.2 exact serialisation
    "MUST NOT write 12 for a non-streaming file",  # §14.1 (W-4)
    "MUST emit one of the five schema values",  # §14.6 (W-15)
    "Production defects recorded by this specification",  # §14.15
    "### 14.17 Deterministic writer vectors",  # §14.17
    "`wk01_v14_aesgcm`",  # §14.17 vector table
    "so a reader MUST accept `scrypt` / `balloon` entries with `rounds:",  # §5.1 corrected in 1.4
    "the fv-12–14 schema\nenum",  # §11 hkdf_hash reader set
    # --- 1.4.1: writer-rehearsal corrections (FORMAT_1_4_WRITER_FOLLOWUP.md) ---
    "Three strings per layer [corrected in 1.4.1]",  # §14.6 literal vs canonical
    "the CANONICAL registry name after alias resolution",  # §14.6 layer_info[].cipher
    "Envelope KEK versus cascade master key [corrected in 1.4.1]",  # §14.4
    'kdf_config  = {"scrypt": {"enabled": true, "n": 64, "r": 1, "p": 1, "rounds": 10}}',  # §14.17
    "JSON whitespace, indentation, member order and the presence of a\nterminal newline are NOT",  # §8.2 shares
    "FORMAT_1_4_WRITER_FOLLOWUP.md",  # maintainer record
    # --- 1.4.2: Rust writer clean-room follow-up (FORMAT_1_4_2_RUST_WRITER_FOLLOWUP.md) ---
    "`ML-DSA-65` = CRYSTALS-Dilithium round 3 `Dilithium3`, public key length = 1952 bytes,",  # §9.2
    "signature length = 3293 bytes",  # §9.2
    "A 3309-byte FIPS 204 ML-DSA-65 signature is NOT this format's signature primitive and MUST NOT be",  # §9.2
    "not merely by a\nlibrary or module name such as `dilithium3`",  # §14.11 primitive-selection note
    "textual representation is NOT canonical",  # §8.2 created_at
    "`2026-09-19T12:00:00+00:00` (the §14.17 companions) and `2026-09-19T12:00:00Z`\nare both conforming",  # §8.2
    "The writer KAT corpus contains **25\ndeterministic vectors**",  # §14.17 count
    "wk30 exercises the optional\n`format_version` 13 sequential compatibility-writer profile",  # §14.17
    "FORMAT_1_4_2_RUST_WRITER_FOLLOWUP.md",  # maintainer record
    # --- 1.4.3: recipient / sender key_id = identity fingerprint (FORMAT_1_4_3_RECIPIENT_KEY_ID.md) ---
    "**`key_id` = identity fingerprint (normative) [corrected in 1.4.3].**",  # §9.2
    'b"openssl_encrypt-identity-fingerprint-v2\\x00"',  # §9.2 domain tag
    "exact string comparison",  # §9.2 rule 2
    'Placeholder values such as\n`"aabbcc"` are never conforming.',  # §14.11
    "FORMAT_1_4_3_RECIPIENT_KEY_ID.md",  # maintainer record
    # --- 1.4.3 evidence update: independent Rust writer, recipient mode (§14.11 / §14.18) ---
    "**Interoperability report held outside this repository (informative, not\n> a normative rule).**",  # §14.11
    "| recipient mode | yes | yes | both (different profiles) | wk25, wk31 (frozen) | no (Rust-writer run reported outside this repository, §14.11) | no",  # §14.18 row
    "neither does a run whose\nevidence is not committed to this repository",  # §14.18 column rule
    'a row is\nmarked "no" until such a run has exercised it',  # §14.18 column rule (replaces the pre-evidence wording)
    # --- 1.5.0: per-wrap cascade DEK-wrap salt (gitlab#319) ---
    "**Spec version 1.5.0** (2026-12-13)",  # header (superseded by 1.5.1)
    # --- 1.5.1: recipient-mode payload digest (gitlab#413) ---
    "**Spec version:** 1.5.1 (2026-12-22)",  # header
    "require lowercase_hex(SHA256(payload)) == hashes.encrypted_hash",  # §9.2 step 2a
    "`signature.algorithm` is the one member the signature does not cover",  # §9.2 step 2
    "recipient-mode files written by releases 1.4.0–1.4.8, inside the signed metadata",  # §10
    "master_salt = base64_decode(encryption.cascade_wrap_salt)  if the field is present",  # §8.1 reader rule
    "never fall back to the fixed salt",  # §8.1 fail-closed
    "cascade_wrap_salt = 32 random bytes   (FRESH for every wrap of the DEK",  # §14.8 writer rule
    "The cascade salt\nMUST be redrawn on every rewrap (slot add/remove and rekey)",  # §14.8
    '["cascade_wrap_salt"]',  # §6.2 reduced-AAD exclusion
]
# Statements that must NOT reappear (documentation errors corrected in 1.3.1).
FORBIDDEN_PHRASES = [
    "`hash_len` in `argon2`/`randomx` is informational",
    "the reference reader does **not** compare it against the ciphertext",  # §10 before 1.3.2
    "base64_decode(payload",  # §9.1/§9.2 must use payload_decode() like §3.3 (1.3.2 consistency)
    "No independent-\npath file with `rounds: 0` exists",  # §5.1 before 1.4 (W-14)
    "`sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512`, `blake2b`, `blake2s`.",  # §11 before 1.4 (W-15)
    "`K` raw for a cascade master key\nor an envelope KEK",  # §14.4 before 1.4.1 (withdrawn)
    "layer_info: [{cipher:\n<literal string>",  # §14.6 before 1.4.1
    "`key_id` strings are opaque identifiers produced by the identity store",  # §9.2 before 1.4.3 (withdrawn)
    "an opaque string received from the identity layer",  # §14.11 before 1.4.3 (withdrawn)
    'they are marked "no"\nuntil that run exists',  # §14.18 before the 1.4.3 evidence update (withdrawn)
    "the future encryption-side conformance run",  # §14.18 before the 1.4.3 evidence update (withdrawn)
    "yes (Rust writer, regenerated under 1.4.3)",  # §14.18 row 2026-09-21..12-13: evidence not held in-repo (withdrawn)
    "So far only the recipient-mode row",  # §14.18 lead, same period (withdrawn)
    "**Interoperability evidence (informative, not a normative rule).**",  # §14.11 heading, same period (withdrawn)
    'wrapped_dek = CascadeEncrypt(DEK, master_key = wrap_key, master_salt = b"oesc.envelope.cascade-wrap.salt1"',  # §14.8 before 1.5.0 (fixed salt; gitlab#319)
    "cascade DEK wrap (fixed salt, format 12)",  # §14.17 wk16 before 1.5.0
    "form drops derivation_config and the four envelope members",  # §14.8 before 1.5.0 (now five)
]
MIN_LINES = 6650


def _read():
    with open(FORMAT_MD, "r", encoding="utf-8") as fh:
        return fh.read()


class TestFormatMdIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = _read()
        cls.lines = cls.text.split("\n")
        cls.headings = [ln for ln in cls.lines if ln.startswith("#")]

    def test_line_count_floor(self):
        self.assertGreaterEqual(
            len(self.lines),
            MIN_LINES,
            "FORMAT.md shrank below its floor — an automated edit probably truncated it",
        )

    def test_required_top_level_sections_in_order(self):
        h2 = [ln for ln in self.headings if ln.startswith("## ")]
        positions = []
        for wanted in REQUIRED_H2:
            self.assertIn(wanted, h2, f"missing top-level section: {wanted}")
            positions.append(h2.index(wanted))
        self.assertEqual(positions, sorted(positions), "top-level sections are out of order")

    def test_required_subsections_present(self):
        for prefix in REQUIRED_H3:
            self.assertTrue(
                any(ln.startswith(prefix) for ln in self.headings),
                f"missing subsection: {prefix}",
            )

    def test_no_duplicate_section_numbers(self):
        seen = {}
        for ln in self.headings:
            m = re.match(r"#{2,4} ((?:\d+|[A-C])(?:\.\d+)*)[ .]", ln)
            if not m:
                continue
            num = m.group(1)
            self.assertNotIn(
                num, seen, f"duplicate section number {num}: {ln!r} and {seen.get(num)!r}"
            )
            seen[num] = ln

    def test_vector_sections_are_contiguous(self):
        nums = []
        for ln in self.headings:
            m = re.match(r"### 13\.(\d+) ", ln)
            if m:
                nums.append(int(m.group(1)))
        self.assertEqual(
            nums, list(range(len(nums))), "§13.N headings are not 13.0 … 13.N contiguous"
        )

    def test_required_phrases_present(self):
        for phrase in REQUIRED_PHRASES:
            self.assertIn(phrase, self.text, f"normative phrase missing: {phrase!r}")

    def test_forbidden_phrases_absent(self):
        for phrase in FORBIDDEN_PHRASES:
            self.assertNotIn(phrase, self.text, f"corrected statement reappeared: {phrase!r}")

    def test_coverage_matrix_cites_existing_vectors(self):
        start = self.text.index("### 13.0 ")
        end = self.text.index("### 13.1 ")
        matrix = self.text[start:end]
        cited = set(re.findall(r"\b13\.(\d+)\b", matrix)) - {"0"}
        existing = {m.group(1) for m in re.finditer(r"^### 13\.(\d+) ", self.text, re.M)}
        missing = sorted(int(n) for n in cited - existing)
        self.assertEqual(
            missing, [], f"coverage matrix cites vectors that do not exist: 13.{missing}"
        )

    def test_cross_references_point_at_existing_sections(self):
        existing = set()
        for ln in self.headings:
            m = re.match(r"#{2,4} ((?:\d+|[A-C])(?:\.\d+)*)[ .]", ln)
            if m:
                existing.add(m.group(1))
        # Drop references into external documents (e.g. "draft-irtf-cfrg-xchacha-03 §2.2.1").
        internal = re.sub(r"(?:draft-[a-z0-9-]+|RFC \d+) §[\d.]+", "", self.text)
        refs = set(re.findall(r"§((?:\d+|[A-C])(?:\.\d+)*)", internal))
        # "§13" alone and "§A" alone are fine (whole section / appendix).
        dangling = sorted(r for r in refs if r not in existing and r not in {"13", "A", "B", "C"})
        self.assertEqual(dangling, [], f"cross-references to missing sections: {dangling}")

    def test_vector_file_paths_exist(self):
        for m in re.finditer(r"^File: `([^`]+)`", self.text, re.M):
            self.assertTrue(
                os.path.exists(os.path.join(ROOT, m.group(1))),
                f"vector file missing from the repository: {m.group(1)}",
            )

    def test_literal_headers_match_fixtures(self):
        """The published metadata_b64 must be the fixture's own header bytes."""
        section_re = re.compile(
            r"^### (13\.\d+) [^\n]*\nFile: `([^`]+)`.*?(?=^### |\Z)", re.M | re.S
        )
        checked = 0
        for m in section_re.finditer(self.text):
            body = m.group(0)
            lh = re.search(
                r"Literal header \(`metadata_b64`, the §6\.1 AAD bytes\):\n\n```\n([^\n]+)\n```",
                body,
            )
            if not lh:
                continue
            path = os.path.join(ROOT, m.group(2))
            with open(path, "rb") as fh:
                head = fh.read().split(b":", 1)[0]
            self.assertEqual(
                lh.group(1),
                head.decode("ascii"),
                f"literal header of {m.group(1)} drifted from its fixture",
            )
            json.loads(base64.b64decode(head))
            checked += 1
        self.assertGreaterEqual(checked, 45, "too few literal headers verified")

    def test_writer_kat_manifest_vectors_are_listed_in_14_17(self):
        """Every §14.17 writer vector in the KAT manifest is named in the document."""
        with open(
            os.path.join(SPEC_DIR, "writer_kat", "manifest.json"), "r", encoding="utf-8"
        ) as fh:
            manifest = json.load(fh)
        start = self.text.index("### 14.17 ")
        end = self.text.index("### 14.18 ")
        table = self.text[start:end]
        for name in manifest["vectors"]:
            self.assertIn(f"`{name}`", table, f"writer vector {name} has no §14.17 row")

    def test_manifest_vectors_have_sections(self):
        with open(os.path.join(SPEC_DIR, "manifest.json"), "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        for name in manifest["vectors"]:
            self.assertIn(
                f"testfiles/format_spec/{name}.enc`",
                self.text,
                f"manifest vector {name} has no §13 section",
            )


if __name__ == "__main__":
    unittest.main()
