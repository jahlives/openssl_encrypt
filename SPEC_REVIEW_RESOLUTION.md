# SPEC_REVIEW_RESOLUTION.md — maintainer resolution of the clean-room reviews

Maintainer-side companion to the independent review artifacts, which are kept
unchanged: `SPEC_REVIEW_HANDOFF.md` (spec 1.1 review), `CONFORMANCE_FINDINGS.md`
/ `CONFORMANCE_RESULTS.md` (current corpus, spec 1.1) and
`HISTORICAL_CONFORMANCE_FINDINGS.md` / `HISTORICAL_CONFORMANCE_RESULTS.md`
(1,028-file historical corpus, spec 1.1). The supporting files they cite
(`AMBIGUITIES.md`, the plans and pre-state freezes) were not supplied.

Specification versions: **1.1 → 1.2** (first resolution pass, 2026-09-18) →
**1.3** (this pass, 2026-09-18). The on-disk `format_version` is unchanged (14).

Evidence priority used throughout: (1) current writer code, (2) current reader
and historical compatibility code, (3) frozen production fixtures, (4) unit
tests, (5) new targeted fixtures written by the current writer, (6) the review
observations. Every "Production evidence" cell names the file and symbol read
or the fixture decrypted for every row that changed the specification; rows
marked `—` are positive confirmations or environment limits that changed
nothing.

Status vocabulary: VERIFYING · CONFIRMED · PARTIALLY CONFIRMED · REVIEW FINDING
INCORRECT · UNREACHABLE IN PRODUCTION · HISTORICAL ONLY · INTENTIONALLY
UNSUPPORTED · NEEDS NEW FIXTURE · NEEDS SPEC FIX · NEEDS PRODUCTION BUG FIX.
A final status is followed by the action taken.

## 1. Current-format findings (normative v12–v14 paths)

| ID | Review claim | Production evidence | Actual behaviour | Spec action | Fixture / test action | Status |
|---|---|---|---|---|---|---|
| A-1 / HF-2 / F-2 | §5.3 buffer rule contradictory: grow vs truncate vs replace; historical corpus authenticates only under truncate | `crypt_core.multi_hash_password` (buffer sizing `uses_blake3`, `buffer_size = max(64, initial)` only with blake3 and fv ≥ 7, else exact size); `secure_memory.secure_memcpy` copies `min(len_src, len_dest)`; 314 fv-9/fv-5 corpus files (password `1234`) decrypt with the reference; writer-produced §13.28/§13.29 | Buffer length is fixed at init; a longer digest is truncated to the buffer; a shorter one overwrites its own length and leaves the tail unchanged; never grows or is replaced. v ≤ 6: same rule, never padded (A.5). | §5.3 step 2 rewritten as one pseudocode block without slice-assignment notation (1.2), tightened in 1.3 | §13.28 (SHA-512 into 36 bytes), §13.29, §13.30 (v10), §13.49 (fv 9, 18-byte buffer, keyed stages); lint + vector tests | CONFIRMED — truncate |
| A-2 / HF-10 | No-KDF sequential branch yields 44-byte Base64 text for 32-byte ciphers | `generate_key` tail; `XChaCha20Poly1305.__init__` rejects ≠ 32; cryptography rejects 44 for AES-GCM-SIV/OCB3; writer probes fail for those; v3 corpus files with pbkdf2 decrypt only under the loud variant | The 44-byte text is the key for fernet / Threefish (HKDF ikm) / cascade master / PQC hybrids; xchacha, aes-gcm-siv, aes-ocb3 unreachable → readers MUST reject and skip the quiet variant | §5.5 table (1.2); trial rule states the impossible-variant skip | §13.31–13.34; A-2 rejection unit test; v3 corpus manifest records loud-only files | CONFIRMED + UNREACHABLE IN PRODUCTION (three ciphers) |
| A-3 | Streaming AES-SIV S2V input undetermined | `streaming.decrypt_chunk`: `AESSIV(key).decrypt(ct, [aad])`; writer produces such files | Derived chunk nonce discarded; S2V([aad_i]) | §7.3 (1.2) | §13.38 | CONFIRMED |
| A-4 / HF-6 / F-3 | Cascade HKDF info: literal vs canonical | `cascade.CascadeKeyDerivation.derive_layer_keys`: `cipher_name.encode()` verbatim; registry alias resolution only for the primitive; corpus files with alias chains decrypt | Literal on-disk string; aliases exist in production output | §7.2, §11 (1.2) | §13.37; legacy cascade fixture | CONFIRMED — literal |
| A-5 | Canonical JSON floats undefined | every numeric field of the fv 3–14 schemas is `integer`; no fixture carries a float; `envelope_aad`, `canonical_slots` use `ensure_ascii=True`; `MetadataCanonicalizer` `ensure_ascii=False`. `json_validator` skips the schema for fv 1–2 (never written on disk). | Integers only on every written file | §2: integers only, readers MUST reject non-integers; full escaping rules | — | CONFIRMED (no float can be written; readers reject regardless) |
| A-6 | Slot MAC with `dek_slot_count == 0` | `_enforce_dek_slot_presence`; writer emits no MAC at count 0 | Not written, not verified; present MAC ignored | §8.1 (1.2) | §13.43 | CONFIRMED |
| A-7 | Armor header-line grammar | `armor.dearmor` | line with `:` and space before first blank/body line starts a skipped header block; never written | §3.1 (1.2) | none (never written) | CONFIRMED |
| A-8 | Password text encoding | `generate_key` UTF-8; no normaliser in the package; CLI strips one trailing newline from files/fds | UTF-8, no normalisation | §2 (1.2) | §13.41 (NFC), §13.50 (NFD: different seed) | CONFIRMED |
| A-9 | Balloon `rounds` on the independent path | `compute_kdf_independent`: one `_balloon` call | ignored | §5.2 (1.2) | §13.5 | CONFIRMED |
| B-29 / F-9 | binding ⇄ encrypted_hash enforcement | `decrypt_file` raises | reject | §6 MUST reject (1.2) | — | CONFIRMED |
| B-40 | Envelope with 64/128-byte ciphers | writer accepts aes-siv (32-byte DEK = AES-128-SIV pair), refuses fernet/Threefish | as stated | §8.1 (1.2) | §13.42 | CONFIRMED |
| B-54 | PBKDF2 activation | `generate_key`: rounds > 0; other KDFs `enabled == true`; v3 flat: nested `hash_config.pbkdf2_iterations` | see §5.1 / A.1 | §5.1, §5.3, A.1, A.6 aligned; A.1 corrected in 1.3 (nested count, top-level ignored for v2/v3) | §13.4; v3 corpus manifest | CONFIRMED + NEEDS SPEC FIX (A.1, done) |
| B-55 | wrap-v3 digest input | `_wrap_info_v3` over raw KEM ciphertext | raw bytes | §9.2 (1.2) | §13.45 | CONFIRMED |
| B-56 | §13.21 missing sha3_512 | recomputed; XOR of all components = published K | editorial | rows added (1.2) | §13.40 | CONFIRMED |
| B-57 / HF-3 | Threefish evidence; **CTR counter placement wrong** | `threefish_native/src/threefish_aead.rs` `ctr_encrypt`: `counter[..16] = nonce[16..32]; counter[16..24] = u64le(i)` (512) and `counter[..48] = nonce[16..64]; counter[48..56] = u64le(i)` (1024) | counter block = `nonce[16:] ‖ uint64_le(i) ‖ zeros`; counter at offset 16 (512) / 48 (1024); spec 1.1/1.2 offset `block-16` was wrong past block 0 | §7.1.3 rewritten (1.3) | §13.51/§13.52 multi-block (300-byte plaintext, 5 / 3 blocks) with key, nonce, ciphertext, tag, counter and keystream blocks 0–1; clean-room fixed; regression test | CONFIRMED — NEEDS SPEC FIX (done) |
| F-8 | 1.5.x sparse `hash_config`/`kdf_config` | 1.5.x writer output (§13.21); reader defaults | absent = 0 rounds / disabled; parameters may be omitted; varies by writer | §5.1 (1.2, 364db92e) | §13.21 | CONFIRMED |
| F-4 | aes-siv stored nonce is 16 | `get_nonce_size` `[(0,0),(12,0),(16,0)]`; writer stores 16 | 16 on every 1.4.x/1.5.x file; trial for older | §7.1 row (1.3 wording) | §13.8 | CONFIRMED |
| F-5, F-6, F-7, F-10 | Go diagnostics labels / positive confirmations | — | — | none | — | no spec change |
| 1.2 review (HIGH) | §13.40 generated with inert argon2 keys | `compute_kdf_independent` reads only time_cost/memory_cost | other members ignored | §5.2 (1.2) | regenerated | CONFIRMED |
| XChaCha format 1 (found in 1.2) / HF-4 | Spec 1.1's HKDF funnel for one-shot files wrong; "third construction" = first 12 stored bytes | `get_nonce_size` `(24, 12)`; `XChaCha20Poly1305._process_nonce` funnel only with 24 bytes; registry cascade class funnels the 24-byte layer nonce; git 82b542f4 (2025-05-02) shows writers always stored 24 / used 12 | one-shot: stored[0:12] direct; cascade layer: HKDF funnel; streaming: derived 12 | §7.1.1 restructured in 1.3 as three named constructions (1-S, 1-C, 1-T) with trial order | §13.47 (RandomX) + §13.53 / §13.63 RandomX-free corpus vectors (1-S) + §13.54 (1-C, alias chain, AES-SIV layer) | CONFIRMED |

## 2. Historical findings

| ID | Review claim | Production evidence | Actual behaviour | Spec action | Fixture / test action | Status |
|---|---|---|---|---|---|---|
| HF-1 | v9–v14 ladder decrypts | — | positive | none | — | CONFIRMED |
| HF-5 | (Go bug) keyed-hash round key zero-extended when buf < 32 | `multi_hash_password`: `hashed[:32]` of a short buffer is the short buffer | short key used as-is | §5.3 states `buf[0:32]` may be shorter (1.3) | §13.49 (fv 9, 18-byte buffer, blake2b + shake256) | implementation bug in Go; spec clarified |
| HF-7 | aes-siv / Threefish with scrypt or Balloon on the sequential path: 32-byte K | `generate_key`: scrypt dklen 32, balloon 32; no expansion for aes-siv; Threefish HKDF-expanded; fv-9 corpus and writer-produced fv-9 files decrypt with a 32-byte AES-SIV key | On the no-accumulator versions (v ≤ 9) K keeps the last stage's length; AES-SIV takes K as-is (32 → AES-128-SIV, 64 → AES-256-SIV); Threefish always HKDF-expands; v8/v10/v13 normalise snapshots to key_length so K is 64/128 | §5.4 / §5.5 corrected (1.3): key_length is a target, not a guarantee; per-cipher acceptance | §13.55–13.58 (fv 9 aes-siv+scrypt, aes-siv+balloon, tf512+scrypt, tf1024+scrypt); regression test | CONFIRMED — NEEDS SPEC FIX (done) |
| HF-8 | mayo-*/cross-* ids unregistered | `EncryptionAlgorithm` enum; `pqc_adapter.HYBRID_ALGORITHM_MAP` (signature schemes); `_derive_pqc_sig_key`; schemas: only v5/v6 accept the ids; the 1.4.x writer still emits a v14 file the v14 reader rejects | "signature-key hybrids": AES-256-GCM under HKDF-SHA256(ikm = private key, salt = static/`pqc_sig_hkdf_salt`, info = "encryption-key-<id>"); readable at fv 5–6 only | A.9 documents the construction; §11 lists them as historical (fv 5–6), current writers MUST NOT emit, readers MUST reject at fv ≥ 7 | corpus vectors §13.59 (mayo-1, v5), §13.60 (cross-128, v5); gitlab issue for the writer bug | HISTORICAL ONLY + NEEDS PRODUCTION BUG FIX (writer) |
| HF-9 | v5 Kyber payload layout ≠ §9.1 | `pqc.py` `_decrypt_impl`: standard layout is §9.1 at every version; v3/v4/v5 Kyber fixtures start with `TESTDATA` (simulation payloads, opt-in `OPENSSL_ENCRYPT_ALLOW_LEGACY_TESTDATA`) | Real pre-v12 hybrids use the §9.1 layout with `SHA256(ss)`; the corpus files are simulation artefacts | A.9 documents the marker and declares it unsupported | corpus manifest marks them | REVIEW FINDING INCORRECT (layout) + INTENTIONALLY UNSUPPORTED (simulation payloads) |
| HF-11 | `test1_<cipher>` family credential unobtainable | reference decrypts them with `1234` (loud variant where pbkdf2 present); `decrypt_file` v3 path passes the flat `hash_config` whose nested `pbkdf2_iterations` (10 000) is the count; top-level `pbkdf2_iterations` unused for v2/v3 | credential is `1234`; the Go failure was A.1's mapping (top-level vs nested) plus the loud-only variant | A.1 corrected (1.3) | §13.61 (loud-only), §13.62; `testfiles/CORPUS_MANIFEST.json` | REVIEW FINDING INCORRECT (credential) + NEEDS SPEC FIX (done) |
| HF-12 / HF-13 | RandomX / HQC block fixtures | — | environment | none | RandomX-free equivalents §13.53–13.58 | no spec change |
| HF-14 | v7 fixture `scrypt.n = 0` | `_kdf_stage_failure`: ValueError/TypeError raised by the stage body with `_is_from_decryption_metadata` ⇒ stage dropped (no rounds, no snapshot, no stretching); argon2's binding raises `HashingError` (not caught ⇒ fail closed); Balloon's own caps (`parallelism` > 256, `space_cost` > 1 000 000) also raise ValueError ⇒ dropped; a missing scrypt member raises KeyError ⇒ fail closed | stage dropped for scrypt / Balloon parameter failures only; the rule is fail-open by exception class | §5.3 step 3 rule stated per stage, with the MAY-refuse clause (1.3, after review) | §13.64 (v7 corpus file, RandomX); regression test | CONFIRMED — NEEDS SPEC FIX (done); production narrowing tracked as a hardening issue |
| HF-15 | XChaCha legacy/v2 pair RandomX-blocked | — | — | — | RandomX-free corpus vectors §13.53/§13.54 (format 1); format 2 covered by §13.7 | NEEDS NEW FIXTURE (done, from corpus) |
| HF-16 | `v12/` holds fv-9 files | directory named after the tool version | — | §13.0 note | `testfiles/CORPUS_MANIFEST.json` records the on-disk version of every file | CONFIRMED (naming) |
| new (1.3) | pre-v7 PBKDF2 round salt: A.3 said `[0:16]`, rounds ≥ 1 only | `generate_key` PBKDF2 loop, `format_version < 7` branch: every round incl. 0 uses the full `SHA256(salt ‖ ascii(i))`; clean-room failed on every v3/v4 pbkdf2 file until corrected | full 32-byte digest, all rounds | A.3 corrected (1.3) | §13.61, §13.65 | NEEDS SPEC FIX (done) |
| new (1.3) | AES-SIV cascade layer blob layout | `registry/cipher_registry.py` AES-256-SIV `nonce_size = 0`, `generate_nonce` returns `b""`; corpus cascade with an aes-siv layer failed in the clean-room until corrected | layer blob = `SIV(16) ‖ ct`, no stored nonce, no `nonce_i` | §7.2 exception stated (1.3) | §13.54 | NEEDS SPEC FIX (done) |

## 3. Clean-room implementation bugs (no spec change)

| ID | Description |
|---|---|
| HF-5 | Go zero-extended the keyed-hash round key; §5.3 clarified anyway |
| F-5 / F-6 | Go diagnostic labels |
| D-6 | Go AES-SIV library segfault |

## 4. Intentionally unsupported historical formats

- Simulation PQC payloads (`TESTDATA` marker) at fv 3–5 — test artefacts, opt-in only.
- Signature-key hybrids `mayo-*` / `cross-*` — fv 5–6 only, read-only.
- Camellia, AES-OCB3 — 1.4.x read-only, not written; 1.5.x refuses.
- Cascade over streaming, early-1.5.x scheme 1 — read-only, no writer.
- PBKDF2 boolean form — read-only, no writer.

## 5. New golden fixtures (spec 1.3)

Writer: openssl_encrypt 1.4.x at `feature/v1.4.x-development` 364db92e..; plaintext `plain.txt` (45 B, SHA-256 b47cc0f1…) unless stated; password `spec-vector-password` unless stated.

| File | fv | algorithm | configuration | password | plaintext | resolves |
|---|---|---|---|---|---|---|
| `v14_threefish512_multiblock.enc` | 14 | threefish-512 | sha256×2, scrypt(64,1,1) | default | `plain_multiblock.txt` 300 B (SHA-256 1a2085c3…) | HF-3 |
| `v14_threefish1024_multiblock.enc` | 14 | threefish-1024 | same | default | same | HF-3 |
| `v14_utf8_password_nfd.enc` | 14 | aes-gcm | sha256×2, scrypt | `cafe` + U+0301 (NFD) | plain.txt | A-8 |
| `v9_seq_aessiv_scrypt.enc` | 9 | aes-siv | sha256×2, scrypt | default | plain.txt | HF-7 |
| `v9_seq_aessiv_balloon.enc` | 9 | aes-siv | sha256×2, balloon(16,1,1) | default | plain.txt | HF-7 |
| `v9_seq_threefish512_scrypt.enc` | 9 | threefish-512 | sha256×2, scrypt | default | plain.txt | HF-7 |
| `v9_seq_threefish1024_scrypt.enc` | 9 | threefish-1024 | sha256×2, scrypt | default | plain.txt | HF-7 |
| `v9_seq_blake2b_shake256_shortbuf.enc` | 9 | aes-gcm | blake2b×2, shake256×2, no KDF | `short-pw` (18-byte buffer) | plain.txt | HF-5 / A-1 |

Corpus files promoted to §13 vectors (frozen, password `1234`, plaintext `Hello World\n`, snapshotted under `format_spec/corpus/`): §13.53, §13.54, §13.59–13.65.

## 5b. Reference survey of the historical corpus (2026-09-18)

The 1.4.x reference decrypted the whole historical corpus with credential
`1234` (`unittests/testfiles/CORPUS_MANIFEST.json` records every file):

| Directory | files | decrypts | not surveyed (pure-Python Balloon, space 65536) | fails |
|---|:-:|:-:|:-:|:-:|
| v3 | 11 | 10 (Kyber files only under the simulation opt-in) | 1 | 0 |
| v4 | 11 | 10 | 1 | 0 |
| v5 | 134 | 126 | 8 | 0 |
| v7 | 6 | 6 | 0 | 0 |
| v12 (all fv 9) | 850 | 603 | 242 | 5 |
| xchacha_legacy / xchacha_v2 | 6 | 6 | 0 | 0 |

The five failures: four `mayo-*` / `cross-*` files at fv 9 (the fv-9 schema
rejects the ids — consistent with Appendix A.9's fv 5–6 rule; these files
were written by a 1.2-era tool and are unreadable by every current release),
and one `ml-kem-1024-hybrid` file with `encryption_data: threefish-512`
(a real KEM payload, not a simulation; post-quantum decryption error in the
reference — Threefish is not in §9.1's data-cipher set and no release reads
it; recorded as unreadable, not specified). Every decrypted file produced the 12-byte `Hello World\n`.

## 5c. Test summary (2026-09-18)

| Command | Result |
|---|---|
| `pytest openssl_encrypt/unittests/test_format_spec_vectors.py openssl_encrypt/unittests/test_format_spec_13_regressions.py` (1.4.x) | 28 passed (43 manifest vectors + 9 corpus vectors, reference and clean-room; 13 regression tests) |
| `pytest openssl_encrypt/unittests/test_format_md_integrity.py` | 11 passed |
| `pytest -n 2 test_format_spec_vectors test_format_md_integrity test_format_spec_13_regressions test_review_followups_306 test_pqc test_xchacha_192bit_format test_recovery_slots_golden test_blake3_legacy_buffer_304 test_usb_project_copy_filter test_password_wrap_ct_binding test_security` (1.4.x) | 764 passed, 2 xfailed |
| same three spec modules on 1.5.x | 39 passed, 1 skipped as documented (1.5.x refuses the v3 PBKDF2 corpus vector, FORMAT.md §12) |
| flake8 / black (line length 100) on every changed Python file | clean (pre-existing E731/E741 in the clean-room example unchanged) |

Existing current-format golden fixtures: **none changed**. Every historical
fixture: unchanged (frozen). New fixtures: §5 above.

## 6. Findings of the security review of this pass (2026-09-18)

| Item | Resolution |
|---|---|
| §5.1 still named the top-level v3 `pbkdf2_iterations` | corrected to the nested member (HIGH) |
| dropped-stage rule broader than `_kdf_stage_failure` | restated per stage; argon2/hkdf/pbkdf2/randomx never dropped; Balloon caps included; MAY refuse (HIGH); production narrowing → hardening issue |
| v9 aes-siv write-time AES-128-SIV | writer MUST NOT emit; read rule unchanged; 48-byte row marked unreachable; writer defect → issue |
| randomx `enabled: true, rounds: 0` still stretches | §5.1/§5.5 exception stated; clean-room mirrors production; matrix row honest (unpublished) |
| clean-room drop rule only scrypt; missing members dropped | Balloon added; missing scrypt members are an error |
| §13.65 heading said loud-only | corrected; `key` row added to variant-derived vectors |
| resolution overstated verification scope; A-5 fv 1–2 | scoped; caveat added |
| regression tests lacked dropped-stage and signature-hybrid cases; A.3 assertion tautological | tests added / fixed |
| AES-SIV empty AAD encoding | §7.1 row states no component for absent AAD |

## 7. Open items

- Writer bug: 1.4.x still accepts `--algorithm mayo-*/cross-*` and writes a fv-14 file its own reader rejects (schema). Tracked separately.
- `derive-password` argon2 member names (gitlab#308).
- `_kdf_stage_failure` drops a stage on any ValueError/TypeError; narrow to an explicit per-stage allowlist and exclude the project's own DoS caps (hardening issue filed in this pass).
- The 1.4.x writer accepts `format_version 9` with `aes-siv` + scrypt/Balloon and emits an AES-128-SIV file (issue filed in this pass).
