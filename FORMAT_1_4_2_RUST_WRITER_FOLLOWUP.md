# FORMAT_1_4_2_RUST_WRITER_FOLLOWUP.md — FORMAT.md 1.4.1 → 1.4.2 after the independent Rust writer clean-room run

Maintainer record of the specification clarifications justified by the
independent Rust writer clean-room run against FORMAT.md 1.4.1. The Rust
artifacts (`FINAL_REPORT.md`, `SOURCE_ISOLATION.md`, `AMBIGUITIES_WRITER.md`,
`PRE_KAT_FREEZE.md`, `SHA256SUMS.pre_kat`, `WRITER_KAT_RESULTS.md`,
`POST_KAT_STATE.md`, `WRITER_INTEROP_RESULTS.md`, `COVERAGE_WRITER.md`, raw KAT
results, frozen source) were produced in that clean-room environment and are
immutable evidence; they are not part of this repository checkout and were not
modified. Tracking: gitlab#312 / github#190.

| Item | Result |
|---|---|
| Rust clean-room deterministic writer KATs | 25 / 25 byte-exact on the frozen pre-exposure implementation |
| Blocking ambiguities | 0 |
| Spec contradictions | 0 |
| Rules missing | 0 |
| Recipient signature dependency issue | implementation bug (a generic crate's `dilithium3` module produced the 3309-byte FIPS 204 form); the spec already selected CRYSTALS-Dilithium round 3; fixed by a dependency version pin, no Rust source file changed after exposure |
| Dilithium3 public key size | 1952 bytes (§9.2, §14.11; equals `sender_sig_public.bin` of §13.45 and of the §14.17 recipient vectors) |
| Dilithium3 signature size | 3293 bytes (§9.2, §14.11; equals `signature.value` of §13.45, wk25, wk31) |
| FIPS 204 ML-DSA-65 substitute | prohibited / not wire-compatible (3309-byte signature; excluded by name, generation and size) |
| Shamir `created_at` | informational, non-canonical ISO 8601 text; `+00:00` (fixtures) and `Z` are both conforming; readers treat it as an opaque string (§8.2, §14.9) |
| Deterministic writer vectors | 24 canonical-profile (wk01–wk20, wk26–wk29) + wk30 compatibility = 25; wk21–wk25 / wk31 are frozen ciphertexts (§14.17) |
| Python rehearsal count | kept historically correct: 24 canonical vectors evaluated, 23 / 24 before the 1.4.1 wk10 correction |
| Existing fixtures changed | no (no ciphertext, writer KAT, PQC, recipient or Shamir share fixture regenerated) |
| Production behaviour changed | no |
| on-disk `format_version` | 14 |
| Spec version | 1.4.1 → 1.4.2 (2026-09-19) |
| Tests | `test_format_md_integrity.py` (phrases for the sizes, the FIPS 204 exclusion, `created_at`, the 25 / 24 + wk30 count), `test_format_writer_kats.py` (recipient vectors' signature 3293 bytes and public key 1952 bytes), `test_format_spec_vectors.py`; run on both lines |
| Fresh-reader interoperability of the Rust writer | not part of this record (no production reader was available in the clean-room environment); remains a later step |
