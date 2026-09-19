# FORMAT_1_4_WRITER_FOLLOWUP.md — FORMAT.md 1.4 → 1.4.1 after the source-blind Python writer rehearsal

Maintainer record of the corrections exposed by the independent Python
writer implemented from FORMAT.md 1.4 alone (`_independent_python_writer/`,
frozen before exposure to the §14.17 corpus; its own records —
`AMBIGUITIES_WRITER.md`, `PRE_KAT_FREEZE.md`, `WRITER_KAT_RESULTS.md`,
`POST_KAT_STATE.md`, `WRITER_INTEROP_RESULTS.md`, `COVERAGE_WRITER.md` — are
kept unchanged as evidence). Tracking: gitlab#312 / github#190.

| Item | Result |
|---|---|
| Python writer rehearsal | 23 / 24 computable deterministic writer KATs byte-exact on the frozen first attempt; 32 / 32 fresh symmetric / PQC paths, 5 / 5 slot unlocks and 2 / 2 recipient files accepted by the production readers (black boxes) |
| Implementation bugs | 0 |
| §14.6 alias `layer_info` issue | corrected — `cipher_chain[i]` and the §7.2 HKDF `info` carry the literal string, primitive selection resolves aliases per §11, `layer_info[i].cipher` carries the canonical registry name; `layer_info` stays informational; the §7.2 derivation is unchanged (the only byte-level miss of the rehearsal, vector wk10) |
| §14.4 envelope KEK wording | corrected — the envelope KEK is the §5.5-finalised `key` of the bulk algorithm (as §8.1 already said and §13.42 / §13.43 pin); raw `K` keys only a cascade master; `wrap_key = HKDF-SHA256(KEK, none, "openssl_encrypt.envelope.dek-wrap.v1", 32)` unchanged |
| §14.17 scrypt rounds metadata | clarified — the default deterministic-vector derivation is stated as the exact `derivation_config` content: `sha256 × 2`, `scrypt {enabled: true, n: 64, r: 1, p: 1, rounds: 10}`; `rounds` is metadata-visible, ignored by the derivation, and does not change the §14.2 canonical policy |
| Shamir JSON whitespace | **non-normative** (option A) — §8.2 states that member names, values and types are normative, whitespace / indentation / member order / terminal newline are not; a writer MAY emit compact or pretty-printed JSON; the pretty-printed §14.17 share companions are fixture-specific; the independent writer's compact form is conforming (1.5.x reconstructed the secret from such files in the rehearsal) |
| Recipient fingerprint | remains out of scope — §9.2 / §14.11 restate that `key_id` values are received from the identity layer; no fingerprint algorithm is specified |
| Production behaviour changed | no |
| Existing fixtures changed | no (no production ciphertext, no writer KAT ciphertext, no share companion regenerated) |
| Independent writer changed | no |
| on-disk `format_version` | 14 |
| Spec version | 1.4 → 1.4.1 (patch bump, as 1.3 → 1.3.1 → 1.3.2 were) |
| Tests | `test_format_md_integrity.py` (required phrases for the corrections added; forbidden phrase for the withdrawn 1.4 wording), `test_format_writer_kats.py`, `test_format_spec_vectors.py` — run on both lines, see the commit message |
