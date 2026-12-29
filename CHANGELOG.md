# Changelog

All notable changes to the openssl_encrypt project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.11] - TBD

### Changed

- **Development dependencies: safety removed, filelock 4.7.0.** `safety`
  is no longer part of `requirements-dev.in`: nothing in the repository
  ran it (the dependency scans use pip-audit), and it kept filelock below
  4. With it 27 packages leave `requirements-dev.txt`, among them anyio,
  authlib and nltk, which closes their Dependabot alerts (CVE-2026-63374,
  CVE-2026-96760, CVE-2026-79657, CVE-2026-79675 and the further authlib
  and nltk advisories). filelock moves to the 4 line for CVE-2026-112909,
  CVE-2026-112910, CVE-2026-144334, CVE-2026-144335, CVE-2026-144340 and
  CVE-2026-144395. Developer and CI tooling only: the released package
  and the Flatpak do not install these packages.

- **Development dependencies: black 26.10.1, virtualenv 21.19.0.** The
  black pin moves in `requirements-dev.in` and `.pre-commit-config.yaml`
  together (CVE-2026-114134); it formats the tree exactly as 26.3.1 did.
  virtualenv moves to the 21 line for ten Dependabot alerts about
  activation scripts and seed-wheel integrity (CVE-2026-102925 to
  CVE-2026-113776) and brings distlib 0.4.5, filelock 3.32.7, packaging
  26.4 and python-discovery 1.9.16 with it. Developer and CI tooling only.

- **Development dependencies: pytest 9.2.0, pylint 4.2.1.** The caps in
  `requirements-dev.in` move to `pytest>=9.0.3,<10` (CVE-2025-71176) and
  `pylint>=4.0.9,<5` (CVE-2026-114608, with astroid 4.4.2); the CI jobs
  already ran on pytest 9 and pylint 4. Developer and CI tooling only.

## [1.4.10] - 2026-12-29

### Removed

- **The legacy tkinter GUI and two unreachable modules are removed**
  (gitlab#338). `crypt_gui.py` with its settings module
  `modules/crypt_settings.py` was the old tkinter interface; it had open
  defects and is replaced by the separate `openssl_encrypt_gui`
  application, which `--gui` starts. `--gui-legacy` now reports the
  removal and exits with status 2. `modules/hsm_cli.py` and
  `modules/pqc_keystore.py` were never reachable from the program (the
  live HSM commands and the keystore are in `crypt_cli.py` and
  `keystore_cli.py`) and go together with the tests that covered only
  them. The integrity manifest needs a new signature for this change.

- **`keyserver import --no-trust-prompt` is removed** (gitlab#403). The
  option only worked while the test variable `OPENSSL_ENCRYPT_TESTING=1`
  was set; for everyone else it made the import fail with an internal
  message. A key fetched from a keyserver is now always confirmed by the
  user, and the command line offers no way to skip that step.

- **The in-tree desktop GUI (`desktop_gui/`) is removed from this repository**
  (gitlab#265, `docs/gui-split-unified-plan.md` P14): the Flutter desktop GUI is
  now maintained and released as its own project, `openssl_encrypt_gui`. The
  Flatpak manifest's GUI copy step, the two CLI-repo GUI-vs-parser lint tests
  (their cross-repo role is replaced by the GUI repo's contract tests), the
  `--build-flutter` build-script path, and the CI Flatpak build/publish jobs are
  removed with it; the combined GUI + CLI Flatpak is built from the GUI repo.
  This repository now builds the CLI only. Docs point at the GUI project for
  building and installing the GUI, and `--gui` resolves an installed GUI (see the
  launcher change below).

### Changed

- **Flatpak: freedesktop 26.08 runtime and Python 3.14.** The Flatpak app
  is built on `org.freedesktop.Platform` / `org.freedesktop.Sdk` 26.08 (was
  24.08) and runs on Python 3.14 (was 3.12). Both Flatpak lockfiles are
  resolved for Python 3.14, the cmake and ninja build modules are removed
  from the manifest, and PyYAML moves from 6.0.2 to 6.0.3 in
  `requirements-prod.txt` and the Flatpak lockfile.

- **Dependencies: blake3 1.0.8.** `requirements-prod.txt` pins blake3
  1.0.8 (was 1.0.5), and `flatpak/requirements-flatpak.txt` is regenerated
  with the documented `uv pip compile` command so that the Flatpak installs
  the same version. No other pin changes.

- **CI: temporary audit override for Pillow CVE-2026-137940** (gitlab#429).
  The informational `flatpak-dependency-audit` job ignores this one
  finding while the Flatpak lockfile pins Pillow 13.0.0 and until
  2027-03-31: no fixed Pillow release exists, and the defect is in
  `PIL.ImageMath`, which this project does not use. Every other finding
  still fails the job.

- **Flatpak build** (gitlab#388). `build-flatpak.sh` adds the flathub
  remote and installs the runtime and SDK per user, the cmake and ninja
  build modules are no longer shipped in the image, and an informational
  CI job audits the Flatpak lockfile with a hash-locked pip-audit.

- **CI: the full unit-test suite runs on `ci/*` scratch branches and exports
  junit results; `scripts/ci_test_run.py` pushes, polls and compares**
  (gitlab#345, github#200). The GitLab host (runner tag `high-cpu`) already
  carries the exact hash-pinned test environment, so it now serves as the
  remote executor for the TDD baseline/after comparison: the `test` job
  writes `junit.xml` (exported as a junit report, kept on failure), runs
  automatically and blocking on `ci/*` branches, while `test-fallback` stays
  off them and `source-integrity-verify` is advisory there (the manifest is
  stale on every candidate until the maintainer re-signs; development and
  release branches keep it blocking). The helper pushes a candidate revision
  to `ci/<name>`, creates the pipeline, downloads the junit artifact, diffs it
  by test id against the last successful `test` job of the target branch (or
  a given pipeline / file), reports regressions and exits non-zero on them;
  `--compare` works offline. No untested commit ever lands on a development
  branch. Feature branches keep their manual, non-blocking `test` job.
  A test pins the CI contract.

- **`python_requires` gains an upper bound: `>=3.11,<3.15`** (gitlab#344,
  github#199). The pinned production wheels have no Python 3.15 builds
  (`blake3` 1.0.5 up to cp313, `rpds-py` 0.30.0 up to cp314,
  `openssl-encrypt-randomx` 1.0.0 cp313) and their sdist build backends do
  not support 3.15 yet, so an install on 3.15 aborted part-way through the
  hash-pinned requirements. pip now refuses up front with a clear message;
  3.14 stays supported (it builds blake3 and the RandomX binding from source).
  A test pins the bound to the newest Python classifier and to the README
  requirements line so the three cannot drift apart.

- **FORMAT.md 1.4.3 evidence note (spec version unchanged; no normative
  change)** (gitlab#312, github#190). §14.11 carries an informative note
  that the independent Rust writer, regenerated under the 1.4.3 `key_id`
  rule, was reported from the clean-room environment as accepted unmodified
  by both production readers with full Dilithium3 signature verification;
  the placeholder-id history is preserved. That report's evidence (artifact
  hash and size, command log, reader commits) is held outside this
  repository and is not re-verifiable here, so the §14.18 recipient-mode
  "independent writer exercised" / "production reader accepted" cells stay
  "no" with a pointer to the note (an earlier edit had marked them "yes";
  reverted 2026-12-13 — a run without committed evidence does not count).
  The "independent writer exercised" column is defined as an implementation
  written from the specification with §14 as the writer contract.
  `FORMAT_1_4_3_RECIPIENT_KEY_ID.md` records the same in an addendum. No
  fingerprint rule, wire format, cryptography, fixture, vector or source
  changed; on-disk `format_version` remains 14.

- **FORMAT.md integrity lint pins the 1.4.3 evidence update** (gitlab#312,
  github#190). `test_format_md_integrity.py` now requires the §14.11
  interoperability-report block, the §14.18 recipient-mode row with its
  "no" cells and the "a row is marked no until such a run has exercised it"
  / "neither does a run whose evidence is not committed" column rule,
  forbids the withdrawn §14.18 wording (both the pre-evidence sentence and
  the reverted "yes" cells), and raises the line-count floor to 6650 — a
  scripted edit that regenerates §14.18 from an older template no longer
  passes silently.

- **The RandomX binding source moved to its own repository**
  (`world/openssl_encrypt_randomx`, history preserved via subtree split): the
  in-tree `randomx_native/` directory is gone and CI no longer builds it. The
  test jobs run against the published `openssl-encrypt-randomx` wheel that
  the hash-pinned requirements already install; the `randomx-wheel` and
  manual `publish-randomx-pypi` jobs now live in the binding's repository.
  The in-tree vendored-source integrity test skips (it already required a
  source checkout); the binding's API/vector tests still run.

- **RandomX installs as the published `openssl-encrypt-randomx` 1.0.0 on
  every architecture** (gitlab#293, github#172; gitlab#285 follow-up, review
  F3): all install surfaces — `requirements.txt`, `requirements-prod.in`,
  `requirements-prod.txt`, `requirements-dev.txt`, `setup.py`
  `install_requires`, and the flatpak manifest (the two arch-split modules
  collapsed into one) — now pin the project-owned binding, replacing the
  abandoned PyPI `RandomX` package and retiring the commit-pinned aarch64
  fork workaround (gitlab#282/#284). ARM64 installs get the RandomX KDF out
  of the box. The pin-consistency tests
  (`test_flatpak_pin_consistency.py`, `test_install_requires_metadata.py`)
  now enforce that neither legacy source reappears and that every surface
  pins the same version. Recorded 1.0.0 artifact hashes in
  `requirements.txt`; full `--require-hashes` mode remains a separate
  all-dependencies step. The Windows helper
  `scripts/build_local_deps.ps1` still builds the legacy upstream binding
  locally (the runtime binding preference accepts it as fallback).

- **The RandomX KDF now prefers the project-owned `randomx_native`
  bindings** (gitlab#285, github#163): binding selection in
  `modules/randomx.py` is `randomx_native` → PyPI `randomx` → `pyrx`, each
  candidate probed in its own subprocess first (a broken extension dying
  with SIGILL must not take the process down, and a crashing preferred
  binding must not mask a working fallback); the registry KDF selects
  `randomx_native` → `randomx` per call, with per-candidate subprocess
  availability probes. The
  availability probe accepts either VM binding, so a host with only
  `randomx_native` installed is fully RandomX-capable, and
  `check-deps`/`version` report which binding serves. KDF output is
  byte-identical across bindings — pinned by the new
  `test_randomx_binding_preference.py` (fresh-subprocess selection tests,
  per-call fallback in the registry KDF, output equality for both the
  registry KDF and the legacy `randomx_kdf` chain) and verified end-to-end
  by cross-binding encrypt/decrypt of real files in both directions.

- **The Flatpak under `com.opensslencrypt.OpenSSLEncrypt` is now the CLI-only
  app** (gitlab#267, github#142, `docs/flatpak-two-app-split.md` P1–P3): with
  the two-app Flatpak split, the desktop GUI is its own Flatpak app
  (`com.opensslencrypt.OpenSSLEncryptGui`, built from `openssl_encrypt_gui`),
  and this repository's Flatpak ships the command-line tool with all
  dependencies prebuilt (liboqs, pcsc-lite, the Python stack, Threefish).
  Existing installs of the old id upgrade in place to the CLI-only app; former
  combined-package users install the GUI app once under its new id. The
  manifest drops the GUI-only sandbox permissions (X11/Wayland, dri, a11y,
  ipc, GDK backend) and the leftover `x11-tools` module; the in-Flatpak `--gui`
  flag now prints where to get the GUI app instead of failing on a missing
  bundle; the desktop entry opens the CLI in a terminal; the CI
  `flatpak-build[:clean]`/`flatpak-publish[:clean]` jobs are revived CLI-only
  (no Flutter step); and the repository web pages list both apps (the landing
  page and shared assets are kept byte-identical with the GUI repo, which
  deploys to the same server directory). The metainfo feature list no longer
  claims a GUI interface.

- **`--gui` now resolves an *installed* desktop GUI, not a build in this tree**
  (gitlab#265, `docs/gui-split-unified-plan.md` P12): the desktop GUI is becoming
  a separate application (its own project, `openssl_encrypt_gui`), so the
  launcher no longer looks for a Flutter bundle under `desktop_gui/build`. It
  resolves, in order: `OPENSSL_ENCRYPT_GUI`, a known fixed install location
  (including the in-Flatpak bundle), the installed Flatpak app, then an
  `openssl-encrypt-gui` launcher on `PATH`. When none is found it now tells the
  user to install the separate GUI / Flatpak instead of pointing at
  `flutter build`. The override, no-shell, and refuse-rather-than-fall-back
  invariants are unchanged.

### Added

- **`list-algorithms` names the missing dependency, probes libraries and HSM
  backends, and gains `--check`** (gitlab#341, github#196). Every unavailable
  algorithm now shows the install step and package (e.g. `pip install
  ./threefish_native -- package openssl-encrypt-threefish`) instead of
  "requires additional package"; new Libraries and HSM backends sections list
  `openssl-encrypt-threefish`, `argon2-cffi`, `blake3`, `openssl-encrypt-randomx`,
  `liboqs-python`, `yubikey-manager`, `fido2` and `python-pkcs11` with their
  versions; a closing "N of M supported algorithms available" summary lists
  the fix for each missing one; `--check` exits 1 when anything supported is
  unavailable so a fresh venv can be validated in one command. `--json` keeps
  its five name lists and adds `algorithms` (per-algorithm `available` +
  `missing_dependency`), `libraries`, `hsm_backends` and `summary`;
  `list-available-algorithms` reads from the same table (adds `package` and
  `install` per library, and resolves each algorithm's `required_library`
  from it -- the hand-written mapping had left `whirlpool` at `null` on
  1.4.x while listing the library); `check-pqc`'s install hint comes from
  the table as well instead of a hard-coded `pip install liboqs-python`.
  One table in `registry/dependencies.py` feeds all of them.
  File-independent by design: nothing here runs on the encrypt or decrypt
  path, which keeps its full-chain, generic-error behaviour.

- **FORMAT.md 1.4.3: asymmetric `key_id` is the identity fingerprint**
  (gitlab#312, github#190; `FORMAT_1_4_3_RECIPIENT_KEY_ID.md`). The Rust
  writer interoperability run showed that the spec's description of
  `asymmetric.recipients[].key_id` / `sender.key_id` as opaque identity-layer
  identifiers let a clean-room writer emit placeholders that no production
  reader can open (recipient lookup fails before decapsulation although the
  ML-KEM / wrap-v3 / payload construction is correct). §9.2 now states the
  normative rule — `key_id` MUST equal the identity fingerprint, matched by
  exact string comparison, the sender resolved by the same string — and
  defines the v2 fingerprint completely (domain tag
  `openssl_encrypt-identity-fingerprint-v2`, length-prefixed algorithm names
  and raw public keys, SHA-256, colon-separated lowercase hex); §14.11 is
  aligned and placeholders are declared non-conforming. Verified against both
  lines' writer, reader and identity store; an independent file carrying the
  spec-computed fingerprints decrypts on 1.4.x and 1.5.x with full Dilithium3
  signature verification. New `test_format_recipient_key_id.py`; integrity
  lint pins the wording. No production behaviour, fixture or writer KAT
  changed; on-disk `format_version` stays 14. Documentation and tests only.

- **FORMAT.md 1.4.2: clarifications from the independent Rust writer
  clean-room run** (gitlab#312, github#190;
  `FORMAT_1_4_2_RUST_WRITER_FOLLOWUP.md`). The Rust writer reproduced 25 of 25
  deterministic §14.17 vectors byte for byte on its frozen pre-exposure
  implementation with 0 blocking ambiguities, 0 contradictions and 0 missing
  rules; its one implementation bug (a generic crate whose `dilithium3`
  module produced the FIPS 204 form) motivates §9.2 / §14.11 now pinning the
  recipient signature primitive by wire sizes as well as by name and
  generation: CRYSTALS-Dilithium round 3 `Dilithium3` under `ML-DSA-65`,
  public key 1952 bytes, signature 3293 bytes; the 3309-byte FIPS 204 ML-DSA-65
  signature MUST NOT be substituted. §8.2 / §14.9 declare the Shamir share
  `created_at` text informational and non-canonical (`+00:00` and `Z` both
  conforming); §14.17 states the deterministic vector count as 24 canonical +
  wk30 compatibility = 25 and keeps the Python rehearsal's 23 / 24 historically
  correct. Integrity lint and writer-KAT tests pin the sizes and wording. No
  production behaviour, fixture or writer KAT changed; on-disk `format_version`
  stays 14. Documentation and tests only.

- **FORMAT.md 1.4.1: corrections from the source-blind Python writer
  rehearsal** (gitlab#312, github#190; `FORMAT_1_4_WRITER_FOLLOWUP.md`). An
  independent writer implemented from FORMAT.md 1.4 alone and frozen before
  seeing the writer KATs reproduced 23 of 24 computable vectors byte for byte
  with zero implementation bugs; its records are kept unchanged under
  `_independent_python_writer/`. The single miss and the wording it exposed
  are corrected: §14.6 `layer_info[].cipher` carries the canonical registry
  name while `cipher_chain` and the HKDF info keep the literal alias; §14.4
  states that the envelope KEK is the §5.5-finalised key (raw `K` keys only a
  cascade master); §14.17 spells out the deterministic-vector scrypt entry
  (`rounds: 10` is metadata-visible); §8.2 / §14.9 declare Shamir share-file
  JSON whitespace non-normative; §9.2 / §14.11 restate that `key_id` values
  come from the identity layer. Integrity lint and writer-KAT tests pin the
  corrected rules. No production behaviour, fixture or writer KAT changed;
  on-disk `format_version` stays 14. Documentation and tests only.

- **FORMAT.md 1.4: the normative encryption / writer contract**
  (gitlab#312, github#190; `WRITER_SPEC_RESOLUTION.md`). The on-disk
  specification described only the decryptor; a new §14 specifies what a
  conforming *writer* chooses, emits, refuses, serialises and randomises —
  writer profiles and version selection, the exact metadata serialisation
  (Python-default separators, insertion order per path, the canonical sparse
  `hash_config` / `kdf_config` shape), every random value with its length,
  the key-derivation input policy, the forward operations of single-cipher,
  cascade, streaming, envelope, recovery-slot, PQC-hybrid, recipient-mode,
  hidden-container and armor writing, the hash-field rules, an allowed /
  prohibited combination matrix, the refusal list and a writer coverage
  matrix. Every rule was verified against the production writers of both
  lines (33 findings W-1 … W-33) or labelled as a canonical choice. Four
  reader statements proven wrong on the way were corrected (§5.1 zero-round
  scrypt/Balloon entries are accepted; §9.1 PQC `aes-siv` S2V components,
  `xchacha20-poly1305` 12-byte construction, the 1.5.x Threefish data cipher
  and the HQC status; §11 `hkdf_hash` reader set of five). New deterministic
  writer KATs (`scripts/format_spec_writer_kat.py`, 31 vectors under
  `testfiles/format_spec/writer_kat/` generated by the production writer with
  injected random values and a frozen clock — 22 byte-identical on both
  lines, PQC / recipient vectors frozen) and `test_format_writer_kats.py`
  (byte-exact regeneration, reference and clean-room decryption, the refusal
  matrix, known writer defects pinned as expected failures). The clean-room
  decryptor gained the PQC `aes-siv` / `xchacha20-poly1305` / 1.5.x Threefish
  data ciphers. On-disk `format_version` stays 14; no existing fixture
  changed. Writer defects found: gitlab#313 (HQC hybrids unreadable),
  gitlab#314 (fv-12 non-streaming, cascade `hkdf_hash` names, cascade flag
  with a single-cipher algorithm, streaming `chunk_size` bounds), gitlab#315
  (1.4.x PQC data-cipher mislabelling). Documentation and tests only.

- **FORMAT.md 1.3.2: RF-1, the standard-container payload decoder**
  (gitlab#306; `FORMAT_1_3_2_RF1.md`). The Rust external-conformance run
  rejected 15 of 63 production files because each ends with a `0x0A` after
  the Base64 payload, which the specification never allowed. §3.3 now states
  the reference rule (non-validating decode: non-alphabet bytes discarded
  anywhere, bytes after the padded final quantum ignored, missing pad
  rejected; readers MUST accept one trailing LF, which every file of the
  older fixture corpora carries), §3.2 that the metadata region stays strict, and §10 that the
  reference verifies `encrypted_hash` over the decoded blob (earlier text said
  it does not). `test_format_rf1_payload_decoding.py` pins the contract on
  temporary copies of committed fixtures. Documentation and tests only.

- **FORMAT.md 1.3.1: three targeted corrections from the Rust clean-room
  review** (gitlab#306; `FORMAT_1_3_FOLLOWUP.md`). Appendix A.3 now states
  that below v7 every keyed-stage round, `shake256` included, derives its
  per-round value from `SHA256(salt ‖ ascii(i))` (the `buf[0:32]` rule begins
  at v7); §13.39 labels its cascade-layer values by chunk index (the 1.3
  values were chunk 2 of three) and adds chunks 0 and 1; §4/§5.2/§5.3/§5.4
  agree that `argon2.hash_len` is ignored while `randomx.hash_len` is consumed
  (default `key_length`, output at most 32 bytes). Two RandomX-free v5 corpus
  files pin the A.3 rule; regression and lint tests added. Documentation
  only — no format change.

- **FORMAT.md 1.3: maintainer resolution of the Go conformance runs against
  the current and the 1,028-file historical corpus** (gitlab#306, github#188;
  `SPEC_REVIEW_RESOLUTION.md` is the maintainer-side record, the review
  artifacts `CONFORMANCE_*.md` / `HISTORICAL_CONFORMANCE_*.md` are kept
  unchanged). Verified against the writer, the reader and frozen fixtures and
  corrected in the specification: the **Threefish CTR counter placement**
  (§7.1.3: `counter = nonce[16:] ‖ uint64_le(i) ‖ zeros`, i.e. immediately
  after the nonce tail — spec 1.1/1.2 put it at `block-16`, which only every
  one-block vector could not expose; affects every multi-block Threefish file
  of every version), the sequential key-length rule when scrypt or Balloon
  yield 32 bytes for AES-SIV / Threefish on v ≤ 9 (§5.4/§5.5: AES-SIV takes
  the 32-byte K as-is, Threefish always HKDF-expands), the pre-v7 PBKDF2
  round salt (A.3: full 32-byte `SHA256(salt ‖ ascii(i))` for every round),
  the v3 PBKDF2 count (A.1: the count nested in the flat `hash_config`; the
  top-level `pbkdf2_iterations` is unused), the dropped-stage rule (§5.3: a
  stage whose recorded parameters fail deterministically, e.g. scrypt `n = 0`,
  was never run), the AES-SIV cascade layer layout (§7.2: `SIV ‖ ct`, no
  stored nonce), the three named XChaCha nonce-format-1 constructions with
  their context rule (§7.1.1: 1-S first 12 stored bytes, 1-C HKDF funnel,
  1-T derived nonce), the historical signature-key hybrids `mayo-*` /
  `cross-*` (A.9: AES-256-GCM under HKDF of the private key; fv 5–6 only) and
  the simulation PQC payloads (`TESTDATA`, intentionally unsupported). Review
  claims disproved by production: the `test1_<cipher>` credential is `1234`
  (the Go failures were the A.1/A.3 defects), and the v5 Kyber "layout
  difference" is the simulation marker. Seventeen more vectors (§13.49–13.65:
  multi-block Threefish-512/-1024 with key, nonce, ciphertext, tag, counter
  and keystream blocks; NFD password; fv-9 AES-SIV/Threefish with scrypt and
  Balloon; short keyed-stage buffer; RandomX-free XChaCha 1-S and 1-C corpus
  files; MAYO/CROSS, v3 flat, v5 pre-v7, v7 dropped-stage and AES-OCB3 corpus
  files snapshotted under `format_spec/corpus/`), a five-level coverage matrix
  (specified / production / clean-room / production ciphertext / end-to-end),
  `unittests/test_format_spec_13_regressions.py` (each test fails under the
  1.2 wording), the clean-room decryptor extended accordingly, and
  `unittests/testfiles/CORPUS_MANIFEST.json` recording credential, on-disk
  version and reference decryption status of every historical fixture.

- **FORMAT.md 1.2: the Go clean-room review resolved with verified normative
  rules and fixtures** (gitlab#306, github#188; follow-up of gitlab#305). An
  independent Go decryptor written from spec 1.1 alone (`SPEC_REVIEW_HANDOFF.md`,
  kept unchanged at the repository root as the review record) found nine
  BLOCKING ambiguities and two evidence gaps. Each was verified against the
  reference implementation and the fixture corpus before the rule was written:
  §5.3 sequential hash buffer (fixed length, truncating copy, unchanged tail —
  A-1); §5.5 no-KDF finalisation (the 44-byte standard-Base64 text is the key
  for fernet / Threefish / cascade / PQC hybrids; xchacha, aes-gcm-siv and
  aes-ocb3 are unreachable on that branch and MUST be rejected — A-2); §7.3
  streaming AES-SIV discards the derived chunk nonce (A-3); §7.2 cascade HKDF
  info carries the literal `cipher_chain` string, aliases included (A-4);
  §2 canonical JSON is integers-only and readers MUST reject floats (A-5);
  §8.1 `dek_slot_count` 0 carries no slot MAC (A-6); §3.1 armor header-line
  rule (A-7); §2 passwords are UTF-8 with no normalisation (A-8); §5.2 Balloon
  `rounds` ignored (A-9); B-29 / B-40 / B-54 / B-55 / B-56 / B-57. Two defects
  the review could not see were found during verification and corrected:
  §7.1.1 XChaCha nonce-format-1 one-shot files use the first 12 stored bytes
  directly (spec 1.1 described the HKDF funnel, which applies only to cascade
  layers), and §9.2 recipient-mode signatures are liboqs `Dilithium3` under
  the `ML-DSA-65` name. §8.2 now specifies the 1.5.x Shamir share file format
  and reconstruction. Evidence: 18 new 1.4.x-written fixtures (§13.28–13.45:
  sequential no-KDF variants, mixed hash stages, Whirlpool, alias cascade,
  streaming AES-SIV, three-chunk 1.4.x cascade streaming, STANDARD template
  without RandomX, UTF-8 password, envelope aes-siv / no-slots / PQC slot,
  recipient wrap_version 3), Shamir and XChaCha-format-1 sections from existing
  fixtures (§13.46, §13.47), a derivation-layer pepper KAT (§13.48,
  `pepper_kat.json`), Threefish block-cipher known answers (§7.1.3), the
  literal `metadata_b64` of every standard-container vector, and a rebuilt
  coverage matrix (§13.0). `docs/examples/cleanroom_decryptor.py` implements
  every new rule (Shamir and PQC slots, recipient mode, format-1 contexts,
  Threefish checkpoints); `unittests/test_format_md_integrity.py` is a
  structural lint that fails when headings, appendices, cited vectors or the
  line-count floor disappear; `scripts/format_spec_section.py` renders a §13
  section from a fixture. Test-only key files (`recipient_kem_private.bin`,
  `sender_sig_public.bin`) are exported from the pre-existing fixture
  identities.

- **FORMAT.md rewritten as a self-contained decryptor specification**
  (gitlab#305, github#187): `openssl_encrypt/docs/FORMAT.md` 1.0 lets a third
  party implement a decryptor without reading the source. format_version 14
  and 13 are specified completely (TLV seed, independent- and sequential-XOR
  derivation with every hash/KDF component byte-exact, per-cipher final key
  transform, the PBKDF2 `kdf_flag_variant` rule), v12 streaming, cascade,
  ASCII armor, the hidden container (keyed and keyless outer keys), envelope
  files with the password path and the four slot types, both PQC modes
  (including `wrap_version` 3 and the v14 KEM transcript binding), pepper
  mixing, the on-disk identifier registry, a version table with the 1.5.x
  read-side removals and the cascade-over-streaming line divergence, a legacy
  appendix for v3–v11, a full Balloon definition, and a maintainer code map
  instead of inline source citations. Stale claims corrected: `original_hash`
  is optional/advisory and no longer written, `encrypted_hash` is only
  presence-checked, only eight hash stages exist (six inert keys documented),
  the streaming nonce prefix is 16 bytes, the DEK wrap is AAD-bound to the slot
  count. §13 embeds 16 worked vectors with every intermediate value; the
  vector files live under `unittests/testfiles/format_spec/` (manifest +
  password) and `docs/examples/cleanroom_decryptor.py` is an implementation
  written from the document alone that decrypts all of them —
  `test_format_spec_vectors.py` pins both the reference tool and the
  clean-room decryptor against the vectors. `docs/metadata-formats.md` is
  reduced to a deprecation stub pointing at FORMAT.md.
  Follow-up (external review): the clean-room decryptor now also implements
  Threefish-512/1024 as a pure-Python block cipher, the PQC hybrid
  single-keypair path (v14 transcript binding, v13 HKDF key, v13 bare-SHA256
  retry), recovery-slot unlock for the passphrase and recovery-code types,
  and the 1.5.x cascade-over-streaming scheme 2; vectors 13.17–13.26 and a
  coverage matrix (§13.0) record exactly which specified paths are
  independently exercised and which are not (recipient mode, pqc/shamir
  slots, legacy ciphers, peppers). Fixed in the decryptor: the slot-count
  check now runs whenever `dek_slot_count` is present; assertions replaced by
  explicit checks; a "specification test tool only" banner added. Spec
  clarifications: slot wraps go through the same HKDF wrap-key step as the
  primary wrap; fingerprint construction is out of scope (callers supply
  their `key_id`). The coverage matrix distinguishes three evidence levels
  (normatively specified, clean-room tested, golden vector available).

- **Backward-compatibility test corpus committed on the 1.4.x line**: the
  `openssl_encrypt/unittests/testfiles/` vectors that so far existed in git
  only on the 1.5.x line (`v5/test1_fp1xx_*` Flatpak-era format vectors,
  `v7/`, `v12/`, `openpgp/`, `openpgp_pubkey/`) are now tracked here too,
  byte-identical to their 1.5.x versions. The 1.4.x suite already exercised
  the `v5/test1_fp1xx_*` files through `test_pqc.py`'s v5 discovery whenever
  they happened to be present in the working tree; tracking them makes that
  coverage deterministic instead of depending on untracked files surviving a
  branch switch. Eight of the Flatpak-era vectors do not decrypt on this line
  and are marked as expected failures with their root cause
  (`_XFAIL_FLATPAK_FILES_V5` in `test_pqc.py`): five blake3 vectors with
  `format_version <= 6` (the 1.4.x key stretching always uses the enlarged
  blake3 buffer, the originating releases used the exact-size buffer, so the
  derived key differs) and three `ml-kem-*-chacha20` vectors whose algorithm
  name is absent from the 1.4.x metadata schemas. Both causes are fixed on the
  1.5.x line (commit 808693b1) and not yet ported. No production code change.

- **`info` reports decryptability and 1.5.x upgrade readiness**
  (gitlab#298, github#177, 1.4.x port): a new Compatibility section (human
  view) and top-level `compatibility` key (`--json`, registered in the
  capabilities manifest `json_fields`). On this line every legacy component
  still decrypts, so blockers are only missing local dependencies
  (`whirlpool`, `threefish_native`, `liboqs-python`) — but files using
  components that v1.5.0 removed (sequential PBKDF2 chain, Whirlpool,
  Camellia, non-streaming AES-OCB3, aes-ocb3 PQC data cipher) are listed as
  `upgrade_blockers` with "rekey before upgrading" guidance. The assessment
  (`assess_decrypt_compatibility`) is computed exclusively from the public
  header metadata — no password ever influences it, so `info` cannot become
  a password oracle — and never aborts on a crafted header. Streaming
  AES-OCB3 files and legacy kyber-named hybrids decrypt on fixed 1.5.x and
  are reported as notes. Pinned by `test_info_compatibility_298.py`.

- **CI: manual `publish-randomx-pypi` job uploads the openssl-encrypt-randomx
  release artifacts to PyPI** (gitlab#285, github#163): play-button job in the
  publish stage that twine-uploads exactly the `randomx-wheel` job's
  integrity-gated, vector-smoked `randomx-dist/` artifact, replacing the
  local-upload release recipe (which remains documented as fallback). Reuses
  the account-scoped `PYPI_API_TOKEN_PROD` CI variable — the first upload
  creates the PyPI project and needs account scope (trusted publishing is
  unavailable on self-hosted GitLab).

- **Project-owned RandomX KDF bindings: `randomx_native` /
  `openssl-encrypt-randomx`** (gitlab#285, github#163): a new Rust/PyO3
  extension under `randomx_native/` wraps the official tevador/RandomX C
  library — vendored verbatim in-tree and pinned at v1.1.10
  (`f9ae3f235183`, the exact commit the abandoned PyPI binding vendors;
  provenance in `RANDOMX_PIN`, introspectable at runtime via
  `RANDOMX_UPSTREAM_COMMIT`) — following the `threefish_native` precedent.
  The public surface matches what the KDF uses (`RandomX(key, full_mem=…)`,
  `calculate_hash` → 32 bytes) and output is byte-identical, pinned three
  ways by `test_randomx_native_bindings.py`: the official RandomX v1.1.10
  test vectors, byte-equivalence against the reference binding (including
  the exact `kdf_registry` and `modules/randomx` chaining patterns), and
  fast-mode/light-mode agreement. Security posture (hardened further by
  the pre-push security review): W^X JIT pages (`secure=True`) by default
  with `jit`/`strict` controls and honest degradation reporting
  (`requested_flags`/`degraded`); a project-owned exception shim so
  page-protection or allocation failures inside the C library surface as
  Python exceptions instead of aborting the process; hardware-AES
  intrinsics compiled in but runtime-gated (no `-march=native`, portable
  wheels, no soft-AES cache-timing side channel on AES-capable CPUs);
  empty keys refused; validated dataset-init thread counts; key/message
  copies held in zeroizing buffers with `calculate_hash_into` for
  wipeable digests (the C library's own unwiped internal key copies are
  documented as residuals, and fast mode releases the cache — and its key
  copy — right after dataset init); no network at build time; a committed
  `Cargo.lock`; a sha256 manifest over the vendored tree recomputed by
  the test suite; and a build that rejects fast-math flags (they would
  change KDF output). The KDF prefers these bindings when they are
  installed — see the binding-preference entry under Changed.

- **`list-recovery` reports shamir K-of-N parameters** (gitlab#278,
  github#157, 1.5.x port): shamir slots cannot be created on this line
  (the secret-sharing module is 1.5.x-only) but 1.5.x-authored files are
  listable here; their shamir slot entries now carry `threshold` and
  `num_shares` in `--json` (and render as `type="shamir" (2 of 3)` in the
  human view), so a GUI can show "needs 2 of 3 shares" without parsing
  raw metadata. The values come from the untrusted plaintext header and
  are passed through only when both validate as ints with
  `2 <= K <= N <= 255` (the 1.5.x creation invariant) — malformed values
  are omitted, not echoed. Malformed-file parse errors on this path now
  surface as `ValidationError` (API callers catching `ValueError` should
  adjust). Hardened alongside (security-review follow-ups): malformed
  header container shapes now fail as `ValidationError` instead of
  leaking raw internal exceptions through the credential-free listing;
  human-view fields are quoted so a crafted slot id cannot forge the
  K-of-N suffix; and the human view states that listed metadata is
  unauthenticated until decrypt. Pinned by
  `test_list_recovery_shamir_278.py` (crafted-header omission,
  container-shape, and forgery cases).

- **Uniform JSON output — remaining review follow-ups** (gitlab#270,
  github#146): `decrypt --json` without a usable output path is refused
  *before* any password source is consumed, so a scripted caller keeps its
  `CRYPT_PASSWORD`/fd/keyring credential for the corrected retry; the
  fail-closed `--json` guard now keys on the curated JSON-endpoint set
  instead of parser routing (`crypt --json config-wizard` is refused, not
  silently ignored); JSON mode emits exactly one document even on failure
  paths (shred no-match, sign refusal, create-usb errors, missing FIDO2
  stack — which previously escaped as a raw NameError — and a generic
  fallback envelope on any failed exit); and a new test enforces that every
  endpoint's emitted keys stay within the capabilities manifest's curated
  `json_fields`, making the manifest the allowlist for JSON payloads.

- **Uniform JSON output — security-review fixes** (gitlab#268, review
  2026-08-13): JSON mode now refuses *stream* output targets (`-`,
  `/dev/stdout`) for `decrypt`, `encrypt` (including implicit stdout with
  stdin input) and `armor`/`dearmor`, not just a missing `-o` — the payload
  is attacker-influenceable content that could forge an envelope line on the
  shared stream. `derive-password --json`'s exit code no longer relies on a
  fail-open `locals()` lookup; `encrypt --json` reports the canonical
  algorithm name (`aes-gcm`, not the enum repr); the shared `--json` flag
  uses `default=SUPPRESS` like the hand-written declarations it generalizes.

- **Uniform JSON output, Phase 3 + docs** (gitlab#268, github#144): the
  grouped commands' reporting subcommands emit JSON — `keyserver status` /
  `keyserver cache-stats` (status fields only; `has_api_token` is a boolean,
  never the token), `hsm fido2-status` (public credential metadata only) and
  `identity show` (raw public metadata, display safety at the consumer per
  gitlab#183) join the pre-existing `keyserver search`/`show-pending`,
  `identity list/export` and `plugin pepper`/`integrity` JSON. The
  `keyserver`, `hsm` and `plugin` groups are registered in the capabilities
  manifest, and the user guide gains a "Machine-Readable Output (--json)"
  section documenting the envelope and conventions.

- **Uniform JSON output, Phase 2** (gitlab#268, github#144): the operations
  report their results as JSON. `encrypt`, `decrypt`, `rekey`, `sign`,
  `armor`, `dearmor`, `shred` and `create-usb` emit the status/data envelope
  on completion (progress stays on stderr; exit codes unchanged; failures
  arrive as JSON error documents in JSON mode). `decrypt --json` requires an
  output path — the report cannot share stdout with the plaintext.
  `derive-password --json` carries the derived key in the envelope
  (stdout-only, like generate-password; the raw byte format is refused in
  JSON mode), and `generate-password`'s pre-existing bare document is
  registered as-is.

- **Uniform JSON output, Phase 1c** (gitlab#268, github#144): the verifiers
  are JSON-capable and registered. `verify-integrity --json` and
  `verify-signature --json` (pre-existing bare documents) are frozen and
  listed in the capabilities manifest; `verify-usb --json` wraps its result
  in the status/data envelope, reports exceptions as a JSON error document
  in JSON mode, and keeps its exit-code semantics.

- **Uniform JSON output, Phase 1b** (gitlab#268, github#144): the file/config
  reporters are JSON-capable. `list-plugins`, `plugin-info` and
  `security-info` emit the status/data envelope (`plugin-info --json` also
  reports "not found" as a JSON error document); `analyze-config` and
  `template list` gain `--json` as an alias for their pre-existing
  `--output-format json` / `--format json` (frozen document shapes); `info
  --json` (pre-existing bare metadata document) is registered. The monolithic
  parser's global `--json` — previously silently ignored by every action
  except `info` — is now fail-closed: an action without a JSON emitter
  refuses it. All six endpoints registered in the capabilities manifest.

- **Uniform JSON output, Phase 1a** (gitlab#268, github#142/#144,
  `docs/total-json-output-plan.md`): `version`, `show-version-file`,
  `list-algorithms`, `check-argon2` and `check-pqc` gain `--json`, emitting
  exactly one `{"status": "ok", "data": …}` envelope document on stdout while
  the human reports stay on stderr; `list-available-algorithms`' existing bare
  JSON document is registered as-is (its GUI consumer predates the envelope).
  All six are now listed in the capabilities manifest's
  `json_endpoints`/`json_fields`, so the separately-shipped GUI can gate on
  the JSON surface per CLI version. `--json` on a not-yet-converted command
  stays refused (fail-closed) instead of being accepted and ignored.

- **`crypt capabilities` — machine-readable capability manifest** (gitlab#265,
  github#140): a new `capabilities` command prints a JSON manifest of what this
  CLI build supports — `schema_version`, `cli_version`, `line`, `commands`,
  `flags`, `features`, `command_flags`, `json_endpoints`, `json_fields` — so a
  single, separately-released desktop GUI can gate its screens and options on
  the CLI it is paired with, instead of a hardcoded version→feature matrix (see
  `docs/gui-split-unified-plan.md`, P1). `commands` come from the CLI's
  authoritative command list and `flags` are introspected from the live
  parser(s) (including the per-command subparser), so the manifest cannot drift
  from what the CLI actually accepts; `features` are computed from that
  introspected surface, so a feature reports `false` automatically when its
  command/flag is absent (e.g. steganography on a line that dropped it). The
  manifest contains only public names — never a secret value — and is
  independent of the process environment.

### Security

- **Recipient mode checks identity algorithms and key lengths before it uses a key (gitlab#427, ADVISORY 2026-69)** — `encrypt --for-identity` always used ML-KEM-768 for the recipients and ML-DSA-65 for the signature, whatever algorithm an identity had been created with. For an ML-KEM-512 recipient the command exited 0 and wrote a file that this recipient can never decrypt, after handing an 800-byte key to a routine that expects 1184 bytes; an ML-DSA-44 signer produced a file whose signature never verifies; larger keys failed with an unrelated error. A recipient that is not ML-KEM-768 or a signer that is not ML-DSA-65 is now refused, with the identity's name, before anything is read or written, and the key-encapsulation and signature wrappers compare key, ciphertext and signature lengths with the algorithm's before every call into the native library (also for detached signatures, key bundles and recovery slots). `identity create` prints a note for an identity that cannot be used for file encryption. A file written by 1.4.9 for mixed recipients still decrypts for its ML-KEM-768 recipients. Also fixed: `decrypt --with-key` of a recipient-mode file with a hidden header ended in an internal error (the default output of the 1.5 line; `--hidden-header` on the 1.4 line).
- **Follow-ups from the closing review of the combined fixes (gitlab#414, gitlab#415, gitlab#419, gitlab#421, gitlab#423, gitlab#424)** — `decrypt --overwrite` leaves the plaintext with the owner bits of the ciphertext's mode only (a 0644 ciphertext used to become a 0644 plaintext); recipient-mode `decrypt --overwrite` of an armored file stages the plaintext beside the file and renames it instead of truncating the only ciphertext in place; a rekey never deletes the pepper of a file it has already installed, and a header-only rekey keeps the recovery slots of a file whose derivation carries an inert PBKDF2 record next to real stretching; `shred -r link/.` and similar spellings no longer reach the tree behind a link, and a hard-linked file is refused on the 1.5 line and wiped with a warning on the 1.4 line; a streamed decryption into a pipe or device writes into it instead of replacing it with a file; the steganography output refuses a link (1.4 line); every password prompt of the package answers an undecodable byte with the fixed message; per-run state is cleared when a run begins, so a program that calls the command line twice in one process no longer acts on the first run's file; an identity save refuses instead of sweeping the backups of a failed rollback; only a literal `true` from the integrity server is a pass; directories for decrypted drive data are created owner-only, and `verify-usb` says "checked only in part" (`fully_covered` in `--json`) for files larger than a digest covers.
- **A signed recipient-mode file binds its content to the signature (gitlab#413, ADVISORY 2026-60)** — the sender's ML-DSA signature covers the metadata, which holds a SHA-256 digest of the encrypted content, but decryption never compared the content with that digest. A co-recipient of a file written by 1.4.9 (who can derive the content key) could keep the signed metadata byte for byte, replace the content, and the other recipients saw "Signature verified" on the forged content; files written by 1.4.0 to 1.4.8 carry a second signed digest of the plaintext that was checked. Decryption now compares the content with the signed digest in constant time, before any key is unwrapped or derived, and refuses a mismatch (also with `--no-verify`). A signed file without a usable digest is refused on the 1.5 line and decrypts with a warning on the 1.4 line (no release wrote such a file). The signature algorithm named by the file has to be the sender identity's; "Signature verified" is printed only after the digest check and shows the sender's local identity name next to the fingerprint. `docs/FORMAT.md` (1.5.1) makes the comparison a MUST, and the clean-room decryptor does it.
- **`rekey` does not drop a file's hardware token or remote pepper without being told to (gitlab#414, ADVISORY 2026-61)** — rekeying a file that was bound to a hardware token (`--hsm`) or a remote pepper without giving that option again decrypted it with the token or pepper and wrote the new file without it: afterwards the password alone opened the file, with exit status 0 and no message. `rekey` now refuses before the old password or the token is used unless the same kind of second factor is given again or the new option `--allow-drop-second-factor` is; the written header is checked for the factors before the file is installed. `rekey --pepper` seals a new pepper under the new password (the previous one stays on the server and a note names it; a pepper created by a failed run is removed again), a token of another kind than the file's is refused up front, a hidden header stays hidden, and a refusal is shown under `--quiet` and is the `--json` error document.
- **An in-place `rekey` or `decrypt --overwrite` of an ASCII-armored file changes that file (gitlab#415, ADVISORY 2026-62)** — armored input is de-armored into a temporary copy, and the in-place operations then worked on that copy: `rekey -i secret.asc` exited 0 and left the file under the old password (a password rotated after a leak stayed valid, and `--json` named the temporary path), and `decrypt -i secret.asc --overwrite` wrote the plaintext into the temporary directory and left the user's file encrypted. Both now act on the user's file: a rekeyed file is armored again and installed only if the file still holds the bytes that were read; the plaintext of `decrypt --overwrite` is written to an exclusively created owner-only file beside the target (symmetric and recipient mode) and never to the temporary directory. `decrypt -i /dev/stdin --overwrite`, which discarded the plaintext with exit status 0, is refused.
- **A PBKDF2 count is no longer recorded or counted where PBKDF2 does not run (gitlab#416, ADVISORY 2026-63)** — the independent-XOR key derivation (available since 1.4.0, the default since 1.4.8) never runs PBKDF2, but a PBKDF2 count from a template (`encrypt -t`), from `rekey --pbkdf2-iterations` or from the API's `hash_config` was written into the header and counted as key stretching by the check that refuses an unstretched configuration. A configuration of "HKDF plus one million PBKDF2 iterations" or "PBKDF2 only" therefore wrote a file whose key is not stretched at all, in a fraction of a second, under a header that claims the iterations. Now the command line refuses a template with a count and `rekey --pbkdf2-iterations` on that derivation; the API refuses a count when nothing else stretches the key and otherwise drops it with a warning that `--quiet` does not suppress; the count is never recorded there. Two API-only routes that produced the same result are closed: `encrypt_file_with_keystore` without a configuration now uses the standard default, and the fast rekey of an envelope file falls back to a full re-encryption when the source derivation stretches nothing. The 1.5 line, which has no PBKDF2 stage at all, applies the rule on every derivation. `info` marks a recorded count as "recorded, not applied". Decryption is unchanged; no shipped template carries a count.
- **`keystore export-qr` creates key images exclusively and owner-only; the private key is an explicit choice (gitlab#417, ADVISORY 2026-58)** — the image library opened the output path like any file: with the mode the umask leaves (world-readable as a rule), through a link at that name and over an existing file, while the image of a private export holds the decrypted private key. Every image is now created exclusively and without following a link, owner-only (0600) when it holds a private key and 0644 for a public-only export; an existing name is refused, and a failed or incomplete export removes the files it created. New option `--include-private`: the 1.5 line refuses an export that names neither `--public-only` nor `--include-private`; the 1.4 line keeps the 1.4.9 command line (private key by default) and warns, also under `--quiet`. Both options together are refused.
- **Portable drive: decrypted data is never written through a link (gitlab#418, ADVISORY 2026-59)** — `unlock` created `data/unlocked` with `mkdir(exist_ok=True)` and then resolved it, so a link planted under that name on the drive sent the vault's cleartext wherever it pointed, off the drive, while the tool reported "unlocked into data/unlocked"; the drive's own script did the same with `data/decrypted`. The destination (and `data/` itself) is now claimed as a real directory and opened without following a link, every member directory is created and opened relative to its parent, and files are written to an exclusive sibling and renamed into place; a link, junction or non-directory is refused with a message that says how to go on. `verify-usb` reports a link at `data/unlocked` or `data/decrypted` as an added entry. Also: the size of every listed file is recorded in the drive's integrity manifest and a changed size counts as tampering (manifests without sizes verify as before, and 1.4.9 ignores the new keys); files larger than the 1 GiB a digest covers are named as covered only in part (`partially_covered_files` in `--json`), and `create-usb` refuses such a file before anything is written.
- **A failed run exits with a failure status (gitlab#420, ADVISORY 2026-64)** — several failures inside the command dispatch ended with exit status 0 and, under `--quiet`, without a message: an unknown or unavailable cipher in a `--cascade` chain, a cascade that fails the diversity rule, an unknown cascade preset, a failed steganography step (1.4 line), and `verify-usb` / `create-usb` without their path. A script that checks the exit status took a file that was never written for encrypted. All of them now exit 1, print the reason also under `--quiet`, leave no empty output file behind and produce the `--json` error document; the entry points (`openssl-encrypt`, `python -m openssl_encrypt`, `crypt.py`) pass the returned status on.
- **`shred` of a directory needs `--recursive` (gitlab#421, ADVISORY 2026-65)** — `shred -i DIR` without `--recursive` asked one yes/no question and then destroyed the whole tree; a script that pipes "y" (or a habitual answer) lost everything below a directory it had named by mistake, and a link to a directory given with a trailing slash was followed. Without `--recursive` an empty directory is now removed and a populated one is refused with nothing touched; the question is gone. A link to a directory is refused with and without `--recursive`, also when written with a trailing slash.
- **`--keyring-store` stores the password that protects the file, and only after success (gitlab#422, ADVISORY 2026-66)** — `rekey --keyring-store LABEL` stored the old password under the label, so the keyring entry no longer opened the file and the password that had just been retired stayed in the keyring; `decrypt --keyring-store` with a wrong password stored the wrong password although the run failed. The store now happens after the operation succeeded: the new password for `rekey` (once the rewrite is committed), the generated one for `encrypt --random`, the one that opened the file for `decrypt`. After a failed run nothing is stored and a note says so.
- **Output files are created exclusively and never written through a planted link or pipe (gitlab#423, ADVISORY 2026-67)** — outputs other than the input file were written with a plain open: a link at the output name was followed (the derived name `<input>.encrypted` was not even reserved), so in a directory others can write to, the target of a planted link was overwritten and set to mode 0600, and a new output existed with the umask's mode until the mode was set. One writer now serves encryption, decryption, streamed encryption, the keystore key-id rewrite and detached signatures: a new file is created exclusively and owner-only; an existing file has to be the user's own, single-named and still the file that was reserved; a link to a regular file, a hard-linked file and another user's file are refused before the password is asked; a pipe or socket is written only if it was there when the output was claimed and belongs to the user; a device (also through a link such as `/dev/mapper/...`) is written as before. `encrypt --shred` does not shred the input unless the ciphertext is in a regular file. On the 1.4 line `decrypt -o` still replaces an existing own file as 1.4.9 did, now with a note; `encrypt` and `rekey` refuse an existing output (gitlab#359).
- **No part of a password appears in an encoding error (gitlab#424, ADVISORY 2026-68)** — a password that is not valid in the locale's encoding (from `--password-file`, `--password-fd`, the environment or the prompt) ended in a traceback or error text that named the offending byte or character and its position (`0xe4 in position 4`). Password files and descriptors are now read with the same decoding plus `surrogateescape`, so such a password works and gives the same bytes on encryption and decryption; the prompts and standard input answer with a fixed message without byte or position. Every password that was accepted before produces the same key.
- **Recipient mode records the cipher it uses and answers a request for another one (gitlab#425)** — `encrypt --for-identity` always encrypts the content with AES-256-GCM; `--algorithm` was only written into the header as a label and `--encryption-data` was not used, so `encrypt --for-identity B --algorithm chacha20-poly1305` exited 0 with AES-256-GCM data under a header naming ChaCha20-Poly1305, and the note added with gitlab#411 wrongly said the cipher is chosen with `--encryption-data`. The header now always names AES-GCM. A typed `--algorithm`, `--encryption-data`, `--crypto-family` or `--quantum-safe` asking for another cipher is refused on the 1.5 line before anything is written; the 1.4 line writes AES-256-GCM and says so, also under `--quiet` and in the JSON document. Decryption never read the label: existing files decrypt as before.
- **Hardening batch from the 1.4.10 release review (gitlab#419)** — no change to any file format; existing files, drives and identities open as before.
  - *No installation at import:* without an importable `whirlpool` module, importing the package ran `pip install` for an unpinned, unhashed package (and on Python 3.13 asked the package index without a timeout); it could also create a link inside site-packages. Importing now installs, downloads and links nothing: an installed build for the running interpreter is loaded in memory, so a fresh install reads Whirlpool files without a link; the explicit `whirlpool-setup` command and the post-install step still make the link (1.4 line; the 1.5 line has no such module).
  - *Remote pepper name:* the name is read from the header of the file being decrypted, before the password is checked, and went into the request URL as it was, so `../profile` or `x?y=` sent an authenticated request to another path of the user's pepper server. It is now one percent-encoded URL segment; names with `/`, dot segments, empty or over-long names are refused before any request. The 1.4 line still reaches the pepper that 1.4.9 effectively requested for names with `?`, `#`, `%` or control characters (only after a not-found answer); the 1.5 line refuses control characters and has no fallback.
  - *`.pqc` key file:* only the private key is inside the file's wrap, so somebody with write access could replace the public key and every later `encrypt --pqc-keyfile` went to that key. Encrypt now checks that the stored public key belongs to the private key and refuses otherwise. Where the private key does not unlock, or the key file is of the earliest unwrapped kind, the 1.5 line refuses and the 1.4 line goes on with a warning that `--quiet` does not suppress.
  - *Stored content hash:* decrypt skipped the comparison with the stored plaintext hash for three literal contents (leftover scaffolding, `b"Hello World"` among them). It is compared for every content; the 1.4 line still returns such a content on a mismatch, with a warning. A stored value that cannot be a hash is a mismatch.
  - *Identities:* name, algorithm and fingerprint patterns no longer accept a trailing line break (`"alice\n"` beside `alice`); an identity stored that way by 1.4.9 still loads on the 1.4 line with a warning. `Identity.save` writes every file to an exclusive sibling and renames, with backups that are rolled back on failure; public-key files are no longer written through a link; leftovers of an interrupted save (which hold the previous private key) are removed by the next save and reported on load. Lookup by fingerprint checks the reloaded identity.
  - *Keyserver:* the configuration file is written owner-only to a sibling and renamed, never through a link; `keyserver import <address | fingerprint>` and `--use-keyserver` with either reach the keyserver instead of ending with "Invalid identity name".
  - *Integrity plugin:* every request has a timeout (the old session attribute had no effect, a stalled server could hang encrypt or decrypt); `decrypt --verify-integrity` without a verdict (plugin missing, not configured, request failed) stops on the 1.5 line unless confirmed at the terminal and warns on the 1.4 line, also under `--quiet` and in the JSON document.
  - *FIDO2:* when the client library does not return the processed `prf` / `hmac-secret` result, the plugin returns an error instead of using the raw extension output, which differs on every call and wrote files whose pepper could never be derived again.
  - *Steganography:* extraction refuses an image above about 89 megapixels on every extractor (LSB, JPEG, TIFF, WebP); `OPENSSL_ENCRYPT_STEGO_MAX_PIXELS` raises the limit.
  - *Keystore tool `create-usb`:* a new drive's key comes from the drive default (as `crypt.py create-usb` since gitlab#205) instead of PBKDF2-HMAC-SHA256 at 100 000 iterations, and the default grows with `--security-profile`; an existing drive keeps the derivation it was created with, and the result says so.
  - *PIV backend documentation:* the key used for the pepper must serve nothing else (its signature over a public challenge is the secret); slot 9a is a default, not a recommendation.
  - *Command line:* user-supplied names (templates, keyring labels, identities, steganography messages, numbers shown by `info`) are escaped before they are printed; the show-secrets state is reset on every run; a missing Argon2 library is refused on encrypt, rekey and derive-password before anything is written; `--stego-hide` without the plugin is refused up front, while `decrypt --stego-extract` without it decrypts the input as before and now says so (1.4 line). An explicit password source (`-p`, `--password-file`, `--password-fd`, `--keyring-load`) used together with an exported `CRYPT_PASSWORD`: releases up to 1.4.9 silently used the environment variable; the 1.4 line still does and now warns, the 1.5 line uses the explicit source.
- **An algorithm given on the command line is no longer replaced by the default cascade (gitlab#411, ADVISORY 2026-57)** — since 1.4.2, `encrypt --algorithm X` without any hash or KDF option (and with `--standard`) applied the standard profile, whose cascade preset then replaced the requested algorithm: the file was written as AES-256-GCM followed by ChaCha20-Poly1305. `encrypt --algorithm ml-kem-768-hybrid --pqc-store-key` generated a key pair and wrote a symmetric cascade file with no post-quantum part; the only trace were two status lines that `--quiet` suppresses. `rekey --algorithm` behaved the same. An algorithm given on the command line (other than `fernet`) now wins over the cascade of the default profile and of `--standard`; the profile's key derivation (Argon2 and RandomX on the independent-XOR path) stays. `--algorithm fernet` is still replaced by the profile, with a note. Option combinations that cannot all be honoured are refused before any password, key file or output is touched: `--cascade PRESET` together with a single `--algorithm`, a cipher chain in `--algorithm` without `--cascade`, `--cascade` without a usable chain (it used to leave an empty output file with exit status 0), an ML-KEM algorithm on a host without liboqs (it used to be turned into AES-GCM), `rekey --algorithm ml-kem-...`, and `rekey` of a post-quantum file without an explicit `--algorithm` (it used to write a symmetric cascade). `encrypt --for` with an `--algorithm` other than the cipher it writes is refused on the 1.5 line and noted on the 1.4 line. The alias options of the legacy command form (`--quantum-safe`, `--for-archival`, `--crypto-family`, `--fast`, `--secure`, `--for-personal`, `--for-business`, `--for-compliance`) now select the algorithm their help names on `encrypt` and `rekey`, or are refused; before, none of them selected an algorithm (`--quantum-safe pq-high` wrote a file without a post-quantum part). This changes what some of them write: `--fast` AES-GCM instead of Fernet, `--secure` and `--for-personal` AES-GCM instead of AES-GCM-SIV, `--for-business` XChaCha20-Poly1305, `--for-archival` ML-KEM-1024 with XChaCha20-Poly1305 (needs a place for the private key), `--for-compliance` AES-GCM and a keystore, `--crypto-family` the named cipher instead of the cascade. Alias combinations that contradict each other or a template option are refused; on every action other than `encrypt` and `rekey` the aliases behave as before. A refused or interrupted run no longer calls a password file at `--random-password-out` removable unless that run wrote it, and `--keyring-store` stores the password only once the options are settled. KDF parameter options that the default profile does not apply when given alone (for example `--scrypt-n`, `--argon2-time`, `--balloon-space-cost`, `--hkdf-algorithm`) are named in a note that `--quiet` does not suppress. `encrypt` without `--algorithm` is unchanged.
- **Files whose key does not depend on the password (gitlab#409, ADVISORY 2026-56)** — releases 1.4.2 to 1.4.9 recorded a RandomX stage with zero rounds when `encrypt` was given a RandomX option at a non-default value (`--randomx-mode fast`, `--randomx-height N`, `--randomx-hash-len N`) without `--enable-randomx`; the option also replaced the default Argon2 + RandomX profile. On the independent-XOR key derivation (the default of 1.4.8 and 1.4.9, `--independent-xor` in 1.4.2 to 1.4.7) the zero-round component cancels the component that carries the password: when nothing else reached the key — no other KDF stage and no rounds of a hash this derivation applies (SHA-384, SHA-224, SHA3-384, SHA3-224 and SHAKE-128 rounds are recorded but not run by it) — the file decrypts with any password. No writer produces such a file any more, also not through the Python API. The 1.4 line still decrypts existing ones and prints a warning that `--quiet` does not suppress and that names the file in the `warnings` member of the `--json` document; the 1.5 line refuses them unless `OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=randomx-zero-round` is set. `add-recovery` and `remove-recovery` refuse such a file, and `rekey` re-encrypts it with a new file key. `info` and the compatibility assessment show "key derivation stage ran zero times: randomx". Where rounds of an applied hash or another KDF stage ran, the key still depends on the password and the texts say that the stage merely contributed nothing. `OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF=1` makes both lines refuse such files.
- **Dependencies: Pillow 13.0.0, urllib3 2.8.0, certifi 2026.11.20 (gitlab#388)** — the dependency audit of the pinned runtime set reported known advisories for Pillow 12.3.0 (all fixed in 13.0.0), urllib3 2.7.0 (PYSEC-2026-4175, PYSEC-2026-4176, PYSEC-2026-4177; fixed in 2.8.0) and certifi 2026.1.4 (PYSEC-2026-4320; fixed in 2026.10.18). `setup.py` and `requirements-prod.in` now require `Pillow>=13.0.0,<14.0.0`, `urllib3>=2.8.0,<3.0` and `certifi>=2026.10.18`; `requirements-prod.txt`, `requirements-dev.txt` and both Flatpak lock files carry the new pins and hashes. pip-audit reports no known vulnerabilities for the production and the Flatpak lock.
- **Plugin worker: not dumpable, parent-death signal protected, ioctl allow-list (gitlab#402)** — the confined worker clears its dumpable flag before plugin code or the plugin's context is handled; the system-call filter refuses `prctl(PR_SET_DUMPABLE)`, `prctl(PR_SET_PDEATHSIG)` with any signal but SIGKILL and `prctl(PR_SET_CHILD_SUBREAPER)`. A worker that holds neither the file nor the execute capability gets a list of allowed ioctl requests (TCGETS, TCGETS2, TIOCGWINSZ, FIONREAD, FIONBIO, FIONCLEX, FIOCLEX; with the network capability also SIOCGIFNAME and SIOCGIFINDEX) instead of a list of refused ones. With the confinement switched off the worker stays debuggable.
- **Keystore paths: checked directory chain, descriptor-based load and save, content-based change check (gitlab#405)** — the directories on the way to a keystore are resolved one component at a time and opened without following links; the load and the save (lock, temporary file, replace, sync) work relative to that directory instead of looking the name up again. A linked directory or file has to belong to the user or to root. A keystore path that leads to something other than a regular file is refused. The changed-on-disk check compares size and SHA-256. When an encryption copies its key into the keystore, the result of the copy is checked before the file header is changed, and a keystore created on the way follows the password policy and `--force-password` of the run.
- **`derive-password`: minimum work, and no "derived" value that is the password (gitlab#398, gitlab#407, ADVISORY 2026-55)** — `derive-password --enable-randomx` without `--randomx-rounds` and without hash rounds printed the hex of the password followed by the salt as the derived value. A scrypt stage below N 16384 with r 8, a Balloon stage below 2 MiB of state or time cost 3, or a RandomX stage whose output is cut below 32 bytes (`--randomx-hash-len`), with no stage of real work beside it, was accepted without a word. The 1.5 line refuses these configurations and, as a backstop, any result that starts with the password. The 1.4 line keeps deriving the values release 1.4.9 derived and prints a warning that `--quiet` does not suppress and that is carried in the `warnings` member of the `--json` document. `--randomx-hash-len` below 32 is refused by the file writers on the 1.5 line and warned about on the 1.4 line; a value that is no integer is refused on both.
- **Password policy: options only tighten; custom list adds to the shipped lists (gitlab#405)** — with `--custom-password-list` the shipped common-password lists were skipped, so a short custom list made the check accept passwords it refuses without the option; the custom list is now used in addition. The encrypt gates build their policy in one place. The recovery passphrase check of `add-recovery` honours `--min-password-length`, `--min-password-entropy`, `--strict-strength` and `--custom-password-list`; a value that would weaken the selected level, or `--disable-common-password-check`, is refused before the file is opened (`--force-password` stays the one override). A policy that cannot be applied, for example an unreadable custom list, is reported as such in the `--json` error document.
- **Plugin worker: further system calls refused** (gitlab#402). The
  system-call filter also refuses the fs-verity, inode-version,
  encryption-policy and btrfs subvolume-flag ioctls for every plugin, and
  file leases and pipe resizing. A worker whose host has died exits before
  loading the plugin.

- **A failed streamed decryption overwrites its staged output**
  (gitlab#384). The temporary `.part` file is overwritten through its own
  descriptor before the name is removed, and a leftover is always
  reported.

- **PQC data cipher is never substituted** (gitlab#385). The native PQC
  path refuses to write ChaCha20-Poly1305 under the `xchacha20-poly1305`
  label when the XChaCha implementation cannot be loaded, and an unknown
  data-cipher label is refused before any KEM operation. On the 1.5 line
  decryption fails closed as well; on the 1.4 line only encryption
  changes and every existing file decrypts as before.

- **Key material handling in the liboqs wrappers** (gitlab#381, hardening).
  KEM shared secrets are no longer copied into immutable objects on the
  way to the password wrap and the recovery-slot key, and a secret shorter
  than 32 bytes is refused. Registry signing uses the caller's wipeable
  key buffer, decapsulation frees its native key object, and wrapper
  objects free their native state exactly once. An algorithm that the
  installed liboqs has not enabled is reported as unavailable.

- **Keyserver client: bounded transfers, terminal-only trust confirmation**
  (gitlab#381, gitlab#403). A response is limited to 1 MiB while it is
  received (also for redirect answers, which are never followed), must be
  uncompressed, and has a total time budget. A key fetched from a
  keyserver is confirmed on the terminal; standard input is not read for
  it, so piping an answer no longer confirms a key, and without a terminal
  the key is not trusted. Every open of the key cache refuses a symbolic
  link. `cache_ttl_seconds` and `cache_max_entries` must be integers
  (1.4 line: other values load with a warning as before). After an
  anonymous registration the client ID is written to an owner-only file
  whose path is printed, and shown on screen only on a terminal.

- **Password policy for additional new passwords** (gitlab#351). A new
  second password on `encrypt`, a new keystore password (creation, master
  password change, separate key password) and the master password of
  `create-usb` are checked against the password policy. The 1.5 line
  refuses a password that fails it unless `--force-password` is given;
  the 1.4 line prints a warning and continues. Passwords that open
  existing data are never checked. The custom common-password list is
  read with size and entry limits; a list that cannot be used is an error
  on the 1.5 line and a warning on the 1.4 line, and an option that
  weakens the selected policy level is named. On the 1.5 line
  `derive-password` refuses the policy options it never applied.

- **Bounded reads while detecting and checking files** (gitlab#339).
  Detecting whether an input is an asymmetric file no longer reads the
  whole file into memory; only the header is read. The streaming chunk size
  from a header is validated where it is used. Base64 key and signature
  fields of identities and key bundles are limited to 256 KiB and identity
  key files to 1 MiB. On the 1.5 line `verify` holds a header prefix only
  and walks a streaming payload from disk, `identity import` parses with
  the bounds the 1.4 line already had, the age scrypt work factor is
  capped at what the memory limit can serve, and malformed OpenPGP secret
  key packets end in a format error instead of a traceback.

- **Recovery with a passphrase checks the total key-derivation cost first**
  (gitlab#339). A recovery passphrase is tried against every passphrase
  slot of a file, and each try is a full Argon2id run with parameters read
  from the unauthenticated header, so a crafted file could ask for several
  minutes of work within the per-slot limits. The summed estimate now goes
  through the same time and memory ceilings as the main key derivation,
  and `recover` accepts `--allow-high-kdf-cost` as the override. Slot
  sets written by this program are far below the ceiling.

- **HSM device binding: the serial stays out of new 1.5 files and out of the
  log; a device can be named when several are connected** (gitlab#355).
  A file encrypted with a YubiKey names the device it was encrypted with so
  that decryption challenges the right one. The 1.5 line now records a
  salted Argon2id digest of the serial (`hsm_config.device_tag`) instead of
  the serial; the 1.4 line keeps recording `hsm_config.device_serial`.
  Both lines read both forms and refuse a file that carries both. The
  digest makes recovering the serial by enumeration expensive and keeps it
  out of `--info`; it cannot stop someone who already knows a serial from
  confirming it against a file. The log line for "recorded device is not
  connected" no longer contains serials. With several tokens connected and
  none named by the file, `--hsm-serial N` or
  `OPENSSL_ENCRYPT_HSM_SERIAL=N` chooses the device (it wins over the
  recorded one; a named device that is not connected is refused). An
  identity command with several tokens connected now says so instead of
  "no slot configured". The `derive-password --hsm` help states that the raw
  token response is used and that neither slot nor device is stored.
  FORMAT.md §5.6 specifies the digest with a test vector.

- **Production code no longer behaves differently when `PYTEST_CURRENT_TEST`
  is set** (gitlab#338, gitlab#351). The variable - which any process can
  carry - switched off the three password-policy gates of `encrypt`, added
  the detail text to error messages, let raw exceptions and a different
  exception type through in several places, and made the writer store a
  16-byte nonce where 12 are used. All of these switches are gone; the
  test suite asks for what it needs explicitly (`set_error_details`,
  `--force-password`, `OPENSSL_ENCRYPT_TESTING=1` for the trust callback
  used by tests). A PQC hybrid file whose recorded content hash did not match used
  to "bypass" the check outside the test suite and hand back empty
  content; that is an integrity error now, as for every other algorithm.
- **Header- and error-derived text is escaped before it is printed**
  (gitlab#339, gitlab#385). The remote pepper plugin name and the cascade
  cipher chain from a file header, the PQC data-cipher label in the
  mismatch message, the key name read from a QR code, the algorithm of a
  keystore entry, and the exception text of the keystore commands went to
  the terminal as they were; control and escape sequences in them are now
  neutralised and over-long values cut.

- **Small hardening items from the residual reviews** (gitlab#339,
  gitlab#381). `constant_time_compare(None, b"")` returned True - a missing
  value now never equals a present one; the legacy `original_hash` check of
  the asymmetric path compares in constant time and treats a recorded value
  that is no string as a mismatch; an Argon2 `type` that is no string no
  longer crashes the configuration handling; `encrypt --for` writes its
  output without following a symbolic link at the destination, like the
  other writers; a protected file whose secure deletion failed is left with
  the mode it had (it stayed owner-readable and -writable); the portable
  drive code passes its key buffer to AES-GCM without an extra immutable
  copy.

- **The plugin "sandbox" did not contain plugin code; the worker process is
  now confined by the kernel** (gitlab#303, gitlab#302, ADVISORY 2026-54,
  GHSA-hpm4-x8c3-495q, GHSA-mfpv-pq4w-727m; CWE-693). Every restriction of
  the plugin sandbox lived inside the interpreter that runs the plugin, and
  plugin code could step around all of them: a plugin declaring no
  capability reached the live `os` module through `posixpath.os` and could
  read, write and delete any file of the user, start programs and open
  connections. On top of that the encrypt / decrypt pipeline offered every
  plugin the file capability, whatever the plugin had declared. On Linux
  the worker process that runs pre- and post-processor plugins is now
  confined by the kernel to what the plugin itself declared, before the
  plugin's code is loaded into it (new module
  `plugin_system/os_sandbox.py`: system calls through `ctypes`, no new
  dependency):
  - it leaves the user's session - no terminal, no inherited descriptors,
    no agent variables; its output reaches the terminal through the host,
    sanitised;
  - Landlock (kernel 5.13+): no file contents outside its scratch
    directory, its own data directory, the plugin's own file or package
    directory and the Python runtime unless it holds `READ_FILES`; no
    program execution unless `EXECUTE_PROCESSES`;
  - a seccomp filter (x86-64, aarch64) for what Landlock does not mediate:
    no change of permissions, ownership, attributes or timestamps by path
    unless `READ_FILES`; no socket of any kind unless `NETWORK_ACCESS`,
    and then IPv4 / IPv6 only - the session's unix sockets (D-Bus,
    ssh-agent, gpg-agent, display) stay out of reach; no new process
    unless `EXECUTE_PROCESSES`; never a signal to, a limit of or a trace
    of another process, kernel keyrings, System V IPC, io_uring or new
    namespaces;
  - the worker is handed plain values and the validated bytes of the
    plugin file instead of a pickled plugin object; whatever it leaves
    running is killed after the run; a plugin can no longer claim the
    data directory of a shipped plugin by choosing its id, and the
    tool's own data under `~/.openssl_encrypt` is never readable as a
    plugin's "code directory".
  `OPENSSL_ENCRYPT_PLUGIN_OS_SANDBOX=require` refuses to run such a plugin
  where the confinement is unavailable, `=off` disables it, any other
  value is an error. The documentation no longer describes the plugin
  system as a sandbox for untrusted code: every other plugin type, every
  plugin's `initialize()` and module-level plugin code at load time run in
  the main process, and the signature gate decides which code is trusted.
  For plugin authors: a plugin is confined to the capabilities it
  declares - declare what it uses (`READ_FILES` for files outside its own
  directories, also for `chmod` / `copy2`; `EXECUTE_PROCESSES` to start a
  process); a single-file plugin cannot import a helper module next to it
  in the worker (make it a package). What a plugin prints is shown as `[plugin <id>] ...`. Side
  effect: processor plugins loaded from a directory
  outside the package could not be executed in the worker at all (the
  plugin object could not be transferred); they run now.
- **Portable drive key was `SHA-256(password || salt)` when the configuration
  asked for stages the drive does not run** (gitlab#399, ADVISORY 2026-52).
  The drive's key derivation runs hash rounds only (sha512, sha256,
  sha3_256, sha3_512, blake2b, blake3, shake256; whirlpool on 1.4.x) and
  silently ignored every other entry of the configuration: the Argon2 /
  scrypt / Balloon / HKDF / RandomX sub-dicts, `pbkdf2_iterations`, and hash
  names it has no branch for (sha384, sha224, sha3_384, sha3_224, shake128,
  blake2s). When no entry applied, the key was one SHA-256 of password and
  salt - and the salt is on the drive in plain text. Reproduced on 1.4.9:
  `keystore create-usb --enable-argon2 --argon2-rounds 10 <path>` (the
  keystore command) and `create-usb --sha384-rounds 1000` (the main
  command) each made such a drive; its workspace vault, an included
  keystore and the integrity seal were not protected by any password
  stretching. `create-usb` with its default (sha512 x 600000) is not
  affected.
  Creation now **refuses** a configuration that asks for a stage the drive
  derivation does not run, one to which no stage applies, hash rounds whose
  module is missing (BLAKE3 was replaced by BLAKE2b unsaid), and one the
  drive would not accept back when it is opened. Only the stages that run
  are stored on the drive, so a drive made through the keystore command
  with hash rounds opens with its own `crypt.py` (it did not: the stored
  configuration carried the switched-off KDF entries, which the drive-side
  check rejects). The keystore command no longer announces "Argon2 with
  PBKDF2 fallback" for its default, which is PBKDF2-HMAC-SHA256.
  An affected drive can still be opened the way it could before - with the
  same options given to `keystore verify-usb`, and by its own script for
  what that script sealed (on a drive made with KDF options it derived with
  PBKDF2, not being able to read the stored configuration) - and a warning
  says that the drive is not protected the way its configuration says.
  **Action:** save the drive's files, remove the `openssl_encrypt_portable`
  directory from the drive (a re-creation over it would stop at the old
  vault, which the new configuration cannot open) and create the drive
  again with `create-usb` and its defaults or `--sha512-rounds`. Treat its
  password, and the keys of an included keystore, as exposed if the drive
  was out of your hands.
- **`--argon2-preset` alone never ran Argon2 on the sequential chain**
  (gitlab#394, ADVISORY 2026-53). The implicit rounds fill ran before the preset enabled the
  stage, so `--argon2-preset low|medium|high|paranoid` without
  `--enable-argon2` / `--argon2-rounds` recorded Argon2 as enabled with
  `rounds: 0`. On the sequential derivation (`--use-xor-composition`; the
  default derivation of older releases, by inspection of their code - not
  re-run) the stage's loop then ran zero times: the tool printed "Using
  Argon2", the header lists Argon2 with the preset's parameters, and the key
  was derived without it. On the default independent-XOR derivation the same
  command failed instead. The preset now fills the default rounds (10, or
  `--kdf-rounds`), as `--enable-argon2` always did - so a preset run now
  costs ten Argon2 passes unless `--argon2-rounds` says otherwise; RandomX enabled by one
  of its options (`--randomx-mode`, ...) had the same defect and gets the
  same fill. Since gitlab#391 the sequential chain also refuses to write an
  enabled stage with rounds below 1. **Action:** a file encrypted with
  `--argon2-preset` alone on the sequential derivation is protected by its
  hash rounds and other KDFs only; re-encrypt it. An affected file's header
  records `argon2.enabled: true` with `argon2.rounds: 0`.
- **Decrypt cost estimate: the cost model now matches the derivation's real
  runtime** (gitlab#393, part of ADVISORY 2026-51). gitlab#392 made sure every
  header entry is costed; the figures themselves were still too low for some
  stages, so a crafted header could run for many times the 120 s ceiling
  before the password check. Measured against the executors and corrected:
  a hash round costs the raw digest plus the loop's own per-round work (the
  estimate was 7 to 15 times too low); Balloon is linear in `space_cost`
  (not `space ** 0.85`), a block step is `1 + 3 * delta` hash calls, and the
  sequential chain's `parallelism` instances add up and contend; Argon2 with
  fewer lanes than the benchmark's four is slower, and every pass pays for
  starting its lanes (256 lanes with a large `time_cost` and little memory
  ran far longer than estimated); with `--parallel-kdf` the pure-Python
  stages contend for the interpreter and are costed accordingly. Hash stages
  that no derivation path executes no longer count. The keystore's own gate
  now checks estimated time as well as memory for Argon2, scrypt and the
  legacy PBKDF2 method (which had no gate), and refuses Argon2 parameters
  outside what any writer produces (`time_cost` above 64, `parallelism`
  above 16) or members that are not positive integers.
  The 120 s ceiling is unchanged (maintainer decision). **Compatibility:**
  configurations that really take minutes to unlock are now above it and ask
  for confirmation on a terminal, or need `--allow-high-kdf-cost` when run
  unattended: sequential-derivation files (`--use-xor-composition`, and files
  of releases whose default derivation was sequential) with default Balloon
  settings (65536 / 3 / 4) and more than three Balloon rounds - the CLI's
  default there is 10 - and the `paranoid` template on the sequential
  derivation. Files of the default (independent-XOR) derivation are not
  affected: `paranoid` estimates about 51 s (114 s with `--parallel-kdf`).
  The constants are ratios to the benchmark table's raw hash speed, measured
  on one host; `test_cost_model_393.py` re-checks them within a factor of
  two wherever the tests run.
- **Decrypt cost ceilings: a crafted header could hide KDF cost from the
  estimate** (gitlab#392, ADVISORY 2026-51, GHSA-rp9p-phcm-pq4x). Before any
  KDF runs, decrypt estimates the cost of the file's key derivation from its
  (untrusted) header and refuses above 8 GiB of memory or 120 s unless
  `--allow-high-kdf-cost` is given. Several header shapes made the estimate
  come out lower than what the derivation then did: (1) a negative `rounds`
  in one KDF entry contributed negative time and cancelled the cost of
  another stage; (2) `rounds: 0` estimated a scrypt, balloon or hkdf stage at
  0 s, while the default (independent-XOR) derivation runs these once
  whatever `rounds` says; (3) a KDF entry placed directly in
  `derivation_config.hash_config` instead of `kdf_config` reached the
  derivation but was not estimated at all - an Argon2 entry there ran with
  its own `memory_cost` (64 GiB in the reproduction, estimated at 64 KB);
  (4) hash rounds in a table nested inside `hash_config` ran on the
  sequential chain without being estimated; (5) members a header left out
  were estimated with one derivation path's defaults whichever path ran the
  file (sequential Balloon: about 175 times too low), sequential Balloon
  time ignored `parallelism`, and asymmetric decrypt - which always derives
  on the sequential chain - let the header's `xor_mode` pick the cheaper
  defaults; (6) an entry that could not be estimated counted as over the
  memory ceiling but as 0 s, and a failed estimate was checked for memory
  only. The estimator now costs every entry a derivation path can read
  (`kdf_config`, the flat `hash_config` entry, the nested shapes and nested
  hash tables) for the path that runs the file, treats a stage as running
  if any of them enables it, counts at least one pass for scrypt / balloon /
  hkdf, models Balloon's `delta` and (relative to the benchmark's 4
  instances) its `parallelism`, and records an entry it cannot cost as over
  BOTH ceilings; the ceiling checks refuse NaN and negative figures.
  The cost model itself and the keystore's gate are corrected separately
  (gitlab#393, above). On the default path the recorded `rounds` of scrypt /
  balloon / hkdf no longer multiplies the estimate (one pass runs), so files
  written before gitlab#337 with `rounds: 10` there estimate lower than
  before. Compatibility: a file whose header carries a
  negative or non-integer KDF `rounds` (the reference never wrote one,
  except an explicitly negative `--hkdf-rounds` before gitlab#390) now needs
  `--allow-high-kdf-cost` to decrypt; for what else is above the ceiling since
  gitlab#393 see that entry.
- **Plugin sandbox: the child-to-parent result channel no longer unpickles
  plugin output** (gitlab#316, ADVISORY 2026-46, GHSA-m33q-5hq7-4w55). The
  process-isolated executor read the worker's result with
  `multiprocessing.Queue.get()`, i.e. `pickle.loads()` on bytes the untrusted
  child produced: a plugin whose source passed the AST scan controlled the
  object it returned (or the raw bytes on the queue's pipe) and could run
  arbitrary code in the HOST process via `__reduce__`, outside every sandbox
  restriction. The channel is now a one-way pipe read with a size-capped
  `recv_bytes`; the payload is a JSON document of a fixed schema (`status`,
  `message`, `data` with JSON types and base64-tagged `bytes`, depth and size
  limits) that the parent validates and rebuilds into a `PluginResult`
  explicitly. Pickle streams, malformed documents and oversized results become
  error results without being evaluated. The exported but unused
  `IsolatedPluginExecutor` (a restricted-`__builtins__` `exec` with its own
  `Queue.get()` result path, trivially escapable) is removed (gitlab#317).
  The parent reads the pipe with a deadline-bounded frame reader (poll-based;
  a watchdog variant on Windows) while the child runs, so a large result is
  drained instead of deadlocking and a stalled or partial frame can never
  hang the host past the plugin timeout; the result sink is an allowlist (pipe
  connection, or an in-process `queue.Queue` for direct callers) so no
  multiprocessing queue can ever carry results again. Tests:
  `test_sandbox_result_channel_316.py` (real spawned round trips incl. a
  raising plugin, a 400 KB result and a child that exits non-zero after
  sending; a `__reduce__` payload that must not fire; partial-frame and
  oversized-frame handling; sink allowlist; source-level pins).
- **GPG signature verification binds to the full fingerprint with exact
  equality** (gitlab#318, ADVISORY 2026-47, GHSA-g775-3c2p-qpcp).
  `verify_detached` accepted the expected fingerprint when either value was a
  suffix of the other, and `TrustAnchor` documented 16-character key ids as
  acceptable, so a key ground to end in a trusted anchor's short id (a
  tractable collision) passed the anchor check for plugin signatures and for
  the source-integrity manifest, which share the verifier. Both values must
  now be full fingerprints (40 or 64 hex) and identical; two equal short ids
  are rejected too. Enrollment already enforced this (gitlab#136). Tests:
  `test_fingerprint_exact_match_318.py`.
- **Asymmetric decrypt no longer echoes the plaintext to stdout**
  (gitlab#321, ADVISORY 2026-48, GHSA-45rm-255x-rvwj). After
  `decrypt_file_asymmetric` had written the plaintext to the output file, the
  CLI also `print()`ed the whole plaintext in both the quiet and the
  non-quiet branch — so with `-o` it landed in terminal scrollback, `script`
  transcripts, pipes and the GUI's captured stdout as well, and under
  `--json` it preceded the envelope, breaking the one-document rule. The
  asymmetric route always writes a file (`-o`, `--overwrite` or the name
  derived from the input), so that file is now the plaintext's single
  destination: plain mode reports success on stderr only, `--json` emits
  exactly one `{"action": "decrypt", "input", "output"}` document like the
  symmetric path, and `-o /dev/stdout` still delivers the plaintext once,
  from the writer. Tests: `test_asymmetric_decrypt_stdout_321.py` (file,
  quiet, `--json`, derived output name, source pin).
- **The default `encrypt` route now enforces the password policy; `rekey`
  validates the new password** (gitlab#322, ADVISORY 2026-49,
  GHSA-rw52-ccm6-h467). The `encrypt` subcommand offered `--force-password`
  ("force acceptance of weak passwords") but declared none of the policy
  options, and the compatibility layer then set the policy to `none` for it,
  so no password given with `-p`, the environment variable, `--password-file`
  or the prompt was ever checked, while the documentation advertised a
  `standard` default. `rekey` accepted `--password-policy` and never
  consulted it, and offered `strict`, a level the policy engine does not
  know. Both subcommands now share one option group (`--password-policy`
  with the real levels `minimal`/`basic`/`standard`/`paranoid`, default
  `standard`; `--min-password-length`, `--min-password-entropy`,
  `--strict-strength`, `--disable-common-password-check`,
  `--custom-password-list`); `none` is not a choice, `--force-password` is
  the single documented override. The compatibility default for subcommands
  without the group is `standard`. The rekey NEW password is validated on
  the argument, file, environment and prompt paths (on refusal the prompt
  buffers are wiped before exiting). The gates apply to `encrypt` only:
  `decrypt` and the rekey OLD password share the password-resolution block
  and an existing credential is never refused by a policy, so files
  encrypted with weak passwords stay decryptable. A refusal under `--json`
  is exactly one error document (the encrypt gates exited past the final
  gate before), and the reason plus the `--force-password` hint are printed
  even under `--quiet`. The compat default also means `generate-password`
  and `encrypt --random` now honour the policy minimum (a requested length
  below it is raised with a note; `generate-password` gained the policy
  group and `--force-password` to keep a shorter length). The policy
  options use argparse types that never echo an invalid token (a
  mis-ordered password); `check-password` stops echoing too, and the
  length/entropy minimums must be positive and finite (zero, negative or
  `nan` used to disable the check they configure). The legacy monolithic
  parser still offers `--password-policy none`; for `encrypt` it is now
  refused with exit 2 instead of disabling the gates, and the single
  prompt of `--quiet encrypt` is gated like the confirmed prompt.
  Behaviour change: on the subcommand route `rekey --password-policy none`
  and `strict` are rejected with exit 2 before anything is written (the
  legacy route maps `none` to `standard`). `encrypt --random` refuses, like
  every other password source, when the generated password fails the
  caller's own override.
  The policy engine itself applied the explicit overrides
  (`--min-password-length`, `--min-password-entropy`,
  `--disable-common-password-check`) only when no level was set, which never
  happens, so every CLI accepted and silently discarded them; they now apply
  on top of the selected level (effective for `encrypt`, `rekey`,
  `generate-password` and `encrypt --random`, the commands that expose
  them; a generated `--random` password that fails the caller's own
  override is now refused instead of silently used). The legacy monolithic
  parser's and `derive-password`'s policy options use the same non-echoing
  types, and `derive-password` no longer offers the `strict` pseudo-level. Known residual: the `PYTEST_CURRENT_TEST`
  environment variable still disables the three pre-existing encrypt gates
  (env-var, `-p` and confirmed-prompt paths; the quiet-prompt and rekey gates
  have no such escape) — test scaffolding, tracked as gitlab#351 with the
  other policy residuals. Weak passwords in existing CLI tests now pass
  `--force-password` explicitly. Tests: `test_encrypt_password_policy_322.py`.
- **Keyserver client: certificate pinning enforced on the TLS connection;
  fetched keys bound to the requested identity** (gitlab#323, ADVISORY
  2026-50, GHSA-6v8j-7r3c-725p). The pinning adapter overrode
  `HTTPAdapter.cert_verify` and read `conn.sock`, but requests calls that hook
  with the connection POOL before any connection exists, so with pinning
  configured every request failed with `AttributeError` — pinning was never
  functional, and a deployment that enabled it could only switch it off. The
  pin now lives in the urllib3 connection: after the TLS handshake (after CA
  and hostname verification) the peer certificate of THAT connection is
  hashed and the connection is torn down unless the SHA-256 is pinned; the
  pin is additional to CA/hostname verification (an unverified connection is
  refused rather than pinned-only); pins are normalised (case, colons) and
  validated; an adapter without pins is refused and so is a configuration
  with `enable_cert_pinning` but no `cert_fingerprints` (it used to run
  unpinned with a debug-level note); the pinned pool class subclasses
  whatever HTTPS pool class the manager already uses, so SOCKS or HTTP
  proxies keep working and are pinned too; if the urllib3 hook is missing
  the adapter refuses instead of running unpinned, and `urllib3>=2,<3` is
  now a declared dependency. The keyserver session never follows redirects
  (a 307 from a configured server would re-POST the login body to an
  attacker-chosen URL; a redirect to `http://` would leave the pinned
  adapter). `keyserver enable`/`disable` rewrote the configuration file
  without the pin fields, silently un-pinning the next run; the file now
  round-trips them, and the credential-file paths must be absolute (a
  missing path used to become the CWD-relative file `None`).
  Separately, a bundle fetched for an identifier was verified only by its own
  self-signature and then cached and returned for that identifier even when
  it named a different identity: the search endpoint's first result was
  taken blindly, the cache matched fingerprints by prefix and let the newest
  of several same-name rows win, and the resolver prompted the user to trust
  whatever came back. A hostile or compromised keyserver could answer a
  lookup for `alice` with a validly self-signed `alice-backup` bundle and the
  sender would encrypt to it. A bundle must now name the requested
  identifier itself (`PublicKeyBundle.matches_identifier`: full fingerprint by
  value, email case-insensitively, name exactly; a prefix is never an
  identifier); search results are filtered the same way and the fingerprint
  endpoint must return that fingerprint; the number of search candidates
  examined is bounded; the cache matches exactly, refuses to choose between
  several keys for one name or address, and ignores a row whose stored name
  disagrees with its bundle; the resolver re-checks the binding before the
  trust prompt. The keyserver guide no longer documents fingerprint-prefix
  search, and the plugin's own test suite (not run by CI) was brought in
  line with the new contract. Tests:
  `test_keyserver_pinning_binding_323.py` (a live local TLS server with
  correct, wrong, mixed and differently formatted pins, pin-plus-CA
  refusal, empty-pin refusal, plugin mounting; binding of search, legacy and
  fingerprint responses, cache exactness/ambiguity, resolver refusal before
  the prompt).

- **YubiKey / OnlyKey hardware pepper: HKDF-normalised, domain-separated,
  bound to the device** (gitlab#324, hardening). The two HMAC-SHA1
  challenge-response plugins returned the device's raw 20-byte response as
  the pepper (the PIV plugin already HKDF-normalises its signature) and
  always challenged the first enumerated device, while the file recorded only
  the slot — with two devices connected the pepper silently came from
  whichever enumerated first and decryption failed opaquely on another
  enumeration order. New files record `hsm_config.pepper_derivation =
  "hkdf-sha256-v1"`: the response is run through HKDF-SHA256 (salted with
  the challenge, fixed domain-separation label) into a 32-byte pepper, and
  `hsm_config.device_serial` names the YubiKey that was used; decryption
  challenges that device, accepts another single connected device holding
  the same secret (fleets keep working, YubiKey ↔ OnlyKey included) and
  refuses when several devices are connected and none matches — neither
  plugin falls back to the first device anywhere any more (OnlyKey exposes no
  serial over the OTP protocol, so exactly one may be connected). Files
  written before this change carry no derivation and keep decrypting with
  the raw response; an unknown derivation or malformed serial in a file is
  refused before any device is challenged (both fields are AAD-bound on
  envelope files), and a plugin of the family that answers with any other
  derivation than the one requested is refused on encryption. Identity
  protection records the same derivation (new
  identities HKDF, existing ones unchanged). FORMAT.md §5.6 documents the
  derivation with a test vector. Found alongside: OnlyKey slot auto-detection classified failures by
  message text and aborted on the first slot without a secret (the
  rejection text itself contains "button-press"), so auto-detection only
  worked when slot 1 held the secret — it now branches on a typed reason;
  `derive-key --hsm` and the `hsm *-test` commands keep the raw response
  explicitly (derived passwords stay reproducible); the derivation module
  and both plugins are in the source-integrity allowlist. Tests:
  `test_hsm_cr_pepper_324.py`. On this
  line the plugin's yubikey-manager availability probe had been reduced to a
  no-op (always "available"); it is restored.

- **Keystore decrypt path can no longer hand the file's own embedded PQC
  private key to the decryptor as an explicit key** (gitlab#357, hardening).
  `get_pqc_key_for_decryption` resolved the key id from the file's own
  metadata and, for the `EMBEDDED_PRIVATE_KEY` sentinel, returned
  `encryption.pqc_private_key` verbatim without checking `pqc_key_encrypted`;
  `decrypt_file_with_keystore` passed it on as the explicit key, which skips
  the gitlab#229 default-deny gate — the one condition that lets a crafted
  hybrid file decrypt under any password. The branch was unreachable in every
  shipped release (a later function-local `import base64` left the name
  unbound at that point and the error was swallowed), so this is latent, not
  an advisory. The helper now returns no key for the sentinel: the core's
  embedded-key handling (password-decrypted when marked encrypted, refused
  otherwise) is the only consumer. Tests:
  `test_keystore_embedded_key_bypass_357.py`.

- **PQC adapter refuses an unknown data cipher instead of falling back to
  AES-GCM** (gitlab#356, hardening). `ExtendedPQCipher` (the liboqs path used
  for the HQC, MAYO and CROSS hybrids) ended its cipher dispatch in a
  warning-and-AES-GCM fallback, so a label it did not know — a typo on
  encryption, a removed cipher or a crafted header on decryption — was
  processed as AES-GCM and the file carried a label that did not describe its
  contents. The label is now validated at construction and the dispatch fails
  closed in both directions, matching the native ML-KEM implementation
  (gitlab#295). Tests: `test_pqc_adapter_unknown_cipher_356.py`.

- **`secure_shred_file` no longer follows symbolic links** (gitlab#358,
  hardening). The function canonicalised its argument with `realpath()`
  first, so a symlink given as the shred target shredded whatever it pointed
  at — a link planted in a shared directory, or a file the user had merely
  linked to and then encrypted with `--shred`; symlinked members of a
  shredded directory were followed the same way, and the recursive call
  dropped `secure_mode`. A link given as the target is now refused (shred
  the target explicitly if that is intended), a link inside a directory is
  unlinked without being followed, `secure_mode` propagates, and the
  overwrite always opens with O_NOFOLLOW; the entry is inspected and made
  writable through a descriptor (never by path), non-regular files are
  refused, and a shred that did not complete is reported as a failure instead
  of a success. Tests: `test_shred_symlink_358.py`.

- **encrypt never echoes an unencodable password character** (gitlab#360,
  hardening). A password from `CRYPT_PASSWORD` or `--password` containing a
  lone surrogate (what Python produces for an undecodable byte in the
  environment) made the strict UTF-8 encode raise a `UnicodeEncodeError`
  whose text embeds the character and its position, printed by the generic
  error handler. The encode now uses `surrogateescape` (the byte round-trips
  as the same password byte, as rekey already did) and fails with a fixed
  message for the one shape that cannot be encoded; the interactive prompts and
  the portable USB helper encode the same way. Tests:
  `test_encrypt_password_encoding_360.py`.

- **USB wrapper writes decrypted content to stdout** (gitlab#361,
  hardening). The generated `crypt.py` on a portable drive decrypted to a
  temp file and emitted text content through its stderr helper (binary
  content already went to stdout), so plaintext landed in the diagnostic
  stream — captured by logs, lost from pipelines. Both cases now write the
  bytes to stdout; status lines stay on stderr. Tests:
  `test_usb_helper_stdout_361.py`.

- **verify-usb uses the drive's security profile** (gitlab#362,
  github#213). `verify_usb_integrity` always built a STANDARD creator, so
  the PBKDF2 fallback (used when no hash configuration can be recovered)
  derived the wrong key for a HIGH_SECURITY or PARANOID drive and reported a
  good drive as tampered. The profile recorded on the drive at creation
  (`data/.workspace`) is now read back, and `--security-profile` on
  `verify-usb` overrides it for drives created before the marker existed;
  `create-usb` keeps `standard` as its default. Tests:
  `test_verify_usb_profile_362.py`.

- **liboqs wrappers: correct mechanism names and an honest verify()**
  (gitlab#365, github#214). `pqc_liboqs.LIBOQS_ALGORITHM_MAPPING` named the
  ML-KEM and ML-DSA mechanisms with underscores and the SLH-DSA ones by their
  FIPS label; liboqs enables only the hyphenated ML-* names and
  `SPHINCS+-SHA2-*f-simple`, so those wrappers could not be constructed, and
  `PQSigner.sign` called a `import_secret_key()` that current liboqs-python
  no longer has. The mapping and the signer are fixed (the live ML-DSA path
  was `pqc_signing.PQCSigner`, which was unaffected). `PQCSigner.verify`
  turned every exception into `False`; a backend or mechanism error is now
  logged and raised as `SignatureVerificationError`, so a misconfiguration
  can no longer fail every verification silently — liboqs itself still
  answers `False` for a bad, truncated or malformed signature or key, and an
  over-long public key is a bad key, not an error. Every per-call signer
  (the wrappers and the signature registry) now frees the binding object
  after signing so its copy of the private key is cleansed. Tests:
  `test_pqc_liboqs_names_365.py`.

- **Telemetry server URL must be https** (gitlab#366, hardening).
  `TELEMETRY_SERVER_URL` was used as-is and the uploader attached the API key
  as a bearer token to whatever it was; `verify=True` only matters once the
  scheme is https, so a plain-http or scheme-less URL sent the key in
  cleartext. The URL is validated once (configuration, key manager, uploader
  and at every request): https only, plain http accepted for localhost alone,
  no credentials, query or fragment; the error never echoes the URL. The API
  key file and its directory are created owner-only from the start, and a
  server-supplied `Retry-After` is clamped. Tests:
  `test_telemetry_server_url_366.py`.

- **Plugin configuration refuses to store credentials** (gitlab#367,
  hardening). Configuration keys that looked like credentials only produced
  a warning and the value was written to the plaintext
  `~/.openssl_encrypt/plugins/<id>/config.json`. A key that IS a credential
  (`password`, `secret`, `api_key`, `token`, `private_key`, ... with a
  non-empty string value, nested values included) is now refused with a
  pointer to the project convention of owner-only secret files referenced by
  `*_file` keys; reference, identifier, hash and setting keys (`*_file`,
  `*_path`, `*_env`, `*_id`, `*_name`, `*_url`, `*_hash`, ...) and numbers,
  booleans and empty placeholders are unaffected; camelCase and kebab-case
  names are recognised. A credential a plugin stored before this rule is
  kept (with a warning) so the plugin can still be enabled or disabled, but
  no new one can be written. Tests:
  `test_plugin_config_credentials_367.py`.

- **An existing explicit `--output` is refused instead of silently replaced**
  (gitlab#359, github#212). `encrypt`, `decrypt` and `rekey` handed an
  explicit `-o/--output` straight to the core, which opened it with a plain
  `open(path, "wb")`; a typo or a reused name destroyed an existing file —
  possibly the only copy of another ciphertext — without warning. The path is
  now checked before any password is consumed and reserved atomically
  (O_CREAT|O_EXCL|O_NOFOLLOW, as the default decrypt name has been since
  gitlab#349): an existing regular file, directory or symbolic link to one is
  refused; devices, FIFOs and sockets (by type, not by name) and
  `--overwrite` (in place) are unaffected; a directory archive is still
  extracted into `--output` (gitlab#320); an empty reservation is released on
  every failed exit (usage error, policy refusal, error, Ctrl-C) so the retry
  is not blocked, while a non-empty partial output is kept and named in the
  refusal. Two related fixes landed with it: encrypting a large file onto its
  own path without `--overwrite` no longer streams (streaming truncated the
  input before reading it), and asymmetric ciphertext is written owner-only
  (0600) like every other output. Tests: `test_output_overwrite_gate_359.py`.

- **Remote pepper names are random per encryption** (gitlab#370, hardening).
  The server-side name was `sha256(abspath(input))`: encrypting a second file
  at the same path replaced the first blob through `update_pepper`, making
  the first ciphertext undecryptable, the server learned a stable hash of the
  client's path, and the description carried the file name. Each encryption
  now stores a fresh random name (recorded in the file as before), the
  description is generic, and an existing name is refused instead of
  replaced. Tests: `test_remote_pepper_random_id_370.py`.

- **Configuration templates: YAML validated like JSON, `--template quick`
  works again, schema bounds for every KDF stage** (gitlab#372, github#223).
  A YAML template was applied after a bare `yaml.safe_load` with no schema
  and no size limit while JSON templates were validated; the schema required
  `pbkdf2_iterations`, which the shipped `quick.json` dropped on purpose
  (gitlab#271), so `encrypt --template quick` exited 1; the schema had no
  bounds for balloon, HKDF, RandomX or the other hash stages; and weaker,
  unshipped `.yml` twins of the shipped templates sat in the package tree.
  Both formats now go through the same structure limits and schema,
  `pbkdf2_iterations` is optional, every stage the core honours is bounded,
  a template that enables no derivation stage at all is refused, and the
  `.yml` twins are removed. Tests: `test_template_schema_372.py`.

- **Flatpak manifest installs exact pins only** (gitlab#373, github#224).
  `yubikey-manager`, `fido2` and `maturin` were installed from floating
  version ranges. The ranges are pinned, CI builds the Threefish extension
  with the same `maturin` pin, and the pin-consistency test parses every
  `pip install` (quoted or not, several specs per command) and flags any
  non-exact install, any package declared nowhere and any HSM pin outside
  the range `requirements-hsm.txt` declares. `--require-hashes` for the HSM
  extras followed in gitlab#378 (next entry).

- **Flatpak installs Python packages from hash-pinned lockfiles only**
  (gitlab#378, github#240, follow-up of gitlab#373). The manifest pinned the
  packages it named but installed them without `--require-hashes` and
  without `--no-deps`, so their transitive dependencies (the
  `yubikey-manager` / `fido2` stack in particular) were resolved at build
  time at whatever version was current, unhashed (CWE-494). The manifest now
  carries no versions: it installs `flatpak/requirements-flatpak-build.txt`
  (the build tools maturin, setuptools, wheel, swig) and then
  `flatpak/requirements-flatpak.txt` (the complete runtime set, HSM
  libraries included) with `--require-hashes --no-deps --ignore-installed`,
  wheels only except the named source builds (`openssl-encrypt-randomx`,
  `pyscard`; on 1.4.x also `whirlpool-py311`); those and `liboqs-python`
  (pinned by commit) build with `--no-build-isolation` against the
  hash-checked build tools instead of ones pip would download unhashed. The
  runtime lockfile is resolved for the Flatpak runtime's Python (3.12) and
  constrained to `requirements-prod.txt`, so shared packages carry identical
  pins. The Rust crates of `openssl-encrypt-randomx` and `threefish_native`
  were locked separately (gitlab#388, next entry). A review marker tied to the digest of `requirements-hsm.txt`
  forces a re-review of the HSM pins whenever that file changes (it does not
  detect new upstream releases or advisories), and a stricter pin test (exact
  install set and options, every command list scanned, included module
  files and common installer-hiding shell constructs rejected) guards the
  manifest.
  `build-flatpak.sh` installs the runtime version the manifest names (it
  hard-coded a different one). In-app and documentation install hints for
  FIDO2 now quote the range `requirements-hsm.txt` requires
  (`fido2>=2.0.0,<3.0.0`, was `>=1.1.0`). The Flatpak does not ship
  `python-pkcs11` (PIV backend; unchanged, now documented). No
  flatpak-builder run backs this change yet; the install steps were
  exercised with pip on Python 3.12.

- **Rust crates of the native extensions are locked, and the Flatpak
  lockfiles are re-derived in CI** (gitlab#388, residuals of gitlab#378).
  `threefish_native/Cargo.lock` was git-ignored and every build ran plain
  `maturin build`, so a clean build compiled the newest semver-compatible
  release of the Threefish cipher's dependencies (pyo3, threefish, poly1305,
  subtle, zeroize, rand) - unreviewed and not reproducible. The lockfile is
  now tracked, on the integrity-protected file list, and enforced:
  `locked = true` in the crate's `pyproject.toml` covers every maturin
  build (`pip install ./threefish_native` included) and the scripted builds
  in CI and the Flatpak manifest pass `--locked` as well (cargo refuses a
  missing or outdated lockfile and verifies each crate against the recorded
  checksum). The Flatpak's `openssl-encrypt-randomx` source build uses the
  `Cargo.lock` shipped in its hash-checked sdist
  (`MATURIN_PEP517_ARGS=--locked`). The Flatpak lockfiles are now resolved
  with a recorded upload cut-off, which makes them reproducible: the new CI
  job `flatpak-lock-check` re-derives both with a hash-pinned resolver
  (`scripts/check_flatpak_locks.py`) and fails when a package, version or
  hash differs from what the inputs resolve to; the informational job
  `flatpak-lock-freshness` reports when a regeneration would pick up new
  releases. `build-flatpak.sh` works from its own directory, and the pin test
  additionally pins the project module's commands, the build options of
  every module and the runtime version CI installs. Still open: crates are
  downloaded at build time (not vendored), no vulnerability audit of the
  Rust or Flatpak dependencies, build tools remain in the app image, and no
  flatpak-builder run has validated the manifest yet.

- **Keyserver login prefers the refresh token and no longer stores the
  password silently** (gitlab#374, hardening; related to gitlab#354).
  `keyserver login` replayed the account password from a plaintext (0600)
  file on every login and re-saved it each time, although a refresh token
  was available. With no password given, a stored refresh token is used
  first (only against the selected server, and only when the server confirms
  it belongs to the named client id), the password is only the fallback,
  and the password is persisted only on explicit request
  (`remember_password` / `--remember-password`). The CLI handles the
  server's "password required" answer by prompting (or `--password-file`)
  instead of reporting a generic failure. Tests in the plugin's
  `test_password_login.py`.

- **Key material is held in wipeable buffers where it used to be zeroised in
  name only** (gitlab#329, hardening). `secure_memzero()` cannot clear an
  immutable `bytes` object, yet identity protection, the identity helpers, the
  PQC keystore and the PQC adapter passed `bytes` (or a throwaway
  `bytearray(bytes)` copy) to it, so Argon2-derived keys, the keystore master
  key, cached private keys and raw KEM shared secrets stayed in the heap. The
  KDF outputs, the keystore master key and key cache, the identity encryption
  keys and the shared-secret containers are now `bytearray`s wiped in
  `finally` blocks (the cache is wiped on `clear_cache()` and eviction, the
  master key on every wrong-password path), the secure heap zeroes a block
  before unlocking it, and the remaining unwipeable copies (library inputs
  that require `bytes`) are documented at the site. Tests:
  `test_zeroization_329.py`.

- **W-24 PQC data-cipher labels decrypt again on 1.4.x** (gitlab#380,
  github#225). The gitlab#356 fail-closed cipher dispatch refused the
  `threefish-512`/`threefish-1024`/`fernet`/`camellia` labels that the 1.4.x
  PQC writer itself still records over AES-GCM bytes (W-24), so files written
  by this line could not be decrypted by it. Those labels are now explicit
  aliases of AES-GCM here (with a note); unknown labels stay refused.

- **CI runner script: baseline selection survives expired artifacts**
  (gitlab#348). `scripts/ci_test_run.py` picked the newest successful `test`
  job and crashed when its junit artifact had expired, and once saved a JSON
  error body as a baseline. It now walks the candidates lazily newest-first
  (successful jobs, then failed ones that still carry a complete junit) and
  warns loudly when the baseline is a failed job, skips artifacts that are
  missing, oversized or not XML, validates `--baseline-file` and `--compare`
  inputs, accepts `--baseline-job <id>` (one baseline source at a time,
  positive ids only), lists the still-failing tests, and writes the after
  junit 0600.

- **liboqs signer objects holding a secret key are freed** (gitlab#369,
  hardening). `PQCSigner.generate_keypair` and the fourteen registry signature
  classes created an `oqs.Signature`, exported the secret key and never
  `free()`d it, so the binding's buffer with the raw private key stayed in
  memory for the process lifetime; the registry's sign path also "wiped" a
  throwaway copy of the key. Keypairs are now generated on a throwaway object
  that is freed (the long-lived registry object only verifies), size queries
  free their object too, the long-lived verifier objects can be closed
  (guarded, exactly once), the dead wipe is replaced by an honest comment, and the
  declared MAYO-5 public key size is corrected (5008 bytes).
  Tests: `test_liboqs_signer_lifetime_369.py`.

- **RF-1 payload decoding no longer depends on CPython's lenient base64**
  (gitlab#346). The non-streaming reader decoded the base64 payload with
  `base64.b64decode(validate=False)`, whose tolerance for stray bytes after
  the padded final quantum changed in CPython 3.13.x and made two format
  tests fail. `crypt_core.payload_decode()` now implements FORMAT.md §3.3
  explicitly (discard non-alphabet bytes, truncate after the quantum
  containing the first `=`, require a correctly padded final quantum, then
  strict decoding) and both decrypt paths use it; every existing format
  fixture decodes byte-identically. The clean-room decryptor implements the
  same rule, and FORMAT.md §3.3 carries a dated amendment naming the
  reference implementation and the (crafted-input-only) behaviour delta. Tests: `test_format_rf1_payload_decode_346.py`.

- **Built-in plugin trust is a per-line code fact** (gitlab#376). The plugin
  manager's built-in allow-list named `steganography` on both maintenance
  lines although that package ships on 1.4.x only, so on 1.5.x a directory
  planted under that name would have inherited built-in trust (no signature,
  AST or TOCTOU gate). The list now holds exactly the installed packages this line
  ships (`examples`, which is not a package, is no longer trusted), is matched by exact on-disk name (a variant casing is a different,
  untrusted directory) and is pinned against the shipped tree by tests
  instead of being probed from the plugins directory at run time. Tests:
  `test_plugin_builtin_allowlist_376.py`.

- **Keyserver plugin hardening residuals** (gitlab#354). The on-disk cache
  database and its directory are created 0600/0700, a pre-existing cache
  directory must be private (it is checked, never chmod'ed) and an existing
  file is inspected and tightened through a non-following descriptor (a
  planted symlink or a foreign-owned file is refused); `KeyserverConfig.validate()`
  checks server URLs (HTTPS, no credentials, query or fragment), numeric
  settings (type and range), pinning and paths in a sensible order, runs on
  load, before save and when the plugin starts; every server response body
  is bounded before it is parsed; tokens handed out by the server are validated (shape and length) before
  anything is persisted and the proof-of-possession challenge is validated
  before it is signed; fingerprints and
  registration ids are validated before they become URL path segments (wire
  format unchanged); login errors never echo the server body (the request
  carried the password); the registration polling loop fails fast on
  redirects and client errors. Tests:
  `plugins/keyserver/unittests/test_hardening_354.py`.

- **Asymmetric CLI residuals after gitlab#349** (gitlab#350). With an armored
  (`.asc`) input the derived output landed in `$TMPDIR` next to the dearmored
  temp copy and `--shred` shredded that copy instead of the input; `--overwrite`
  wrote the plaintext into the temp copy that exit cleanup then deleted. The
  original path is now recorded before the swap and used for the derived
  output, `--overwrite` and `--shred`. `--shred-passes` must be at least 1 on
  every parser (the shred helper clamps a smaller library value and warns);
  a failure in the post-processing after a successful asymmetric encryption
  is reported as such (the ciphertext is kept) instead of "encryption
  failed"; `--shred` when decrypting to the screen prints a note and keeps
  the input; the reserved output file (derived or explicit `-o`) is re-checked
  through an `O_NOFOLLOW` descriptor (regular, owned, empty) right before
  the asymmetric decryption writes it, and the core's distinct-destination
  write itself no longer follows a symbolic link to a regular file (a link
  to a stream such as `/dev/stdout` still works). `--shred-passes` is
  bounded to 1..100 and the de-armored temp copy is shredded too. Tests: `test_asymmetric_cli_residuals_350.py`.

- **Portable USB seal/unlock refuses a downgraded drive; shred edge cases**
  (gitlab#368, gitlab#369 item 3). The generated `crypt.py` derived the
  vault key from the security profile recorded in `data/.workspace`, a file
  outside the integrity manifest, so an evil maid could lower the recorded
  profile (and drop `config/hash_config.json`) to make the next `seal`
  derive at a weaker KDF setting. The helper now proves the derived key by
  opening `.integrity`; a wrong password or a missing/unreadable integrity
  file is refused before the vault is touched, and when the authenticated
  profile sealed inside disagrees with the marker the sealed one is used
  with a loud warning. `secure_shred_file` escapes every
  path and OS error it prints, can shred a file without owner-read
  permission (write-only descriptor, never a by-path chmod) and refuses a
  0000 file fail-closed. Tests: `test_usb_seal_profile_368.py`,
  `test_shred_edge_cases_368.py`.

- **Zeroization residuals after gitlab#329** (gitlab#379, hardening). The
  liboqs KEM shared secret was wrapped in `SecureBytes` only after the
  immutable copy had already been handed to the KDF, so the later "wipe"
  zeroed a throwaway; `PQCipher` now keeps the secret in a wipeable container
  from the moment liboqs returns it (also in the `decaps_cb` fallback, wiped
  even when the callback raises) and `PasswordWrapper` accepts that
  container instead of forcing another copy. `change-master-password` on the
  PQC keystore wipes every key it derived and restores the previous in-memory
  state when the re-load, re-encryption or save fails, and clears the
  plaintext key cache afterwards. `secure_memzero` no longer swallows
  `KeyboardInterrupt` (it finishes the wipe first), and the cached HSM pepper
  is a `SecureBytes`. Tests: `test_zeroization_379.py`.

- **`DEBUG=1` in the environment no longer switches on detailed errors and
  raw-exception passthrough** (gitlab#343, hardening). `get_debug_mode()`
  fell back to `os.environ["DEBUG"] == "1"`, and the SecureError message
  builder, the two `details` sites in `secure_error_handler` and
  `secure_memory` read the variable directly, so a `DEBUG=1` exported for an
  unrelated tool silently made this tool print failure causes and skip the
  error wrapping and timing jitter. `--debug` (`set_debug_mode(True)`) is now
  the only switch, and it also surfaces details in SecureError messages,
  which previously only the environment variable did; `reset_debug_mode()`
  added. `PYTEST_CURRENT_TEST` handling is unchanged. Tests:
  `test_debug_env_trigger_343.py`.

- **Cascade envelope DEK re-wrap no longer reuses every layer's (key, nonce)**
  (gitlab#319, ADVISORY 2026-45, GHSA-m6gc-3343-m4hc). A cascade envelope file
  wraps its random data key (DEK) under the same cipher chain as the payload;
  the cascade derives each layer's key *and nonce* from HKDF(wrap_key, salt),
  and the wrap used a fixed salt on the assumption that a DEK is wrapped once
  per password key. `add-recovery` / `remove-recovery` re-wrap the same DEK
  under the same password key with a different slot-count AAD, so two header
  versions of one file carried two AEAD outputs under identical (key, nonce)
  on every layer — enough for an attacker holding both to recover the layer
  authentication keys and forge a wrap for `dek_slot_count 0`, defeating the
  slot-stripping defense of ADVISORY 2026-44 for cascade envelopes (plain
  AES-GCM envelopes draw a random wrap nonce and were never affected). Every
  cascade wrap now draws its own random 32-byte salt, written as
  `encryption.cascade_wrap_salt` (excluded from the bulk AAD like
  `wrapped_dek`); `encrypt`, `rekey`, `add-recovery` and `remove-recovery`
  all redraw it. A file without the field is read with the legacy fixed salt;
  a file with the field never falls back to it, and a malformed field is
  rejected. Existing cascade envelope files are healed by their next `rekey`,
  `add-recovery` or `remove-recovery`. FORMAT.md 1.5.0 (§8.1 reader rule,
  §14.8 writer rule, §6.2 AAD exclusion); writer KAT wk16 regenerated; the
  pre-fix wk16 bytes are kept as a legacy fixture; on-disk `format_version`
  remains 14. Regression tests: `test_cascade_wrap_salt_319.py`.

- **Independent-path KDF entries with `rounds: 0` are rejected cleanly; USB
  copy filter covers raw test keys** (gitlab#307, security review of the
  FORMAT.md 1.2 change set). A crafted v14 header with an argon2 or randomx
  entry that is `enabled` with `rounds: 0` passed the schema and crashed
  `compute_kdf_independent` with an internal `UnboundLocalError`; both
  branches now raise `ValidationError` for non-integer or `< 1` rounds (the
  writer never produced such files — it failed the same way on encrypt), and
  FORMAT.md §5.1/§5.2 state that a reader MUST reject the entry. The USB
  project-copy filter's name-based second layer gains the `_private.bin`
  suffix so the raw test key shipped with the FORMAT.md 1.2 vectors is
  excluded at every depth, not only by the `unittests` directory rule. The
  clean-room decryptor example is pruned from the distribution and its
  intermediates dump is opt-in and mode 0600.

- **PQC decrypt no longer logs raw ciphertext-payload bytes at DEBUG level**
  (gitlab#304 security review, finding 4; hardening, no advisory):
  `PQCipher._decrypt_impl` logged the first 50 bytes of the encrypted payload
  at three sites (one of them unconditionally) and the first 20 bytes of the
  encapsulated key, all outside the `debug_secret()` redaction chokepoint.
  Plain `--debug` sets the root logger to DEBUG (and feeds the desktop GUI's
  persistent debug log), and for legacy TESTDATA-form payloads those bytes
  are plaintext. Every one of them is now logged only in debug mode and only
  as a redacted fingerprint. Pinned by `test_pqc_decrypt_debug_redaction_304.py`
  (behavioural test plus an AST scan of `pqc.py` that rejects any f-string
  field or logging/print argument that subscripts anything or references a
  secret-named value in any form, with only `len`/`type`/`debug_secret` and
  size-like identifiers exempt, so the sites a stub cannot reach and wrapped
  or whole-value dumps are covered too).

- **Plugin sandbox hardening: `__getattribute__`/getattr-alias traversal and
  the unguarded `os.posix_spawn`/`exec*`/`fork` primitives** (gitlab#302,
  GHSA-mfpv-pq4w-727m; CWE-693): closes several plugin sandbox-escape vectors a
  zero-capability plugin could use. The AST validator's dangerous-dunder
  blocklist omitted `__getattribute__`, so `object.__getattribute__(obj,
  "__mro__")` — a plain attribute access called with a string name — bypassed
  the check every other dangerous dunder relies on; the validator now flags
  `__getattribute__`/`__getattr__`, treats a dangerous attribute name written
  as a string literal as an escape (closing aliased `getattr`,
  `operator.attrgetter`, and dunder names inside collection literals), and
  taint-tracks `getattr` aliases so `f = getattr; f(o, name)` is analysed like
  a direct call. `operator` and `inspect` join the blocked-module list. The
  runtime process guard, which patched `subprocess.Popen`, `os.system`,
  `os.popen` and the eight `spawn*` names, now also blocks `os.posix_spawn`
  (what `subprocess` uses on POSIX), the `os.exec*` family, and
  `os.fork`/`os.forkpty`; its restore path is rewritten to be driven by the
  saved-state keys so it can never again drift out of sync with the block list.
  Pinned by `test_plugin_sandbox_getattribute_escape.py`. This is
  defense-in-depth behind the default `ENFORCE` signature policy (exploitation
  requires a signed-but-malicious/compromised plugin or a `warn`/`off` policy).
  **This is incremental hardening, not a full fix:** the sandbox is still
  escapable by a zero-capability plugin through the live `os`/`sys` module
  objects reachable via other stdlib modules (e.g. `posixpath.os`), tracked as
  a separate confidential issue (gitlab#303); gitlab#302 stays open and the
  advisory is withheld until that containment lands.

- **Pin-consistency blind spots closed** (gitlab#286, github#182): the
  flatpak manifest's liboqs-python install moves from the mutable `@0.12.0`
  tag to the commit SHA every other install surface already pins
  (gitlab#252, CWE-494), and the manifest joins the mutable-tag test's file
  list so the pattern cannot return. The lockfile guard additionally
  refuses ranged specifiers (`>=`, `<`, …) in the compiled lockfiles — the
  pre-gitlab#300 `cryptography>=50,<51` range was exactly the entry the
  flatpak pin-consistency check silently skipped, and ranges also break
  `--require-hashes` installs.

- **`remove-recovery` revokes exactly one slot, and over-long slot ids are
  revocable again** (gitlab#256, github#181; F5+F6 of the gitlab#254
  review): the removal filter dropped EVERY slot sharing an id, so a
  crafted file with N slots under one id turned the "revokes one slot"
  confirmation into N revocations — an ambiguous match is now refused with
  `ValidationError`, before the password is consumed. And because the
  credential-free listing truncates ids at 256 characters while removal
  matched the full stored value, a planted longer id was unrevocable
  through any documented interface — the `--json` listing now marks the
  truncation (`id_truncated: true`, added to the pinned `SLOT_DOC_KEYS`)
  and `remove-recovery` accepts the 256-character listed form when it
  uniquely identifies a slot (colliding prefixes refuse as ambiguous;
  passing the full id keeps working). Pinned by
  `test_remove_recovery_ambiguity_256.py`.

- **`--quick` sheds its deprecated defaults and becomes memory-hard**
  (gitlab#271, github#150): new `--quick` files use `aes-gcm-siv` instead
  of the deprecated `aes-ocb3` (matching the 1.5.x line and `--standard`'s
  cipher family — and no longer manufacturing files 1.5.x refuses to
  decrypt), and the quick KDF enables Argon2id with the "low" preset
  (time_cost 2, 32 MB, parallelism 2, 1 round) instead of the deprecated
  non-memory-hard PBKDF2(10k)+hash-rounds stack;
  `templates/quick.json` matches. Files previously written by `--quick`
  decrypt unchanged (algorithm and KDF config come from file metadata).
  Pinned by `test_quick_template_271.py`; verified by a real `--quick`
  encrypt/info/decrypt roundtrip.

- **Fully hash-pinned lockfiles with `--require-hashes` installs**
  (gitlab#300, github#179; completes review finding F3 from gitlab#285):
  `requirements-prod.txt` and `requirements-dev.txt` are regenerated with
  `pip-compile --generate-hashes`, every consumer of the lockfiles (the two
  CI jobs installing `requirements-prod.txt`, the static-analysis setup
  script) installs with `--require-hashes`, and
  `scripts/update_dependencies.sh` regenerates with `--generate-hashes` so
  future bumps keep the pins. `test_lockfile_hashes_300.py` guards both:
  every pinned entry must carry hashes (pip only enforces hash mode when
  hashes are present, so silently dropping them would downgrade installs
  without an error) and the refresh script must keep generating them. The
  loose `requirements.txt` stays range-based by design (dev convenience).

- **`requirements.txt` folds onto the hashed lockfile** (gitlab#301,
  github#180; completes gitlab#300): the last range-based install surface
  becomes a one-line include of `requirements-prod.txt`, so the documented
  `pip install -r requirements.txt` path is now a fully hash-verified
  install (pip enforces hash-checking through includes). The CI test jobs
  and the Docker base image install the prod lockfile directly with
  `--require-hashes`; a guard test pins that no version specifier may creep
  back into the pointer file, and the exact-pin consistency check now reads
  the lockfile chain instead. Development tooling lives in the hashed
  `requirements-dev.txt`.

- **Whirlpool no longer silently substitutes SHA-512, and six no-op hash
  options are refused** (gitlab#294, github#173; 1.4.x part of the
  2026-08-23 fail-closed audit): the sequential chain substituted SHA-512
  for Whirlpool when the module was missing — or even mid-chain on a
  Whirlpool error — with only a warning, deriving a different key than the
  metadata claims (the gitlab#288 fail-open class). Both paths now fail
  closed with `KeyDerivationError` when a key is derived for writing.
  Decryption reproduces the byte-exact legacy substitution on its own, with
  a warning, so files written that way keep decrypting (the environment
  variable `OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK`, which gated
  this during development, has no effect). Separately,
  `sha384`, `sha224`, `sha3-384`, `sha3-224`, `blake2s` and `shake128` have
  live CLI flags and are recorded into metadata but were **never executed by
  any derivation path on any release** — new encryption, `derive-password`,
  and USB creation now refuse them (`_reject_unapplied_hash_rounds` in
  `encrypt_file` plus the two CLI paths that bypass it); encryption with
  Whirlpool rounds is likewise refused while the module is missing. Decrypt
  and `verify-usb` keep ignoring recorded no-op rounds, which existing files
  depend on. Pinned by `test_hash_stage_fail_closed_294.py`.

- **Key derivation no longer depends on prior-call state, and encryption no
  longer depends on verbosity** (gitlab#289): on the 1.4.x line, the legacy
  PBKDF2 chain stage set the internal stretch flag only inside the loud
  display branch — so the SAME configuration derived DIFFERENT keys under
  `--quiet` vs normal output (through both the 100k fallback and the final
  key-encoding branch), and files only decrypted at the verbosity they were
  written with. ENCRYPTION is now verbosity-independent (always the
  normal-output variant), so no new divergent files can be written;
  DECRYPTION stays faithful to the pre-fix behavior by default — the
  variant follows verbosity, because existing files (including the
  project's own fixture corpus, which is quiet-written) require it — with a
  documented both-way override (`OPENSSL_ENCRYPT_LEGACY_QUIET_KDF_FALLBACK=1`
  forces the quiet-variant, `=0` the loud-variant) for cross-verbosity
  decryption; all variants are pinned byte-exact against pre-fix goldens.
  `KeyStretch` flags are also reset at `generate_key` entry on both lines —
  they were class-level state that leaked between calls in one process,
  silently changing a later derivation's fallback/encoding branch. Also made
  explicit: v4-structured metadata resolved `pbkdf2_iterations` to a
  boolean, so the stage always ran exactly ONE iteration regardless of the
  configured count — format-locked (every existing v4 file was written that
  way) and now explicit, with the "Applying True rounds" display corrected.
  New files are additionally **self-describing**: encryption records the
  flag variant in metadata (`kdf_config.kdf_flag_variant`), and decryption
  gives that record precedence over both the env override and verbosity —
  so files written from now on round-trip at ANY verbosity combination
  (pinned by an end-to-end matrix test), while old files keep the faithful
  verbosity-following default.
  The review pass extended coverage to every derivation surface: the
  ASYMMETRIC path (whose default config carries PBKDF2) now sets the
  decryption marker and records/reads the variant — pre-fix quiet asym
  files decrypt via the same override, and new asym files round-trip at
  any verbosity (pinned by a real-file matrix test); REKEY self-describes
  the new KEK's variant so rekeyed legacy files round-trip; the
  `derive-password` command explicitly pins its historical quiet-variant
  derivation so its externally consumed output stays byte-stable (golden
  test); encrypt-side v4-shape pbkdf2 configs are refused instead of
  silently running one iteration; crafted non-integer pbkdf2 rounds fail
  closed with `ValidationError`; and the recovery variable accepts
  1/true/yes and 0/false/no, warning loudly on anything else. Note: the
  `kind_action` class flag (600k-vs-legacy fallback selector) is
  unchanged in this pass and still process-ambient; it only matters in
  the already-rare dropped-KDF fallback and is tracked for a follow-up.
  Regression suite: `test_pbkdf2_kdf_quirks_289.py`.
- **Every legacy-chain KDF stage now fails closed** (gitlab#288, completing
  gitlab#287): Argon2, Balloon, Scrypt, and HKDF failures in `generate_key`'s
  sequential chain previously printed a fallback message and silently
  derived the key WITHOUT the configured stage, and a
  requested-but-unavailable stage was skipped with no message at all — the
  same weakened-key/metadata-mismatch hazard as the RandomX case, with far
  more reachable triggers (an OOM at a large Argon2 `memory_cost`, a
  missing `argon2-cffi`). All five stages share one handler: raise
  `KeyDerivationError`, with a quiet-proof error naming the recovery path
  and best-effort wiping of the wipeable intermediates (chained key, legacy
  seed buffer, per-round salts; immutable `bytes` copies remain the
  documented M10 residual) before the exception propagates. The recovery
  hatch is generalized to `OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=<stage>[,…]`
  (decrypt-only, explicit opt-in, per stage, documented in the README;
  `OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX=1` stays a working alias) and is
  pinned BYTE-EXACT against the pre-fix fail-open derivations by golden
  keys computed from the last fail-open commits of each line — all five
  stages, both failure and unavailability. A NEWLY derived persisted key can never
  come through the hatch: `_derive_envelope_kek` denies recovery by
  default and only explicit unwrap callers opt in, so the rekey
  fast-path's new-KEK (fresh salt) is always derived with the full
  recorded chain or refused (recovery-slot add/remove rewraps under the
  byte-identical unwrap KEK with the salt unchanged — no new weakening). The 1.4.x-only PBKDF2 iteration stage is
  outside this fix's scope (pre-existing, format-locked quirks tracked
  separately). Regression suite: `test_kdf_stages_fail_closed_288.py`.

- **Two latent defects the fail-open handlers had been hiding were surfaced
  and repaired** (gitlab#290): the legacy chain's HKDF stage NEVER ran — a
  function-local `HKDF` import in the Threefish branches shadowed the name
  for the whole function, so the stage died with `UnboundLocalError` on
  every invocation and the fail-open handler silently dropped it (on 1.4.x
  with a side effect: the stage rebound the encryption-algorithm local
  before dying, changing the final key encoding). The stage is repaired
  (new legacy-chain encrypts derive real HKDF); legacy hkdf files decrypt
  via the hatch, whose skip is placed exactly where the old stage died so
  the historical derivation — side effect included — is reproduced,
  golden-pinned. And deterministic config-class stage failures
  (`ValueError`/`TypeError`, e.g. a fixture-corpus v7 file recording
  scrypt `n=1`) now auto-reproduce the stage-dropped derivation on
  DECRYPT with a loud warning and no env var — the same parameters failed
  identically at encrypt time, so the drop is the file's only possible
  derivation; environmental failures stay fail-closed with the hatch.
- **The legacy key-derivation chain fails closed when a configured RandomX
  stage cannot run** (gitlab#287): `generate_key`'s sequential chain caught
  any RandomX failure, printed "continuing without RandomX", and derived
  the key WITHOUT the configured stage — weaker derivation than requested,
  and a key/metadata mismatch that can strand the file (a healthy host
  replaying the recorded rounds derives a different key). The sibling
  branch did the same when RandomX was requested but no binding was
  importable. Both now raise `KeyDerivationError` with a clear message.
  The branch was nearly unreachable while the abandoned PyPI binding died
  with SIGILL instead of raising; the project-owned bindings (gitlab#285)
  surface native failures as exceptions, making it load-bearing. The v14
  independent-XOR and parallel paths already propagated correctly (the
  independent path's unavailable-raise is aligned to `KeyDerivationError`
  as well). The confirmation review hardened the fix further: the raise
  paths now zeroize the chained partial key and XOR intermediates first;
  the failure log is sanitized (a crafted file's KDF config can no longer
  push escape sequences into the log); and a decrypt-only, explicit
  opt-in recovery hatch (`OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX=1`)
  reproduces the legacy stage-dropped derivation for files a pre-fix
  version wrote that way — such files are otherwise undecryptable by any
  code path; encryption never gets the hatch. The four sibling stages'
  fail-open fallbacks are tracked as gitlab#288.
  Regression-pinned by `test_randomx_fail_closed_287.py` (which now runs
  its branch guards on hosts without any RandomX binding).

- **CI builds and verifies `openssl-encrypt-randomx` artifacts**
  (gitlab#285): the test jobs build the bindings so their suite (including
  the vendored-tree integrity check) runs instead of skipping, and a new
  `randomx-wheel` job produces the wheel + sdist and asserts the official
  RandomX v1.1.10 vector against the PRODUCED wheel — a mis-flagged or
  fast-math-poisoned build would otherwise change KDF output silently.
  The job checks the vendored-tree sha256 manifest BEFORE building, uses
  no shared pip cache, and pins maturin; the sdist was verified to build
  standalone; PyPI upload remains a manual maintainer step whose recipe
  re-runs the same gates (documented in `randomx_native/README.md`).

- **Legacy remote-pepper blobs: named peppers re-sealed in place, and
  server-side downgrades to the weak wrap are refused** (gitlab#274,
  ADVISORY 2026-35 follow-up): 1.4.9 hardened the remote-pepper wrap on the
  write path (v2 Argon2id blob), but a pepper referenced by `--pepper-name`
  was only ever read, so the advisory's "re-encrypt to re-seal" mitigation
  never drained legacy blobs for named peppers — they stayed guessable at
  ~1 SHA-256 per password candidate on a hostile keyserver. Encrypting with
  a named pepper whose server blob is legacy now re-wraps it to v2 and
  pushes it back in place (non-fatal, warned, if the push fails). Legacy
  acceptance is no longer silent or permanent either: every legacy unwrap
  prints a loud deprecation warning, files record
  `encryption.pepper_wrap_version` at write time, and decrypt refuses a
  legacy-format blob for a file that recorded the v2 wrap — a server-side
  downgrade signature — unless `OPENSSL_ENCRYPT_ALLOW_LEGACY_PEPPER_WRAP=1`
  is set deliberately (mirroring the legacy-XOR escape-hatch precedent).
  The recorded version is validated as a plain int, so tampered metadata
  cannot crash the gate, and files without a recorded version (written by
  older releases) keep decrypting legacy blobs unchanged.
  Regression-pinned by `test_legacy_pepper_reseal_274.py` (10 tests).
  Legacy-wrap read support is planned for removal once blobs are drained.

- **`list-recovery --json` stdout payload re-pinned after the gitlab#278
  refactor** (gitlab#280, hardening): the #278 port moved the slot payload
  out of the whitelisted `print()` call into a `_slot_doc` builder, which
  broke the stdout-leak lint (the suite was red) and, more importantly, its
  pinned-payload property — a field later added inside the builder (e.g. a
  slot's `wrap` or `params.salt`) would no longer have tripped the lint on
  the credential-free listing. The payload is now pinned at the source: a
  module-level `SLOT_DOC_KEYS` allowlist that `_slot_doc` filters every
  document through (fail closed — unpinned keys are dropped, so growing the
  listing's output always requires a visible edit to the constant), with the
  lint whitelist updated to the new call text. The rendering boundary also
  re-validates the shamir K-of-N values as plain ints itself (bools
  excluded) in both the JSON and human views instead of trusting the core
  listing's validation — a future producer, second caller, or partial
  revert of the core check can no longer put an unsanitized header string
  into `--json` or a terminal line. Pinned by
  `test_stdout_payload_pinning_280.py` (allowlist contents, per-slot-type
  filtering incl. hostile credential-shaped fields, partial K-of-N pairs,
  non-int/bool K-of-N values on both views).

- **Crafted `dek_slots` container shapes now fail uniformly as
  `ValidationError` on all three readers** (gitlab#280, hardening):
  gitlab#278 gave `list_recovery_slots` container-shape validation, but
  `add_recovery_slots` and `remove_recovery_slot` read the same untrusted
  header structure and still surfaced raw internal `AttributeError`s for
  the same crafted files (a string `encryption` section, a string
  `dek_slots` whose iteration yields characters, a non-dict slot entry) —
  an internal-shape disclosure in the error string and an inconsistent
  failure mode for the same input. All three readers now share one
  validated accessor (`_validated_slot_container`), and the two write
  paths refuse a crafted container *before* the primary password is
  consumed (mirroring the gitlab#277 validate-before-credential rule).
  Pinned by `test_dek_slot_container_280.py`.

- **Shamir share-set `key_id` normalization in the listing** (gitlab#280,
  hardening): the type-native `params.shamir.key_id` now wins over a
  top-level `params.key_id` for shamir slots, so a crafted or stale
  top-level value cannot relabel a share set (e.g. to mimic a pqc
  recipient fingerprint), and an empty-string nested `key_id` is omitted
  exactly like on the top-level path instead of surfacing as `""` where
  the sibling yields `null`. Pinned by `TestShamirKeyIdNormalization` in
  `test_list_recovery_shamir_278.py`.

- **`list-recovery --json` carries an in-band unauthenticated-metadata
  marker** (gitlab#280): the human view already warns that the
  credential-free listing is unverified until decrypt, but the GUI — the
  stated consumer — reads `--json`, where a tampered header that
  under-reports N ("2 of 3" for a real 3-of-5 set) could lead a user to
  destroy shares they still need. The document now opens with
  `"metadata_authenticated": false` so a consumer can gate destructive
  advice on it (additive key; existing consumers reading `slots` are
  unaffected), and the top-level key set is test-pinned like the per-slot
  keys. The four recovery endpoints (`list-recovery`, `recover`,
  `add-recovery`, `remove-recovery`) also declare their JSON fields in the
  capabilities manifest `json_fields` (gitlab#281), so a GUI can discover
  `threshold`/`num_shares`/`metadata_authenticated` before relying on
  them. Pinned by `TestUnauthenticatedMarker` in
  `test_stdout_payload_pinning_280.py`. NOTE: schema addition must land
  identically on the 1.5.x line.

- **Credential-free `list-recovery` is bounded end to end** (gitlab#279,
  hardening): the listing path no longer lets an attacker-sized file
  dictate memory or output. `_read_envelope_file` gains a `header_only`
  mode used by the listing that reads the header in bounded chunks up to a
  2 MB cap (matching `_read_metadata_only`) instead of slurping the whole
  file — its docstring previously *claimed* an oversized-metadata guard
  that did not exist — and the full-read mode used by the slot write paths
  now enforces the same header cap; a deeply-nested JSON bomb
  (`RecursionError`) is normalized to `ValidationError` like every other
  parse failure. `list_recovery_slots` materializes at most
  `MAX_DEK_SLOTS + 1` slot summaries (the unlock paths refuse
  >`MAX_DEK_SLOTS` anyway, so a crafted multi-thousand-slot header
  amplified ~30x into memory for nothing), and `list-recovery` caps both
  views at `MAX_DEK_SLOTS`: the JSON document carries an explicit
  `truncated: true` marker (declared in the capabilities manifest) so a
  capped listing can never read as complete, and the human view prints a
  "showing the first 32" notice instead of flooding the terminal. Pinned
  by `test_list_recovery_caps_279.py`.

- **Confirmation-review follow-ups on the listing hardening batch**
  (gitlab#279/#280): the truncated human listing no longer presents the
  capped length as the file's slot count (it says "more than 32 recovery
  slot(s)"); the bare-document `--json` endpoints (four recovery commands
  and `identity list`) now record emission via `mark_emitted()`, so the
  dispatch guard against a second document after a post-print failure is
  real instead of inert; the `--json` top level is fail-closed through a
  pinned `LISTING_DOC_KEYS` exactly like the per-slot keys; the rendering
  boundary's K-of-N re-validation now defends the full
  `2 <= K <= N <= 255` invariant, not just the type; the decrypt/recover
  readers (`_recover_envelope_dek` and the decrypt-time recovery branch)
  use the shared container validation, so a crafted section can no longer
  push a raw `AttributeError` into `recover`'s JSON error document; the
  falsy/truthy asymmetry in the container check is gone (only None/absent
  and `{}` mean "no slots"); `RECOVERY_SLOTS.md` documents
  `metadata_authenticated` and `truncated`; and a second 1.5.x-produced
  golden (`shamir_keyid.enc`, from `add-recovery --add-shares 2-of-3`)
  pins the share-set `key_id` listing against real producer output.

- **Published package metadata no longer derives from the pip-compile
  lockfile** (gitlab#283): `setup.py` built `install_requires` by reading
  `requirements-prod.txt` line-by-line, which (a) let the aarch64 RandomX
  fork's direct-URL git requirement (gitlab#282) into `Requires-Dist` — PyPI
  rejects such uploads outright, and the fork would have become install-time
  trust baked into the published metadata of every aarch64 install — and
  (b) leaked pip-compile's indented `# via ...` comments into the metadata as
  invalid requirement strings. Dependencies are now declared explicitly in
  `setup.py` (RandomX from PyPI only, scoped `platform_machine != "aarch64"`
  where that build cannot import; arm64 pip users install the commit-pinned
  fork with the one-liner documented in the README), the dev/hsm extras parse
  their requirements files with comment- and URL-safe filtering, and a new
  metadata test suite pins the contract: every declared requirement parses as
  PEP 508, none is a direct URL, RandomX stays scoped off aarch64, and the
  declared set cannot drift from `requirements-prod.in`.

- **Flatpak: the aarch64 RandomX fork is confined to aarch64** (gitlab#284):
  the manifest installed the commit-pinned fork (gitlab#282) on every
  architecture, making a single-maintainer personal repository the source of
  a password-KDF stage on x86_64 builds that have a working PyPI package —
  and RandomX is not fail-loud against tampering, so that trust expansion
  carried real weight. RandomX now installs from PyPI in an
  `exclude-arches: ["aarch64"]` module and from the fork only in an
  `only-arches: ["aarch64"]` module, mirroring the requirements files'
  platform markers; new manifest tests pin that any git-sourced RandomX
  stays aarch64-only and that other arches get the PyPI pin.

- **Packaging-metadata follow-ups from the gitlab#283/#284 confirmation
  review**: the metadata test no longer leaves a rewritten
  `openssl_encrypt/version.py` behind (snapshot/restore, fixing a parallel
  test-run flake) and skips outside a repo checkout; the aarch64 RandomX
  fork's commit pin is now asserted identical across all six files that
  reference it (manifest, four requirements files, README) so a mutable ref
  or partial bump fails tests; `read_requirements()` strips inline comments
  and fails the build on an unexpected direct-URL requirement instead of
  silently dropping the dependency from an extra; and the dev extra
  subtracts on normalized package names, so drifted prod pins (e.g. the
  Windows-only whirlpool marker) no longer leak into `[dev]`.

### Fixed

- **CI: `test-fallback` is tied to the `test` job (gitlab#412)** — `when: on_failure` referred to every job of the earlier stages, so a failed `source-integrity-verify` started the slow fallback job (liboqs built from scratch) on every push to a feature branch while the `test` job itself was shown as skipped. The fallback now names `test` in `needs` and runs only when that job failed.
- **Streamed decryption: staged output is checked before it becomes the result (gitlab#405)** — the staged plaintext file is compared by identity before every further write and before it is installed. Only a regular file of the expected size with a single link is installed; a staged file that was replaced, moved away or hard-linked in the meantime is refused, and a copy that was moved away is reported so it can be removed.
- **Keyserver client and trust prompt details (gitlab#405)** — the request deadline now covers the TLS handshake and the request watchdog is disarmed before a connection goes back to the pool. Where the permissions of a credential or data directory cannot be checked (Windows without pywin32) every credential writer warns once. The key trust prompt takes the terminal settings before it prints its question; on Windows an unreadable key or an over-long answer counts as "not trusted".
- **Portable drive seal: changed files, unconfirmed writes and clean-up (gitlab#398)** — every file is read twice and both reads must give the same SHA-256; a file that changes, appears, grows or shrinks during the seal stops it with nothing sealed or removed. The drive writer reports whether content and rename were confirmed on the medium: when the vault write was not confirmed, the loose files and `config/salt.bin.previous` stay and a warning says so. A sealed file is hashed again and compared by identity before it is removed; what does not match stays and is named. The walk is bounded (256 levels, 1,000,000 entries), and a workspace larger than one vault can hold (2**31 - 1 bytes) is refused before it is read. The vault is the same single AES-256-GCM message as before; drives written by 1.4.9 unlock unchanged and the other way round.
- **Steganography: hiding is read back before the output is written (gitlab#388, gitlab#408)** — hiding returned the untouched cover on an internal error and the command reported success. The result is now extracted again and compared before anything is written, and the output file is written to a temporary file and renamed into place. 16-bit TIFF covers work with Pillow 13 and keep their byte order. Hiding in JPEG and WAV covers and in bilevel, 32-bit integer and floating-point TIFFs is refused with a message: data hidden in those by earlier releases could not be extracted. Extraction is unchanged; media written by 1.4.9 in the working formats is read as before.
- **Keystore: every key type a release could store loads again (gitlab#406)** — the keystore schema did not list `ml-kem-512` (and other names a key copied from a file header is stored under), so a keystore that received such a key was refused by every later load. The schema accepts the ML-KEM and kyber spellings of all three parameter sets, `ml-kem-N-chacha20` and the HQC, CROSS and MAYO names; affected keystores open again without any conversion. Before a save, the file about to be written is put through the checks of a load; if it would not load, nothing is written and the error names the key type.
- **Keystore tool: add-key, list-keys --json, stub commands (gitlab#404)** — `add-key` now generates an ML-KEM-512/768/1024 key pair, stores it under the keystore password and prints the generated key ID on stdout (the private key is never shown). `list-keys --json` writes its document to stdout. `import-key` and `export-key`, which only said that they are not implemented, are usage errors (exit 2) that name `import-qr` / `export-qr` and the Python API. `change-key-password --convert-key-to-separate` warns that the encrypt and decrypt commands cannot use a key with a password of its own.
- **`encrypt` accepts the streaming options again (gitlab#404)** — `--chunk-size`, `--no-streaming` and `--streaming-threshold` were read by the encrypt action but defined only on the legacy single parser, so every command line that used them ended in "unrecognized arguments". They are defined on the sub-command; `0` means the default, a value that is no valid size is refused before anything is encrypted (one error document under `--json`), and with `--for` or an input that is no regular file a note says that the options change nothing.
- **ML-KEM encryption without a place for the private key is refused (gitlab#410)** — `encrypt_file` with an ML-KEM algorithm and no `pqc_keypair` generated a pair and lost it; the header carried neither key and the call returned `True`. With `pqc_store_private_key` / `pqc_dual_encrypt_key` the pair is now generated before the header is built and the file decrypts; without either the call is refused before anything is written, as is a malformed pair. `encrypt --algorithm ml-kem-...` without `--pqc-store-key`, `--pqc-keyfile` or `--keystore` generated a key pair, discarded the private key and exited 0 (the warning was suppressed by `--quiet`); it is refused before the key generation. `encrypt_file_with_keystore` with dual encryption and a key ID but without the key pair of that keystore key is refused as well. Existing files are read as before.
- **Importing the package never prompts or builds** (gitlab#338). A
  missing liboqs is reported on stderr and the build script is named, not
  run. The unused `convert_metadata_v4_to_v3` is removed.

- **Refusals say why** (gitlab#403). A refused encryption request prints
  its reason without `--debug` and under `--quiet`: an option no reader
  honours, a hash or KDF stage that is never run, RandomX enabled but
  unavailable, Argon2 missing for the remote-pepper wrap. A downgraded
  remote-pepper blob and an unencrypted embedded PQC key are named too.
  Wrong-password and integrity failures, and a missing KDF dependency
  while decrypting, keep the generic text. Content that failed its
  integrity check is released before the error is raised.

- **The USB helper names an unknown sealed profile** (gitlab#381) instead
  of reporting a wrong password or tampering.

- **Keystore and keyfile messages** (gitlab#385). A missing argon2 package
  is no longer reported as a wrong keyfile password, the keystore keyfile
  reader warns about unencrypted keyfiles, and long values in keystore
  listings carry a short fingerprint when they are cut.

- **Keystore writes are serialised and atomic; the sub-commands accept the
  keystore options** (gitlab#382, gitlab#381). Two runs adding a key at the
  same time no longer lose one of the keys: writers take a lock
  (`<keystore>.lock`), the keystore is written through a unique temporary
  file and renamed into place, and a save over a keystore that another
  process changed in the meantime is refused. A symlinked keystore is
  updated at the link target. `encrypt --keystore-path` in the
  sub-command form was ignored and the file was encrypted to a key that
  was stored nowhere; `encrypt` and `decrypt` now accept
  `--keystore`/`--keystore-path`, `--keystore-password-file`,
  `--key-id` and `--dual-encrypt-key` there. Because of the added
  options the abbreviation `--keystore-pass` is ambiguous on the
  sub-commands; write `--keystore-password` in full. An encrypt run tries
  at most 8 dual-encrypted keystore keys with the file password and then
  adds a new key (name one with `--key-id`), asks for the keystore
  password once, and prints only fixed reasons when it aborts over the
  keystore.

- **`identity change-password` on a hardware-only identity is refused**
  (gitlab#339). It used to ask for two passphrases, ignore them and report
  success. Loading a keystore file that other users can read prints a
  warning (nothing is refused).

- **An unreadable `--keystore-password-file` is reported clearly**
  (gitlab#339). Under `--quiet` the run used to continue without a
  keystore password and fail later without saying why; it now prints the
  reason (never file content) and exits with status 1. Without `--quiet`
  the 1.5 line stops the same way, while the 1.4 line keeps the prompt
  that 1.4.9 fell back to, and a quiet decryption on the 1.4 line goes on
  with a warning as 1.4.9 went on silently. The other `--*-password-file` options of the
  keystore commands report a failure without quoting file content.

- **The version module names the same license as the package metadata**
  (gitlab#338). `openssl_encrypt.version` still said MIT; the project
  license is Hippocratic-3.0, as `setup.py` and the Flatpak metadata
  already state.

- **Files with Whirlpool rounds written on a system without the whirlpool
  module decrypt again without a setting** (1.4 line; gitlab#294 follow-up).
  Releases up to 1.4.9 put SHA-512 in place of a Whirlpool stage that
  could not run, on writing and on reading alike, so such a file decrypts
  only that way. Decryption does it again, with a warning that `--quiet`
  does not suppress; writing stays refused. A failed decryption of a file
  with an hkdf stage on the sequential key derivation now names
  `OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=hkdf` (releases up to 1.4.9 wrote
  those files with the stage skipped, and the failure looked like a wrong
  password). `derive-password` also keeps the 1.4.9 value when a stage's
  library is not installed (gitlab#401).
- **`derive-password` derives the values release 1.4.9 derived again**
  (gitlab#401). Release 1.4.9 dropped a failing key-derivation stage without
  a word; in `derive-password` that made `--enable-hkdf` a no-op (the stage
  always failed there) and likewise a stage whose parameters the KDF rejects
  (for example `--scrypt-n 1000`, not a power of two). The fail-closed
  changes of this release made the first derive a different value and the
  second an error. Both derive the 1.4.9 value again, with a warning that
  `--quiet` does not suppress and that names the stage that adds nothing.
  Only `derive-password`: encrypting stays fail-closed. Release 1.5.0 runs
  the hkdf stage (a different value) and refuses rejected parameters.
- **The writer no longer produces files that nothing can read** (gitlab#314,
  gitlab#309, gitlab#313). Five requests wrote a file every reader of this
  project rejects; they are refused before anything is written, or written
  in a readable form: `mayo-*` / `cross-*` / `hqc-*` hybrid algorithms (the
  readers accept them in the historical formats 5 and 6 only), a cascade
  request with an algorithm other than `cascade`, a cascade HKDF hash
  outside `sha256` / `sha384` / `sha512` / `sha3-256` / `blake2b`, and a
  streaming chunk size outside 1024 bytes to 64 MiB are refused; an explicit
  format version 12 for a file that is not streamed is written as the
  current format (with a note) instead of a format-12 file without its
  streaming block - which is how a rekey of a small format-12 file
  destroyed it. Reading is unchanged.
- **PQC keyfile unwrapping and the PQC data-cipher list have one
  implementation each** (gitlab#363, residuals of the gitlab#356/#357
  review). `keystore_utils.get_pqc_key_for_decryption` unwrapped a
  `--pqc-keyfile` with a hard-coded PBKDF2-HMAC-SHA256 (100 000 iterations)
  and ignored the keyfile's `key_kdf` descriptor: a keyfile written since
  gitlab#131 (Argon2id) silently yielded no key there. The derivation now
  lives in `modules/pqc_keyfile.py` and both that function and the CLI
  keyfile reader/writer use it — descriptor honoured, cost bounds checked
  before Argon2 runs, keyfiles without a descriptor still unwrap with the
  legacy KDF; a failed unwrap is reported (without details) instead of
  being silent. The branch is not reached by the command line (which has
  used the Argon2id reader since gitlab#131), only by callers of the
  function. The PQC data-cipher set is defined once
  (`pqc.PQC_DATA_CIPHERS`); the adapter's list, the refusal texts, both
  `--encryption-data` parsers and (on 1.5.x) the `info` compatibility gate
  derive from it (the command-line choices are unchanged). On 1.4.x the native
  `PQCipher` path additionally refuses an unknown data-cipher label instead
  of substituting AES-GCM (1.5.x has done so since gitlab#295).
  `keystore list-keys`, `keystore info` and `keystore set-default` escape
  terminal control characters in values read from the keystore file. A
  keyfile marked encrypted but lacking its salt is a failed unwrap there
  (its ciphertext used to be returned as the key). `pqc_keyfile.py` is on
  the protected-files list (effective with the next signed manifest).
- **`rounds` above 1 for scrypt, balloon and hkdf is refused on the
  independent-XOR key derivation instead of being recorded but never
  applied** (gitlab#337, the KDF analogue of gitlab#294). The default
  derivation runs each of these three stages exactly once and never reads
  `rounds`, yet the value was copied into the file's metadata (the CLI filled
  in 10, the paranoid template 100 / 5 / 50), claiming a work factor the key
  never received. `encrypt_file` now refuses an enabled entry with `rounds`
  above 1 on that path, naming the flag. On that path the CLI's implicit
  default records 1, an explicit `--scrypt-rounds`, `--balloon-rounds` or
  `--hkdf-rounds` above 1 is refused before anything is written or
  decrypted, and a template's larger value is recorded as 1 (with a note).
  Where the file is written on the sequential chain - `encrypt
  --use-xor-composition`, `encrypt --for`, and `rekey` of a format 7-10
  file that keeps its format - the value is a real loop and implicit,
  explicit and template rounds are applied exactly as before. Raise the
  stage's own cost parameters, or use `--argon2-rounds` /
  `--randomx-rounds`, for more work. Decryption is unchanged: every
  existing file derives the same key as before, and the command
  reconstructed from a file's metadata shows the one pass that was applied
  (and `--use-xor-composition` for a sequential file). `keystore
  create-usb` refuses such a configuration as well, instead of dropping to
  its hash-only fallback key for the drive manifest. The tk settings GUI no
  longer passes these three rounds options. The separate defect that the
  sequential chain's hkdf stage overwrites the cipher name before the final
  key encoding is NOT changed here (gitlab#386).
- **`rekey` writes the topology it is asked for, and the independent-path
  hkdf hash is recorded truthfully** (gitlab#387, follow-ups of gitlab#337).
  `rekey --use-xor-composition` asked for format 13 without a sequential
  mode, which is written on the independent path: the flag never produced
  the sequential chain, and a sequential format 13 file rekeyed with its
  format inherited (custom KDF options, `--quick` or `--template`; the
  default, `--standard` and `--paranoid` templates always write the latest
  format) silently became independent. `rekey_file` now resolves version
  and mode together; the flag writes the sequential chain and an inherited
  format 13 keeps the source's topology. The CLI hands the topology it
  prepared the KDF settings for to `rekey_file`, which refuses to write the
  other one (a source file swapped during the run). On the independent path
  the hkdf stage is always HKDF-SHA256, yet `--hkdf-algorithm` (sha512 in
  the paranoid template) was written to the file as if it had been used:
  new independent-path encryption refuses a value other than sha256, the
  CLI names the flag in its refusal and records sha256 for a template (with
  a note); the sequential chain honours the option as before - and now
  refuses a name it does not implement instead of silently running sha256 -
  and the command reconstructed from a file shows the hash that actually
  ran. The tk settings GUI no longer passes the option.
  `keystore create-usb`: when encrypting the drive's hash manifest failed
  for any reason, a second format took over - AES-GCM under a key derived
  from the hash stages alone, with no Argon2 or scrypt, in a layout the
  documented `decrypt hash_manifest.enc` cannot read. That fallback is
  removed; a drive whose manifest could not be created says so and keeps no
  manifest of an earlier run. Decryption
  is unchanged: existing files, whatever hkdf hash they record, derive the
  same key as before.
- **Residuals of gitlab#387: envelope rekey header, `create-usb` manifest**
  (gitlab#389). Rekeying an envelope file re-wraps its key and writes a new
  header around the unchanged ciphertext; that header copied the source's
  key-derivation settings as they were, so a file written before gitlab#337
  / gitlab#387 kept scrypt / balloon / hkdf `rounds` above 1 or an hkdf
  hash other than sha256 that the independent-XOR path never applied. The
  new header now records what the new key is derived with (`rounds` 1,
  `sha256`), with a note; the cost parameters that do apply are kept, and
  sequential files are copied unchanged (there the values are real).
  `keystore create-usb`: a drive whose hash manifest could not be created
  is now a failure (non-zero exit, JSON error) like a drive whose integrity
  file could not be created - it used to report success with only
  `manifest.created: false`; the incomplete drive stays in place. Library
  callers get scrypt / balloon / hkdf `rounds` above 1 and an hkdf hash
  other than sha256 (gitlab#337 / gitlab#387) rejected before anything is
  written. `hash_manifest.enc` and `VERIFY_INTEGRITY.md` are written to a
  new file that is renamed into place, so a symbolic link planted at either
  name on the drive is replaced, not followed (a linked parent directory
  still is). Errors of both `create-usb` commands are printed with control
  characters escaped. The command reconstructed
  from a sequential file whose hkdf hash name the chain does not implement
  shows `--hkdf-algorithm sha256` (what ran) and the recorded name only as
  a filtered comment.
- **Residuals of gitlab#389: `create-usb` writes, negative rounds, sequential
  hkdf rounds** (gitlab#390). `keystore create-usb` / `create-usb`: every
  file the creation writes (configuration, salt, encrypted keystore,
  workspace marker and README, integrity file, helper scripts, root autorun
  files, the copied executable and the project files next to the bundled
  library) now goes to a new file that is renamed into place, as the hash
  manifest already did - a symbolic link planted at one of those names on
  the drive is replaced, not followed, and no longer overwrites what it
  points to. The installation's directories (`openssl_encrypt_portable`,
  `config`, `data`, `logs`, `openssl_encrypt_lib`) must be real directories:
  a symbolic link or a file under one of these names is refused before
  anything is written. The autorun clash check also sees a dangling link.
  This covers what is on the drive when creation starts, not a process
  rearranging the drive while it runs. File modes are as before: scripts
  executable and documents readable subject to the umask, private files
  owner-only; a re-created drive gets them afresh (a mode changed by hand
  on an existing file is not kept). The help of the `keystore create-usb` rounds options says
  that values above 1 are refused.
  Negative scrypt / balloon / hkdf `rounds` are refused on the
  independent-XOR path like values above 1 (only 0, 1 or absent are a
  truthful record of a stage that runs once); the envelope re-wrap and the
  reconstructed command treat them the same way.
  Sequential chain (`--use-xor-composition`): an hkdf stage with more than
  one round failed at the second round with an internal type error
  (refusing to encrypt; no file was ever written that way). It now runs as
  FORMAT.md 5.5 specifies. Files with one hkdf round derive the same key as
  before.
- **Residuals of gitlab#390: sequential rounds below 1, drive salt file,
  junctions, vault extraction** (gitlab#391). Sequential key derivation
  (`--use-xor-composition`, `encrypt --for`, a rekey that keeps a sequential
  file): an enabled argon2 / balloon / scrypt / hkdf / randomx stage whose
  `rounds` is not an integer of at least 1 is refused when encrypting. With 0
  or a negative value the stage ran zero times while the file recorded it as
  enabled (for example `--enable-hkdf --hkdf-rounds 0`); existing files
  decrypt as before, and a rekey that only re-wraps an envelope file's key
  keeps a sequential source's record as it is. Portable drive: `config/salt.bin`
  is opened without following links, without blocking, and only as a regular
  file of at most 4096 bytes - `verify-usb` and the drive's workspace
  commands refuse anything else (a FIFO there used to hang them, a symbolic
  link supplied the salt from outside the drive) and `create-usb` replaces it
  with a fresh salt; an existing regular salt file is still reused on
  re-creation. Installation directories and entries seen by the integrity
  scan that are Windows junctions or other link-type reparse points are
  refused like symbolic links; this check could not be run on Windows here. The workspace
  vault is unpacked into new owner-only files renamed into place, so a link
  standing at a member's name is replaced instead of written through, and the
  sealed vault is no longer chmod-ed by path. FORMAT.md: writer rule for the
  sequential chain (an enabled stage carries `rounds` >= 1 or omits it) and
  worked vector 13.66 for an hkdf stage with three rounds, which the
  clean-room decryptor reads.
- **Residuals of gitlab#391 / gitlab#394: derive-password options that did
  nothing, drive salt on re-creation, drive file reads, rekey pre-flight**
  (gitlab#395).
  - `derive-password`: `--enable-argon2`, `--enable-scrypt`,
    `--enable-balloon` or `--enable-randomx` without the matching `--*-rounds`
    (and `--enable-hkdf --hkdf-rounds 0`) recorded zero rounds, so the stage
    never ran. On the 1.4 releases the value was then stretched by a PBKDF2
    fallback instead (100000 chained iterations; nothing at all for RandomX),
    a value no other command line produces. **Release 1.5.0 refuses** such a
    command line (it has no PBKDF2 chain and cannot derive that value);
    **release 1.4.10 keeps deriving the earlier value and prints a warning**
    that `--quiet` does not suppress. **Action:** move whatever such a value
    protects to one derived with `--*-rounds 1` or more, using 1.4.x.
  - `derive-password` and options it never applied (release 1.5.0 refuses
    them; release 1.4.10 warns and derives the same value as before):
    `--argon2-time`, `--argon2-memory`, `--argon2-hash-len`, `--argon2-type`,
    `--argon2-preset` (its Argon2 stage always runs as Argon2id, time cost 3,
    65536 KiB), `--balloon-hash-len`, `--kdf-rounds`, `--pbkdf2-iterations`,
    `--quick` / `--standard` / `--paranoid` / `--template`, and any stage
    option given without the stage's `--enable-*` flag. Removing the option
    keeps the derived value. The check runs before the password is asked for.
  - `keystore create-usb` onto an existing drive draws a fresh salt instead
    of adopting whatever `config/salt.bin` is there. Only when a
    `config/keystore.encrypted` of the earlier installation stays on the
    drive (no keystore passed) and opens with the given password is its salt
    kept; one that does not open stops the creation, naming the two ways out
    (pass the keystore, or remove the file), instead of being left without
    its salt. The new salt is written together with the files sealed under it.
  - On a drive, `config/hash_config.json`, `.integrity`, the workspace marker
    and the workspace vault are read through one reader that follows no
    symbolic link, does not block on a FIFO and bounds the size (the same
    one as the salt file since gitlab#391), in `verify-usb` and in the
    drive's own `crypt.py`.
  - Sealing the workspace enumerates without looking through symbolic links
    or Windows junctions, opens each file without following a link, and
    stops - before anything is written or removed - when a file cannot be
    read, instead of leaving it out of the vault.
  - `rekey_file` (API) refuses a key-derivation configuration the
    re-encryption would refuse before the old password is tried; the
    header-only rekey of an envelope file no longer re-emits a sequential
    header whose enabled stage never ran - the file is re-encrypted in full
    with the default derivation, and a note says so.
  - `--argon2-preset` together with `--quick` / `--standard` / `--paranoid` /
    `--template` prints that it is ignored instead of "Using Argon2 preset"
    (not with `encrypt --for`, which uses the options).
  Follow-ups: gitlab#396.
- **Residuals of gitlab#395: workspace vault on re-creation, seal walk,
  drive reads** (gitlab#396).
  - `keystore create-usb` onto a drive that already has
    `data/workspace.vault` replaced it with a seal of the loose files in
    `data/` - whatever the vault held was gone, without a word. The vault's
    files are now **carried over** into the new vault. That needs the old
    vault to open with the given password (and the drive's old salt); one
    that does not open stops the creation and names the way out (unlock it
    with the drive's `crypt.py`, save the files, remove the vault). A loose
    file with the name of a carried one is not sealed and stays on the drive.
  - The salt, the key and the new vault are prepared before the first file
    of the installation is replaced: a kept keystore or an old vault that
    does not open, or a loose file that cannot be read, leave the drive as it
    was. The new salt is written together with the vault.
  - Sealing walks the workspace by directory descriptor where the platform
    allows it (no gap between examining an entry and opening it, so a
    directory swapped for a link during the seal is not followed), and the
    directory that is sealed must itself not be a link. Elsewhere the walk
    goes by path with the checks of gitlab#395.
  - The workspace marker and the hash manifest read files of the drive
    through the bounded no-follow reader; the manifest no longer enumerates
    with `rglob`.
  - `crypt.py seal` left a file called `README.txt`, `.workspace` or
    `workspace.vault` in `data/unlocked/` out of the vault and then deleted
    it with the other loose files. Those names are now left out only in the
    directory the vault itself lives in.
  - If the new vault cannot be written (a full drive), the drive's previous
    salt is put back, so the old vault stays readable; the vault is written
    and synced like every other drive file, and a sync that fails (other
    than "not supported here") stops a drive file from being replaced.
  - The cleartext tar archive of a seal is encrypted from its own buffer and
    wiped (no immutable copy).
  - `encrypt --for` together with `--quick` / `--standard` / `--paranoid` /
    `--template` says that the template's key-derivation settings are not
    used there.
- **Residuals of gitlab#396: fail-closed drive key derivation, derive-password
  without a stretching stage, rekey and recovery slots, seal clean-up**
  (gitlab#397).
  - The portable drive's key derivation **fails closed**: when the configured
    hash/KDF chain raised (a missing module, a failing stage) the key was
    silently derived with PBKDF2 instead - a drive sealed, or probed, with
    less work than its configuration says. Creating a drive now fails in
    that case; PBKDF2 is used only where no hash configuration is given.
    Opening an existing drive differs by release: **1.4.10 keeps the
    stand-in** there, with a warning, so that a drive an earlier release
    created through that fallback still opens; **1.5.0 fails closed** when
    opening too (such a drive opens there only with
    `config/hash_config.json` taken out of the way).
  - `derive-password` without a password-stretching stage
    (`--enable-argon2` / `--enable-scrypt` / `--enable-balloon` /
    `--enable-randomx`) derives from hash rounds only, which does not slow
    down guessing the password. **Release 1.5.0 refuses** such a command
    line; **release 1.4.10 prints a warning** (also under `--quiet`) and
    derives the same value as before. `--enable-scrypt` without `--scrypt-n`
    ended in an internal error (releases up to 1.4.9 skipped the stage
    silently): release 1.5.0 refuses it with a message that asks for
    `--scrypt-n`; release 1.4.10 skips the stage as 1.4.9 did, derives the
    value 1.4.9 derived, and warns.
  - `rekey` of an envelope file that cannot take the header-only path
    (options that change the encryption or key derivation) re-encrypts the
    file in full; the result is not an envelope file and does not carry the
    source's recovery slots. That happened without a word. It now prints a
    note, and **refuses when the source has recovery slots** unless
    `--allow-drop-recovery` (API: `allow_drop_recovery=True`) confirms it -
    decided on the header, before the old password is tried. Add new slots
    afterwards with `add-recovery`.
  - The drive's `crypt.py seal` removed the whole `data/unlocked` directory
    after sealing, including what the seal had not taken (a file written
    or changed while it ran, a FIFO, a link). It now removes exactly the
    files that are in the vault as they were read, and the directories that
    became empty, and says how many entries stay.
  - Re-creation: a loose file gives way to a carried vault file also when
    only case (or Unicode form) tells the names apart; a drive file the hash
    manifest cannot read stops the creation instead of being left out of
    the manifest; a vault that cannot be opened because the salt file is not
    a regular file, the key derivation failed or memory ran out says so
    instead of blaming the password.
- **Residuals of gitlab#397: previous salt kept while a drive is re-created,
  seal and rekey details** (gitlab#398).
  - Re-creating a portable drive replaces the salt and the workspace vault
    one after the other. A run cut off in between (power, a pulled drive)
    left the old vault next to a salt it was not sealed under. The previous
    salt now stays on the drive (`config/salt.bin.previous`) until the new
    vault is in place; the next `create-usb` finds it, opens the old vault
    with it and carries the files over. The salt that opened the old vault
    is also the one that is put back when the new vault cannot be written.
  - The drive's `crypt.py seal` leaves a file that was written to while it
    was read - also when its size did not change (the vault could hold a mix
    of old and new content).
  - `rekey` on the command line always re-encrypts the file in full (it
    passes an algorithm and a key-derivation configuration of its own; see
    gitlab#400). A file with recovery slots is therefore refused unless
    `--allow-drop-recovery` is given - now before the output path is
    reserved and before any password is asked for, and said once.
  - `derive-password` on the 1.4 line: nothing that derived a value on
    1.4.9 is refused any more - options the action never applied and
    `--enable-scrypt` without `--scrypt-n` are reported with a warning and
    the value 1.4.9 derived is derived. Release 1.5.0 refuses them.
- **1.4.x: `--algorithm ml-kem-768-hybrid` (space-separated) works with the
  templates** (gitlab#383). The entry-point wrapper rewrote a
  space-separated `--algorithm ml-kem-N-hybrid` to the legacy
  `kyberN-hybrid` name, which the core refuses to encrypt with on some
  routes - `encrypt --algorithm ml-kem-768-hybrid --quick` failed with
  "Security validation check failed", while `--algorithm=ml-kem-768-hybrid`
  worked. Nothing is rewritten any more; both spellings take the same
  route. Decryption and the refusal of the legacy `kyber*` names for new
  encryption are unchanged.
- **1.4.x: a PQC hybrid file with an unknown data-cipher label decrypts
  again** (compatibility with 1.4.9). Releases up to 1.4.9 read a data-cipher
  label they did not know as AES-GCM (and wrote AES-GCM bytes under it), so
  such a file - written through the API - decrypted there. The fail-closed
  dispatch of gitlab#356 / gitlab#363 refused it on this line. Decryption
  takes such a label as AES-GCM again and prints a warning; the AEAD still
  authenticates the bytes. Encryption with an unknown label stays refused,
  now before anything is written. (Release 1.5 refuses the label on
  decryption too.)
- **1.4.x: PQC hybrid files are no longer written under a data-cipher name
  that is AES-GCM in disguise** (gitlab#315). The PQC hybrid writer of this
  line has no Threefish, Fernet or Camellia data cipher; with
  `--encryption-data threefish-512` (or `threefish-1024`, `fernet`,
  `camellia`) it encrypted with AES-256-GCM and recorded the requested name
  (WRITER_SPEC_RESOLUTION W-24) - a file that reads on 1.4.x only and whose
  header names a cipher that was not used. Such an encryption is now refused
  before anything is written; `--encryption-data aes-gcm` gives the same
  bytes under the right name. **Reading is unchanged:** every file written
  that way keeps decrypting on 1.4.x.
- **aes-siv is not written with a 32-byte key any more** (gitlab#311). With
  an explicit legacy format version 9 and scrypt or Balloon as the last
  key-derivation stage, the sequential chain yields 32 bytes and the file
  was encrypted with AES-128-SIV although aes-siv means a 64-byte key
  (AES-256-SIV) everywhere else. Such an encryption is refused; the default
  format and Argon2 as the last stage are not affected. Reading is unchanged
  (FORMAT.md 5.5): files written that way keep decrypting.
- **Sequential derivation with an hkdf stage: Fernet refused up front, the
  final transform specified** (gitlab#386). On the sequential chain an hkdf
  stage overwrites the variable that holds the cipher name, so the final key
  encoding does not take place and the key is the combined value itself.
  Every cipher works with that key except Fernet, whose encryption failed
  late with a generic error (`--use-xor-composition --enable-hkdf` with the
  default algorithm). That combination is now refused before anything is
  written, naming the ways out. The transform itself is **not changed**:
  correcting it would change the keys of existing files, so every existing
  file decrypts exactly as before. FORMAT.md 5.5 states the rule a reader
  has to reproduce (no Fernet encoding, no Threefish key expansion after an
  active sequential hkdf stage); §14.4 and WRITER_SPEC_RESOLUTION W-14e
  carry the writer rule.
- **Portable drive script printed `{expression}` text** (gitlab#395). The
  generated `crypt.py` kept doubled braces in eight messages, so it printed
  e.g. `{Path(input_file).name}` instead of the file name.
- **`keyserver logout`: remove the stored account password and refresh
  token, not only the access token** (gitlab#377). `clear-token` deleted the
  access token alone; a password stored with `--remember-password` and the
  refresh token stayed on disk with no command to remove them. New
  `keyserver logout` removes all three (`--keep-password` keeps the
  password): purely local, works with the plugin disabled, without
  `requests`, and with a configuration that can no longer be loaded (it then
  removes the files at the default locations). Each file is overwritten
  before it is unlinked; a symbolic link (dangling or not) is refused and
  its target kept; one failing step is exit 1 while the others still run;
  `--json` gives one document. `login` without `--remember-password` now
  removes a previously stored password (also one left in cleartext by a
  pre-gitlab#374 build) and says so. Credential paths in `config.json` must
  lie inside the plugin data directory (real paths, so no symlinked parent),
  be three different files and not name `config.json` or the cache — a
  tampered configuration can no longer aim `save_password`/`logout` at
  arbitrary files — and a group/world-writable `config.json` is warned
  about. When a refused configuration names credential files elsewhere
  (custom paths written by an older build), `logout` never touches them,
  lists each one that still exists and exits 1 instead of reporting
  success; an unparseable `config.json` yields a warning that custom
  locations could not be checked. Actions that need the network stack exit
  1 (JSON error in `--json` mode) when it is unavailable instead of
  returning silently. Tests: `test_keyserver_logout_377.py`.

- **OnlyKey challenge-response: private yubikey-manager symbols go through
  one guarded table** (gitlab#375, monitor). The plugin enumerates and opens
  the OnlyKey through HID helpers that are not public yubikey-manager API
  (`ykman.hid.*`, `OtpYubiKeyDevice`, the `PID.YKS_OTP` masquerade value).
  They are now listed once (`_YKMAN_PRIVATE_SYMBOLS`) and resolved through
  `_ykman_internal`, which refuses anything outside the table and turns a
  missing module or attribute into `OnlyKeyUnavailableError` naming the
  symbol and the install step — instead of an `ImportError` traceback, or of
  slot detection quietly reporting "no Challenge-Response slot" when the
  library is absent or incompatible. Identity protection reports it as
  `HSMNotAvailableError` with the same hint. A dependency bump that renames
  one of the symbols now fails `test_onlykey_ykman_symbols_375.py` where
  yubikey-manager is installed. No behaviour change with a working
  yubikey-manager 5.x.

- **`encrypt --keystore` produced files nothing could decrypt, and
  `--dual-encrypt-key` was silently dropped** (gitlab#325; the embedded-key
  bypass in that issue's title was closed by gitlab#357). On the monolithic
  parser (`-i FILE ... --keystore K encrypt`, the only one that exposes
  `--keystore`) both encrypt sites discarded the key pair returned by
  `auto_generate_pqc_key` and never loaded an explicit `--key-id`: a key was
  added to the keystore and its id recorded in the file, but the file was
  encrypted to the throw-away pair generated earlier, whose private key was
  stored nowhere. The run exited 0 and the file could not be decrypted, with
  or without the keystore. The file is now encrypted to the keystore entry it
  names (auto-generated, reused, or `--key-id`; the entry's algorithm and
  dual-encryption status must match the request), and decrypts through the
  keystore. Fail-closed changes that come with a working keystore path:
  `--dual-encrypt-key` used to be disabled with a warning whenever
  `args.password` was unset (always, when the password came from the
  environment or the prompt) while the file was still flagged dual — it is
  now applied with the real file password, or refused; an unusable keystore
  aborts instead of falling back to a throw-away key; `--pqc-store-key`
  (would embed the shared, long-lived keystore key in every file under that
  file's password alone), `--pqc-keyfile`, `--key-id` with
  `--auto-generate-key`, `--key-id` with a keystore file that does not
  exist, output to stdout, and every algorithm other than `ml-kem-*-hybrid`
  among the PQC ones (hqc, mayo, cross, `ml-kem-*-chacha20`) are refused
  together with `--keystore`, before a key file is written or the keystore
  is created; these aborts and "keystore not found" now exit 1 with
  the reason on stderr regardless of `--quiet` and leave no empty output file
  (they used to `return 1` into a discarded value, i.e. exit 0). The helper
  no longer writes the raw private key and `pqc_private_key_embedded` into
  `hash_config` (latent: the metadata builder dropped it). On decrypt,
  `get_pqc_key_for_decryption` reads the dual-encryption flag for every
  format >= 4 (it stopped at v6, so the gitlab#131 F18 mismatch gate was not
  reached for current files) and it and `extract_key_id_from_metadata` read
  `derivation_config.keystore_id` for every format >= 6 instead of taking the
  first UUID-shaped string in the header. `PQCKeystore.list_keys` reports
  `dual_encryption`; key selection skips entries that do not open (own key
  password, another file password) and adds a key instead. Note, unchanged
  by design: without `--dual-encrypt-key` the file password is not needed to
  decrypt a keystore-encrypted ML-KEM file — the keystore and its password
  are; encrypt now says so. Tests: `test_keystore_autogen_key_325.py`.
  On 1.4.x the monolithic parser is reached when an option only it knows
  (`--quick`, `--auto-create-keystore`, `--dual-encrypt-key`, ...) directly
  precedes `encrypt`; ML-KEM names arrive there rewritten to the legacy
  `kyberNNN-hybrid` spelling, which the keystore helpers treat as the same
  key type as an `ML-KEM-NNN` entry (same parameter set only).

- **Asymmetric CLI: `--overwrite --shred` destroyed the result, asymmetric
  `encrypt --shred` raised ImportError, and the default decrypt output name
  split the whole path** (gitlab#349, github#205). `decrypt --with-key ID
  -i f.enc --overwrite --shred` replaced `f.enc` in place with the plaintext
  and then shredded that same path, leaving neither ciphertext nor plaintext
  behind after a "decryption successful" message; asymmetric `encrypt
  --overwrite --shred` would have shredded the fresh ciphertext the same
  way, and asymmetric `encrypt --shred` imported a non-existent
  `crypt_utils.shred_file`, so success was reported, a traceback followed
  and the plaintext original stayed on disk. The same loss was reachable on
  every encrypt/decrypt path, symmetric included, through the supported
  same-file spelling `-i f -o f --shred`, which the symmetric paths'
  `not --overwrite` guard did not cover. All five shred sites now go through
  one helper: the shred is skipped when the input path holds the result
  (`--overwrite`, or `-o` naming the input by path, symlink or hardlink),
  and the skip is announced on stderr regardless of `--quiet`, since the
  previous contents were replaced via a new inode and were never wiped; a
  failed shred is reported regardless of `--quiet` as well. Without `-o`,
  the asymmetric decrypt output name was `input.rsplit(".", 1)[0]` on the
  whole path, so `/home/u/my.dir/file` wrote the plaintext to
  `/home/u/my`; it is now derived from the basename (strip `.enc`, else
  append `.dec`), settled before the passphrase prompt, and reserved
  atomically (`O_CREAT|O_EXCL|O_NOFOLLOW`, 0600) so an existing file, a
  dangling symlink or a race-planted entry refuses the run up front; the
  reservation is removed again if decryption fails. Tests:
  `test_asymmetric_shred_overwrite_349.py`.
- **Stdout-leak lint on 1.4.x scanned `docs/examples/` and had been red since
  the gitlab#319 port** (test only). `test_no_stdout_leaks` walked the whole
  package except `unittests/`, so the standalone conformance report printed
  by `docs/examples/cleanroom_decryptor.py` (three un-whitelisted `print`
  calls added with the gitlab#319 cleanroom update) failed the lint on this
  line. The walk now skips the `examples` directory, as the 1.5.x lint
  already did. Landed with gitlab#321 (5f7d7a56).
- **fido2 HSM plugin failed to import without the `fido2` package; HSM
  auto-load imported every plugin** (gitlab#342, github#197). The plugin
  guarded its `fido2` imports but used `CtapHidDevice` in method annotations,
  which Python evaluates at class definition, so a missing `fido2` produced
  `NameError: name 'CtapHidDevice' is not defined` instead of the plugin's
  own "FIDO2 library not available" message; `from __future__ import
  annotations` fixes it. `decrypt_file`'s HSM auto-load discovered and loaded
  EVERY plugin to find the one named in the file metadata (on 1.4.x that
  also re-registered the steganography plugin on each HSM decrypt, "already
  registered, replacing"); it now tries candidates under an `hsm/` directory
  first and stops at the first match, consulting other directories only when
  none matched. Re-registering the same plugin class through a second
  discovery path is now a debug-level no-op that keeps the live
  registration; a different class under an existing id still warns and
  replaces. Tests: `test_plugin_hsm_autoload_342.py`.

- **`check-argon2` reported "NOT AVAILABLE" while Argon2 worked** (gitlab#341).
  `check_argon2_support()` imported `argon2` only in its metadata-fallback
  branch, so whenever `importlib.metadata` knew the package the following
  `argon2.low_level` access raised `NameError`, swallowed by the blanket
  handler into `(False, None, [])`. The import now precedes the version lookup;
  a regression test pins the check to `ARGON2_AVAILABLE`.

- **Files encrypted before 1.3.5 with BLAKE3 hash rounds decrypt again**
  (gitlab#304, github#186; ported from 1.5.x commit 808693b1): releases 1.0.3
  through 1.3.3 (metadata `format_version` 3-6) stretched the password in a
  buffer of exactly password+salt length and truncated each 64-byte keyed
  BLAKE3 digest into it. 1.3.5 (commit 843ceb3d, "BLAKE3 Keyed Hashing
  Integration") enlarged that buffer to a zero-padded 64 bytes whenever
  BLAKE3 rounds are configured, without gating it by format version, which
  changed the first BLAKE3 round's input and made every earlier BLAKE3 file
  fail authentication on 1.3.5 and later, 1.4.x included. The 1.3.5 changelog
  claim that "BLAKE3 was not used before this bugfix" was wrong. The
  enlargement now applies only to `format_version >= 7`; legacy formats
  reproduce the exact-size behaviour and derive the original key. Formats
  below 7 are now read-only: `encrypt_file` refuses an explicit
  `format_version < 7` before any side effect (like the existing v8/v10 and
  future-version refusals), and `rekey` no longer passes an inherited legacy
  version through to the writer but upgrades the rekeyed file to the current
  write format (security review finding: a `rekey --blake3-rounds N` of a
  legacy file would otherwise have written a new file with the weakened
  truncated derivation). Every file the decrypt-side gate touches failed
  before, so no currently decryptable file changes, with two known residuals:
  1.3.4 already wrote `format_version` 7 with the exact-size buffer, so BLAKE3
  files from that single release remain unreadable (the version gate cannot
  tell them apart from 1.3.5 files); and a file that 1.3.5 through 1.4.9
  produced by rekeying a `format_version <= 6` file with BLAKE3 rounds (the
  inherit-version path above) carries the enlarged-buffer key at a legacy
  version and is unreadable now, as it is on 1.5.x. Also added the
  `ml-kem-512/768/1024-chacha20` algorithm names, implemented on this line, to
  the v5-v11 metadata schema allowlists (they were only listed in v13/v14), so
  older files using them are no longer rejected as "invalid file format"; v3
  and v4 are deliberately left out because those formats predate the
  per-file data-cipher field the chacha20 variants rely on. Regression tests:
  `test_blake3_legacy_buffer_304.py` (independent reference implementation of
  both buffer behaviours, boundary v6/v7, schema enum pins, encrypt refusal and
  rekey upgrade for legacy versions, the explicit-target rekey refusal and the
  validator bool guard) and the Flatpak-era
  corpus vectors in `test_pqc.py`: all five BLAKE3 vectors and one
  `ml-kem-512-chacha20` vector flip from expected-failure to passing; the two
  remaining `ml-kem-*-chacha20` entries are legacy PQC simulation payloads in
  a length form that `pqc.decrypt` cannot reach (the generic length branch
  shadows it), expected failures on 1.5.x too, and stay documented as such. Confirmation-review follow-ups:
  `rekey_file` validates an explicit `new_format_version` up front, before
  decrypting the input (non-int, below 7, the sequential-XOR 8/10, or above
  the latest write format are refused as `RekeyError`; previously
  `encrypt_file` refused them only after the full decrypt and a temp file);
  `SecureJSONValidator.validate_metadata` no longer lets a boolean or float
  look-alike `format_version` (`true == 1`, `1.0 == 1`) pass as a pre-schema
  document and rejects a non-object top level; and the v5 PQC fixture
  discovery for the wrong-data tests uses the same classifier as the
  decryption tests, so the Flatpak-era PQC vectors are covered there too.

- **Flathub changelog page: full regex escape when building the app-id
  matcher** (CodeQL js/incomplete-sanitization #395): `idPattern` in the
  static `flatpak/flathub/apps/assets/js/scripts.js` escaped only `.` before
  building a `RegExp` from the app id. The app id is a trusted constant (the
  two hardcoded `FLATPAK_APPS` keys), so there was no injection or ReDoS path,
  but the escape is now complete (`/[.*+?^${}()|[\]\\]/g`) so the helper is
  correct for any future id and the scanner alert is cleared. No behavior
  change for the current ids.

- **Install guidance shows the pinned-commit form** (gitlab#253,
  github#184; gitlab#252 finding 5): the printed liboqs/liboqs-python
  instructions in `setup.py` and `versions.py` no longer steer users toward
  the mutable `@<tag>` pattern the executing paths dropped — they show the
  immutable commit pins (with the tag as a comment) and point at
  `scripts/build_local_deps.sh`, and both files join the gitlab#252
  mutable-tag test's scan list (its pattern now also catches the
  `REQUIRED_`-prefixed placeholder spelling).

- **`verify-usb` no longer false-positives on runtime bytecode**
  (gitlab#243, github#183): the portable `crypt.py` wrapper suppresses
  bytecode for itself and every CLI subprocess it spawns
  (`sys.dont_write_bytecode` + `PYTHONDONTWRITEBYTECODE=1`), so first use
  never writes `__pycache__/*.pyc` outside the v2 integrity manifest —
  previously every used drive reported `integrity_ok=False`, training users
  to ignore the exact evil-maid signal the manifest exists to give. Drives
  already carrying cached bytecode still flag it (correctly, as added
  files); delete the `__pycache__` directories once. Pinned by
  `test_usb_no_bytecode_243.py`, including a behavioral check that the
  wrapper prologue prevents bytecode next to imported drive modules.

- **`setup.py` parses `--generate-hashes` lockfiles** (gitlab#300,
  github#179): pip-compile's hash mode writes each requirement as
  `name==ver \` with indented `--hash=` continuation lines; the extras
  reader skipped the option lines but left the trailing backslash on the
  requirement itself, so regenerated hashed lockfiles produced invalid
  Requires-Dist strings (caught by `test_install_requires_metadata.py`
  during the gitlab#300 regeneration). The continuation marker is now
  stripped; pinned by the new hashed-lockfile parser test.

- **RandomX binding selection is no longer fooled by namespace-package
  shadowing** (gitlab#299, github#178): in a source checkout without
  `openssl-encrypt-randomx` installed, `import randomx_native` succeeds as an
  empty namespace package resolving to the repo's `randomx_native/` Rust
  directory; the availability probes only tested import success (and their
  subprocess env propagates the parent's `sys.path`, so the probe child saw
  the same empty package), so the empty module was selected and the RandomX
  KDF crashed at first use with "module 'randomx_native' has no attribute
  'RandomX'". Probes now assert the `RandomX` class itself, and both the
  module-level selection and the registry KDF's per-call import validate the
  usable surface, falling through to the PyPI binding (or the documented
  registry error) instead. Pinned by
  `test_randomx_binding_shadowing_299.py`.

- **CI: the `test-fallback` job installs its build toolchain before pip**
  (gitlab#291, github#169): the job pip-installed `requirements.txt` as its
  first step, but on `python:3.13-slim` the pinned `RandomX` and
  `whirlpool-py311` packages ship no cp313 wheels, so pip built their sdists
  and failed with `g++` not found — the `build-essential` install only came
  afterwards. The `apt-get` toolchain step now runs first.

- **CI: the `test-fallback` job generates `version.py` like the `test` job
  does** (gitlab#292, github#171): the gitlab#273 fix (`python3 setup.py
  --version` generates the gitignored `openssl_encrypt/version.py`) was only
  applied to the `test` job, so the two `show-version-file --json` total-json
  tests failed in `test-fallback` — invisible until gitlab#291 let the job
  reach pytest at all.

- **RandomX now installs and works on aarch64** (gitlab#282, github#162):
  the RandomX PyPI binding (1.1.10.post3, `xloem/RandomX-Python` around
  `tevador/RandomX` v1.1.10) never links the ARM JIT assembly — its
  `setup.py` references `jit_compiler_a64_static.s` where the vendored
  file is `.S` — so the extension fails to import on every arm64 install
  (`undefined symbol: randomx_program_aarch64_cacheline_align_mask1`) and
  the RandomX KDF stage is unavailable there (the v11+ independent path
  correctly fails closed, so RandomX-configured files cannot be processed
  at all on arm64). Requirements now select a one-character-fixed fork
  (`jahlives/RandomX-Python@101d3e68`, pinned by commit) on
  `platform_machine == "aarch64"` while non-ARM platforms keep the PyPI
  package unchanged; the flatpak manifest installs from the fixed fork
  (identical on x86_64) so ARM flatpak builds work. Verified on
  Linux/aarch64: the extension builds and imports, and golden files
  encrypted on x86_64 decrypt correctly — the KDF output is
  architecture-independent, only the packaging was broken. An upstream
  fix has been proposed to the binding project.

- **Shamir listing pinned against real 1.5.x producer output**
  (gitlab#281, github#159): the gitlab#278 tests constructed the very
  header shape they then asserted on, so a layout mismatch with the actual
  1.5.x `build_shamir_slot` would have made the K-of-N listing a silent
  no-op on real files. The 1.5.x golden fixtures (`shamir.enc` +
  `shamir_share_{1,2,3}.json`) are now part of this line's corpus:
  `list_recovery_slots` is asserted to report 2-of-3 from the real file
  (the `params.shamir` nesting was verified against the 1.5.x builder),
  and the primary password still decrypts it here. `FORMAT.md`'s claim
  that a shamir slot stores "only `{threshold, num_shares}`" is corrected
  — the builder also stamps an optional share-set `key_id`.

- **`list-recovery --json` failures now answer with a JSON error
  document** (gitlab#281, github#159): the recovery dispatch handler
  printed `Error: ...` to stderr and exited without emitting any JSON —
  under `--json` a failed invocation produced empty stdout plus a bare
  exit code, exactly on the crafted-file inputs the gitlab#278/#279/#280
  hardening turned into clean `ValidationError`s. The handler now emits
  the standard error envelope on stdout in JSON mode (guarded against
  double emission; mirrors the 1.5.x gitlab#277 behavior); the human
  contract is unchanged. Pinned by `test_recovery_json_error_281.py`.

- **Streaming no longer silently writes undecryptable pepper/HSM files**
  (gitlab#275): the streaming encrypt path built its metadata without the
  plugin-reference fields the non-streaming path records (`pepper_plugin`,
  `pepper_name`, `hsm_plugin`, `hsm_slot_used`, `keystore_id`), so a file
  above the streaming threshold (10 MB default) encrypted with a remote
  pepper carried no pepper reference — decryption never fetched the pepper,
  derived a different key, and failed chunk authentication despite the
  correct password, with no warning at encrypt time. Discovered by the
  gitlab#274 security review and confirmed by an executed round-trip.
  Streamed files now record the same plugin metadata as non-streamed ones
  (including `pepper_wrap_version`, covered by both the raw-header chunk
  AAD and the envelope AAD), the legacy re-seal works on the streaming path
  too, and the `keystore_id` extraction is hoisted to a single site so the
  paths cannot drift again. Regression-pinned by
  `test_streaming_pepper_275.py` (7 tests, including a wrong-pepper
  negative and an envelope-streamed case). **Files already written by
  earlier releases with streaming + remote pepper remain undecryptable**
  (their AAD-bound header carries no pepper reference, so it cannot be
  patched); keep their plaintext sources — a decrypt-side recovery option
  is tracked in gitlab#275.

- **CI test job generates `version.py` before running the suite** (gitlab#273,
  github#152): `show-version-file --json` correctly reports an error when the
  generated `openssl_encrypt/version.py` (gitignored, produced from
  `version.py.template` by `setup.py`) is missing — but the CI `test` job never
  generated it, so the two total-json tests covering the command failed in CI
  while passing on any machine where the module had ever been generated.
  Previously masked by the gpg failures below. The job now runs
  `python3 setup.py --version` before the suite; no product code change.

- **gpg status-parsing tests no longer require an installed gpg, and CI runs
  the real-gpg integration tests** (gitlab#272, github#151): the
  `TestStatusParsing` class in `test_gpg_verify_revoked_expired_232.py` is
  documented as gpg-free (it drives `verify_detached` from crafted status
  output by mocking the gpg subprocess), but `verify_detached` resolves the
  gpg binary from the real system *before* the mocked call, so on any machine
  without gnupg all nine tests failed with `GpgUnavailableError` — this
  failed the `test` job on the v1.4.9 tag pipelines and blocked every
  downstream job, including the PyPI publish. The test helper now patches the
  resolver alongside the subprocess runner, and the CI `test` job installs
  gnupg so the `TestRealGpgIntegration` class actually runs on release
  pipelines instead of silently skipping.

- **README refreshed for the 1.4.9 release**: the stable-release pointer, the
  "What's New" section, and the release history now describe 1.4.9 (flagged as
  a security & maintenance release; the metainfo 1.4.9 `<release>` entry
  carries `urgency="high"` accordingly). A documentation-vs-code sweep also
  corrected long-stale content: the keystore CLI examples (the referenced
  `keystore_cli_main` module does not exist — real invocation is
  `python -m openssl_encrypt.modules.keystore_cli --keystore <path> <command>`,
  global options before the subcommand; verified by running them), the cascade
  example (`--cascade` takes no value — the list goes in
  `--algorithm "aes-256-gcm,chacha20-poly1305,xchacha20-poly1305"`),
  `shred --shred-passes`, `generate-password` (length is positional), the
  `--gui`/`--gui-legacy` launch commands, algorithm-registry counts (8 ciphers
  / 12 hashes / 6 KEMs / 14 signatures), the template table's real KDF stacks
  (quick = PBKDF2 100k + hash rounds, not Argon2), the "current format v9"
  leftover (v14 is current), "decrypt only" labels on deprecated algorithms
  that in fact still encrypt with a warning, the test-suite description
  (modularized, 4300+ tests), and several dead relative links into
  `openssl_encrypt/docs/`. The development-branch README additionally carries
  a "What's New in v1.4.10 (unreleased)" section tracking this line's
  in-development changes (GUI split, CLI-only Flatpak, uniform JSON output,
  capabilities manifest).

- **YubiKey touch prompt now reaches a GUI, not just the terminal** (gitlab#265):
  the Challenge-Response plugin wrote its "Touch your Yubikey" prompt only to the
  controlling terminal (`/dev/tty`), so an app that drives the CLI as a
  subprocess and captures stderr — the desktop GUI launched from a terminal —
  never saw it and could not tell the user to touch the key. When the prompt goes
  to a real terminal it is now also echoed on stderr (and flushed before the
  blocking Challenge-Response call), so a capturing GUI can surface a touch
  prompt too; the terminal behavior is unchanged and no key material or secret is
  emitted (the slot number is not secret).

## [1.4.9] - 2026-08-12

### Added

- **Desktop GUI: steganography extraction on the Decrypt tab**
  (gitlab#217): the Encrypt tab could hide encrypted data in cover media,
  but recovering it required the CLI — `decryptFromSteganography` had no
  caller. Pro-mode file decryption gains an "Extract from steganography"
  mode: cover-media picker (image/audio formats only — the video flags are
  dead CLI surface until gitlab#170 is decided, so they are not
  advertised), optional steganography password, bits-per-channel selector,
  wired through the existing asymmetric/integrity options. The extracted
  plaintext previews and saves like a normal decrypt.

- **PIV / PKCS#11 protection for `identity create`** (gitlab#218): `identity
  create` declared `--hsm-piv-slot`/`--hsm-pkcs11-lib`/`--hsm-biometric` but its
  `--hsm` choices excluded `piv` and the handler never read them — dead surface.
  `identity create --hsm piv` (password + PIV token) and `--hsm piv-only` (token
  only) now work: the PIV configuration (PKCS#11 module path, PIV key slot,
  biometric flag — none of them secret) is persisted with the identity, so it
  can be unlocked later without re-supplying the flags (no unlock subcommand
  takes them). The HSM-pepper length check now accepts the exact length the
  configured device returns (the PIV token's 32-byte HKDF pepper, the 20-byte
  Yubikey/OnlyKey HMAC-SHA1 response), and the Challenge-Response slot detection
  and touch prompt are correctly skipped for PIV (which authenticates with a
  PIN). Because the persisted PKCS#11 module path is loaded as native code at
  unlock, it is refused unless it resolves to a regular file in a standard
  module directory (`/usr/lib`, `/usr/lib64`, `/usr/local/lib`, `/lib`, …) or
  one listed in `OPENSSL_ENCRYPT_PKCS11_ALLOW` — so a tampered identity file
  from an untrusted store cannot make the tool `dlopen` an attacker-planted
  library. Existing Yubikey/OnlyKey identities are unaffected.

- **Machine-readable output for `analyze-security`, `smart-recommendations`
  and `telemetry status`** (gitlab#162): a GUI that renders a *misparsed*
  security readout is worse than one that renders none. `analyze-security`
  and `smart-recommendations get`/`quick` gain `--output-format {text,json}`,
  and `telemetry status` gains `--json`; each emits its document as JSON on
  stdout while the human report stays on stderr, matching the convention
  `analyze-config` / `check-password` / `telemetry show-pending` already use.
  The JSON documents carry only algorithm/config metadata, scores and advice
  text — no secrets (`telemetry status` exposes `has_api_key` as a boolean,
  not the key). Unblocks the GUI's analyze-security (P30), smart-recommendations
  (P33) and telemetry-state (P34) screens. `telemetry status --json` also lands
  on 1.5.x; `analyze-security`/`smart-recommendations` do not exist there.

- **`plugin pepper` management CLI** (gitlab#193): a subcommand group driving
  the existing remote-pepper plugin — `list` (stored peppers as JSON), `test`
  (mTLS connectivity probe from ad-hoc `--url`/cert flags), `setup-totp` /
  `verify-totp` (TOTP 2FA enrolment), and `configure-deadman` (the pepper
  dead-man's switch). This is the CLI surface the desktop GUI already called
  but that never existed, so wiring it also un-breaks those GUI controls. The
  TOTP shared secret and the one-time backup codes are the only secret
  payloads: they are emitted on stdout only (never stderr, which the GUI
  persists) and registered with the audit-log redactor, mirroring
  `generate-password --json`. `configure-deadman --interval`/`--grace-period`
  take whole days and are rejected below 1 (the switch auto-wipes all peppers
  on a missed check-in, so a zero/negative deadline must not be armable); the
  destructive `panic` operation is deliberately not exposed.

- **`plugin integrity` management CLI** (gitlab#194): `test` (mTLS probe),
  `stats` (verification statistics as JSON), and `verify --file-id
  --metadata-hash`. `verify` uses a deliberate four-outcome contract so a file
  the service never registered, or an unreachable service, can never be
  reported as a tamper alarm (the bug the removed GUI batch path had):
  distinct exit codes — 0 match, 1 mismatch, 3 not-found, 4 unreachable — and
  a JSON `outcome` field. Mismatch is keyed on the service's own violation
  signal; the not-found path stays cautious rather than reassuring, because
  the exact server response shape is a documented dependency (gitlab#194).

- **Desktop GUI: telemetry opt-out action in Settings** (gitlab#165 P34): a
  "Privacy & Telemetry" section (visible in both Simple and Pro mode) with a
  one-way "Disable telemetry and delete data" button. It is deliberately an
  action, not a two-way toggle — `telemetry status` has no machine-readable
  output (gitlab#162), so the GUI cannot reliably read the current state, and
  a toggle that can render the wrong state is worse than a button. The GUI
  shows its own confirmation enumerating what is destroyed (collection +
  background uploads stopped, pending events deleted, API key deleted) and
  that it is not a permanent setting, then invokes `telemetry opt-out
  --force` (the CLI's own prompt cannot be answered by a subprocess). A
  nonzero exit surfaces as an error rather than a false "data deleted".

  The other half of gitlab#165 — an `analyze-config` screen (P31) — is
  deliberately **not** built yet: `analyze-config` crashes on every
  invocation via the real CLI (`args.algorithm` back-filled to `None` →
  `TypeError`, gitlab#219) and, even once that is fixed, ignores most of the
  KDF/cipher parameters the user selects (gitlab#168). A screen built on it
  would show a crash or scores disconnected from the user's actual choices,
  so P31 is held until both land.

- **Desktop GUI: identity HSM touch and contact key-change controls**
  (gitlab#161 / github#77): the Create-identity dialog gains a "Show a touch
  reminder when this identity is used" switch (shown only when an HSM is
  selected, on by default), which maps to `identity create --no-touch` when
  turned off. The copy states plainly what the flag does and does not do —
  it records a reminder preference on the identity, but does not itself
  configure whether the key requires a physical button press (that is a
  hardware setting, e.g. `ykman`); the CLI help overstates this and the
  discrepancy is tracked in gitlab#218.

  The Import-contact flow now handles a TOFU key change safely: when the
  imported key differs from the pinned one, the CLI's non-interactive
  refusal is surfaced as a typed `IdentityKeyChangedError` (fingerprints
  parsed from stderr, constrained to colon-hex and the name to the identity
  charset, with equal fingerprints rejected, so a crafted contact name
  cannot forge the trust dialog). A two-phase confirmation shows the stored
  and imported fingerprints side by side with the man-in-the-middle framing
  before anything is replaced — only an explicit "Replace the pinned key"
  re-runs the import, and only then with `--allow-key-change --overwrite`
  together (the CLI needs both: the first passes the TOFU gate, the second
  the overwrite check). The displayed fingerprints/name and the error
  messages route through the GUI's display sanitizer. `--hsm-piv-slot` was
  evaluated and deliberately not wired: it is dead surface on `identity
  create` (argparse rejects `--hsm piv` there and the handler never reads
  it — gitlab#218).

- **`generate-password --json`** (gitlab#187 / github#104): the desktop GUI
  has always appended `--json` and parsed stdout as a JSON object, but the
  flag existed on no branch or release tag and the handler had no JSON path
  at all — so GUI password generation, and the Password Generator screen
  built on it, never worked. This is a JSON *mode*, not just a flag: the
  handler now emits one document on stdout in both character and diceware
  mode, carrying the fields the GUI reads (`password`, `entropy_bits`,
  `mode`, plus `strength`/`length` or `word_count`).

  The password is the payload on stdout and never reaches stderr in this
  mode: stderr is merged by `2>&1`, lands in scrollback and in the GUI's
  persistent debug log — the same reasoning applied to `encrypt --random`
  (gitlab#152). The on-screen countdown display is skipped rather than
  duplicated, and the generated password is registered with the audit-log
  redactor, whose shape heuristic would not otherwise match it.
  `ensure_ascii` is pinned, as for the other JSON channels.

  The character-mode policy check *warns* rather than rejecting, unlike the
  diceware gate which exits. Human mode shows that warning beside the
  password, but a machine caller reads stderr only on a non-zero exit, so
  the document carries `policy_valid` and `policy_warnings` instead of the
  verdict being lost. JSON is deliberately not stricter than the human
  path.

- **Lint: every argv the desktop GUI builds must parse against the real CLI
  parser** (gitlab#186 / github#103). Four times the GUI has emitted CLI
  surface that does not exist — `identity import --data/--alias`
  (gitlab#164), `identity list --json` (gitlab#183), `identity delete
  --contact` (gitlab#185), `generate-password --json` (gitlab#187) — each
  failing at argparse with exit 2 and each swallowed by the GUI into an
  empty result, so the feature simply never worked. Writing the widget does
  not verify the feature; only driving the real CLI does, and pytest never
  exercises the GUI.

  The lint reads `cli_service.dart`, extracts each call site's command path
  and flag literals, and checks them against the parser `build_subparser()`
  returns — the same object the CLI uses, not a reconstruction. (That
  required splitting the parser construction out of `create_subparser_main`,
  which built and immediately parsed `sys.argv`, so the surface it exposes
  could not be inspected.) Dart-interpolated literals are skipped rather
  than guessed at.

  Call sites that fail today are listed in a `KNOWN_BROKEN` registry, each
  naming its tracking issue, so the lint passes now but fails on anything
  new; companion tests assert that every entry is still genuinely broken and
  names an issue, so an exemption cannot outlive the bug it describes. It
  surfaced two more dead surfaces than the four already known: the GUI's
  pepper management and its keyserver/integrity connection tests call
  `plugin pepper`/`plugin keyserver`/`plugin integrity` subcommands that do
  not exist (gitlab#188) — `plugin` offers only `sign`, `trust-key` and
  `list-keys`.

  Review of the lint then found two more, in surface it had been blind to
  until its extractor was rewritten to cover the encrypt/decrypt paths:
  `--whirlpool-rounds`, which no subparser declares (gitlab#189), and
  `-a <algorithm>` in the steganography path, where `-a` is the short form
  of `--armor`, a boolean — so the cipher choice never reached the CLI and
  the command failed outright (gitlab#190). The latter is an *arity*
  defect, which a name-only model cannot see; the lint documents that gap
  rather than implying it covers it, as it documents that the
  command-preview builders are outside its anchor (gitlab#191).

- **Environment input path for the second password and the signer passphrase**
  (gitlab#154 / github#72, gitlab#159 / github#77): the keyed-hidden-mode
  second password and the `sign` signer-identity passphrase could be supplied
  only through a `getpass()` prompt, which reads `/dev/tty` — so neither the
  desktop GUI nor any CI caller could drive them at all, blocking GUI
  hidden-header support and the Sign screen. `OPENSSL_ENCRYPT_SECOND_PASSWORD`
  and `OPENSSL_ENCRYPT_SIGNER_PASSPHRASE` now carry them.

  Rather than a third and fourth private copy of the mechanism, the
  read-once-and-delete channel built for recovery slots (gitlab#144) is
  generalized into `modules/credential_env.py` and shared. Each variable is
  read once and removed from the environment immediately — including when a
  higher-priority source supersedes it — so it is not inherited by a later
  child process (several call sites run `subprocess.run()` with no `env=`); it
  is registered for audit-log redaction *before* the deletion, since in
  between it would match neither the live-environment check nor the
  fingerprint registry; a blank value is refused rather than falling through
  to a prompt a GUI subprocess could never answer; and the value is validated
  without being modified, so a credential set through one channel still opens
  through another.

  Neither variable can *enable* the feature it belongs to. This matters most
  for the second password: a non-`None` value there is what switches keyed
  hidden mode on, so a bare exported variable would otherwise write every file
  with a keyed hidden header the user never chose and cannot reproduce —
  readable by whoever planted it, and locking the user out of their own
  metadata. `--hidden-header` (or an explicit `--second-password*` form) must
  request the credential before the variable is read, and an HSM-only signer
  identity is never given a passphrase merely because a variable is set. The
  environment supplies a value; an explicit flag still selects the path.

  On the new environment channel a value containing a newline is refused
  rather than silently trimmed: the file-descriptor and prompt channels both
  stop at the first newline, so a trailing `\n` — exactly what passing a GUI
  text field's contents produces — would otherwise derive a different key from
  the same passphrase typed at the prompt, with no error at any point. The
  pre-existing `--second-password` flag deliberately keeps its exact byte
  semantics, so a file already encrypted with a newline-bearing value stays
  decryptable. `--second-password ""` now errors like a blank variable instead
  of falling through to a silently keyless header.
  `sign` with no passphrase and no terminal exits with an instruction naming
  the variable instead of a `getpass` traceback, and Ctrl-C at the prompt exits
  130 rather than being reported as a missing terminal. `encrypt --sign-with`
  uses the same variable and the same error handling — it signs with the same
  identity and was equally undriveable without a terminal.

  A variable that is set but not requested is now reported as a warning naming
  the variable (never its value) rather than dropped in silence: the help text
  points callers at it, so setting it and receiving a plain legacy-format file
  with cleartext metadata, at exit code 0 with no output, would be the worst
  possible outcome. `--second-password-fd` gained the same blank check as the
  other channels — an empty or EOF-closed descriptor previously yielded a
  silently *keyless* header for a caller who asked for a keyed one. Blank
  values are refused when encrypting but accepted when decrypting, so a file
  written by an earlier release with a whitespace-only value stays
  decryptable.
- **Desktop GUI: Verify Signature screen** (gitlab#158 / github#76): a new
  Pro-mode screen checks a detached signature against a file. Verification needs
  no password — it uses public keys, and trust comes from the local identity
  store, which refuses an unknown signer outright rather than reporting the file
  as merely unverified.

  The screen is built around not being misread. Three outcomes are kept
  visually distinct: a valid signature, an invalid one, and a check that could
  not be performed — the last shown as explicitly not a verdict. Naming an
  expected signer that the signature does not match is treated as a hard
  failure rather than an inability to check, since that is the strongest
  negative result available and it only arises when the user asked for it. A
  failed verification never attributes the file to a named person; it reports
  the claimed signer as unverified. Each algorithm component is listed so a
  failing one is not hidden by a passing one, with the caveat that component
  names come from the signature file and are not themselves signed
  (gitlab#160). The overall verdict is re-derived from the individual fields
  rather than trusted, so a truncated or inconsistent result cannot render as
  valid.

- **Desktop GUI: Batch Operations tab parity** (gitlab#155 / github#73): the
  Batch tab gains the HSM/YubiKey, remote-pepper and hash/KDF-chain controls the
  single-file Encrypt tab already had, and now sends them. Previously it passed
  no hash or KDF configuration and omitted HSM and pepper entirely, so batching
  silently used CLI defaults while the same files encrypted one at a time used
  whatever the user had configured — with nothing in the UI to show the
  difference.

  The hash and KDF panels were extracted from the Encrypt tab into a shared
  widget rather than duplicated, so the two surfaces cannot drift apart again.
  As on the Encrypt tab, that configuration is sent for symmetric encryption
  only: supplying it in asymmetric or cascade mode would take the CLI out of the
  branch that applies its built-in security template, and the panel is hidden in
  those modes so the interface never implies a setting applies where it is not
  sent.

- **Desktop GUI: Encrypt tab PQC key file and key-derivation controls**
  (gitlab#153 / github#71): the Encrypt tab's Advanced Options gain a field to
  load an existing post-quantum key file, an off-by-default switch for the
  legacy sequential key derivation, and a parallel key-derivation option with a
  worker count.

  The legacy switch is labelled as the downgrade it is: it pins the older
  format version 13, whose derived key is only as strong as the weakest step in
  the chain, which funnels wide-key ciphers through a narrower intermediate and
  omits the newer transcript binding. It is never the default.

  Three flags that plan items P16/P17 called for were deliberately **not**
  exposed, because on the GUI's code path they do nothing: `--keyring-store`
  and `--keyring-load` are gated on the `-p` value and the GUI passes the
  password through the environment, so the store never runs and prints nothing
  (gitlab#156) — offering it would invite a user to discard the only copy of a
  password that was never saved; and `--pqc-store-key` is already emitted
  unconditionally for every post-quantum algorithm, so a toggle could not turn
  it off (gitlab#157). Saving a new PQC key file is likewise unreachable
  without `--pqc-gen-key`, so the field loads only.

- **Desktop GUI: securely delete the source file after encrypting**
  (gitlab#151 / github#69): the Encrypt tab's Advanced Options gain an
  off-by-default switch that overwrites and deletes the original file once the
  encrypted copy has been written, with a selectable pass count. Every run is
  gated behind a confirmation naming the file and stating that the encrypted
  copy and its password become the only way back to the data.

  Implemented as a separate `shred` invocation after a successful encryption
  rather than by passing the CLI's own `--shred`: the GUI encrypts file-mode
  input by reading its text and passing it through a temporary file, so
  `--shred` would have wiped that temporary file instead of the user's source.
  The shred only runs once the encrypted output is confirmed written, never on
  a path where the encryption or the save failed.

- **Desktop GUI: Recovery Slots screen** (gitlab#145 / github#63): a new
  Pro-mode "Recovery" screen lists an envelope file's recovery slots, adds a
  generated recovery code or a recovery passphrase, removes a slot, and
  decrypts a file with a recovery credential when the password is unavailable.
  Every credential travels through the environment rather than the command
  line, and a generated code is written by the CLI to a private temporary file,
  shown once with copy-to-clipboard, and deleted — it is never placed on a
  stream or held in widget state. Removing a slot is gated behind an explicit
  confirmation naming the slot, since it irreversibly revokes that recovery
  path.

  Two GUI-side leaks found while building it are fixed with it: `CLIService`
  now defaults to **not** logging a command's stdout (it carries decrypted
  plaintext and generated credentials, so logging is opted into per call rather
  than opted out of), and the encrypt/decrypt error paths no longer write
  stdout to the debug log or embed it in the exception message — an error is
  precisely when stdout may hold a partially written secret.

- **`--json` output for the recovery-slot commands** (gitlab#146 / github#64):
  `list-recovery`, `recover`, `add-recovery` and `remove-recovery` gain a
  `--json` flag that emits a single JSON document on stdout *instead of* the
  human report, which otherwise goes to stderr as before. `list-recovery --json`
  reports every slot's `id`, `type` and full `key_id` (the human view truncates
  it to 16 characters for display; the value is bounded, since it comes from an
  untrusted file header). `add-recovery --json` reports the output path, the
  slot type, and which credential produced the slot — so a slot wrapped under a
  planted `$OPENSSL_ENCRYPT_ADD_RECOVERY_PASSPHRASE` is distinguishable from one
  the user typed. Previously the only way to read a slot list or a generated
  code was to scrape an unversioned human-readable stderr format.

  A generated recovery code is **never** written to stdout or stderr in JSON
  mode. It unwraps the file's key, so it is password-equivalent, and neither
  stream is safe for it: stdout is the conventional target of `> file` (created
  at the caller's umask) and is merged into stderr by `2>&1`, while stderr
  reaches terminal scrollback and log files. Instead, `--recovery-code-out PATH`
  has the tool write the code itself to a file it creates `0600` and refuses to
  overwrite, and the JSON carries only that path; `--add-code --json` without a
  destination is refused rather than silently withholding the credential. The
  code is written *before* the envelope is modified, so the credential cannot be
  lost to a failed write; if the slot write then fails, the code file is left
  in place and reported rather than deleted, since a failure does not prove the
  slot was not written and an orphan code opens nothing. Prerequisite for the
  desktop GUI Recovery Slots screen.

- **Recovery credentials can be supplied through the environment**
  (gitlab#144 / github#62): the recovery-slot commands previously accepted a
  recovery code only on the command line — where it is visible in the process
  list, and unlike `--password`/`--rekey-password` with no warning — while
  recovery passphrases were reachable only through a `getpass()` prompt that
  reads `/dev/tty`, so no non-interactive caller could drive them at all.
  Three env vars now carry these credentials: `OPENSSL_ENCRYPT_RECOVERY_CODE`
  and `OPENSSL_ENCRYPT_RECOVERY_PASSPHRASE` (to unlock, for `recover`,
  `add-recovery` and `remove-recovery`) and
  `OPENSSL_ENCRYPT_ADD_RECOVERY_PASSPHRASE` (the new passphrase for
  `add-recovery --add-passphrase`). Each is read once and deleted from the
  environment immediately — including when an explicit flag supersedes it — so
  it is not on the process list and is not inherited by a later child process
  (several call sites run `subprocess.run()` with no `env=`). `$CRYPT_PASSWORD`
  is now consumed on the same paths, closing a hygiene gap where the
  higher-value primary password outlived the lower-value recovery credentials.
  An explicit flag still selects *which* credential is used — an environment
  variable alone can never select the passphrase path, so a planted variable
  cannot silently wrap a file's key under an attacker-chosen passphrase — and
  `add-recovery` now names the credential source it used. Passing
  `--recovery-code` on the command line warns that it is visible in the process
  list (not silenced by `--quiet`). A blank or whitespace-only recovery
  passphrase is now refused from **either** channel — previously two Enter
  presses at the interactive prompt would wrap the file's key under an empty
  passphrase, and since a recovery slot is an additional wrapping of the same
  key, such a slot lets anyone unwrap the file. A blank environment value fails
  fast rather than falling through to a prompt a GUI subprocess could never
  answer, and passphrases are validated without being modified, so a slot added
  through one channel always opens through the other. Redaction of these values
  in the security audit log survives their removal from the environment,
  matched by an HMAC fingerprint under an ephemeral per-process key (never a
  bare hash, which would be an offline guessing oracle) — the existing check
  resolves the live environment and would otherwise never fire.
  `OPENSSL_ENCRYPT_REKEY_PASSWORD` is added to that list too, which it
  previously was not — though its own consumption site does not yet register
  the value, so its redaction still stops once consumed. Note that `unsetenv()`
  does not scrub the exec-time copy visible in
  `/proc/self/environ`, so this converts a world-readable `cmdline` leak into a
  same-uid residual rather than eliminating it entirely. Prerequisite for the
  desktop GUI Recovery Slots screen.

- **Desktop GUI: Rekey screen** (gitlab#142 / github#60): a new Pro-mode
  "Rekey" screen re-encrypts an existing file with a new password (and
  optionally a new algorithm) via the CLI `rekey` command, writing a new output
  file and leaving the original untouched. The old password is passed via
  `CRYPT_PASSWORD` and the new via `OPENSSL_ENCRYPT_REKEY_PASSWORD` (both
  environment variables the CLI deletes after reading — never on the process
  list or a temp file). This iteration changes password/algorithm only; full
  KDF/hash reconfiguration during rekey is not yet exposed.

- **Desktop GUI: live password-strength meter** (gitlab#141 / github#59): the
  Encrypt tab's password field now shows a live strength indicator (bar,
  category, entropy in bits, and weakness warnings) driven by the CLI
  `check-password --json` command. The password is passed on stdin (never as an
  argument) and the check is debounced to avoid spawning a CLI process per
  keystroke. Placed on the Encrypt tab only — where a password is being chosen;
  the Decrypt tab (entering an existing password) and the Password Generator
  (which already reports entropy/strength) intentionally omit it.

- **Desktop GUI: Secure Shred screen** (gitlab#140 / github#58): a new
  Pro-mode "Secure Shred" screen securely overwrites and deletes files (and
  directories, with a recursive toggle) via the CLI `shred` command, with a
  selectable pass count. Every run is gated behind a mandatory
  irreversible-action confirmation dialog listing the exact targets, and the
  UI blocks shredding a directory unless "recursive" is enabled (avoiding the
  CLI's stdin-less interactive prompt).

- **Desktop GUI: Password Generator screen** (gitlab#139 / github#57): a new
  Pro-mode "Password Gen" screen generates passwords via the CLI
  `generate-password --json` command in both **character** mode (length +
  lowercase/uppercase/digits/special toggles) and **diceware** passphrase mode
  (word count, separator, optional custom wordlist, force-small-wordlist). The
  generated password is shown with its entropy/strength and can be copied to
  the clipboard. Requires the CLI `generate-password --json` support
  (gitlab#138).

- **Desktop GUI: asymmetric-decryption controls in the Decrypt tab**
  (gitlab#137 / github#55): the Flutter desktop GUI can now decrypt files
  encrypted to an identity. The Decrypt tab's Advanced Options (Pro mode) expose
  a **decryption-identity** selector (`--with-key`) and, once an identity is
  chosen, a **verify-signature-from** selector (`--verify-from`) and a
  **skip-signature-verification** checkbox (`--no-verify`). These map to
  CLI flags that were already wired into the GUI's CLI service but had no
  widget setting them, so they were previously unreachable. Skipping signature
  verification is off by default and requires an explicit opt-in behind a clear
  warning; identity lists are de-duplicated and empty names skipped so a
  duplicate/blank identity name can no longer crash the tab.

### Removed

- **Dead video-steganography surface removed** (gitlab#170): the
  `--video-temporal-spread` flag and the entire "Video steganography options
  (MP4)" group on the `encrypt`/`decrypt` parsers had **no consumer anywhere**
  — the options dict handed to the steganography transport is built from a
  fixed key list, never `vars(args)`, so no video key ever reached the plugin —
  and there is no MP4/video backend at all (`_detect_media_format` returns
  UNKNOWN for video, raising `CoverMediaError`). MP4 was nonetheless advertised
  in the `--stego-hide`/`--stego-method` help text, and the desktop GUI emitted
  `--no-video-temporal-spread` (which argparse rejected, since the flag was
  `store_true, default=True` and had no negated form), so unticking that box
  failed the whole encrypt command. The flags, the MP4 help claims, and the
  GUI's Video Steganography Options panel (encrypt tab) are all removed; the
  argv lint's last `KNOWN_BROKEN` entry is now gone. Implementing real video
  steganography (backend + a self-describing payload header) is left as future
  work. 1.4.x only — steganography was removed wholesale on 1.5.x.

### Security

- **Recovery-slot presence is now authenticated — slots can no longer be
  stripped undetected** (gitlab#264, MEDIUM / CWE-354/347, ADVISORY 2026-44):
  envelope files exclude the recovery-slot fields (`dek_slots`/`dek_slots_mac`)
  from the bulk AEAD so slots can be managed without re-encrypting the payload,
  and the slot-set MAC was only verified when slots were present — so an
  attacker who could rewrite the header could delete both fields wholesale (no
  key needed) and the password decrypt path proceeded as if the file never had
  recovery slots, silently removing a recovery path the owner added. The DEK
  wrap is now AEAD-bound to a recovery-slot-count commitment
  (`encryption.dek_slot_count`, via `envelope.wrapped_dek_aad`): because the
  wrapped DEK cannot be recomputed without the password KEK and decrypt binds
  the count deterministically (no legacy fallback for files that carry the
  commitment), the slots can no longer be stripped, the count zeroed, or the
  file downgraded without the password unwrap failing closed. Decrypt also
  fails closed unless the present slot set matches the authenticated count (and,
  when non-zero, the DEK-keyed slot-set MAC verifies), on both the password and
  recovery-credential paths; `dek_slot_count` is excluded from the bulk AAD so
  slot add/remove stays an O(header) rewrite. **Behavior change:** managing
  recovery slots (`add-recovery`/`remove-recovery`) now requires the primary
  password — re-binding the wrapped key to the new count needs the password KEK,
  so a recovery credential alone can no longer add or remove slots. Both lines.
- **Portable USB workspace is now genuinely encrypted (was a false claim)**
  (gitlab#263, MEDIUM / CWE-311, ADVISORY 2026-43): the portable-USB creator
  branded the workspace as an "Encrypted USB Workspace" with "AES-256-GCM
  encryption", wrote a `.workspace` marker declaring `encrypted: true`, and set
  `auto_encrypt_workspace`/`secure_deletion_on_exit` true in the portable config
  — while `_create_encrypted_workspace` received the derived key and never used
  it, leaving `data/` in cleartext (a user who trusted the branding left files
  unencrypted on removable media). The derived key now seals the workspace into
  a real authenticated AES-256-GCM vault (`data/workspace.vault`, `nonce + ct`),
  created at USB-creation time; new `_seal_workspace_vault`/`_unlock_workspace_vault`
  and `crypt.py seal`/`unlock` commands re-encrypt/decrypt it, re-deriving the key
  on the target from the master password (via `CRYPT_PASSWORD`/prompt, never argv)
  plus the drive's stored salt and a **bounded, validated** `hash_config.json`
  (mirrors the integrity verifier — a tampered oversized/high-cost config is
  refused, not fed to the KDF). The vault temp is created `O_CREAT|O_EXCL|O_NOFOLLOW`
  `0600` with a random name and atomically renamed; the re-derived key and the
  cleartext archive buffer are zeroized after use. The marker/README and the
  `auto_encrypt_workspace`/`secure_deletion_on_exit` flags are now honest: loose
  files in the workspace are NOT encrypted until sealed, and removing unlocked
  plaintext is a plain delete (not a secure wipe, which is unreliable on flash).
  1.4.x and 1.5.x.
- **GUI writes decrypted output owner-only (0600), not world-readable 0644**
  (gitlab#260, MEDIUM / CWE-276, ADVISORY 2026-42): `FileManager.writeFileText`
  / `writeFileBytes` used Dart's `writeAsString`/`writeAsBytes`, creating the
  output at the umask (typically `0644`); the GUI decrypt path writes recovered
  plaintext through them, leaving it world-readable on a multi-user host (the CLI
  uses `0600`). The output file is now created owner-only *before* its content is
  written. Found by the 1.4.9 pre-release scan.

- **mTLS client private key no longer stored in plaintext preferences**
  (gitlab#259, MEDIUM / CWE-312, ADVISORY 2026-41): the GUI's "Client Cert + Key
  PEM" setting wrote the pasted PEM — including the client private key — into the
  world-readable (`0644`) `SharedPreferences` file in cleartext. The client
  cert+key PEM is now written to a dedicated `0600` file (under a `0700` dir) and
  only its path is stored in preferences; the dead `*ClientKeyPem` accessors and
  import entries are removed, and a startup migration relocates any legacy
  plaintext PEM and scrubs the removed keys. Rotate any key previously pasted
  into the GUI. Found by the 1.4.9 pre-release scan.

- **Steganography password no longer passed on the child command line**
  (gitlab#258, MEDIUM / CWE-214, ADVISORY 2026-40): the desktop GUI passed the
  stego password as `--stego-password` on the CLI's argv (visible in
  `/proc/<pid>/cmdline`) on both encrypt and decrypt, while the main password
  used `CRYPT_PASSWORD`. A `CRYPT_STEGO_PASSWORD` environment channel now carries
  it out of band: the GUI passes it in the child's environment (stripping any
  inherited value) and the CLI consumes it into `args.stego_password` when
  `--stego-password` is absent, reading and deleting the variable. 1.4.x only —
  the 1.5.x desktop GUI ships no steganography, so 1.5.0 has no vulnerable
  caller. Found by the 1.4.9 pre-release scan.

- **Desktop GUI escapes recovery-slot id/type in the removal dialog**
  (gitlab#254, MEDIUM / CWE-116, ADVISORY 2026-39): the recovery-slot manager
  rendered a slot's `id`/`type` from the file's unauthenticated
  `list-recovery --json` output with bare `Text(...)`, including in the
  irreversible-removal confirmation. A crafted file could embed bidi overrides or
  `U+2028`/`U+2029` (which Flutter treats as line breaks) to forge a line under
  the warning. `RecoverySlot.fromJson` now runs every displayed field through
  `InputValidator.sanitizeForDisplay`; the raw id is kept only for the
  `--slot-id` removal argument, and the removal dialog isolates and length-caps
  the untrusted value so it cannot push the warning off-screen. 1.4.x only (the
  1.5.x GUI does not ship the recovery-slot manager). Found by the 1.4.9
  pre-release scan.

- **liboqs / liboqs-python are built from pinned commit SHAs, not mutable tags**
  (gitlab#252, CWE-494): the PQC dependency build cloned liboqs from
  `--branch <tag>` and pip-installed liboqs-python from `@<tag>` with no
  integrity check, so a repointed upstream tag could build and load arbitrary
  post-quantum crypto code on the user's machine. All three build sites
  (`build_local_deps.sh`, `build_local_deps.ps1`, and the `install-dependencies`
  inline fallback in `crypt_cli.py`) now pin the exact commit — verifying the
  clone's `git rev-parse HEAD` against the pinned SHA and failing closed on
  mismatch, and installing liboqs-python from the commit SHA. Found by the 1.4.9
  pre-release scan.

- **D-Bus `Properties.Set` now authorizes the caller and validates the value**
  (gitlab#250, MEDIUM / CWE-862+CWE-20, ADVISORY 2026-38): every functional
  D-Bus method was polkit-gated, but `Properties.Set` was not and did no range
  check, so any local UID could set `MaxConcurrentOperations` to 0/negative on
  the system bus (wedging the concurrency gate into refusing every operation — a
  persistent DoS of the root daemon) or to a huge value (removing the limit),
  with no polkit prompt. `Set` now goes through the same fail-closed
  `_authorize_caller` gate under a dedicated `ch.rmrf.openssl_encrypt.configure`
  polkit action and rejects `MaxConcurrentOperations` outside `[1, 64]` and
  `DefaultTimeout` outside `[1, 86400]` with `InvalidArgs`, mutating nothing
  until every check passes. `Get`/`GetAll` stay unauthenticated (non-sensitive
  counts). 1.4.x only (the D-Bus service is removed on 1.5.x). Found by the
  1.4.9 pre-release scan.

- **`tools/list_keystore_keys.py` no longer requires the keystore password on
  argv** (gitlab#249, CWE-214): the helper script forced the keystore master
  password onto the command line (visible in `ps` / `/proc/<pid>/cmdline` /
  shell history). `--password` is now optional; the password is resolved from
  the flag (with a stderr exposure warning), then the `KEYSTORE_PASSWORD`
  environment variable, then an interactive `getpass` prompt — matching the
  keystore CLI convention. Dev-tool hardening (the script ships only in a source
  checkout), so no advisory. Found by the 1.4.9 pre-release scan.

- **Decrypt enforces a hard KDF time ceiling, not just a memory ceiling**
  (gitlab#247, MEDIUM / CWE-400, ADVISORY 2026-37): the pre-decryption cost
  estimator refused configs over an 8 GiB memory ceiling but only *warned* on
  time, so a crafted file with huge KDF iteration counts and tiny memory (e.g.
  `argon2 time_cost=2**31, memory_cost=8`) pinned a CPU core before the password
  was checked. A hard `HARD_TIME_CEILING_SECONDS` (120 s, ~30× the heaviest
  preset) is now enforced alongside the memory ceiling at every decrypt
  cost-gate via `enforce_time_ceiling()`, overridable with
  `--allow-high-kdf-cost`/interactive confirmation and independent of the
  `--quiet`/`--no-estimate` display flags. Found by the 1.4.9 pre-release scan.

- **Plaintext-hash confirmation oracle removed from the file header**
  (gitlab#245, MEDIUM / CWE-311, ADVISORY 2026-36): every file stored
  `hashes.original_hash = sha256(plaintext)` in its cleartext header — an
  unkeyed value readable without the password that let anyone holding the file
  confirm a guessed or brute-forced plaintext offline, and fingerprint identical
  plaintexts across files. It was redundant to the cipher's own authentication
  (AEAD tag / Fernet HMAC / Camellia encrypt-then-MAC / streaming trailer HMAC /
  v7 signed header). It is no longer written on any path and the metadata schemas
  no longer require it; decrypt stays tolerant of older files that still carry it
  (presence-guarded). Re-encrypt existing sensitive files to strip the oracle
  from their headers. Found by the 1.4.9 pre-release scan.

- **Remote pepper sealed with a salted, memory-hard wrap key** (gitlab#244,
  MEDIUM / CWE-916, ADVISORY 2026-35): the keyserver-stored pepper was wrapped
  under `HKDF-SHA256(password, salt=None)` (bare `SHA-256(password)` pre-v12)
  with no AAD, so a hostile server holding the blobs could precompute one
  fleet-wide table and guess the password at ~2 SHA-256/guess. New peppers now
  use a self-describing v2 blob (`OEPPWRP2` magic ‖ 16-byte per-blob salt ‖
  nonce ‖ AES-GCM) whose wrap key is `Argon2id(password, salt)` with fixed
  parameters encoded by the magic version (never read from the untrusted blob,
  avoiding a decrypt-time memory DoS) and the pepper name bound as AAD. Legacy
  blobs stay readable; a v2-sealed pepper cannot be opened by a pre-1.4.9
  client. Found by the 1.4.9 pre-release scan.

- **`verify-usb` flags symlinked path components as tampering** (gitlab#242,
  MEDIUM / CWE-59, ADVISORY 2026-34): the v2 added-file scan enumerated the
  drive with `Path.rglob("*")`, which never descends a symlinked directory and
  treats it as an ordinary entry (the hash side's `O_NOFOLLOW` binds only the
  final component). An evil-maid attacker could replace a tool-tree directory
  with a symlink to a copy holding the same files plus a planted
  `__pycache__/*.pyc`; the listed files hashed clean, the planted file was never
  enumerated, `added_files` stayed 0, and verify reported PASSED — code
  execution. The scan now uses `os.walk(..., followlinks=False)` and flags any
  symlinked directory or file as added, so a symlink-shrouded planted tree fails
  verification (legit installs contain no symlinks). Found by the 1.4.9
  pre-release scan.

- **Keyserver login/registration reject non-HTTPS and unconfigured servers**
  (gitlab#241, MEDIUM / CWE-319, ADVISORY 2026-33): `register()` enforced
  `https://` but `login()` and `register_with_email()` did not, and cert pinning
  only mounts for the https prefix, so an `http://` (or arbitrary non-configured)
  server URL leaked the `client_id` (which alone yields tokens), a stored
  password, and returned JWTs in cleartext. A shared validator now requires
  `https://` and membership of `config.servers`, applied by all three entry
  points before any request is built. Found by the 1.4.9 pre-release scan.

- **FLAC steganography bounds the untrusted `total_samples` field** (gitlab#240,
  MEDIUM / CWE-789, ADVISORY 2026-32): the 36-bit STREAMINFO `total_samples`
  drove `np.random.randint(size=(total_samples, channels))`; the only guard
  re-estimated above 100M samples, so a ~50-byte file declaring ~100M samples
  allocated ~800 MB plus a copy. `total_samples` is now bounded by what the
  audio payload could actually contain. Found by the 1.4.9 pre-release scan.

- **Multi-QR key import bounds the untrusted `total` field** (gitlab#239,
  MEDIUM / CWE-789, ADVISORY 2026-31): `_parse_multi_qr_data` took `total`
  verbatim from a QR payload and drove `set(range(1, total+1))`; two QR images
  declaring `total=10**12` hung `import-qr` until OOM. `part`/`total` are now
  validated as ints in 1..99 (the 99-chunk creation cap) before any range
  materialization. Found by the 1.4.9 pre-release scan.

- **D-Bus `EncryptFile` no longer derives keys without password stretching**
  (gitlab#228, HIGH / CWE-916, ADVISORY 2026-20 — **1.4.x only**, the D-Bus
  service is removed on 1.5.x): the D-Bus handler hand-built a `hash_config`
  with key names the key-derivation core does not read
  (`sha512_iterations`, `argon2_time_cost`, `enable_hkdf`, …), so no KDF and
  no hash rounds were ever enabled, and the always-non-empty dict also
  defeated the encryptor's STANDARD-template default — every file encrypted
  through the service was keyed by a single unstretched SHA-256 instead of
  Argon2id (t=3, m=64 MiB, p=4), making offline password guessing ~6-7
  orders of magnitude cheaper (silently, since `quiet=True` swallowed the
  core's warning). The D-Bus key-derivation config now lives in a dedicated,
  testable module that builds the structure the core actually consumes
  (starting from the STANDARD template) and **fails closed** — the handler
  refuses to encrypt when no hash rounds and no memory-hard/iterated KDF are
  enabled, so no client option combination can produce an unstretched key.
  Re-encrypt any files produced through the 1.4.x D-Bus service after
  upgrading. Found by the 1.4.9 pre-release security scan.

- **Decrypt auto-detection escapes and bounds the untrusted file header**
  (gitlab#237, MEDIUM / CWE-117, ADVISORY 2026-29): `detect_encryption_type`
  parsed the header with a bare `json.loads` and the "no matching identity"
  path printed each `recipient key_id` unescaped, so a crafted `key_id` could
  forge a Fingerprint line. The printed fingerprint is now escaped via
  `sanitize_for_display()`, the recipient list read from the header is capped,
  and the header is parsed through a size/depth/control-char-bounded security
  scan before `json.loads`. Found by the 1.4.9 pre-release security scan.

- **`verify-usb` escapes attacker-planted filenames** (gitlab#238, MEDIUM /
  CWE-117, ADVISORY 2026-30): the tampered/missing/added file lists are built
  from raw path names scanned off the untrusted drive (outside the authenticated
  manifest) and were printed under the FAILED banner with no
  `sanitize_for_display()`, so a planted filename could repaint a forged PASSED
  verdict. Every drive-derived name, and the error-path exception, are now
  escaped. Found by the 1.4.9 pre-release security scan.

- **`info` now escapes terminal control characters in untrusted metadata**
  (gitlab#236, MEDIUM / CWE-117, ADVISORY 2026-28): `print_file_info` printed
  metadata fields (algorithm, cipher_chain, layer ciphers, hkdf_hash, salt, KDF
  names/params, hashes, PQC public key, hsm_plugin, pepper_plugin/name, and —
  for crafted legacy files that bypass schema validation — mode/xor_mode/
  encrypted_at) to the terminal with no `sanitize_for_display()`, and `--json`
  emitted raw bytes via `ensure_ascii=False`. A crafted file's cursor-movement /
  erase-line / bidi bytes could repaint the info output, including forging a
  Fingerprint line. Every metadata-derived value is now escaped and the JSON
  output uses `ensure_ascii=True`. Found by the 1.4.9 pre-release security scan.

- **Legacy GUI no longer reads its KDF settings from a CWD-relative file**
  (gitlab#235, MEDIUM / CWE-426, ADVISORY 2026-27): `crypt_settings.py` defined
  `CONFIG_FILE` as `~/.crypt_settings.json` but then reassigned it to the bare
  relative name `crypt_settings.json`, so the legacy Tk GUI read/wrote whatever
  `crypt_settings.json` sat in the launch directory. A planted CWD config (all
  memory-hard KDFs off, one hash round) silently downgraded every file encrypted
  that session. The reassignment is removed (the config always resolves to the
  absolute per-user path), and `load_settings` now warns when the loaded config
  provides no memory-hard/iterated key stretching. Found by the 1.4.9
  pre-release security scan.

- **The `info` reconstructed-CLI block now shell-quotes untrusted metadata**
  (gitlab#234, MEDIUM / CWE-78, ADVISORY 2026-26): the "Reconstructed CLI"
  command that `info` prints interpolated attacker-controlled metadata fields
  (`pepper_name`, `hsm_plugin`, `algorithm`, `cipher_chain`, `hkdf.info`,
  `argon2.type`, `randomx.mode`, and numeric fields) into shell text with no
  quoting, so a `pepper_name` such as `work; curl … | sh #` ran attacker code
  when the user pasted the block. Every interpolated value now passes through
  `shlex.quote()`, so a crafted value stays a single shell token. Found by the
  1.4.9 pre-release security scan.

- **Pre-authentication resource-exhaustion hardening** (gitlab#233, MEDIUM /
  CWE-770/405/1284, ADVISORY 2026-25): several paths let a crafted file drive
  unbounded KDF cost past the pre-auth memory ceiling (gitlab#128), OOM-killing
  or wedging decrypt before the password is verified. Balloon `parallel_cost`
  (taken verbatim from the file) is now hard-capped in `balloon_m` and modeled
  by the decryption estimator (F9); the estimator now also folds in the
  `kdf_config` the executor actually consumes when it is shadowed inside
  `derivation_config.hash_config` (F28) or supplied via a legacy v1–v3
  `hash_config` (F29), so the memory ceiling sees those costs; and the recovery
  path caps the number of slots processed before any KDF runs, enforces the
  memory ceiling per slot, and the per-slot Argon2 memory cap is lowered to
  1 GiB (F16). Found by the 1.4.9 pre-release security scan.

- **Signature verification now rejects revoked and expired GPG keys**
  (gitlab#232, MEDIUM / CWE-347, ADVISORY 2026-24): `gpg_runner.verify_detached`
  — the single primitive behind plugin signatures (ENFORCE by default), the
  per-package `PLUGIN.manifest` and the source-integrity manifest — decided a
  signature was good from a `VALIDSIG`/`GOODSIG` status line alone, never
  inspecting the gpg exit status or the `REVKEYSIG`/`EXPKEYSIG`/`EXPSIG` lines.
  GnuPG emits `VALIDSIG` *alongside* `REVKEYSIG` for a cryptographically valid
  signature made by a revoked key, so a compromised-then-revoked signing key (or
  the project key after expiry) still got plugins accepted and executed.
  Verification now requires `GOODSIG` + `VALIDSIG`, fails closed on
  `REVKEYSIG`/`EXPKEYSIG`/`EXPSIG`/`ERRSIG`/`BADSIG` and on a non-zero gpg exit,
  and binds the expected-fingerprint check to `VALIDSIG`'s primary-key
  fingerprint rather than the possibly-subkey signing fingerprint. Found by the
  1.4.9 pre-release security scan.

- **Built-in plugin trust is now an allowlist, not a denylist** (gitlab#231,
  MEDIUM / CWE-347, ADVISORY 2026-23): `_is_builtin_plugin` treated every file
  under the package `plugins/` directory as a trusted built-in (skipping
  signature verification, the AST scan and the TOCTOU hash pin) *except* the
  three `user`/`community`/`official` subdirs — so a plugin dropped directly in
  `plugins/` (top-level `plugins/*.py`) or under any new/unknown subdirectory
  was trusted and `exec()`'d in the CLI process. `PLUGIN_DEVELOPMENT.md`
  directed third-party authors to `plugins/` (top-level), so following the docs
  bypassed the ENFORCE-by-default signature policy (arbitrary code execution
  from an unsigned plugin). Built-in trust is now an **allowlist** of the
  shipped plugin packages; top-level `plugins/*.py` and every unknown
  subdirectory go through the full signature + AST + hash-pin gate, and the docs
  now direct third-party plugins to `plugins/user`. Found by the 1.4.9
  pre-release security scan.

- **Identity loading now re-derives the fingerprint from the keys and fails
  closed on a mismatch** (gitlab#230, MEDIUM / CWE-345, ADVISORY 2026-22):
  `Identity.load` copied the `fingerprint` field verbatim from an untrusted
  `identity.json` and never re-derived it from the sibling public-key `.pem`
  files (only the import path did). Under the supplied-store threat model a
  store whose JSON claimed a genuine out-of-band-verified fingerprint but whose
  `.pem` files held attacker keys was indistinguishable from a real pinned
  contact: `identity show` printed the good fingerprint while
  `encrypt --for-identity` encapsulated to the attacker's key, signature
  verification printed "verified from: <legitimate fingerprint>" against the
  substituted signing key, and re-importing the real bundle raised no TOFU
  warning. `Identity.load` now calls `check_fingerprint_consistency()` and
  refuses to load an entry whose stored fingerprint does not match the public
  keys on disk (so `list_identities` skips and reports it), and the
  `add_identity` TOFU key-change check now compares the **recomputed**
  fingerprint on both sides so a substitution is detected from the actual keys.
  Found by the 1.4.9 pre-release security scan.

- **Decryption now refuses a file that embeds an unencrypted post-quantum
  private key** (gitlab#229, MEDIUM / CWE-287, ADVISORY 2026-21): `decrypt_file`
  adopted a PQC private key embedded in a file's own metadata verbatim whenever
  `pqc_key_encrypted` was false or absent (it defaults to `False`), and for
  mayo/cross/ML-KEM hybrids the bulk key derives *only* from that embedded key —
  so a crafted self-contained file decrypted under **any** password, printing
  "integrity verified" and writing attacker-chosen plaintext (the mayo/cross
  variant needs no liboqs). `decrypt_file` now **default-denies** any file whose
  metadata carries an embedded PQC private key that is not marked encrypted,
  *before* any key derivation runs, so no plaintext is produced; the legitimate
  encryptor never emits such a key, so no real file is affected. A trusted
  legacy file can still be read by passing the new
  `allow_unencrypted_pqc_key=True`. Found by the 1.4.9 pre-release security scan.

- **Dependency updates for published CVEs** (Dependabot; patched versions
  smoke-tested against the crypto/PQC/steganography suites, 794 tests green):
  - `pillow` 12.2.0 → 12.3.0 — 13 image-parsing CVEs (heap OOB writes in
    `RankFilter`/`paste`/`crop`/`ImageCmsTransform`, decompression-bomb DoS
    in the PDF/font/BDF/PCF readers, an mmap OOB read, a TGA-encoder heap
    disclosure, and a Windows-viewer command injection: CVE-2026-54058/
    54059/54060, 55379/55380, 55798, 59197/59198/59199/59200/59203/59204/
    59205). Directly relevant: the steganography plugin parses
    attacker-supplied cover images through Pillow.
  - `cryptography` 48.0.1 → 50.0.0 — CVE-2026-69247 (Bleichenbacher oracle
    in PKCS#7 EnvelopedData decryption). Not exercised by this project,
    which uses its own AEAD/KEM stack and only PKCS#7 *block padding*, never
    CMS EnvelopedData; bumped as hygiene.
  - dev-only: `nltk` 3.9.4 → 3.10.0 — CVE-2026-12061 (ReDoS), 12072/12074
    (path traversal in corpus readers), 12075 (DNS-rebinding SSRF filter
    bypass); not imported by the shipped package.
  - dev-only: `black` → 26.3.1 — CVE-2026-32274 (arbitrary file write via an
    unsanitized cache filename); dev-time formatter, coordinated with the
    `.pre-commit-config.yaml` rev (which had drifted to 23.12.1), and the
    tree was reformatted to match.
  The flatpak build manifest's `cryptography`/`Pillow` pins were bumped in
  lockstep (enforced by `test_flatpak_pin_consistency`).

- **Legacy `--parallel-kdf` dispatcher retired; every format now derives
  through the single component implementation** (gitlab#224, hardening — no
  user-relevant vulnerability, so no advisory): the parallel entry point kept
  its own multiprocessing copy of every KDF/hash component for v11/v12 files,
  and that duplication is where every parallel-vs-sequential divergence has
  lived (the M3 Argon2 rounds bug, the RandomX silent drop #71). Two live
  defects remained: the worker task list silently **omitted the whirlpool
  component** — so a v11 whirlpool config derived a different (weaker) key
  under `--parallel-kdf` than without it (silent key weakening on encrypt via
  the API; an `AuthenticationError` instead of a decrypt on the CLI) — and its
  balloon branch imported a module that never existed, so v11 balloon +
  `--parallel-kdf` always errored. `generate_key_independent_xor_parallel` now
  routes **all** format versions through
  `crypt_core.generate_key_independent_xor(parallel=True)` (the #220 thread
  pool, byte-identical to sequential by construction), retiring
  `_hash_worker`/`_kdf_worker` and the progress-queue machinery outright, so
  the two paths can never drift again. Whirlpool participates in the pool,
  balloon works under `--parallel-kdf`, and the all-empty-config handling now
  lives in the shared path: a parallel request is refused (the retired
  dispatcher's contract), the sequential path keeps deriving for API
  compatibility but now warns that the key is a single unstretched hash
  (previously the check was unreachable and it proceeded silently), and
  decryption metadata is fully exempt so any legacy file stays readable.
  The Python 3.13 whirlpool loader also registers the extension in
  `sys.modules`, so the component's lazy import agrees with
  `WHIRLPOOL_AVAILABLE` instead of failing after the capability check passed.
  Compatibility note (M3 precedent): a v11 whirlpool file encrypted **with**
  `--parallel-kdf` by ≤1.4.7 got the dropped-component key baked in and only
  decrypted with the flag; such quirk files (whirlpool explicitly enabled AND
  parallel encrypt) lose that accidental decrypt path — the recorded KDF
  config is now honored exactly.

- **Parallel-KDF thread-pool hardening** (gitlab#224, hardening — no
  user-relevant vulnerability, so no advisory): the #220 pool defaulted to one
  worker per component (up to 13 threads) regardless of cores; it now honors
  the `--kdf-workers` contract ("max: CPU count") — capped at the CPU count,
  the component count, **and** the largest count whose worst-case co-resident
  memory-hard components stay within the 8 GiB decrypt safety ceiling
  (concurrency turns peak KDF memory from max(components) into a sum, and the
  encrypt path had no ceiling check of its own — a custom high-memory config
  could previously be encrypted above the ceiling and then be refused by
  `decrypt --parallel-kdf`'s summed-estimate enforcement). Per-component
  memory comes from the same estimator the decrypt ceiling uses, so encrypt
  and decrypt agree on what a config costs; an unparseable config estimates
  as over-ceiling and degrades toward sequential execution. Abort handling:
  Ctrl-C while deriving no longer gets captured as a component failure — it
  previously made the pool drain **every** remaining component (minutes of
  apparent hang for expensive configs, and a second Ctrl-C then bypassed the
  error-path zeroization sweep); the abort now propagates immediately,
  cancels unstarted components and deterministically wipes the already-
  collected component buffers — including results that finished but were
  never retrieved. (Honesty note: a component already running in a worker
  thread cannot be cancelled mid-KDF, so the *process* still waits for the
  slowest in-flight component before exiting; its buffer is wiped when it
  completes.) When several components fail, the non-first failures are now
  logged (labels and exception text only) instead of silently vanishing
  behind the first. The decrypt-side ceiling now enforces the same
  worst-case *co-resident* sum the encrypt clamp guarantees (sum of the
  worker-count largest components) instead of the sum of all components,
  which refused legitimately-produced files with more than two memory-hard
  components; and whirlpool derivation falls back to the `pywhirlpool`
  interface when only that package is installed, matching the legacy chain
  instead of failing closed on a capability the probe reported as present.

- **Secret-redaction follow-ups from the #144 review** (gitlab#147), four
  hardening fixes (no user-relevant vulnerability, so no advisory):
  - Strict UTF-8 encodes on secret material could leak a byte through a
    `UnicodeEncodeError` message (which embeds the offending character and its
    offset), printed verbatim by the generic CLI handler outside the
    `debug_secret()` chokepoint. The `debug_secret` chokepoint, the rekey
    password encode, and the recovery `_passphrase_kek` encode now use
    `surrogateescape` (round-tripping the non-UTF-8 bytes `os.environ`/argv
    already decoded that way) and refuse the residual lone-high-surrogate case
    with a value-free error instead of echoing bytes.
  - `security_logger._value_looks_secret` could itself raise from inside log
    scrubbing on a lone-surrogate value, propagating into the operation being
    logged; it now fails closed (treats an unencodable value as secret).
  - Secret environment variables (`CRYPT_PASSWORD`, `OPENSSL_ENCRYPT_PASSWORD`,
    `OPENSSL_ENCRYPT_REKEY_PASSWORD`) were deleted without first registering
    their fingerprint, so redaction went inert the moment the variable was
    removed — a later `log_event` could then write the value unredacted. Every
    such site now registers before deleting.
  - `-p/--password` on `add-recovery`/`remove-recovery` now warns that it is
    visible in the world-readable process list, matching `--recovery-code` and
    `--rekey-password`.

- **Credential-channel follow-ups from the #154/#159 review** (gitlab#180),
  three defense-in-depth/consistency fixes (no user-relevant vulnerability, so
  no advisory):
  - `$OPENSSL_ENCRYPT_SIGNER_PASSPHRASE` is now consumed up front on the
    `encrypt --sign-with` path — right after argument handling, before the
    plugin system, HSM/pepper plugins and keyserver connections come up — and
    passed to the resolver as an already-read value, restoring the same
    read-once-and-remove guarantee `sign` gets. Previously the variable stayed
    live in `os.environ` through plugin import and network setup (no
    full-environment child is spawned in that window, so this is hardening).
  - `info` can now request the second password non-interactively: it reaches
    the monolithic parser, which lacked `--hidden-header`, so
    `$OPENSSL_ENCRYPT_SECOND_PASSWORD` was never read and the ignored-variable
    warning told the user to pass a flag `info` could not accept — leaving only
    the tty prompt the environment channel exists to replace for GUI/CI
    callers. `info --hidden-header` now reads a keyed hidden file's metadata
    through the env channel. The flag only *requests* the credential; a planted
    variable still cannot enable keyed mode by itself.
  - The `--second-password-fd` blank check now routes through the same
    canonical rule (`credential_env.validated`) the flag and env channels use,
    instead of a bytes-only `.strip()` that treated a Unicode-whitespace-only
    value (e.g. U+00A0) as non-blank on the fd channel while `--second-password`
    rejected it. The env channel now also rejects an embedded newline only when
    encrypting, matching fd/flag, so a keyed hidden file stays readable through
    every channel.

- **A planted template file can no longer rank itself first or downgrade key
  derivation** (gitlab#169, ADVISORY 2026-19): the template subsystem trusted a
  template file for its self-asserted `security_score`/`security_level` (taken
  verbatim, and used as the `template list` sort key), and applied a template's
  `hash_config` with no KDF floor — so a `.json`/`.yaml` dropped into the
  template directory could advertise a top rating, sort to the front, and set
  e.g. `pbkdf2_iterations: 1` with Argon2 off (a downgrade). The directory was
  also created group/other-writable (~0755), letting another local user plant
  one. Now: the rating is **recomputed from the actual config on load** (a
  file's claim is discarded; an unanalysable config sorts last); applying a file
  template **warns loudly** when its KDF params fall below a floor (no memory-hard
  KDF at strength and pbkdf2 < 600 000); and the template directory has its
  group/other write bits stripped on both the management and the `encrypt
  --template` read paths, closing the plant vector. Local attack only (requires
  template-dir write); Medium. The KDF-downgrade + directory-permission fixes
  apply to **both** maintenance lines (the `encrypt --template` path exists on
  1.5.x too — fixed there in 1.5.0); only the self-asserted-score ranking is
  1.4.x-specific, since the template-management subsystem does not exist on
  1.5.x. (The warning is advisory and goes to stderr; the directory permissions
  are the load-bearing protection against a planted template.)

- **`identity create --hsm onlykey` no longer silently binds the identity to
  the YubiKey** (gitlab#218, ADVISORY 2026-18): `cmd_create` computed the
  correct `hsm_type` but used it only for a pre-flight check — `Identity.generate()`
  had no `hsm_type` parameter and built the protection service with the
  `yubikey` default, and the recorded `hsm_config.hsm_type` was never consulted
  for plugin selection (both `_encrypt_private_key` and `_decrypt_private_key`
  also used the default). So an OnlyKey selection was dropped: with only an
  OnlyKey present, creation failed with a misleading "no Yubikey available"
  error; with both devices present, the identity was silently YubiKey-bound and
  could never be opened with the OnlyKey. `generate()` now takes an `hsm_type`
  (default `yubikey`, threaded from `identity create`), and the encrypt/decrypt
  paths build the service from the identity's recorded `hsm_config.hsm_type`, so
  an OnlyKey identity uses the OnlyKey plugin end to end; HSM error messages name
  the configured device instead of hardcoding "Yubikey". Existing YubiKey
  identities are unaffected (the `yubikey` default and the legacy fallback are
  preserved). Not remotely exploitable (no adversary, no key disclosure); Medium
  for the wrong-trust-anchor and lockout risk. Recreate any onlykey identity
  made on an affected release with both devices attached.

- **The file password was printed in cleartext by the `--debug` argv dump
  for bundled and abbreviated option spellings** (gitlab#209, ADVISORY
  2026-17). Under `--debug` the tool prints its own argv, routing
  secret-valued options through the redaction chokepoint first — but it
  selected what to redact by *exact string membership*, plus `--option=value`
  and a rule matching a token literally starting with `-p`. argparse accepts
  two further spellings that neither covers.

  `encrypt` declares `-a/--armor`, `-f/--overwrite` and `-s/--shred` as
  booleans on the same parser as the value-taking `-p/--password`, so
  argparse resolves `-apHunter2` to `-a` plus `-p=Hunter2` — a token that
  does not start with `-p`. And no parser sets `allow_abbrev=False`, so
  `--manifest-p` binds `--manifest-password` while matching no set member.

  This one **does** affect released versions: the v1.4.8 sanitizer was
  lifted from the tag and executed, and both `-apHunter2` and `-ap Hunter2`
  printed the password. Rotate any password used with `--debug` and a
  bundled or abbreviated spelling. The documented `-p PASSWORD` and
  `-pPASSWORD` forms were always redacted and are unaffected.

  Each token is now resolved the way argparse resolves it before the
  redaction decision. Ambiguity fails **closed** — an unresolvable option
  that could name a secret is redacted, which is deliberately the opposite
  of the command scan's default, because printing a password is worse than
  redacting a filename.

- **`--` defeated the keyserver-credential redaction, and could trigger a
  keyring deletion** (security review of gitlab#177). gitlab#177 made `--`
  a working spelling in the argv layer; two argv scanners had not learned
  about it.

  The `--debug` argv dump redacts the token *immediately after* the
  `keyserver set-token`/`login` positional. With `--` in between it redacted
  the separator and printed the credential verbatim — and `--` is precisely
  what a user must type when the token starts with `-`, which base64url
  tokens and JWT segments do. stderr reaches terminal scrollback, is merged
  by `2>&1`, and the desktop GUI keeps a persistent debug log. The
  separator is now skipped rather than consuming the redaction.

  Separately, `--keyring-remove` was a raw membership test over the whole of
  `sys.argv`, running before any parsing, so
  `crypt shred -- --keyring-remove important-label` **deleted that stored
  password** and exited 0 having shredded nothing — when what the user
  described was two files with those names. It is now honoured only in
  top-level option position (before any `--`, before the command), and the
  `--keyring-remove=LABEL` spelling works, which the old scan missed
  entirely.

  Neither is a regression against a released version: the positional
  redaction rule is itself new in 1.4.9 — 1.4.8 did not redact that token at
  all, which is the already-recorded gitlab#133–136 item — and `--` was not
  usable in this layer before gitlab#177.

- **`enable-plugin`/`disable-plugin` reported success and changed nothing**
  (gitlab#199): both set an in-memory flag on a registration object that
  defaults to enabled at construction. Nothing wrote it to disk and nothing
  read it back, and the CLI builds a fresh manager per invocation — so the
  process died with the only copy of that state:

  ```
  $ openssl-encrypt disable-plugin --plugin-id steganography
  ✅ Plugin steganography disabled successfully
  $ openssl-encrypt list-plugins | grep -i stegano
  🟢 Enabled Steganography (v1.0.0)
  ```

  This is worse than a missing feature: a user who disables a plugin *for a
  security reason* got an unambiguous success message while the plugin
  loaded and ran enabled on the very next command — a false assurance about
  a control they believed they had applied.

  The state is now persisted through the plugin config and read back at
  load time, and a plugin recorded as disabled is registered but **not
  initialized** — `initialize()` is where a plugin claims resources and
  installs hooks — and not dispatched. It stays listed, as disabled, so it
  can be turned back on. If the state cannot be written, the command now
  reports failure instead of falling back to the flag that caused this.

  Residual, stated rather than papered over: a disabled plugin is still
  discovered and imported, so its module-level code runs. Refusing the
  import needs a file-to-id map that does not exist before the module is
  loaded.

  Reachable only from 1.4.9 (gitlab#179), so no released version is
  affected and no advisory is warranted.

- **`create-usb` overwrote root autorun files and wrote drive secrets at
  the default umask** (gitlab#207): `_is_removable_drive` only ever logged a
  warning, so a mistyped `--usb-path` went ahead — creating a portable
  installation in, say, the home directory and **overwriting** any
  `autorun.inf`, `autorun.sh` or `.autorun` already there, with no existence
  check at all. Those are now refused unless `--yes` is given, and a target
  that does not look removable requires confirmation (or `--yes`
  non-interactively) before anything is written.

  Nothing on this path was `chmod`'d except the three files deliberately
  made 0755, so the per-drive salt, the integrity manifest and the portable
  config were created at the process umask — typically 0644. They are now
  owner-only where the filesystem supports it, best-effort so that a FAT32
  target (where modes are meaningless) does not fail the whole operation.

  The confirmation lives at the CLI layer rather than in the library
  function: one that prompts is unusable from a script.

- **The helper written onto the drive could not run** (gitlab#206):
  `create-usb` writes a standalone `crypt.py` to the drive, chmods it 0755,
  and points the workspace README and the Windows batch files at it — and
  its template carried a package-relative import (`from ..crypt_utils
  import eprint`), which in a standalone script fails immediately with
  `ImportError: attempted relative import with no known parent package`. It
  now has a local `eprint` and runs.

  Two more defects from the same generator: the Windows batch files were
  written from a non-raw string containing `\n`, so each was a single
  unusable line with a literal escape; and the generated help told users to
  pass the master password as `--password mypass`, putting it in the
  process list and shell history. The batch files no longer take a password
  argument at all, and the help now points at the prompt or
  `CRYPT_PASSWORD`, with the reason stated. Guidance written *by* the
  security tool onto the medium carries more weight than a user's own
  habit, which is why this counted as more than a docs nit.

  Finally, `--executable-path` and `--keystore-to-include` silently skipped
  a path that did not exist, recording `included: False` while the CLI
  summary just omitted the line — so a typo left the user believing their
  keystore was on the drive. Both are now checked up front and refused.

- **A new USB drive got the weakest key derivation in the tool, and
  `--pbkdf2-iterations` was silently ignored** (gitlab#205): every round
  option defaults to 0, so a plain `create-usb --usb-path X` passed no
  config and derived with PBKDF2-HMAC-SHA256 at 100 000 iterations — what
  this codebase's own comment calls "below the OWASP floor" — to protect an
  encrypted keystore and integrity manifest on removable media, the
  artifact with the highest offline-attack exposure the tool writes.
  Argon2, scrypt and Balloon are not wired into this path at all.

  Separately, `multi_hash_password` never reads `pbkdf2_iterations`: 100k
  and 5M derive the *identical* key. The value was still written into
  `hash_config.json` and `.integrity`, so the drive advertised a work
  factor that had never been applied. That option is now refused with a
  pointer to the round options that do work, rather than recorded as a
  control that was not applied.

  A drive created with no explicit rounds now **records** a strong config
  instead of falling through to the weak default. Expressed as hash rounds
  rather than a raised PBKDF2 count deliberately: the fallback's iteration
  count is recorded nowhere a verifier can read — the drive's
  `security_profile` lives inside `.integrity`, which is encrypted with the
  key derived from that profile — so raising it would derive a different
  key, fail to decrypt, and report a good drive as **tampered**. Rounds are
  stored on the drive and read back on verify, so new drives carry their
  own parameters and the no-config path stays byte-identical for drives
  that already exist.

- **`create-usb` could be tricked into overwriting an arbitrary file**
  (gitlab#204): the hash-manifest encryption wrote to a path built by
  string concatenation — `temp_input_path + ".enc"`. The *input* was a
  claimed 0600 temporary file, but the output was an unclaimed sibling in
  the shared temp directory whose name anyone able to list it could derive,
  and `encrypt_file` defaults to `secure_mode=False`, so no `O_NOFOLLOW`
  was applied. A local attacker who pre-planted that name as a symlink got
  an arbitrary file overwrite as the invoking user — demonstrated, with the
  victim file replaced by ciphertext — and the subsequent permission fix-up
  then chmod'd the symlink target.

  Both temporary paths are now claimed by their own `mkstemp`, and the
  encryption runs with `secure_mode=True` so a symlink at the output path
  is refused at the OS level instead of followed.

- **`create-usb` copied private keys onto the drive** (gitlab#203): the
  project copy used `shutil.copytree` with no filter and the default
  `symlinks=False`, so run from a source checkout — which the project-root
  walk explicitly targets — it copied the whole tree. Against this checkout
  that was **4 test identity private keys** (`*_private.pem` under
  `unittests/testfiles/`) and 23 MB, landing unencrypted on a drive that is
  by design carried around, typically on FAT32 where the preserved mode
  bits mean nothing. They are test fixtures rather than production secrets,
  but the same path would copy a real key a user had placed in the tree.

  Key material (`*.pem`, `*.key`, `*.pqc`), the test tree and build caches
  are now excluded, matched by name at every depth — a key does not become
  safe to ship by sitting a directory deeper — and symlinks are copied as
  links instead of being dereferenced, which was a second way for content
  outside the copied subtree to end up on the drive. The copy is 5 MB and
  the tool itself is unchanged.

- **A planted named pipe hung `verify-usb` forever** (gitlab#202):
  `_sha256_file` claimed in its own docstring that its byte bound stopped "a
  FIFO / symlink to an unbounded stream ... from looping forever". It did
  not — the bound applies to the read, but `open()` on a FIFO blocks inside
  `open()` itself, before a byte is read. The added-file and autorun scans
  guarded with `is_file()`; the main manifest loop guarded with `exists()`,
  which is true for a FIFO. So replacing any manifest-listed file with a
  named pipe hung verification indefinitely — on the exact command whose
  job is to tell you the drive was tampered with.

  Files are now opened `O_NOFOLLOW | O_NONBLOCK` and required to be regular,
  and a listed name that is no longer a regular file is reported as
  **tampering** rather than hashed. That is the correct verdict: a real
  manifest lists regular files, so anything else at that path is a
  substitution. `O_NOFOLLOW` also stops a listed name replaced by a symlink
  from causing a file outside the drive to be read.

- **The portable-USB drive key was never actually wiped** (gitlab#201):
  every `secure_memzero` call on that path was a no-op whose return value
  was discarded. `PBKDF2HMAC.derive()`, `multi_hash_password` and the
  length-normalising `sha256(...).digest()` all return immutable `bytes`,
  and `secure_memzero` refuses immutable input and returns `False` without
  touching the caller's buffer — the documented M10 contract. So the
  AES-256 key protecting an encrypted keystore and the integrity manifest
  *on removable media* stayed resident for the process lifetime while the
  code read as though it had been wiped.

  The derived key is now held in a `bytearray` from creation, so the
  existing wipes take effect. Derived values are byte-identical — pinned by
  a test against a known PBKDF2 vector — so existing drives verify
  unchanged.

  `verify_usb_integrity` also wiped on the success path only: a bare
  `except: raise` with no `finally`, so the overwhelmingly common outcome —
  a wrong password, or an actually tampered drive — left both the key and
  the password resident. That and the equivalent gap in
  `_read_hash_config_from_integrity` are now `try/finally`, matching
  `create_portable_usb`, which already had it.

- **`verify-usb` took its key-derivation cost from the drive it was
  checking** (gitlab#200): `verify-usb` is the command you run *because you
  do not trust the drive*, and with no `--sha*-rounds` flags it read
  `config/hash_config.json` — plaintext, unauthenticated, sitting on that
  same drive — and fed it straight to the KDF before any integrity check
  ran. Measured before the fix, the attacker set the work factor linearly:
  `{"sha512": 1}` derived in 0.02 s, `1000000` in 2.48 s, so `10**12`
  extrapolates to roughly 29 days; an Argon2 or scrypt block with a large
  `memory_cost`/`N` exhausts memory instead, and the uncapped `json.load`
  OOM'd on a planted multi-GB file before parsing finished.

  The read is now capped and the document validated against an allowlist of
  exactly what `create-usb` writes — the flat hash-round keys, the PBKDF2
  iteration count, and the `type` key — with integer values in range. An
  allowlist rather than a per-key ceiling because the file carries no
  authentication at all: there is no reason to honour a shape the writer
  never produces, which is what refuses the memory-hard blocks by shape. A
  rejected file falls back to the built-in derivation exactly as a missing
  one does, so a real drive still verifies.

  Reachable only from 1.4.9: `verify-usb` exits 2 with `invalid choice` in
  every release up to 1.4.8 (gitlab#179), so no released version is
  affected and no advisory is warranted.

### Fixed

- **Synced the stdout-leak whitelist with `info --json`'s `ensure_ascii=True`**
  (gitlab#246): `test_no_stdout_leaks` anchors each authorized `print` on its
  exact source text, but the `print_file_info` JSON print was hardened to
  `ensure_ascii=True` (terminal-escape neutralization) without updating the
  anchor, so the whitelist test failed. Updated the anchor to match. Test-only.

- **Repaired newline-corrupted asymmetric-wrap identity test fixtures**
  (gitlab#227): the `end-of-file-fixer`/`trailing-whitespace` pre-commit
  hooks lacked a `testfiles/` exclude (which `detect-private-key` already
  has), so a trailing newline had been appended to the raw-binary key
  fixtures under `unittests/testfiles/asymmetric_wrap/` when they were last
  regenerated. That extra byte lands in the AES-GCM tag of the encrypted
  private-key blobs (→ `InvalidTag`) and overruns the fixed-length ML-KEM /
  ML-DSA public keys (→ "byte string too long" / signature-verify failure),
  so `test_password_wrap_ct_binding` failed deterministically on this line
  (1.5.x was unaffected; it surfaced only now because feature-branch CI
  never ran the suite before the manual test job was added). The spurious
  byte was stripped from the eight affected key files (verification-driven —
  the legitimately-`0x0a`-terminated encrypted-corpus fixtures are left as
  they are), and both whitespace hooks now exclude `testfiles/` so binary
  fixtures can no longer be mangled. Test-only; no product code changed.

- **Batch-tab hardening follow-ups from the #214 review** (gitlab#215):
  `--verify-from` and `--no-verify` are now mutually exclusive at the CLI
  parser boundary (the pair was accepted and `--no-verify` silently won —
  claiming an authenticity check that never ran); the batch run snapshots
  its **entire** configuration into a value object at start (password,
  algorithm, hash/KDF config, recipients, signer, cascade, HSM/pepper,
  integrity settings — previously half were read live mid-run, so editing a
  control changed how the remaining files were processed); a class-level
  run guard refuses a second concurrent batch after the tab was left and
  re-entered mid-run (the fresh state's idle UI allowed one over the same
  output paths); the Decrypt tab distinguishes an identity-store **load
  failure** from an empty store (the "create one" hint over an unreachable
  CLI sent users the wrong way) and surfaces store entries the CLI reported
  as unreadable; merged signer dropdown entries carry their `(own)`/
  `(contact)` source tag so a name collision stays visible (#173 surface);
  the debug-window command mask covers every secret-valued flag
  (`--stego-password`, keystore/rekey/second passwords, recovery code,
  TOTP code) instead of only `--password`, and the CLI's `--debug` argv
  dump now redacts `--stego-password`. A widget test drives a full 2-file
  batch decrypt through the fake CLI seam and pins that every argv keeps
  `--no-verify` (never `--verify-from`) and every results row carries the
  "verification SKIPPED" marker.

- **Parallel-KDF GUI wording and stale comments refreshed** (gitlab#225):
  the desktop Encrypt tab's existing "Parallel key derivation" control (this
  line has had it since gitlab#153) now describes the post-#220/#224 reality
  — same key with or without the flag, speedup on memory-hard KDF
  configurations, worker count capped by CPU cores and the memory safety
  ceiling — and the CLIService/core comments that still described the
  retired unclamped multiprocessing implementation were corrected. (The
  wiring itself was the 1.5.x half of this issue.)

- **The orphan-password NOTE now fires on every incomplete encrypt exit,
  with wording that tracks whether a usable ciphertext exists**
  (gitlab#223): the `--random-password-out` file is written before the
  ciphertext, and the NOTE announcing a leftover 0600 orphan was wired into
  individually chosen early-exit sites — a set the #222 review found
  incomplete (XOR mutual-exclusivity aborts, keystore-branch failures and
  validation `sys.exit(1)` sites bypass the top-level `except Exception` by
  language rule, leaving an unannounced orphan a retry then refuses with
  `FileExistsError`). Coverage is now structural: the encrypt dispatch runs
  under a `try/finally` tracking two facts — *a usable output exists on
  disk* (set the moment the ciphertext is written, before stego/armor
  post-processing) and *the run completed normally* (set last). Every
  incomplete exit announces the orphan exactly once; the wording says
  "verify before removing" whenever an output may exist (e.g. a
  steganography or armor failure after the ciphertext was written — telling
  the user "you can remove it" there would delete the only credential of a
  live encrypted file) and "you can remove it" only when provably none
  does; and a completed run stays silent. The same guarded NOTE now also
  fires from the signal handler (Ctrl-C during a memory-hard KDF was the
  most likely unannounced orphan of all — a signal death runs neither the
  dispatch `finally` nor `atexit`). A pre-existing `--random-password-out`
  destination is refused with its own message instead of the removable-
  orphan NOTE (it may hold the password of an earlier, successful run), and
  the NOTE sanitizes the echoed path like every other untrusted terminal
  echo (#172 discipline).

- **Parallel-KDF truthfulness and pinning follow-ups** (gitlab#224 items
  6/7/9/10): the `--parallel-kdf` help still described the retired
  implementation ("v11 only, requires --independent-xor … Requires
  multiprocessing support"); both parsers now state what the flag actually
  does — thread-pool derivation for every producible format, byte-identical
  key, never needed to decrypt — and set honest performance expectations
  (measured: memory-hard KDF configs ~1.9× faster, pure hash-round configs
  ~1.0× because the loops serialize on the GIL). The components' heavy lazy
  imports (blake3, whirlpool, argon2, balloon, randomx — the last runs
  subprocess availability probes at import) are resolved on the main thread
  before workers start. New golden pins cover the component-salt names and a
  one-of-each-component key for v13/v14 in both modes — previously only
  sha256/argon2/scrypt had goldens, so a typo in any other component's
  domain-separation name would have changed derived keys undetected. Stale
  "parallel delegates to sequential" invariant wording in the balloon
  fail-closed tests updated to describe the thread-pool reality.

- **`--parallel-kdf` now actually parallelizes v13/v14 files** (gitlab#220):
  the only formats this line can produce are v14 (the default) and v13, both of
  which use the Independent-XOR key derivation. `--parallel-kdf` routed those
  straight back to the sequential derivation (printing "Parallel KDF not
  supported for v13"), so the flag was a no-op for every file a user could make.
  The Independent-XOR components are mutually independent — each derives from the
  same normalized input with a domain-separated per-component salt — and are
  combined with (commutative) XOR, so they can be computed concurrently with a
  **byte-identical** result. `generate_key_independent_xor` now builds the
  per-component work as a task list and runs it either sequentially or on a
  `ThreadPoolExecutor` (`--kdf-workers`, capped at the component count), and the
  parallel entry point dispatches v13/v14 there instead of downgrading. A file
  encrypted with `--parallel-kdf` decrypts without it and vice-versa. The
  RandomX fail-closed guard (an enabled-but-unavailable RandomX aborts rather
  than silently dropping a component, gitlab#71) is preserved in both modes, and
  on the decrypt path the existing memory ceiling is already enforced against
  the *summed* (concurrent) KDF memory when `--parallel-kdf` is set, so a crafted
  file cannot amplify peak memory past the guard. Intermediate component buffers
  are deterministically zeroized on the parallel error path.

- **`PepperConfig.get_default_config_path()` did not exist** (gitlab#221):
  three error paths in `crypt_cli.py` and `crypt_core.py` call
  `PepperConfig.get_default_config_path()` to point the user at the pepper
  config file, but only the module-level `_get_default_config_path()` existed —
  so any path that reached those sites raised `AttributeError` instead of the
  intended "Configure at: …" message. Added the missing static accessor.

- **`telemetry opt-out` now persists** (gitlab#166 part 5): `opt_out()` stopped
  uploads, cleared the buffer and deleted the API key, but wrote no persistent
  disable — so a stale `OPENSSL_ENCRYPT_TELEMETRY=1` in the environment silently
  re-enabled collection and registered a fresh key on the next run, defeating the
  privacy control the user just invoked. `opt_out()` now writes a persistent
  marker (`~/.openssl_encrypt/telemetry/opted_out`) that `_is_telemetry_enabled`
  honours ahead of the env/config sources; removing the file (and unsetting the
  env var) re-enables. This resolves the last part of gitlab#166.

- **Template subsystem hygiene and hardening** (gitlab#169 parts 3/4/6): the
  `template create`/`analyze`/`delete` subcommands read `args.template_name`
  while the parser defines the positionals `name`/`template`, so each always
  exited 1 — they read the right dest now; and `template list --use-case`
  filtered on an undefined `args.category` (silently ignored), now filters by
  the template's declared use-cases. Hardening: `create_template_from_args` no
  longer copies `vars(args)` wholesale into the saved template (secret-named
  keys are dropped — defense-in-depth, since a template's config is KDF
  parameters, not credentials), `save_template` writes the file atomically at
  `0600` instead of at the umask, and `TemplateManager.load_template` constrains
  every candidate path to the template directory (`os.path.commonpath`) rather
  than reading a raw caller-supplied absolute path first. 1.4.x only — the
  template-management subsystem does not exist on 1.5.x.

- **`identity`/PIV CLI hygiene** (gitlab#163): three misleading-or-dead
  bits of the identity/HSM surface. (1) `identity create` declared
  `--hsm-piv-slot`/`--hsm-pkcs11-lib`/`--hsm-biometric` but its `--hsm` choices
  exclude `piv` and `cmd_create` never read them, so a caller could pass a PIV
  slot and have it silently ignored — those flags are removed from `identity
  create` (they remain on the commands that actually use the PIV backend). (2)
  `--no-touch`'s help claimed to "Disable HSM touch / button-press requirement",
  but it only suppresses the interactive "touch your device" prompt — the
  device's touch policy is configured on the device itself; the help now says
  so. (3) `--hsm-piv-slot` accepted slot `9c`, which this backend cannot use
  (signing on 9c needs per-signature re-authentication and fails at runtime with
  `CKR_USER_NOT_LOGGED_IN`); `9c` is now rejected at the argument parser with a
  clear message pointing to 9a/9d/9e, instead of failing cryptically mid-operation.

- **`analyze-config` no longer crashes on every invocation** (gitlab#219):
  `main_with_args`'s subparser-args compatibility layer back-fills
  `args.algorithm = None` for any command that does not define `--algorithm`,
  and analyze-config defines only `--encryption-data-algorithm`. The old cipher
  extraction read that back-filled `None` (the `config.get("algorithm",
  "aes-gcm")` fallback never fired because the key was present), and the scorer
  then did `"gcm" in None` → `TypeError`, so `analyze-config --output-format
  json` printed nothing and exited 1 for every flag combination. The gitlab#168
  whitelist fix reads `encryption_data_algorithm` instead of the back-filled
  `algorithm`, so the command runs end-to-end again; a regression test now
  drives the REAL `build_subparser()` → `main_with_args()` path (which every
  prior analyze-config test bypassed). 1.4.x only — the analyze-config cluster
  was removed on 1.5.x.

- **`analyze-config` now scores the flags you pass, not argparse defaults**
  (gitlab#168, gitlab#166 part 2): `run_config_analyzer` fed `vars(args)`
  straight into the analyzer, but the analyzer reads different key names than
  the analyze-config parser produces — `pbkdf2_iterations` vs `pbkdf2_rounds`,
  `argon2_memory` vs `argon2_memory_cost`, `enable_scrypt`/`enable_balloon`/
  `enable_hkdf` (never defined on that parser at all), and `algorithm` vs
  `encryption_data_algorithm`. So `analyze-config --pbkdf2-rounds 600000
  --scrypt-n 1048576` scored PBKDF2 and scrypt as **absent** and
  `--encryption-data-algorithm` was ignored in favour of a hardcoded
  `aes-gcm`, making the report largely unrelated to the configuration. The
  argv is now translated into the keys the analyzer reads (Balloon and HKDF
  also appear in the summary's active KDFs), so a flag the user passes moves
  the reported score. The translation is an explicit **whitelist**: only
  analysis inputs are copied, so the analyzer never receives the live argparse
  namespace — which the old `config = vars(args)` aliased and then mutated,
  and which on the monolithic-parser entry can carry secret-valued attributes
  (defense-in-depth against a future `eprint(config)`; no current path printed
  it). 1.4.x only — the analyze-config cluster was removed on 1.5.x.

- **`analyze-config --compliance-frameworks` is now repeatable** (gitlab#166
  part 4): the flag used the default `store` action, so a caller emitting one
  flag per selection (`--compliance-frameworks fips_140_2
  --compliance-frameworks nist_guidelines` — exactly what a GUI does) kept only
  the last and silently dropped the rest. It now uses `action="extend"`, which
  accumulates across repeats and still accepts the space-separated form
  (`--compliance-frameworks a b`); each value remains choices-validated. 1.4.x
  only — the analyze-config cluster was removed on 1.5.x.

- **Desktop GUI: the stdin subprocess helper drains output before closing
  stdin** (gitlab#175): `_runCLICommandWithStdin` wrote, flushed and closed
  stdin before it began reading stdout/stderr. Two latent consequences on the
  path that now carries pasted contact documents (arbitrary size), not just
  short passphrases: a child that exits early — e.g. a stale CLI bundle that
  does not know `--data-stdin` — made the `flush`/`close` raise a broken-pipe
  `SocketException` that masked the child's real argparse error; and a child
  that emitted more than a pipe buffer (~64 KiB) before reading stdin could
  deadlock against a large payload. The write/drain logic is extracted into
  `pumpStdinAndCollect`, which starts draining stdout/stderr concurrently
  before writing stdin and swallows a write-side broken pipe so the child's
  real exit code and stderr surface instead. Covered by tests that spawn real
  short-lived processes for the early-exit, large-payload-no-deadlock and
  normal round-trip cases.

- **Desktop GUI: the batch tab's "Skip signature verification" checkbox is
  reachable again — with the Decrypt tab's guard set** (gitlab#214 /
  github#125): the checkbox — whose value is passed to the CLI on every
  batch asymmetric decrypt — sat behind an `if (_showAdvanced)` gate, but
  nothing in the widget ever set `_showAdvanced`, so the option could never
  be enabled from the batch tab. Surfaced by `flutter analyze`'s
  `prefer_final_fields` on the never-written flag.

  Unhiding it naively would have armed states the single-file Decrypt tab
  deliberately prevents, so the batch tab now mirrors those guards
  (security review, this change): the signature sub-options only render
  once a decryption identity is chosen (CLIService omits
  `--verify-from`/`--no-verify` otherwise, so the UI never implies a
  setting it does not send); arming "skip" clears and disables the
  "verify from" dropdown (the CLI silently discards `--verify-from` when
  `--no-verify` is set); the skip choice is reset on any change of
  identity, encryption mode, or operation; the controls are inert while a
  batch is running, and the verification settings are snapshotted before
  the loop so a mid-run edit cannot split a batch into verified and
  unverified halves; the red warning banner renders only while skipping is
  actually armed; and each batch result now records — and the results list
  shows — when a file was decrypted with verification skipped, so an
  unverified batch is no longer indistinguishable from a verified one —
  amber `gpp_maybe` row instead of a green check, and the completion
  snackbar counts files decrypted without verification.

  A second review round hardened the surroundings: the encryption-mode
  selector and the results Clear button are inert while a batch runs (the
  mode decides `_processFile`'s branch; clearing would wipe the
  verification audit trail mid-run), the operation/mode are snapshotted
  with the verification settings, `CLIService` itself now refuses to emit
  `--verify-from` together with `--no-verify` at all three decrypt sites
  (the CLI silently prefers `--no-verify`, so the pair would claim an
  authenticity check that never happens), the batch identity/signer
  dropdowns gained the Decrypt tab's `_dedupeByName` guard (a contact
  shadowing an own identity could crash the tab or mislabel the trust
  source — gitlab#173 territory), and batch error rows sanitize CLI
  stderr / drop raw `jsonDecode` excerpts before display. Pinned by six
  new widget tests (`batch_skip_verification_test.dart`). Remaining
  review residuals tracked in gitlab#215 / github#126.

- **Desktop GUI: the draggable debug window is reachable again** (gitlab#213 /
  github#124): `_toggleDebugWindow()` — the only way to show the draggable
  live-debug-log overlay, and the GUI's only live log viewer — lost its one
  caller when the old `TextCryptoTab` wiring was dropped in the GUI
  restructure, leaving the whole window unreachable (and
  `flutter analyze` flagging the method as unused). The toggle is now wired
  to a 'Debug Window' item in the Help menu. Covered by widget tests for
  opening/closing via the menu, the window's own close button, and safe
  main-screen teardown while the overlay is shown.

- **Desktop GUI widget tests spawned the real Python CLI** (gitlab#211 /
  github#122): `_EncryptTabState.initState` (and the decrypt tab's identity
  load) call `CLIService` while the widget tree is being built, so
  `flutter test` ran `Process.run` inside the test binding — the process
  timer was still pending at teardown and failed four `widget_test.dart`
  tests with `!timersPending`, racily, wherever the CLI didn't resolve in
  time. `CLIService` now exposes a `@visibleForTesting`
  `commandRunnerOverride` seam at the process boundary (plus
  `resetForTesting`), and the widget tests inject a fake runner with canned
  `list-available-algorithms` / `identity list` JSON — no subprocess, no
  timers, deterministic tests that no longer need a working Python CLI.
  `getAvailabilityInfo` also stops polling with 50 ms timers when a fetch
  is already in flight: concurrent callers now share one single-flight
  future (same retry-on-failure behaviour), removing the other timer
  source.

- **`generate-password` still claimed to have cleared the screen**
  (gitlab#182): gitlab#152 removed that claim from `encrypt --random`
  because it is false — the escape sequence repaints the visible screen and
  removes nothing from scrollback, a pipe, a `script(1)` transcript or a CI
  log — but the same message survived on the other command that shows a
  generated password. It now says what actually happens, and adds the
  "this is the only time it is shown" warning the other path already had.

- **A hardlinked `--random-password-out` destination escaped the collision
  check** (gitlab#182): the check used `realpath`, which resolves symlinks
  but not hard links, so a destination hardlinked to `--output` was accepted
  and then truncated by the ciphertext write moments later — destroying the
  password while reporting success. `os.path.samefile` now closes that for
  a destination that already exists; a destination this run creates is
  still covered by the path comparison and `O_EXCL`.

- **The orphan generated-password NOTE missed the early-exit paths**
  (gitlab#182): a `--random-password-out` file is written before the
  ciphertext, so a later failure can leave a 0600 orphan that a retry then
  refuses with `FileExistsError`. The NOTE warning about it lived only in the
  top-level exception handler, so the failures that `return 1`/`sys.exit(1)`
  instead of raising — a steganography failure (which happens *after* the
  ciphertext is on disk, exactly the case the NOTE exists for), a
  cascade-diversity abort, and the write-failure handler itself (where the
  0600 file may have been created before `os.write`/`os.fsync` failed) — never
  reached it. The NOTE is now a helper called from every such site.

- **`telemetry status` reported a constant, not the real setting**
  (gitlab#166): `get_status()` returned a hardcoded `"enabled": True`, so
  the one command a user runs to check whether telemetry is on answered
  "yes" regardless — including immediately after `telemetry opt-out`, and on
  an install where it had never been enabled (it is opt-in, default off). It
  now reports what `_is_telemetry_enabled()` resolves, and fails closed: if
  the setting cannot be read, the honest answer for a privacy control is
  "not on".

- **The metadata validator's fallback path was unreachable, and unbounded**
  (gitlab#118): `StdinMetadataExtractor._parse_metadata` imports the JSON
  validator *inside* the `try` that uses it, with
  `except (JSONSecurityError, JSONValidationError)` as the first handler —
  and evaluating that tuple needs names the failed import never bound, so it
  raised `UnboundLocalError` before `except ImportError` was ever
  considered. The reported crash could not happen because the fallback never
  ran at all. The import is now resolved first, and the fallback bounds
  `format_version` to an `int` (not a `bool`) in range, matching the
  equivalent site in `crypt_core.py`.

- **AES-SIV was called with the wrong API on the adapter path**
  (gitlab#120): pyca's `AESSIV` takes `(data, associated_data_list)` with no
  separate nonce, which the native path special-cases; the liboqs-KEM
  adapter called every cipher the same way, so an aes-siv file reaching it
  raised `TypeError` instead of decrypting. Fixed on both encrypt and
  decrypt — otherwise the adapter could read a format it could not write.
  Fail-closed, so no security impact.

- **The legacy-KDF retry discarded its cause** (gitlab#119): the double
  failure re-raised a static `ValueError` without `from e`, so the only
  diagnostic was lost. The user-facing message is unchanged, so this adds
  no oracle — the cause appears only in a traceback.

- **`--identity-store` given before the command was silently ignored**
  (gitlab#210): the flag is declared on the top-level parser *and* on five
  subcommands, and argparse copies a subcommand's whole namespace back over
  the parent's — so the subcommand's `default=None` overwrote the global
  value. `crypt --identity-store <store> identity list` therefore listed the
  **default** store and reported "No identities found."

  `identity list` merely shows nothing, but the same flag is on the
  destructive commands: someone running `identity delete` with
  `--identity-store` pointed at one store, believing they were working
  there, was working on the default store instead — removing an identity
  and its private keys from somewhere they did not intend, with no error to
  signal it.

  This is the third instance of the same dest-clobber; `--quiet`
  (gitlab#171) and `--yes` (gitlab#176) were fixed the same way, with
  `default=argparse.SUPPRESS`, and pinned by the same shape of test.

- **`verify-signature --json` went silent on the outcomes that matter, and
  exposed only the unauthenticated algorithm labels** (gitlab#160). A
  pinned-signer mismatch, an unknown pinned identity, an unknown signer, a
  malformed sidecar and a missing signature file each wrote to stderr and
  exited 1 **without emitting any JSON** — so a consumer that asked for a
  machine-readable answer got an empty stdout and a bare exit code for
  exactly the cases meaning "this signature is not from who you said", and
  had to infer the verdict. Every refusal now emits the same document shape
  as any other invalid verdict, with a `reason`; the exit code still
  signals failure.

  Separately, the document carried `components[].component` — free text
  from the sidecar, deliberately *not* part of the signed payload, so a
  valid signature can carry labels naming an algorithm that was never used
  — while `algorithm`, which **is** bound into the signed payload, was
  absent entirely. The only algorithm information a consumer could display
  was the part an attacker controls. The authenticated `algorithm` is now
  included.

- **`--keyring-store` silently stored nothing when the password came from
  the environment** (gitlab#156): the store was gated on `args.password`,
  which only `-p/--password` sets. `CRYPT_PASSWORD` is consumed straight
  into the secure buffer and never assigned there, so for every caller
  using the environment — the recommended way, and the only one the desktop
  GUI uses — the flag did nothing.

  The silence is what made it dangerous rather than merely broken: the
  confirmation lived inside the same `if`, so there was no error *and* no
  confirmation. A user who believed the password was now recoverable from
  the keyring could discard their only copy of it and lose the data.

  The store now runs after the password is resolved, from whatever source —
  command line, environment, file, fd or prompt. A missing keyring package
  is reported up front, before the operation runs, and a backend failure
  now says so and tells the user not to discard their copy.

- **Confirmation questions were invisible when stdout was redirected**
  (gitlab#174): `eprint` writes to stderr, but `input("...")` writes its
  prompt to *stdout*. Every security confirmation mixed the two — the
  warning block to stderr, the question to stdout — so redirecting stdout
  (`crypt … > out.txt`, a pipeline, a GUI capturing stdout as data) left the
  user with a frightening warning followed by an apparently hung program,
  no visible question, and no indication that typing anything other than
  `yes` is what protects them.

  Prompts now go through `tty_write`, which the codebase already had for
  exactly this: it writes to `/dev/tty` so the question survives
  redirection of either stream, falling back to stderr where there is no
  terminal. End of input resolves to the refusing answer instead of
  raising, so an unattended run cannot proceed by accident.

  The issue named two sites; a lint over the whole `modules/` tree found
  **21**, including the keyserver trust prompt, the telemetry opt-out, the
  KDF-cost ceiling override and the shared `request_confirmation` helper.
  The lint is now a test, so a new gate cannot reintroduce the pattern;
  wholly interactive flows that own stdout for their whole run (the config
  wizard, the password tester) are exempted by name.

- **`--keyring-remove` deleted from the wrong position, was a no-op in two
  spellings, and reported failure as success** (follow-up security review of
  gitlab#177). Three defects in one credential-removal control:

  Its pre-scan did not skip an option's *value*, so
  `crypt --identity-store --keyring-remove encrypt -i f` — a "forgot the
  path" typo — deleted the keyring entry named `encrypt` and exited 0, where
  argparse would have failed outright and deleted nothing. The scan now
  skips option values, takes the last occurrence as argparse does, and
  refuses a label that looks like a flag or is empty.

  Nothing anywhere reads `args.keyring_remove` — the option works only
  through that pre-scan — so an abbreviation such as `--keyring-rem`, which
  argparse binds happily, silently did nothing. Abbreviations are now
  honoured. The option was also declared on `encrypt`, `decrypt` and two
  other subcommands, where it appeared in `--help` and did nothing at all;
  those dead declarations are removed.

  A failed deletion was reported as "No password found" with exit 0, so a
  script could not tell "removed" from "backend unavailable, still there".
  A confirmed absence still exits 0; a backend error now says so and exits
  1.

- **Combined short options, abbreviated long options and a leading `--`
  broke command routing** (security review of gitlab#177). The command scan
  classified each leading option as boolean or value-taking by exact
  membership, which cannot express two forms argparse accepts — so the
  command was read as somebody else's value and the invocation failed:

  ```
  crypt -qy install-dependencies    ->  invalid choice: 'install-dependencies'
  crypt -q -y install-dependencies  ->  works
  crypt --deb identity list         ->  invalid choice: 'identity'
  crypt --debug identity list       ->  works
  ```

  `-qy` is the natural spelling for the one command `--yes` exists for, and
  no parser here sets `allow_abbrev=False`, so `--deb` is a valid prefix.
  Bundled short options are now boolean only if every letter is, and long
  options resolve by unambiguous prefix; unknown or ambiguous still means
  "takes a value", the fail-closed direction that stopped `--alias
  telemetry` being read as a command.

  A leading `--` went the other way: `crypt -- identity list` found no
  command and routed to the wrong parser. POSIX reads that as "identity is
  a positional" — but argparse does **not** strip the separator before a
  subparser, it reports `invalid choice: '--'`, so finding the command was
  not enough and a leading separator is now removed. (The review's premise
  that argparse strips it does not hold; verified directly.) A separator
  *after* the command is still preserved, which is what gitlab#177 fixed.

  Also fixes the hardcoded fallback used when the parser cannot be built:
  it listed `--kdf-workers` as boolean, so on that path it would not consume
  its value and the scan would read `4` as the command — verbatim the
  gitlab#171 bug. It now excludes the value-carrying flags.

- **`install-dependencies --yes` was rejected** (gitlab#176): `--yes`/`-y`
  is declared on the top-level parser with the help text "Automatic yes to
  prompts (for install-dependencies command)" and was recognised by the
  routing scan — but it was never *relocated*, and the
  `install-dependencies` subparser declares no arguments at all, so the one
  invocation the flag exists for exited 2 with
  `unrecognized arguments: --yes`.

  It was held back from gitlab#171 because `hsm fido2-unregister` declares
  its own `--yes`, and argparse copies a subcommand's whole namespace back
  over the parent's, so that subparser's `False` default would silently
  overwrite a relocated one. That declaration now uses
  `default=argparse.SUPPRESS` — the same treatment `--quiet` needed — and
  `--yes` joins the relocatable set. Both directions are pinned: a relocated
  `--yes` survives that subcommand, and not passing it still leaves it
  false.

  The other half of this issue — `main()`'s routing skip-set being a
  hand-maintained duplicate — was closed by gitlab#177's shared scan. The
  remaining list is now covered by a test asserting the monolithic parser's
  command `choices` are all known commands, which immediately found `info`
  missing from that list. Harmless today (it routes to the flat parser,
  which accepts global flags anywhere) but latent: a subparser for `info`
  would have broken it the day it was added.

- **Global-flag relocation ignored `--` and could read an option value as
  the command** (gitlab#177): the preprocessing that lets `--debug` and
  friends work after a subcommand did not stop at a bare `--`, so a file
  literally named `--quiet` was hoisted out of its subcommand's arguments
  and read as a flag — in exactly the place a user reaches for `--` to stop
  that happening. And it looked for the command name anywhere, including
  option *values*: gitlab#171 widened the recognised set from 20 names to
  42, adding ordinary barewords (`test`, `version`, `sign`, `recover`,
  `template`, `identity`, `plugin`, `hsm`, `armor`), so
  `--alias telemetry` opened the relocation gate on a command line with no
  subcommand at all.

  Impact was low rather than nil — relocation moves only exact global-flag
  tokens and preserves relative order, so no positional was ever read as a
  password — but the behaviour was unpredictable in the two places users
  reach for predictability.

  Both scans now stop at `--` and skip an option's value. They are also now
  the *same* scan: `main()`'s routing decision was a third hand-maintained
  copy of "which flags carry a value", and it had already drifted twice.
  Which options take a value is read off the real parser rather than
  listed, and both the value-taking and boolean sets are needed — `--yes`
  and `-h` are top-level booleans that are deliberately not relocatable, so
  keying off the relocatable set alone made `crypt --yes encrypt` swallow
  the command.

- **Seven documented commands could not be run** (gitlab#179 / github#94):
  `create-usb`, `verify-usb`, `list-plugins`, `plugin-info`,
  `enable-plugin`, `disable-plugin` and `reload-plugin` were listed in
  `--help`, documented, declared by the parser and backed by working
  handlers — and every one of them exited 2 with
  `argument command: invalid choice`. They were named in the list that
  decides which commands go to the subparser, no subparser had ever been
  registered for them, and nothing connected those two claims. The
  plugin-management surface was unreachable from the CLI as a result.

  The list answered two different questions at once: "is this token the
  command, so the flags after it belong to it" (true of every command,
  whichever parser handles it) and "which parser handles it" (true only of
  the 35 with a registered subparser). Those are now separate:
  `KNOWN_COMMANDS` keeps the first, and the routing set is read off the
  built subparser rather than maintained beside it, so a command with no
  subparser falls through to the monolithic parser that declares it. A
  routed-but-unregistered command is no longer representable, which is the
  point — the same drift produced gitlab#171 in the same file.

  Verified equivalent for everything that already worked: the derived set
  differs from the old list by exactly these seven and nothing else, and
  all 42 known commands now dispatch. `SUBPARSER_COMMANDS` remains as an
  alias.

- **A lint for GUI service surface with no caller** (gitlab#198 /
  github#116): the argv lint reads the argv `cli_service.dart` *builds* and
  checks it against the real argparse tree, catching a flag the GUI sends
  that the CLI cannot accept. This is the mirror image — surface the GUI
  declares and never sends, because no widget passes it. Both are "the
  plumbing exists, one end is missing", and both hide behind a green test
  run.

  It exists because the audit found `CHANGELOG` entries describing
  Encrypt-tab controls that do not exist: the service half of gitlab#153
  landed, the widget half did not, and nothing noticed. gitlab#141's
  password-strength meter is in the same state — `checkPassword()` is
  implemented and nothing calls it.

  Run against the current tree it finds **50 unwired parameters across 8
  methods**, including the whole steganography surface: `encryptWithStego­
  graphy`, `encryptTextWithSteganography` and `decryptFromSteganography` are
  declared with 35 parameters between them and **no widget calls any of
  them**, so that feature is unreachable from this GUI regardless of what the
  flags say. Each gap is registered in `KNOWN_UNWIRED` against the issue that
  tracks it, and a stale entry is an error — an exemption that outlives its
  gap stops the check protecting that surface.

- **Recovery passphrases are held to the password policy** (gitlab#149):
  `add-recovery` accepted a one-character recovery passphrase — the check
  added under gitlab#144 rejected only blank and whitespace-only values —
  while the primary password from `OPENSSL_ENCRYPT_PASSWORD` was policy-
  checked. A recovery slot is an *additional wrapping of the same file key*,
  so a file's confidentiality is that of its weakest slot, and Argon2id at
  t=3/64 MiB does not rescue a three-character secret. The weaker credential
  on the same key was getting the weaker check.

  Both channels — `$OPENSSL_ENCRYPT_ADD_RECOVERY_PASSPHRASE` and the
  interactive prompt — now go through the same policy as a password, with
  `--force-password` to override and `--password-policy` to choose the level,
  matching the flags the rest of the tool uses. The desktop GUI can pass
  `--force-password` too; without that, its users would have been told to use
  a flag the app had no way to send.

  The refusal lists the actual reasons — too short, no uppercase, no digit —
  on stderr, unconditionally, because `ValidationError` is a `SecureError`
  whose message is otherwise replaced by a generic string. A first version
  printed a strength verdict instead and managed to say **STRONG** directly
  above the refusal, because that figure is raw search space while the gate
  is character classes; a refusal the user cannot understand is one they will
  bypass. The entropy number is gone entirely: it inverts to the exact
  distinct-character count and class set of a credential that unwraps the
  file key, on a stream that reaches scrollback and the GUI's debug log.

  `--password-policy none` is deliberately not offered on this subcommand. It
  would be a second, silent bypass beside `--force-password`, and because
  `main_with_args` back-fills that exact value for namespaces lacking the
  attribute, honouring it would turn the check into a no-op the day the flag
  is renamed — a fix that fails open with nothing to notice.

  **Unlocking is deliberately not policy-checked.** Enforcing there would
  refuse a passphrase the user already holds, on a file whose primary
  password is usually already gone — turning a weak-credential warning into
  permanent data loss. Slots created before this change, or with
  `--force-password`, still open; only creating a new one is gated. Blank
  stays refused on both paths, and `--force-password` does not reach it: a
  blank-passphrase slot is equivalent to publishing the file.

  Six existing tests used weak literals and now fail the policy; they were
  testing the add/recover mechanism, the environment channel and the
  variable-consumption rule, not password strength, so they use
  policy-passing values. The one that guards against silent normalisation
  keeps its surrounding whitespace — that padding *is* the property under
  test, and the policy does not touch it.

- **`rekey`/`decrypt` with `-o` equal to `-i` truncated the input**
  (gitlab#195 / github#112): the residual gitlab#148 left behind. That issue
  fixed the envelope header writer, but the slow paths still decided
  atomicity from a flag rather than from the filesystem — `rekey_file` used
  `in_place = output_file is None`, so naming the input as the output took
  the non-atomic branch and handed that path straight to `encrypt_file`,
  which opens it `"wb"`. `decrypt_file` had the same shape. Both truncated
  the user's only copy before the replacement existed, so a crash, a full
  disk or an exception in between left a shortened, unreadable file where the
  original had been.

  Both now derive the answer with `_write_destroys_input` — the same
  predicate the envelope writer uses, so there is no third definition of "the
  same file" to drift out of step, which is exactly how these two paths came
  to be missed. `decrypt -i f -o f` and `rekey -i f -o f` go through a temp
  file and `os.replace`; `/dev/stdout` and `/dev/stderr` still stream, since
  they are not files to replace and nothing of the user's is at risk there.

  The envelope writer's machinery is factored out as
  `_write_replacement_bytes`, so "replace a file's contents without
  destroying it" now has one implementation rather than one per caller. The
  asymmetric decrypt path is routed through it too, and gained the plaintext
  permission clamp it was missing — the atomic path inherits the *original*
  file's mode, and a `.enc` that arrived by scp or a git checkout is commonly
  0644, so `decrypt --with-key --overwrite` could leave world-readable
  plaintext.

  `encrypt -i f -o f` is covered as well, on the failure path only: a
  successful same-file encrypt was always fine (verified at 3 MB and at
  13.5 MB, above the streaming threshold), but an interrupted one destroyed
  the plaintext before the ciphertext existed. Refusing the command would
  have broken something that works.

  `rekey` asks two questions rather than one. Deriving only "does this write
  land on its own input" and then calling `os.replace` broke hard links:
  replace installs a *new* inode, so `rekey -i a -o b` on two names for one
  file gave `b` the new password and left `a` readable with the **old** one,
  while reporting "Rekey completed successfully" — a rotation that silently
  half-happened. It now also asks whether the target may be replaced at all,
  and writes through the shared inode when it may not.

  Both regression tests inject a disk-full failure at the layer the fixed
  path actually writes through, which took two attempts to get right: the
  first version patched `builtins.open`, which the atomic path never calls,
  so it passed while asserting that a *successful* same-file decrypt leaves
  the ciphertext unchanged — not the contract. Reverting either fix now fails
  the corresponding test.

- **`--gui` was unreachable via `python -m`, and started the legacy GUI**
  (gitlab#197 / github#115): two defects stacked on each other.

  `python -m openssl_encrypt --gui` failed with `the following arguments are
  required: action`. There were two entry points into the program and only
  one handled the flag: the console script is declared as
  `openssl_encrypt.cli:main`, which checks for `--gui`, but `__main__.py`
  imported `main` from `modules.crypt_cli` directly and so never saw it.
  `__main__.py` now routes through `cli.main`, and a test asserts the two
  cannot diverge again.

  Underneath that, `--gui` launched `crypt_gui.py` — the tkinter interface —
  while the current GUI is the Flutter desktop application under
  `desktop_gui/`, which had no entry point from the Python side at all.
  Fixing only the routing would have sent the flag to the wrong program more
  reliably.

  `--gui` now starts the desktop application, looking in a defined order: the
  `OPENSSL_ENCRYPT_GUI` override, the installed Flatpak
  (`com.opensslencrypt.OpenSSLEncrypt`), a built bundle in the source tree
  (release before debug), then a binary on `PATH`. If none is found it says
  so and names the ways to get one, rather than falling back to the legacy
  interface — silently starting a different program than the one asked for is
  the defect this fixes, so it is not the remedy for it either.

  The tkinter interface stays reachable as `--gui-legacy`; it needs no build
  step, which makes it useful where the desktop app cannot run.

  The Flutter toolchain is never invoked implicitly. `flutter run` compiles
  and executes code from the working tree, which is not something a `--gui`
  flag should do on the user's behalf, so it is only suggested in the
  not-found message. The launcher passes an argv list to `subprocess.run`
  with no shell, and the tests pin that.
- **`--pqc-keyfile`: a second implementation wrote the post-quantum private
  key in the clear, and the flag could never save** (gitlab#157):
  `crypt_cli.py` carried two independent copies of the keyfile save/load
  logic. `320305ee` added password-wrapping to the copy that existed then;
  `c41a3a1cb` ("fix for claude code massive deletions") reconstructed the
  file and reintroduced the pre-fix plaintext pattern as a second copy; and
  `aef4ab42` (gitlab#131/F16) later upgraded the wrapping to Argon2id, its
  own message describing "the one write site". The duplicate wrote
  `private_key` as bare base64 with no `key_encrypted` marker, and its loader
  read `private_key` unconditionally — so handed a properly wrapped keyfile
  it would have base64-decoded the AES-GCM ciphertext and used it as the key.
  The duplicate is deleted.

  Separately, `--pqc-keyfile` could not save through the documented
  `encrypt` subcommand: the save branch is gated on `--pqc-gen-key`, which was
  declared only on a vestigial monolithic parser inside `main_with_args`, so
  `encrypt --pqc-gen-key` exited 2 with `unrecognized arguments`. Naming a
  path that did not exist matched neither branch and raised nothing — the user
  got an ephemeral key, no file, and no way to open the ciphertext with the
  keyfile they believed they had made. (The legacy argument ordering, with an
  option before the subcommand, *did* reach the monolithic parser and save;
  that is how the cleartext writer above was reachable at all.)
  `--pqc-gen-key` is now declared on the `encrypt` subparser, naming a
  non-existent keyfile without it is refused with an instruction instead of
  ignored, and `--pqc-gen-key` without `--pqc-keyfile` — the mirror image, and
  newly reachable now that the flag exists — is refused too.

  The keyfile is also resolved **once**, before the overwrite branch, so both
  output paths use the same keypair. Deleting the duplicate without moving
  this left `--overwrite` with no keyfile handling at all: it encrypted with
  an ephemeral key and only reached the keyfile code afterwards, so an
  unreadable or missing keyfile was reported *after* the input had already
  been replaced. Caught in review; the input is now left untouched when the
  keyfile cannot be used.

  The keyfile is written through `create_secure_file(..., exclusive=True)`,
  so it is created 0600 rather than at the umask (typically 0644), a
  pre-planted symlink or FIFO at that path is refused rather than followed,
  and an existing file is never silently clobbered.

- **argv lint: a declared flag is not necessarily a correct flag**
  (gitlab#190): the lint checked that every flag the GUI sends exists on the
  target subcommand, but not that it can take the value placed after it.
  That is how gitlab#190 survived it — the GUI sends `-a <algorithm>`, and
  `-a` does exist, as the short form of `--armor`, a `store_true`. argparse
  sets `armor=True` and leaves the algorithm as an unrecognised positional,
  so the command exits 2 while every flag in it is "declared", and the
  user's cipher choice would silently have become "ASCII armor" had it
  parsed.

  The lint now checks arity too. Doing so required reading argv *elements*
  rather than string literals: the offending value is a Dart variable, not a
  quoted string, so a literal-only reader saw nothing after the flag at all
  and could not have found this no matter how the check was worded. The GUI
  call is corrected to `--algorithm`, so steganographic encryption works from
  the GUI for the first time.

  Commands that declare a positional are exempt, because a stray value is
  absorbed by it rather than rejected — `generate-password` is the live case,
  and it is also where this lint's flattening of `if`/`else` branches into one
  argv would otherwise have produced a false positive.
- **GUI command previews were not covered by the argv lint** (gitlab#191):
  the lint anchored on `_runCLICommand*(` call sites, so it checked every
  argv the GUI *executes* but neither of the two builders that construct a
  full command line and render it to the user as copy-pasteable text. Same
  defect surface — a preview that fails at argparse if pasted — and they
  build `args` the same way, so only the anchor had to widen; a missing
  builder is now a hard error rather than silent lost coverage.

  On this line the previews were already flag-clean — `--whirlpool-rounds`
  went with gitlab#189 — so widening the anchor added coverage without
  finding a defect here. It found one on 1.5.x.
- **GUI identity deletion sent `--contact`, a flag that never existed**
  (gitlab#185): `identity delete <name> --contact` exited 2 at argparse, so
  GUI contact deletion had never worked, and with no `--force` the CLI's
  confirmation `input()` raised EOFError on a non-tty pipe. It now sends
  `--kind own|contact` — the flag gitlab#173 added for exactly this choice —
  and `--force`, since the app runs its own confirmation dialogue.

  Getting this wrong is not cosmetic: deleting *both* entries destroys the
  own identity's private keys, making every file encrypted to it unreadable,
  and drops the contact's TOFU pin so a later import of that name is
  accepted as first use with no key-change warning.
- **`keyserver show-token` no longer prints part of the bearer token**
  (gitlab#178): the handler revealed the first 8 and last 4 characters with a
  plain `eprint`, bypassing the `debug_secret()` chokepoint every other
  secret in this codebase goes through. Twelve characters of a bearer token
  is still key material, and stderr is not a private channel — it reaches
  terminal scrollback, is merged by `2>&1`, and the desktop GUI keeps a
  persistent debug log.

  The command keeps its job: it reports whether a token is configured, in
  the standard redacted form (byte length plus a per-process keyed
  fingerprint), and names the token file. Reading the value back
  deliberately now goes through the same explicit `--debug
  --unsafe-show-secrets` opt-in as every other secret, instead of a private
  masking rule of its own. Rotate any token whose prefix may have been
  captured in a log.
- **Recovery-slot rewrites cannot destroy the ciphertext they manage**
  (gitlab#148): the envelope writer has an atomic path (temp file in the
  same directory, fsync, `os.replace`, mode preserved) and a truncating one
  that opens the destination `"wb"`. A crash or ENOSPC part-way through the
  truncating path leaves a shortened, unreadable file and no copy of the
  original — and when the destination is the input, that is the user's only
  ciphertext. Recovery slots exist precisely so a file survives losing its
  password, so destroying it while managing them defeats the feature.

  The CLI already chose the atomic path for same-file rewrites; the writer
  now derives that choice itself, immediately before the write, and no
  longer trusts the caller's `in_place` flag — a caller that omits it (the
  documented Python API example did exactly that) cannot truncate a file in
  place, and a caller that asserts it cannot skip the exclusions below.
  `output_file=None`, the sibling API's "rewrite in place" convention, is
  honoured rather than raising.

  Three cases cannot use the atomic path, because `os.replace` installs a
  *new* inode and each of them depends on the existing one surviving: a
  symlink on either side (the link itself would be replaced), a file with
  more than one hard link (the other name would keep the old envelope — for
  `remove-recovery` a silent revocation failure reported as success), and
  anything that is not a regular file (a FIFO named as both input and
  output would be destroyed rather than written through). The hardlink
  exclusion reverses an earlier decision, for the same reason the symlink
  one was made.

  Being excluded from the atomic path does **not** mean being unprotected:
  those cases must be written *through* the existing inode, so the writer
  copies the original to an fsynced backup beside it first, restores it —
  also fsynced, before the backup is removed — if the write fails, and
  removes it on success. If the restore fails too, the backup is kept and
  its location is printed to stderr, because at that point it is the only
  copy of the file and it is dot-prefixed, so an `ls` would not show it. A
  crash leaves the backup on disk for manual recovery; if it cannot be
  removed afterwards, that is reported rather than passed over, since it is
  a copy of the file as it was *before* the change — for `remove-recovery`
  still openable by the credential just revoked, for `rekey` by the old
  password.

  A same-file rewrite of something that is *not* a regular file — a FIFO or
  a device node named as both input and output — is now refused rather than
  written: no backup of it can be taken, so it could not be made
  recoverable. Nothing legitimate reaches that case.

  A failure to *open* the destination — a read-only file in a writable
  directory, an immutable one, a read-only filesystem — truncated nothing,
  so it no longer runs the recovery handler. Otherwise a routine permission
  error was reported as `CRITICAL: … the original could not be restored`
  and left a full copy of the envelope behind, for a file that was never
  touched.

  This makes the two write-through commands O(file) rather than O(header)
  for a symlinked or multiply-linked envelope, and they need free space
  equal to the file; noted in `docs/OPEN_QUESTIONS.md`.

  The envelope rekey fast-path carried a second, weaker copy of this write
  logic (no fsync, no same-file check), so the guarantee applied to the
  recovery-slot commands only. It now delegates to the same writer, which
  is byte-for-byte equivalent, so both paths get the same protection.

  Regression tests simulate a genuine disk-full failure part-way through
  the write — earlier coverage only proved that failing *before* any byte
  was written was safe — on both the atomic and the write-through paths,
  and assert the original bytes and inode survive with nothing left behind.
  One of them pins a mistake worth naming: the "your file is at *path*"
  guidance was originally carried in the raised exception, and `SecureError`
  replaces the message it is given with a generic string unless `DEBUG=1` is
  set in the environment. The test passed only because pytest sets
  `PYTEST_CURRENT_TEST`, which flips the same switch, so it asserted a
  message no user would ever have seen.

- **Desktop GUI: dead `plugin` subcommand controls removed or rewired**
  (gitlab#188 / github#105): the GUI's keyserver, pepper and integrity
  controls called `plugin keyserver`/`plugin pepper`/`plugin integrity`
  subcommands that have never existed — `plugin` offers only `sign`,
  `trust-key` and `list-keys` — so every one failed at argparse and was
  swallowed.

  The keyserver controls are **rewired to the commands that do exist**:
  cache clearing now calls `keyserver cache-clear --force` (the `--force`
  skips a confirmation no GUI subprocess can answer), and the connection
  test calls `keyserver status`. That command takes no `--url`, so the
  button is relabelled "Check status" and reports on the *configured*
  server rather than implying the URL in the field was probed.

  The pepper and integrity controls are **kept**: their CLI surface is
  planned (gitlab#193, gitlab#194), and they are declared in the argv
  lint's known-broken registry so the gap is tracked rather than silently
  tolerated — the lint will demand those entries be deleted the day the
  subcommands land.

  One integrity defect is fixed independently of that: batch verification
  treated *any* falsy result as a hash mismatch and reported "Integrity
  verification failed - hash mismatch". The underlying call returns
  `exitCode == 0`, so it cannot tell a genuine mismatch from an
  unreachable server or a missing command — and raising an integrity alarm
  for a healthy file is the worse error. It now reports only what is
  known: that integrity could not be confirmed.

- **Whirlpool removed from the desktop GUI** (gitlab#189 / github#106): the
  GUI offered Whirlpool as a hash option and emitted `--whirlpool-rounds`,
  which no subparser declares — so any encryption configured with it exited
  2 before doing work, and the GUI swallowed the error. Whirlpool is
  decrypt-only on this line and removed entirely in 1.5, so it has no place
  in a configuration for *new* encryption.

  The option is gone from the profile editor and from both argv builders
  (the executed one and the command preview). The gating it previously sat
  behind defaulted to *showing* the option whenever CLI version detection
  failed — the moment the GUI should be most conservative — so it is
  removed rather than inverted. Profiles saved by an older build can still
  carry a whirlpool entry, so the editor filters it out rather than
  assuming it is absent.

- **stdout-leak lint authorizes individual calls, not regions** (gitlab#150 /
  github#68): the whitelist that permits a `print()` to write to stdout —
  stdout carries decrypted plaintext and derived key material, so every
  emission must be individually justified — matched on file plus line
  proximity, with a tolerance of 50 lines against a documented ±5. Each entry
  therefore authorized any stdout `print()` within 50 lines of its anchor,
  and with several anchors in one file the windows merged: in
  `recovery_slots.py` they covered 299 lines spanning the code that handles a
  generated recovery code, so turning that `eprint` into a `print` would not
  have tripped the lint added to guard exactly that file. Line drift also
  forced a manual re-anchor on nearly every commit touching a whitelisted
  file.

  Entries now state the call's own source text and how many times it may
  appear, compared against `ast.get_source_segment` for **equality** with
  whitespace and black's magic trailing comma normalized away. Equality
  rather than a prefix, because a prefix leaves everything after it
  unconstrained — adding a credential to an authorized JSON payload would
  otherwise still match. The occurrence count closes the one dimension where
  shape matching is looser than a position anchor: a second copy of an
  authorized call no longer inherits the first's authorization. Path
  suffixes are matched on component boundaries, so a vendored or
  similarly-named module cannot inherit another's entries.

  One entry was stale in a way the old scheme could not detect: the
  `usb_creator.py` entry authorized a `print(` that exists only inside a
  *generated launcher-script string*, which raw-line matching cannot
  distinguish from code — and `eprint(` contains `print(`, so the validity
  check passed on the helper it was meant to exclude. That file has no real
  `print()` call, so the entry is deleted. New tests pin properties rather
  than positions: every entry must start with a `print(` call, the whitelist
  must describe exactly the calls that exist, a `print()` adjacent to a
  whitelisted call must not inherit its authorization, an authorized payload
  extended with a credential must lose it, a vendored path must not inherit,
  and an anchor must survive its own call being reflowed.

- **Desktop GUI identity listing has never worked** (gitlab#183 /
  github#100): `CLIService.listIdentities()` runs
  `identity list --include-contacts --json`, but `identity list` declared no
  `--json` flag, so argparse exited 2 and the GUI swallowed the failure into
  empty lists. Every consumer was affected — the Identity Management screen,
  the Decrypt tab's identity selector, and the main window — so the GUI
  always showed an empty identity list with no error. Third flag in this
  series that was emitted but never existed, after `--data`/`--alias`
  (gitlab#164) and `encrypt --random`'s character-class reads (gitlab#181).

  `identity list --json` now emits a single JSON document on stdout —
  `own` and `contacts` lists of `{name, email, fingerprint, kem_algorithm,
  sig_algorithm, created_at}` — and nothing else, since the GUI feeds all of
  stdout to a JSON parser; the human report is unchanged without the flag.
  The JSON channel is deliberately **not** display-sanitized: it is
  machine-readable, the transport escapes control characters, and the
  consumer renders. Display safety therefore belongs to the renderer, so the
  GUI sanitizes at the decode boundary — where the untrusted values enter
  the app, rather than per widget, which had already missed the recipient
  picker and the signature-verification picker, the two controls that decide
  who can read the plaintext and whose signature is trusted. Its sanitizer
  now escapes rather than blanks (matching the CLI's escape-not-strip rule,
  so a spoofing attempt stays distinguishable from an unrenderable glyph)
  and covers the C1 range, the bidi/format controls, U+2028/U+2029 and the
  zero-width set; ZWNJ/ZWJ stay untouched, being load-bearing in Persian and
  Indic scripts and in emoji sequences. Flutter honours bidi overrides in
  text rendering and, unlike a terminal, treats U+2028/U+2029 as mandatory
  line breaks, so those characters are now also rejected at the CLI's own
  import boundary alongside gitlab#172's terminal-control class.

  Two failure modes that let this bug hide for the feature's whole life are
  closed with it: the GUI no longer turns a failed `identity list` into an
  empty identity list (it raises, so the screen's error banner — previously
  dead code — actually renders), and a store entry that fails to load is now
  reported rather than silently absent, in both the JSON (`skipped`) and the
  human output. Presenting a short list as complete would silently drop a
  recipient, or make an own identity look deleted.
- **Global flags after a subcommand are relocated for every subcommand, not
  half of them** (gitlab#171 / github#89): `--debug`, `--verbose`, `--quiet`
  and the other top-level flags are declared on the main parser, so argparse
  rejects them once a subcommand has been seen. `preprocess_global_args`
  exists to move them to the front, but kept its own hand-maintained copy of
  the subcommand list, and that copy had drifted to 20 of the 42 real
  subcommands. For the missing 22 — including `identity`, `keyserver`,
  `telemetry`, `plugin`, `hsm`, `test`, `sign`, `verify-signature` and the
  recovery commands — argv was returned unchanged and the subparser rejected
  the flag with exit 2. The desktop GUI appends `--debug` after the
  subcommand at 19 call sites, so with its debug toggle on every one of those
  commands failed before doing any work. Both the preprocessor and `main()`
  now read a single module-level `SUBPARSER_COMMANDS` constant, so the two
  cannot drift again; a test asserts relocation works for every entry rather
  than for a list of names that would itself need maintaining.

  Relocating a flag is only half the job — argparse parses a subcommand into a
  fresh namespace and copies every key back over the parent's, so a subparser
  that declares the same option name silently overwrites the relocated value
  with its own default. Five subparsers (`recover`, `add-recovery`,
  `remove-recovery`, `verify-integrity` and the `test` subcommands) declare
  their own `--quiet`; those now use `default=argparse.SUPPRESS` so the key
  stays absent unless the flag is actually given there. Tests assert the flag
  survives a full parse, not merely that it was moved.

  Third-party HTTP loggers (`urllib3`, `requests`, `httpx`, `httpcore`) are
  now clamped to WARNING under `--debug`. `--debug` set the *root* logger to
  DEBUG, which was previously unreachable for `keyserver` and `telemetry`
  because argparse rejected the flag; urllib3 logs the full request line, and
  the keyserver interpolates the identifier — a fingerprint or an email
  address — into the request path, so contact metadata would have reached
  stderr and the desktop GUI's persistent debug log outside the
  `debug_secret()` chokepoint.

  Two latent argv-handling bugs found in the same code are fixed: `main()`'s
  scan for the command never actually skipped `--kdf-workers`' value (both
  branches fell through to the same `continue`), so with the flag now
  relocated to the front for every subcommand the value itself would have been
  read as the command name and silently routed to the monolithic parser; and
  `-t`/`--template` was listed as a value-carrying global flag, which was dead
  code — it is a subcommand option selecting KDF parameters, and making it
  reachable would have meant `encrypt -t hardened` silently encrypting at
  default cost. `--kdf-workers=4` (the `=` spelling) is now relocated too; an
  exact-token test missed it, leaving the same symptom live for that form.

  `verify-integrity --quiet` now always prints the `Signature: VALID/NOT
  VALID` verdict. `--quiet` is documented as shortening the trust warning, but
  it had been silently dropped for this command, and once it started working
  it would have reduced a failed verification to an exit code.
- **`identity import` accepts `--data-stdin` and `--alias`; GUI contact import
  works for the first time** (gitlab#164 / github#82):
  `CLIService.importContact` has always emitted `identity import --data <json>`
  plus an optional `--alias <name>`, but the parser accepted neither — only a
  required `--file` — so every contact import from the desktop GUI died at
  argparse with exit 2. The import parser now takes `--file` and
  `--data-stdin` as a required mutually exclusive group, and `cmd_import`
  reads whichever was given.

  The document is read from **stdin rather than argv**: `/proc/PID/cmdline` is
  world-readable, so an inline flag would publish the contact's name, email
  and fingerprint to every local process — and the GUI field feeding it is a
  free-text paste box, so a mis-pasted private key or passphrase would be
  exposed at `execve`, before the CLI could reject it. Both the stdin and the
  file path now parse through `SecureJSONValidator.validate_json_security`,
  picking up the pre-parse nesting-depth scan added for #94, and a document
  that is not a JSON object is rejected with a clear message instead of a
  `TypeError` from inside `import_public`.

  `--alias` stores the contact under a local name instead of the one in the
  document. The fingerprint is computed from the algorithms and public keys
  (`calculate_fingerprint_v2`) and does not cover the name, so an alias cannot
  mask a key substitution; the alias is run through `validate_identity_name`
  because the name becomes a directory name under the identity store. The
  rename happens before `add_identity`, so TOFU key-change pinning keys on the
  name actually stored — covered by an end-to-end test that imports a
  different key under an existing alias and asserts the import is refused.

  Because the document and the interactive key-change confirmation would
  otherwise share one channel, the refusal to replace a pinned key now keys on
  the document's *source* rather than on `isatty()` alone: a pty EOF is soft,
  so a supplier sending `{...}<^D>yes` could otherwise have answered its own
  trust prompt. A stdin-sourced document never reaches the prompt and always
  requires `--allow-key-change`.

  Both input paths are read through a shared bounded read, so the file path is
  no longer materialised before its size is checked, and `--file` now requires
  a regular file — a FIFO or `/dev/zero` previously passed the `exists()`
  check and blocked forever. Identity documents are read and written as UTF-8
  explicitly rather than in the locale default, under which a name or email
  could round-trip to different characters while the ASCII key fields kept the
  fingerprint check passing.
- **Desktop GUI: main screen no longer asserts on teardown** (gitlab#143 /
  github#61): `_MainScreenState.dispose()` cleaned up the debug overlay through
  `_hideDebugWindow()`, which calls `setState()` — but by the time `dispose()`
  runs the element is already defunct, so Flutter's
  `_lifecycleState != _ElementLifecycle.defunct` assertion fired on every
  shutdown of the main screen in debug builds (in release builds assertions are
  compiled out, but marking a defunct element as needing rebuild is still
  wrong). `dispose()` now detaches the overlay entry through a new
  `_removeDebugOverlay()` helper that touches no widget state; the interactive
  hide path keeps its `setState()`. Covered by a teardown regression test.

- **`template list` and `compare --format json` now emit JSON** (gitlab#167 /
  github#85): `--format {table,json}` was declared and never read on either
  handler, so a caller could request the machine-readable form, receive exit 0,
  and get nothing on stdout. Both now write the document to stdout with the
  human report left on stderr, and `template` no longer exits 0 for an
  unrecognised subcommand. The payloads deliberately omit the security score
  and level: for the metadata-bearing template format those are taken verbatim
  from the file and never recomputed, and templates are ranked by that value,
  so publishing it as an authoritative rating would be the wrong direction to
  resolve that in (gitlab#169) — the `compare` document carries the two
  templates' names and use-cases plus the security and performance verdicts,
  each labelled with its trust `basis` (`template_declared` for the
  self-asserted security verdict, `analyzer_computed` for performance) so a
  machine consumer can tell them apart. Every field is length-bounded and
  type-coerced, since a template file is any document a local process can place
  in the template directory.

- **`telemetry` reports failure through its exit code** (gitlab#166 /
  github#84): the command ended in an unconditional `sys.exit(0)`, and every
  failure inside the handler — plugin unavailable, plugin initialisation
  failure, a refused `opt-out`, a failed `flush` — only printed to stderr and
  returned. A caller could not tell a completed opt-out from one that never
  happened, which matters because opt-out is destructive: it deletes pending
  events and the API key. Any wrapper checking the exit status would have
  reported a user's telemetry data as deleted when it was not, or cleared local
  state believing a failed upload had succeeded. Declining the confirmation
  prompt now returns a distinct status as well, so a caller can tell "the user
  said no" from "done" and from "it broke". The success message no longer
  overstates the effect: opt-out writes no persistent setting, so telemetry can
  be switched on again by `OPENSSL_ENCRYPT_TELEMETRY=1` or a config file, which
  registers a new key.

- **`analyze-config` no longer claims post-quantum protection that is not
  configured** (gitlab#166 / github#84): `--pqc-algorithm` defaults to the
  string `"none"`, and five separate places tested the raw value for
  truthiness, which a non-empty string satisfies. The report therefore said
  `post_quantum_enabled: true`, `post_quantum_ready: true` and estimated
  longevity as "quantum-resistant" for a configuration with post-quantum off,
  while suppressing the recommendation to enable it — asserting a protection
  the user did not have and withholding the advice that would provide it. All
  five now use one predicate that normalises the value, so `"none"`, `"None"`,
  whitespace, empty and non-string values are treated as absent. The reported
  overall score for such a configuration drops slightly, because it no longer
  receives a post-quantum bonus it had not earned. Correcting this also exposed
  a latent crash: the branch recommending post-quantum encryption was
  unreachable while the flag was wrongly read as enabled, and it indexed
  `--use-case`, which argparse leaves as `None` rather than empty — so
  `analyze-config` with no options now runs instead of failing.

- **Telemetry confirmation prompts no longer traceback without a terminal**
  (gitlab#166 / github#84): `telemetry clear` and `telemetry opt-out` called
  `input()` directly, so a caller with no usable stdin — a GUI subprocess or a
  CI job — got an `EOFError` traceback and an exit code outside the command's
  own contract. Both now treat that, and an interrupt, as a decline. Declining
  returns status 3 rather than 2, so it cannot be confused with argparse's
  usage-error code.

### Security

- **A contact stored under an own identity's name can no longer substitute
  its keys** (gitlab#173, ADVISORY 2026-15): `get_by_name` resolves own
  identities before contacts, but `add_identity` chose its destination purely
  from whether the identity was an own one. Importing a contact whose name
  matched an existing own identity created a *shadowed* contact entry —
  invisible while the own identity existed, because every lookup resolved the
  own identity first. `delete_identity` removed only the first location it
  found, so deleting the own identity left the shadow behind and `get_by_name`
  then resolved to the contact's keys under a name the user trusts. Since
  recipient resolution goes through `get_by_name`, that is a live key
  substitution: files encrypted to that name go to the attacker's key. The
  TOFU key-change dialogue does fire on the import, but it is a gate about a
  *changed key* — designed to be passable with `--allow-key-change`, and
  silent when the fingerprints happen to match.

  `add_identity` now refuses a name that already exists as the other kind, in
  both directions and independently of the key-change gate: one name resolves
  to one key, so the collision fails closed on its own. `delete_identity`
  removes both locations, so a store that already contains a shadow cannot
  promote it. `IdentityStore.find_shadowed_names()` reports colliding names,
  and `identity list` surfaces them in both its human output and its `--json`
  document (a `shadowed` key), so an existing shadow is visible rather than
  silent.

  Review of the fix caught that deleting both sides had become a trap: the
  warning told users to remove "the one you did not intend to keep", but
  `identity delete` had no way to do that and removed both — destroying the
  own identity's private keys (making every file encrypted to it unreadable)
  *and* the contact's TOFU pin, so a later import of that name would be
  accepted as first use with no key-change warning at all. `identity delete`
  now takes `--kind own|contact|both` (default `both`), shows both entries
  and both fingerprints before the confirmation, and says what each deletion
  costs. `contacts` is also reserved as an entry name: it is the store's own
  container directory, so an entry of that name was written *into* it —
  unlistable yet resolvable, and deleting it would have removed every pinned
  contact in the store.

- **Imported identity email can no longer forge the fingerprint line with
  terminal escapes** (gitlab#172, ADVISORY 2026-14): `Identity.import_public`
  validated the identity name but took `email` completely raw, and the CLI
  printed it unsanitized directly above the `Fingerprint:` line in
  `identity import`/`list`/`show`. A JSON string may carry `\u001b` escape
  sequences — the JSON security validator rejects only *literal* control
  characters, whose escaped source text is printable — so a crafted bundle's
  email could move the cursor and overwrite the genuine fingerprint with one
  the victim trusts. Out-of-band fingerprint comparison is the only
  authenticity mechanism the identity design has, so forging that readout
  enables exactly the key substitution the TOFU ceremony exists to surface.
  The same class existed on error paths: a rejected identity name or
  `--alias` was interpolated verbatim into the `IdentityError` message the
  CLI echoes.

  Security review of the fix found the same class live on **every other
  identity display surface**, including one reachable by a fully remote
  attacker: the keyserver TOFU trust prompt printed a fetched bundle's
  `name`/`email`/`created_at` raw around the very fingerprint it tells the
  user to verify out of band (`created_at` is printed *after* the
  fingerprint and was completely unconstrained) — and the bundle's
  self-signature is no defence, since it verifies against the signing key
  shipped *in* the bundle. `identity create --email` was the producer-side
  gap: the value is exported verbatim and uploaded, attacking other users'
  prompts. Stored identity files were a third channel (an
  `--identity-store` directory from an archive or shared folder feeds
  `list`/`show` and the TOFU key-change warning without any import-time
  check), and a signature sidecar leaked through three fields: its
  `signer_fingerprint` printed on the unknown-signer error path before any
  cryptographic check, its `algorithm` echoed by the unsupported-algorithm
  error pre-verification, and its display-only `component` name — deliberately
  excluded from the signed payload, so any tamperer can rewrite it on a
  *valid* signature — printed inside the ✅ GOOD-signature verdict block. A
  keyserver's raw HTTP error body (unbounded remote text) also reached the
  terminal through exception messages.

  The fix validates at every boundary and sanitizes at every display:
  `import_public`, `Identity.generate`, `Identity.load`, and
  `PublicKeyBundle` now validate `email` (string, ≤ 320 chars, no control
  characters), `fingerprint` (the colon-separated lowercase hex shape the
  tool has always written), and `created_at` (≤ 64 chars, no controls);
  `parse_signature` format-validates `signer_fingerprint`, `algorithm`, and
  every `component` name; keyserver HTTP error bodies are truncated and
  sanitized; and `identity.json` is read bounded, explicitly UTF-8, and
  through the JSON security validator, so a hostile store directory cannot
  DoS `identity list`. A display
  sanitizer escapes C0 controls, DEL, the C1 range (one-byte CSI
  introducers included), backslash (so escaped output is unambiguous), and
  the bidi/format controls (which VTE/Kitty honour and which can visually
  reverse an email within its line) at every terminal display of identity
  name/email/fingerprint, the keyserver trust prompt and `keyserver search`
  display, the TOFU key-change warning, the verified-signature sender line,
  and every identity CLI error path. Escaping rather than stripping keeps
  the evidence visible — the user sees `\x1b[1A` instead of having their
  display rewritten. Contacts and cached keyserver bundles imported by
  earlier versions with crafted fields are neutralized at display time by
  the same sanitizer.
- **`encrypt --random` has a safe delivery channel for the generated password**
  (gitlab#152 / github#70): the password was printed to **stderr** in a banner,
  held for a 10-second countdown, then "cleared" with ANSI escapes. stderr is
  merged into stdout by `2>&1` and lands in terminal scrollback, `script(1)`
  transcripts, CI job logs and the desktop GUI's persistent debug log; the
  screen-clear repainted the visible screen and removed the password from none
  of those. A non-interactive caller had no way to receive it at all.

  `--random-password-out PATH` now writes it to a file created 0600 through the
  same hardened primitive as the recovery-code channel (gitlab#146): `O_EXCL`
  and `O_NOFOLLOW`, non-regular and foreign-owned targets rejected, mode pinned
  with an unconditional `fchmod`, and both the file and its directory entry
  fsynced. Naming a destination replaces the display rather than adding to it,
  and a destination equal to `--input` or `--output` is refused — equal to the
  output it would have been truncated by the ciphertext write moments later,
  sealing the file under a password that no longer existed anywhere, and
  reporting success.

  A destination is **required** whenever the password cannot be displayed:
  stderr not a terminal, or `--quiet`, which suppresses the banner entirely.
  Encrypting anyway would have produced a file nobody could open. The password
  is now delivered *before* the file is encrypted, on both channels — disclosing
  after the ciphertext is written means any later failure (armor, steganography,
  the permissions call, the audit log) leaves an encrypted file whose password
  was never shown. If encryption then fails, the password file is deliberately
  **not** deleted — a failure does not prove the ciphertext was not written —
  but its existence is now reported.

  The retained terminal display no longer claims to erase anything; it states
  plainly that the password is in scrollback and in any transcript of the
  session. The generated password is also registered with the audit-log
  redactor, which its shape heuristic would not otherwise match.
- **`encrypt --random` crashed instead of running** (gitlab#181 / github#96):
  the handler read `args.use_lowercase` and three siblings, which are declared
  on `generate-password` and on the monolithic parser but not on the `encrypt`
  subparser — and `encrypt` always routes through the subparser. The feature
  had never worked, which also means the stderr display above was unreachable
  in practice. The reads now default to all character classes enabled.
- **`keyserver login <client_id>` no longer appears in the `--debug` argv dump
  or in the keyserver logs** (gitlab#171 / github#89): `client_id` is a
  positional argument, so `SECRET_VALUE_CLI_OPTIONS` — which matches option
  *names* — could not redact it, and the login request body is
  `{"client_id": ...}` with the password optional, meaning the client_id alone
  yields access and refresh tokens. `sanitize_argv_for_debug` now redacts the
  value following any subcommand in the new `SECRET_POSITIONAL_SUBCOMMANDS`
  set (`set-token`, `login`), and three `logger.info` calls in the keyserver
  plugin no longer interpolate the client_id. Newly *reachable* rather than
  newly introduced, and only on this development branch: until the global-flag
  fix in this release, argparse rejected `--debug` after `keyserver`, so
  neither code path could run in any released version.
- **Third-party HTTP loggers are clamped under `--debug`** (gitlab#171): the
  `--debug` handler sets the *root* logger to DEBUG, and urllib3 logs the full
  request line. The keyserver interpolates the identifier — a fingerprint or
  an email address — into the request path, so enabling `--debug` for
  `keyserver`/`telemetry` would have written contact metadata to stderr and to
  the desktop GUI's persistent debug log, outside the `debug_secret()`
  chokepoint. `urllib3`, `requests`, `httpx`, `httpcore` and `asyncio` are now
  held at WARNING.
- **Plugin sandbox no longer authorizes sibling directories via a bare path
  prefix** (gitlab#133 / F15, GHSA-vr4h-5xqv-xxxf): `PluginSandbox._is_safe_path` allowed a
  path with a plain string-prefix match, so a sandboxed plugin `foo` (without
  `READ_FILES`) could read/write another plugin's directory `.../plugins/foobar`
  because it shared the `.../plugins/foo` prefix — a cross-plugin access break
  within the same user. Each allowed directory is now matched as itself or with a
  trailing separator (`dir` / `dir + os.sep`), so a prefix-sharing sibling is
  refused.

- **Keyserver bearer token is redacted in the `--debug` argv dump** (gitlab#134 /
  F17, GHSA-jqqp-pf9j-889j): the `keyserver set-token <token>` positional bearer token was
  echoed in cleartext by the `--debug` `sys.argv` dump (even without
  `--unsafe-show-secrets`), persisting the credential in logs/terminal history.
  The positional after `set-token` is now routed through the `debug_secret`
  redaction chokepoint like other secret CLI values.

- **Trust-anchor enrollment requires the full fingerprint (no suffix match)**
  (gitlab#136 / F21, GHSA-xg52-638v-jc5m): `enroll_trust_key` bound a plugin-signing trust
  anchor using suffix-tolerant matching, so confirming a short (forgeable) GPG
  key id could enrol an attacker's colliding key — which then vouches for
  malicious plugins under the ENFORCE signature policy. Enrollment now requires
  the confirmed value to equal the full primary-key fingerprint exactly
  (case-insensitive, whitespace-stripped); short/partial confirmations are
  rejected.

- **PIV smartcard PIN materializes one fewer unwipeable copy** (gitlab#135 /
  F20): `TokenSession.login` decoded the PIN through an intermediate immutable
  `bytes()` before the `str` the PKCS#11 binding requires, leaving an extra
  non-zeroable plaintext PIN copy on the heap. It now decodes the wiped bytearray
  directly, so only the binding-required `str` (an accepted, minimized-lifetime
  residual) is materialized; the PIN bytearrays are still zeroized. Memory
  hygiene only — no behavior change.

- **Portable-USB integrity now detects added executables and protects
  root-level autorun files; the hash-manifest fallback uses the per-drive salt**
  (gitlab#132 / F13 + F19, GHSA-8jx3-27qf-3p97): the module's threat model
  treats the removable drive as untrusted (physical write access). Integrity
  verification previously only re-hashed the files listed in the manifest, so a
  file **added** to the drive — including a root-level `autorun.*` payload (which
  lives above the portable directory and is auto-executed by the OS on insert) —
  was never noticed and verification still passed. New drives now write a v2
  integrity manifest that is an **allowlist** of every file in the tool tree
  (plus the root `autorun.inf`/`autorun.sh`/`.autorun` hashes), so verification
  flags **any** file added afterward — a planted `.dll`/`.so`/`.pyd`/`.exe` or
  any other payload, not just a fixed set of extensions — and any tampered,
  added, or removed root autorun file. The user's mutable workspace (`data/`)
  and `logs/` are excluded, so the normal use case (encrypting files onto the
  drive) still verifies. Drives created before this fix carry no v2 marker and
  verify exactly as before (backward compatible); re-create a drive to gain the
  stronger checks. Separately, the cryptographic hash-manifest
  fallback path derived its key with the global fixed salt (F19); it now uses the
  drive's unique per-drive salt (`salt.bin`), matching the main key-derivation
  path already hardened earlier.

- **The weak 10k-PBKDF2 dual-encryption file-password verifier is no longer
  trusted; the mismatch state fails closed** (gitlab#131 / F18,
  GHSA-fmjx-p826-6fvr): dual-encrypted files carried a `pqc_dual_encrypt_verify`
  hash — a 10,000-iteration PBKDF2 pre-check over the file password stored in
  cleartext metadata — that an attacker with the file could brute-force offline
  to recover the second-factor file password. That pre-check is no longer
  recomputed or trusted (and is no longer propagated into re-processed
  metadata): the file password is authenticated by the dual-encryption AES-GCM
  tag during keystore key retrieval, which derives the file key with the
  keystore's own Argon2id KDF and is not brute-forceable offline. The one state
  where the AES-GCM tag would not gate the file password — a file that claims
  dual encryption backed by a non-dual keystore key entry (a metadata/keystore
  mismatch) — now fails closed in `get_key`, so removing the weak pre-check
  cannot let a wrong file password through. Legacy dual-encrypted files still
  decrypt unchanged; re-encrypt them to drop the weak verifier from their
  metadata.

- **`.pqc` keyfiles wrap the private key with Argon2id instead of PBKDF2-SHA256
  100k** (gitlab#131 / F16, GHSA-fmjx-p826-6fvr): a keyfile created with
  `--pqc-keyfile` wrapped the long-lived PQC private key under a key derived
  from a single PBKDF2-HMAC-SHA256 pass at 100,000 iterations — below the OWASP
  floor and far weaker than the Argon2id used for file and keystore material, so
  an attacker who obtained the keyfile could brute-force the wrapping password
  cheaply offline. New keyfiles now derive the wrapping key with Argon2id and
  record a self-describing `key_kdf` descriptor; the redundant trailing SHA-256
  is dropped. Existing PBKDF2-wrapped keyfiles still decrypt unchanged (no
  `key_kdf` → legacy path). The Argon2 cost read from a keyfile is bounded
  (memory ≤ 2 GiB, time ≤ 64, parallelism ≤ 16) so a tampered keyfile cannot
  OOM the host on decrypt before the AES-GCM tag authenticates. Re-wrap existing
  keyfiles (regenerate or re-save) to move them onto Argon2id.

- **Unsigned third-party plugins are refused by default (signature policy now
  ENFORCE)** (gitlab#130, GHSA-587j-4r3v-cm2c): the plugin loader defaulted to
  `warn`, so an unsigned/unverifiable non-built-in plugin was exec'd in the host
  process after only an AST denylist scan — a scan that is bypassable (e.g.
  `getattr`/`__import__` indirection), giving arbitrary code execution to anyone
  who could drop a `.py` into a plugin directory. The default signature policy is
  now `enforce`: a non-built-in plugin must carry a valid detached signature from
  an enrolled trust anchor or it is refused before its code is imported. Built-in
  bundled plugins keep their trust shortcut and are unaffected, so no shipped
  functionality changes. Users who deliberately load unsigned third-party plugins
  can opt back into the old behavior with
  `OPENSSL_ENCRYPT_PLUGIN_SIGNATURE_POLICY=warn` (or `off`), or an explicit
  `signature_policy=` argument; an unrecognized env value now fails closed to
  `enforce` with a warning rather than silently weakening the policy.
  Additionally, the built-in trust shortcut is now scoped to the genuinely
  shipped plugin subtree: the advertised third-party drop directories
  (`plugins/user`, `plugins/community`, `plugins/official`) are no longer
  treated as built-in, so a plugin placed there must pass the full signature +
  AST + TOCTOU gate — otherwise the ENFORCE default would have been bypassable
  by dropping an unsigned plugin into the directory the tool advertises for
  third-party plugins.

- **Decryption refuses crafted files/keystores whose KDF cost would exhaust
  memory** (gitlab#128, GHSA-7894-5gw8-69hr): Argon2 `memory_cost`, scrypt `N`,
  and balloon `space_cost` read from file metadata (and from a keystore header)
  were passed to the KDF before authentication with no upper bound — scrypt's
  own `maxmem` guard was even computed from the attacker-supplied `N`, so it
  could never trip. A single crafted file could drive a multi-terabyte
  allocation and OOM-crash the host on decrypt, with no correct password
  required. Decryption now estimates peak memory before any KDF runs and refuses
  when it exceeds an 8 GiB safety ceiling — 4× the largest shipped preset, so no
  legitimately written file is affected — overridable per file with
  `--allow-high-kdf-cost` or an interactive confirmation (users may still choose
  expensive parameters for their own files). The same ceiling is enforced on
  every key-derivation path that consumes untrusted metadata — standard and
  streaming decrypt, the envelope rekey fast-path, recovery-slot add/remove,
  asymmetric `--no-verify` decrypt, and the PQC keystore header — and the scrypt
  memory estimate (previously under-reported as zero, which would have let a
  high-`N` file slip past the ceiling) is corrected. CPU/time cost stays
  advisory — only memory, which OOM-kills uninterruptibly, is hard-guarded.

- **Identity-file unlock bounds its Argon2 cost parameters** (gitlab#129,
  GHSA-783h-8q2f-f762): an identity file's password-protection block carried an
  unbounded `memory_cost` read straight from JSON, and `_derive_key` fed it to
  Argon2 before the AEAD tag authenticated the private key — a tampered or
  attacker-authored identity with a gigabyte-scale `memory_cost` OOM-crashed the
  host on unlock, pre-authentication (same class as gitlab#128 on the
  identity-file surface). The Argon2 cost parameters are now clamped to sane
  maxima (memory ≤ 2 GiB, time ≤ 64, parallelism ≤ 16) before derivation.
  Legitimate identities use the 64 MB default, far under the cap, so no file
  changes behavior.

- **Balloon KDF fails closed on v14+ metadata missing `space_cost`**
  (security review 2026-07-13 INFO-2, gitlab#125): the decrypt-side
  derivation fell back to the historically weak `space_cost=16` whenever
  the field was absent from balloon metadata. That fallback is load-bearing
  for v11 files written by released v1.4.0–v1.4.3 (pre-M3, guarded by
  `test_balloon_defaults_m3.py`) and is kept for v11–13 — but v14 postdates
  the M3 fix, so every released v14+ writer persists the field; a missing
  `space_cost` at v14+ can only be crafted or corrupted metadata and now
  raises a clear `ValueError` instead of silently deriving with ~512 bytes
  of memory hardness. The parallel KDF path needs no gate of its own (v13+
  parallel dispatch delegates to the sequential, gated path — invariant now
  pinned by a test). No legitimately written file changes behavior.

- **The legacy no-hash-iterations KDF seed is now wipeable and wiped**
  (security review 2026-07-13 INFO-1, gitlab#124): with no hash iterations
  configured, `generate_key` built its seed as the immutable concatenation
  `password + salt + hsm_pepper`, which the existing wipe at the return
  site silently refused (M10 — immutable input). The seed is now written
  into one exact-size `bytearray` through a memoryview and is effectively
  zeroized in the `finally`, including when a KDF rebinds the working
  variable. Legacy sequential formats only; derived keys are byte-identical
  (pinned by golden-value regression tests).

- **`derive-password` no longer leaves the HSM pepper and derived-key
  copies unwiped** (security review 2026-07-13 LOW-1, gitlab#123): the
  handler held the hardware pepper as immutable bytes that were never
  zeroized, and "cleaned up" the derived key by wiping a throwaway
  `bytearray(key)` copy while the printed output slice stayed resident.
  The pepper is now held in a wipeable buffer from acquisition (a mutable
  plugin buffer is wiped in place), the truncated output is copied into a
  `bytearray` via a memoryview (no intermediate immutable slice), and both
  are zeroized in a `finally` on all exit paths. The immutable `bytes`
  returned by `generate_key` remains a documented accepted residual (M10
  design, common to all callers). Derived outputs are unchanged.

### Internal

- **Batch tab: steganography (gitlab#155 P24) declined and pinned**: a
  batch run would need a distinct cover file per input plus per-pair
  capacity checks — a new design, not parity wiring — so single-file
  steganography stays on the Encrypt tab and `batch_parity_test.dart` now
  pins the absence as a decision. With P20–P23 long landed (shared
  hash/KDF, HSM and pepper sections, all pinned), this closes gitlab#155.

- **The gitlab#198 has-a-caller lint had never scanned the widget
  directories** (gitlab#198 follow-up, gitlab#217): its caller scan read
  only top-level `lib/*.dart`, while every tab and shared widget lives in
  `lib/tabs/`, `lib/widgets/` and `lib/screens/` — so 13 of the 14
  `KNOWN_UNWIRED` exemptions described Encrypt-tab wiring that in fact
  existed (gitlab#153's keyfile/composition/parallel-KDF controls among
  them), and the registry hid the one real gap. The scan now recurses; the
  registry is pruned to the verified truth: `decryptFromSteganography` has
  no caller (the Decrypt tab has no steg-extraction UI — new gitlab#217),
  `configurePepperDeadman` waits on the pepper CLI (gitlab#193),
  `validateCascade(strict:)` has no control, and the explicit
  `independentXor` flag is deliberately unexposed (it is already the CLI's
  default composition). Also fixed: the extractor no longer misparses the
  `commandRunnerOverride` function-typed field as a service method, and the
  argv lint's pinned interpolated-flag set follows the gitlab#214
  brace-free spelling (`--$hashName-rounds`, byte-identical argv).

- **Desktop GUI: `flutter analyze` is clean — 77 issues to 0** (gitlab#214 /
  github#125). Warnings: removed the unused
  `_isPostQuantumAlgorithm`/`_getNonPostQuantumAlgorithms` duplicates from
  `_SettingsScreenWrapperState` — copy-paste leftovers of the pair that lives
  (and is used) in `_BatchOperationsTabState`; the settings wrapper has no
  algorithm UI, so no wiring was missing — and the never-called `openAdvanced`
  helper from `test/batch_parity_test.dart`. Deprecations (Flutter 3.44):
  `Radio`/`RadioListTile` `groupValue`/`onChanged` migrated to `RadioGroup`
  ancestors (per-tile disabling via `enabled: !_isLoading`);
  `DropdownButtonFormField.value` renamed to `initialValue` at all 17 sites
  after verifying in the SDK that `didUpdateWidget` still syncs a changed
  `initialValue` into the field state, so rebuild-driven updates behave as
  before; `ReorderableListView.onReorder` moved to `onReorderItem`, which
  takes over the manual `newIndex -= 1` adjustment; `withOpacity` replaced by
  `withValues(alpha:)`. The four `use_build_context_synchronously` hits in
  `_SettingsScreenState` now guard with the State's own `mounted` instead of
  `context.mounted`. Remaining `prefer_const_*`/interpolation/conditional-
  assignment lints auto-fixed via `dart fix --apply` (diff reviewed; the
  `cli_service.dart` rewrites are argv- and semantics-identical). Two
  pre-existing `// ignore: use_build_context_synchronously` suppressions
  (settings reset dialog, profile-created snackbar) hid real
  shadowed-dialog-context bugs — the State's `mounted` says nothing about
  the dialog's context; the settings-reset dialog now pops before the
  await (popping after the gap could pop the wrong route if the dialog
  was barrier-dismissed mid-reset) and the profile-created snackbar
  resolves its messenger before the await, no suppression needed.
  `pubspec.yaml`'s SDK floor raised to `^3.10.0` (Flutter 3.44), which is
  where the migrated `RadioGroup` / `initialValue` / `onReorderItem` APIs
  exist. All 61 widget tests pass.

  Parity follow-up from the 1.5.x review round (gitlab#215 item 8):
  Decrypt/Encrypt tab failure results are sanitized
  (`InputValidator.sanitizeForDisplay`) before rendering — the exception
  embeds raw CLI stderr, which on the asymmetric path can carry
  attacker-influenced signer text; the Decrypt tab loads identities only
  in Pro mode (Simple mode never renders the asymmetric section, so it no
  longer shells out for data it never shows); and
  `decrypt_tab_asym_test.dart` installs the gitlab#211 fake-CLI seam
  instead of spawning the real CLI inside the test binding, with both new
  test files resetting via `CLIService.resetForTesting`.

- **The combined-pepper concatenation is now documented as an accepted
  residual** (gitlab#117): `_combine_peppers` joins the HSM and remote
  peppers and the result enters the v14 seed encoder as one length-prefixed
  field, so the boundary between them is not itself prefixed. Not
  exploitable — both peppers are fixed-length and tool-generated, so no two
  distinct pairs can collide — and not fixable inside v14, whose seed
  encoding is pinned by cross-line golden vectors. Recorded at the site, and
  pinned by tests over the two assumptions that make it safe, so a future
  variable-length pepper source fails there rather than silently
  invalidating the analysis.

- **Desktop GUI widget tests: corrected button finders**: the Rekey and Secure
  Shred screen tests looked their action button up with
  `find.widgetWithText(ElevatedButton, ...)`, but both buttons are built with
  `ElevatedButton.icon`, whose runtime type is the private
  `_ElevatedButtonWithIcon` subclass. `find.byType` compares `runtimeType`
  exactly and does no subtype test, so those finders matched nothing and the
  tests could never pass. They now match on `find.bySubtype<ElevatedButton>()`.
  The Rekey tap test additionally calls `ensureVisible()` first — the button
  sits below the fold of the 800x600 test viewport, so the tap previously
  missed silently.

- **Completed plan documents removed from `docs/`** (plan-tracker
  verification 2026-07-13, mirroring the 1.5.x cleanup):
  `FORMAT_V14_PLAN.md`, `FORMAT_V14_IMPLEMENTATION_PLAN.md`,
  `V14_REVIEW_LOW_FIX_PLAN.md` and `V14_REVIEW_FIXES_2026-07-10.md` — all
  steps verified implemented in this branch's code before removal;
  recoverable via git history.

- **`KDF_CHAIN_SECURITY_RESEARCH.md` moved** from the repo-root `docs/`
  into the package documentation (`openssl_encrypt/docs/`), joining the
  other shipped guides.


## [1.4.8] - 2026-07-12

### Added

- **Documentation: KDF-chain security research report**
  (`docs/KDF_CHAIN_SECURITY_RESEARCH.md`): literature review (verified,
  cited) on the security of sequential/chained KDF constructions vs.
  parallel XOR combiners — robust-combiner theory, cascade counterexamples,
  generic-attack bounds, and the open questions relevant to this project's
  KDF cascade design.

- **`check-password` command**: a read-only subcommand that reports the strength
  of a password without encrypting anything. Prints the pattern-aware strength
  category, entropy (pattern-aware and raw), detected-weakness warnings, and
  pass/fail against a chosen `--password-policy` (with `--strict-strength`
  supported). The password is read from `CRYPT_PASSWORD`, a piped stdin, an
  interactive prompt, or (discouraged, with a warning) the `-p`/`--password`
  flag. Human output goes to stderr; `--json` emits a machine-readable report on
  stdout. Exits non-zero when a policy is applied and the password fails it, so
  it can be used as a scriptable gate. (Backported from 1.5.x.)
- **Pattern-aware password strength estimation**: password strength feedback now
  detects predictable structure (dictionary words, l33t substitutions, keyboard
  walks, ascending/descending sequences, repeats, dates) instead of relying on
  the raw character-space entropy alone, which over-rated structured passwords
  (e.g. `Password1!`). Uses the optional [`zxcvbn`](https://pypi.org/project/zxcvbn/)
  package when installed, and a built-in heuristic fallback otherwise — `zxcvbn`
  is **not** a production dependency. Behaviour is **advisory by default**: the
  displayed strength label and new "Password weakness" warnings reflect the
  pattern-aware estimate, but the `--min-password-entropy` gate still uses the
  raw measure, so passwords accepted before remain accepted. The new
  `--strict-strength` flag (enabled automatically by the `paranoid` policy) makes
  the gate reject passwords whose pattern-aware strength is too low. This only
  affects password validation when encrypting; it never affects decryption.
  (Backported from 1.5.x.)

### Fixed

- **Test: `test_fallback_notice_respects_quiet` is now deterministic
  against the environment** (gitlab#122, 2026-07-12): the CI test job
  exports `PQC_QUIET=true`, and `PQCipher.__init__` computes
  `self.quiet = quiet or PQC_QUIET` — so the test's `quiet=False`
  reader was forcibly quiet in CI, the legacy-KEM-derivation notice
  never appeared, and the assertion failed on release-branch/tag
  pipelines (the only pipelines that run the test job; `feature/*`
  pipelines skip it, which is why this never surfaced during
  development). The test now patches the module-level `PQC_QUIET`
  constant to `False` so it exercises the `quiet` parameter itself.
  Product behavior is unchanged — `PQC_QUIET` is a deliberate global
  silencer and correctly suppresses the notice.

- **Legacy-KDF retry classification is now structural** (v14 follow-up
  review LOW-4, gitlab#116, 2026-07-11): two classification gaps in the
  v12/v13 legacy-KEM-key retry — both fail-closed, none attacker-usable.
  (1) The adapter retry caught only `cryptography.exceptions.InvalidTag`,
  but the custom XChaCha20Poly1305 wrapper converts that into the
  project's `AuthenticationError`, so adapter-path xchacha legacy files
  skipped the retry — it now catches both. (2) The native classifier was
  over-broad (`except Exception`), converting structural errors (e.g.
  "Ciphertext too short") into "authentication failure" and triggering a
  pointless retry, contradicting the `decrypt()` docstring — it is now
  narrowed to `(InvalidTag, AuthenticationError)`. (The 1.5.x threefish
  part of this finding does not apply: Threefish is not a PQC data
  cipher on this line.) The retry remains scoped to v12/v13 and
  AEAD-gated; v14+ still never retries.


- **Keystore dual-encryption metadata gates excluded v11-v14 files**
  (pre-existing, surfaced by the v14 default flip): `keystore_wrapper` and
  `keystore_utils` checked `format_version in [4..10]` before looking up
  embedded PQC keys, key IDs, and the dual-encryption flag in the v4+
  hierarchical metadata — files at v11-v13 (including the v13 template
  default of released 1.4.6/1.4.7) fell into the legacy root-level branch
  and keystore dual-encryption failed. All gates generalized to `>= 4`,
  matching the crypt_core fix.

- **RandomX component crashed independent-XOR derivation for wide-key
  algorithms** (pre-existing): the RandomX KDF natively yields 32 bytes, so
  with AES-SIV or Threefish-512/1024 (64/128-byte keys) the independent-XOR
  combiner refused to XOR mismatched lengths and key derivation crashed.
  The component output is now HKDF-normalized to the target key length
  (byte-identical pass-through for 32-byte keys; mismatched configs never
  produced a file, so nothing existing is affected). The KDF-without-
  prior-hashing interactive warning and the HKDF-only rejection (#99) are
  also enforced on the independent-XOR path now that it is the default.

- **Sequential XOR + streaming silently produced undecryptable files** (found
  while wiring the v14 default flip, verified against the previous release
  code): requesting `--use-xor-composition` on a file above the streaming
  threshold derived the key sequentially but wrote a v12 streaming file,
  which the decrypt router always routes down the independent-XOR path —
  every such file failed chunk authentication (data loss). The combination
  is now refused with a clear error pointing to `--no-streaming` (which
  round-trips correctly at v13-sequential) instead of writing a file that
  cannot be decrypted.

- **Embedded encrypted PQC private keys in v11-v13 files were undecryptable**
  ("Missing PQC key salt"): the decrypt-side `pqc_key_salt` lookup was gated
  on `format_version in [4..10]`, so files that embed a password-encrypted
  post-quantum private key (`pqc_store_private_key`) at format versions 11-13
  always fell into the v3 legacy branch and failed. Every v4+ metadata writer
  stores the salt under `encryption.pqc_key_salt`; the gate is now `>= 4`,
  with v13/v14 regression round-trips. Found while wiring format_version 14.

### Added

- **Format-version fixture corpus** (v14 implementation plan Phase 5):
  pre-encrypted fixtures under `unittests/testfiles/format_versions/` pin
  the decrypt path of every supported write topology — v9 plain, v11/v13
  independent-XOR, v13 sequential-XOR, v12/v14 streaming, v13/v14 PQC with
  HKDF and transcript-bound KEM keys, and a pre-1.4.8 legacy-KDF PQC file
  that permanently pins the bare-SHA256 decrypt fallback. A failure in this
  suite means reading existing files broke.

### Changed

- **Visible notices for legacy-format writes** (post-v14 review
  INFO-1/INFO-2, 2026-07-11, warn-only — never an error): requesting an
  explicit `format_version` below the current default for a NEW encryption
  now prints a warning (the file lacks the v14 `#100`/`#83` protections;
  explicit versions remain honored for API compatibility), and the
  streaming path's silent version upgrade is now announced with a visible
  note instead of a debug-only log line (streaming can only write v12 or
  v14; the upgrade itself is unchanged). Also corrected a misleading
  comment that claimed streaming PQC files exist (no PQC hybrid algorithm
  can stream), so future binding-coverage audits aren't misled (INFO-3).

- **format_version 14 scaffolding** (v14 implementation plan Phase 1, no
  default/behavior change for existing writes): registered
  `metadata_v14_schema.json` (independent-XOR only — `xor_mode` enum is
  `["independent"]`; optional v12-style `streaming` block), added
  `LATEST_STABLE_FORMAT_VERSION = 14`, extended explicit `xor_mode` stamping
  from `== 13` to `>= 13`, added a fail-closed guard refusing any
  `format_version >= 14` write with sequential XOR (sequential stays pinned
  at v13 per the M2 decision), and generalized hardcoded decrypt-side
  version lists (`[4..13]` → `>= 4`, `[8..13]` → `>= 8`) so future versions
  cannot silently fall into legacy branches. Per crypto-review of the phase:
  the sequential-refusal fires before the streaming force-to-12 rewrites the
  version (size-independent invariant), the no-validator JSON fallback now
  fail-closes on unknown/future format versions instead of relying solely on
  schema validation, the v14 schema requires `xor_mode`, and the decrypt
  router treats `format_version >= 14` as independent-XOR explicitly. v14
  files round-trip; nothing writes v14 by default yet.

- **Documentation: `docs/FORMAT_V14_IMPLEMENTATION_PLAN.md` added — v14
  scheduled for 1.4.x** (2026-07-10): phased execution plan for the full v14
  scope (#100 TLV KDF seed, #83 KEM HKDF + ciphertext binding, M2
  independent-XOR default / M1) on `feature/v1.4.x-development`, followed by
  a full 1.5.x port with byte-identical golden vectors. All implementation
  sites re-verified on 1.4.x. Documents a critical planning finding: the
  FORMAT_V14_PLAN §3.6 claim that the #83 v12 HKDF ancestor exists on both
  lines is wrong — 1.4.x still derives KEM keys as bare
  `sha256(shared_secret)` with no `format_version` threading, a suspected
  live cross-line incompatibility for v12/v13 PQC files (to be confirmed and
  fixed as Phase 0). Plan only — no code change.

- **Documentation: `docs/FORMAT_V14_PLAN.md` M2 decided as Option A**
  (decision record, 2026-07-10): format_version 14 writes will default to the
  independent-XOR topology; sequential-XOR (`--use-xor-composition`) remains a
  supported opt-in pinned at format_version 13; the whole-chain HKDF
  finalization fallback is rejected. Under this topology M1 is closed for v14
  writes by construction (the independent scrypt component already derives the
  full key length). Also records the verified code state behind the decision:
  sequential-XOR is a hybrid (chains and XOR-accumulates, shares the M1 scrypt
  site), decrypt dispatch is fully metadata-driven (existing v8–v13 files are
  unaffected by the default flip), and the bare/template invocations already
  force independent-XOR, so the sequential-cascade default only affects custom
  KDF configs. Decision record + spec update only — no code change.

- **Documentation: `docs/FORMAT_V14_PLAN.md` extended with KDF-cascade audit
  findings** (addendum, 2026-07-09): pre-staged v14 specs for M1 (scrypt
  sequential stage truncates the intermediate to 256 bits for 512/1024-bit
  keys) and M2 (default v9 path is a pure sequential cascade with a
  weakest-link floor; make Independent-XOR the default or add a whole-chain
  finalization step). Spec/plan only — no code change.

- **`--debug` warning is now proportional to what it leaks**: the loud
  "SENSITIVE DATA LOGGING ACTIVE" banner and the "do not use on production data"
  notice now fire only for `--debug --unsafe-show-secrets` (the path that prints
  secrets in cleartext). Plain `--debug`, which redacts every secret to length +
  a keyed SHA-256 fingerprint, now shows a calm, accurate note instead — stating
  that secrets are redacted, that secret lengths and public values (nonces,
  salts, ciphertext) are still written to stderr and may persist in logs or
  shell history, and that `--unsafe-show-secrets` reveals cleartext. The old
  always-on alarming banner both overstated the risk of the redacted path and
  desensitised users to the real cleartext warning. Message-only change; no
  redaction logic was altered.

### Security

- **The live `hsm fido2-test`/`onlykey-test` handlers no longer print the
  derived hardware pepper** (H1 [HSM-1] residual, gitlab#121, 2026-07-12):
  the 2026-07-07 H1 fix removed the pepper hex dump from
  `modules/hsm_cli.py`, but that click-based frontend is not wired into the
  `openssl-encrypt` entry point — the `hsm` subcommand dispatches to
  `handle_hsm_command` in `crypt_cli.py`, whose `fido2-test` and
  `onlykey-test` handlers still hex-dumped the full pepper. Both now report
  only the pepper length. Mitigating: the printed pepper was derived from a
  random per-invocation test salt, so it unlocks no real file — but it is
  hardware-derived key material and must never reach output. Fixed in the
  same sweep: the FIDO2 pepper plugin interpolated the raw prf/hmac-secret
  output (the pepper's source material) into a `logger.debug` line and into
  a `PluginResult` error message that reaches the user via
  `eprint(result.message)` — both now render structure only (type/keys);
  and the `asymmetric_core` `__main__` self-test printed 32 bytes of its
  (random, throwaway) roundtrip password as hex on failure — now lengths
  only. The H1 regression test now scans the live `crypt_cli.py`, the
  OnlyKey/YubiKey challenge-response plugins, and every `prf_data` sink
  (logs, prints, plugin error messages), not just `hsm_cli.py`.

- **SECURITY.md advisories recorded for the 1.4.8 security batch**: new
  ADVISORY 2026-03 (plugin signature verification gaps — unverified
  package siblings H2 [PLUGIN-1], verify/execute byte mismatch M1
  [PLUGIN-2]) and ADVISORY 2026-04 (cleartext secret material in
  diagnostic/debug output — HSM test-command pepper prints incl. the
  gitlab#121 live-path residual / GHSA-p9g8-wvh4-2jmx, per-round KDF
  debug intermediate, plugin prf_data sinks, self-test print); the
  ADVISORY 2026-02 mitigation now notes that 1.4.8 refuses new v8/v10
  writes and that `rekey` upgrades inherited v8/v10 files.

- **`encrypt_file` now refuses format_version values above the latest
  stable format** (v14 follow-up review LOW-2, gitlab#114, 2026-07-11):
  the write path bounded explicit `format_version` requests from below
  (the v8/v10 sequential-XOR refusal) but not from above — an explicit
  `format_version=15` passed every `>= 14` gate, derived a real key, and
  stamped the unknown version into the metadata; the decrypt side then
  failed closed on it, leaving a permanently unreadable file (data-loss
  footgun for API callers) carrying an on-disk version whose semantics
  were never specified. New writes now raise a clear `ValueError` for
  `format_version > LATEST_STABLE_FORMAT_VERSION`, before any archiving
  or temp files, mirroring the decrypt-side bound. Not attacker-
  exploitable; no change for any valid version.

- **Remote and combined KDF pepper are now zeroized after use** (v14
  follow-up review LOW-1, gitlab#113, 2026-07-11): the v14 work wipes the
  TLV KDF seed in a `finally` block, but the pepper material feeding it
  outlived that wipe — the remote pepper (AES-GCM decrypt output) and the
  combined `hsm_pepper + remote_pepper` concatenation were immutable
  `bytes` that were never zeroized, and the existing `hsm_pepper` wipe was
  a no-op copy-zero on plugin-supplied `bytes` (M10). All three are now
  held in wipeable `bytearray` buffers from creation — the combined pepper
  is built by a new `_combine_peppers` helper in one exact-size allocation
  (no intermediate concatenation copies, same M2 [MEM-1] standard as the
  seed encoder) — and zeroized in the `encrypt_file`/`decrypt_file`
  `finally` blocks on all paths. Unavoidable immutable transients from
  library/plugin APIs (`AESGCM.decrypt` output, the plugin result dict)
  remain documented accepted residuals. No derived keys or file formats
  change; pure memory-hygiene hardening.

- **Recipient password wrap now binds the KEM ciphertext and algorithm
  into the key derivation (wrap_version 3)** (post-v14 review LOW-3,
  gitlab#112, 2026-07-11): `PasswordWrapper` derived the per-recipient
  AES-256-GCM wrap key from the ML-KEM shared secret with a static HKDF
  info — the finding-#83 transcript binding covered only the main PQC data
  path. New asymmetric files wrap with
  `info = "openssl_encrypt.password_wrap.v3|" + kem_algorithm + "|ct=" +
  SHA256(encapsulated_key)` and record `wrap_version: 3` in the recipient
  entry (inside the signed metadata). Defense-in-depth: ML-KEM implicit
  rejection plus the GCM tag already defeat ciphertext substitution in
  practice. Fail-closed by construction — a marked entry never falls back
  to weaker derivations, stripping the marker derives the wrong key and
  fails the tag, and unknown marker values are rejected. **Every existing
  file keeps decrypting** (entries without the marker take the previous
  v2→v1 chain byte-for-byte, pinned by a pre-fix fixture file); note that
  asymmetric files written from this version on cannot be opened by older
  releases (clean unwrap error — same trade as the v14 default flip).

- **Keystore metadata version gates are now type-safe** (post-v14 review
  LOW-2, gitlab#111, 2026-07-11): the keystore integration read
  `format_version` from raw parsed JSON and compared it with `>=`, so a
  crafted file carrying a non-int value (`"4"`, `true`, `[]`) crashed the
  operation with an unhandled TypeError. Fail-closed either way (no
  bypass, key material never touched), but a crash is a one-operation DoS
  and an ugly failure mode. All six affected ingestion points in
  `keystore_wrapper.py`/`keystore_utils.py` now validate the type once via
  a shared helper and reject malformed metadata with the project's clean
  `ValidationError`. Legitimately written files always store an int —
  behavior for every valid file is unchanged.

- **v14 TLV KDF seed is built in a single allocation** (post-v14 review
  LOW-1, gitlab#110, 2026-07-11): `_v14_seed_encode` previously grew its
  buffer with incremental `bytearray +=`, so CPython reallocations could
  leave partial copies of the length-prefixed cleartext password in freed,
  unwiped heap memory — the caller's `secure_memzero` wipes only the final
  allocation — and its `bytes()` field conversion would materialize an
  unwipeable immutable copy of a mutable (bytearray/SecureBytes) secret.
  The seed is now written into one exact-size preallocated bytearray
  through memoryviews: no reallocation, no immutable copies (M2 [MEM-1]
  hygiene). Not exploitable on its own — hardening only; derived keys and
  the on-disk format are byte-identical, pinned by the cross-line golden
  vectors plus a new byte-identity test matrix covering mutable inputs.

- **format_version 14 is now the default write format — independent-XOR
  topology by default** (finding M2 Option A / M1, v14 implementation plan
  Phase 4, 2026-07-10): new encryptions without an explicit format version
  (CLI and library) now write `format_version 14` with independent-XOR key
  derivation — the parallel robust-combiner topology that stays as strong as
  its strongest component even if another KDF stage is broken — replacing
  the plain sequential cascade default (weakest-link floor per the KDF-chain
  research). Explicit sequential XOR (`--use-xor-composition`) stays a
  supported opt-in pinned at format_version 13; explicit format-version
  requests are honored unchanged. Streaming now writes v14 too (so streaming
  PQC files carry the #83 transcript binding); explicit v12 requests keep
  writing v12 and all v12 files keep decrypting. M1 is closed by
  construction: the independent scrypt component derives the full key length
  (64/128-byte keys for AES-SIV/Threefish are no longer funneled through a
  256-bit sequential intermediate on any v14 write path) — pinned by golden
  vectors, with a legacy vector guarding that the `< 14` sequential scrypt
  stage stays byte-identical. Rekey with `--independent-xor` targets v14;
  a plain rekey inherits the file's format version and normalizes the
  topology to independent-XOR (the recommended mode — the rekeyed file is
  self-consistent and gets a fresh key, so nothing breaks). All existing
  files decrypt unchanged (decrypt is metadata-driven).

- **format_version 14: KEM ciphertext transcript binding** (finding #83,
  v14 implementation plan Phase 3, 2026-07-10): for v12/v13 the PQC KEM
  symmetric key is HKDF(shared_secret) with only the algorithm name as
  domain separation — nothing binds the derived key to the KEM encapsulation
  ciphertext or the AEAD choice. At `format_version >= 14` the derivation
  binds the full transcript:
  `HKDF-SHA256(info = "openssl_encrypt.kem.v14|" + algorithm + "|" +
  encryption_data + "|ct=" + sha256(kem_ciphertext))` (info layout pinned
  for cross-line byte-identity). A missing ciphertext at v14 raises — no
  silent fallback. The Phase 0 legacy bare-SHA256 decrypt retry is now
  scoped to v12/v13 only (no v14 file can carry a legacy key, so v14 fails
  after a single authenticated attempt). v12/v13 derivations are
  byte-identical to before (Phase 0 goldens unchanged).

- **format_version 14: length-prefixed (TLV) KDF seed** (finding #100,
  v14 implementation plan Phase 2, 2026-07-10): below v14 the
  independent-XOR key derivation seeds every component from
  `sha256(password || pepper || salt)` with the hardware pepper mixed by raw
  concatenation — so different (password, pepper, salt) splits of the same
  byte string derive the same key (boundary ambiguity; rated impractical to
  exploit since tool-generated salts have fixed length, but structurally
  unsound). Files at `format_version >= 14` seed from
  `sha256(LP(password) || LP(salt) || LP(pepper))` with
  `LP(x) = uint32_be(len(x)) || x` and an always-present pepper field
  (`_v14_seed_encode`, pinned for cross-line byte-identity). Everything
  below v14 derives byte-identically to before (v13/v11 golden vectors
  unchanged); nothing writes v14 by default yet. Verified during
  implementation: the spec's other #100 sites (the `multi_hash_password`
  seed concat and the 11 per-round `sha256(salt+i)` sites) are unreachable
  at v14 — the former is sequential-path only, the latter are `< 7` legacy
  branches — so the fix lands precisely at the one live site.

- **v14 TLV seed hashed without an immutable copy** (crypto-reviewer v14
  series pass 2026-07-10, Low): the v14 TLV seed is now hashed through a
  `memoryview` of the seed `bytearray` instead of an immutable `bytes()`
  copy, so no unwipeable copy of the cleartext password+salt+pepper is
  materialized (M2 [MEM-1] hygiene; derived keys are byte-identical —
  pinned by the cross-line golden vectors).

- **v14 KEM transcript binding: detection mechanism documented**
  (crypto-reviewer v14 series pass 2026-07-10, Low): `_derive_symmetric_key`
  now documents that the #83 transcript binding detects ciphertext/metadata
  substitution *via AEAD authentication* (wrong key → tag failure), not an
  explicit compare — so the binding requires the symmetric layer to remain
  an AEAD (all reachable PQC data ciphers are AEADs: AES-GCM/-GCM-SIV/-SIV/
  -OCB3 and ChaCha20/XChaCha20-Poly1305), guarding against a future
  non-authenticated data cipher silently voiding it.

- **Cross-line PQC KEM key-derivation compatibility** (finding #83 backport,
  v14 implementation plan Phase 0, 2026-07-10): the 1.4.x line derived every
  PQC KEM symmetric key as bare `sha256(shared_secret)`, while 1.5.x derives
  it via HKDF-SHA256 with algorithm-name domain separation for
  `format_version >= 12` — so v12 (streaming) and v13 (Independent-XOR) PQC
  files could not be decrypted across the two maintenance lines (confirmed
  empirically: 1.5.x-style decryption of a 1.4.x-written v13 PQC file fails
  with InvalidTag). `PQCipher` now implements the same `format_version`-gated
  HKDF derivation (`_derive_symmetric_key`), threaded from
  `encrypt_file`/`decrypt_file`, making new v12+ PQC files byte-compatible
  with 1.5.x. Files written by 1.4.x releases <= 1.4.7 with the legacy
  derivation **remain fully decryptable**: when HKDF-key authentication fails
  on a v12+ PQC file, decryption retries once with the legacy key (safe — the
  AEAD tag rejects wrong keys, and the legacy file population legitimately
  exists, so no new downgrade surface is introduced) and prints a
  re-encryption recommendation. Files below v12 and all non-PQC files derive
  byte-identically to before.

Follow-up security review (2026-07-07) — findings fixed with regression tests
and crypto-reviewer sign-off:

- **FIDO2/HSM pepper no longer printed in cleartext** (follow-up review #H1
  [HSM-1]): the `hsm fido2-test` command printed the full 32-byte derived
  hardware pepper as hex to stdout unconditionally — outside the
  `debug_secret()` redaction chokepoint, so it landed in scrollback/`script`/CI
  logs. The hex dump is removed (the length is still reported); the FIDO2 plugin
  already routed the pepper through `debug_secret()`, so this only closed a CLI
  inconsistency. *Note: this fix landed in `modules/hsm_cli.py`, which turned
  out not to be the frontend the `hsm` subcommand actually dispatches to — the
  reachable handlers were fixed under gitlab#121 (see the Security section
  above), so both frontends are clean as of this release.*
- **Plugin signature now covers the exact bytes that execute** (follow-up review
  #M1 [PLUGIN-2]): the loader verified a plugin's signature over one read while
  AST-scanning and executing others (verify-A / execute-B), and `exec_module`
  could run a cached `.pyc` never covered by the signature. `_validate_plugin_file`
  now reads the plugin once as raw bytes and threads that same buffer through the
  signature gate, the `sha256(raw)` pin, and `ast.parse(raw)`; `load_plugin`
  re-reads once, compares to the pin, and executes via `compile(raw)+exec` —
  killing the CRLF/BOM and `.pyc`-shadow discrepancies. Fail-closed on a missing
  pin for non-built-ins.
- **Signed per-package plugin manifest closes the sibling-coverage gap**
  (follow-up review #H2 [PLUGIN-1]): a package plugin's signed `__init__.py`
  transitively imported sibling modules that were never signature/AST/hash-checked,
  so a benign signed `__init__.py` plus a malicious unsigned `helper.py` executed
  unchecked. A signed `PLUGIN.manifest` now covers **every** importable module
  under the package (source `.py`, bytecode `.pyc`, native `.so`/`.pyd`,
  recursively incl. underscore/nested) with one detached `.asc`; under `enforce`
  a tampered/unlisted/native-swapped/impostor-signed sibling is refused, `warn`
  warns and loads, built-in packages keep the trust shortcut. `plugin sign`
  auto-detects a package and writes the manifest. (A runtime import-hook for the
  validation→import TOCTOU window remains a documented follow-on.)
- **Key material is now actually wiped at plugin/KDF call sites** (follow-up
  review #M2 [MEM-1]): several callers wrapped an immutable `bytes` secret in
  `bytearray(...)` and called `secure_memzero` on the throwaway copy — zeroing a
  copy while the real secret lingered in unlocked heap (the exact M10 anti-pattern,
  reintroduced at callers in `parallel_kdf.py`, `asymmetric_core.py`, `pqc.py`,
  `crypt_core.py`). Each secret is now held in a `bytearray`/`SecureBytes` from
  creation and that object is wiped.
- **Parallel and sequential Independent-XOR now derive the same key** (follow-up
  review #M3 [KDF-1]): for Argon2 with `rounds > 1` the parallel KDF path and the
  sequential path produced different keys, so a file encrypted under one and
  decrypted under the other failed to authenticate. The parallel worker now
  matches the sequential derivation exactly.
- **RandomX now fails closed in the parallel Independent-XOR path** (follow-up
  review #R1 [KDF-2b]): a RandomX failure in the parallel path was swallowed and
  the derivation continued (fail-open), unlike the sequential path which fails
  closed. Both paths now fail closed.
- **Streaming per-chunk AEAD auth failures classified structurally** (follow-up
  review #M4 [STREAM-1]): a per-chunk authentication failure during streaming
  decryption was detected by substring-matching the exception text, which could
  misclassify an integrity failure. Classification is now structural.

- **Debug logs no longer leak a KDF key intermediate** (audit 2026-07-06 #2):
  the per-round Argon2/Balloon/Scrypt debug lines printed `round_salt` as raw
  hex, and for `format_version >= 7` rounds ≥ 1 that "salt" is the first 128 bits
  of the live derived-key chain. Under plain `--debug` this leaked key material
  outside the `debug_secret()` redaction chokepoint; it is now redacted by
  default (cleartext only under `--debug --unsafe-show-secrets`).
- **New files are no longer written in the cost-bypassing v8/v10 format** (audit
  2026-07-06 #3): the v8/v10 sequential-XOR derivation appended the chain's final
  value twice, cancelling the last KDF stage so an Argon2-only config collapsed
  to ~`SHA256(password‖salt)`. `encrypt_file` now defaults to `format_version=9`
  (the secure chained-salt format, matching the CLI and `generate_key`) and
  **refuses to encrypt** new v8/v10 files (decryption of existing v8/v10 files is
  unaffected; a library-only `allow_insecure_legacy_xor` escape hatch exists for
  legacy-fixture tests). `rekey` transparently upgrades an inherited v8/v10 file
  to v9 — including the envelope fast-path, which no longer re-emits a legacy
  file verbatim — so rekey is a real migration off the weak derivation. A
  pytest-only PBKDF2 injection that had zero production effect but broke default
  round-trips and v7≡v9 equivalence was removed. The envelope rekey fast-path
  now accepts every version envelope writes (v9/v11/v12/v13), and the v9 metadata
  schema now lists the ML-KEM/Kyber hybrid algorithms it legitimately produces.

### Fixed

- **`string_entropy` Unicode handling**: non-ASCII characters (accented letters,
  other scripts, emoji) were excluded from the unique-character count and could
  score a password at 0.0 bits. They now contribute to the estimate, and the
  misleading "constant-time" claim in the docstring was corrected. ASCII scores
  are unchanged. (Backported from 1.5.x.)

## [1.4.7] - 2026-06-29

### Changed

- **Documentation / packaging release.** Updated `README.md` (which is rendered as
  the PyPI project page) for the 1.4.6 feature set: refreshed the "What's New" and
  release-history sections, and corrected the "KDF Composition Modes" section, which
  still described Independent XOR v11 as the default and pointed at a superseded TODO
  — it now documents format version 13 (per-component domain-separated salts) as the
  default and notes the sequential-XOR KDF-cost fix (ADVISORY 2026-02) as shipped. No
  functional or on-disk format changes; published to refresh the PyPI project page
  (PyPI artifacts are immutable, so the README fix required a new version).

## [1.4.6] - 2026-06-29

### Added

- **Format version 13 — Independent XOR with per-component domain-separated
  salts** (now the **default** for Independent XOR; non-breaking): the Independent
  XOR key derivation (v11) fed every hash/KDF component the *same* `salt_0`, so two
  components that were the same function with identical parameters could XOR to
  zero (cancellation). v13 derives a distinct
  `HKDF-SHA256(salt_0, info="openssl_encrypt.indep-xor.v13.salt:" + name)` salt per
  component, retiring the footgun while keeping the robust-combiner (strongest-link)
  guarantee. **`--independent-xor`, the STANDARD/PARANOID templates, and rekey now
  write v13**; v11 remains fully supported for **decryption** (append-only). Files
  `< 13` decrypt unchanged; v13 is byte-identical across the 1.4.x and 1.5.x lines
  (pinned by a cross-line golden vector). v13 uses the sequential derivation, so
  `--parallel-kdf` falls back to sequential for v13 (with a notice).
- **Sequential XOR last-stage cancellation fixed (KDF cost bypass)** — ADVISORY
  2026-02: in sequential XOR (`--xor`, `format_version 8`/`10`) the chain's final
  value was XOR'd into the key *in addition to* the last stage's own snapshot,
  which are equal — so they cancelled and the **last stage dropped out of the
  key**. For Argon2-only (Argon2 is last) the key reduced to the cheap **initial**
  `SHA256(pw+salt)` computed before the chain (the original password/salt, not the
  derived values), bypassing the configured Argon2 cost. `--xor` now writes
  **format_version 13** (`xor_mode: "sequential"`) with the redundant append
  removed, so every stage contributes. Existing v8/v10 files still decrypt
  (derivation preserved) but are weak until re-encrypted. v13 routes XOR mode by
  the on-disk `xor_mode` field (independent vs sequential), not the version.
- **Hidden ("whitened") file format** (`--hidden-header`, opt-in; ported from
  the 1.5.x line): wraps the encrypted output in an outer layer so the whole
  file is indistinguishable from random bytes, hiding the identifiable
  `base64(metadata):base64(body)` header that fingerprints a file as ours and
  leaks the derivation profile. Only the small metadata header is whitened; the
  body is kept raw (no double-encryption), preserving streaming and bounded
  memory. Two modes share one byte-identical layout (so the presence of a
  second password is not observable): **keyless** (outer key from the *public*
  salt — anti-fingerprinting only, reversible by anyone with the tool) and
  **keyed** (`--second-password…` → fixed heavy chain 100k×SHA3-512 →
  5×Argon2id → scrypt → HKDF, giving real metadata confidentiality even against
  an analyst who has the tool). Supported on the symmetric, keystore-wrapped,
  and asymmetric (PQC) paths, buffered and streaming. Decryption auto-detects
  legacy vs hidden (no magic bytes); `--legacy-format` forces legacy. On
  decrypt, a keyed file with a missing/wrong second password fails with the same
  generic error as any wrong/corrupt input (no oracle); an **interactive,
  TTY-gated second-password prompt** offers it before failing (suppressible with
  `--no-second-password-prompt`, never fires in scripts). **Purely additive and
  backward-compatible** — without `--hidden-header` the output is byte-for-byte
  the legacy format. See `docs/HIDDEN_HEADER.md`.

- **Recovery slots** (envelope add-on, ported from the 1.5.x line): an envelope
  file's Data Encryption Key can be wrapped under one or more *independent*
  recovery credentials in addition to the password, so losing the password no
  longer means losing the data. Three credential types on this line: a
  generated high-entropy **recovery code** (HKDF), a memorable **recovery
  passphrase** (Argon2id), and a **PQC escrow recipient** (ML-KEM public key,
  API only). (Shamir k-of-n is intentionally not ported here — the
  secret-sharing module is 1.5.x-only.) Decryption succeeds with the password
  *or* any recovery credential. The recovery-slot SET is bound by a DEK-keyed
  MAC (`encryption.dek_slots_mac`), verified on every decryption path, so
  stripping/injecting/modifying/swapping slots fails closed; the slot fields are
  excluded from the bulk AEAD AAD so slots can be added/removed post-hoc without
  re-encrypting the bulk. **Purely additive and fully backward-compatible**:
  files without recovery slots are byte-identical. CLI: `add-recovery`,
  `remove-recovery`, `list-recovery`, `recover`. On-disk format pinned by
  committed golden fixtures (`testfiles/recovery_slots/`). See
  `docs/RECOVERY_SLOTS.md`.

- **Real 192-bit XChaCha20-Poly1305 nonces** (spec-compliant per
  draft-irtf-cfrg-xchacha-03), backported from the 1.5.x line. Replaces the
  previous behavior where a 24-byte nonce was stored but only the first 12
  bytes affected the keystream (96-bit effective — not a vulnerability thanks
  to per-file keys, but not real XChaCha and not interoperable):
  - New module `modules/xchacha.py` implements HChaCha20 on top of the
    `cryptography` library's ChaCha20 (keystream feed-forward subtraction) —
    no new runtime dependency. Pinned against the official §2.2.1 and §A.3
    test vectors and an independent pure-Python reference
    (`test_xchacha_primitives.py`).
  - New files carry `encryption.xchacha_nonce_format: 2` in their metadata,
    set before the AEAD binding so the flag is authenticated (stripping or
    downgrading it fails decryption). Applies to one-shot, cascade, and
    streaming (24-byte per-chunk nonces).
  - **Fully backward compatible**: every pre-backport file (no flag) keeps
    decrypting through its historical path — one-shot/streaming use the first
    12 bytes; cascade uses the HKDF nonce funnel. Pinned by immutable fixtures
    (`testfiles/xchacha_legacy/`); the new format is pinned by
    `testfiles/xchacha_v2/`, which also confirms files written by the 1.5.x
    line decrypt here (cross-version interop). This includes envelope files
    whose cascade chain contains XChaCha: the wrapped-DEK layer uses the same
    real 192-bit construction as the bulk (honoring the metadata flag on
    unwrap and rekey), so envelope + cascade + XChaCha is fully interoperable
    across both lines — pinned by the genuine legacy fixture
    `testfiles/envelope_xchacha_v14/`, which still decrypts unchanged.
  - The PQC hybrid data layer intentionally keeps 12-byte nonces under
    per-encryption KEM-derived keys.

- **Envelope encryption (DEK/KEK)** (`--envelope`, opt-in): bulk data is
  encrypted under a random Data Encryption Key (DEK), and the DEK is wrapped by a
  Key Encryption Key derived from the password through the full, unchanged KDF
  chain. Decryption auto-detects envelope files. Enables **O(header) credential
  rekey** (rewrap the small DEK + rewrite the metadata header; the bulk
  ciphertext is retained verbatim — this rotates the *access credential*, not the
  data key, so a full re-encrypt remains available for true data-key rotation).
  The bulk AEAD binds a canonical stable subset of the metadata that excludes
  only the KEK-gating fields a rekey changes, so a rekey keeps the ciphertext
  valid while tampering any authenticated field still fails closed. For a
  `cascade` chain the DEK is wrapped under the *same* chain so the envelope is
  never the weak link. Opt-in and fully backward-compatible: non-envelope files
  are byte-for-byte unchanged; DEK/KEK are zeroed on every path and never logged.
  Foundation for future multi-password / multi-recipient wrapping. (Ported from
  the 1.5.x line; the wrapped-DEK format is interoperable across both lines,
  including XChaCha cascade chains once the real 192-bit nonce format is in
  use — see the XChaCha entry above.)

- **Detached file signing** (`sign` / `verify-signature`): post-quantum
  (ML-DSA-65) detached signatures over **arbitrary files**, closing the
  authenticity gap of symmetric AEAD (which gives confidentiality + integrity
  but lets anyone who knows the password forge a valid file).
  `sign --input F --sign-with IDENTITY` writes a `.sig` JSON sidecar
  (ASCII-armored by default; `--no-armor` for raw) that binds the file's
  SHA-512 digest to the signer over a domain-separated payload (distinct from
  the encrypted-file metadata signature). `verify-signature` resolves the
  signer's public key from your identity store **and contacts** by the embedded
  fingerprint, **fails closed on an unknown signer** (`--signer` to pin),
  reports which signature component(s) verified, and supports `--json`. The
  sidecar's `signatures` list is forward-compatible with a future classical
  (e.g. Ed25519) hybrid component. New module
  `openssl_encrypt/modules/file_signature.py` (covered by the signed manifest).

- **ASCII armor** (`encrypt --armor` / `-a`): write PEM-style Base64 output that
  is safe to paste into email, chat, YAML or a clipboard. The whole encrypted
  blob is wrapped in a `-----BEGIN/END OPENSSL-ENCRYPT MESSAGE-----` envelope
  with an OpenPGP-style CRC-24 checksum that detects paste truncation/corruption
  (fails closed on malformed armor). `decrypt`, `info` and `verify` auto-detect
  armored input by content — no flag required — and the round-trip is byte-exact.
  Works across the symmetric, `stdin`→`stdout` streaming, and recipient
  (asymmetric) output paths. New module `openssl_encrypt/modules/armor.py`
  (covered by the signed integrity manifest).

- **Encrypt-to-self** (`encrypt --for-identity …`, on by default): when
  encrypting *for* recipients, the sender's own identity (`--sign-with`) is now
  added as an additional recipient so the sender can later decrypt their own
  outbound file — removing a common data-loss footgun. The sender slot reuses
  the existing multi-recipient ML-KEM wrapping and is de-duplicated by
  fingerprint. Opt out with `--no-encrypt-to-self`.

- **PIV / PKCS#11 HSM backend** (`--hsm piv`): hardware-bound key derivation
  backed by a PIV private key on a PKCS#11 token (YubiKey Bio MPE, Token2 PIN+
  R3.3+, or any compliant PIV smart card). The key signs a deterministic
  challenge derived from the salt and the signature is normalized into a pepper
  via HKDF-SHA256. Algorithm-agnostic across Ed25519 and RSA-2048/3072/4096;
  non-deterministic schemes (ECDSA, RSA-PSS) are explicitly rejected so the
  same key on multiple devices always yields identical peppers.
  - New flags: `--hsm-pkcs11-lib PATH` (required), `--hsm-piv-slot {9a,9c,9d,9e}`,
    `--hsm-biometric`; `--hsm-slot` selects the PKCS#11 slot index for PIV.
  - PIN is read via `getpass` (never via CLI args/logs/exceptions), held in a
    `bytearray`, and zeroed after login; a final-try guard refuses lock-risking
    attempts without confirmation; sessions are closed on every exit path.
  - New dependency: `python-pkcs11` (in `requirements-hsm.txt`).
  - Setup guide: `openssl_encrypt/docs/PIV_BACKEND.md`.

- **Source-code integrity protection** (`openssl-encrypt verify-integrity`): a
  PGP-signed manifest of SHA-512 hashes over the core cryptographic/security
  source files (the explicit allowlist in
  `openssl_encrypt/integrity/protected_files.txt`) so tampering with those files
  can be detected. Both a source-scope and an installed-scope manifest are
  maintained and shipped in the package; a pre-commit hook regenerates and checks
  for drift. The bundled verifier is a convenience tripwire — authoritative
  verification is manual with a trusted `gpg` against the out-of-band signing
  fingerprint `D269D6A5D6D7CE52CE1FC71DC2DF29059ED65043` (also published in
  `SECURITY.md`). Signing key rotated from the bootstrap key to the production
  key. Runbook: `openssl_encrypt/docs/SOURCE_INTEGRITY.md`.

### Fixed

- **Streaming files could not be decrypted** (full-pipeline `encrypt` → `decrypt`
  via the streaming path). A streamed file records `format_version 12` in its
  metadata, and decryption re-derives the password key from that stored version,
  but encryption derived the key at the original `format_version` (default 10)
  *before* the streaming decision was made — and the encrypt-side guard missed
  v12 — so the encrypt and decrypt keys diverged and every chunk failed
  authentication (`InvalidTag`). The streaming path now decides streaming and
  pins `format_version 12` **before** key derivation, matching decryption.
  Added full-pipeline regression coverage (`TestFullPipelineStreamingRoundtrip`)
  — the prior streaming tests used fixed keys and bypassed the key-derivation
  pipeline, which is why this went unnoticed. (Issue #50.)

## [1.4.5] - 2026-06-12

### Security

- **Dependency updates for published CVEs** (all patched versions verified
  clean against OSV; production and dev pin sets now audit clean):
  - `urllib3` 2.6.3 → 2.7.0 — CVE-2026-44431 (sensitive headers forwarded
    across origins in proxied low-level redirects), CVE-2026-44432
    (decompression-bomb safeguard bypass in the streaming API)
  - `cryptography` 46.0.6 → 46.0.7 — CVE-2026-39892 (buffer overflow with
    non-contiguous Python buffers in APIs like `Hash.update()`)
  - `pillow` 12.1.1 → 12.2.0 — integer-overflow bypass of the PSD
    tile-extent bounds checks (follow-up to CVE-2026-25990)
  - `idna` 3.11 → 3.15 — incomplete-fix follow-up to CVE-2024-3651
  - dev-only: `authlib` → 1.6.12 (CVE-2026-41425, CVE-2026-41479,
    CVE-2026-44681), `pygments` → 2.20.0 (CVE-2026-4539),
    `pytest` → 9.0.3 (CVE-2025-71176)

### Internal

- **New `flatpak-pin-check` CI job + consistency test**: the flatpak
  manifest's hard-coded pip pins are now verified against
  `requirements-prod.txt` on every push (including feature branches).
  The check immediately caught and fixed a stale `requests` pin in the
  manifest.
- Flatpak manifest dependency pins aligned with requirements-prod.txt.

## [1.4.4] - 2026-06-12

### Added

- **Cross-device HSM decryption (YubiKey ↔ OnlyKey)**: files encrypted with
  one HMAC-SHA1 challenge-response device can now be decrypted with the
  other by selecting it explicitly via `--hsm`, provided both devices hold
  the same 20-byte secret (`yubikey_hsm` / `onlykey_hsm` form a
  protocol-compatible plugin family; unrelated plugins are still rejected).
  `--hsm-slot` on `decrypt` / rekey now takes precedence over the slot
  stored in file metadata — previously it was printed but silently
  ignored — so fleet devices may hold the secret in different slots.
- **OnlyKey setup guide** (`docs/ONLYKEY_SETUP.md`, linked from the docs
  sidebar): installation, udev rules for VID/PID 1d50:60fc, the
  unlock-then-touch hardware flow, the challenge-code-mode caveat,
  cross-device provisioning with YubiKey, and troubleshooting for every
  real-hardware failure mode.
- **`info` action now reconstructs the `encrypt` CLI** from file metadata:
  - The human-readable output of `openssl_encrypt info <file>` now ends
    with a "Reconstructed CLI" section showing the full
    `openssl_encrypt encrypt ...` command that would produce equivalent
    encryption settings on a fresh file.
  - Salt and per-file random values are NOT reconstructed — only the
    deterministic configuration (cipher / cascade chain, all five KDFs
    Argon2id/scrypt/Balloon/HKDF/RandomX, the 12 hash-rounds flags,
    legacy PBKDF2 / Whirlpool flags, HSM binding via `--hsm` +
    `--hsm-slot`, remote-pepper plugin via `--pepper` + `--pepper-name`).
  - JSON output mode (`info --json`) is unchanged — the JSON payload
    remains the raw metadata dict, so scripts piping into `jq` continue
    to work without modification.
  - Round-trip property covered by automated test
    (`test_info_reconstruction.py::TestReconstructionRoundTrip`):
    encrypting a fresh file with parameters X, extracting metadata, and
    running the reconstructor yields a CLI flag string containing
    every parameter value from X.
  - Argon2's `type` field is auto-converted from the on-disk integer
    representation (0/1/2) back to the CLI form (`d`/`i`/`id`).
  - SHA-3 hash names use the metadata form (`sha3_512`) translated to
    the CLI flag form (`--sha3-512-rounds`).
- **`derive-password` gains HSM-aware deterministic derivation**:
  - `--hsm yubikey` / `--hsm onlykey` (+ optional `--hsm-slot`) plumb
    the hardware token's HMAC-SHA1 response into the KDF cascade. Same
    password + same salt + same device-loaded secret = same output;
    re-provisioning the device silently changes the output.
  - When `--hsm` is set without explicit `--salt` (random-salt mode), a
    stderr reminder fires explaining the three reproducibility inputs
    (password, salt, hardware secret) so users don't get surprised when
    re-running fails.
  - `--confirm` prompts for the password twice and rejects on mismatch
    — guards against typos that would silently produce a wrong derived
    value. No-op when password comes from `--password` / `--password-file`
    / `--password-fd` / `OPENSSL_ENCRYPT_PASSWORD` / `--keyring-load`.
- **Diceware passphrase generation** for `generate-password`:
  - `--dice` switches `generate-password` from character-based generation
    to a Diceware-style passphrase (mutually exclusive with the
    `--use-lowercase/uppercase/digits/special` flags).
  - `--dice-count N` (default 10) — number of words. Defaults to 10 for a
    conservative ~129 bits of entropy with the bundled EFF list.
  - `--dice-sep SEP` (default `""`) — separator between words. Defaults to
    empty for maximum compatibility with password fields that strip
    whitespace.
  - `--dice-list PATH` — custom wordlist; auto-detects EFF format
    (`<dice>\t<word>`) vs plain one-word-per-line.
  - `--force-wordlist` — override the 1024-word (10 bits/word) minimum
    for custom wordlists. Default rejects undersized lists outright;
    forcing emits a UserWarning but proceeds.
  - The bundled
    [EFF Large Wordlist](https://www.eff.org/dice) (7,776 words) ships
    at `openssl_encrypt/data/eff_large_wordlist.txt` under
    [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/);
    attribution lives in `openssl_encrypt/data/EFF_WORDLIST_LICENSE.txt`.
  - Diceware mode prints `Passphrase entropy: X bits (N words)` to
    stderr, then the passphrase via the existing display helper.
  - Wordlist loader strict-validates: rejects duplicate words and
    words containing whitespace (both would silently corrupt entropy
    or boundary semantics).
  - Policy interaction: in `--dice` mode only entropy- and length-based
    policy checks apply; character-class and common-password checks are
    skipped (they are orthogonal to passphrase security).
- **OnlyKey Challenge-Response HSM plugin**: New `OnlykeyHSMPlugin`
  (`openssl_encrypt/plugins/hsm/onlykey_challenge_response/`) adds
  hardware-bound pepper derivation via OnlyKey devices (USB VID/PID
  `0x1d50:0x60fc`) using the same HMAC-SHA1 wire protocol as YubiKey.
  CLI: `--hsm onlykey` for encrypt/decrypt, slots 1..12 via `--hsm-slot`,
  auto-detected if omitted. Two new HSM management subcommands:
  `openssl_encrypt hsm onlykey-list` and `openssl_encrypt hsm onlykey-test`.
- **OnlyKey identity protection**: `openssl_encrypt identity create`
  now accepts `--hsm onlykey` and `--hsm onlykey-only` alongside the
  existing yubikey options. `IdentityKeyProtectionService` selects the
  plugin via a new `hsm_type` constructor argument; the type is
  serialised into the identity protection metadata so decrypt routes
  to the correct plugin.
- **Cross-device deterministic pepper guarantee**: A YubiKey and an
  OnlyKey loaded with the same 20-byte HMAC-SHA1 secret produce
  identical responses for identical challenges, allowing mixed fleets.
  Verified by a new RFC 2202 parameterised determinism test
  (`test_cr_cross_backend_determinism.py`).
- **Documentation**: `docs/hardware-tokens.md` (combined YubiKey +
  OnlyKey setup guide, fleet provisioning workflow, troubleshooting)
  and `docs/migration-from-yubikey-only.md` (step-by-step for existing
  users adding OnlyKey to their fleet).
- **Regression test baseline for YubikeyHSMPlugin**
  (`test_yubikey_plugin.py`, 24 tests) — locks in existing behaviour
  prior to the OnlyKey work.

### Changed

- **Declared Python floor raised to `>=3.11`** in `setup.py` and
  `threefish_native/pyproject.toml` (the pinned dependency set already
  required it — numpy 2.3 needs >=3.11 — so 3.9/3.10 installs failed at
  dependency resolution anyway). Stale 3.9/3.10 classifiers dropped,
  3.14 added. Guarded by `test_python_floor_metadata.py`.
- `--hsm-slot` no longer hard-restricted to `choices=[1, 2]` at the
  argparse layer. YubiKey validates 1..2 inside its plugin; OnlyKey
  validates 1..12. This is purely an internal validation move — no
  user-visible behaviour change for existing YubiKey users; OnlyKey
  users can now select any slot in 1..12.
- `handle_hsm_command` no longer imports / requires FIDO2 unconditionally.
  The fido2 availability gate is now scoped to `fido2-*` actions only,
  so `onlykey-list` / `onlykey-test` work on machines without fido2.

### Fixed

- **OnlyKey plugin now works with real hardware**: device construction no
  longer fails with "24828 is not a valid PID" — the plugin masquerades as
  an OTP-only YubiKey (`PID.YKS_OTP`), since yubikit's PID enum only
  contains Yubico product IDs and the PID is used solely for USB interface
  bookkeeping. `open_connection` is now called with `OtpConnection`
  instead of `None` (ykman asserts on non-type arguments). A device that
  actively rejects a challenge now produces an actionable error naming the
  two real-world causes (empty slot / challenge-code mode) instead of the
  bare "No data".
- **threefish_native builds on Python 3.14**: PyO3 upgraded 0.24.1 → 0.26
  (3.14 support), with the `PyBytes::new_bound` → `PyBytes::new` API
  rename.
- **ML-KEM hybrid encryption via the CLI was impossible with any
  spelling**: the `ml_kem_patch` compatibility shim rewrites
  `--algorithm ml-kem-*-hybrid` to the legacy `kyber*-hybrid` names
  before argument handling, and the v1.2.0 deprecation gate then
  rejected the converted name — telling users to "use ml-kem-768-hybrid"
  in response to them typing exactly that. The gate now judges the name
  the user actually typed; the legacy kyber names remain blocked for new
  encryptions. Also fixed a latent crash this unmasked on the subcommand
  path (missing `pqc_gen_key` attribute default). Regression-tested
  through the real CLI entry point
  (`test_mlkem_cli_regression.py`).

- **Undefined-name (F821) bugs**: `keystore_cli.py` used a `logger` that
  was never created (NameError on any code path that logged) and
  `versions.py` called `eprint` without importing it when executed as
  `__main__`. Both fixed during the lint campaign; two further F821s in
  test files (missing `shutil` import, missing `original_import`
  capture) repaired as well.

### Security

Security-review findings (SECURITY_REVIEW_FINDINGS.md) fixed on the 1.4.x
line. None of these change the on-disk encryption format — all existing
files remain decryptable.

- **Keystore integrity — authenticated v2 keystore format (H4)**: the
  keystore previously stored everything except wrapped private keys as
  cleartext, unauthenticated JSON, so anyone with write access could swap
  a stored public key, repoint per-algorithm defaults or delete entries
  undetected. v2 authenticates the entire structure with HMAC-SHA256 over
  canonical JSON, keyed by a domain-separated subkey of the master key;
  any mismatch fails closed with `KeystoreIntegrityError`. Legacy v1
  keystores load with a warning and auto-upgrade to v2 on the next save.
  A regression test proves the store-level MAC also neutralizes the
  blob-move attack (M6).
- **D-Bus per-caller authorization (H7+L8)**: EncryptFile/DecryptFile/
  SecureShredFile and the keystore methods previously performed no caller
  authorization — on the system bus any local user could drive a root
  service. Every state-touching method now authorizes the caller first
  and fails closed (missing sender, unresolvable UID or unreachable
  polkit ⇒ deny, audit-logged): session bus requires caller UID ==
  service UID; system bus (new explicit `--system` flag) checks polkit
  `CheckAuthorization` against the shipped action ids, now tightened to
  `auth_admin_keep` (any-user access to the root service is gone). Path
  policy is mode-aware: system mode whitelists root-only file purposes
  (`/etc/shadow`, `/boot`, `/proc` stay blocked), session mode remains
  home/tmp-only.
- **PQC algorithm resolution fails closed (H3)**: `PQCipher` no longer
  silently falls back to the weakest available KEM when a requested
  algorithm cannot be resolved (e.g. ML-KEM-1024 on a build lacking it,
  or a typo) — it raises `ValueError` listing the available algorithms.
  Legacy Kyber names still normalize to ML-KEM at the *same* security
  level.
- **Portable USB drives use a unique per-drive KDF salt (H5)**: master-key
  derivation previously used one global hardcoded salt for every drive,
  enabling a single precomputed dictionary against all drives. New drives
  generate a random 32-byte salt (`config/salt.bin`); pre-existing drives
  transparently fall back to the legacy salt and remain verifiable.
- **Plugin sandbox hardening (H8)**: file/network/process restrictions are
  now enforced on the default process-isolation path (previously only in
  legacy threading mode — a plugin without file capability could still
  read arbitrary files); the AST denylist closes the
  frame/traceback escape chain (`__traceback__` → `f_back` → `f_globals`);
  plugins in group/world-writable files or directories are rejected.
- **Balloon KDF memory-hard default (M3)**: on the v11 independent-XOR
  path an enabled Balloon with no explicit `space_cost` silently fell back
  to a ~512-byte buffer (GPU-trivial) and the value was not persisted.
  A memory-hard default is now applied and persisted at encrypt time;
  explicitly low values trigger a warning. Legacy files stay decryptable.
- **Weak dual-encryption password verifier removed (M7)**: dual-encrypted
  files no longer store a 10,000-iteration PBKDF2 hash of the file
  password in cleartext metadata (an offline brute-force oracle). The
  AES-GCM tag already authenticates the password; legacy files carrying
  the verifier are still honoured.
- **Identity TOFU key-change detection (M8)**: re-importing a contact
  whose key fingerprint changed now raises `IdentityKeyChangedError` even
  with `overwrite=True` (replacing a pinned key requires the explicit
  `allow_key_change=True`); fingerprint lookup now requires a full match
  instead of `startswith()` (an empty prefix used to resolve to the first
  stored identity).
- **Honest secure-memory contract (M10/M10a)**: `secure_memzero` no longer
  falsely reports success after zeroing a *copy* of immutable input — it
  returns `False` for `bytes`/`str` (new `strict=True` raises), and wipes
  in place for mutable buffers. The KDF registry password wipe, which
  never actually ran due to an always-false condition, is now effective
  and copy-free across all backends.
- **Metadata schema validation fails closed (M11)**: unknown
  `format_version` values are now rejected instead of skipping
  per-version schema validation; schemas are registered dynamically from
  disk (the shipped v9/v12 schemas were never registered and silently
  unused).

- No changes to the cryptographic core. The OnlyKey plugin reuses
  yubikit's `YubiOtpSession.calculate_hmac_sha1`; the only difference
  vs the YubiKey plugin is USB device enumeration (additional VID/PID
  filter). Existing YubiKey-encrypted files and YubiKey-protected
  identities are bit-identical and unaffected.

### Internal

- **Test-collection regression fixed**: `pytest.ini` (added 2025-12-30)
  silently stopped collecting `unittests/unittests.py` — 91 tests across
  12 classes had not run in any suite invocation since. Collection is
  restored and everything that surfaced was repaired, including a
  module-level `warnings.warn` monkeypatch that leaked into co-resident
  workers and broke later `pytest.warns()` assertions.
- New security-fix test suites: `test_keystore_integrity.py`,
  `test_dbus_authz.py`, `test_plugin_sandbox_h8.py`,
  `test_identity_tofu_m8.py`, `test_balloon_defaults_m3.py`,
  `test_kdf_wipe_m10a.py`, `test_secure_memzero_m10.py`,
  `test_metadata_schema_m11.py`, plus PQC fail-closed and per-drive-salt
  regression tests.
- **Code-quality campaign across the entire codebase**: black + isort
  formatting applied repo-wide, new `.flake8` config with
  per-file-ignores for test files, autoflake removal of unused imports
  and variables, 121 placeholder-less f-strings de-f-stringed (F541),
  bare `except:` replaced with `except Exception:` (E722/B001 — no
  longer swallows `SystemExit`/`KeyboardInterrupt`), redundant exception
  types removed (B014). The autoflake pass initially destroyed
  try/except optional-dependency import probes and `__init__.py`
  re-exports; both were restored and F401 is now suppressed globally to
  prevent a repeat.
- **Test robustness**: Whirlpool tests skip cleanly when the optional
  module is unavailable; stdout-leak whitelist updated after the
  formatting pass; rekey algorithm-change tests pinned against the
  STANDARD-template override.
- No new Python dependencies. The `onlykey` PyPI package is **not**
  required — HMAC-SHA1 is performed via yubikit (already pulled in
  via `yubikey-manager`).
- ~200 new unit tests across `test_onlykey_plugin.py`,
  `test_onlykey_cli.py`, `test_onlykey_identity_protection.py`,
  `test_cr_cross_backend_determinism.py`, and `test_yubikey_plugin.py`.

## [1.4.3] - 2026-03-30

### Fixed

- **Flutter GUI launcher in Flatpak**: Corrected binary name in wrapper script (`openssl_encrypt_mobile` → `openssl_encrypt`) so `--gui` flag works correctly
- **GTK window title**: Changed window title from `openssl_encrypt_mobile` to `OpenSSL Encrypt`

## [1.4.2] - 2026-03-29

### Added

- **Simple/Pro mode for desktop GUI**: New default "Simple" mode hides all advanced crypto options, showing only Encrypt, Decrypt, and Settings tabs. Uses CLI `--standard` template automatically. Pro mode toggle in Settings restores full UI with all algorithms, KDFs, cascade, steganography, and identity management
- **Independent XOR (v11) as default key derivation**: STANDARD and PARANOID templates now automatically enable Independent XOR composition (a robust XOR-combiner) for stronger key derivation security guarantees
- **RandomX support in independent XOR path**: RandomX KDF now works correctly in both parallel and non-parallel v11 key derivation paths
- **Progress bars for Argon2 and RandomX in XOR mode**: Multi-round KDF operations now display progress bars when using `--progress` flag in independent XOR (v11) mode

### Changed

- **STANDARD template modernized**: Hashes changed from sha3-256+sha3-512 to sha3-512+blake3 (10k rounds each). KDFs changed from scrypt+argon2 to randomx (10 rounds)+argon2 (10 rounds). Encryption upgraded from single-layer aes-gcm to cascade (aes-256-gcm + chacha20-poly1305)
- **Cascade encryption enabled by default**: STANDARD template now uses 2-layer cascade encryption (AES-256-GCM + ChaCha20-Poly1305) for defense-in-depth

### Security

- **Dependency bumps**: cryptography 46.0.5→46.0.6, requests 2.32.5→2.33.0, black 24.10.0→26.3.1, nltk 3.9.3→3.9.4

## [1.4.1rc2] - 2026-03-22

### Security

- **Dependency bump: nltk to 3.9.3**: Resolves CVE-2026-33236, CVE-2026-33231, CVE-2026-33230, GHSA-rf74-v2fm-23pw

## [1.4.1rc1] - 2026-03-21

### Added

- **Streaming chunked encryption (format v12)**: Large files now encrypted in authenticated chunks with configurable chunk size, enabling constant-memory operation, per-chunk integrity verification, and efficient handling of multi-gigabyte files
- **`--info` CLI action**: Display metadata about an encrypted file (format version, algorithms, `encrypted_at` timestamp) without decrypting
- **`encrypted_at` timestamp**: Metadata now records encryption time for auditing purposes
- **Windows compatibility**: Full Windows support backported from v1.5.x including NTFS ACL-based file permissions, UTF-8 encoding fixes across all file I/O, and an automated Whirlpool build step for Windows
- **Cross-platform `tty_write`/`tty_clear_line` helpers**: Interactive terminal prompts (YubiKey touch, password clear) now bypass stdout/stderr redirection by writing directly to `/dev/tty` on Unix or `msvcrt` on Windows, with emoji-safe fallback for Windows consoles
- **Stderr output separation**: All status, progress, and diagnostic output now goes to stderr via `eprint()`. Redirecting with `2>/dev/null` correctly suppresses all non-data output without affecting the decrypted content on stdout

### Security

- **Key zeroization in streaming/cascade/crypt_core**: All derived intermediate keys zeroed via `SecureBytes`/`secure_memzero` immediately after use
- **HKDF for keystore password wrap key**: Replaced bare SHA-256 with HKDF for deriving the keystore password wrap key
- **HKDF for recipient (asymmetric) password wrap key**: Replaced bare SHA-256 with HKDF-SHA256 (`password_wrap.v2`) for deriving the per-recipient AES-256-GCM key that wraps the bulk password under the ML-KEM shared secret; decryption falls back to the legacy bare-SHA256 (`v1`) derivation so existing recipient files still open
- **HKDF for streaming HMAC key** (v12+): Per-encryption HMAC key derived via HKDF rather than direct KDF output
- **Per-layer salt and AAD for cascade** (v12+): Each cascade layer receives an independently derived salt; all layers bound to the ciphertext via AAD (H6/H7/M12)
- **HKDF for pepper and PQC signature keys** (v12+): Pepper and PQC signature keys derived via HKDF with `format_version` wired through the derivation context (M15/M18/C2)
- **PQC signature HKDF salt pre-bound**: Salt generated before AEAD metadata construction, binding it into the ciphertext and preventing post-encryption metadata modification attacks
- **Per-chunk nonce bound into cascade**: Streaming chunk nonces passed to each cascade layer, preventing cross-chunk nonce reuse
- **Chunk count validation**: Streaming decryptor validates `chunk_count` from metadata against actual payload size, preventing truncation attacks
- **Format version integer validation**: `decrypt_file()` now rejects non-integer `format_version` values in metadata
- **Keystore Argon2id fallback warning**: User is warned when keystore falls back from Argon2id to PBKDF2
- **Plugin sandbox hardening**: Blocked `marshal` and `codecs` modules; blocked `__dict__`, `__func__`, `__self__` attribute access; added detection of string concatenation building dangerous names; added TOCTOU mitigation for plugin file validation; fixed TOCTOU race in symlink check; hardened AST analyzer against additional bypass vectors (PL-4/PL-5/PL-6/H8/H9/H10)
- **Plugin execution serialization**: Threading-mode plugins execute under a lock, preventing race conditions in concurrent usage
- **Algorithm registries frozen after init**: Algorithm registries are made immutable after initialization, preventing runtime tampering (M9/M13)
- **HSM pepper cache as bytearray**: Cached pepper stored as `bytearray` to allow effective memory zeroing
- **PQCKeystore context manager**: Added `close()` and `__exit__` to zero keys on teardown
- **Identity private key AAD binding**: Identity private key encryption now includes AAD for ciphertext binding
- **Identity import fingerprint verification**: Fingerprint verified on identity import to detect tampering; identity names validated against path traversal (M5/H1/H2)
- **Restrictive file permissions**: Keystore files set to `0o600`; pepper config directory `0o700`, pepper config file `0o600`; keystore dual encryption now includes AAD (M1/M20)
- **KeyStretch state reset**: Mutable class-level state reset at the start of each encrypt/decrypt operation to prevent cross-call state leakage
- **PluginResult sensitive key filtering**: Sensitive keys stripped in `PluginResult` constructor (M10)
- **PluginSecurityContext immutable capabilities**: `capabilities` stored as `frozenset` to prevent runtime mutation
- **HTTPS enforcement in keyserver**: `register()` enforces HTTPS for keyserver URL (PL-8)
- **Server secrets hardening**: Removed insecure default token secrets from server config (SV-2)
- **Dependency security**: Bumped `authlib` to 1.6.9, `python-jose` to 3.4.0, `cryptography` to ≥46.0.5

### Performance

- **Incremental metadata reads for v12**: `_read_metadata_only()` uses 8KB incremental reads to locate the metadata separator, avoiding loading the full file into memory before decryption begins
- **Bounded streaming decrypt**: `decrypt_file()` in streaming.py uses bounded reads instead of a single `fin.read()`, keeping memory usage proportional to chunk size regardless of file size

### Changed

- **`eprint()` replaces `print()` for all non-data output**: ~1,500 call sites across all modules now route to stderr by default, making it safe to capture stdout for scripting and automation

## [1.4.0] - 2026-03-03

### Security

- **Plaintext never touches disk during rekey**: `rekey_file()` no longer writes decrypted plaintext to a temporary file. Plaintext is passed directly as bytes to `encrypt_file()`, eliminating the filesystem race window where plaintext was briefly visible (even with 0o600 permissions) and potentially recoverable on journaling filesystems or SSDs with wear leveling.

### Added

- **In-memory encryption API**: `encrypt_file()` now accepts `bytes`/`bytearray` as `input_file` and `None` as `output_file`, mirroring the pattern `decrypt_file()` already uses. When `output_file=None`, returns encrypted data as bytes instead of writing to disk.
- **Input validation for bytes mode**: Clear `ValidationError` when auto-generated pepper is used with bytes input (requires `--pepper-name`). Integrity plugin gracefully skipped with warning when input is bytes.
- **New test file**: `test_encrypt_bytes.py` with 15 tests covering bytes input, bytes output, full in-memory roundtrip, and input validation.
- **Rekey no-temp-plaintext tests**: 4 new tests in `test_rekey.py` verifying no `.rekey_plain_*` files are created during rekey operations.

### Changed

- **`encrypt_file()` signature**: `input_file` now accepts `Union[str, bytes, bytearray]`, `output_file` accepts `Optional[str]`, returns `Union[bool, bytes]`.
- **`rekey_file()` simplified**: Removed temp plaintext file creation (`mkstemp`/`fchmod`/`write`/`close` block), secure zero-fill cleanup, and `temp_plaintext_path` variable. Memory cleanup of plaintext data now happens after `encrypt_file()` returns.
- **Post-processing plugins**: Skipped when `output_file is None` (no file to post-process).
- **Test coverage**: 1636+ tests passing.

## [1.4.0rc2] - 2026-02-27

### Added

- **Rekey action**: Added `--rekey` CLI action to re-encrypt files with a new password

### Fixed

- **SAST rules**: Relaxed AST security scan for built-in plugins (GHSA-9pgj-v69p-q586 follow-up)

## [1.4.0rc1] - 2026-02-26

### Security

- **CSPRNG for Steganography**: Replaced non-cryptographic random with HMAC-SHA256 CSPRNG (GHSA-vfgx-5q85-58q3)
- **HKDF Salt Parameter**: Added salt parameter to HKDF key derivation (GHSA-j9mh-57cc-665x)
- **Standard PBKDF2 Fallback**: Use standard PBKDF2 for new encryptions in fallback path (GHSA-743f-89fg-x288)
- **Sandbox Bypass Prevention**: Block pathlib/io sandbox bypass for file operations (GHSA-mcjj-qw7m-j3cp)
- **Import Guard Sync**: Synchronized import guard and AST analyzer blocked module lists (GHSA-9pgj-v69p-q586)
- **Path Traversal Sanitization**: Sanitize plugin_id to prevent path traversal (GHSA-8jpj-w975-rwv5)
- **Thread-Safe Module Hiding**: Fixed restore_hidden_modules() logging and thread safety (GHSA-43r4-3hf9-m84q)
- **CORS Default Hardening**: Changed CORS default from wildcard to empty list (GHSA-c65f-x25w-62jv)
- **Trusted Proxy Restriction**: Restricted default trusted proxies to localhost (GHSA-2592-7m3g-7fq6)
- **DB Error Masking**: Stopped leaking DB errors in readiness endpoint (GHSA-2vhw-q7vh-7xv2)
- **Refresh Token Security**: Moved refresh token from query params to POST body (GHSA-4rh7-jwg9-m28m)
- **Key Bundle Verification**: Verify key bundle signature on deserialization (GHSA-8h88-gxp3-j7pg)
- **TOTP Rate Limiter**: Added pluggable backend for TOTP rate limiter (GHSA-h45m-mgcp-q388)
- **SO Path Validation**: Validated .so file paths before loading (GHSA-j48q-4c78-rhf9)
- **Password File Support**: Added --password-file/--password-fd, deprecated --password (GHSA-h3m5-p59h-x88p)
- **Schema Validation**: Raise error when jsonschema unavailable instead of silently passing (GHSA-425g-fjhq-5h92)

### Changed

- Bumped dependencies to fix 8 Dependabot alerts

## [1.4.0b10] - 2026-01-11

### Added

- **Format Version 11: Independent XOR Key Derivation (robust XOR-combiner)**
  - **New Cryptographic Approach**: Implements Independent XOR composition (robust XOR-combiner; Herzberg, HKNRR) where each hash/KDF algorithm processes the same original input (password + salt), and outputs are XOR'd together
  - **Security Guarantee**: Provides "strongest component" security - the derived key is at least as secure as the strongest constituent algorithm, even if all others are compromised
  - **CLI Flag**: New `--independent-xor` flag enables v11 format with Independent XOR composition
  - **Distinction from v10**: Unlike v10 sequential XOR (chains algorithms for anti-parallelization), v11 processes all algorithms independently for maximum cryptographic assurance
  - **Use Cases**: Ideal for scenarios requiring maximum cryptographic confidence and resistance against future algorithm breaks
  - **Initial Normalization**: Adds initial SHA-256 hash of input for defense-in-depth and consistent input normalization
  - **Backward Compatibility**: Files encrypted with v11 format require openssl_encrypt 1.4.0b10+ to decrypt
  - **Cross-Branch Compatibility**: v11 format is compatible with v9 format in the 1.3.x branch

- **Parallel KDF Processing for Performance Optimization**
  - **Multiprocessing Support**: Optional parallel execution of hash algorithms and KDFs using ProcessPoolExecutor
  - **Performance Improvement**: ~2.7x speedup with 8 algorithms on 8-core CPU (sequential: ~8.5s → parallel: ~3.1s)
  - **CLI Flags**:
    - `--parallel-kdf`: Enable parallel processing for key derivation (requires `--independent-xor`)
    - `--kdf-workers N`: Specify number of parallel workers (default: auto-detect based on CPU count)
  - **Progress Reporting**: Queue-based progress aggregation with unified display showing active workers and completion percentage
  - **GUI Integration**: Added parallel KDF progress regex pattern for GUI progress bar support
  - **Key Consistency**: Parallel and sequential modes produce identical keys through deterministic XOR ordering
  - **GIL Bypass**: Uses multiprocessing instead of threading for true CPU parallelism on compute-bound operations

- **New Metadata Schema**: `metadata_v11_schema.json` with `xor_mode` field to distinguish Independent XOR (v11) from Sequential XOR (v10)

- **Comprehensive Test Coverage**:
  - 7 new v11 Independent XOR tests covering basic operations, cross-compatibility, and various encryption algorithms
  - 11 new parallel KDF tests for key consistency, round-trip encryption, worker configuration, and error handling
  - Total: 1573 tests passing (up from 1535)

### Changed

- **Key Derivation Architecture**: v11 format bypasses `generate_key()` function, directly calling `generate_key_independent_xor()` or `generate_key_independent_xor_parallel()` in `encrypt_file()` and `decrypt_file()`
- **Hash Config Handling**: Added automatic flattening of nested hash config structures for v11 metadata creation
- **Format Version Support**: Updated decrypt path to recognize format version 11 in 5 key locations for proper metadata extraction and key derivation

### Performance

- **Sequential v11**: Baseline performance equivalent to v10 (~8.5s for 8 algorithms)
- **Parallel v11**: ~2.7x faster than sequential on 8-core systems (~3.1s for 8 algorithms)
- **Scalability**: Performance scales with CPU core count and number of enabled algorithms
- **Bottleneck**: Slowest algorithm determines parallel mode completion time

## [1.4.0b9] - 2026-01-09

### Fixed

- **Test Infrastructure**: Fixed 6 salt derivation test failures by correcting test suite to use `generate_key()` instead of `multi_hash_password()` for KDF operations
  - **Root Cause**: Tests were calling `multi_hash_password()` with KDF configs (Scrypt, Argon2, PBKDF2, Balloon), but that function only handles regular hash algorithms (SHA-512, BLAKE2b, etc.). KDFs are processed in `generate_key()`
  - **Resolution**: Updated all test calls to use `generate_key()` with proper algorithm parameter
  - **Impact**: All 1535 tests now passing, 0 failures (up from 1532 passed, 6 failed)
  - **Validation**: Format Version 9 security model validated across all KDF algorithms

- **Threefish Cipher Support**: Completed Threefish-512/1024 cipher implementation with HKDF key expansion and proper AEAD integration
  - Added Threefish to `AEAD_ALGORITHMS` list for proper AAD support
  - Fixed nonce size handling in `get_nonce_size()` function
  - Resolved AAD variable handling in Threefish decryption

- **BLAKE3 Buffer Compatibility**: Fixed BLAKE3 buffer sizing for backward compatibility with pre-BLAKE3 encrypted files
  - Enhanced buffer allocation logic to handle files encrypted before BLAKE3 support
  - Zero-initialization for deterministic BLAKE3 keyed hashing

- **Metadata Schema Compatibility**: Made 'mode' field optional in metadata v7 schema for v1.3.4 backward compatibility

- **Type Conversions**:
  - Fixed Scrypt bytearray to bytes conversion in salt derivation
  - Resolved SecureBytes slice handling in XChaCha20 nonce operations

### Changed

- **Test Suite Quality**: Improved test infrastructure and validation
  - 1535 tests passing, 0 failures
  - Format Version 9 validated across PBKDF2, Argon2, Scrypt, Balloon
  - Enhanced cross-version compatibility testing

- **Debug Logging**: Enhanced debug logging for version-aware salt derivation decisions
  - Added logging at KDF function entry points
  - Salt derivation branch logging (SECURE vs PREDICTABLE)

## [1.4.0b8] - 2026-01-08

### 🚨 CRITICAL SECURITY FIX

- **Format Version 9 Implementation**: Implemented secure chained salt derivation for v1.4.x branch
  - **Vulnerability**: Same as v1.3.4 fix (CVSSv3 8.1 HIGH) - predictable salt derivation in multi-round KDF
  - **Resolution**: Unified security model where v7 and v9 use secure chained derivation, v8 uses predictable (backward compatibility only)
  - **Implementation**: Each round uses previous round's output as salt, preventing precomputation attacks
  - **Affected**: All multi-round KDF/hash operations (BLAKE2b, BLAKE3, SHAKE-256, Argon2, Scrypt, Balloon, PBKDF2, HKDF)

### Fixed

- **Pepper Plugin**: Fixed critical scoping errors causing 100+ test failures
  - Resolved variable scoping issues in pepper plugin implementation
  - Fixed HSM plugin loading and dependency management

### Added

- **Flatpak CI/CD**: Added comprehensive Flatpak CI/CD pipeline
  - `flatpak-build`: Regular cached build job
  - `flatpak-build:clean`: Manual clean build without cache
  - `flatpak-publish`: Publish to Flatpak repository
  - `flatpak-publish:clean`: Clean publish from scratch
  - Build and publish stages integrated into GitLab CI

- **Flutter GUI Enhancements**:
  - Remote pepper plugin integration
  - Integrity verification UI
  - Cascade encryption configuration UI
  - Asymmetric encryption configuration
  - YubiKey touch prompt improvements

## [1.3.5] - 2026-01-09

### Fixed

- **BLAKE3 Keyed Hashing Integration**: Fixed BLAKE3 hash algorithm support with proper 32-byte key handling for Format Version 7
  - **Issue**: BLAKE3 was not properly integrated for keyed hashing operations
  - **Resolution**: Implemented BLAKE3-aware buffer sizing with 64-byte minimum allocation
  - **Impact**: BLAKE3 now fully functional. No regression with existing files as BLAKE3 was not used before this bugfix
  - **Compatibility**: Files encrypted with v1.3.5 using BLAKE3 maintain forward compatibility with v1.4.x

- **Metadata Schema Compatibility**: Made 'mode' field optional in metadata v7 schema for v1.3.4 backward compatibility
- **Scrypt Salt Handling**: Fixed bytearray to bytes conversion in Scrypt salt derivation
- **XChaCha20 Nonce Processing**: Resolved SecureBytes slice handling in XChaCha20 nonce operations

### Added

- **Build Tooling**: Comprehensive build scripts for liboqs dependencies
  - `scripts/build_local_deps.sh`: Automated dependency building with version verification
  - `scripts/cleanup_liboqs.sh`: Clean removal of locally built dependencies
  - Environment variable support for custom installation paths

- **CI/CD Infrastructure**: Backported Flatpak build and publish jobs from v1.4.x
  - Automated Flatpak packaging on release branches
  - Clean build jobs for testing without cache

- **Debug Logging**: Enhanced BLAKE3 operation logging for troubleshooting

### Changed

- **Cross-Version Compatibility**: Files encrypted with v1.3.5 are fully compatible with v1.4.x
- **Format Version 7**: Maintains secure chained salt derivation from v1.3.4

## [1.3.4] - 2026-01-07

### Security

- **CRITICAL: Fixed Predictable Salt Derivation in Multi-Round KDF (CVSSv3 8.1 - High)**
  - **CWE-330: Use of Insufficiently Random Values**
  - **Vulnerability**: Multi-round KDF used predictable salt derivation allowing precomputation attacks
  - **Resolution**: Implemented Format Version 7 with secure chained salt derivation
  - **Affected**: BLAKE2b, BLAKE3, SHAKE-256, Argon2, Scrypt, Balloon, PBKDF2, HKDF (multi-round)
  - **Backward Compatibility**: Full backward compatibility maintained (Format Versions 3-6)
  - **Forward Compatibility**: Files encrypted with Format Version 7 require v1.3.4+

### Fixed

- **Test Infrastructure**: Fixed pytest-xdist enum serialization issues
- **Keystore Integration**: Updated keystore to recognize Format Version 7

## [1.3.3] - 2026-01-06

### Changed

- **License Compliance**: Updated license from MIT to Hippocratic License 3.0
  - Fixed Flatpak metainfo.xml project_license field
  - Added explicit license field to setup.py
  - Repository-wide license standardization
  - No functional changes to cryptographic operations

## [1.3.2] - 2025-12-20

### Added

- **Decryption Cost Estimation**: Comprehensive time/memory estimation to prevent DoS attacks
  - Static benchmark data for all hash and KDF algorithms
  - Pre-decryption cost display with 2-second cancellation window
  - `--no-estimate` CLI flag for trusted files

### Fixed

- **CLI Argument Parsing**: Fixed `--no-estimate` flag compatibility with `--progress`
  - Enhanced subcommand detection after global flag preprocessing

## [1.3.1] - 2025-12-18

### Security

- **HSM Security Fix**: Removed `--device=all` from Flatpak manifest
  - Requires explicit USB device opt-in for hardware security modules
  - Enhanced Flatpak permissions with explicit YubiKey/smart card access

### Fixed

- **PQC Key Storage**: Fixed post-quantum private key storage for AEAD algorithms
- **Flatpak Permissions**: Cleaned up invalid filesystem permissions

## [1.4.0] - TBD (Target Stable Release)

### 🚨 CRITICAL SECURITY FIX

#### Format Version 9: Secure Chained Salt Derivation
**SECURITY ADVISORY 2026-01** - Addresses critical vulnerability in multi-round KDF salt derivation

- **Vulnerability (CVSSv3 8.1 - High)**: Format versions ≤8 used predictable salt derivation allowing attackers to precompute all round salts from plaintext metadata, enabling optimized rainbow table attacks
- **Fix**: Implemented secure chained salt derivation where each round uses previous round's output as salt
  - **Security Impact**: Forces sequential computation, prevents precomputation attacks
  - **Backward Compatible**: v8 and below files can still be decrypted
  - **Auto-Upgrade**: New encryptions automatically use v9
- **Affected Components**: All multi-round KDF configurations (Argon2, PBKDF2, Scrypt, Balloon, HKDF) and multi-round hash functions (BLAKE3, BLAKE2b, SHAKE-256)
- **Affected Users**: Files with multi-round KDF (rounds > 1), especially with weak/medium passwords
- **Mitigation**: Upgrade to v1.4.0+ and re-encrypt sensitive files
- **References**: See `docs/security.md` and `docs/metadata-formats.md` for complete security advisory

#### Format Version 7 and 9 Unification
**CRITICAL UPDATE** - Unified v7 (from v1.3.4 branch) and v9 (from v1.4.0 branch) implementations

- **Background**: The security fix was independently implemented in two branches:
  - **Version 7**: Introduced in v1.3.4 (releases/1.3.4 branch) with focus on asymmetric encryption
  - **Version 9**: Introduced in v1.4.0 (feature/v1.4.0-development) with multi-feature release
- **Unification**: Both versions now use identical secure chained salt derivation
  - Pattern: `if format_version >= 7 and format_version != 8:`
  - v7 and v9 produce cryptographically identical keys
  - v8 deliberately excluded for backward compatibility
- **Compatibility**: v1.4.0+ correctly decrypts both v7 and v9 files
- **Security**: Both v7 and v9 provide the same security improvements over v8 and below
- **Implementation**: Updated 9 salt derivation locations, 11 keystore integration points
- **Testing**: Comprehensive v7/v9 compatibility tests verify cryptographic equivalence

### Added

#### Flutter GUI Enhancements
- **Cascade Encryption UI**: Complete cascade encryption configuration interface across all crypto tabs
  - Sub-group headers and algorithm organization
  - Multiple cipher selection with diversity validation
  - Integrated into File Crypto, Text Crypto, and Batch Operations tabs
- **Asymmetric Encryption UI**: Full asymmetric encryption interface
  - Identity management screen with create/import/export
  - Recipient selection for multi-recipient encryption
  - HSM integration (YubiKey Challenge-Response)
  - Integrated into all crypto tabs
- **Remote Plugin Integration**: Network plugin configuration in Settings
  - **Remote Pepper Plugin**: mTLS authentication, TOTP 2FA, deadman switch, panic wipe
  - **Integrity Plugin**: File verification with batch support and audit logging
  - **Keyserver Plugin**: Public key distribution with local caching
- **FIDO2/WebAuthn Support**: HSM credential management with YubiKey touch prompts
  - Real-time touch prompt display (PYTHONUNBUFFERED)
  - Credential management screen
  - Integration across encryption/decryption tabs
- **Algorithm Support Additions**:
  - Threefish-512 and Threefish-1024 post-quantum ciphers
  - Enhanced algorithm picker with grouped display
  - PQC algorithms in Information Tab
  - Support for file format versions 7 and 8

#### CLI & Core Features
- **Integrity Verification Flags**: `--integrity` and `--verify-integrity` for remote metadata hash verification
  - Automatic file_id computation from input file path
  - 409 Conflict handling for re-encryption scenarios
  - Integration with remote integrity module via mTLS
- **Pepper Plugin Integration**: Full CLI integration for remote pepper storage
  - Command-line flags for pepper operations
  - TOTP 2FA support for sensitive operations
  - mTLS certificate-based authentication
- **Steganography Options**: Comprehensive steganography configuration in GUI encryption tab
- **Force Password Option**: Added to encryption and decryption tabs for password override scenarios

### Fixed

#### Critical Bug Fixes
- **Threefish Algorithm Support**: Complete implementation of Threefish-512 and Threefish-1024
  - Added key length support (64 bytes for TF-512, 128 bytes for TF-1024)
  - Implemented HKDF key expansion to derive required key lengths
  - Added proper nonce sizes (32 bytes for TF-512, 64 bytes for TF-1024)
  - Added encryption and decryption logic with AAD support
  - Fixed nonce size mapping in `get_nonce_size()` function
- **Pepper Plugin Scoping Errors**: Fixed critical scoping bugs causing 100+ test failures
  - Resolved variable scope issues in pepper client plugin
  - Fixed authentication and storage operations
- **Integrity Plugin Issues**:
  - Fixed 409 Conflict when re-encrypting files with `--integrity` flag
  - Corrected file_id computation to use input file path instead of output
  - Fixed integrity verification hang in Flutter GUI
- **YubiKey Integration**:
  - Fixed YubiKey notification display in GUI
  - Enabled real-time touch prompt display via PYTHONUNBUFFERED
  - Fixed status message overwrites that hid touch prompts
- **HSM Plugin Loading**: Fixed dependency management and plugin initialization

#### Flatpak Improvements
- **CI/CD Pipeline**: Complete Flatpak build and publish automation
  - Automated flatpak-builder with incremental caching
  - Branch-based flatpak branch naming (from setup.py version)
  - OSTree repository caching to avoid 413 errors
  - Restricted jobs to releases branches and tags only
- **Build System Enhancements**:
  - Proper FLATPAK_BRANCH environment variable respect
  - VERSION extraction from setup.py without setuptools import
  - Python dependencies properly declared in manifest
  - Flutter SDK and build dependencies (which, unzip, patchelf)
  - Docker compatibility flags (--disable-rofiles-fuse)
- **Binary Naming**: Corrected desktop binary from openssl_encrypt_mobile to openssl_encrypt
- **Dependency Fixes**: Added certifi and all missing Python dependencies from requirements-prod.txt

#### GUI Fixes
- **Information Tab**:
  - Fixed hash algorithm display (sha224, sha3-224, sha384 filters)
  - Added PQC algorithms to encryption display
- **Algorithm Picker**:
  - Restored missing hash algorithms
  - Fixed Classical Symmetric consolidation
  - Set PQC and other groups to collapsed by default
- **Settings**:
  - Updated Homepage URL to releases/1.4.0 branch
  - Corrected Documentation and Source Code links
  - Default input type changed to file mode

#### Documentation & Infrastructure
- **Security Documentation**: Added comprehensive SECURITY.md with vulnerability reporting policy
- **Installation Guide**: Complete rewrite of INSTALLATION.md with Flatpak integration
- **README Updates**: Installation section and project URL corrections
- **Markdown Fixes**: Corrected formatting in Flatpak documentation sections
- **Command Syntax**: Fixed to use `-i` flag consistently in all examples

### Changed

#### Infrastructure
- **liboqs Upgrade**: Upgraded to liboqs-python 0.12.0 built from source for HQC algorithm support
- **Project URLs**: Updated to GitHub repository in setup.py
- **Version Management**: Bump to 1.4.0 with PEP 440 / PyPI conformant version strings
- **License**: Explicit Hippocratic-3.0 license declaration in setup.py and Flatpak metadata

#### Development & Testing
- **Test Organization**: Consolidated asymmetric test files into main unittests.py
- **Plugin Security**: Refined AST-based plugin validation to allow legitimate file/network operations
- **Coverage**: Added missing CLI arguments to test coverage
- **Code Formatting**: Applied automated Black formatting fixes

### Deprecated

- **Format Version 8**: Deprecated due to security vulnerability (see SECURITY ADVISORY 2026-01)
  - Read support maintained for backward compatibility
  - Write support disabled (encryption creates v9 files only)
  - Deprecation warning issued when decrypting v8 files

### Security

- **Input Validation**: Added salt, key size, and hash iteration validation in `create_key_from_password`
- **Secure Memory**: Enhanced error handling in secure memory operations
- **Test Coverage**: Added comprehensive tests for salt derivation versions (v8 vs v9)
  - Multi-round KDF behavior tests (PBKDF2, Argon2, Scrypt)
  - Hash function multi-round tests (BLAKE3, BLAKE2b, SHAKE-256)
  - Backward compatibility verification
  - Full encryption/decryption roundtrip tests

## [1.4.0-alpha.1] - 2025-12-31

### Added

#### Infrastructure & Deployment
- **Post-Quantum Keyserver System**: FastAPI-based keyserver for public key distribution with ML-DSA signature verification, bearer token authentication, PostgreSQL backend, and Docker deployment support
  - Public key upload/search/revocation endpoints with authenticated operations
  - CORS configuration and rate limiting for production deployment
  - Plugin architecture supporting HSM integration and custom storage backends
  - Docker support with liboqs 0.12.0 including HQC algorithm support
  - Health check and monitoring endpoints
  - Deployed at: https://keyserver.rm-rf.ch

- **Privacy-Preserving Telemetry System**: Opt-in anonymous telemetry infrastructure with comprehensive privacy controls
  - Plugin-based architecture with configurable data collection
  - Client registration and anonymous usage metrics
  - PostgreSQL backend with FastAPI REST API
  - Docker deployment with automated database migrations
  - Privacy-first design with user consent and data minimization
  - Deployed at: https://telemetry.rm-rf.ch

- **Unified Server Architecture**: Modular FastAPI server with dual authentication system supporting both public and private modules
  - JWT authentication for public modules (keyserver, telemetry)
  - mTLS authentication with self-signed CA for private modules (pepper, integrity)
  - Module isolation with independent enable flags and configuration
  - Docker Compose deployment with PostgreSQL backend
  - Nginx reverse proxy support for production deployments

- **Pepper Module (mTLS-Protected)**: Secure pepper storage system for password hardening with TOTP 2FA
  - 20 REST API endpoints for pepper management
  - Client-side encrypted pepper storage (server stores encrypted blobs)
  - TOTP 2FA with QR code generation (pyotp integration)
  - Deadman switch with configurable check-in intervals and grace periods
  - Panic wipe for emergency pepper deletion (all or single pepper)
  - Auto-registration on first mTLS connection
  - 5 database tables: clients, peppers, deadman, panic_log, totp_backup_codes
  - Access tracking (last_accessed_at, access_count)
  - Fernet encryption for TOTP secrets at rest
  - Argon2 hashing for backup codes

- **Integrity Module (mTLS-Protected)**: Encrypted file metadata hash verification system
  - 12 REST API endpoints for hash management and verification
  - SHA-256 hash storage for encrypted file metadata
  - Integrity violation detection with comprehensive audit logging
  - Batch verification support (up to 100 files per request)
  - Statistics tracking (success rate, verification counts, last verification)
  - Auto-registration on first mTLS connection
  - 3 database tables: clients, metadata_hashes, verification_log
  - Tamper detection with detailed mismatch warnings
  - Support for multiple algorithm types (symmetric, hybrid, PQC)

- **mTLS Authentication Infrastructure**: Certificate-based authentication for pepper and integrity modules
  - Self-signed CA requirement (public CAs explicitly rejected)
  - Certificate fingerprint authentication (SHA-256)
  - Proxy mode: Nginx terminates mTLS, passes X-Client-Cert-Fingerprint header
  - Direct mTLS mode: Server terminates TLS on dedicated ports (8444, 8445)
  - Trusted proxy IP validation with configurable network ranges
  - Reusable auth handlers: ProxyAuth and MTLSAuth classes
  - Certificate DN extraction for client identification
  - Automatic certificate fingerprint normalization

- **Certificate Management Tools**: Automated scripts for self-signed CA and client certificate generation
  - `setup_ca.sh`: Create self-signed CA with passphrase-protected private key
  - `create_client_cert.sh`: Generate client certificates signed by CA
  - Certificate validity: 825 days (~2 years, Apple/Google recommended max)
  - Automated certificate bundle creation for distribution
  - SHA-256 fingerprint calculation and normalization
  - Comprehensive documentation in docs/MTLS_SETUP.md
  - Security best practices and troubleshooting guides
  - Scripts in openssl_encrypt_server/scripts/ directory

#### Client Plugins
- **Pepper Storage Plugin**: Client plugin for secure pepper storage with mTLS authentication
  - Client-side encrypted pepper storage (server never sees plaintext peppers)
  - mTLS authentication with client certificates
  - TOTP 2FA integration for destructive operations
  - Deadman switch with configurable check-in intervals
  - Panic wipe functionality (all or single pepper)
  - Profile management with access tracking
  - Configuration: `~/.openssl_encrypt/plugins/pepper.json`
  - OPT-IN by default (enabled=false)
  - Python API: `from openssl_encrypt.plugins.pepper import PepperPlugin, PepperConfig`

- **Integrity Verification Plugin**: Client plugin for encrypted file metadata hash verification
  - Store SHA-256 hashes of encrypted file metadata on remote server
  - Verify file integrity before decryption (tamper detection)
  - Batch verification support (up to 100 files per request)
  - Comprehensive audit logging and statistics tracking
  - mTLS authentication with client certificates
  - Profile management and verification history
  - Utility methods: `compute_metadata_hash()`, `compute_file_id()`
  - Configuration: `~/.openssl_encrypt/plugins/integrity.json`
  - OPT-IN by default (enabled=false)
  - Python API: `from openssl_encrypt.plugins.integrity import IntegrityPlugin, IntegrityConfig`

- **Keyserver Plugin**: Client plugin for post-quantum public key distribution
  - Public key upload, search, and retrieval
  - Local SQLite caching with configurable TTL
  - Bearer token authentication for write operations
  - HTTPS-only connections with timeout configuration
  - Configuration: `~/.openssl_encrypt/plugins/keyserver.json`
  - OPT-IN by default (enabled=false)

- **Telemetry Plugin**: Client plugin for anonymous usage metrics collection
  - Anonymous client identifiers (no personal data)
  - Local SQLite buffering before upload
  - Configurable data collection scopes
  - Background upload with batch processing
  - Full opt-out with data deletion
  - Activation: `--telemetry` flag, `OPENSSL_ENCRYPT_TELEMETRY=1` env, or config
  - OPT-IN by default (disabled)

#### Cryptographic Features
- **Cascade Encryption (Multi-Layer Defense)**: Sequential encryption using multiple cipher algorithms with chained HKDF key derivation
  - Minimum 2 ciphers required, supports unlimited layers
  - Each layer adds entropy to next layer's key derivation
  - Attacker must break ALL ciphers to decrypt data
  - CLI support: `--cascade "aes-256-gcm,chacha20-poly1305,xcha-poly1305"`
  - Automatic cipher diversity validation
  - New metadata format V8 for cascade encryption support

- **Threefish Post-Quantum Ciphers**: Rust-based implementation of Threefish AEAD ciphers
  - Threefish-512 (256-bit post-quantum security level)
  - Threefish-1024 (512-bit post-quantum security level)
  - Memory-hard construction resistant to quantum attacks
  - Native AEAD mode with embedded nonce in ciphertext
  - Maturin-based Rust/Python integration

- **Algorithm Registry System**: Comprehensive cryptographic algorithm registration and validation framework
  - Cipher Registry: 12+ symmetric encryption algorithms with metadata
  - Hash Registry: 15+ cryptographic hash functions
  - KDF Registry: 8 key derivation functions (Argon2, Scrypt, Balloon, HKDF, PBKDF2, RandomX, bcrypt, Fernet)
  - KEM Registry: 9 Key Encapsulation Mechanisms (Kyber, ML-KEM, HQC)
  - Signature Registry: 15 post-quantum signature algorithms (ML-DSA, MAYO, CROSS, Falcon, Dilithium, SPHINCS+)
  - Automatic algorithm validation with security level indicators
  - `crypt list-algorithms` command for browsing available algorithms
  - Integration with configuration wizard and CLI help system

- **HSM-Protected Identity Creation**: Hardware Security Module integration for asymmetric key operations
  - CLI arguments for HSM-protected identity creation: `--hsm`, `--hsm-slot`, `--hsm-pin`
  - HSM_ONLY identities skip password prompts during encryption/decryption
  - Seamless auto-detection when `--with-key` provided
  - Save/load HSM identities without password requirements

#### Testing & Quality Assurance
- **Modularized Test Suite**: Domain-specific test file organization for better parallelization
  - Split CLI tests into 3+ parallel-friendly subclasses
  - Optimized KDF parameters for faster test execution
  - High-CPU GitLab runner tags for improved CI performance
  - Worksteal distribution for dynamic load balancing
  - Comprehensive cascade encryption test coverage

- **Performance Optimizations**: Test suite execution time improvements
  - Reduced KDF rounds in CLI tests (faster execution)
  - Reduced Balloon time_cost in derivation tests
  - Test-only Kyber file optimization
  - Test duration diagnostics for performance monitoring

#### Documentation & Security
- **SECURITY.md Policy**: Comprehensive vulnerability reporting documentation
  - GitHub Security Advisory as preferred reporting method
  - PGP-encrypted email alternative (PGP Key: C8E4 C58E 83AB B314 74C0 E108 0271 3C63 792B 8986)
  - 48-hour initial response commitment
  - Coordinated disclosure practices
  - CVE assignment for critical vulnerabilities
  - Security Hall of Fame for responsible disclosure
  - Added to ALL branches (including EOL releases)

- **Documentation Reorganization**: Cleaned up root directory and organized documentation
  - Moved analysis/audit files to `openssl_encrypt/docs/`
  - Moved test runner scripts to `tests/` directory
  - Removed implementation plan files from repository
  - Consolidated security documentation structure

- **Pre-Commit Hook**: Branch-specific plan file enforcement
  - Auto-remove plan files on main branch
  - Configurable per-branch rules
  - Prevents accidental plan file commits

### Changed

#### Core Features
- **Cascade Encryption Integration**: Full CLI and core module integration
  - Added `--cascade` parameter to encryption commands
  - Support for custom cipher chains with validation
  - JSON schema validation for V7 and V8 metadata formats
  - Cascade variables initialized for all format versions

- **Algorithm Registry Integration**: Replaced hardcoded algorithm lists with registry system
  - CLI helper utilities for registry-based operations
  - Registry-based algorithm validation
  - Improved help text with security level recommendations
  - Configuration wizard integration

- **Identity Management**: Enhanced asymmetric key handling
  - Updated asymmetric encryption format
  - Missing KDF arguments added to subparser for feature parity
  - Skip interactive KDF security prompts in non-TTY environments
  - Improved HSM option handling in identity CLI

#### Build & Dependencies
- **Rust Extension Build**: Integrated Threefish Rust extension into build process
  - Maturin build system for Python/Rust integration
  - Added patchelf for wheel building compatibility
  - CI build step for Threefish extension
  - Flatpak build with proper Threefish wheel handling

- **Docker Infrastructure**: Enhanced Docker builds for server components
  - liboqs 0.12.0 built from source for HQC support
  - Added pkg-config and python3-dev build dependencies
  - Multi-stage Docker builds for optimized images
  - PostgreSQL database integration for both servers

#### Code Quality
- **Security Enhancement**: SecureBytes implementation across all registries
  - KDF registry uses SecureBytes for sensitive data
  - Cipher registry uses SecureBytes for keys (comprehensive implementation)
  - Signature registry uses SecureBytes for secret keys
  - KEM registry uses SecureBytes for sensitive data
  - Comprehensive security audit updates

- **CI/CD Improvements**: Multiple CI pipeline enhancements
  - Docker-based CI support for server components
  - Parallel test execution with loadscope distribution
  - High-CPU runner allocation for faster execution
  - Test duration tracking and diagnostics

### Fixed

#### Critical Issues
- **Stdin Reading Bug**: Resolved decryption failures when reading from stdin
- **CLI Test Failures**: Fixed 2+ CLI test failures related to HSM mocking and argument handling
- **Asymmetric Encryption Tests**: Updated tests for new format compatibility
- **Identity CLI**: Fixed HSM mock issues in identity CLI tests
- **NoneType Comparison**: Removed debug statements causing NoneType comparison errors (fixed 15 tests)

#### Security Fixes
- **RandomX SIGILL Crash**: Prevented RandomX SIGILL crash during test collection in CI
- **Cipher Registry**: Complete SecureBytes implementation across all cipher operations
- **Algorithm Validation**: Fixed auto-detection logic when `--with-key` provided

#### Build System
- **Threefish AEAD Mode**: Fixed Threefish ciphers to embed nonce in ciphertext (like AES-GCM)
- **Flatpak Build**: Cleaned old wheels before Threefish build to prevent conflicts
- **Test Collection**: Use relative paths for test files to prevent CI collection failures

#### Compatibility
- **Metadata V7 Format**: Added quiet and verbose parameters to create_metadata_v7
- **RandomX KDF**: Updated to use correct package structure
- **KDF Arguments**: Fixed missing arguments for proper format compatibility

#### Server Infrastructure
- **SQLAlchemy Reserved Name**: Fixed integrity module INClient model using reserved 'metadata' column name
  - Renamed to 'client_metadata' to avoid SQLAlchemy DeclarativeAPI conflicts
  - Prevents "Attribute name 'metadata' is reserved" error during table creation
- **Environment Protection**: Added .gitignore to openssl_encrypt_server/ to protect sensitive files
  - Excludes .env files from version control
  - Excludes private keys (*.key, *.pem, *.p12, *.pfx)
  - Prevents accidental exposure of credentials and certificates
- **Server Info Endpoint**: Updated /info endpoint to include pepper and integrity module status
  - Shows enabled/disabled status for all four modules (keyserver, telemetry, pepper, integrity)
  - Displays endpoint paths for each module

### Security

#### Security Enhancements
- **Comprehensive SecureBytes Implementation**: All cryptographic registries now use secure memory handling
  - KDF, Cipher, Signature, and KEM registries fully secured
  - Automatic zeroing of sensitive data after use
  - Thread-safe secure memory operations
  - Complete security audit resolution

- **Algorithm Registry Security**: Enhanced cryptographic algorithm security
  - Validation framework prevents unsafe algorithm combinations
  - Security level indicators for all algorithms
  - Deprecated algorithm warnings integrated
  - Comprehensive algorithm metadata tracking

- **Keyserver Security**: Production-grade security for key distribution
  - ML-DSA signature verification for all uploaded keys
  - Bearer token authentication for write operations
  - Rate limiting and CORS protection
  - PostgreSQL backend with parameterized queries

- **Telemetry Privacy**: Privacy-first telemetry implementation
  - Opt-in by design with explicit user consent
  - Anonymous client identifiers
  - Minimal data collection with configurable scopes
  - Transparent data usage policies

- **Pepper Module Security**: Hardened pepper storage with multiple layers of protection
  - mTLS certificate authentication (self-signed CA only, public CAs rejected)
  - TOTP 2FA for destructive operations (panic wipe, account deletion)
  - Client-side encryption (server never sees plaintext peppers)
  - Fernet encryption for TOTP secrets at rest
  - Argon2 hashing for backup codes
  - Deadman switch with grace periods to prevent accidents
  - Comprehensive audit logging (panic events, access tracking)
  - Opt-in by design (disabled by default)

- **Integrity Module Security**: Tamper detection for encrypted file metadata
  - mTLS certificate authentication (self-signed CA only, public CAs rejected)
  - SHA-256 hash verification with integrity violation detection
  - Comprehensive audit logging (all verification attempts tracked)
  - Batch verification with result aggregation
  - Statistics tracking for security monitoring
  - Support for detecting metadata tampering before decryption
  - Opt-in by design (disabled by default)

- **mTLS Authentication Security**: Certificate-based authentication for private modules
  - Self-signed CA requirement prevents unauthorized certificate issuance
  - Public CAs explicitly rejected (Let's Encrypt, DigiCert, etc.)
  - Certificate fingerprint (SHA-256) as unique client identifier
  - Trusted proxy IP validation prevents header injection attacks
  - Certificate DN extraction for client identification
  - Automatic certificate fingerprint normalization
  - No pre-registration required (auto-register on first connection)

#### Security Metrics
- **All Critical Registry Issues Resolved**: Complete SecureBytes implementation across all registries
- **Comprehensive Security Documentation**: SECURITY.md added to all 20 branches
- **Zero Known HIGH/MEDIUM Vulnerabilities**: Security audit completion
- **Enhanced Secure Memory Handling**: Registry-wide secure memory practices

### Removed
- **Plan Files**: Removed implementation plan files from repository
  - asymetric.md, hsm_asymmetric.md, mobile.md
  - keyserver_plan.md, telemetry_plan.md
  - TELEMETRY_IMPLEMENTATION_SUMMARY.md
- **Root Convenience Wrapper**: Removed build-flatpak.sh from root directory
- **Test Artifacts**: Cleaned up test files for plan file hook validation

### Dependencies
- **liboqs**: Updated to 0.12.0 (built from source) for HQC algorithm support
- **FastAPI**: Added for keyserver and telemetry server REST APIs
- **PostgreSQL**: Added psycopg2-binary for server database backends
- **Maturin**: Added for Rust/Python integration (Threefish cipher)
- **All existing dependencies**: Maintained at current secure versions

### Infrastructure
- **Production Servers Deployed**:
  - Keyserver: https://keyserver.rm-rf.ch (FastAPI + PostgreSQL)
  - Telemetry: https://telemetry.rm-rf.ch (FastAPI + PostgreSQL)
- **Docker Support**: Complete Docker infrastructure for both servers
- **Plugin Architecture**: Extensible plugin system for both keyserver and telemetry

### Testing
- **127+ commits** of new functionality and improvements
- Comprehensive cascade encryption test suite
- Threefish cipher integration tests
- Algorithm registry validation tests
- HSM-protected identity tests
- Server endpoint integration tests
- Optimized test execution performance

### Breaking Changes
**None** - Version 1.4.0-alpha.1 maintains backward compatibility with all existing encrypted files and configurations. New features (cascade encryption, Threefish ciphers) use new metadata formats (V8) but existing files remain fully compatible.

### Migration Guide
This is an **alpha release** for testing purposes. While backward compatible, new features should be tested thoroughly before production use:
- **Cascade Encryption**: Test with `--cascade "cipher1,cipher2"` flag
- **Threefish Ciphers**: Available as `threefish-512` and `threefish-1024`
- **Keyserver**: Deploy using Docker or test at https://keyserver.rm-rf.ch
- **Telemetry**: Opt-in system, review privacy policy before enabling

**Alpha Testing Notes**:
- This is a pre-release version intended for testing and feedback
- Production deployment recommended only for non-critical workloads
- Report issues via GitHub Security Advisory or encrypted email
- Final 1.4.0 release planned for Q1 2026

### Contributors
- **Tobi** - Lead developer, cascade encryption, keyserver, telemetry, algorithm registry
- **Claude (Sonnet 4.5)** - Architecture design, security review, testing framework, documentation

---

## [1.3.0] - 2025-12-15

### Added

#### Cryptographic Features
- **RandomX Proof-of-Work KDF**: CPU-optimized key derivation function with light mode (256MB memory) and fast mode (2GB memory) for enhanced security against GPU/ASIC attacks
- **Implicit RandomX Activation**: Automatically enable RandomX when parameters are specified with intelligent default round configuration
- **Steganography Support in Flutter GUI**: Complete integration of data hiding capabilities in desktop GUI
- **Flexible Argument Parsing**: Global flags now support flexible argument parsing for improved CLI usability

#### Testing & Quality Assurance
- **Comprehensive Test Suite**: New `crypt test` command with fuzzing, side-channel analysis, Known-Answer Tests (KAT), performance benchmarking, and memory safety testing
- **Security Audit Logging**: Comprehensive logging system for security events with security_logger and security_report modules
- **Configuration Analysis Tool**: Smart recommendations system with security scoring and configuration validation

#### Infrastructure & Deployment
- **D-Bus Client Examples**: Python, Rust, and Shell client examples demonstrating cross-language compatibility
- **Docker Build Infrastructure**: Local Docker/Podman build scripts with optimized 140MB runtime images
- **QR Code Key Distribution**: Air-gapped keystore operations via portable media
- **Portable USB Encryption**: Unified portable media encryption script with automated integrity verification
- **CI/CD Updates**: Docker-based CI pipeline support with GitLab CI integration

#### Documentation
- **Security Review Documentation**: Comprehensive SECURITY_REVIEW_v1.3.0.md with detailed security audit
- **Docker Build Documentation**: Complete Docker setup guide in docker/README.md
- **D-Bus Integration Guide**: Comprehensive D-Bus service documentation
- **Mobile Implementation Guides**: PQC mobile requirements and chained hash implementation docs

### Changed

#### Core Features
- **RandomX KDF Integration**: Full integration with intelligent implicit enable when parameters detected
- **Default Configuration Behavior**: Enhanced security requiring hash configuration for new encryptions
- **Error Handling**: Improved error messages with comprehensive debug logging replacing print statements

#### Plugin System
- **Thread Safety**: Refactored threading resource management preventing global state pollution
- **Timeout Implementation**: Replaced simple timeout with reliable multiprocessing-based mechanism
- **Queue Handling**: Fixed multiprocessing queue deadlock through improved process management

#### Build & Dependencies
- **Flatpak Dependencies**: Updated manifest dependencies matching requirements-prod.txt
- **Pillow Version**: Relaxed to allow 11.x releases (updated to 11.3.0)
- **NumPy Compatibility**: Upgraded to 2.x for Alpine Linux compatibility

#### Code Quality
- **Path Canonicalization**: Fixed handling for special device files (/dev/stdin, /dev/null, /dev/stdout)
- **Python 3.13 Compatibility**: Replaced datetime.UTC with timezone.utc
- **String Formatting**: Fixed f-strings without placeholders and removed unnecessary imports
- **CI Configuration**: Added amd64 runner tags preventing ARM64 execution

### Fixed

#### Critical Issues
- **Default Configuration Decryption**: Resolved metadata generation inconsistency causing decryption failures
- **PQC Dual Encryption Tests**: Fixed test failures through improved binary prefix handling
- **Multiprocessing Segfaults**: Implemented proper 'spawn' method instead of default fork method
- **Plugin Sandbox Deadlock**: Resolved multiprocessing queue deadlock preventing proper termination

#### Test Infrastructure
- **Import Path Corrections**: Fixed duplicate module imports in pytest
- **Mock Patch Paths**: Corrected mock.patch module paths in test_generate_password_cli
- **Flaky Tests**: Fixed two intermittent test failures
- **API Compatibility**: Updated Advanced Testing Framework encrypt_file API calls

#### Build System
- **Docker Image Sizing**: Optimized build reducing image to 140MB with proper runtime dependencies
- **Build Tool Dependencies**: Added necessary build tools for Python package compilation
- **YAML Parsing**: Fixed YAML syntax errors and f-string issues in CI configuration

#### Compatibility
- **Keystore Schema**: Made schema more flexible for version compatibility
- **Backward Compatibility**: Fixed v1.3.0 decryption compatibility without prior hashing
- **PQC Validation**: Added missing PQC algorithms to metadata v5 schema
- **Legacy Algorithms**: Added legacy algorithm names for keystore compatibility

### Security

#### Vulnerability Resolutions
- **MED-2: D-Bus Symlink Attack Prevention (RESOLVED)**
  - Implemented O_NOFOLLOW protection in safe_open_file() utility for atomic TOCTOU protection
  - Added secure_mode parameter to encryption/decryption functions for D-Bus service security
  - Created comprehensive symlink attack tests with 100% pass rate
  - Eliminates symlink-based directory traversal attacks in D-Bus service
  - Maintains CLI behavior compatibility (secure_mode=False allows symlinks)

- **LOW-5: Debug Mode Security Warning (RESOLVED)**
  - Added prominent security warning box when --debug flag is enabled
  - Clear "DO NOT use with production data" messaging
  - Updated --debug help text across crypt_cli.py, crypt_cli_subparser.py, and crypt.py
  - Warning displayed before any sensitive logging occurs

#### Security Enhancements
- **Comprehensive Security Review**: SECURITY_REVIEW_v1.3.0.md with 0 CRITICAL, 0 HIGH, 3 MEDIUM, 4 LOW findings
- **Security Audit Logging**: Comprehensive audit logging for security events throughout codebase
- **D-Bus Path Validation**: Enhanced directory whitelisting for D-Bus file operations
- **Plugin Validation**: Added strict mode with configurable bypass options
- **Subprocess Safety**: Removed shell=True from subprocess calls with proper list-based arguments

#### Security Metrics
- **Overall Security Score**: 8.8/10 (improved from 8.5/10)
- **Input Validation**: 9.5/10 (improved with O_NOFOLLOW protection)
- **Cryptography**: 9.5/10
- **Authentication**: 9.0/10
- **Memory Safety**: 9.0/10
- **Dependency Security**: 10/10 (zero vulnerable dependencies via pip-audit)
- **Status**: APPROVED FOR PRODUCTION

### Removed
- **Video Steganography**: Removed implementation due to fundamental reliability issues
- **Video Dependencies**: Removed video steganography dependencies from requirements
- **Test Artifacts**: Cleaned up steganography test images and debug files

### Dependencies
- **Pillow**: Updated to 11.3.0 (relaxed constraint to allow 11.x releases)
- **NumPy**: Upgraded to 2.x for Alpine Linux compatibility
- **Cryptography**: Maintained at 44.0.3+
- **Argon2-cffi**: Maintained at 23.1.0+
- **pip-audit**: All dependencies verified with zero vulnerable packages

### Documentation
- Added SECURITY_REVIEW_v1.3.0.md with comprehensive security audit
- Added docker/README.md for Docker build and deployment
- Added examples/dbus_clients/ with Python, Rust, and Shell examples
- Enhanced plugin development guides with security architecture details

### Testing
- 128+ encryption-related unit tests passing
- Comprehensive plugin system tests with proper isolation
- Full D-Bus service tests with symlink attack scenarios
- Docker build tests with optimized 140MB image
- RandomX integration tests with fallback handling
- Post-quantum cryptography dual encryption tests

### Breaking Changes
**None** - Version 1.3.0 maintains full backward compatibility with all existing encrypted files and configurations.

### Migration Guide
No migration required. v1.3.0 is a drop-in replacement for v1.2.x installations.

**Note**: Debug mode (--debug) now displays a prominent security warning. This is intentional to remind users that debug output contains sensitive information.

### Contributors
- **Tobi** - Lead developer, security enhancements, comprehensive testing
- **Claude (Sonnet 4.5)** - Security review, documentation, testing framework

## [1.2.0] - 2025-08-16

### Added
- **Flutter Desktop GUI**: Professional desktop GUI application built with Flutter providing native Wayland and X11 support
- **Advanced CLI Integration**: Complete Flutter-to-CLI bridge service with real-time progress monitoring and error handling
- **Comprehensive Settings System**: Professional settings interface with theme switching, cryptographic defaults, and debug features
- **Desktop UX Excellence**: Professional menu bar, keyboard shortcuts (Ctrl+O, Ctrl+S, F1), drag & drop file operations
- **Algorithm Configuration UI**: Advanced parameter tuning interface for all KDFs (Argon2, Scrypt, Balloon, HKDF)
- **Post-Quantum Algorithm UI**: Complete interface for ML-KEM, Kyber, HQC, MAYO, and CROSS algorithms
- **Flatpak Desktop Integration**: Complete Flatpak packaging with desktop file, icons, and system integration

### Changed
- **GUI Architecture**: Migrated from tkinter to Flutter for superior desktop experience and cross-platform compatibility
- **Flatpak Launcher**: Simplified launcher focusing on Flutter GUI with tkinter support removed from release branches
- **User Interface**: Desktop-optimized layout with NavigationRail, tabbed interface, and professional visual design
- **File Operations**: Native desktop file dialogs with drag & drop support replacing basic file selection
- **Algorithm Selection**: Interactive algorithm picker with security level recommendations and performance guidance

### Removed
- **PBKDF2 Support**: Removed legacy PBKDF2 key derivation function from encryption operations due to security concerns
- **Whirlpool Hash**: Removed deprecated Whirlpool hash algorithm from encryption operations for security hardening

### Fixed
- **Wayland Compatibility**: Native Wayland support through Flutter eliminating X11 authorization issues
- **Display Server Support**: Robust support for both Wayland and X11 environments without manual configuration
- **Desktop Integration**: Proper desktop environment integration with system theming and accessibility support
- **Performance**: Significant UI responsiveness improvements through native Flutter rendering

### Security
- **Reduced Attack Surface**: Elimination of complex X11/XWayland compatibility layers in Flatpak environment
- **Native Desktop Security**: Flutter's native platform integration provides better sandboxing than X11-based solutions
- **Streamlined Permissions**: Simplified Flatpak permissions removing unnecessary X11 fallback mechanisms
- **Algorithm Hardening**: Removed deprecated PBKDF2 and Whirlpool algorithms to eliminate weak cryptographic options

## [1.1.0] - 2025-06-26

### Added
- Segregated CLI help system with two-tier structure (global + command-specific)
- Context-aware help display showing only relevant options per command
- Improved command discovery with comprehensive overview in global help
- Command-specific argument parsing for better user experience

### Changed
- Enhanced CLI help output for better usability and reduced cognitive load
- Global help now provides clear command overview and navigation guidance
- Encrypt command help shows only encryption-relevant options and algorithms
- Decrypt command help shows only decryption-relevant options (no algorithm selection)
- Generate-password, shred, and utility commands show focused option sets

### Technical
- Added crypt_cli_subparser.py module for command-specific argument handling
- Implemented version-aware algorithm filtering (excludes 1.1.0-only MAYO/CROSS algorithms)
- Maintained full backward compatibility with all existing CLI usage patterns
- No changes to core cryptographic functionality or file formats

## [1.0.0] - 2025-06-21

### Added
- Official production release milestone
- Enterprise-grade quantum-resistant cryptographic capabilities
- Complete post-quantum cryptography support (Kyber, ML-KEM, HQC algorithms)
- Production-grade type safety and runtime stability
- Enterprise-ready keystore management for PQC keys
- Industry-leading code quality standards with comprehensive static analysis

### Changed
- Status updated to Production Release / Stable
- Full backward compatibility maintained with all previous file formats
- Production deployment readiness achieved

### Security
- Comprehensive security hardening with constant-time operations
- Final security audit completion with zero HIGH/MEDIUM severity issues
- Production-ready security posture established

## [1.0.0-rc3] - 2025-06-16

### Documentation
- Major documentation consolidation from 37+ files to 10 comprehensive guides (73% reduction)
- Updated README.md Documentation Structure section with clickable links
- Added June 2025 documentation restructuring to RELEASE_NOTES.md
- Consolidated user documentation into user-guide.md and keystore-guide.md
- Consolidated security documentation into security.md, algorithm-reference.md, and dependency-management.md
- Consolidated technical documentation into metadata-formats.md and development-setup.md
- Integrated ML-KEM CLI support documentation into algorithm-reference.md
- Integrated HQC algorithm completion status from NEXT.md into TODO.md

### Security

- Updated `cryptography` dependency from `>=42.0.0,<43.0.0` to `>=44.0.1,<45.0.0` to address CVE-2024-12797
- Added specific version constraints to all dependencies to prevent unexpected breaking changes
- Implemented proper version pinning with both lower and upper bounds for all dependencies
- Added `bcrypt~=4.3.0` with compatible release specifier
- Added pre-commit hooks for security scanning
- Integrated Bandit for Python security code analysis
- Added pip-audit for dependency vulnerability scanning (replacing Safety)
- Created custom gitlab_dependency_scan.py script for reliable CI security scanning
- Added security scanning to CI pipeline
- Implemented Software Bill of Materials (SBOM) generation
- Added GitLab security dashboard integration

### Build System

- Added pyproject.toml for properly specifying build dependencies
- Implemented lock files using pip-tools for reproducible builds
- Created requirements-prod.txt and requirements-dev.txt lock files
- Added dependency update script (scripts/update_dependencies.sh)
- Updated setup.py to use lock files for dependencies
- Added setup_hooks.sh script for easy pre-commit installation

## [1.0.0-rc2] - 2025-06-16

### Fixed
- Resolved all critical MyPy type errors that could cause runtime failures in post-quantum cryptography operations
- Fixed variable naming conflicts between AESGCM and PQCipher classes
- Corrected string/bytes type mismatches in password handling
- Removed invalid function parameters causing TypeErrors
- 90%+ critical runtime issues resolved (type errors reduced from 529 to ~480)

### Added
- HQC algorithm support fully implemented (hqc-128/192/256-hybrid) with comprehensive testing
- **HQC Production Readiness**: Complete HQC algorithm implementation with 15 test files covering all symmetric encryption combinations
- **HQC Security Validation**: Comprehensive error handling tests for invalid keys, corrupted data, wrong passwords, and algorithm mismatches
- **HQC Integration**: Full keystore integration, dual-encryption support, and file format v5 compatibility
- Complete post-quantum cryptography support (Kyber, ML-KEM, HQC)
- Industry-leading code quality standards
- Production-grade stability and reliability

### Security
- Security analysis confirmed 0 HIGH/MEDIUM severity issues
- All core encryption functionality verified working
- HQC algorithms pass all security validation tests and attack vector analysis

## [1.0.0-rc1] - 2025-05-16

### Added
- Comprehensive multi-layered static code analysis with 7 GitLab CI jobs
- 18+ pre-commit hooks for immediate development feedback
- Legacy algorithm warning system for deprecated cryptographic algorithms
- Comprehensive code formatting via Black and isort
- Enhanced CI pipeline with Docker improvements and job isolation

### Changed
- Repository cleanup removing unnecessary development artifacts

### Security
- Industry-leading code quality standards implementation
- Comprehensive static analysis integration
- Enhanced security scanning capabilities

## [0.9.2] - 2025-05-15

### Added
- CRYPT_PASSWORD environment variable support for CLI with secure multi-pass clearing
- Comprehensive GUI password security with SecurePasswordVar class
- Extensive unit test suite with 11 tests covering environment variable password handling

### Security
- Enhanced password handling security across all interfaces
- Secure clearing verification for environment variables

## [0.9.1] - 2025-05-14

### Added
- ML-KEM algorithms (ML-KEM-512/768/1024)
- HQC algorithms re-enabled with comprehensive testing (HQC-128/192/256)
- Enhanced keystore integration for all PQC algorithms
- Improved concurrent test execution safety

### Removed
- bcrypt dependency due to incompatible salt handling

### Security
- Extended quantum-resistant algorithm support
- Comprehensive post-quantum testing infrastructure
- Enhanced keystore security features

## [0.9.0] - 2025-04-16

### Added
- Constant-time cryptographic operations implementation
- Secure memory allocator for cryptographic data
- Standardized error handling to prevent information leakage
- Python 3.13 compatibility
- Enhanced CI pipeline with pip-audit scanning
- SBOM generation (Software Bill of Materials)
- Thread safety improvements with thread-local timing jitter

### Security
- Comprehensive dependency security with version pinning
- Major security hardening release
- Backward compatibility maintained across all enhancements

## [0.8.2] - 2025-04-15

### Fixed
- Python version compatibility fixes for versions < 3.12
- More resilient Whirlpool implementation during package build
- Enhanced build system reliability
- Cross-platform compatibility improvements

## [0.8.1] - 2025-04-14

### Added
- New metadata structure v5 with backward compatibility
- User-defined data encryption when using PQC
- Enhanced PQC flexibility with configurable symmetric algorithms
- Comprehensive testing and documentation updates

## [0.7.2] - 2025-03-16

### Added
- New metadata structure with backward compatibility
- Improved data organization and structure
- Enhanced file format versioning
- All tests passing with updated documentation

## [0.7.1] - 2025-03-15

### Added
- Complete keystore implementation for post-quantum keys
- Comprehensive testing - all tests passing
- Updated documentation for keystore functionality

### Breaking Changes
- Breaking release for keystore feature of PQC keys

## [0.7.0-rc1] - 2025-03-14

### Added
- PQC key management system
- Local encrypted keystore for post-quantum keys
- Last major feature for release candidate phase

### Breaking Changes
- Breaking release introducing keystore feature

## [0.6.0-rc1] - 2025-02-16

### Added
- Feature-complete post-quantum cryptography implementation
- Hybrid post-quantum encryption architecture
- Complete post-quantum algorithm support

### Breaking Changes
- Breaking release for post-quantum cryptography

## [0.5.3] - 2025-02-15

### Added
- Additional buffer overflow protection
- Enhanced secure memory handling
- Improved memory safety

### Security
- Security-focused bug fixes
- Enhanced memory protection

## [0.5.2] - 2025-02-14

### Added
- Post-quantum resistant encryption via hybrid approach
- Kyber KEM integration for quantum resistance
- Hybrid encryption architecture combining classical and post-quantum
- Future-proof cryptographic foundation

## [0.5.1] - 2025-02-13

### Fixed
- More reliable commit SHA integration into version.py
- Enhanced build process reliability
- Improved version tracking

## [0.5.0] - 2025-01-16

### Added
- BLAKE2b and SHAKE-256 hash algorithms
- XChaCha20-Poly1305 encryption support
- Expanded cryptographic algorithm portfolio
- Enhanced security options

## [0.4.4] - 2025-01-15

### Added
- Scrypt support
- Additional hash algorithms implementation
- Enhanced key derivation options
- Improved password security

## [0.4.0] - 2025-01-14

### Added
- Secure memory handling implementation
- Improved password strength validation
- Memory security enhancements
- Enhanced data protection

## [0.3.0] - 2025-01-13

### Added
- Argon2 key derivation support
- Memory-hard key derivation function
- Enhanced password-based security
- Industry-standard KDF implementation

## [0.2.0] - 2025-01-12

### Added
- AES-GCM support
- ChaCha20-Poly1305 encryption
- Multiple encryption algorithm support
- Cryptographic algorithm flexibility

## [0.1.0] - 2025-01-11

### Added
- Initial public release
- Basic file encryption/decryption
- Fernet encryption (AES-128-CBC)
- Secure password-based encryption
- Foundation cryptographic features
