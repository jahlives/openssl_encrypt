# OpenSSL Encrypt

A Python-based file encryption tool with modern ciphers, post-quantum algorithms, and defense-in-depth key derivation.

Built to encrypt anything from grandma's pie recipe to the nuclear launch codes — with parameters to satisfy every paranoia level in between. Sensible, secure defaults out of the box; fully tunable KDF chains and cipher choices when you want to crank the cost to match the threat.

> **Looking for the stable release?** The latest stable version is [v1.4.10](https://github.com/jahlives/openssl_encrypt/releases/tag/v1.4.10) on the releases/1.4.x branch — a **security & maintenance release**; upgrading from 1.4.9 is recommended.

## History

The project is historically named `openssl-encrypt` because it once was a Python script wrapper around OpenSSL. That approach stopped working with recent Python versions, so I did a complete rewrite in pure Python using modern ciphers and hashes. The project name is a “homage” to its roots

---
## Installation

To install follow the [guide](https://github.com/jahlives/openssl_encrypt/wiki/INSTALLATION)

---

## Ethical Commitment & Usage Restrictions

This project is committed to the protection of human rights and the prevention of mass surveillance. To reflect these values, it is licensed under the **Hippocratic License 3.0**.

While the source code is public, usage is subject to strict ethical conditions. We prioritize human rights over traditional "neutral" open-source definitions.

### Prohibited Use Cases
By using this software, you agree that it shall **not** be used for:

* **Violations of Human Rights:** Usage by any entity that undermines the [UN Universal Declaration of Human Rights](https://github.com/jahlives/openssl_encrypt/blob/main/LICENSE#L58) is strictly prohibited (See [License Section 3.1](https://github.com/jahlives/openssl_encrypt/blob/main/LICENSE#L58)).
* **Mass Surveillance:** The software may not be used for bulk, warrantless monitoring or data collection (See [License Section 3.1.21](https://github.com/jahlives/openssl_encrypt/blob/main/LICENSE#L159)).
* **Government Intelligence Agencies:** Usage by agencies (such as NSA, GCHQ, etc.) or their contractors for offensive cyber operations or domestic spying is not permitted under this license.
* **Military & Weapons:** Usage by or for the defense industry, specifically for the development of lethal weaponry, targeting systems, or military-grade surveillance equipment (See [License Section 3.1.22](https://github.com/jahlives/openssl_encrypt/blob/main/LICENSE#L163)).


### Why this License?
Technological tools are not neutral. We believe that encryption should empower individuals, not oppressive systems. The **Hippocratic License** creates a legal barrier that prevents the integration of this code into software stacks used for surveillance and harm.

> **Note:** Because of these ethical protections, this project is considered **Ethical Source**, not "Open Source" according to the OSI definition, as we intentionally restrict usage for harmful purposes.

> "The Software shall be used for Good, not Evil." — *Inspired by the JSON License & HL 3.0*
---

## Documentation & Security Architecture

For deep-dives into the cryptographic design and security policies of this project, please refer to the specialized documentation in the `docs/` folder:

* **[Technical Architecture](openssl_encrypt/docs/architecture.md)**: Detailed explanation of the Hybrid PQC-flow, the memory-hard KDF chain (Argon2id-anchored, with optional RandomX), and the AEAD Metadata Binding.
* **[On-Disk Format Specification](openssl_encrypt/docs/FORMAT.md)**: The authoritative, implementer-facing description of the bytes written to disk — container layouts, metadata schema, AAD binding, key derivation, and the format-version history. (Reviewed; every claim code-verified.)
* **[Security Policy](SECURITY.md)**: Threat model and non-goals, supported versions, cryptographic standards, anti-oracle policy, source-code integrity, and how to responsibly disclose vulnerabilities.

### Key Security Features at a Glance:
* **Post-Quantum Ready**: Hybrid encryption with the NIST-standardized ML-KEM (FIPS 203) at three security levels; files written with the historical HQC, MAYO and CROSS hybrids remain readable.
* **Deterministic AEAD**: AES-SIV support for maximum protection against nonce-misuse.
* **Metadata Integrity**: Cryptographic binding of headers to prevent tampering (on AEAD-supported ciphers).
* **Memory-Hard KDF + RandomX**: Argon2id (and Balloon) memory-hardness bounds an attacker's guess rate — the primary, load-bearing defense against ASIC/GPU brute-force clusters. The STANDARD template also chains **RandomX** (10 rounds) as genuine **defense-in-depth**: it is *not* a memory-hard KDF and does not replace Argon2id's per-guess cost, but it earns its anti-ASIC value a different way — RandomX is heavily optimized for commodity CPUs (it is Monero's anti-ASIC proof-of-work), so a general-purpose CPU is already near-optimal and custom silicon is highly unlikely to beat it. Net: Argon2id memory remains the primary cost lever; RandomX makes specialized hardware an even worse bet on top of it.
* **Hardware Token Binding (HSM)**: YubiKey/OnlyKey HMAC-SHA1 challenge-response, FIDO2, and PIV/PKCS#11 smart-card support — the hardware-derived pepper is never stored, so decryption requires the physical token. YubiKey and OnlyKey are interchangeable within a same-secret fleet.
* **Cascade Multi-Layer Encryption**: Independent AES-256-GCM + ChaCha20-Poly1305 layers (default in the STANDARD template) for defense-in-depth.
* **Threefish-512/1024**: Native AEAD ciphers with 256/512-bit post-quantum security margins.
* **Streaming Chunked Encryption**: Constant-memory authenticated encryption for multi-gigabyte files (format v12).
---
## 🚀 What's New in v1.4.10

**Current Release:** v1.4.10 | **Type:** Security & maintenance release | **Status:** Stable | **Tests:** 7200+ passing

- **Security fixes (1.4.10)**: this release resolves the advisories 2026-44 to 2026-69 in [SECURITY.md](SECURITY.md) — among them: `encrypt --algorithm X` without a hash or KDF option wrote the default cascade instead of X since 1.4.2, so a request for `ml-kem-*-hybrid` produced a file without post-quantum protection (ADVISORY 2026-57 — check such files with `info` and re-encrypt them); files encrypted by 1.4.2 to 1.4.9 with a RandomX option but without `--enable-randomx` can have a key that does not depend on the password (ADVISORY 2026-56 — check such files with `info` and re-encrypt them); a cascade file's key re-wrap reused per-layer keys and nonces; GPG signature verification matched a fingerprint by suffix; asymmetric decrypt echoed the plaintext to stdout; the default `encrypt` route applied no password policy; a crafted header could hide KDF cost from the decrypt ceilings; the key of a portable drive was a single SHA-256 when its configuration asked for stages the drive does not run; `--argon2-preset` given alone never ran Argon2; and the plugin "sandbox" did not contain plugin code. Found by the pre-release review of 1.4.10 itself: in a signed recipient-mode file written by 1.4.9 another recipient could replace the content while the signature still verified (ADVISORY 2026-60); an in-place `rekey` of an ASCII-armored file reported success and left the file under its old password (ADVISORY 2026-62 — repeat such rekeys); `rekey` silently dropped a file's hardware token or remote pepper (ADVISORY 2026-61 — check rekeyed files with `info`); a PBKDF2 count from a template or the API was recorded and counted as key stretching although the default derivation never runs PBKDF2 (ADVISORY 2026-63 — `info` marks such files "recorded, not applied"); several failures exited with status 0 (ADVISORY 2026-64); `shred` of a directory without `--recursive` destroyed the tree (ADVISORY 2026-65); and output files were written through a link planted at the output name (ADVISORY 2026-67). Upgrading is recommended; SECURITY.md says for each advisory whether existing files, drives or credentials need action.
- **Everything 1.4.9 can decrypt, 1.4.10 can decrypt**: the fixes refuse to *write* weak or unreadable data and warn about existing data; they do not strand it. Where an earlier release silently skipped a key-derivation stage or substituted a hash, decryption reproduces that with a warning that names the problem (some cases need the documented recovery setting, which the error message names). `derive-password` keeps deriving the values 1.4.9 derived and warns about options that never had an effect. `info` reports, without your password, which files should be re-encrypted before moving to 1.5.
- **Command lines that behave differently (1.4.10)**: `rekey` of a file bound to a hardware token or remote pepper refuses unless the second factor is given again or `--allow-drop-second-factor` is; `encrypt -o` and `rekey -o` refuse an existing output file, while `decrypt` still replaces an existing file of your own and says so; an output name that is a link to a regular file, a hard-linked file or another user's file is refused; `shred` refuses a populated directory without `--recursive` and any link to a directory; `--keyring-store` stores the password only after success (the new one on `rekey`); `encrypt --for-identity` always uses AES-256-GCM and says so when another cipher is requested; it refuses a recipient that is not ML-KEM-768 and a signer that is not ML-DSA-65 (ADVISORY 2026-69: earlier releases wrote a file such a recipient cannot decrypt); `keystore export-qr` without `--public-only` and without the new `--include-private` still exports the private key, as before, but now warns that the image holds it unencrypted and that the 1.5 line refuses this command line; `--include-private` exports the private key with the same warning about the unencrypted image, `--public-only` exports the public key only, and the two together are refused; a template with a PBKDF2 count is refused on the default derivation; with `CRYPT_PASSWORD` exported an explicit password option is still ignored, as before, but now with a warning (the 1.5 line uses the option). Failures that used to exit 0 now exit 1.
- **Key derivation fails closed (1.4.10)**: a configured Argon2, Balloon, Scrypt, HKDF or RandomX stage that cannot run stops the encryption instead of silently deriving a weaker key; hash options that were recorded but never applied are refused; the writer refuses combinations whose output no reader accepts (the historical `hqc-*`, `mayo-*` and `cross-*` hybrids are read-only now — use `ml-kem-*-hybrid`).
- **Plugins are trusted code, and processor plugins are confined (1.4.10)**: see [Plugin trust model](#plugin-trust-model). On Linux the worker process for pre- and post-processor plugins is confined by the kernel to the capabilities the plugin declared.
- **Keystore writes are locked and atomic (1.4.10)**: two runs adding a key at the same time no longer lose one, and `encrypt`/`decrypt` in the sub-command form honour `--keystore-path` and the other keystore options (they were silently ignored). Write `--keystore-password` in full; the abbreviation `--keystore-pass` is ambiguous there now.
- **Weak additional passwords are reported (1.4.10)**: a new second password, keystore password or USB master password that fails the password policy prints a warning. 1.4.10 continues; the 1.5 line will refuse it unless `--force-password` is given.
- **Keyserver keys are confirmed on the terminal (1.4.10)**: the trust question for a key fetched from a keyserver is asked and answered on the terminal only; piped input no longer confirms a key and `keyserver import --no-trust-prompt` is removed. Responses are size-limited while they are received.
- **Several hardware tokens (1.4.10)**: with more than one YubiKey connected, `--hsm-serial N` or `OPENSSL_ENCRYPT_HSM_SERIAL=N` names the one to use.
- **Legacy tkinter GUI removed (1.4.10)**: `crypt_gui.py` and `--gui-legacy` are gone; `--gui` starts the separately installed desktop application.
- **No behaviour switch through `PYTEST_CURRENT_TEST` (1.4.10)**: production code no longer relaxes the password policy or changes its error handling when that environment variable happens to be set.

- **Desktop GUI moved to its own project (1.4.10)**: the in-tree Flutter GUI (`desktop_gui/`) is removed from this repository; it is now developed and released separately as `openssl_encrypt_gui`, and this repository builds the CLI only. `--gui` now launches an *installed* GUI — resolved via `OPENSSL_ENCRYPT_GUI`, a known install location, the GUI Flatpak, or an `openssl-encrypt-gui` launcher on `PATH` — and tells you where to get it when none is found (the legacy tkinter interface and `--gui-legacy` are removed).
- **CLI-only Flatpak (1.4.10)**: `com.opensslencrypt.OpenSSLEncrypt` is now the command-line app with all dependencies prebuilt (liboqs, pcsc-lite, Threefish); the desktop GUI ships as its own Flatpak app (`com.opensslencrypt.OpenSSLEncryptGui`, built from the GUI project). Existing installs of the old id upgrade in place to the CLI-only app.
- **Flatpak on freedesktop 26.08 and Python 3.14 (1.4.10)**: the Flatpak app is built on the freedesktop 26.08 runtime (was 24.08) and runs on Python 3.14 (was 3.12).
- **Uniform JSON output across the CLI (1.4.10)**: `--json` now works on the version/config reporters, the verifiers, the operations (`encrypt`, `decrypt`, `rekey`, `sign`, `armor`, `dearmor`, `shred`, `create-usb`, `derive-password`) and the grouped subcommands (`keyserver`, `hsm`, `identity`, `plugin`), each emitting exactly one `{"status": …, "data": …}` envelope document on stdout while human reports stay on stderr. The surface is fail-closed: `--json` on a command without a JSON emitter is refused instead of ignored, payload-carrying operations refuse stream output targets so a report can never share stdout with plaintext, failures arrive as JSON error documents, and a test pins every endpoint's emitted keys to the capabilities manifest's allowlist. JSON documents never carry secrets (booleans like `has_api_token`, never the token itself).
- **`crypt capabilities` — machine-readable capability manifest (1.4.10)**: prints a JSON manifest of what this CLI build supports (commands, flags, features, JSON endpoints/fields), introspected from the live parsers so it cannot drift — built so the separately-released GUI can gate its screens on the CLI version it is actually paired with.
- **Fixes (1.4.10)**: the YubiKey touch prompt is echoed to stderr so a GUI driving the CLI as a subprocess can surface it; README refreshed for the 1.4.9 release plus a documentation-vs-code staleness sweep.

## What's New in v1.4.9

**Released:** 2026-08-12 | **Type:** Security & maintenance release

Everything that landed since v1.4.1:

- **Pre-authentication hardening batch (1.4.9)**: decryption, keystore, identity and portable-USB paths now refuse crafted key-derivation cost parameters (Argon2 memory, scrypt `N`, balloon `space_cost`) before any password work — peak memory is estimated and refused above an 8 GiB ceiling (overridable per file), with a hard KDF *time* ceiling on top; untrusted length/count fields are bounded (decrypt auto-detection, FLAC steganography, multi-QR import); and a large terminal-escape/output-injection batch escapes control characters on every surface that prints untrusted metadata (contact fingerprints, keyserver prompts, `info`, signature fields).
- **Recovery slots bound to the file (1.4.9)**: recovery-slot presence is now cryptographically bound to the wrapped key, so slots can no longer be stripped from a file's header while normal password decryption silently succeeds; adding or removing a slot requires the primary password. Files gain the protection once re-encrypted or once a slot is added/removed on 1.4.9.
- **Portable USB genuinely encrypted (1.4.9)**: the "encrypted workspace" previously derived a key and never used it, leaving the directory in cleartext — new `seal`/`unlock` commands manage a real AES-256-GCM authenticated vault (re-create the drive to get it); USB integrity verification now records an allowlist of every file on the tool tree and flags anything added afterward, including planted autorun payloads; `create-usb`/`verify-usb` got a broad hardening batch (no private keys copied to the drive, no drive secrets on the command line, symlink/named-pipe refusal).
- **Plugins must be signed by default (1.4.9)**: unsigned or unverifiable third-party plugins are refused unless `OPENSSL_ENCRYPT_PLUGIN_SIGNATURE_POLICY=warn`/`off` is set deliberately; built-in trust is now an allowlist scoped to the shipped subtree, and trust-anchor enrollment requires the full key fingerprint.
- **Cryptographic wrapping & format hygiene (1.4.9)**: `.pqc` key files wrap the post-quantum private key with Argon2id instead of weak PBKDF2-SHA256 (re-save a key file to upgrade); the 10k-iteration PBKDF2 dual-encryption verifier is no longer written or trusted; the remote pepper is sealed with a salted memory-hard wrap key; the plaintext-hash confirmation oracle was removed from the file header; files embedding an unencrypted PQC private key are refused.
- **Credentials via environment variables (1.4.9)**: the second password, signer passphrase, and recovery codes/passphrases can be supplied through dedicated `OPENSSL_ENCRYPT_*` environment variables — each read once and cleared; plus a secret-redaction batch (`--debug` argv dump, keyserver bearer token, HSM pepper buffers).
- **CLI management & JSON output (1.4.9)**: new `plugin pepper` (TOTP 2FA, dead-man's switch) and `plugin integrity` (four-outcome verification) command groups; machine-readable output for `analyze-security`, `smart-recommendations`, `telemetry status`, `generate-password`, `identity list`, and the recovery-slot commands; `verify-signature --json` answers on every outcome.
- **CLI reliability (1.4.9)**: seven documented commands that failed with "invalid choice" (`create-usb`, `verify-usb`, and the plugin commands) now run, with command routing derived from the parser so the drift cannot recur; global flags (`--debug`, `--verbose`, `--quiet`) work after every subcommand; `--parallel-kdf` actually parallelizes v13/v14 files; `rekey`/`decrypt` onto the input path no longer truncates it; `--pqc-keyfile` actually saves the key file; `analyze-config` no longer crashes and scores the flags you actually pass.
- **Desktop GUI parity screens — work in progress (1.4.9)**: many screens landed (steganography extraction, password generator, secure shred, rekey, recovery slots, verify-signature, batch-tab parity, PQC controls), but the GUI is **not** the recommended interface for 1.4.9 — the CLI is. The GUI is being extracted into its own project and rewritten as a single unified application; until that ships, treat it as a preview.
- **Compatibility (1.4.9)**: no default on-disk format change — files written by 1.4.8 and 1.4.9 are compatible and all earlier files decrypt unchanged. Some protections apply only to data re-processed on 1.4.9: re-encrypt (or touch a recovery slot) to bind slots, re-create portable USB drives, re-save `.pqc` key files.
- **Format version 14 is the default write format (1.4.8)**: new encryptions derive keys with the independent-XOR robust combiner — as strong as the *strongest* configured KDF component instead of a sequential cascade's weakest link — from a length-prefixed TLV seed (unambiguous password/salt/pepper boundaries), and PQC files bind the KEM key to the full transcript (algorithm, AEAD, encapsulation ciphertext). Sequential XOR stays available as an opt-in pinned at format v13; every existing file decrypts unchanged.
- **Cross-line PQC compatibility (1.4.8)**: PQC KEM keys for format v12+ files now derive identically to the 1.5.x line (HKDF-SHA256), so PQC files finally interoperate across both maintenance lines; files from releases up to 1.4.7 remain fully decryptable via an authenticated legacy retry.
- **`check-password` & pattern-aware strength (1.4.8)**: a read-only subcommand reports password strength (pattern-aware category, entropy, weakness warnings, policy pass/fail) with `--json` for scripting; strength feedback now detects dictionary words, keyboard walks, sequences and dates instead of trusting raw character-space entropy (optional `zxcvbn`, built-in fallback), with an opt-in `--strict-strength` gate.
- **Security review follow-ups (1.4.8)**: package plugins are covered by a signed per-package manifest over every importable module; the plugin loader verifies, pins and executes the exact same bytes; HSM test commands no longer print the derived hardware pepper; per-round KDF debug lines no longer leak a derived-key intermediate; the cost-bypassing v8/v10 sequential-XOR format is refused for new files; secure-memory wipe fixes across the KDF/PQC paths.
- **Reliability fixes (1.4.8)**: embedded password-encrypted PQC private keys at format v11–v13 decrypt again; keystore dual-encryption works for v11+ files; RandomX combined with wide-key ciphers (AES-SIV, Threefish) no longer crashes; streaming + sequential XOR (a combination that silently wrote undecryptable files) is refused with a clear error.
- **Documentation & packaging (1.4.7)**: README and PyPI project-page updates reflecting the 1.4.6 feature set; no functional or on-disk changes.
- **PIV / PKCS#11 hardware tokens (1.4.6)**: signature-based HSM backend (`--hsm piv`) that derives the KDF pepper from a PIV private key on a PKCS#11 token (YubiKey Bio MPE, Token2 PIN+, or any compliant PIV smart card); deterministic across devices, across Ed25519 and RSA-2048/3072/4096.
- **Source-code integrity verification (1.4.6)**: `verify-integrity` checks the core cryptographic/security modules against a PGP-signed SHA-512 manifest; the authoritative check is a manual `gpg` against the out-of-band fingerprint published in SECURITY.md.
- **Envelope encryption & O(header) rekey (1.4.6)**: `--envelope` encrypts data under a random DEK and wraps it with the password-derived KEK through the full KDF chain, so changing the password rewrites only the metadata header instead of re-encrypting the payload.
- **Detached signing & ASCII armor (1.4.6)**: `sign` / `verify-signature` produce and verify a detached ML-DSA-65 signature over any file (closing the symmetric-AEAD authenticity gap, where anyone who knows the password can forge a valid file); `encrypt --armor` emits paste-safe Base64 with a CRC-24 truncation guard.
- **Independent XOR v13 default & sequential-XOR KDF-cost fix (1.4.6, ADVISORY 2026-02)**: Independent XOR now derives per-component domain-separated salts (format v13) and is the STANDARD/PARANOID default; the sequential `--xor` mode no longer cancels its last KDF stage out of the key. Existing files remain decryptable.
- **Security dependency update (1.4.5)**: urllib3 2.7.0, cryptography 46.0.7, pillow 12.2.0, idna 3.15 — fixes for CVE-2026-44431/44432, CVE-2026-39892, a PSD decoder out-of-bounds write, and an idna DoS. A new CI check keeps flatpak dependency pins aligned with the package requirements.
- **Security hardening batch (1.4.4)**: Authenticated v2 keystore format (HMAC-SHA256, fails closed on tampering), D-Bus per-caller authorization with polkit, fail-closed PQC algorithm resolution, plugin sandbox enforcement (file/network/process restrictions), unique per-drive salts for portable USB drives, TOFU key-change detection in the identity layer
- **OnlyKey HSM plugin & cross-device fleet decryption (1.4.4)**: Hardware-bound key derivation via OnlyKey challenge-response; YubiKey and OnlyKey provisioned with the same HMAC-SHA1 secret decrypt each other's files (`--hsm onlykey` / `--hsm yubikey`, `--hsm-slot` overrides the stored slot)
- **CLI tooling (1.4.4)**: `info` reconstructs the full `encrypt` command from file metadata; `derive-password` gains HSM-aware deterministic derivation and `--confirm`; Diceware passphrase generation (`generate-password --dice`, bundled EFF wordlist)
- **Modernized defaults (1.4.2)**: STANDARD template upgraded to cascade encryption (AES-256-GCM + ChaCha20-Poly1305), RandomX + Argon2 KDFs, and Independent XOR (v11) key derivation by default
- **Simple/Pro GUI modes (1.4.2)**: Default Simple mode shows only Encrypt/Decrypt/Settings; Pro mode restores the full crypto UI
- **Platform support**: Python 3.11+ required; Python 3.14 fully supported including the Threefish native extension (PyO3 0.26)

**Release History:**
- **v1.4.10** (Current) - Security & maintenance release: advisories 2026-44 to 2026-69 resolved, fail-closed key derivation with full decrypt compatibility for 1.4.9 files, kernel-confined plugin worker, CLI-only Flatpak, uniform `--json` output and the `capabilities` manifest
- **v1.4.9** - Security & maintenance release: pre-authentication KDF cost ceilings, authenticated recovery slots, genuinely encrypted portable-USB workspace, plugin signing by default, environment-variable credentials, `plugin pepper`/`plugin integrity` CLIs, JSON output batch, seven broken commands fixed
- **v1.4.8** - Format v14 default (independent-XOR TLV seed, KEM transcript binding), cross-line PQC compatibility, `check-password` + pattern-aware strength, signed per-package plugin manifests, security-review fix batch
- **v1.4.7** - Documentation/packaging release: README and PyPI project page updated for the 1.4.6 feature set (no functional changes)
- **v1.4.6** - PIV/PKCS#11 HSM backend, source-code integrity manifest, envelope encryption with O(header) rekey, detached ML-DSA-65 signing, ASCII armor, Independent XOR v13 default, sequential-XOR KDF-cost fix (ADVISORY 2026-02), streaming decrypt fix
- **v1.4.5** - Security dependency update (CVE fixes) and flatpak pin CI guard
- **v1.4.4** - Security hardening batch, OnlyKey HSM plugin with cross-device fleet decryption, `info` CLI reconstruction, Diceware passphrases, Python 3.14 support
- **v1.4.3** - Flatpak GUI launcher fix
- **v1.4.2** - Simple/Pro GUI modes, modernized STANDARD template (cascade by default, Independent XOR v11)
- **v1.4.1** - Stable release
- **v1.4.0** - Stable release with in-memory encryption and security-hardened rekey
- **v1.4.0rc2** - Relax SAST rules for built-in plugins
- **v1.4.0rc1** - First release candidate: security hardening and dependency updates
- **v1.4.0b10** - Format Version 11: Independent XOR & Parallel Processing
- **v1.4.0b9** - Test infrastructure improvements, Threefish cipher support, cross-version compatibility fixes
- **v1.4.0b8** - Critical security fix: Format Version 9 with secure chained salt derivation
- See [version.py.template](openssl_encrypt/version.py.template) for complete release history

### Cascade Encryption (Multi-Layer Defense)

Sequential encryption using multiple cipher algorithms with chained HKDF key derivation.

- Attacker must break all ciphers to decrypt data
- Minimum 2 ciphers required, supports unlimited cascade depth
- Each layer adds entropy to the next layer's key derivation
- CLI support: presets via `--cascade standard` / `--cascade paranoia`, or a custom chain via `--cascade --algorithm "aes-256-gcm,chacha20-poly1305,xchacha20-poly1305"`
- Automatic cipher diversity validation
- Introduced with metadata format v8

**Example:**
```bash
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --cascade --algorithm "aes-256-gcm,chacha20-poly1305,xchacha20-poly1305"
```

### Threefish Post-Quantum Ciphers

Rust-based implementation of Threefish AEAD ciphers with memory-hard construction resistant to quantum attacks.

- Threefish-512: 256-bit post-quantum security level
- Threefish-1024: 512-bit post-quantum security level
- Native AEAD mode with embedded nonce
- Maturin-based Rust/Python integration

### Post-Quantum Keyserver

FastAPI-based keyserver for public key distribution with PostgreSQL backend.

- ML-DSA signature verification for uploaded keys
- Public key upload, search, and revocation endpoints
- Bearer token authentication, rate limiting, CORS protection
- Docker deployment with liboqs 0.12.0
- Available at: https://keyserver.rm-rf.ch

### Privacy-Preserving Telemetry

Opt-in anonymous telemetry infrastructure with user consent and data minimization.

- Anonymous client identifiers
- Configurable data collection scopes
- PostgreSQL backend with FastAPI REST API
- Docker deployment with automated migrations
- Available at: https://telemetry.rm-rf.ch

### Pepper Storage Plugin

Client plugin for secure pepper storage with password hardening and mTLS authentication.

- Client-side encrypted pepper storage (server never sees plaintext)
- TOTP 2FA with QR code generation for destructive operations
- Deadman switch with configurable check-in intervals and grace periods
- Panic wipe for emergency pepper deletion (all or single pepper)
- mTLS authentication with self-signed CA (client certificates required)
- Profile management with access tracking
- OPT-IN by default (disabled until explicitly enabled)
- Configuration: `~/.openssl_encrypt/plugins/pepper.json`

### Integrity Verification Plugin

Client plugin for encrypted file metadata hash verification with mTLS authentication.

- Store SHA-256 hashes of encrypted file metadata on remote server
- Verify file integrity before decryption (detect tampering)
- Batch verification support (up to 100 files per request)
- Tamper detection with comprehensive audit logging
- mTLS authentication with self-signed CA (client certificates required)
- Profile management and verification statistics
- OPT-IN by default (disabled until explicitly enabled)
- Configuration: `~/.openssl_encrypt/plugins/integrity.json`


### Plugin trust model

Plugins are trusted code. A plugin that is loaded runs with your privileges;
which plugins are loaded is decided by the signature gate (by default only
plugins signed by a key you enrolled with `plugin trust-key`, or shipped
with the package). Keep `OPENSSL_ENCRYPT_PLUGIN_SIGNATURE_POLICY` at its
default `enforce`.

Pre- and post-processor plugins are executed in a separate worker process.
On Linux that worker is confined by the kernel before the plugin's code is
loaded into it, to what the plugin itself declared:

- without `READ_FILES`: no access to files outside its scratch directory,
  its own data directory and (read-only) the plugin's own file or package
  directory, the Python runtime and the system libraries - contents through Landlock (kernel
  5.13 or newer), permissions, ownership, attributes and timestamps
  through the syscall filter. `READ_FILES` lifts the file restriction for
  reading and writing;
- without `EXECUTE_PROCESSES`: no program execution and no new processes;
- without `NETWORK_ACCESS`: no sockets at all; with it IPv4 / IPv6 only -
  never the unix sockets of your session (D-Bus, ssh-agent, gpg-agent,
  display);
- never: signals to or limits of other processes, the terminal, inherited
  descriptors, kernel keyrings, System V IPC, tracing other processes.

A confined worker can still see whether a path exists and read its
metadata. The syscall filter exists for x86-64 and aarch64; on other
architectures only the Landlock part applies. A malicious plugin that is
loaded is not contained by any of this - its module-level code and
`initialize()` run in the main process; the confinement limits what the
`execute()` step of a processor plugin can do.

On other systems only in-interpreter guards apply, which plugin code can
bypass. `OPENSSL_ENCRYPT_PLUGIN_OS_SANDBOX=require` refuses to run such a
plugin without the kernel confinement; `=off` disables it. Every other
plugin type (HSM, pepper, keyserver, telemetry, ...), every plugin's
`initialize()` and the module-level code of a plugin at load time run
inside the main process and are not confined. See SECURITY.md,
ADVISORY 2026-54.

### Identity-Based Asymmetric Encryption

Enhanced asymmetric key handling with improved format and HSM integration.

- Updated asymmetric encryption format (Format V7)
- KEM-based password wrapping using ML-KEM for post-quantum security
- Identity management system for recipient-based encryption
- Seamless integration with HSM-protected identities
- Skip interactive prompts in non-TTY environments

### Algorithm Registry System

Centralized cryptographic algorithm registration and validation framework.

- Cipher Registry: 8 symmetric encryption algorithms
- Hash Registry: 12 cryptographic hash functions
- KDF Registry: 8 key derivation functions
- KEM Registry: 6 Key Encapsulation Mechanisms (ML-KEM, HQC — HQC is registered for reading historical files; encrypting with it is refused since 1.4.10)
- Signature Registry: 14 post-quantum signature algorithms
- CLI command: `crypt list-algorithms`
- Security level indicators and validation

### HSM Integration Improvements

- CLI arguments for HSM-protected identity creation: `--hsm`, `--hsm-slot`, `--hsm-pin`
- HSM_ONLY identities skip password prompts during encryption/decryption
- Automatic HSM identity detection with `--with-key`
- Save/load HSM identities without password requirements
- **PIV / PKCS#11 HSM backend** (`--hsm piv`): hardware-bound key
  derivation backed by a PIV private key on a PKCS#11 token (YubiKey Bio
  MPE, Token2 PIN+ R3.3+, or any compliant PIV smart card). The key signs
  a deterministic challenge derived from the salt; the signature is
  normalized into a pepper via HKDF-SHA256, so the same key on multiple
  devices always yields identical peppers. Algorithm-agnostic across
  Ed25519 and RSA-2048/3072/4096; non-deterministic schemes (ECDSA,
  RSA-PSS) are rejected. New flags: `--hsm-pkcs11-lib PATH` (required),
  `--hsm-piv-slot {9a,9d,9e}` (9c is refused), `--hsm-biometric`. Requires
  `python-pkcs11` (`pip install -r requirements-hsm.txt`). See
  [PIV_BACKEND.md](openssl_encrypt/docs/PIV_BACKEND.md) for setup.
- **OnlyKey support** (`--hsm onlykey` / `--hsm onlykey-only`, slots 1..12)
  alongside YubiKey. Same HMAC-SHA1 wire protocol — fleets mixing
  YubiKey and OnlyKey devices loaded with the same 20-byte secret are
  deterministic across either backend. See
  [hardware-tokens.md](openssl_encrypt/docs/hardware-tokens.md) for setup and
  [migration-from-yubikey-only.md](openssl_encrypt/docs/migration-from-yubikey-only.md)
  for adding OnlyKey to an existing YubiKey fleet.

### `info` action — encrypted file inspection with CLI reconstruction

`openssl-encrypt info -i <file>` reads the metadata of an encrypted file
without decrypting it. In addition to the human-readable summary, the
output now ends with a "Reconstructed CLI" section showing the
`encrypt` command line that would produce equivalent
encryption settings on a fresh file. Salt and per-file random values
are deliberately NOT reconstructed (only the deterministic
configuration: cipher / cascade chain, KDFs, hash rounds, HSM binding,
pepper).

```bash
$ openssl-encrypt info -i myfile.enc
File Information:
  Format Version:    9
  ...

  Reconstructed CLI:
    openssl_encrypt encrypt \
      --algorithm aes-gcm \
      --enable-argon2 \
      --argon2-rounds 10 \
      --argon2-time 3 \
      --argon2-memory 65536 \
      ...
```

JSON mode (`--json`) is unchanged — the JSON payload remains the raw
metadata dict so scripts piping into `jq` continue working.

### `derive-password` — HSM-aware deterministic derivation

The `derive-password` action runs a user-supplied password through the
full KDF cascade (Argon2id, scrypt, Balloon, RandomX, HKDF, hashes)
and prints the derived bytes. Useful for generating a strong,
reproducible password for third-party tools (password managers, disk
encryption, encrypted archives) from a memorable input.

```bash
# Basic: derive a 32-byte key from a password (auto-generated salt
# echoed to stderr so you can reproduce)
openssl-encrypt derive-password --enable-argon2 --argon2-rounds 10

# Reproducible (specify the salt)
openssl-encrypt derive-password --salt 0123456789abcdef0123456789abcdef \
    --enable-argon2 --argon2-rounds 10

# Confirm the password twice — guards against typos that would
# silently produce a wrong-but-valid-looking output
openssl-encrypt derive-password --confirm --enable-argon2 --argon2-rounds 10

# Mix in a hardware token: same password + same salt + same hardware
# secret = same output. Re-provisioning the token changes the output
# (a stderr reminder fires when --hsm is used without --salt).
openssl-encrypt derive-password --hsm yubikey --salt 0123...abcdef \
    --enable-argon2 --argon2-rounds 10
openssl-encrypt derive-password --hsm onlykey --hsm-slot 3 --salt 0123...abcdef \
    --enable-argon2 --argon2-rounds 10
```

Enable a password-stretching stage (`--enable-argon2`, `--enable-scrypt`, `--enable-balloon`
or `--enable-randomx`): without one the value is only hashed, which does not slow down
guessing the password - the command prints a warning, and release 1.5.0 refuses it.
Each `--enable-*` stage needs its rounds option here (`--argon2-rounds`, `--scrypt-rounds`,
`--balloon-rounds`, `--randomx-rounds`, at least 1): without it the stage does not run.
`--enable-scrypt` additionally needs `--scrypt-n` (a power of two, for example 16384).
An Argon2, scrypt or Balloon stage without its rounds still derives the value of earlier
releases (stretched by a PBKDF2 fallback instead of the stage) and prints a warning; release
1.5.0 refuses it and cannot derive that value, so move whatever it protects to a value
derived with real rounds.
At least one stage has to do real work: scrypt with N of at least 1024 and N×r of at least
131072 (for example `--scrypt-n 16384 --scrypt-r 8`), Balloon with a space cost of 65536 and a
time cost of 3 or more, RandomX with at least one round and an output of 32 bytes, or Argon2. A command line below that still derives the value of
release 1.4.9 and prints a warning (also in the `--json` document); release 1.5.0 refuses
it. `--enable-randomx` without `--randomx-rounds` is a different case: the enabled stage
stops the PBKDF2 fallback, and without hash rounds the command returns the password itself
as the value (ADVISORY 2026-55): the warning says so - do not use it.
Options the action does not apply are reported with a warning (release 1.5.0 refuses them): `--argon2-time`,
`--argon2-memory`, `--argon2-hash-len`, `--argon2-type`, `--argon2-preset` (the Argon2 stage
runs as Argon2id with time cost 3 and 64 MiB; use `--argon2-rounds` and
`--argon2-parallelism` to change the work), `--balloon-hash-len`, `--kdf-rounds`, `--pbkdf2-iterations`, the
templates, and stage options without the stage's `--enable-*` flag.

### Diceware Passphrase Generation

`generate-password --dice` produces Diceware-style passphrases as an
alternative to character-based generation:

```bash
# Default: 10 words from the bundled EFF Large Wordlist (~129 bits of entropy)
openssl-encrypt generate-password --dice

# Customize word count and separator
openssl-encrypt generate-password --dice --dice-count 7 --dice-sep -

# Bring your own wordlist (EFF format or plain text)
openssl-encrypt generate-password --dice --dice-list ~/my-wordlist.txt
```

The bundled wordlist is the [EFF Large Wordlist for Passphrases](https://www.eff.org/dice)
(7,776 words), redistributed under
[Creative Commons Attribution 3.0 US](https://creativecommons.org/licenses/by/3.0/us/)
with attribution in
[`openssl_encrypt/data/EFF_WORDLIST_LICENSE.txt`](openssl_encrypt/data/EFF_WORDLIST_LICENSE.txt).

### Password Strength Checking

`check-password` reports the strength of a password without encrypting anything.
It detects predictable structure (dictionary words, l33t substitutions, keyboard
walks, sequences, repeats, dates) rather than relying on raw character-space
entropy alone. The password is read from `-p`, `CRYPT_PASSWORD`, a piped stdin,
or an interactive prompt (in that order of precedence).

```bash
# Interactive prompt; human-readable report on stderr
openssl-encrypt check-password

# From an environment variable, JSON report on stdout
CRYPT_PASSWORD='correct horse battery staple' openssl-encrypt check-password --json

# Use as a scriptable gate: non-zero exit if it fails the policy
echo -n "$pw" | openssl-encrypt check-password --password-policy paranoid --strict-strength

# Quick check via -p (discouraged: visible in shell history and process list)
openssl-encrypt check-password -p 'candidate-password'
```

Pattern-aware detection uses the optional `zxcvbn` package when installed and a
built-in heuristic fallback otherwise.

### Security Enhancements

- SecureBytes implementation across all cryptographic registries (KDF, Cipher, Signature, KEM)
- Automatic zeroing of sensitive data after use
- Thread-safe secure memory operations
- SECURITY.md policy added to all 20 branches with vulnerability reporting guidelines
- PGP key: C8E4 C58E 83AB B314 74C0 E108 0271 3C63 792B 8986
- 48-hour initial response commitment for security issues

### Performance & Testing

- Modularized test suite with domain-specific organization
- Parallel test execution with high-CPU runner tags
- Optimized KDF parameters for faster CI/CD
- Test duration diagnostics

### Infrastructure

- Rust extension integration via Maturin build system
- Docker multi-stage builds with liboqs 0.12.0
- Enhanced Flatpak build with Threefish wheel handling
- CI/CD pipeline improvements

### Unified Server Architecture

Modular FastAPI server with dual authentication system supporting both public and private modules.

**Public Modules (JWT Authentication):**
- Keyserver: Post-quantum public key distribution
- Telemetry: Privacy-preserving usage statistics

**Private Modules (mTLS Authentication with Self-Signed CA):**
- **Pepper Module**: Secure pepper storage for password hardening
  - Client-side encrypted pepper storage (20 endpoints)
  - TOTP 2FA with QR code generation
  - Deadman switch with configurable check-in intervals
  - Panic wipe for emergency pepper deletion
  - Auto-registration on first mTLS connection
  - Database: 5 tables (clients, peppers, deadman, panic log, TOTP backup codes)

- **Integrity Module**: Encrypted file metadata hash verification
  - SHA-256 hash storage for encrypted file metadata (12 endpoints)
  - Integrity violation detection with audit logging
  - Batch verification support (up to 100 files)
  - Statistics tracking (success rate, verification counts)
  - Auto-registration on first mTLS connection
  - Database: 3 tables (clients, hashes, verification log)

**Security Features:**
- Self-signed CA requirement (public CAs rejected)
- Certificate fingerprint authentication (SHA-256)
- Trusted proxy IP validation
- Comprehensive audit logging
- Automated certificate management scripts

**Deployment:**
- Docker Compose with PostgreSQL backend
- Nginx reverse proxy support (recommended)
- Direct mTLS mode available
- Helper scripts: `setup_ca.sh`, `create_client_cert.sh`
- Full documentation: `openssl_encrypt_server/docs/MTLS_SETUP.md`

### Flutter GUI Enhancements

Complete overhaul of the desktop GUI with advanced cryptographic features and improved user experience.

**Cascade Encryption UI:**
- Multi-cipher selection interface with diversity validation
- Sub-group organization for algorithm categories
- Visual chain preview showing encryption layers
- Integrated into File Crypto, Text Crypto, and Batch Operations tabs

**Asymmetric Encryption UI:**
- Identity Management screen with create/import/export functionality
- Recipient selection for multi-recipient encryption
- HSM integration (YubiKey Challenge-Response, FIDO2/WebAuthn)
- Real-time YubiKey touch prompt display
- ML-KEM/ML-DSA key pair generation and management

**Network Plugin Configuration:**
- Remote Pepper Plugin settings with mTLS certificate management
- Integrity Plugin configuration with verification options
- Keyserver Plugin setup with bearer token authentication
- Visual feedback for plugin status and connectivity

**Algorithm Enhancements:**
- Enhanced algorithm picker with grouped display (Classical Symmetric, Post-Quantum, AEAD)
- PQC algorithms displayed in Information Tab
- Support for Threefish-512 and Threefish-1024 ciphers
- Format version 7 and 8 support in metadata viewer

**User Experience:**
- Steganography configuration panel in encryption tab
- Force password option for workflow automation
- Default input type set to file mode
- Improved status messages and error handling
- Progress indicators for long-running operations

**Flatpak Distribution:**
- Complete CI/CD pipeline with automated builds
- Incremental caching for faster compilation
- OSTree repository integration
- Available on Flathub (pending approval)

### Backward Compatibility

- Compatible with all earlier encrypted files: v3–v14 decrypt unchanged
- Automatic format detection and migration
- V3–V8 metadata formats deprecated due to security vulnerability (read-only support maintained; the cost-bypassing v8/v10 sequential-XOR variants are refused for *new* files)
- V14 metadata format (current): independent-XOR robust combiner with a length-prefixed TLV seed and KEM transcript binding
- **Re-encryption strongly recommended for ALL files with format version < v9 or encrypted with code version < 1.4.0**
---
## Known Issues
### HQC Support in v1.2.x

**Note:** HQC (Hamming Quasi-Cyclic) post-quantum cryptography is not functional in v1.2.x releases due to fork-safety issues in liboqs on certain AMD64 systems. Files encrypted with HQC algorithms (hqc-128, hqc-192, hqc-256) cannot be decrypted reliably in these versions.

- ✅ **Other PQC algorithms work correctly**: Kyber/ML-KEM, Dilithium, Falcon, SPHINCS+, and all other supported post-quantum algorithms function as expected in v1.2.x
- ✅ **HQC files decrypt in v1.3.0+**: The issue has been resolved in version 1.3.0 and later through improved multiprocessing handling. Since 1.4.10 HQC is read-only: existing HQC files remain decryptable, encrypting with HQC is refused (use `ml-kem-*-hybrid`)

**Recommendation:** If you need to decrypt files that use HQC algorithms, use version 1.3.0 or later.

**For v1.2.x users:** If you have files encrypted with HQC, you can:
1. Upgrade to v1.3.0+ to decrypt them
2. Use a different system where the fork-safety issue doesn't occur
3. Re-encrypt important files using Kyber/ML-KEM instead (recommended for long-term compatibility)
### Incomplete AEAD Metadata Binding (Versions < 1.3.0)

  **Issue**: In versions prior to 1.3.0, AEAD algorithms (AES-GCM, ChaCha20-Poly1305, AES-GCM-SIV, AES-SIV, AES-OCB3, XChaCha20-Poly1305, and all PQC hybrid variants) pass `None` for the Additional Authenticated Data (AAD) parameter, despite documentation indicating metadata is cryptographically bound to the ciphertext.

  **Security Impact**: Low - The encryption itself remains secure. Metadata is already cryptographically bound through the key derivation chain, meaning any tampering causes decryption failure. However, without AAD, tampering detection is delayed until after both KDF operations and decryption attempts complete.

  **Attack Scenarios**:
  - An attacker with write access to encrypted files can tamper with metadata
  - Modified metadata will cause decryption to fail, but only after processing
  - No data confidentiality breach is possible
  - Potential DoS vector: modifying the `rounds` parameter forces expensive KDF operations before failure is detected

  **Recommendation**: Upgrade to version 1.3.0 or later, which implements proper AAD binding for earlier tampering detection. Note that AAD does not eliminate the DoS risk, as metadata parsing and KDF execution occur before AAD validation.

  **Workaround**: No workaround needed for data security. To mitigate DoS risks, ensure file permissions prevent unauthorized write access to encrypted files.
---
## Security Architecture

### Chained Key Derivation

This tool uses a chained hash/KDF architecture where each round’s output determines the next round’s salt:

```
Password + Salt₀ → KDF₁ → Result₁ → Salt₁ = f(Result₁) → KDF₂ → Result₂ → ... → Final Key
```

**Design Properties:**

- **Memory-Hard Functions**: Argon2id and Balloon hashing require significant memory per guess — this is what bounds an attacker's parallelism (RAM bandwidth/capacity per lane caps how many guesses run at once), and is therefore the actual source of GPU/ASIC resistance.
- **Dynamic Salting**: Per-round salts are derived from previous outputs, not predictable in advance, which prevents cross-guess precomputation.
- **Sequential Dependency**: Each round requires the previous round’s result. This blocks *intra-guess* parallelism only; it does **not** stop *guess-level* parallelism (an attacker simply runs many independent guesses in parallel), which is the attack that matters.

**Why chaining / multiple KDFs?** The value of chaining is **defense-in-depth**: if one KDF turns out to be buggy or broken, the others still stand. It is **not** a source of added GPU/ASIC resistance. An attacker's total cost is the **sum of the stage costs** (dominated by the strongest stage) — exactly what a single, well-parametrized memory-hard KDF also achieves. The most effective single lever for ASIC/GPU resistance is **Argon2id memory size**, because memory (not the function's identity) is what bounds purpose-built hardware. (Scrypt-based ASICs exist for Litecoin precisely because its 128 KB memory parameter is small enough to fit on-die.)

### KDF Composition Modes (Independent vs Sequential XOR)

When several hash/KDF algorithms are combined, the tool supports two composition
modes with **different security guarantees**. Pick deliberately:

- **Independent XOR** (format v14, the default for new encryptions since 1.4.8;
  v11/v13 files remain fully readable) — every algorithm
  derives from the **same** `(password + salt)` input and the outputs are XOR'd:
  `K = H₁(x) ⊕ H₂(x) ⊕ … ⊕ Hₙ(x)`. This is a **robust XOR-combiner** for PRFs
  (Herzberg; Harnik–Kilian–Naor–Reingold–Rosen): for **output / PRF
  indistinguishability**, the result is **as strong as the strongest component** —
  it stays secure as long as **at least one** component is unbroken. Use this mode
  when you want the strongest-link guarantee.
- **Sequential XOR** (opt-in `--xor`, written as format v13 with
  `xor_mode: sequential`; new v8/v10 files are refused since 1.4.8) — each round
  feeds the previous round's output forward. The robust-combiner guarantee does
  **not** hold here: a broken or entropy-collapsing **early** round propagates into
  every later round (XOR can't rescue what already collapsed), so security is bounded
  by the **weakest early link**. Its only gain over independent mode is intra-guess
  sequentiality (thread-binding).

**Scope of the "strongest component" claim.** It is precisely about **output
indistinguishability**, and it bites only against a **broken / entropy-collapsing**
component. It does **not** cover *cost*: total work is the **sum of all components**
in *both* modes (a merely cheap-but-full-entropy component is harmless and is not
what the guarantee is about). So don't read "strongest link" as buying extra
memory-hardness or ASIC resistance — that comes from each component's own cost
parameters (see above).

**Cancellation caveat (independent XOR) — fixed in format v13.** Because all
components share the same `(password + salt)`, the strongest-link property holds
only while no two components are the **same function with identical parameters** —
XOR of two identical outputs is zero. The robust fix is per-component domain
separation, and **format version 13 (1.4.6) implements exactly this**: every
component gets a distinct `HKDF-SHA256(salt₀, info="…indep-xor.v13.salt:" + name)`
salt, retiring the footgun. The same
release also fixed a **sequential-XOR** defect in which the chain's last KDF stage
cancelled out of the key (single-KDF/no-prior-hash configs bypassed the KDF cost) —
see ADVISORY 2026-02 in [SECURITY.md](SECURITY.md). **Format version 14 (1.4.8,
now the default)** builds on this: the independent-XOR derivation is seeded from
**length-prefixed TLV fields** (password, salt, hardware pepper enter the KDF as
unambiguous fields instead of raw concatenation), and PQC files additionally bind
the KEM symmetric key to the full transcript (algorithm, AEAD choice, and a digest
of the KEM encapsulation ciphertext). Files written by older versions remain
decryptable; re-encrypt to adopt v14.

### Attack Resistance

The architecture provides several security properties:

|Attack Vector           |Mitigation                                                       |
|------------------------|-----------------------------------------------------------------|
|GPU/ASIC parallelization|Memory-hardness of Argon2id/Balloon caps guesses-per-second; raise Argon2id memory to harden further|
|Rainbow tables          |Dynamic per-round salts prevent precomputation                   |
|Time-memory trade-offs  |Memory-hard KDFs penalize trading memory for computation         |
|Quantum key recovery    |Hybrid PQC modes (ML-KEM) for key encapsulation                  |

> **Note:** sequential chaining is *not* listed as the anti-parallelization defense. Chaining only serializes the work *within* a single guess; it cannot prevent an attacker from evaluating many guesses concurrently. Per-guess cost (memory-hardness), not the chaining, is what bounds attacker throughput.

### Computational Cost Estimates

|Password Entropy         |KDF Configuration|Time/Attempt|Brute-Force Estimate*|
|-------------------------|-----------------|------------|---------------------|
|50 bits (8 random chars) |Balloon ×5       |~40s        |~10²² years          |
|60 bits (10 random chars)|Balloon ×5       |~40s        |~10²⁵ years          |
|80 bits (13 random chars)|Balloon ×5       |~40s        |~10³¹ years          |

*These figures are an **idealized upper bound** computed as (search space × time-per-guess) for a single evaluator. A massively parallel attacker undercuts them by their parallelism factor (commonly 10⁴–10⁶+ across a GPU/ASIC cluster), so treat the numbers as a ceiling, not a guarantee. What actually bounds a real attacker is the **per-guess memory-hard cost** (raise Argon2id memory to push it up), not the round chaining. Estimates further assume a 95-character set, a uniformly random password, and no implementation flaws; actual security depends on password quality and operational security.

### Security Considerations

- Strong passwords (12+ random characters) make brute-force computationally infeasible
- Memory-hard KDFs (Argon2id/Balloon) bound how fast an attacker can guess; sequential chaining only serializes work *within* a guess and does not prevent guess-level parallelism
- Post-quantum algorithms provide resistance against quantum key-recovery attacks
- **Limitations**: Implementation bugs, side-channel attacks, weak passwords, or compromised systems remain potential risks. No cryptographic system provides absolute guarantees.

### Security Review

The v1.3.0 codebase received an independent security review:

- **Score**: 8.8/10
- **Critical/High findings**: 0
- **Medium findings**: 3 (defense-in-depth improvements, not blocking)
- **Dependencies**: pip-audit clean, zero known vulnerabilities

See [SECURITY_REVIEW_v1.3.0.md](openssl_encrypt/docs/SECURITY_REVIEW_v1.3.0.md) for the full report.

### Source-Code Integrity

Core cryptographic/security source files are covered by a PGP-signed integrity
manifest. Verify with `openssl-encrypt verify-integrity` (a convenience tripwire) or,
authoritatively, with `gpg` against the out-of-band fingerprint published in
[SECURITY.md](SECURITY.md). Full runbook: [SOURCE_INTEGRITY.md](openssl_encrypt/docs/SOURCE_INTEGRITY.md).

---
## Features

### Symmetric Encryption

Modern AEAD (Authenticated Encryption with Associated Data) ciphers:

|Algorithm         |Status        |Notes                              |
|------------------|--------------|-----------------------------------|
|AES-GCM           |✅ Recommended |NIST standard, hardware-accelerated|
|AES-GCM-SIV       |✅ Recommended |Nonce-misuse resistant             |
|ChaCha20-Poly1305 |✅ Recommended |Software-optimized, constant-time  |
|XChaCha20-Poly1305|✅ Recommended |Extended nonce (192-bit)           |
|AES-SIV           |✅ Supported   |Deterministic encryption           |
|Fernet            |✅ Default     |AES-128-CBC + HMAC, simple API     |
|AES-OCB3          |⚠ Deprecated  |Since v1.2.0; warns on new encrypts|
|Camellia          |⚠ Deprecated  |Since v1.2.0; warns on new encrypts|

### Post-Quantum Cryptography

Hybrid encryption combining classical symmetric ciphers with post-quantum KEMs:

**NIST Standardized:**

- **ML-KEM** (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024
- **Kyber**: Kyber-512, Kyber-768, Kyber-1024 (original implementation)

**Read-only historical hybrids (decrypt only; encryption is refused since 1.4.10 — use `ml-kem-*-hybrid` for new files):**

- **HQC**: HQC-128, HQC-192, HQC-256
- **MAYO**: MAYO-1, MAYO-2, MAYO-3, MAYO-5
- **CROSS**: CROSS-R-SDPG-1, CROSS-R-SDPG-3, CROSS-R-SDPG-5

### Key Derivation Functions

|KDF     |Type              |Status        |Use Case                    |
|--------|------------------|--------------|----------------------------|
|Argon2id|Memory-hard       |✅ Recommended |Default for password hashing|
|Balloon |Memory-hard       |✅ Recommended |Alternative to Argon2       |
|Scrypt  |Memory-hard       |✅ Supported   |GPU-resistant               |
|HKDF    |Extract-and-expand|✅ Supported   |Key expansion               |
|RandomX |CPU-hard          |✅ Supported   |Anti-ASIC (from Monero)     |
|PBKDF2  |Iterative         |⚠ Deprecated  |In no profile; `encrypt` refuses `--pbkdf2-iterations`|

### Hash Functions

For key derivation chaining:

- **SHA-2 Family** (FIPS 180-4): SHA-512, SHA-384, SHA-256, SHA-224
- **SHA-3 Family** (FIPS 202): SHA3-512, SHA3-384, SHA3-256, SHA3-224
- **BLAKE Family**: BLAKE2b, BLAKE3
- **SHAKE** (XOF): SHAKE-256, SHAKE-128
- **Legacy**: Whirlpool (deprecated since v1.2.0; warns on use)

### Additional Security Features

**Memory Protection:**

- Secure memory allocation with mlock/VirtualLock
- Multi-pass memory wiping (random, 0xFF, 0xAA, 0x55, 0x00)
- Constant-time operations for timing attack resistance

**File Operations:**

- Multi-pass secure deletion (configurable passes)
- Atomic file operations
- Symlink attack protection (O_NOFOLLOW in D-Bus service)

**Key Management:**

- Encrypted keystore for PQC keys
- Key rotation support
- Dual encryption (password + keystore)

**Operational:**

- Password policy enforcement
- Common password dictionary check
- Audit logging
---
## Installation

### Flatpak (Recommended)

The easiest way to install with all dependencies included (Python, liboqs, liboqs-python, pcsc-lite, Threefish). It is built on the freedesktop 26.08 runtime and runs on Python 3.14. This is the command-line app; the desktop GUI is a separate Flatpak (`com.opensslencrypt.OpenSSLEncryptGui`):

```bash
# Add the repository
flatpak remote-add --if-not-exists openssl-encrypt https://flatpak.rm-rf.ch/openssl-encrypt.flatpakrepo

# Install latest stable version
flatpak install openssl-encrypt com.opensslencrypt.OpenSSLEncrypt

# Run the application
flatpak run com.opensslencrypt.OpenSSLEncrypt --help
```

**Benefits:**
- All dependencies pre-installed (including liboqs and Python bindings)
- Sandboxed environment
- Automatic updates
- Works on any Linux distribution

**Build Flatpak locally (alternative to using the repository):**

```bash
# Clone the repository
git clone https://github.com/jahlives/openssl_encrypt.git
cd openssl_encrypt/flatpak

# Build and install locally
./build-flatpak.sh --local-install

# Or install as development branch (recommended for testing, runs parallel to stable)
./build-flatpak.sh --dev-install

# Run the locally installed flatpak
flatpak run com.opensslencrypt.OpenSSLEncrypt
```

**Build options:**
- `--local-install` - Install as stable branch (overwrites production)
- `--dev-install` - Install as development branch (parallel to production, recommended)
- `-f, --force` - Force clean build cache

See `flatpak/README.md` for detailed build instructions.

### PyPI / Source Installation

**Requirements:**
- Python 3.11 - 3.14 (3.12 or 3.13 recommended; 3.14 builds the RandomX binding from source and needs a Rust toolchain; 3.15 is refused until the pinned wheels ship 3.15 builds)

**Core Dependencies:**
```
cryptography>=44.0.1
argon2-cffi>=23.1.0
PyYAML>=6.0.2
blake3>=1.0.0
```

**Optional Dependencies:**
```
liboqs-python          # Extended PQC support (ML-KEM / ML-DSA; decrypting historical HQC files)
                       # Requires liboqs (https://github.com/open-quantum-safe/liboqs)
zxcvbn                 # Pattern-aware password strength estimation
                       # (falls back to a built-in heuristic when absent)
```

**Install:**

```bash
# From PyPI (when available)
pip install openssl-encrypt

# From source
git clone https://github.com/jahlives/openssl_encrypt.git
cd openssl_encrypt
pip install -e .
```

**Note:** For full post-quantum support (ML-KEM, ML-DSA, and decrypting historical HQC files), you need to manually install liboqs and liboqs-python. The Flatpak version includes these by default.

**RandomX KDF binding:** the RandomX stage is served by the project-owned
`openssl-encrypt-randomx` package (the `randomx_native` module — Rust/PyO3
bindings over the official tevador/RandomX v1.1.10 tree, vendored and
commit-pinned; source and release process: https://gitlab.rm-rf.ch/world/openssl_encrypt_randomx). It installs on every
architecture, including aarch64, where the abandoned PyPI `RandomX` binding
could not import. Where no matching wheel exists for your platform or Python
version, pip builds the sdist, which needs a Rust toolchain (`cargo`).
Installs from `requirements.txt`/`requirements-prod.txt`, `pip install
openssl_encrypt`, and the Flatpak build all ship it automatically; manual
install is just:

```bash
pip install openssl-encrypt-randomx
```

**Threefish ciphers:** `threefish-512` / `threefish-1024` are served by the
`openssl-encrypt-threefish` extension (`threefish_native`), which is NOT on
PyPI — it is built from the `threefish_native/` directory in this repository
with maturin and needs a Rust toolchain. The Flatpak builds it in; a source
checkout must do it once per environment:

```bash
pip install maturin
pip install ./threefish_native
```

**Verify your environment:** the catalogue is file-independent and never
touches a key, so run it on every fresh installation. It prints a ✓/✗ per
supported algorithm with the missing package and install step, the optional
libraries and HSM backends with their versions, and a summary; `--check`
exits 1 when anything supported is unavailable (for scripts and CI):

```bash
python -m openssl_encrypt.crypt list-algorithms --check
```

A file that names an algorithm this environment cannot run still fails with
the generic decryption error only after the full key-derivation chain — by
design, errors never tell a caller which part failed. Run the catalogue
first; use `--debug` locally to see the underlying exception.

### Recovering legacy files with dropped KDF stages

Older versions could silently skip a configured key-derivation stage
(Argon2, Balloon, Scrypt, HKDF, or RandomX) when its library failed or was
missing, writing a file whose metadata still lists the stage. Such files
cannot be decrypted by a healthy installation — the derived key never
matches. Current versions refuse to derive a weakened key instead
(gitlab#287/#288).

If you hold such a legacy file, decrypt it ONE last time with the explicit
opt-in recovery setting, then re-encrypt it with a healthy setup:

```bash
# <stage> is one of: argon2, balloon, scrypt, hkdf, randomx
OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=<stage> \
  python -m openssl_encrypt.crypt decrypt -i legacy.enc -o recovered.txt

python -m openssl_encrypt.crypt encrypt -i recovered.txt -o healthy.enc
```

The setting works only for decryption — encryption always refuses a
weakened key, and rekey never derives a NEW key through it (managing
recovery slots on such a file only rewraps under the byte-identical
existing key). It accepts a comma-separated list of stages and prints a
loud warning whenever it is used. `OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX=1`
remains a working alias for the RandomX stage.

#### Files whose RandomX stage ran zero times (ADVISORY 2026-56)

Releases 1.4.2 to 1.4.9 recorded a RandomX stage with zero rounds when
`encrypt` was given a RandomX option (`--randomx-mode fast`, `--randomx-height`,
`--randomx-hash-len`) without `--enable-randomx`. If nothing else stretched the
key, such a file decrypts with any password. `info` shows
"key derivation stage ran zero times: randomx". Release 1.4.10 still decrypts
these files and prints a warning that `--quiet` does not suppress; decrypt them
and encrypt the data again, and treat the content as disclosed and
unauthenticated. `add-recovery` and `remove-recovery` refuse such a file, and
`rekey` re-encrypts it with a new file key. `OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF=1`
makes decryption refuse such files.

### Files written under `--quiet` with legacy PBKDF2 configs

On the 1.4.x line, older versions derived a DIFFERENT key under `--quiet`
than with normal output for legacy-chain configurations involving PBKDF2
(gitlab#289) — such files only decrypt at the verbosity they were written
with. Decryption keeps that behavior by default, so nothing changes for
same-verbosity use; to decrypt at the OTHER verbosity, force the variant
explicitly (then re-encrypt):

```bash
# file was written with --quiet, decrypting loudly:
OPENSSL_ENCRYPT_LEGACY_QUIET_KDF_FALLBACK=1 \
  python -m openssl_encrypt.crypt decrypt -i legacy.enc -o recovered.txt
# file was written loudly, decrypting with --quiet:
OPENSSL_ENCRYPT_LEGACY_QUIET_KDF_FALLBACK=0 \
  python -m openssl_encrypt.crypt decrypt --quiet -i legacy.enc -o recovered.txt
```

Encryption always uses the normal-output derivation now, so newly written
files decrypt at any verbosity.


---
## Usage

### Command-Line Interface

```bash
# Basic encryption (default profile: AES-256-GCM + ChaCha20-Poly1305 cascade,
# Argon2 + RandomX key derivation)
python -m openssl_encrypt.crypt encrypt -i file.txt -o file.txt.enc

# AES-GCM with Argon2
python -m openssl_encrypt.crypt encrypt -i file.txt -o file.txt.enc \
    --algorithm aes-gcm \
    --enable-argon2 --argon2-rounds 3

# Post-quantum hybrid encryption (--pqc-store-key keeps the private key in
# the file, encrypted with the password; without it, a key file or a
# keystore the command is refused, because nobody could decrypt the result)
# Releases 1.4.2 to 1.4.9 wrote the default cascade for this command line
# instead (ADVISORY 2026-57): check such files with `info`.
python -m openssl_encrypt.crypt encrypt -i file.txt -o file.txt.enc \
    --algorithm ml-kem-768-hybrid --pqc-store-key

# Using security templates
python -m openssl_encrypt.crypt encrypt -i file.txt --quick      # Fast, good security
python -m openssl_encrypt.crypt encrypt -i file.txt --standard   # Balanced (default)
python -m openssl_encrypt.crypt encrypt -i file.txt --paranoid   # Maximum security

# Decryption (algorithm auto-detected from metadata)
python -m openssl_encrypt.crypt decrypt -i file.txt.enc -o file.txt

# Secure file deletion
python -m openssl_encrypt.crypt shred -i sensitive.txt --shred-passes 3

# Generate random password (length is positional, default 32)
python -m openssl_encrypt.crypt generate-password 20
```

### Graphical User Interface

```bash
# Desktop GUI (the separate openssl_encrypt_gui project; must be installed)
python -m openssl_encrypt.cli --gui

```

The desktop GUI is developed and released in its own project
(`openssl_encrypt_gui`); `--gui` launches an installed copy (found through
`OPENSSL_ENCRYPT_GUI`, a known install location, the GUI Flatpak or an
`openssl-encrypt-gui` launcher on `PATH`). The legacy tkinter interface
(`--gui-legacy`, `crypt_gui.py`) is removed in 1.4.10. The CLI is the
recommended interface for 1.4.10.

### Keystore Operations

```bash
# Create keystore (global options go BEFORE the subcommand)
python -m openssl_encrypt.modules.keystore_cli --keystore keys.pqc create

# Encrypt with a PQC algorithm using the keystore (a keypair is
# auto-generated and stored in the keystore on first use)
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --algorithm ml-kem-768-hybrid --keystore-path keys.pqc

# List keys in the keystore
python -m openssl_encrypt.modules.keystore_cli --keystore keys.pqc list-keys
```
---
## Configuration Templates

Built-in security profiles, selected with `--quick`, `--standard` or `--paranoid`
(`--standard` is what `encrypt` uses when no hash or KDF option is given):

|Option      |Use Case                      |Key derivation                                                              |Cipher                                 |Time   |
|------------|------------------------------|----------------------------------------------------------------------------|---------------------------------------|-------|
|`--quick`   |Fast encryption, good security|Argon2id (32 MB) + SHA-256/SHA3-512 rounds                                  |AES-GCM-SIV                            |~1-2s  |
|`--standard`|Balanced (default)            |Argon2id (64 MB, 10 rounds) + RandomX (light) + SHA3-512/BLAKE3 rounds      |AES-256-GCM → ChaCha20-Poly1305 cascade|~10-20s|
|`--paranoid`|Maximum security              |Argon2id (128 MB, 200 rounds) + Scrypt + Balloon + extended hash-round chain|XChaCha20-Poly1305                     |~60s+  |

No profile uses PBKDF2. `--template NAME` loads `NAME.json` (or `.yaml` / `.yml`) from
`openssl_encrypt/templates/`; the `quick.json`, `standard.json` and `paranoid.json` shipped
there are separate files with their own settings (`--template standard` is not `--standard`).
See the [User Guide](openssl_encrypt/docs/user-guide.md#security-templates).
---
## Project Structure

```
openssl_encrypt/
├── crypt.py                 # CLI entry point
├── modules/
│   ├── crypt_core.py        # Core encryption/decryption
│   ├── crypt_cli.py         # CLI implementation
│   ├── crypt_utils.py       # Utilities (shred, password gen)
│   ├── crypt_errors.py      # Exception classes
│   ├── secure_memory.py     # Memory protection
│   ├── secure_ops.py        # Constant-time operations
│   ├── balloon.py           # Balloon hashing
│   ├── randomx.py           # RandomX KDF
│   ├── pqc.py               # Post-quantum crypto
│   ├── pqc_adapter.py       # PQC algorithm adapter
│   ├── keystore_cli.py      # Keystore management
│   ├── password_policy.py   # Password validation
│   ├── dbus_service.py      # D-Bus integration (Linux)
│   └── plugin_system/       # Plugin loading, signature gate, worker confinement
├── unittests/               # Modularized test suite (7200+ tests, domain-specific files)
│   └── testfiles/           # Test vectors (password: 1234)
├── templates/               # Security profiles
└── docs/                    # Documentation
```
---
## Documentation

|Document                                                          |Description                                   |
|------------------------------------------------------------------|----------------------------------------------|
|[User Guide](openssl_encrypt/docs/user-guide.md)                  |Installation, usage, examples, troubleshooting|
|[Keystore Guide](openssl_encrypt/docs/keystore-guide.md)          |PQC key management, dual encryption           |
|[Security Policy](SECURITY.md)                                    |Threat model, standards, disclosure process   |
|[Algorithm Reference](openssl_encrypt/docs/algorithm-reference.md)|Cipher and KDF specifications                 |
|[On-Disk Format Specification](openssl_encrypt/docs/FORMAT.md)     |Self-contained decryptor spec (v14/v13, streaming, cascade, PQC, legacy)                |
|[Development Setup](openssl_encrypt/docs/development-setup.md)    |Contributing, CI/CD, testing                  |
---
## Testing

```bash
# Run all tests
pytest openssl_encrypt/unittests/

# Run with coverage
pytest --cov=openssl_encrypt openssl_encrypt/unittests/

# Run specific test class
pytest openssl_encrypt/unittests/unittests.py::TestCryptCore
```

Test files in `unittests/testfiles/` are encrypted with password `1234`.
---
## Support

- **Issues**: [GitHub Issues](https://github.com/jahlives/openssl_encrypt/issues)
- **Email**: issue+world-openssl-encrypt-2-issue-@gitlab.rm-rf.ch
- **Security vulnerabilities**: Email only (not public issues)
---
## License

See <LICENSE> file.

-----

*OpenSSL Encrypt – File encryption with modern ciphers, post-quantum algorithms, and defense-in-depth key derivation.*
